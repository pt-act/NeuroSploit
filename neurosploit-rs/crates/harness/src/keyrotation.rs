//! Request-scoped key rotation (SEC-025b): the provider-attempt budget, the
//! credential-selection ledger, the rotation terminal decision, and the
//! authoritative `status.json.key_rotations` counter.
//!
//! One budget per logical request (`complete_routed`): at most 5 provider
//! attempts (every HTTP request and every CLI invocation) and at most
//! `distinct eligible entry ids across visited pools + 1` credential
//! selections, with no inner reset — including across the deadline wait and
//! the manual park.

use crate::keyfailure::{self, TypedFailure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Provider attempts per logical request: every HTTP request and every CLI
/// invocation counts.
pub const MAX_ATTEMPTS: u32 = 5;

/// Providers whose HTTP path runs without any credential.
pub const KEYLESS_HTTP: &[&str] = &["ollama", "litellm", "llamacpp", "vllm", "lmstudio"];

/// Injectable unix-seconds clock (the deadline wait needs a clock tests can
/// drive; production is `keypool_store::now_unix`).
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(crate::keypool_store::now_unix)
}

/// Eligibility of one credential at enumeration time.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KeyState {
    Eligible,
    /// Cooling with this deadline (unix seconds).
    Cooling(i64),
    AuthFailed,
}

/// One selectable credential for a provider: a saved pool entry, or the
/// single-entry ephemeral pool a set environment variable forms.
#[derive(Clone)]
pub struct Credential {
    /// Pool entry id, or `env:<VARNAME>`.
    pub entry_id: String,
    pub key: String,
    pub env: bool,
    /// Health revision at enumeration (0 for env pseudo-entries).
    pub revision: u64,
    pub state: KeyState,
}

// Manual on purpose: `key` must never reach a `{:?}` line (FEAT-failover-obs
// F5). Derive once and any debug print in a log path leaks the secret.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("entry_id", &self.entry_id)
            .field("key", &"<redacted>")
            .field("env", &self.env)
            .field("revision", &self.revision)
            .field("state", &self.state)
            .finish()
    }
}

/// The result of one credential selection.
pub enum SelectOutcome {
    Picked(Credential),
    /// No credential needed (subscription CLI, or a keyless HTTP provider).
    Keyless,
    /// The provider has no selectable credential right now.
    PoolExhausted,
    /// The selection formula is spent — no further selection is allowed.
    CapReached,
}

/// What to do once every candidate of the request has failed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Terminal {
    /// All rotating-failed credentials are self-recovering: wait for the
    /// earliest cooldown deadline, then spend the +1 selection/attempt.
    Wait(i64),
    /// All rotating-failed credentials need an operator (auth failures).
    Park,
    /// Give up: return the last sanitized typed error.
    GiveUp,
}

/// Request-scoped state: the attempt budget, the selection ledger, per-key
/// outcomes, and the handoff bookkeeping for `key_rotations`.
pub struct RequestScope {
    clock: Clock,
    attempts: u32,
    selections: u32,
    /// Distinct eligible entry ids across visited pools (the formula's first term).
    eligible: BTreeSet<String>,
    /// Health state of every entry of every visited pool.
    states: BTreeMap<String, KeyState>,
    /// Last credential engaged per provider — a change of credential inside one
    /// provider's key rotation is a handoff; provider/model fallbacks are not.
    engaged: BTreeMap<String, String>,
    /// Last candidate dispatched against, and the credential that served the
    /// request (routing terminal/served context).
    last_call: Option<(String, Option<String>)>,
    served: Option<Credential>,
    last: Option<TypedFailure>,
    cap_hit: bool,
}

impl RequestScope {
    pub fn new(clock: Clock) -> RequestScope {
        RequestScope {
            clock,
            attempts: 0,
            selections: 0,
            eligible: BTreeSet::new(),
            states: BTreeMap::new(),
            engaged: BTreeMap::new(),
            last_call: None,
            served: None,
            last: None,
            cap_hit: false,
        }
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn attempts_used(&self) -> u32 {
        self.attempts
    }

    pub fn selections_used(&self) -> u32 {
        self.selections
    }

    /// Count one dispatched provider attempt (HTTP request or CLI invocation).
    pub fn note_attempt(&mut self) {
        self.attempts += 1;
    }

    /// The replacement credential engaged — counts a key rotation when the
    /// credential changed within one provider. Same-key reselections and
    /// provider/model fallbacks never count. Returns the `from → to` entry ids
    /// of a counted change so the caller can emit the rotation event.
    pub fn note_engaged(&mut self, provider: &str, entry_id: &str) -> Option<(String, String)> {
        let prev = self.engaged.insert(provider.to_string(), entry_id.to_string());
        if let Some(prev) = prev {
            if prev != entry_id {
                record_handoff();
                return Some((prev, entry_id.to_string()));
            }
        }
        None
    }

    /// The candidate a request is currently working on (terminal context).
    pub fn note_call(&mut self, provider: &str, model: &str) {
        self.last_call = Some((provider.to_string(), Some(model.to_string())));
    }

    pub fn last_call(&self) -> Option<(String, Option<String>)> {
        self.last_call.clone()
    }

    /// The credential that served this request, if any (cache hits have none).
    pub fn served(&self) -> Option<&Credential> {
        self.served.as_ref()
    }

    /// Select the next credential for a provider (file order, skipping
    /// ineligible entries), or report why there is none.
    pub fn select(&mut self, provider: &str, use_cli: bool) -> SelectOutcome {
        let now = self.now();
        // Subscription-only CLI paths keep their login/env behaviour: no
        // credential is threaded, so no credential selection happens.
        if use_cli && provider != "zai" {
            return SelectOutcome::Keyless;
        }
        let Some(p) = crate::models::provider_for(provider) else {
            return SelectOutcome::PoolExhausted;
        };
        let creds = crate::models::available_entries(&p, now);
        if creds.is_empty() {
            if !use_cli && KEYLESS_HTTP.contains(&provider) {
                return SelectOutcome::Keyless;
            }
            return SelectOutcome::PoolExhausted;
        }
        let mut pick: Option<Credential> = None;
        for mut c in creds {
            // Pool entries re-read their (settled) health from disk at every
            // enumeration. Env pseudo-entries have no health sidecar, so their
            // request-scoped state — set by `mark` — stays authoritative for
            // the whole request; a cooling env entry must not be re-picked.
            let st = if c.env {
                settle(self.states.get(&c.entry_id).copied().unwrap_or(c.state), now)
            } else {
                c.state
            };
            self.states.insert(c.entry_id.clone(), st);
            if st == KeyState::Eligible {
                self.eligible.insert(c.entry_id.clone());
                if pick.is_none() {
                    c.state = st;
                    pick = Some(c);
                }
            }
        }
        if self.selections as usize >= self.eligible.len() + 1 {
            self.cap_hit = true;
            return SelectOutcome::CapReached;
        }
        let Some(pick) = pick else {
            return SelectOutcome::PoolExhausted;
        };
        self.selections += 1;
        SelectOutcome::Picked(pick)
    }

    /// Record the outcome of a dispatched attempt on a selected credential.
    /// A rotating failure turns the in-flight claim into the cooldown/auth
    /// health transition; success and non-rotating errors release it without
    /// a transition.
    pub fn mark(&mut self, cred: &Credential, failure: &TypedFailure) {
        self.last = Some(failure.clone());
        if !failure.kind.rotates() {
            return;
        }
        let state = if failure.kind.is_auth() {
            KeyState::AuthFailed
        } else {
            KeyState::Cooling(failure.deadline.unwrap_or_else(|| self.now()))
        };
        self.states.insert(cred.entry_id.clone(), state);
        if cred.env {
            return;
        }
        let now = self.now();
        let ev = if failure.kind.is_auth() {
            crate::keypool_health::Event::AuthFailure
        } else {
            crate::keypool_health::Event::RotatingFailure {
                deadline: crate::keypool_store::rfc3339(failure.deadline.unwrap_or(now)),
            }
        };
        let dir = crate::keystore::dir(&crate::custom_providers::install_base());
        let _ = crate::keypool_health::cas(&dir, &cred.entry_id, cred.revision, &ev, now);
    }

    /// Successful use releases the claim and marks the entry healthy. Also
    /// records the serving credential for the request's `served` event.
    pub fn mark_success(&mut self, cred: &Credential) {
        self.served = Some(cred.clone());
        self.states.insert(cred.entry_id.clone(), KeyState::Eligible);
        if cred.env {
            return;
        }
        let now = self.now();
        let ev = crate::keypool_health::Event::SuccessfulUse {
            at: crate::keypool_store::rfc3339(now),
        };
        let dir = crate::keystore::dir(&crate::custom_providers::install_base());
        let _ = crate::keypool_health::cas(&dir, &cred.entry_id, cred.revision, &ev, now);
    }

    /// The +1 post-expiry selection and one attempt are still available.
    pub fn can_post_expiry(&self) -> bool {
        (self.selections as usize) < self.eligible.len() + 1 && self.attempts < MAX_ATTEMPTS
    }

    /// Did a selection hit the formula cap mid-request?
    pub fn cap_hit(&self) -> bool {
        self.cap_hit
    }

    pub fn last_failure(&self) -> Option<TypedFailure> {
        self.last.clone()
    }

    /// Rotation terminal decision over the state of every key of every visited
    /// pool: all cooling → deadline wait; all auth-failed → manual park; any
    /// still-eligible key (or nothing visited) → give up with the last error.
    pub fn terminal(&self) -> Terminal {
        if self.states.is_empty() {
            return Terminal::GiveUp;
        }
        let now = self.now();
        let mut earliest: Option<i64> = None;
        for st in self.states.values() {
            match settle(*st, now) {
                KeyState::Eligible => return Terminal::GiveUp,
                KeyState::Cooling(until) => {
                    earliest = Some(earliest.map_or(until, |e: i64| e.min(until)));
                }
                KeyState::AuthFailed => {}
            }
        }
        match earliest {
            Some(dl) => Terminal::Wait(dl),
            None => Terminal::Park,
        }
    }
}

/// A cooling deadline that has passed behaves as eligible again — settled
/// lazily wherever request-scoped state is consulted.
fn settle(st: KeyState, now: i64) -> KeyState {
    match st {
        KeyState::Cooling(until) if until <= now => KeyState::Eligible,
        s => s,
    }
}

// ---------------------------------------------------------------------------
// The `status.json.key_rotations` counter (authoritative; `meta.json` mirrors)
// ---------------------------------------------------------------------------

static COUNT: AtomicU64 = AtomicU64::new(0);
static WORKDIR: Mutex<Option<PathBuf>> = Mutex::new(None);
/// Serializes every counter persist so `key_rotations` is exact under
/// concurrent handoffs and status/meta writes.
static PERSIST: Mutex<()> = Mutex::new(());

/// Seed the counter from an existing run's `status.json` (resume-seeded) and
/// remember where handoffs persist. Called before pool construction.
pub fn init(workdir: &Path) {
    let seeded = std::fs::read_to_string(workdir.join("status.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("key_rotations").and_then(|n| n.as_u64()))
        .unwrap_or(0);
    COUNT.store(seeded, Ordering::SeqCst);
    if let Ok(mut w) = WORKDIR.lock() {
        *w = Some(workdir.to_path_buf());
    }
}

pub fn count() -> u64 {
    COUNT.load(Ordering::SeqCst)
}

/// One successful credential handoff: bump and persist (status.json
/// authoritative, meta.json mirror). Returns the new count.
pub fn record_handoff() -> u64 {
    let _g = PERSIST.lock().unwrap_or_else(|e| e.into_inner());
    let n = COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(w) = WORKDIR.lock() {
        if let Some(dir) = w.as_ref() {
            splice_count(&dir.join("status.json"), n);
            splice_count(&dir.join("meta.json"), n);
        }
    }
    n
}

fn splice_count(path: &Path, n: u64) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(mut v) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    if !v.is_object() {
        return;
    }
    v["key_rotations"] = Value::from(n);
    if let Ok(bytes) = serde_json::to_vec(&v) {
        let _ = crate::state::write_atomic(path, &bytes);
    }
}

/// Write a JSON file whose bytes embed the current `key_rotations` count and
/// the routing summary, serialized with the counter persists (exactness under
/// concurrency — never spliced stale, never wiped).
pub fn write_json_with_snapshot<F: FnOnce(u64, &Value) -> Vec<u8>>(
    path: &Path,
    build: F,
) -> std::io::Result<()> {
    let _g = PERSIST.lock().unwrap_or_else(|e| e.into_inner());
    let n = COUNT.load(Ordering::SeqCst);
    let bytes = build(n, &crate::routing::summary_json());
    crate::state::write_atomic(path, &bytes)
}

/// Run `f` serialized against every persist (counter, stream, summary splices).
pub(crate) fn with_persist<R>(f: impl FnOnce() -> R) -> R {
    let _g = PERSIST.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Extract the typed failure from an anyhow error (pre-attempt errors wrap as
/// non-rotating `preflight`).
pub fn typed(e: &anyhow::Error) -> TypedFailure {
    e.downcast_ref::<TypedFailure>()
        .cloned()
        .unwrap_or_else(|| keyfailure::preflight(&format!("{e:#}")))
}

#[cfg(test)]
pub(crate) mod acceptance;
