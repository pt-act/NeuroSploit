//! Provider-failover routing event stream (FEAT-failover-observability F1–F2).
//!
//! Append-only JSONL at `<workdir>/routing.jsonl`, one closed-vocabulary event
//! per line. The schema has **no `key` field**: entries are built from
//! `Credential.entry_id` + the shipped `keypool_schema::preview` mask only, the
//! text fields pass `keyfailure::redact` and are length-capped, and appends
//! serialize under `keyrotation::PERSIST` so the stream, `key_rotations` and
//! the `routing` summary spliced into `status.json`/`meta.json` stay exact
//! under concurrency. Requests outside `complete_routed` carry no [`Trace`]
//! and emit nothing — unknown, never zero.

use crate::keyfailure::{self, FailKind, TypedFailure};
use crate::keyrotation::{Credential, RequestScope, Terminal};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// The stream file inside the run dir.
pub const STREAM_FILE: &str = "routing.jsonl";
/// Size bound: past this the head truncates at a line boundary, oldest first.
const BOUND_BYTES: u64 = 256 * 1024;
/// The only text fields (`reason`, and `label` per pin) — redacted, then capped.
const TEXT_CAP: usize = 256;

static EVENTS: AtomicU64 = AtomicU64::new(0);
static SERVED: AtomicU64 = AtomicU64::new(0);
static SERVED_LABELED: AtomicU64 = AtomicU64::new(0);
static LABEL_MISSING: AtomicU64 = AtomicU64::new(0);
static TRUNCATED: AtomicBool = AtomicBool::new(false);
static LAST_TERMINAL: Mutex<Option<Value>> = Mutex::new(None);
static WORKDIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Redaction + cap applied to the two free-text fields before serialization.
fn safe_text(s: &str) -> String {
    keyfailure::redact(s).chars().take(TEXT_CAP).collect()
}

/// The `routing` summary object that joins `status.json`/`meta.json` (F2).
pub fn summary_json() -> Value {
    let last_terminal = LAST_TERMINAL
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or(Value::Null);
    json!({
        "events": EVENTS.load(Ordering::SeqCst),
        "truncated": TRUNCATED.load(Ordering::SeqCst),
        "served": SERVED.load(Ordering::SeqCst),
        "served_labeled": SERVED_LABELED.load(Ordering::SeqCst),
        "label_missing": LABEL_MISSING.load(Ordering::SeqCst),
        "last_terminal": last_terminal,
    })
}

/// Seed the summary from an existing run's `status.json` (resume-seeded) and
/// remember where the stream appends. Called beside `keyrotation::init`; the
/// stream is append-only and never truncated by a restart.
pub fn init(workdir: &Path) {
    let root = std::fs::read_to_string(workdir.join("status.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let r = root.as_ref().and_then(|v| v.get("routing"));
    let at = |k: &str| r.and_then(|r| r.get(k)).and_then(|n| n.as_u64()).unwrap_or(0);
    EVENTS.store(at("events"), Ordering::SeqCst);
    SERVED.store(at("served"), Ordering::SeqCst);
    SERVED_LABELED.store(at("served_labeled"), Ordering::SeqCst);
    LABEL_MISSING.store(at("label_missing"), Ordering::SeqCst);
    TRUNCATED.store(
        r.and_then(|r| r.get("truncated")).and_then(|b| b.as_bool()).unwrap_or(false),
        Ordering::SeqCst,
    );
    if let Ok(mut g) = LAST_TERMINAL.lock() {
        *g = r.and_then(|r| r.get("last_terminal")).filter(|v| !v.is_null()).cloned();
    }
    if let Ok(mut w) = WORKDIR.lock() {
        *w = Some(workdir.to_path_buf());
    }
}

/// The terminal state a request reached: the event vocabulary's
/// `wait`/`park`/`giveup` code, its typed class, and where it happened.
pub struct End {
    pub code: &'static str,
    pub kind: Option<&'static str>,
    pub deadline: Option<i64>,
    pub provider: String,
    pub model: Option<String>,
    pub reason: Option<String>,
}

impl End {
    /// Every key cooling: wait for the earliest cooldown deadline.
    pub fn wait(deadline: i64, scope: &RequestScope) -> End {
        End {
            code: "wait",
            kind: Some("quota"),
            deadline: Some(deadline),
            ..End::at(scope)
        }
    }

    /// Every rotating credential needs an operator (auth failures).
    pub fn park(scope: &RequestScope) -> End {
        End { code: "park", kind: Some("auth"), ..End::at(scope) }
    }

    /// Give up: `kind` is the class that drove it (quota | auth | null).
    pub fn giveup(kind: Option<&'static str>, scope: &RequestScope) -> End {
        End { code: "giveup", kind, ..End::at(scope) }
    }

    /// A cancelled request still reports the terminal it had reached.
    pub fn cancelled(scope: &RequestScope) -> End {
        let mut e = match scope.terminal() {
            Terminal::Wait(dl) => End::wait(dl, scope),
            Terminal::Park => End::park(scope),
            Terminal::GiveUp => End::giveup(class_of(scope.last_failure().as_ref()), scope),
        };
        e.reason = Some("cancelled".to_string());
        e
    }

    fn at(scope: &RequestScope) -> End {
        let (provider, model) = match scope.last_call() {
            Some((p, m)) => (p, m),
            None => (String::new(), None),
        };
        End {
            code: "giveup",
            kind: None,
            deadline: None,
            provider,
            model,
            reason: None,
        }
    }
}

/// Terminal class of a failure: the reduced `quota | auth | null` vocabulary.
pub fn class_of(f: Option<&TypedFailure>) -> Option<&'static str> {
    match f.map(|f| f.kind) {
        Some(FailKind::AuthFailed) => Some("auth"),
        Some(FailKind::Cooling) | Some(FailKind::CoolingQuota) => Some("quota"),
        _ => None,
    }
}

fn fail_token(kind: FailKind) -> &'static str {
    match kind {
        FailKind::AuthFailed => "auth",
        FailKind::Cooling => "cooling",
        FailKind::CoolingQuota => "quota",
        FailKind::NonRotating => "other",
    }
}

/// Entry object from a credential: the opaque id and the shipped display mask —
/// never `credential.key`. No credential (keyless/cache) serializes as null.
fn entry_json(c: Option<&Credential>, from: Option<&str>) -> Value {
    let Some(c) = c else { return Value::Null };
    let mut m = Map::new();
    m.insert("id".into(), json!(c.entry_id));
    m.insert("preview".into(), json!(crate::keypool_schema::preview(&c.key)));
    m.insert("env".into(), json!(c.env));
    if let Some(f) = from {
        m.insert("from".into(), json!(f));
    }
    Value::Object(m)
}

/// Per-request routing context: the task class and the (redacted) label every
/// event of one `complete_routed` request carries.
pub struct Trace {
    task: &'static str,
    label: String,
}

impl Trace {
    pub fn new(task: &'static str, label: &str) -> Trace {
        Trace { task, label: safe_text(label) }
    }

    fn frame(&self, ev: &'static str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("v".into(), json!(1));
        m.insert("ts".into(), json!(crate::keypool_store::now_unix()));
        m.insert("task".into(), json!(self.task));
        m.insert("label".into(), json!(self.label));
        m.insert("ev".into(), json!(ev));
        m
    }

    fn finish(&self, m: Map<String, Value>, scope: &RequestScope, marker: bool) -> Option<String> {
        let mut m = m;
        m.insert("attempts_used".into(), json!(scope.attempts_used()));
        m.insert("selections_used".into(), json!(scope.selections_used()));
        record(&Value::Object(m), marker)
    }

    /// One dispatched provider attempt (file-only: bounded console noise).
    pub fn attempt(
        &self,
        provider: &str,
        model: &str,
        entry: Option<&Credential>,
        scope: &RequestScope,
    ) -> Option<String> {
        let mut m = self.frame("attempt");
        m.insert("provider".into(), json!(provider));
        m.insert("model".into(), json!(model));
        m.insert("entry".into(), entry_json(entry, None));
        m.insert("kind".into(), Value::Null);
        m.insert("code".into(), Value::Null);
        m.insert("deadline".into(), Value::Null);
        m.insert("reason".into(), Value::Null);
        self.finish(m, scope, false)
    }

    /// A typed failure classification (marker).
    pub fn classified(
        &self,
        provider: &str,
        model: &str,
        entry: Option<&Credential>,
        f: &TypedFailure,
        scope: &RequestScope,
    ) -> Option<String> {
        let mut m = self.frame("classified");
        m.insert("provider".into(), json!(provider));
        m.insert("model".into(), json!(model));
        m.insert("entry".into(), entry_json(entry, None));
        m.insert("kind".into(), json!(fail_token(f.kind)));
        m.insert("code".into(), json!(f.code));
        m.insert("deadline".into(), f.deadline.map(Value::from).unwrap_or(Value::Null));
        m.insert("reason".into(), json!(safe_text(&f.message)));
        self.finish(m, scope, true)
    }

    /// One in-provider credential change: `entry` is the engaged (to)
    /// credential, `entry.from` the one it replaced, `kind`/`code` the
    /// failure that caused it (marker).
    pub fn rotation(
        &self,
        provider: &str,
        model: &str,
        to: &Credential,
        from_id: &str,
        scope: &RequestScope,
    ) -> Option<String> {
        let mut m = self.frame("rotation");
        m.insert("provider".into(), json!(provider));
        m.insert("model".into(), json!(model));
        m.insert("entry".into(), entry_json(Some(to), Some(from_id)));
        let f = scope.last_failure();
        let (kind, code, deadline, reason) = match f.as_ref() {
            Some(f) => (
                Value::String(fail_token(f.kind).to_string()),
                json!(f.code),
                f.deadline.map(Value::from).unwrap_or(Value::Null),
                json!(safe_text(&f.message)),
            ),
            None => (Value::Null, Value::Null, Value::Null, Value::Null),
        };
        m.insert("kind".into(), kind);
        m.insert("code".into(), code);
        m.insert("deadline".into(), deadline);
        m.insert("reason".into(), reason);
        self.finish(m, scope, true)
    }

    /// The request succeeded (file-only): task + label + masked entry.
    pub fn served(
        &self,
        provider: &str,
        model: &str,
        entry: Option<&Credential>,
        scope: &RequestScope,
    ) -> Option<String> {
        let mut m = self.frame("served");
        m.insert("provider".into(), json!(provider));
        m.insert("model".into(), json!(model));
        m.insert("entry".into(), entry_json(entry, None));
        m.insert("kind".into(), Value::Null);
        m.insert("code".into(), Value::Null);
        m.insert("deadline".into(), Value::Null);
        m.insert("reason".into(), Value::Null);
        self.finish(m, scope, false)
    }

    /// The terminal state the request reached (marker): `wait`/`park`/`giveup`
    /// with the `quota | auth | null` class.
    pub fn terminal(&self, e: &End, scope: &RequestScope) -> Option<String> {
        let mut m = self.frame("terminal");
        m.insert("provider".into(), json!(e.provider));
        m.insert("model".into(), e.model.as_ref().map(|m| json!(m)).unwrap_or(Value::Null));
        m.insert("entry".into(), Value::Null);
        m.insert("kind".into(), e.kind.map(|k| json!(k)).unwrap_or(Value::Null));
        m.insert("code".into(), json!(e.code));
        m.insert("deadline".into(), e.deadline.map(Value::from).unwrap_or(Value::Null));
        let reason = e
            .reason
            .clone()
            .or_else(|| scope.last_failure().map(|f| safe_text(&f.message)));
        m.insert("reason".into(), reason.map(|r| json!(r)).unwrap_or(Value::Null));
        self.finish(m, scope, true)
    }
}

/// Append one event: summary counters, the bounded JSONL line, and the
/// `routing` summary spliced into `status.json`/`meta.json` — all under the
/// `keyrotation::PERSIST` hold. Returns the `routing_json:` marker line for
/// state-moving events (F3); `attempt`/`served` are file-only.
fn record(v: &Value, marker: bool) -> Option<String> {
    crate::keyrotation::with_persist(|| {
        bump(v);
        if let Some(dir) = WORKDIR.lock().ok().and_then(|w| w.clone()) {
            let path = dir.join(STREAM_FILE);
            append(&path, v);
            splice_summary(&dir.join("status.json"));
            splice_summary(&dir.join("meta.json"));
        }
    });
    marker.then(|| format!("routing_json: {v}"))
}

fn bump(v: &Value) {
    EVENTS.fetch_add(1, Ordering::SeqCst);
    match v["ev"].as_str() {
        Some("served") => {
            SERVED.fetch_add(1, Ordering::SeqCst);
            if v["label"].as_str().unwrap_or("").is_empty() {
                LABEL_MISSING.fetch_add(1, Ordering::SeqCst);
            } else {
                SERVED_LABELED.fetch_add(1, Ordering::SeqCst);
            }
        }
        Some("terminal") => {
            let e = json!({"kind": v["kind"].clone(), "ts": v["ts"].clone()});
            if let Ok(mut g) = LAST_TERMINAL.lock() {
                *g = Some(e);
            }
        }
        _ => {}
    }
}

fn append(path: &Path, v: &Value) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(format!("{v}\n").as_bytes());
    }
    let over = std::fs::metadata(path).map(|m| m.len() > BOUND_BYTES).unwrap_or(false);
    if over {
        truncate_head(path);
        // Sticky: the loss is explicit for the rest of the run (and resumable).
        TRUNCATED.store(true, Ordering::SeqCst);
    }
}

/// Drop oldest whole lines until the remainder fits the bound — a line
/// boundary always, the newest line never. File size stays within
/// bound + longest line.
fn truncate_head(path: &Path) {
    let Ok(bytes) = std::fs::read(path) else { return };
    let total = bytes.len();
    let mut starts = vec![0usize];
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            starts.push(i + 1);
        }
    }
    // The trailing segment after the last newline is not a line to keep.
    let candidates = &starts[..starts.len().saturating_sub(1)];
    let mut cut = candidates.iter().find(|&&s| (total - s) as u64 <= BOUND_BYTES).copied();
    if cut.is_none() {
        // The newest line alone overflows the bound: keep it anyway.
        cut = starts.len().checked_sub(2).map(|i| starts[i]);
    }
    let Some(cut) = cut else { return };
    if cut == 0 || cut >= total {
        return;
    }
    let _ = crate::state::write_atomic(path, &bytes[cut..]);
}

/// Splice the current `routing` summary into one JSON file — the same
/// discipline as the `key_rotations` mirror: never rewritten stale, never
/// wiped.
fn splice_summary(path: &Path) {
    let Ok(raw) = std::fs::read_to_string(path) else { return };
    let Ok(mut v) = serde_json::from_str::<Value>(&raw) else { return };
    if !v.is_object() {
        return;
    }
    v["routing"] = summary_json();
    if let Ok(bytes) = serde_json::to_vec(&v) {
        let _ = crate::state::write_atomic(path, &bytes);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod acceptance;
