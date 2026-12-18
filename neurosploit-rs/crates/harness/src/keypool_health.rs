//! Health sidecar `keypool-health.json`: per-entry state, timestamps, and
//! revision numbers for the key pool. One record per entry id:
//! `{state,cooldownUntil,failures,lastUsedAt,deletedAt,revision}`.
//!
//! Transitions follow the SEC-025a table exactly (revision +1 each, under the
//! pool lock). Asynchronous failures go through [`cas`] on
//! `{entryId, expectedRevision}` — a stale update is discarded and a
//! deleted/missing entry is never resurrected. Operator updates go through
//! [`force`]: applied against the revision read under lock regardless of any
//! in-flight expectation. Deleted entries keep tombstones until
//! `deletedAt + 7 days`. A malformed sidecar or record is quarantined and
//! health resets to healthy defaults. The clock is injected.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::keypool_store::{self, LockGuard};

pub const HEALTH_FILE: &str = "keypool-health.json";
const TOMBSTONE_SECS: i64 = 7 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum HealthState {
    Healthy,
    Cooling,
    AuthFailed,
    Deleted,
}

impl HealthState {
    fn as_str(&self) -> &'static str {
        match self {
            HealthState::Healthy => "healthy",
            HealthState::Cooling => "cooling",
            HealthState::AuthFailed => "auth_failed",
            HealthState::Deleted => "deleted",
        }
    }

    fn parse(s: &str) -> Option<HealthState> {
        match s {
            "healthy" => Some(HealthState::Healthy),
            "cooling" => Some(HealthState::Cooling),
            "auth_failed" => Some(HealthState::AuthFailed),
            "deleted" => Some(HealthState::Deleted),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HealthRecord {
    pub state: HealthState,
    pub cooldown_until: Option<String>,
    pub failures: u64,
    pub last_used_at: Option<String>,
    pub deleted_at: Option<String>,
    pub revision: u64,
    pub extra: Map<String, Value>,
}

/// Every row of the transition table.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Created,
    RotatingFailure { deadline: String },
    AuthFailure,
    SuccessfulUse { at: String },
    CoolingExpiry,
    OperatorCooldown { until: String },
    OperatorMarkHealthy,
    Deleted { at: String },
}

/// Apply one transition-table row. Non-`Created` events need a previous
/// record; `None` means the event does not apply.
pub fn transition(prev: Option<&HealthRecord>, ev: &Event) -> Option<HealthRecord> {
    if !matches!(ev, Event::Created) && prev.is_none() {
        return None;
    }
    let (pstate, pfails, plast, pextra, prev_rev) = match prev {
        Some(p) => (p.state, p.failures, p.last_used_at.clone(), p.extra.clone(), p.revision),
        None => (HealthState::Healthy, 0, None, Map::new(), 0),
    };
    let mut rec = HealthRecord {
        state: pstate,
        cooldown_until: None,
        failures: pfails,
        last_used_at: plast,
        deleted_at: None,
        revision: prev_rev + 1,
        extra: pextra,
    };
    match ev {
        Event::Created => {
            rec.state = HealthState::Healthy;
            rec.failures = 0;
            rec.last_used_at = None;
        }
        Event::RotatingFailure { deadline } => {
            rec.state = HealthState::Cooling;
            rec.cooldown_until = Some(deadline.clone());
            rec.failures = pfails + 1;
        }
        Event::AuthFailure => {
            rec.state = HealthState::AuthFailed;
            rec.failures = pfails + 1;
        }
        Event::SuccessfulUse { at } => {
            rec.state = HealthState::Healthy;
            rec.failures = 0;
            rec.last_used_at = Some(at.clone());
        }
        Event::CoolingExpiry => {
            rec.state = HealthState::Healthy;
        }
        Event::OperatorCooldown { until } => {
            rec.state = HealthState::Cooling;
            rec.cooldown_until = Some(until.clone());
        }
        Event::OperatorMarkHealthy => {
            rec.state = HealthState::Healthy;
            rec.failures = 0;
        }
        Event::Deleted { at } => {
            rec.state = HealthState::Deleted;
            rec.deleted_at = Some(at.clone());
        }
    }
    Some(rec)
}

impl HealthRecord {
    fn parse(v: &Value) -> Option<HealthRecord> {
        let o = v.as_object()?;
        let state = HealthState::parse(o.get("state")?.as_str()?)?;
        let cooldown_until = parse_ts_field(o.get("cooldownUntil")?)?;
        let last_used_at = parse_ts_field(o.get("lastUsedAt")?)?;
        let deleted_at = parse_ts_field(o.get("deletedAt")?)?;
        let failures = o.get("failures")?.as_u64()?;
        let revision = o.get("revision")?.as_u64()?;
        let mut extra = Map::new();
        for (k, val) in o {
            if !matches!(
                k.as_str(),
                "state" | "cooldownUntil" | "failures" | "lastUsedAt" | "deletedAt" | "revision"
            ) {
                extra.insert(k.clone(), val.clone());
            }
        }
        Some(HealthRecord {
            state,
            cooldown_until,
            failures,
            last_used_at,
            deleted_at,
            revision,
            extra,
        })
    }

    fn to_value(&self) -> Value {
        let mut o = self.extra.clone();
        o.insert("state".to_string(), json!(self.state.as_str()));
        o.insert("cooldownUntil".to_string(), opt_ts(&self.cooldown_until));
        o.insert("failures".to_string(), json!(self.failures));
        o.insert("lastUsedAt".to_string(), opt_ts(&self.last_used_at));
        o.insert("deletedAt".to_string(), opt_ts(&self.deleted_at));
        o.insert("revision".to_string(), json!(self.revision));
        Value::Object(o)
    }
}

/// null or a valid RFC3339 UTC timestamp; anything else is malformed.
fn parse_ts_field(v: &Value) -> Option<Option<String>> {
    match v {
        Value::Null => Some(None),
        Value::String(s) => {
            keypool_store::parse_rfc3339(s).map(|_| Some(s.clone()))?;
            Some(Some(s.clone()))
        }
        _ => None,
    }
}

fn opt_ts(v: &Option<String>) -> Value {
    match v {
        Some(s) => json!(s),
        None => Value::Null,
    }
}

pub struct Snapshot {
    pub entries: BTreeMap<String, HealthRecord>,
    pub warnings: Vec<String>,
    pub quarantined: Vec<PathBuf>,
}

fn health_path(dir: &Path) -> PathBuf {
    dir.join(HEALTH_FILE)
}

/// Parse the sidecar bytes. `Ok(map)` for a valid document (or absent state),
/// `Err(None-ish)` for a malformed one — the caller quarantines and resets.
fn parse_sidecar(raw: &[u8]) -> Result<BTreeMap<String, HealthRecord>, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| format!("unparseable: {e}"))?;
    let o = v.as_object().ok_or("sidecar is not an object")?;
    let version = o.get("version").and_then(Value::as_u64).ok_or("version missing")?;
    if version != 2 {
        return Err(format!("unsupported health sidecar version {version}"));
    }
    let mut out = BTreeMap::new();
    if let Some(entries) = o.get("entries") {
        let eo = entries.as_object().ok_or("entries is not an object")?;
        for (id, rec) in eo {
            let rec = HealthRecord::parse(rec).ok_or_else(|| format!("malformed entry {id}"))?;
            out.insert(id.clone(), rec);
        }
    }
    Ok(out)
}

fn write_sidecar(dir: &Path, entries: &BTreeMap<String, HealthRecord>) -> io::Result<()> {
    let mut eo = Map::new();
    for (id, rec) in entries {
        eo.insert(id.clone(), rec.to_value());
    }
    let body = json!({"version": 2, "entries": Value::Object(eo)});
    let bytes = serde_json::to_vec_pretty(&body).map_err(io::Error::other)?;
    crate::state::write_atomic(&health_path(dir), &bytes)
}

/// Load entries, resetting to healthy defaults (with a quarantine + warning)
/// when the sidecar or any record is malformed.
fn load(dir: &Path) -> (BTreeMap<String, HealthRecord>, Vec<String>, Vec<PathBuf>) {
    let raw = match std::fs::read(health_path(dir)) {
        Ok(r) => r,
        Err(_) => return (BTreeMap::new(), Vec::new(), Vec::new()),
    };
    match parse_sidecar(&raw) {
        Ok(m) => (m, Vec::new(), Vec::new()),
        Err(reason) => {
            let mut warnings = vec![format!(
                "WARNING: malformed key pool health sidecar quarantined ({reason}); health resets to healthy"
            )];
            let mut quarantined = Vec::new();
            let q = {
                let mut os = health_path(dir).as_os_str().to_owned();
                os.push(format!(".corrupt-{}", keypool_store::now_ms()));
                PathBuf::from(os)
            };
            if std::fs::copy(health_path(dir), &q).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600));
                }
                let _ = std::fs::remove_file(health_path(dir));
                quarantined.push(q);
            }
            warnings.append(&mut Vec::new());
            (BTreeMap::new(), warnings, quarantined)
        }
    }
}

/// Lazy expiry + tombstone drop on read: an expired cooling record flips to
/// healthy; deleted tombstones vanish at `deletedAt + 7 days`. Persisted only
/// when something changed.
fn settle(dir: &Path, mut entries: BTreeMap<String, HealthRecord>, now: i64) -> BTreeMap<String, HealthRecord> {
    let mut dirty = false;
    let mut expired = Vec::new();
    for (id, rec) in entries.iter_mut() {
        if rec.state == HealthState::Cooling {
            let due = rec
                .cooldown_until
                .as_deref()
                .and_then(keypool_store::parse_rfc3339)
                .unwrap_or(0);
            if now >= due {
                if let Some(next) = transition(Some(rec), &Event::CoolingExpiry) {
                    *rec = next;
                    dirty = true;
                }
            }
        }
        if rec.state == HealthState::Deleted {
            let gone = rec
                .deleted_at
                .as_deref()
                .and_then(keypool_store::parse_rfc3339)
                .map(|t| now >= t + TOMBSTONE_SECS)
                .unwrap_or(true);
            if gone {
                expired.push(id.clone());
            }
        }
    }
    for id in expired {
        entries.remove(&id);
        dirty = true;
    }
    if dirty {
        let _ = write_sidecar(dir, &entries);
    }
    entries
}

/// Read the settled health state under the pool lock.
pub fn read(dir: &Path, now: i64) -> io::Result<Snapshot> {
    let guard = keypool_store::acquire(dir)?;
    let (entries, warnings, quarantined) = load(dir);
    let entries = settle(dir, entries, now);
    drop(guard);
    Ok(Snapshot {
        entries,
        warnings,
        quarantined,
    })
}

/// Asynchronous failure/success recording: applies only when `entry_id` is
/// live and its revision still matches `expected_revision`. A stale CAS and a
/// CAS against a deleted/missing entry are discarded — never resurrects.
pub fn cas(
    dir: &Path,
    entry_id: &str,
    expected_revision: u64,
    ev: &Event,
    now: i64,
) -> io::Result<bool> {
    let guard = keypool_store::acquire(dir)?;
    let (entries, _, _) = load(dir);
    let entries = settle(dir, entries, now);
    let mut entries = entries;
    let live = matches!(
        entries.get(entry_id),
        Some(r) if r.state != HealthState::Deleted && r.revision == expected_revision
    );
    if !live {
        return Ok(false);
    }
    if let Some(next) = transition(entries.get(entry_id), ev) {
        entries.insert(entry_id.to_string(), next);
        write_sidecar(dir, &entries)?;
    }
    drop(guard);
    Ok(true)
}

/// Operator-forced update: applied to a live entry regardless of any in-flight
/// expectation, against the revision read under lock. Deleted/missing entries
/// are never resurrected.
pub fn force(dir: &Path, entry_id: &str, ev: &Event, now: i64) -> io::Result<bool> {
    let guard = keypool_store::acquire(dir)?;
    let (entries, _, _) = load(dir);
    let entries = settle(dir, entries, now);
    let mut entries = entries;
    let live = matches!(entries.get(entry_id), Some(r) if r.state != HealthState::Deleted);
    if !live {
        return Ok(false);
    }
    if let Some(next) = transition(entries.get(entry_id), ev) {
        entries.insert(entry_id.to_string(), next);
        write_sidecar(dir, &entries)?;
    }
    drop(guard);
    Ok(true)
}

/// Record a pool-lock-held transition (entry created/deleted by a mutation).
/// `Ok(None)` when the event does not apply.
pub fn apply_unlocked(
    dir: &Path,
    entry_id: &str,
    ev: &Event,
    _now: i64,
    _guard: &LockGuard,
) -> io::Result<Option<HealthRecord>> {
    let (mut entries, _, _) = load(dir);
    let entries = &mut entries;
    let Some(next) = transition(entries.get(entry_id), ev) else {
        return Ok(None);
    };
    entries.insert(entry_id.to_string(), next.clone());
    write_sidecar(dir, entries)?;
    Ok(Some(next))
}

/// Heal both crash directions under the caller's lock: live pool entries
/// without a record become `Created` (healthy), live records without a pool
/// entry become tombstones. Existing tombstones are untouched.
pub fn sync(
    dir: &Path,
    live_ids: &BTreeSet<String>,
    now: i64,
    _guard: &LockGuard,
) -> io::Result<()> {
    let (mut entries, _, _) = load(dir);
    let entries = &mut entries;
    let mut dirty = false;
    for id in live_ids {
        if !entries.contains_key(id) {
            if let Some(rec) = transition(None, &Event::Created) {
                entries.insert(id.clone(), rec);
                dirty = true;
            }
        }
    }
    let orphaned: Vec<String> = entries
        .iter()
        .filter(|(id, r)| r.state != HealthState::Deleted && !live_ids.contains(*id))
        .map(|(id, _)| id.clone())
        .collect();
    for id in orphaned {
        let at = keypool_store::rfc3339(now);
        if let Some(next) = transition(entries.get(&id), &Event::Deleted { at }) {
            entries.insert(id, next);
            dirty = true;
        }
    }
    if dirty {
        write_sidecar(dir, entries)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var("HOME").unwrap_or_else(|_| std::env::temp_dir().display().to_string());
        let d = PathBuf::from(base)
            .join("sec025a-scratch")
            .join(format!("health-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const T0: i64 = 1_796_800_000;

    #[test]
    fn every_transition_table_row_matches_field_by_field() {
        let base = HealthRecord {
            state: HealthState::Cooling,
            cooldown_until: Some(keypool_store::rfc3339(T0 - 60)),
            failures: 3,
            last_used_at: Some(keypool_store::rfc3339(T0 - 120)),
            deleted_at: None,
            revision: 4,
            extra: Map::new(),
        };
        // entry created (from nothing)
        let r = transition(None, &Event::Created).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at, r.deleted_at, r.revision),
            (HealthState::Healthy, None, 0, None, None, 1)
        );
        // rotating failure
        let r = transition(Some(&base), &Event::RotatingFailure { deadline: "d1".into() }).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::Cooling, Some("d1".into()), 4, Some(keypool_store::rfc3339(T0 - 120).as_str()), None)
        );
        assert_eq!(r.revision, 5);
        // auth failure
        let r = transition(Some(&base), &Event::AuthFailure).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::AuthFailed, None, 4, Some(keypool_store::rfc3339(T0 - 120).as_str()), None)
        );
        // successful use
        let r = transition(Some(&base), &Event::SuccessfulUse { at: "t1".into() }).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::Healthy, None, 0, Some("t1"), None)
        );
        // cooling expiry (lazy, on read)
        let r = transition(Some(&base), &Event::CoolingExpiry).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::Healthy, None, 3, Some(keypool_store::rfc3339(T0 - 120).as_str()), None)
        );
        // operator cooldown
        let r = transition(Some(&base), &Event::OperatorCooldown { until: "t2".into() }).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::Cooling, Some("t2".into()), 3, Some(keypool_store::rfc3339(T0 - 120).as_str()), None)
        );
        // operator mark-healthy
        let r = transition(Some(&base), &Event::OperatorMarkHealthy).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at),
            (HealthState::Healthy, None, 0, Some(keypool_store::rfc3339(T0 - 120).as_str()), None)
        );
        // entry deleted
        let r = transition(Some(&base), &Event::Deleted { at: "t3".into() }).unwrap();
        assert_eq!(
            (r.state, r.cooldown_until, r.failures, r.last_used_at.as_deref(), r.deleted_at.as_deref()),
            (HealthState::Deleted, None, 3, Some(keypool_store::rfc3339(T0 - 120).as_str()), Some("t3"))
        );
        // every row increments the revision
        assert_eq!(r.revision, 5);
    }

    #[test]
    fn a_stale_cas_is_discarded_and_an_operator_update_is_forced_both_orders() {
        let d = scratch("cas");
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-a", &Event::Created, T0, &guard).unwrap();
        drop(guard);

        // operator first, stale CAS second → CAS discarded, operator's state stands
        assert!(force(&d, "entry-a", &Event::OperatorMarkHealthy, T0).unwrap());
        assert!(!cas(&d, "entry-a", 1, &Event::AuthFailure, T0).unwrap());
        let s = read(&d, T0).unwrap();
        assert_eq!(s.entries["entry-a"].revision, 2, "created(1) + forced(2): the stale CAS changed nothing");

        // stale CAS first (discarded), operator second → operator applies
        assert!(!cas(&d, "entry-a", 1, &Event::AuthFailure, T0).unwrap());
        assert!(force(&d, "entry-a", &Event::OperatorCooldown { until: keypool_store::rfc3339(T0 + 900) }, T0).unwrap());
        let s = read(&d, T0).unwrap();
        let rec = &s.entries["entry-a"];
        assert_eq!(rec.state, HealthState::Cooling);
        assert_eq!(rec.revision, 3);
    }

    #[test]
    fn deletion_and_a_stale_update_never_resurrect_an_entry() {
        let d = scratch("delete");
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-b", &Event::Created, T0, &guard).unwrap();
        drop(guard);
        // delete first, stale CAS second
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-b", &Event::Deleted { at: keypool_store::rfc3339(T0) }, T0, &guard).unwrap();
        drop(guard);
        assert!(!cas(&d, "entry-b", 1, &Event::SuccessfulUse { at: "t".into() }, T0).unwrap());
        let s = read(&d, T0).unwrap();
        assert_eq!(s.entries["entry-b"].state, HealthState::Deleted);
        // stale CAS first (discarded), delete second
        assert!(!cas(&d, "entry-b", 99, &Event::AuthFailure, T0).unwrap());
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-b", &Event::Deleted { at: keypool_store::rfc3339(T0 + 10) }, T0 + 10, &guard).unwrap();
        drop(guard);
        let s = read(&d, T0 + 10).unwrap();
        assert_eq!(s.entries["entry-b"].state, HealthState::Deleted);
        assert!(!force(&d, "entry-b", &Event::OperatorMarkHealthy, T0 + 10).unwrap());
    }

    #[test]
    fn tombstones_survive_before_day_seven_and_drop_after_the_injected_clock() {
        let d = scratch("tombstone");
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-c", &Event::Created, T0, &guard).unwrap();
        apply_unlocked(&d, "entry-c", &Event::Deleted { at: keypool_store::rfc3339(T0) }, T0, &guard).unwrap();
        drop(guard);
        let s = read(&d, T0 + 6 * 86_400).unwrap();
        assert_eq!(s.entries["entry-c"].state, HealthState::Deleted, "tombstone visible on day 6");
        let s = read(&d, T0 + 7 * 86_400).unwrap();
        assert!(s.entries.is_empty(), "tombstone dropped at day 7");
    }

    #[test]
    fn a_cooling_record_expires_to_healthy_lazily_on_read() {
        let d = scratch("expiry");
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "entry-d", &Event::Created, T0, &guard).unwrap();
        apply_unlocked(
            &d,
            "entry-d",
            &Event::RotatingFailure { deadline: keypool_store::rfc3339(T0 + 900) },
            T0,
            &guard,
        )
        .unwrap();
        drop(guard);
        let s = read(&d, T0).unwrap();
        assert_eq!(s.entries["entry-d"].state, HealthState::Cooling);
        let s = read(&d, T0 + 900).unwrap();
        let rec = &s.entries["entry-d"];
        assert_eq!(rec.state, HealthState::Healthy, "expired cooling flips to healthy");
        assert_eq!(rec.failures, 1, "failures unchanged by expiry");
        assert_eq!(rec.revision, 3, "expiry is a revision-incrementing transition");
    }

    #[test]
    fn a_malformed_sidecar_is_quarantined_and_health_resets_healthy() {
        let d = scratch("malformed");
        std::fs::write(d.join(HEALTH_FILE), b"[[[not a sidecar").unwrap();
        let s = read(&d, T0).unwrap();
        assert!(s.entries.is_empty());
        assert!(!s.warnings.is_empty(), "malformed sidecar warns");
        assert_eq!(s.quarantined.len(), 1);
        assert!(s.quarantined[0].exists(), "quarantined bytes preserved");
        // bad entry inside a valid document behaves the same
        std::fs::write(
            d.join(HEALTH_FILE),
            b"{\"version\":2,\"entries\":{\"x\":{\"state\":\"what\"}}}",
        )
        .unwrap();
        let s = read(&d, T0).unwrap();
        assert!(s.entries.is_empty(), "health resets healthy");
        assert_eq!(s.quarantined.len(), 1);
    }

    #[test]
    fn sync_heals_missing_records_and_tombstones_orphaned_live_ones() {
        let d = scratch("sync");
        let guard = keypool_store::acquire(&d).unwrap();
        apply_unlocked(&d, "orphan-live", &Event::Created, T0, &guard).unwrap();
        let mut live = BTreeSet::new();
        live.insert("fresh-entry".to_string());
        sync(&d, &live, T0, &guard).unwrap();
        drop(guard);
        let s = read(&d, T0).unwrap();
        assert_eq!(s.entries["fresh-entry"].state, HealthState::Healthy);
        assert_eq!(s.entries["orphan-live"].state, HealthState::Deleted, "orphan tombstoned");
    }
}
