//! Filesystem engine for the `keys.json` key pool: the `.keypool.lock`
//! protocol, private atomic writes, legacy migration, and the
//! recover-before-scrub normalize. Higher layers see only a validated v2
//! [`KeyFile`](crate::keypool_schema::KeyFile).
//!
//! Scrub rule: once a locked session has established a valid v2 main —
//! arrived, recovered, migrated, or just written — every obsolete
//! `keys.json.*` sidecar (`.bak`, `.v1.bak`, `.tmp-*`, `.corrupt-*`) is
//! removed. Recovery always precedes scrubbing, so the crash window after a
//! `.bak` rotation is still recoverable. When no layer is valid the bytes are
//! quarantined with a warning and nothing is scrubbed.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::keypool_schema::{self, KeyEntry, KeyFile};

pub const KEYS_FILE: &str = "keys.json";
pub const V1_BAK: &str = "keys.json.v1.bak";
pub const LOCK_FILE: &str = ".keypool.lock";

const LOCK_STALE_SECS: i64 = 30;

// ---------- time ----------

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// RFC3339 UTC, second precision: `2026-12-14T10:00:00Z`.
pub fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Accepts `…Z`, `…+00:00`, and optional fractional seconds (the web side
/// writes `toISOString()` milliseconds).
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once('T')?;
    let mut dparts = date.split('-');
    let y: i64 = dparts.next()?.parse().ok()?;
    let mo: i64 = dparts.next()?.parse().ok()?;
    let d: i64 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() {
        return None;
    }
    let (time, off) = match rest.find(['Z', 'z', '+']) {
        Some(i) if rest.as_bytes()[i] == b'Z' || rest.as_bytes()[i] == b'z' => (&rest[..i], 0),
        Some(i) => {
            let delta = parse_offset(&rest[i + 1..])?;
            (&rest[..i], delta)
        }
        None => match rest.rfind('-') {
            Some(i) => {
                let delta = parse_offset(&rest[i + 1..])?;
                (&rest[..i], -delta)
            }
            None => (rest, 0),
        },
    };
    let time = time.split_once('.').map(|(t, _)| t).unwrap_or(time);
    let mut tparts = time.split(':');
    let h: i64 = tparts.next()?.parse().ok()?;
    let mi: i64 = tparts.next()?.parse().ok()?;
    let se: i64 = tparts.next()?.parse().ok()?;
    if tparts.next().is_some() {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off)
}

fn parse_offset(s: &str) -> Option<i64> {
    let (h, m) = if let Some((h, m)) = s.split_once(':') {
        (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
    } else if s.len() == 4 {
        (s[..2].parse().ok()?, s[2..].parse().ok()?)
    } else {
        return None;
    };
    Some(h * 3600 + m * 60)
}

/// Howard Hinnant's civil calendar algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------- paths ----------

pub fn keys_path(dir: &Path) -> PathBuf {
    dir.join(KEYS_FILE)
}

fn bak_path(dir: &Path) -> PathBuf {
    dir.join(format!("{KEYS_FILE}.bak"))
}

fn v1_bak_path(dir: &Path) -> PathBuf {
    dir.join(V1_BAK)
}

fn tmp_path(dir: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        "{KEYS_FILE}.tmp-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn quarantine_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(format!(".corrupt-{}", now_ms()));
    PathBuf::from(os)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_mode_600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Tmp with mode 0600 set *before* any secret byte is written, then fsync,
/// then rename over the target. No rotation: used where a `.bak` of the
/// replaced content must not exist (migration, recovery).
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
    ensure_private_dir(dir)?;
    let tmp = tmp_path(dir);
    let result = (|| {
        write_mode_600(&tmp, bytes)?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The rotated write: tmp 0600 → fsync → `keys.json` → `keys.json.bak` →
/// rename-in. At every instant the main path holds the old content, the new
/// content, or nothing (old content one step away in `.bak`).
pub fn write_keys(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_private_dir(dir)?;
    let tmp = tmp_path(dir);
    let result = (|| {
        write_mode_600(&tmp, bytes)?;
        let main = keys_path(dir);
        if main.exists() {
            std::fs::rename(&main, bak_path(dir))?;
        }
        std::fs::rename(&tmp, &main)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Once a valid v2 main is established in this locked session, every obsolete
/// `keys.json.*` sidecar goes. Recovery always runs before this, so the
/// `.bak` crash layer is only consumed, never destroyed unconsulted.
pub fn scrub_obsolete(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("keys.json.") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn quarantine(path: &Path, warnings: &mut Vec<String>, quarantined: &mut Vec<PathBuf>) -> bool {
    if !path.exists() {
        return false;
    }
    let q = quarantine_path_for(path);
    if std::fs::copy(path, &q).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600));
    }
    let _ = std::fs::remove_file(path);
    warnings.push(format!(
        "WARNING: corrupt key pool quarantined → {} (was {})",
        q.display(),
        path.display()
    ));
    quarantined.push(q);
    true
}

// ---------- lock ----------

/// Held for the duration of a keys/health critical section. Release is
/// token-checked on drop: a successor's lock is never unlinked.
pub struct LockGuard {
    path: PathBuf,
    token: String,
}

impl std::fmt::Debug for LockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockGuard").field("path", &self.path).finish_non_exhaustive()
    }
}

impl LockGuard {
    /// Refresh the heartbeat so a slow operation is not taken over.
    pub fn heartbeat(&self) -> io::Result<()> {
        if read_lock(&self.path)?.as_ref().map(|l| l.token.clone()) != Some(self.token.clone())
        {
            return Err(io::Error::other("key pool lock is no longer ours"));
        }
        write_lock_body(&self.path, &self.token)
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        if let Ok(Some(l)) = read_lock(&self.path) {
            if l.token == self.token {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

struct LockFile {
    token: String,
    pid: i64,
    heartbeat: String,
}

fn write_lock_body(path: &Path, token: &str) -> io::Result<()> {
    let body = serde_json::json!({
        "token": token,
        "pid": std::process::id(),
        "heartbeat": rfc3339(now_unix()),
    });
    write_mode_600(path, body.to_string().as_bytes())
}

fn read_lock(path: &Path) -> io::Result<Option<LockFile>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let v: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(None), // malformed: handled by the staleness fallback
    };
    Ok(Some(LockFile {
        token: v.get("token").and_then(Value::as_str).unwrap_or("").to_string(),
        pid: v.get("pid").and_then(Value::as_i64).unwrap_or(-1),
        heartbeat: v.get("heartbeat").and_then(Value::as_str).unwrap_or("").to_string(),
    }))
}

fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let r = unsafe { libc::kill(pid as i32, 0) };
        r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Stale = no heartbeat for 30 s AND the owner pid is dead. A malformed lock
/// falls back to file mtime as its heartbeat; its owner cannot be proven
/// alive, so the dead-pid side is satisfied.
fn lock_stale(path: &Path, now: i64) -> bool {
    let read_lock = read_lock(path);
    match read_lock {
        Ok(Some(l)) => {
            let age = parse_rfc3339(&l.heartbeat).map(|t| now - t).unwrap_or(i64::MAX);
            age >= LOCK_STALE_SECS && !pid_alive(l.pid)
        }
        _ => {
            let age = std::fs::metadata(path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| now - d.as_secs() as i64)
                .unwrap_or(i64::MAX);
            age >= LOCK_STALE_SECS
        }
    }
}

/// Acquire `.keypool.lock` (O_EXCL create, 0600) with the default 10 s budget.
pub fn acquire(dir: &Path) -> io::Result<LockGuard> {
    acquire_with_timeout(dir, Duration::from_secs(10))
}

pub fn acquire_with_timeout(dir: &Path, timeout: Duration) -> io::Result<LockGuard> {
    ensure_private_dir(dir)?;
    let path = dir.join(LOCK_FILE);
    let deadline = SystemTime::now() + timeout;
    loop {
        let created = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
        };
        match created {
            Ok(_) => {
                let token = keypool_schema::new_id();
                write_lock_body(&path, &token)?;
                return Ok(LockGuard {
                    path,
                    token,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if lock_stale(&path, now_unix()) {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if SystemTime::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for .keypool.lock",
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

// ---------- classify / migrate / normalize ----------

pub enum Shape {
    V2(Value),
    Legacy(BTreeMap<String, String>),
    Invalid(String),
}

/// What the bytes on disk look like. A `version` key counts as the v2 marker
/// when it is a number or `providers` is present — so a legacy provider
/// literally named `version` still migrates.
pub fn classify(bytes: &[u8]) -> Shape {
    let v: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => return Shape::Invalid(format!("unparseable: {e}")),
    };
    let Some(obj) = v.as_object() else {
        return Shape::Invalid("keys file is not an object".to_string());
    };
    let is_v2 = obj
        .get("version")
        .map_or(false, |w| w.is_number() || obj.contains_key("providers"));
    if is_v2 {
        return Shape::V2(v);
    }
    if obj.values().all(|x| x.is_string()) {
        let m = obj
            .iter()
            .map(|(k, x)| (k.clone(), x.as_str().unwrap().to_string()))
            .collect();
        return Shape::Legacy(m);
    }
    Shape::Invalid("not a keys file".to_string())
}

/// Legacy flat map → one-entry pools. Stored values migrate verbatim; empty
/// values carry no secret and are skipped. Ids are fresh opaque ids.
pub fn legacy_to_v2(legacy: &BTreeMap<String, String>) -> KeyFile {
    let mut file = KeyFile::empty();
    for (provider, key) in legacy {
        if key.is_empty() {
            continue;
        }
        file.providers.insert(
            provider.clone(),
            vec![KeyEntry {
                id: keypool_schema::new_id(),
                key: key.clone(),
                label: None,
                extra: serde_json::Map::new(),
            }],
        );
    }
    file
}

/// All-or-nothing: legacy bytes go to `keys.json.v1.bak` (0600) first; the
/// v2 write is verified by re-parse before the backup is removed. Any failure
/// leaves `keys.json` byte-identical.
fn migrate(dir: &Path, legacy: &BTreeMap<String, String>) -> io::Result<KeyFile> {
    let main = keys_path(dir);
    let legacy_bytes = std::fs::read(&main)?;
    write_mode_600(&v1_bak_path(dir), &legacy_bytes)?;
    let file = legacy_to_v2(legacy);
    let body = serde_json::to_vec_pretty(&file.to_value()).map_err(io::Error::other)?;
    if write_private(&main, &body).is_err() {
        let _ = std::fs::remove_file(&v1_bak_path(dir));
        return Err(io::Error::other("keys.json v2 migration write failed"));
    }
    let verified = std::fs::read(&main)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| KeyFile::parse(&v).ok());
    match verified {
        Some(f) => {
            let _ = std::fs::remove_file(&v1_bak_path(dir));
            Ok(f)
        }
        None => {
            // Restore the legacy bytes so the file stays byte-identical.
            let _ = write_private(&main, &legacy_bytes);
            let _ = std::fs::remove_file(&v1_bak_path(dir));
            Err(io::Error::other("keys.json v2 migration verification failed"))
        }
    }
}

pub struct Normalized {
    pub file: KeyFile,
    pub warnings: Vec<String>,
    pub quarantined: Vec<PathBuf>,
    pub migrated: bool,
    pub recovered: bool,
}

/// The shared reader core, always under the held lock: inspect main →
/// migrate or recover from a validated `.bak` → verify v2 → only then scrub
/// obsolete copies. No valid layer anywhere: quarantine the bytes, warn, and
/// report no saved keys — never a partial pool, never silent loss.
pub fn normalize(dir: &Path, _guard: &LockGuard) -> io::Result<Normalized> {
    ensure_private_dir(dir)?;
    let mut warnings = Vec::new();
    let mut quarantined = Vec::new();
    let mut migrated = false;
    let mut recovered = false;

    let main = keys_path(dir);
    let bytes = std::fs::read(&main).ok();
    let mut outcome: Option<KeyFile> = None;

    match bytes.as_deref().map(classify) {
        Some(Shape::V2(v)) => {
            if let Ok(f) = KeyFile::parse(&v) {
                outcome = Some(f);
            }
        }
        Some(Shape::Legacy(map)) => {
            let f = migrate(dir, &map)?;
            warnings.push("legacy keys.json migrated to version 2 pools".to_string());
            migrated = true;
            outcome = Some(f);
        }
        _ => {} // missing or invalid: try recovery below
    }

    if outcome.is_none() {
        // Recovery branch — main is missing or invalid. Only a *validated*
        // (parseable v2) `.bak` may be recovered.
        let bak = dir.join(format!("{KEYS_FILE}.bak"));
        let bak_bytes = std::fs::read(&bak).ok();
        let bak_ok = bak_bytes.as_deref().map(classify).map_or(false, |s| {
            matches!(&s, Shape::V2(v) if KeyFile::parse(v).is_ok())
        });
        if bak_ok {
            let raw = bak_bytes.unwrap();
            write_private(&main, &raw)?;
            warnings.push("keys.json recovered from keys.json.bak".to_string());
            recovered = true;
            outcome = Some(KeyFile::parse(
                &serde_json::from_slice::<Value>(&raw).map_err(io::Error::other)?,
            )
            .map_err(|e| io::Error::other(e))?);
        } else {
            let had_bytes = quarantine(&main, &mut warnings, &mut quarantined);
            let had_bak = if bak_ok { false } else { quarantine(&bak, &mut warnings, &mut quarantined) };
            if had_bytes || had_bak {
                return Ok(Normalized {
                    file: KeyFile::empty(),
                    warnings,
                    quarantined,
                    migrated,
                    recovered,
                });
            }
            // Nothing there at all: absent state is fresh.
            return Ok(Normalized {
                file: KeyFile::empty(),
                warnings,
                quarantined,
                migrated,
                recovered,
            });
        }
    }

    scrub_obsolete(dir);
    Ok(Normalized {
        file: outcome.unwrap(),
        warnings,
        quarantined,
        migrated,
        recovered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var("HOME").unwrap_or_else(|_| std::env::temp_dir().display().to_string());
        let d = PathBuf::from(base)
            .join("sec025a-scratch")
            .join(format!("store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn with_lock<F: FnOnce(&LockGuard)>(dir: &Path, f: F) {
        let guard = acquire(dir).unwrap();
        f(&guard);
    }

    #[test]
    fn rfc3339_round_trips_and_accepts_javascript_timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_796_800_000), "2026-12-09T07:06:40Z");
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-09T07:06:40.123Z"), Some(1_796_800_000));
        assert_eq!(parse_rfc3339("2026-12-09T07:06:40+00:00"), Some(1_796_800_000));
        assert_eq!(parse_rfc3339("2026-12-09T08:06:40+01:00"), Some(1_796_800_000));
        assert_eq!(parse_rfc3339("garbage"), None);
    }

    #[test]
    fn a_lock_steal_is_refused_while_the_owner_is_alive() {
        let d = scratch("steal");
        let held = acquire(&d).unwrap();
        let err = acquire_with_timeout(&d, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "a live holder's lock is never stolen");
        drop(held);
        assert!(acquire_with_timeout(&d, Duration::from_millis(300)).is_ok(), "released lock is free");
    }

    #[test]
    fn stale_takeover_needs_both_an_old_heartbeat_and_a_dead_pid() {
        let d = scratch("stale");
        let path = d.join(LOCK_FILE);
        // Old heartbeat, dead pid (a reaped child): taken over.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id() as i64;
        child.wait().unwrap();
        let body = serde_json::json!({
            "token": "not-ours",
            "pid": dead_pid,
            "heartbeat": rfc3339(now_unix() - 3600),
        });
        write_mode_600(&path, body.to_string().as_bytes()).unwrap();
        assert!(acquire_with_timeout(&d, Duration::from_millis(500)).is_ok(), "dead owner + old heartbeat is stale");

        // Fresh heartbeat + dead pid is not stale.
        let _ = std::fs::remove_file(&path);
        let body = serde_json::json!({
            "token": "not-ours",
            "pid": dead_pid,
            "heartbeat": rfc3339(now_unix()),
        });
        write_mode_600(&path, body.to_string().as_bytes()).unwrap();
        let err = acquire_with_timeout(&d, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "a fresh heartbeat keeps the lock");

        // Old heartbeat + alive pid is not stale.
        let _ = std::fs::remove_file(&path);
        let body = serde_json::json!({
            "token": "not-ours",
            "pid": std::process::id(),
            "heartbeat": rfc3339(now_unix() - 3600),
        });
        write_mode_600(&path, body.to_string().as_bytes()).unwrap();
        let err = acquire_with_timeout(&d, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "a live pid keeps the lock");
    }

    #[test]
    fn release_without_the_token_never_unlinks_a_successors_lock() {
        let d = scratch("token");
        let path = d.join(LOCK_FILE);
        let ours = acquire_with_timeout(&d, Duration::from_millis(300)).unwrap();
        // Somebody else's lock replaces ours while we hold the guard.
        let body = serde_json::json!({
            "token": "successor",
            "pid": std::process::id(),
            "heartbeat": rfc3339(now_unix()),
        });
        write_mode_600(&path, body.to_string().as_bytes()).unwrap();
        drop(ours);
        assert!(path.exists(), "the successor's lock must survive our release");
    }

    #[test]
    fn a_failed_migration_leaves_the_legacy_file_byte_identical() {
        let d = scratch("migrate-fail");
        let legacy = b"{\"openai\":\"sk-legacy\",\"myllm\":\"tk-legacy\"}";
        std::fs::write(d.join(KEYS_FILE), legacy).unwrap();
        // Step 1 of migration (the v1.bak copy) fails: the backup path is a directory.
        std::fs::create_dir(d.join(V1_BAK)).unwrap();
        let err = with_lock_result(&d);
        assert!(err.is_err(), "migration must fail");
        assert_eq!(std::fs::read(d.join(KEYS_FILE)).unwrap(), legacy.as_slice(), "legacy bytes untouched");
    }

    fn with_lock_result(dir: &Path) -> io::Result<()> {
        let guard = acquire(dir)?;
        match std::fs::read(&keys_path(dir)).ok().map(|b| classify(&b)) {
            Some(Shape::Legacy(map)) => migrate(dir, &map).map(|_| ()),
            _ => Ok(()),
        }
    }

    #[test]
    fn concurrent_first_reads_produce_exactly_one_v2_migration() {
        let d = scratch("concurrent");
        std::fs::write(
            d.join(KEYS_FILE),
            b"{\"openai\":\"sk-legacy\",\"groq\":\"gsk-legacy\",\"extra\":\"e-1\"}",
        )
        .unwrap();
        let dir_t = d.clone();
        let t = std::thread::spawn(move || {
            let guard = acquire(&dir_t).unwrap();
            normalize(&dir_t, &guard).unwrap()
        });
        let a = {
            let guard = acquire(&d).unwrap();
            normalize(&d, &guard).unwrap()
        };
        let b = t.join().unwrap();
        assert!(a.migrated ^ b.migrated, "exactly one read performs the migration");
        let raw: Value = serde_json::from_slice(&std::fs::read(d.join(KEYS_FILE)).unwrap()).unwrap();
        assert_eq!(raw["version"], 2);
        assert_eq!(raw["providers"]["openai"][0]["key"], "sk-legacy");
        assert_eq!(raw["providers"]["groq"][0]["key"], "gsk-legacy");
        assert_eq!(
            a.file.providers.values().map(|e| e.len()).sum::<usize>(),
            3,
            "both readers see the same three pooled entries"
        );
        assert_eq!(a.file, b.file);
        assert!(
            std::fs::read_dir(&d).unwrap().flatten().all(|e| e.file_name() != V1_BAK),
            "no migration backup survives a verified write"
        );
    }

    #[test]
    fn the_recovered_main_is_v2_or_the_bytes_are_quarantined_never_lost() {
        let d = scratch("recover");
        let body = serde_json::to_vec_pretty(
            &legacy_to_v2(&{
                let mut m = BTreeMap::new();
                m.insert("openai".to_string(), "sk-from-bak".to_string());
                m
            })
            .to_value(),
        )
        .unwrap();
        // Crash window after the .bak rotation: main gone, .bak holds the old state.
        std::fs::write(d.join(format!("{KEYS_FILE}.bak")), &body).unwrap();
        std::fs::write(d.join(format!("{KEYS_FILE}.tmp-9-9")), b"{\"canary\":\"c9\"}").unwrap();
        std::fs::write(d.join(format!("{KEYS_FILE}.corrupt-1")), b"{\"canary\":\"c9\"}").unwrap();
        let guard = acquire(&d).unwrap();
        let out = normalize(&d, &guard).unwrap();
        drop(guard);
        assert!(out.recovered, "main recovered from the validated .bak");
        assert_eq!(out.file.providers["openai"][0].key, "sk-from-bak");
        let left: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, vec![KEYS_FILE.to_string()], "recovery sweep leaves only the main");
    }

    #[test]
    fn nothing_valid_anywhere_quarantines_bytes_with_a_warning() {
        let d = scratch("quarantine");
        std::fs::write(d.join(KEYS_FILE), b"{torn-main-secret").unwrap();
        std::fs::write(d.join(format!("{KEYS_FILE}.bak")), b"{torn-bak-secret").unwrap();
        let guard = acquire(&d).unwrap();
        let out = normalize(&d, &guard).unwrap();
        drop(guard);
        assert!(out.file.providers.is_empty(), "no saved keys");
        assert_eq!(out.quarantined.len(), 2, "both layers quarantined");
        assert!(!out.warnings.is_empty(), "quarantine warns");
        let bytes: Vec<u8> = out.quarantined.iter().flat_map(|q| std::fs::read(q).unwrap()).collect();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("torn-main-secret"), "no silent loss: main bytes preserved");
        assert!(text.contains("torn-bak-secret"), "no silent loss: bak bytes preserved");
    }

    #[test]
    fn absent_state_is_fresh_and_creates_nothing() {
        let d = scratch("fresh");
        let guard = acquire(&d).unwrap();
        let out = normalize(&d, &guard).unwrap();
        drop(guard);
        assert!(out.file.providers.is_empty());
        assert!(out.warnings.is_empty());
        let left: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != LOCK_FILE)
            .collect();
        assert!(left.is_empty(), "nothing is created for absent state");
    }
}
