//! Versioned key-pool storage (`keys.json` v2), shared by the CLI and the web
//! console. This is the single reader/writer every consumer goes through —
//! including the web console's `/api/custom-providers` status route.
//!
//! Layout in `<base>/.neurosploit/`:
//! - `keys.json` — `{"version":2,"providers":{"<provider>":[{"id","key","label?"}]}}`,
//!   unknown fields preserved on round trip.
//! - `keys.json.bak` / `keys.json.v1.bak` / `keys.json.tmp-*` / `keys.json.corrupt-*`
//!   — crash-recovery and migration sidecars, scrubbed once a valid v2 main is
//!   established (recover before scrub, never silent loss).
//! - `keypool-health.json` — health sidecar (see [`crate::keypool_health`]).
//! - `.keypool.lock` — the CAS/mutation lock (see [`crate::keypool_store`]).
//!
//! Every read and mutation runs under the lock and normalizes the file first:
//! legacy scalar maps migrate to one-entry pools (all-or-nothing, with
//! `keys.json.v1.bak`), a missing/corrupt main recovers from a validated
//! `.bak`, and anything unrecoverable is quarantined with a warning — never a
//! partial pool.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

pub use crate::keypool_schema::{new_id, preview, KeyEntry, KeyFile, VERSION};
pub use crate::keypool_health::{cas, force, HealthRecord, HealthState};
use crate::keypool_health;
use crate::keypool_store::{self, LockGuard};

pub const KEYS_FILE: &str = "keys.json";

pub struct ReadState {
    pub file: KeyFile,
    pub warnings: Vec<String>,
    pub quarantined: Vec<PathBuf>,
}

fn live_ids(file: &KeyFile) -> BTreeSet<String> {
    file.providers
        .values()
        .flat_map(|entries| entries.iter().map(|e| e.id.clone()))
        .collect()
}

fn read_locked(dir: &Path, now: i64, guard: &LockGuard) -> io::Result<ReadState> {
    let norm = keypool_store::normalize(dir, guard)?;
    keypool_health::sync(dir, &live_ids(&norm.file), now, guard)?;
    Ok(ReadState {
        file: norm.file,
        warnings: norm.warnings,
        quarantined: norm.quarantined,
    })
}

/// Absent state is fresh: nothing there to migrate, recover, or scrub, so
/// nothing is created either.
fn nothing_saved(dir: &Path) -> bool {
    !keypool_store::keys_path(dir).exists()
        && !dir.join(format!("{KEYS_FILE}.bak")).exists()
        && !dir.join(keypool_store::V1_BAK).exists()
}

/// The shared reader. Real clock.
pub fn read(dir: &Path) -> io::Result<ReadState> {
    read_at(dir, keypool_store::now_unix())
}

/// The shared reader with an injected clock (tests, replay).
pub fn read_at(dir: &Path, now: i64) -> io::Result<ReadState> {
    if nothing_saved(dir) {
        return Ok(ReadState {
            file: KeyFile::empty(),
            warnings: Vec::new(),
            quarantined: Vec::new(),
        });
    }
    let guard = keypool_store::acquire(dir)?;
    read_locked(dir, now, &guard)
}

/// Append one entry to a provider's pool under the lock. A duplicate secret in
/// the same provider is rejected (`AlreadyExists`); the pool is never
/// replaced. The new entry starts healthy.
pub fn add_entry(
    dir: &Path,
    provider: &str,
    key: &str,
    label: Option<&str>,
) -> io::Result<KeyEntry> {
    add_entry_at(dir, provider, key, label, keypool_store::now_unix())
}

pub fn add_entry_at(
    dir: &Path,
    provider: &str,
    key: &str,
    label: Option<&str>,
    now: i64,
) -> io::Result<KeyEntry> {
    let key = key.trim();
    if key.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty key"));
    }
    let guard = keypool_store::acquire(dir)?;
    let state = read_locked(dir, now, &guard)?;
    let mut file = state.file;
    let pool = file.providers.entry(provider.to_string()).or_default();
    if pool.iter().any(|e| e.key == key) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "duplicate secret in provider",
        ));
    }
    let entry = KeyEntry {
        id: new_id(),
        key: key.to_string(),
        label: label.map(|s| s.to_string()),
        extra: serde_json::Map::new(),
    };
    pool.push(entry.clone());
    write_file(dir, &file, &guard)?;
    keypool_health::apply_unlocked(dir, &entry.id, &keypool_health::Event::Created, now, &guard)?;
    keypool_health::sync(dir, &live_ids(&file), now, &guard)?;
    Ok(entry)
}

/// Tombstone one entry (by id) and scrub secret-bearing sidecars before
/// releasing the lock, so a backup can never resurrect the deleted secret.
pub fn remove_entry(dir: &Path, provider: &str, id: &str) -> io::Result<bool> {
    remove_entry_at(dir, provider, id, keypool_store::now_unix())
}

pub fn remove_entry_at(dir: &Path, provider: &str, id: &str, now: i64) -> io::Result<bool> {
    let guard = keypool_store::acquire(dir)?;
    let mut state = read_locked(dir, now, &guard)?;
    let mut removed = false;
    if let Some(pool) = state.file.providers.get_mut(provider) {
        if let Some(pos) = pool.iter().position(|e| e.id == id) {
            pool.remove(pos);
            removed = true;
        }
    }
    if !removed {
        return Ok(false);
    }
    write_file(dir, &state.file, &guard)?;
    keypool_health::apply_unlocked(
        dir,
        id,
        &keypool_health::Event::Deleted {
            at: keypool_store::rfc3339(now),
        },
        now,
        &guard,
    )?;
    keypool_health::sync(dir, &live_ids(&state.file), now, &guard)?;
    keypool_store::scrub_obsolete(dir);
    Ok(true)
}

/// Clear a provider: every entry tombstoned, sidecars scrubbed, all under one
/// lock hold. Returns how many entries were removed.
pub fn clear_provider(dir: &Path, provider: &str) -> io::Result<usize> {
    clear_provider_at(dir, provider, keypool_store::now_unix())
}

pub fn clear_provider_at(dir: &Path, provider: &str, now: i64) -> io::Result<usize> {
    let guard = keypool_store::acquire(dir)?;
    let mut state = read_locked(dir, now, &guard)?;
    let ids: Vec<String> = state
        .file
        .providers
        .get(provider)
        .map(|pool| pool.iter().map(|e| e.id.clone()).collect())
        .unwrap_or_default();
    if ids.is_empty() {
        return Ok(0);
    }
    state.file.providers.remove(provider);
    write_file(dir, &state.file, &guard)?;
    for id in &ids {
        keypool_health::apply_unlocked(
            dir,
            id,
            &keypool_health::Event::Deleted {
                at: keypool_store::rfc3339(now),
            },
            now,
            &guard,
        )?;
    }
    keypool_health::sync(dir, &live_ids(&state.file), now, &guard)?;
    keypool_store::scrub_obsolete(dir);
    Ok(ids.len())
}

fn write_file(dir: &Path, file: &KeyFile, _guard: &LockGuard) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(&file.to_value()).map_err(io::Error::other)?;
    keypool_store::write_keys(dir, &bytes)
}

/// Every entry of a provider's pool.
pub fn pool_entries<'a>(file: &'a KeyFile, provider: &str) -> &'a [KeyEntry] {
    file.providers.get(provider).map(|v| v.as_slice()).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::var("HOME").unwrap_or_else(|_| std::env::temp_dir().display().to_string());
        let d = PathBuf::from(base)
            .join("sec025a-scratch")
            .join(format!("keypool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn entries_append_into_pools_and_key_two_is_reachable() {
        let d = scratch("append");
        let e1 = add_entry(&d, "openai", "sk-key-one-long", None).unwrap();
        let e2 = add_entry(&d, "openai", "sk-key-two-long", Some("lab")).unwrap();
        let state = read(&d).unwrap();
        let pool = pool_entries(&state.file, "openai");
        assert_eq!(pool.len(), 2, "the second key appends, the pool is never replaced");
        assert_eq!(pool[0].id, e1.id);
        assert_eq!(pool[1].key, "sk-key-two-long");
        assert_eq!(pool[1].label.as_deref(), Some("lab"));
        assert_ne!(e1.id, e2.id, "ids are opaque and distinct");
    }

    #[test]
    fn a_duplicate_secret_is_rejected_and_changes_nothing() {
        let d = scratch("dup");
        add_entry(&d, "openai", "sk-same-key-long", None).unwrap();
        let err = add_entry(&d, "openai", "sk-same-key-long", None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let state = read(&d).unwrap();
        assert_eq!(pool_entries(&state.file, "openai").len(), 1);
    }

    #[test]
    fn removal_tombstones_and_scrubs_so_backups_cannot_resurrect() {
        let d = scratch("remove");
        let e1 = add_entry(&d, "openai", "sk-key-one-long", None).unwrap();
        add_entry(&d, "openai", "sk-key-two-long", None).unwrap();
        // leave sidecar copies behind (a second write rotates one into .bak)
        add_entry(&d, "openai", "sk-key-three-long", None).unwrap();
        assert!(remove_entry(&d, "openai", &e1.id).unwrap());
        assert!(!remove_entry(&d, "openai", &e1.id).unwrap(), "second removal is a no-op");
        let state = read(&d).unwrap();
        let pool = pool_entries(&state.file, "openai");
        assert_eq!(pool.len(), 2);
        assert!(pool.iter().all(|e| e.id != e1.id));
        let leftovers: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("keys.json."))
            .collect();
        assert!(leftovers.is_empty(), "removal scrubs .bak/.corrupt before release: {leftovers:?}");
        let health = crate::keypool_health::read(&d, keypool_store::now_unix()).unwrap();
        assert_eq!(health.entries[&e1.id].state, HealthState::Deleted, "tombstone recorded");
    }

    #[test]
    fn clearing_a_provider_tombstones_every_entry() {
        let d = scratch("clear");
        add_entry(&d, "groq", "gsk-key-one-long", None).unwrap();
        add_entry(&d, "groq", "gsk-key-two-long", None).unwrap();
        add_entry(&d, "openai", "sk-key-one-long", None).unwrap();
        assert_eq!(clear_provider(&d, "groq").unwrap(), 2);
        assert_eq!(clear_provider(&d, "groq").unwrap(), 0);
        let state = read(&d).unwrap();
        assert!(pool_entries(&state.file, "groq").is_empty());
        assert_eq!(pool_entries(&state.file, "openai").len(), 1);
    }

    #[test]
    fn concurrent_adds_serialize_on_the_lock() {
        let d = scratch("concurrent-add");
        let d2 = d.clone();
        let t = std::thread::spawn(move || add_entry(&d2, "openai", "sk-thread-two-long", None).unwrap());
        add_entry(&d, "openai", "sk-thread-one-long", None).unwrap();
        let e2 = t.join().unwrap();
        let state = read(&d).unwrap();
        let pool = pool_entries(&state.file, "openai");
        assert_eq!(pool.len(), 2);
        assert!(pool.iter().any(|e| e.id == e2.id));
    }

    #[test]
    fn previews_are_display_only() {
        assert_eq!(preview("sk-ant-api03-SECRETSECRET-xyz"), "-xyz");
        assert_eq!(preview("tiny"), "****");
    }
}
