//! Persistent LLM API keys, shared by the CLI and the web console.
//!
//! This is the legacy-facing facade over the versioned key pool in
//! [`crate::keypool`]: `<base>/.neurosploit/keys.json` holds
//! `{"version":2,"providers":{"<provider>":[{"id","key"}]}}`. `load` keeps the
//! scalar view older callers read (first entry per provider); pool-aware
//! consumers use [`pool_entries`]. A key entered in either the CLI or the web
//! console works in both.
//!
//! A custom OpenAI-compatible endpoint also needs its base URL remembered; that
//! lives beside the keys in `base_urls.json` (provider → URL) so the keys file
//! keeps the exact shape the shared reader parses.

use crate::keypool::{self, KeyEntry};
use crate::models::provider_for;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

pub fn dir(base: &Path) -> PathBuf {
    base.join(".neurosploit")
}

fn read_map(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .unwrap_or_default()
}

fn write_map(path: &Path, map: &BTreeMap<String, String>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(map).map_err(io::Error::other)?;
    std::fs::write(path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn keys_path(base: &Path) -> PathBuf {
    dir(base).join("keys.json")
}
pub fn base_urls_path(base: &Path) -> PathBuf {
    dir(base).join("base_urls.json")
}

/// Scalar view of the pools: first entry per provider — the shape older
/// callers read. Pool-aware callers use [`pool_entries`].
pub fn load(base: &Path) -> BTreeMap<String, String> {
    let state = match keypool::read(&dir(base)) {
        Ok(s) => s,
        Err(_) => return BTreeMap::new(),
    };
    state
        .file
        .providers
        .iter()
        .filter_map(|(p, entries)| entries.first().map(|e| (p.clone(), e.key.clone())))
        .collect()
}

/// Every saved entry of a provider's pool, in file order.
pub fn pool_entries(base: &Path, provider: &str) -> Vec<KeyEntry> {
    match keypool::read(&dir(base)) {
        Ok(s) => keypool::pool_entries(&s.file, provider).to_vec(),
        Err(_) => Vec::new(),
    }
}

/// Append one key to a provider's pool (never replaces the pool). A duplicate
/// secret in the same provider is rejected with `AlreadyExists`.
pub fn save_key(base: &Path, provider: &str, key: &str) -> io::Result<()> {
    keypool::add_entry(&dir(base), provider, key, None).map(|_| ())
}

/// Tombstone one pool entry by id.
pub fn remove_entry(base: &Path, provider: &str, id: &str) -> io::Result<bool> {
    keypool::remove_entry(&dir(base), provider, id)
}

/// Clear a provider's pool: every entry tombstoned and secret-bearing
/// sidecars scrubbed before the lock is released.
pub fn clear_provider(base: &Path, provider: &str) -> io::Result<usize> {
    keypool::clear_provider(&dir(base), provider)
}

/// Remember a custom endpoint for a provider (used for `litellm`).
pub fn save_base_url(base: &Path, provider: &str, url: &str) -> io::Result<()> {
    let mut m = read_map(&base_urls_path(base));
    m.insert(provider.to_string(), url.trim().trim_end_matches('/').to_string());
    write_map(&base_urls_path(base), &m)
}

/// Export saved keys (and custom base URLs) into the process environment. A
/// variable that is already set wins, so `export ANTHROPIC_API_KEY=…` still
/// overrides the file. Only single-entry pools are exported — one member of a
/// multi-entry pool never masquerades as an operator env override; those are
/// resolved through the pool. Returns how many variables were set.
pub fn apply_to_env(base: &Path) -> usize {
    let mut n = 0;
    let state = match keypool::read(&dir(base)) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    for (prov, entries) in &state.file.providers {
        if entries.len() != 1 {
            continue;
        }
        let key = &entries[0].key;
        if key.is_empty() {
            continue;
        }
        if let Some(p) = provider_for(prov) {
            if std::env::var(p.env_key).map(|v| v.is_empty()).unwrap_or(true) {
                std::env::set_var(p.env_key, key);
                n += 1;
            }
        }
    }
    for (prov, url) in read_map(&base_urls_path(base)) {
        let var = match prov.as_str() {
            "litellm" => "LITELLM_BASE_URL",
            "ollama" => "OLLAMA_BASE_URL",
            "llamacpp" => "LLAMACPP_BASE_URL",
            _ => continue,
        };
        if std::env::var(var).map(|v| v.is_empty()).unwrap_or(true) {
            std::env::set_var(var, url);
            n += 1;
        }
    }
    n
}

/// Display-only preview (<12 chars all stars, else the bare last 4) — enough
/// to recognise a key, not to use it.
pub fn preview(key: &str) -> String {
    keypool::preview(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns-keystore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn keys_round_trip_in_the_shape_the_web_console_reads() {
        let d = tmp("rt");
        save_key(&d, "openai", " sk-abc ").unwrap();
        save_key(&d, "groq", "gsk_x").unwrap();
        let raw = std::fs::read_to_string(keys_path(&d)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["version"], 2);
        assert_eq!(v["providers"]["openai"][0]["key"], "sk-abc");
        assert_eq!(v["providers"]["groq"][0]["key"], "gsk_x");
        // the scalar view older callers read stays available
        let m = load(&d);
        assert_eq!(m["openai"], "sk-abc");
        assert_eq!(m["groq"], "gsk_x");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_keys_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("perm");
        save_key(&d, "openai", "sk-abc").unwrap();
        let mode = std::fs::metadata(keys_path(&d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_exported_variable_beats_the_file() {
        let d = tmp("env");
        save_key(&d, "moonshot", "from-file").unwrap();
        std::env::set_var("MOONSHOT_API_KEY", "from-env");
        apply_to_env(&d);
        assert_eq!(std::env::var("MOONSHOT_API_KEY").unwrap(), "from-env");
        std::env::remove_var("MOONSHOT_API_KEY");
        apply_to_env(&d);
        assert_eq!(std::env::var("MOONSHOT_API_KEY").unwrap(), "from-file");
        std::env::remove_var("MOONSHOT_API_KEY");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_multi_entry_pool_is_never_exported_as_an_env_override() {
        let d = tmp("multi");
        save_key(&d, "groq", "gsk-from-file-one").unwrap();
        save_key(&d, "groq", "gsk-from-file-two").unwrap();
        std::env::remove_var("GROQ_API_KEY");
        apply_to_env(&d);
        assert!(
            std::env::var("GROQ_API_KEY").is_err(),
            "no pool member is exported; the pool resolves through resolve_key"
        );
        let entries = pool_entries(&d, "groq");
        assert_eq!(entries.len(), 2, "both keys stay reachable through the pool");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn previews_never_reveal_the_middle() {
        assert_eq!(preview("sk-ant-api03-SECRETSECRET-xyz"), "-xyz");
        assert_eq!(preview("short"), "*****");
    }
}
