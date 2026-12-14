//! Pure schema for the versioned `keys.json` key pool.
//!
//! `{"version":2,"providers":{"<provider>":[{"id","key","label?","…"}]}}`.
//! Unknown fields (top level, inside providers, inside entries) survive a
//! parse/serialize round trip. Reading is strict only where the contract says
//! so: a non-2 version, duplicate entry ids, or type-invalid structures make
//! the whole file invalid — never a partial pool.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

pub const VERSION: u64 = 2;

/// One saved secret inside a provider's pool.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyEntry {
    pub id: String,
    pub key: String,
    pub label: Option<String>,
    pub extra: Map<String, Value>,
}

/// The whole `keys.json` document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyFile {
    pub providers: BTreeMap<String, Vec<KeyEntry>>,
    pub extra: Map<String, Value>,
}

impl KeyEntry {
    fn parse(v: &Value) -> Result<KeyEntry, String> {
        let o = v.as_object().ok_or("entry is not an object")?;
        let id = o
            .get("id")
            .and_then(Value::as_str)
            .ok_or("entry id is not a string")?;
        let key = o
            .get("key")
            .and_then(Value::as_str)
            .ok_or("entry key is not a string")?;
        let label = match o.get("label") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("entry label is not a string".to_string()),
        };
        let mut extra = Map::new();
        for (k, val) in o {
            if k != "id" && k != "key" && k != "label" {
                extra.insert(k.clone(), val.clone());
            }
        }
        Ok(KeyEntry {
            id: id.to_string(),
            key: key.to_string(),
            label,
            extra,
        })
    }

    fn to_value(&self) -> Value {
        let mut o = self.extra.clone();
        o.insert("id".to_string(), json!(self.id));
        o.insert("key".to_string(), json!(self.key));
        if let Some(l) = &self.label {
            o.insert("label".to_string(), json!(l));
        }
        Value::Object(o)
    }
}

impl KeyFile {
    /// Parse a v2 document. `Err(reason)` means the file is invalid as a
    /// whole — the caller quarantines it, never a partial pool.
    pub fn parse(v: &Value) -> Result<KeyFile, String> {
        let o = v.as_object().ok_or("keys file is not an object")?;
        let version = o
            .get("version")
            .and_then(Value::as_u64)
            .ok_or("version is not a number")?;
        if version != VERSION {
            return Err(format!("unsupported keys file version {version}"));
        }
        let mut providers = BTreeMap::new();
        if let Some(pv) = o.get("providers") {
            let po = pv.as_object().ok_or("providers is not an object")?;
            for (name, arr) in po {
                let list = arr.as_array().ok_or("provider entries is not an array")?;
                let mut entries = Vec::with_capacity(list.len());
                for item in list {
                    entries.push(KeyEntry::parse(item)?);
                }
                providers.insert(name.clone(), entries);
            }
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for entries in providers.values() {
            for e in entries {
                if !seen.insert(e.id.as_str()) {
                    return Err(format!("duplicate entry id {}", e.id));
                }
            }
        }
        let mut extra = Map::new();
        for (k, val) in o {
            if k != "version" && k != "providers" {
                extra.insert(k.clone(), val.clone());
            }
        }
        Ok(KeyFile { providers, extra })
    }

    pub fn to_value(&self) -> Value {
        let mut o = self.extra.clone();
        o.insert("version".to_string(), json!(VERSION));
        let mut providers = Map::new();
        for (name, entries) in &self.providers {
            providers.insert(
                name.clone(),
                Value::Array(entries.iter().map(KeyEntry::to_value).collect()),
            );
        }
        o.insert("providers".to_string(), Value::Object(providers));
        Value::Object(o)
    }

    /// The empty v2 document used for absent state.
    pub fn empty() -> KeyFile {
        KeyFile::default()
    }
}

/// Display-only preview: <12 chars all stars, otherwise the bare last 4.
/// Never enough to use the key, enough to recognise it.
pub fn preview(key: &str) -> String {
    let k = key.trim();
    let n = k.chars().count();
    if n < 12 {
        "*".repeat(n)
    } else {
        k.chars().skip(n - 4).collect()
    }
}

/// Opaque, stable entry id: 32 hex chars, fits `^[A-Za-z0-9_-]{8,64}$`.
pub fn new_id() -> String {
    let mut buf = [0u8; 16];
    if read_urandom(&mut buf).is_err() {
        // Deterministic-enough fallback: hash of time + pid + counter.
        use std::hash::{Hash, Hasher};
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut h = std::collections::hash_map::DefaultHasher::new();
        std::time::SystemTime::now().hash(&mut h);
        std::process::id().hash(&mut h);
        SEQ.fetch_add(1, Ordering::Relaxed).hash(&mut h);
        let v = h.finish().to_le_bytes();
        buf[..8].copy_from_slice(&v);
        buf[8..].copy_from_slice(&v);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_urandom(buf: &mut [u8; 16]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_survive_a_round_trip() {
        let raw = json!({
            "version": 2,
            "note": "operator comment",
            "providers": {
                "openai": [
                    {"id": "abcdefgh", "key": "sk-a", "label": "lab", "future": 7},
                    {"id": "ijklmnop", "key": "sk-b"}
                ]
            },
            "futureTop": {"x": 1}
        });
        let f = KeyFile::parse(&raw).unwrap();
        assert_eq!(f.providers["openai"][0].extra.get("future"), Some(&json!(7)));
        assert_eq!(f.extra.get("note"), Some(&json!("operator comment")));
        let out = f.to_value();
        assert_eq!(out["providers"]["openai"][0]["future"], json!(7));
        assert_eq!(out["providers"]["openai"][1]["future"], Value::Null);
        assert_eq!(out["note"], json!("operator comment"));
        assert_eq!(out["futureTop"]["x"], json!(1));
        assert_eq!(KeyFile::parse(&out).unwrap(), f, "reparsed document is identical");
    }

    #[test]
    fn duplicate_ids_or_wrong_types_make_the_whole_file_invalid() {
        let dup = json!({
            "version": 2,
            "providers": {
                "openai": [{"id": "abcdefgh", "key": "sk-a"}],
                "groq": [{"id": "abcdefgh", "key": "gsk-b"}]
            }
        });
        assert!(KeyFile::parse(&dup).unwrap_err().contains("duplicate entry id"));
        let bad_type = json!({"version": 2, "providers": {"openai": [{"id": 1, "key": "sk"}]}});
        assert!(KeyFile::parse(&bad_type).is_err());
        let bad_version = json!({"version": 3, "providers": {}});
        assert!(KeyFile::parse(&bad_version).unwrap_err().contains("unsupported keys file version 3"));
        let bad_providers = json!({"version": 2, "providers": "nope"});
        assert!(KeyFile::parse(&bad_providers).is_err());
    }

    #[test]
    fn previews_show_stars_or_the_bare_last_four() {
        assert_eq!(preview("sk-ant-api03-SECRETSECRET-xyz"), "-xyz");
        assert_eq!(preview("short"), "*****");
        assert_eq!(preview("0123456789ab"), "89ab");
        assert_eq!(preview("0123456789a"), "***********");
    }

    #[test]
    fn generated_ids_fit_the_entry_id_syntax() {
        let re = regex::Regex::new(r"^[A-Za-z0-9_-]{8,64}$").unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let id = new_id();
            assert!(re.is_match(&id), "id {id} must match the syntax");
            assert!(seen.insert(id), "ids must not collide");
        }
    }
}
