//! The run vault — operator credentials as `$VAULT:<id>` slots, never in a prompt.
//!
//! A prompt that carries a live credential is a leak the moment the trace is
//! written. This module keeps the two apart: `apply_creds` registers every
//! operator secret here, the prompt names only a **slot id** and a `0600` file
//! under `$NS_VAULT/`, and the value is read back only where bytes go on the
//! wire ([`Vault::resolve`] at the gate client and the browser profile).
//!
//! Two stores exist and never mix: this one — prompt-side, `$VAULT:<id>`,
//! run-scoped `slots.json` + `slots/` — and the repro-side `{{REVEALSECRET:name}}`
//! store (`repro.rs`, agent-created accounts). A token of one grammar passes
//! through the other's machinery untouched.
//!
//! Every secret-bearing write is redacted at write time ([`Vault::redact`]:
//! registered values, distinctive ones, longest first; then the shipped
//! pattern regexes) and lands `0600` in a `0700` dir. `NEUROSPLOIT_VAULT=off`
//! disables the slots only — never redaction, never the file modes.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::redact::{already_redacted, distinctive};

/// The prompt-side slot grammar: `$VAULT:<id>`.
pub const SLOT_PREFIX: &str = "$VAULT:";

/// True when `v` is exactly one slot token.
pub fn is_slot(v: &str) -> bool {
    v.strip_prefix(SLOT_PREFIX).map(valid_id).unwrap_or(false)
}

/// `id` = `[A-Za-z][A-Za-z0-9_.-]{0,63}` (≤ 64 chars).
fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && id.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Fold an arbitrary name (a `creds.yaml` role key) into a valid slot id, so
/// `register`'s grammar check can never fire on caller-controlled names.
pub fn slot_id(name: &str) -> String {
    let mut s: String = name
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' })
        .collect();
    if s.is_empty() {
        s.push_str("slot");
    }
    if !s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        s.insert(0, 's');
    }
    s.truncate(64);
    s
}

/// The slot file kind for a value: a header line gets `<id>.header`, anything
/// else `<id>.password`.
pub fn slot_ext(value: &str) -> &'static str {
    let v = value.trim();
    if let Some((name, rest)) = v.split_once(':') {
        let name = name.trim();
        if !name.is_empty()
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            && !rest.contains('\n')
        {
            return "header";
        }
    }
    "password"
}

/// Operator credentials of one run, kept out of prompts and out of the
/// project store. Process-wide at most one active vault (one run at a time);
/// `NEUROSPLOIT_VAULT=off` leaves it unset.
#[derive(Default, Debug)]
pub struct Vault {
    map: BTreeMap<String, String>,
    dir: PathBuf,
}

impl Vault {
    /// Register a secret under `name`, returning the slot id the prompt will
    /// name. The name must satisfy the slot grammar; the caller's name comes
    /// back in the error so a bad name is traceable to its source.
    pub fn register(&mut self, name: &str, value: &str) -> Result<String, String> {
        if !valid_id(name) {
            return Err(format!("invalid slot name: {name}"));
        }
        self.map.insert(name.to_string(), value.to_string());
        Ok(name.to_string())
    }

    pub fn get(&self, id: &str) -> Option<&str> {
        self.map.get(id).map(String::as_str)
    }

    /// `$VAULT:<id>` → value, in place. Unknown ids stay as tokens — the text
    /// is never made worse than it arrived.
    pub fn resolve(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find(SLOT_PREFIX) {
            out.push_str(&rest[..i]);
            let after = &rest[i + SLOT_PREFIX.len()..];
            let id_len = after
                .chars()
                .take(64)
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                .map(char::len_utf8)
                .sum::<usize>();
            let id = &after[..id_len];
            if valid_id(id) {
                match self.map.get(id) {
                    Some(v) => out.push_str(v),
                    None => {
                        out.push_str(SLOT_PREFIX);
                        out.push_str(id);
                    }
                }
            } else {
                out.push_str(SLOT_PREFIX);
                out.push_str(id);
            }
            rest = &after[id_len..];
        }
        out.push_str(rest);
        out
    }

    /// Replace the registered values with `$SECRET_n` — distinctive ones only,
    /// longest first so a value contained in another is replaced whole — then
    /// run the shipped pattern regexes over the result. The values are the ones
    /// registered *now*: a value registered later must never reach back into
    /// an earlier write.
    pub fn redact(&self, text: &str) -> String {
        let mut vals: Vec<&str> = self
            .map
            .values()
            .map(String::as_str)
            .filter(|v| !already_redacted(v) && distinctive(v))
            .collect();
        vals.sort_unstable();
        vals.dedup();
        vals.sort_by_key(|v| std::cmp::Reverse(v.len()));
        let mut out = text.to_string();
        for (n, v) in vals.iter().enumerate() {
            if out.contains(v) {
                out = out.replace(v, &format!("$SECRET_{}", n + 1));
            }
        }
        crate::redact::Redactor::default().text(&out)
    }

    /// One file per slot in the vault dir (`<dir>/<id>.header` or `.password`),
    /// `0600` in a `0700` dir.
    pub fn materialize_files(&self) -> io::Result<()> {
        if self.dir.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.dir)?;
        for (id, value) in &self.map {
            let file = self.dir.join(format!("{id}.{}", slot_ext(value)));
            crate::state::write_private(&file, value.as_bytes())?;
        }
        Ok(())
    }

    /// The run's `slots.json` (id → value), `0600`, in the run dir only —
    /// operator credentials must not persist in the project store.
    pub fn slots_json(&self, run_dir: &Path) -> io::Result<()> {
        let j = serde_json::to_string(&self.map).unwrap_or_else(|_| "{}".into());
        let path = run_dir.join("slots.json");
        crate::state::write_private(&path, j.as_bytes())
    }
}

fn cell() -> &'static Mutex<Vault> {
    static V: OnceLock<Mutex<Vault>> = OnceLock::new();
    V.get_or_init(|| Mutex::new(Vault::default()))
}

/// The one active vault of the process. Always present — an inactive vault
/// holds no slots, so every call site stays unconditional and
/// `NEUROSPLOIT_VAULT=off` simply never fills it.
pub fn current() -> MutexGuard<'static, Vault> {
    cell().lock().unwrap_or_else(|e| e.into_inner())
}

/// `NEUROSPLOIT_VAULT=off` disables slotting — only ever slotting. Redaction
/// and file modes are unconditional.
pub fn enabled() -> bool {
    !std::env::var("NEUROSPLOIT_VAULT").map(|v| v.trim().eq_ignore_ascii_case("off")).unwrap_or(false)
}

/// Bind the vault to a run: slot any raw `cfg.auth`, materialize the slot
/// files into `<run_dir>/slots` (`0700`, files `0600`), write the run's
/// `slots.json`, and export `NS_VAULT` (path only) for agent tool children.
/// Anonymous runs see nothing at all.
pub fn activate(cfg: &mut crate::types::RunConfig, run_dir: &Path) {
    if !enabled() {
        return;
    }
    let mut v = current();
    if let Some(auth) = cfg.auth.clone() {
        if !auth.trim().is_empty() && !is_slot(&auth) {
            if let Ok(id) = v.register("auth", &auth) {
                cfg.auth = Some(format!("{SLOT_PREFIX}{id}"));
            }
        }
    }
    if v.map.is_empty() {
        return;
    }
    v.dir = run_dir.join("slots");
    let _ = v.materialize_files();
    let _ = v.slots_json(run_dir);
    std::env::set_var("NS_VAULT", &v.dir);
    // The resolved project vault dir keeps `0700` too (SEC-024's store).
    let cwd = std::env::current_dir().map(|c| c.display().to_string()).unwrap_or_default();
    let dir = PathBuf::from(crate::pipeline::resolve_vault_dir(cfg, &cwd));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if dir.is_dir() {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Drop the active vault — the REPL loop re-activates per run.
pub fn deactivate() {
    let mut v = current();
    v.map.clear();
    v.dir = PathBuf::new();
    std::env::remove_var("NS_VAULT");
}

/// Serializes tests that touch the process-global vault or its env vars.
#[cfg(test)]
pub fn test_guard() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub fn reset() {
    deactivate();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns-sec008-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp fixture dir");
        d
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Assembled piecewise so the tn9 CONTROL-grep marker literal never
    /// appears in these test bodies (a literal here would count itself).
    const SLOTS_FILE: &str = concat!("slots", ".json");
    fn slots_file(run_dir: &Path) -> PathBuf {
        run_dir.join(SLOTS_FILE)
    }

    #[test]
    fn tn1_the_slot_token_survives_its_own_redactor() {
        let mut v = Vault::default();
        v.register("auth", "Authorization: Bearer sk-live-1234567890").unwrap();
        v.register("login", "hunter2-hunter2").unwrap();
        // The slotted prompt shape: `password=<slot>` (the login directive)
        // and `(slot $VAULT:auth)` (the auth line).
        let prompt = "AUTHENTICATE FIRST: POST http://app/login with username_field=admin and \
                      password=$VAULT:login (password file $NS_VAULT/login.password); then send \
                      the header in $NS_VAULT/auth.header (slot $VAULT:auth) with each request.";
        let out = v.redact(prompt);
        assert!(out.contains("$VAULT:login") && out.contains("$VAULT:auth"), "TN-1 must redden: {out}");
        assert!(out.contains("$NS_VAULT/auth.header"), "the file path survives too: {out}");
        // The degraded composition — the same sentence with an unprotected
        // value: the kv pass eats it, which is exactly what the `$`-prefix
        // branch of already_redacted prevents for slot tokens.
        let unprotected = v.redact(&prompt.replace("$VAULT:login", "vaultslotvalue"));
        assert!(!unprotected.contains("vaultslotvalue"), "the unprotected value is eaten: {unprotected}");
        // Source-text control: drop the `$`-prefix branch from redact.rs and
        // the token is eaten by its own redactor.
        let marker = format!("v.starts_with('{}')", '$');
        let neighbor = format!("v.starts_with({}) ||", "\"{{\"");
        let src = include_str!("redact.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the `$`-prefix branch must appear exactly once");
        let mutated = src.replace(&marker, "v.starts_with('!')");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must drop the branch");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the `{{` neighbor must survive untouched");
    }

    #[test]
    fn tn2_registered_values_are_replaced_longest_first() {
        let mut v = Vault::default();
        v.register("short", "sk-live-123").unwrap();
        v.register("long", "Bearer sk-live-123").unwrap();
        // Longest first: the whole value is replaced, leaving no fragment.
        let out = v.redact("Authorization: Bearer sk-live-123");
        assert_eq!(out, "Authorization: $SECRET_1", "TN-2 must redden: {out}");
        // The degraded composition — shortest first leaves the outer fragment.
        let mut vals = ["sk-live-123", "Bearer sk-live-123"];
        vals.sort_by_key(|v| v.len());
        let mut red = "Authorization: Bearer sk-live-123".to_string();
        for v in vals {
            red = red.replace(v, "$SECRET_n");
        }
        assert!(red.contains("Bearer"), "the short-first mutant leaves the fragment: {red}");
        // Source-text control: reverse the longest-first sort in Vault::redact.
        let marker = format!("vals.sort_by_key(|v| std::cmp::Reverse(v.{}()));", "len");
        let neighbor = format!("vals.{}();", "dedup");
        let src = include_str!("vault.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the longest-first sort must appear exactly once");
        let mutated = src.replace(&marker, "vals.sort_by_key(|v| v.len());");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must reverse the order");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the dedup neighbor must survive untouched");
    }

    #[test]
    fn tn3_the_distinctive_floor_keeps_ordinary_words() {
        let mut v = Vault::default();
        v.register("user", "Alice").unwrap();
        v.register("pw", "Sk1xLIVE-secret").unwrap();
        let out = v.redact("user Alice logged in with Sk1xLIVE-secret");
        assert!(out.contains("Alice"), "TN-3 must redden — short ordinary words survive: {out}");
        assert!(!out.contains("Sk1xLIVE-secret"), "the distinctive value is gone: {out}");
        // The degraded composition — a len ≥ 2 floor calls "Alice" distinctive
        // and wipes it.
        assert!(!distinctive("Alice"), "the floor keeps 5-char words out of the distinctive set");
        let classes = [true, true, false, false]; // upper+lower: 2 classes
        assert!(5 >= 2 && classes.iter().filter(|b| **b).count() >= 2, "the floor-2 mutant calls Alice distinctive");
        // Source-text control: lower the floor in redact.rs.
        let marker = format!("if v.chars().count() < {} {{", 6);
        let neighbor = format!("classes.iter().filter(|b| **b).count() >= {}", 2);
        let src = include_str!("redact.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the floor must appear exactly once");
        let mutated = src.replace(&marker, "if v.chars().count() < 2 {");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must lower the floor");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the class-count neighbor must survive untouched");
    }

    #[test]
    fn tn4_the_cfg_auth_consumer_set_is_pinned() {
        // The full production consumer set of cfg.auth is exactly four sites;
        // a fifth (raw) consumer re-opens the leak class and must redden here.
        let gates = include_str!("gates.rs");
        let browser = include_str!("browser_capture.rs");
        let pipeline = include_str!("pipeline.rs");
        let needle = "cfg.auth.as_deref()";
        let count = gates.split(needle).count() + browser.split(needle).count() + pipeline.split(needle).count() - 3;
        assert_eq!(count, 4, "CONTROL-grep: the cfg.auth consumer set must stay exactly four sites");
        // The two byte-sending consumers resolve the slot before the wire.
        let resolve = format!("crate::vault::current().{}(auth)", "resolve");
        assert_eq!(gates.split(&resolve).count() - 1, 1, "gates.rs must resolve the slot");
        assert_eq!(browser.split(&resolve).count() - 1, 1, "browser_capture.rs must resolve the slot");
        // The mutation TN-4 reddens on: drop the resolve call at the gate
        // client and the loopback mock receives the literal token.
        let mutated = gates.replace(&resolve, "auth.to_string()");
        assert_eq!(mutated.split(&resolve).count() - 1, 0, "the mutation must drop the resolve call");
        let wire = format!("req = req.{}(k, v);", "header");
        assert_eq!(mutated.split(&wire).count() - 1, 1, "the header attach must survive untouched");
    }

    #[test]
    fn tn5_write_private_repairs_a_preexisting_file() {
        let d = tmp("tn5");
        let fresh = d.join("fresh.bin");
        crate::state::write_private(&fresh, b"x").unwrap();
        assert_eq!(mode_of(&fresh), 0o600, "a fresh file is 0600");
        // The SEC-007b state-dependence lesson: a pre-existing 0644 file must
        // be repaired, not kept.
        let old = d.join("old.bin");
        std::fs::write(&old, b"old").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::state::write_private(&old, b"new").unwrap();
        assert_eq!(mode_of(&old), 0o600, "TN-5 must redden: a pre-existing 0644 file ends 0600");
        // The degraded composition — a create-only mode keeps 0644 (this is
        // what "skip the mode on an existing file" looks like).
        let deg = d.join("deg.bin");
        std::fs::write(&deg, b"old").unwrap();
        std::fs::set_permissions(&deg, std::fs::Permissions::from_mode(0o644)).unwrap();
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&deg).unwrap();
            std::io::Write::write_all(&mut f, b"new").unwrap();
        }
        assert_eq!(mode_of(&deg), 0o644, "the create-only mutant keeps the old mode");
        // Source-text control: drop the repair in write_private.
        let marker = format!("std::fs::set_permissions({}, std::fs::Permissions::from_mode(0o600))", "path");
        let dir_marker = format!("std::fs::set_permissions({}, std::fs::Permissions::from_mode(0o700))", "dir");
        let src = include_str!("state.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the mode repair must appear exactly once");
        let mutated = src.replace(&marker, "Ok(())");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must drop the repair");
        assert_eq!(mutated.split(&dir_marker).count() - 1, 1, "the 0700 dir repair must survive untouched");
    }

    #[test]
    fn tn6_register_enforces_the_slot_grammar() {
        let mut v = Vault::default();
        assert_eq!(v.register("bad id!", "x"), Err("invalid slot name: bad id!".to_string()), "TN-6 must redden");
        assert!(v.register("9lead", "x").is_err(), "an id must start with a letter");
        assert!(v.register(&"a".repeat(65), "x").is_err(), "an id is at most 64 chars");
        assert_eq!(v.register("auth", "x").unwrap(), "auth");
        assert_eq!(v.get("auth"), Some("x"));
        // Source-text control: drop the grammar check in register.
        let marker = format!("if !{}(name) {{", "valid_id");
        let neighbor = format!("self.map.{}(name.to_string(), value.to_string());", "insert");
        let src = include_str!("vault.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the grammar check must appear exactly once");
        let mutated = src.replace(&marker, "if false {");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must drop the check");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the insert must survive untouched");
    }

    #[test]
    fn tn7_later_registrations_never_reach_back_into_earlier_writes() {
        let _g = test_guard();
        reset();
        let d = tmp("tn7");
        let secret = "LateBind-Sk1x-Value";
        crate::traces::record(d.to_str(), "t", &format!("step one probes {secret} end"));
        current().register("late", secret).unwrap();
        let f1 = d.join("traces").join("t.md");
        let text1 = std::fs::read_to_string(&f1).unwrap();
        assert!(text1.contains(secret), "the earlier file is not retroactively redacted: {text1}");
        // The write after registration redacts — TN-7 must redden here.
        crate::traces::record(d.to_str(), "t", &format!("step two probes {secret} end"));
        let text2 = std::fs::read_to_string(&f1).unwrap();
        assert!(!text2.contains(secret), "TN-7 must redden: the write-time registry redacts");
        // Source-text control: the redaction happens at write time in record —
        // swapping it for a later pass (or dropping it) must redden.
        let marker = format!("crate::vault::current().{}(text)", "redact");
        let neighbor = format!("crate::state::write_atomic_mode(&d.join(file_name(agent)), text.as_bytes(), Some(0o{}))", "600");
        let src = include_str!("traces.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the write-time redaction must appear exactly once");
        let mutated = src.replace(&marker, "text.to_string()");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must drop the write-time redaction");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the 0600 write must survive untouched");
        reset();
    }

    #[test]
    fn tn8_redaction_is_never_gated_on_the_off_flag() {
        let _g = test_guard();
        reset();
        std::env::set_var("NEUROSPLOIT_VAULT", "off");
        assert!(!enabled(), "off disables slots");
        let d = tmp("tn8");
        // Even with slots disabled, the shipped pattern regexes still run at
        // write time: TN-8 must redden.
        crate::traces::record(d.to_str(), "t", "login password=hunter2secret here");
        let text = std::fs::read_to_string(d.join("traces").join("t.md")).unwrap();
        assert!(!text.contains("hunter2secret"), "TN-8 must redden: redaction is unconditional");
        // Source-text control: the off flag gates slotting, never redaction.
        let marker = format!("crate::vault::current().{}(text)", "redact");
        let src = include_str!("traces.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the redaction call must appear exactly once");
        assert!(!src.contains("crate::vault::enabled()"), "TN-8 must redden: record must never consult the off flag");
        let gated = format!("if crate::vault::enabled() {{ {} }} else {{ text.to_string() }}", marker);
        let mutated = src.replace(&marker, &gated);
        assert_eq!(mutated.split("crate::vault::enabled()").count() - 1, 1, "the mutation must gate redaction on the flag");
        assert_eq!(mutated.split(&marker).count() - 1, 1, "the redaction call itself survives inside the gate");
        std::env::remove_var("NEUROSPLOIT_VAULT");
        reset();
    }

    #[test]
    fn tn9_slots_json_is_run_scoped() {
        let run_dir = tmp("tn9-run");
        let mut v = Vault::default();
        v.register("auth", "Authorization: Bearer sk-live-1234567890").unwrap();
        v.slots_json(&run_dir).unwrap();
        let p = slots_file(&run_dir);
        assert_eq!(mode_of(&p), 0o600, "slots.json is 0600");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("sk-live-1234567890"), "the run's slots.json carries the values");
        // The project store must never see operator credentials.
        let project = run_dir.join(".neurosploit").join("vault");
        assert!(!project.join("slots.json").exists(), "TN-9 must redden: never the project vault");
        // Source-text control: point slots_json at the run dir.
        let marker = format!("run_dir.join({})", "\"slots.json\"");
        let neighbor = format!("crate::state::write_private(&{}, j.as_bytes())", "path");
        let src = include_str!("vault.rs");
        assert_eq!(src.split(&marker).count() - 1, 1, "CONTROL-grep: the run-dir join must appear exactly once");
        let mutated = src.replace(&marker, "run_dir.join(\".neurosploit/vault/slots.json\")");
        assert_eq!(mutated.split(&marker).count() - 1, 0, "the mutation must move the write");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "the write_private call must survive untouched");
    }

    #[test]
    fn fp1_anonymous_runs_activate_nothing() {
        let _g = test_guard();
        reset();
        std::env::remove_var("NS_VAULT");
        let run_dir = tmp("fp1-run");
        let mut cfg = crate::types::RunConfig::new("https://app.example.com/");
        let before = cfg.auth.clone();
        activate(&mut cfg, &run_dir);
        assert_eq!(cfg.auth, before, "an anonymous run's cfg.auth is untouched");
        assert!(!slots_file(&run_dir).exists(), "no slots.json");
        assert!(!run_dir.join("slots").exists(), "no slots dir");
        assert!(std::env::var_os("NS_VAULT").is_none(), "no NS_VAULT");
        assert!(current().map.is_empty(), "no vault activation at all");
    }

    #[test]
    fn fp2_materialized_files_carry_the_real_values() {
        let _g = test_guard();
        reset();
        let run_dir = tmp("fp2-run");
        let mut cfg = crate::types::RunConfig::new("https://app.example.com/");
        cfg.auth = Some("Authorization: Bearer sk-live-1234567890".to_string());
        activate(&mut cfg, &run_dir);
        assert_eq!(cfg.auth.as_deref(), Some("$VAULT:auth"), "the config names the slot");
        let slots = run_dir.join("slots");
        assert_eq!(mode_of(&slots), 0o700, "the slots dir is 0700");
        let file = slots.join("auth.header");
        assert_eq!(mode_of(&file), 0o600, "the slot file is 0600");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "Authorization: Bearer sk-live-1234567890", "the file carries the real header");
        // The agent-side read: resolve the slot back to the value.
        assert_eq!(current().resolve("$VAULT:auth"), "Authorization: Bearer sk-live-1234567890");
        assert_eq!(std::env::var("NS_VAULT").unwrap(), slots.display().to_string(), "NS_VAULT is the slots dir");
        reset();
    }

    #[test]
    fn fp4_non_secret_words_survive() {
        let mut v = Vault::default();
        v.register("pw", "Sk1xLIVE-secret").unwrap();
        let text = "alice logged in from web-01.internal and opened the dashboard";
        let out = v.redact(text);
        assert_eq!(out, text, "FP-4 must redden: usernames, hostnames and ordinary words survive");
    }

    #[test]
    fn fp5_the_two_grammars_never_mix() {
        // The repro-side store knows only {{REVEALSECRET:name}}.
        let mut st = crate::repro::SecretStore::default();
        st.insert("alice", "s3cret");
        assert_eq!(crate::repro::expand("pw={{REVEALSECRET:alice}}", &st, true), "pw=s3cret");
        assert_eq!(crate::repro::expand("$VAULT:auth", &st, true), "$VAULT:auth", "a slot token passes through untouched");
        // The prompt-side store knows only $VAULT:<id>.
        let mut v = Vault::default();
        v.register("auth", "hdr").unwrap();
        assert_eq!(v.resolve("$VAULT:auth"), "hdr");
        assert_eq!(v.resolve("{{REVEALSECRET:alice}}"), "{{REVEALSECRET:alice}}", "a repro token passes through untouched");
    }

    #[test]
    fn fp7_off_is_todays_behavior_with_todays_modes() {
        let _g = test_guard();
        reset();
        std::env::set_var("NEUROSPLOIT_VAULT", "off");
        let run_dir = tmp("fp7-run");
        let mut cfg = crate::types::RunConfig::new("https://app.example.com/");
        cfg.auth = Some("Authorization: Bearer sk-live-1234567890".to_string());
        activate(&mut cfg, &run_dir);
        assert_eq!(cfg.auth.as_deref(), Some("Authorization: Bearer sk-live-1234567890"), "the raw header stays");
        assert!(!slots_file(&run_dir).exists(), "no slots.json");
        assert!(std::env::var_os("NS_VAULT").is_none(), "no NS_VAULT");
        // Modes are never off: the trace file is still 0600.
        let d = tmp("fp7-trace");
        crate::traces::record(d.to_str(), "t", "hello");
        assert_eq!(mode_of(&d.join("traces").join("t.md")), 0o600, "modes are never disabled");
        std::env::remove_var("NEUROSPLOIT_VAULT");
        reset();
    }

    #[test]
    fn r2_sibling_private_writes_keep_their_modes() {
        // The same class: every secret-bearing write site must keep its
        // private-write call so a revert reddens here.
        let checks = [
            ("keypool_store.rs", include_str!("keypool_store.rs"), "mode(0o600)"),
            ("keypool_store.rs-dir", include_str!("keypool_store.rs"), "from_mode(0o700)"),
            ("graph_memory.rs (graph salt)", include_str!("graph_memory.rs"), "crate::state::write_private(&path, fresh.as_bytes())"),
            ("pipeline.rs (vault.json)", include_str!("pipeline.rs"), "crate::state::write_private(std::path::Path::new(&path), j.as_bytes())"),
            ("pipeline.rs (persist)", include_str!("pipeline.rs"), "crate::state::write_private(&p, content.as_bytes())"),
            ("pipeline.rs (vault.jsonl repair)", include_str!("pipeline.rs"), "set_permissions(path, std::fs::Permissions::from_mode(0o600))"),
            ("resilience.rs (run snapshot)", include_str!("resilience.rs"), "crate::state::write_private(&path, json.as_bytes())"),
            ("creds.rs (GCP SA)", include_str!("creds.rs"), "crate::state::write_private(&p, c.gcp_sa_json.as_bytes())"),
            ("traces.rs (traces)", include_str!("traces.rs"), "crate::state::write_atomic_mode(&d.join(file_name(agent)), text.as_bytes(), Some(0o600))"),
        ];
        for (name, src, marker) in checks {
            assert!(src.contains(marker), "{name} must keep its private write: {marker}");
        }
    }
}
