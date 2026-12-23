//! SEC-025b acceptance tests: the spec's five acceptance criteria driven end
//! to end through `ModelPool::complete_routed` — mock HTTP providers
//! (LITELLM_BASE_URL) and a mock `claude` CLI (zai credential threading), in an
//! isolated NEUROSPLOIT_BASE scratch tree under the system temp dir.
//!
//! Everything that mutates process env (NEUROSPLOIT_BASE, PATH, base URLs) is
//! serialized by `ENV_LOCK` and restored on drop, so the suite is safe to run
//! alongside the rest of the harness tests.

use crate::keyrotation::{self, Clock};
use crate::models::{self, ChatClient, LoginStatus, ModelRef};
use crate::pool::{ModelPool, Task};
use serde_json::Value;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Fixed unix epoch the injected clocks count from.
const T0: i64 = 1_700_000_000;

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Isolated base dir + env sandbox. Holds `ENV_LOCK` for the test's whole
/// lifetime and restores every touched variable on drop.
pub(crate) struct Scratch {
    _guard: MutexGuard<'static, ()>,
    pub(crate) root: PathBuf,
    saved: Vec<(&'static str, Option<OsString>)>,
}

fn save(saved: &mut Vec<(&'static str, Option<OsString>)>, key: &'static str) {
    saved.push((key, std::env::var_os(key)));
}

impl Scratch {
    pub(crate) fn new(tag: &str) -> Scratch {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "neurosploit-keyrotation-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".neurosploit")).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let mut saved = Vec::new();
        for k in [
            "NEUROSPLOIT_BASE",
            "PATH",
            "LITELLM_BASE_URL",
            "LITELLM_API_KEY",
            "ZAI_API_KEY",
            "ZAI_ANTHROPIC_BASE_URL",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            save(&mut saved, k);
        }
        // A fixed env for the whole test: the saved pool is the only credential
        // source, the mock dir resolves `claude`, no proxies, no canaries.
        for k in [
            "LITELLM_API_KEY",
            "ZAI_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            std::env::remove_var(k);
        }
        std::env::set_var("NEUROSPLOIT_BASE", &root);
        // The mock dir goes first so `claude` is always the mock — but PATH is
        // not replaced: suites running beside this one spawn system tools, and
        // a hidden python3 breaks them while the lock is held.
        let mut path_entries = vec![root.join("bin")];
        path_entries.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        std::env::set_var("PATH", std::env::join_paths(path_entries).unwrap());
        // The completion cache serves earlier runs' answers for repeated
        // prompts; off for the whole test (Drop restores the setting).
        save(&mut saved, "NEUROSPLOIT_CACHE");
        std::env::set_var("NEUROSPLOIT_CACHE", "off");
        // Every test starts the rotation counter from its own status.json.
        std::fs::write(
            root.join("status.json"),
            r#"{"state":"running","ts":0,"key_rotations":0}"#,
        )
        .unwrap();
        std::fs::write(root.join("meta.json"), r#"{"key_rotations":0}"#).unwrap();
        keyrotation::init(&root);
        crate::routing::init(&root);
        Scratch {
            _guard: guard,
            root,
            saved,
        }
    }

    fn keystore(&self) -> PathBuf {
        self.root.join(".neurosploit")
    }

    pub(crate) fn write_keys(&self, provider: &str, entries: &[(&str, &str)]) {
        let arr: Vec<Value> = entries
            .iter()
            .map(|(id, key)| serde_json::json!({"id": id, "key": key}))
            .collect();
        // Merge into the existing file so a second call adds a provider instead
        // of replacing the whole pool.
        let path = self.keystore().join("keys.json");
        let mut v: Value = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({"version": 2, "providers": {}}));
        v["providers"][provider] = Value::Array(arr);
        std::fs::write(&path, v.to_string()).unwrap();
    }

    pub(crate) fn status_rotations(&self) -> u64 {
        let raw = std::fs::read_to_string(self.root.join("status.json")).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        v["key_rotations"].as_u64().unwrap()
    }

    pub(crate) fn meta_rotations(&self) -> u64 {
        let raw = std::fs::read_to_string(self.root.join("meta.json")).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        v["key_rotations"].as_u64().unwrap()
    }

    /// Install the mock `claude` into the (only) PATH dir and return its log.
    pub(crate) fn install_mock_claude(&self) -> PathBuf {
        let log = self.root.join("claude.log");
        let script = self.root.join("bin/claude");
        std::fs::write(&script, MOCK_CLAUDE).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&script).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&script, perm).unwrap();
        std::env::set_var("MOCK_CLAUDE_LOG", &log);
        log
    }

    fn claude_log(&self, log: &PathBuf) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::env::remove_var("MOCK_CLAUDE_LOG");
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

/// The mock claude: consumes stdin (so the parent's prompt write cannot hit a
/// closed pipe), logs `token|api_key|base_url|args`, then emits a stream-json
/// result event. A token containing GOOD succeeds; anything else (including no
/// token at all, as the non-zai subscription path strips credentials) fails
/// with a structured authentication_error whose message is a canary that must
/// never surface.
const MOCK_CLAUDE: &str = r#"#!/bin/bash
while read -r _; do :; done
printf '%s|%s|%s|%s\n' "${ANTHROPIC_AUTH_TOKEN-<unset>}" "${ANTHROPIC_API_KEY-<unset>}" "${ANTHROPIC_BASE_URL-<unset>}" "$*" >> "$MOCK_CLAUDE_LOG"
case "${ANTHROPIC_AUTH_TOKEN-}" in
  *GOOD*) printf '%s\n' '{"type":"result","result":"MOCK-OK","usage":{"input_tokens":1,"output_tokens":1}}' ;;
  *) printf '%s\n' '{"type":"result","result":"","is_error":true,"error":{"type":"authentication_error","message":"CANARY-CLIAUTH-XYZ"}}' ;;
esac
"#;

// ---------------------------------------------------------------------------
// Mock HTTP provider
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    pub(crate) fn json(status: u16, body: &str) -> HttpResp {
        HttpResp {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.to_string(),
        }
    }
}

pub(crate) struct HttpMock {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    _join: tokio::task::JoinHandle<()>,
}

impl HttpMock {
    pub(crate) fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub(crate) fn base(&self) -> String {
        format!("http://{}/v1", self.addr)
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Scripted localhost HTTP server: pops one canned response per request (the
/// last response repeats once the script runs out) and records each request's
/// Authorization / api-key header in arrival order.
pub(crate) fn http_mock(script: Vec<HttpResp>) -> HttpMock {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let queue = Arc::new(Mutex::new(VecDeque::from(script)));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(l).unwrap();
    let join = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 2048];
            let mut body_at = usize::MAX;
            loop {
                let Ok(n) = sock.read(&mut tmp).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if body_at == usize::MAX {
                    if let Some(pos) = find_sub(&buf, b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        body_at = pos + 4 + cl;
                    }
                }
                if buf.len() >= body_at {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).to_lowercase();
            let auth = text
                .lines()
                .find_map(|l| {
                    l.strip_prefix("authorization:")
                        .map(|v| v.trim().to_string())
                        .or_else(|| l.strip_prefix("api-key:").map(|v| v.trim().to_string()))
                })
                .unwrap_or_default();
            seen2.lock().unwrap().push(auth);
            let resp = queue
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(HttpResp::json(500, r#"{"error":{}}"#));
            let mut out = format!(
                "HTTP/1.1 {} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                resp.status,
                resp.body.len()
            );
            for (k, v) in &resp.headers {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            let mut bytes = out.into_bytes();
            bytes.extend_from_slice(resp.body.as_bytes());
            let _ = sock.write_all(&bytes).await;
            let _ = sock.flush().await;
        }
    });
    HttpMock {
        addr,
        seen,
        _join: join,
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Unique prompt per call: the completion cache is process-global and its disk
/// store outlives the test run, so a bare counter would replay identical
/// prompts on the next full-suite run — stale hits skip the whole rotation flow
/// under test. The nanos make every prompt ever sent unique.
pub(crate) fn uniq(tag: &str) -> (String, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (format!("sys-{tag}-{ns}-{n}"), format!("user-{tag}-{ns}-{n}"))
}

pub(crate) fn pool_with(models: &[&str]) -> ModelPool {
    ModelPool::new(models.iter().map(|m| ModelRef::parse(m)).collect(), 1)
}

/// Virtual clock for `#[tokio::test(start_paused)]`: cooldown waits auto-advance.
pub(crate) fn paused_clock() -> Clock {
    let start = tokio::time::Instant::now();
    Arc::new(move || T0 + (tokio::time::Instant::now() - start).as_secs() as i64)
}

pub(crate) fn http_500() -> HttpResp {
    HttpResp::json(500, r#"{"error":{}}"#)
}

pub(crate) fn http_429() -> HttpResp {
    HttpResp::json(
        429,
        r#"{"error":{"code":"rate_limit_exceeded","message":"CANARY-BODY-XYZ"}}"#,
    )
}

// ---------------------------------------------------------------------------
// C1 — provider-attempt budget (≤ 5 HTTP + CLI dispatches) and the
//     credential-selection formula (distinct eligible + 1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c1_attempt_cap_is_five_provider_dispatches() {
    let s = Scratch::new("c1a");
    s.write_keys(
        "litellm",
        &[
            ("k1", "sk-KEY1-1111111111111111"),
            ("k2", "sk-KEY2-2222222222222222"),
            ("k3", "sk-KEY3-3333333333333333"),
            ("k4", "sk-KEY4-4444444444444444"),
            ("k5", "sk-KEY5-5555555555555555"),
        ],
    );
    let mock = http_mock(vec![http_500(); 8]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = pool_with(&[
        "litellm:m1", "litellm:m2", "litellm:m3", "litellm:m4", "litellm:m5", "litellm:m6",
        "litellm:m7",
    ]);
    let (sys, usr) = uniq("c1a");
    let err = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect_err("every candidate fails");
    let msg = format!("{err:#}");
    assert!(msg.contains("HTTP 500"), "exhaustion returns the typed error: {msg}");
    assert_eq!(mock.count(), 5, "at most 5 provider attempts per request");
    // Non-rotating failures never rotate: the same key was reselected, so no
    // credential ever changed — zero handoffs.
    assert_eq!(keyrotation::count(), 0);
}

#[tokio::test]
async fn c1_selection_cap_is_distinct_eligible_plus_one() {
    let s = Scratch::new("c1b");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![http_500(); 8]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = pool_with(&[
        "litellm:m1",
        "litellm:m2",
        "litellm:m3",
        "litellm:m4",
        "litellm:m5",
        "litellm:m6",
    ]);
    let (sys, usr) = uniq("c1b");
    let err = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect_err("every candidate fails");
    assert!(format!("{err:#}").contains("HTTP 500"));
    // One key + one post-expiry selection = 2 selections, 2 dispatches; a
    // reselection of the same still-eligible key consumes a selection.
    assert_eq!(mock.count(), 2, "selections bound dispatches at distinct+1");
    assert_eq!(keyrotation::count(), 0);
}

#[tokio::test]
async fn c1_attempt_budget_spans_http_and_cli_invocations() {
    let s = Scratch::new("c1mix");
    let log = s.install_mock_claude();
    s.write_keys(
        "zai",
        &[
            ("z1", "k1-BAD"),
            ("z2", "k2-BAD"),
            ("z3", "k3-BAD"),
            ("z4", "k4-BAD"),
        ],
    );
    s.write_keys("litellm", &[("l1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![http_500(); 4]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = pool_with(&["zai:glm-5:cli", "litellm:m1", "litellm:m2"]);
    let (sys, usr) = uniq("c1mix");
    let err = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect_err("every candidate fails");
    let msg = format!("{err:#}");
    assert!(msg.contains("HTTP 500"), "exhaustion returns the last typed error: {msg}");
    assert_eq!(s.claude_log(&log).len(), 4, "four CLI invocations");
    assert_eq!(mock.count(), 1, "one HTTP request");
    // 4 CLI + 1 HTTP = exactly the shared budget of 5 provider attempts.
    assert_eq!(s.claude_log(&log).len() + mock.count(), 5);
}

// ---------------------------------------------------------------------------
// C2 — zai CLI key rotation: the second key reaches the provider; concurrent
//     attempts cannot exchange credentials; pool-only zai is discovered
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c2_two_key_zai_cli_rotates_to_the_reachable_key() {
    let s = Scratch::new("c2a");
    let log = s.install_mock_claude();
    s.write_keys("zai", &[("z1", "k1-BAD"), ("z2", "k2-GOOD")]);
    let pool = pool_with(&["zai:glm-5:cli"]);
    let (sys, usr) = uniq("c2a");
    let (m, text) = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect("the second key succeeds");
    assert_eq!(text, "MOCK-OK");
    assert_eq!(m.provider, "zai");
    let lines = s.claude_log(&log);
    assert_eq!(lines.len(), 2, "two CLI invocations, one per credential");
    let f0: Vec<&str> = lines[0].split('|').collect();
    let f1: Vec<&str> = lines[1].split('|').collect();
    assert_eq!(f0[0], "k1-BAD");
    assert_eq!(f1[0], "k2-GOOD");
    assert_eq!(f0[1], "<unset>", "ANTHROPIC_API_KEY is removed on the command");
    assert_eq!(f1[1], "<unset>");
    assert_ne!(f0[2], "<unset>", "zai sets ANTHROPIC_BASE_URL per command");
    assert!(
        std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_none(),
        "the token is never set process-globally"
    );
    // The credential change within one provider's rotation is one handoff.
    assert_eq!(keyrotation::count(), 1);
    assert_eq!(s.status_rotations(), 1);
    assert_eq!(s.meta_rotations(), 1);
}

#[tokio::test]
async fn c2_concurrent_cli_attempts_never_exchange_credentials() {
    let s = Scratch::new("c2b");
    let log = s.install_mock_claude();
    let client = ChatClient::new();
    let (s1, u1) = uniq("c2b1");
    let (s2, u2) = uniq("c2b2");
    let now = keyrotation::system_clock()();
    let a = client.chat_cli("t", "zai", "glm-5", &s1, &u1, "k1-BAD", None, None, now);
    let b = client.chat_cli("t", "zai", "glm-5", &s2, &u2, "k2-GOOD", None, None, now);
    let (ra, rb) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(a, b) })
        .await
        .expect("both invocations complete");
    assert!(ra.is_err(), "the BAD key fails");
    assert_eq!(rb.unwrap(), "MOCK-OK");
    let lines = s.claude_log(&log);
    assert_eq!(lines.len(), 2);
    let mut tokens: Vec<&str> = lines.iter().map(|l| l.split('|').next().unwrap()).collect();
    tokens.sort_unstable();
    assert_eq!(tokens, vec!["k1-BAD", "k2-GOOD"], "each invocation carries its own key");
    for l in &lines {
        assert_eq!(l.split('|').nth(1).unwrap(), "<unset>");
    }
    assert!(std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_none());
}

#[tokio::test]
async fn c2_pool_only_zai_key_is_available_and_logged_in() {
    let s = Scratch::new("c2c");
    s.install_mock_claude();
    s.write_keys("zai", &[("z1", "zzz-GOOD")]);
    let p = models::provider_for("zai").expect("zai provider");
    assert!(models::key_available(&p), "a saved pool entry is a usable zai key");
    let st = models::cli_login_status("zai").await;
    assert_eq!(st, LoginStatus::LoggedIn);
}

// ---------------------------------------------------------------------------
// C3 — classification/reset matrix (keyfailure unit tests) plus the
//     post-expiry retry with no budget left: last error, no wait
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn c3_post_expiry_without_budget_returns_last_error_without_waiting() {
    let s = Scratch::new("c3");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111"), ("k2", "sk-KEY2-2222222222222222")]);
    let mock = http_mock(vec![http_429(); 4]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let mut pool = pool_with(&["litellm:m1"]);
    pool.set_clock(paused_clock());
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let (sys, usr) = uniq("c3");
    let err = tokio::time::timeout(
        Duration::from_secs(3600),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect_err("both keys cool, then the post-expiry attempt fails too");
    let msg = format!("{err:#}");
    assert!(msg.contains("429") && msg.contains("rate_limit_exceeded"), "got: {msg}");
    assert!(!msg.contains("CANARY"), "raw bodies never reach error surfaces: {msg}");
    assert_eq!(mock.count(), 3, "2 rotations + 1 post-expiry attempt");
    let mut waits = 0;
    while let Ok(m) = rx.try_recv() {
        if m.contains("all keys cooling") {
            waits += 1;
        }
    }
    assert_eq!(waits, 1, "the +1 post-expiry retry waits exactly once, then no more");
}

// ---------------------------------------------------------------------------
// C4 — cooldown wait / resume / cancellation, manual park, redaction
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn c4_all_cooling_waits_then_retries_once() {
    let s = Scratch::new("c4a");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111"), ("k2", "sk-KEY2-2222222222222222")]);
    let mock = http_mock(vec![http_429(), http_429(), HttpResp::json(200, r#"{"choices":[{"message":{"content":"RESUMED-OK"}}]}"#)]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let mut pool = pool_with(&["litellm:m1"]);
    pool.set_clock(paused_clock());
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let (sys, usr) = uniq("c4a");
    let (_, text) = tokio::time::timeout(
        Duration::from_secs(3600),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect("the post-expiry retry succeeds");
    assert_eq!(text, "RESUMED-OK");
    assert_eq!(mock.count(), 3, "2 rotations + 1 post-expiry attempt");
    let mut waits = 0;
    while let Ok(m) = rx.try_recv() {
        if m.contains("all keys cooling") {
            waits += 1;
        }
    }
    assert_eq!(waits, 1);
}

#[tokio::test(start_paused = true)]
async fn c4_all_cooling_wait_is_cancellable() {
    let s = Scratch::new("c4c");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111"), ("k2", "sk-KEY2-2222222222222222")]);
    let mock = http_mock(vec![http_429(), http_429(), http_429()]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let mut pool = pool_with(&["litellm:m1"]);
    pool.set_clock(paused_clock());
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let pool = Arc::new(pool);
    let p2 = pool.clone();
    let (sys, usr) = uniq("c4c");
    let h = tokio::spawn(async move { p2.complete_routed(Task::Default, "t", &sys, &usr).await });
    let mut saw_wait = false;
    // Bounded: a run that never reaches the wait must fail, not hang.
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_secs(3600), rx.recv()).await {
        if m.contains("all keys cooling") {
            saw_wait = true;
            break;
        }
    }
    assert!(saw_wait, "the run announces the cooldown wait");
    pool.cancel_handle().store(true, Ordering::SeqCst);
    let res = tokio::time::timeout(Duration::from_secs(3600), h)
        .await
        .expect("request completes")
        .expect("join");
    let err = res.expect_err("cancelling during the wait aborts the request");
    assert!(format!("{err:#}").contains("cancelled"));
    assert_eq!(mock.count(), 2, "no dispatch after cancellation");
}

#[tokio::test]
async fn c4_all_auth_failed_parks_manually() {
    let s = Scratch::new("c4p");
    let log = s.install_mock_claude();
    s.write_keys("zai", &[("z1", "k1-BAD"), ("z2", "k2-BAD")]);
    let pool = Arc::new(pool_with(&["zai:glm-5:cli"]));
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let p2 = pool.clone();
    let (sys, usr) = uniq("c4p");
    let h = tokio::spawn(async move { p2.complete_routed(Task::Default, "t", &sys, &usr).await });
    let mut parked = false;
    for _ in 0..200 {
        if pool.is_paused() {
            parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(parked, "all-auth-failed parks the run for an operator");
    assert_eq!(s.claude_log(&log).len(), 2, "no automatic retry after the manual park");
    let mut pause_notice = false;
    while let Ok(m) = rx.try_recv() {
        if m.contains("PAUSED") {
            pause_notice = true;
        }
    }
    assert!(pause_notice, "the park notice names the operator action");
    pool.cancel_handle().store(true, Ordering::SeqCst);
    let res = tokio::time::timeout(Duration::from_secs(30), h)
        .await
        .expect("request completes")
        .expect("join");
    let err = res.expect_err("a parked run only ends on operator cancel");
    assert!(format!("{err:#}").contains("cancelled"));
}

#[tokio::test]
async fn c4_raw_failure_text_never_reaches_error_surfaces() {
    let s = Scratch::new("c4r");
    let log = s.install_mock_claude();
    s.write_keys("zai", &[("z1", "k1-BAD")]);
    let pool = Arc::new(pool_with(&["zai:glm-5:cli"]));
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let p2 = pool.clone();
    let (sys, usr) = uniq("c4r");
    let h = tokio::spawn(async move { p2.complete_routed(Task::Default, "t", &sys, &usr).await });
    // The lone auth-failed key parks (all-auth-failed → manual park).
    let mut parked = false;
    for _ in 0..200 {
        if pool.is_paused() {
            parked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(parked, "the lone auth-failed key parks");
    // The CLI ran and emitted raw text carrying the canary — now prove the
    // canary was stripped before it could reach any error/event surface.
    assert_eq!(s.claude_log(&log).len(), 1, "the CLI ran and emitted raw text");
    // Operator resumes; the retry can spend nothing and returns the last
    // sanitized typed error instead of re-parking.
    pool.resume_now();
    let res = tokio::time::timeout(Duration::from_secs(30), h)
        .await
        .expect("request completes")
        .expect("join");
    let err = res.expect_err("the only key fails");
    assert!(!format!("{err:#}").contains("CANARY"), "typed error is clean: {err:#}");
    // Every progress line — including the PAUSED notice that embeds the typed
    // auth error — is free of the raw canary.
    let mut surfaced = false;
    while let Ok(m) = rx.try_recv() {
        assert!(!m.contains("CANARY"), "progress feed is clean: {m}");
        if m.contains("authentication") || m.contains("PAUSED") {
            surfaced = true;
        }
    }
    assert!(surfaced, "the typed auth error was surfaced (sanitized)");
}

// ---------------------------------------------------------------------------
// C5 — key_rotations exactness (status.json authoritative, meta.json mirrors)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c5_restart_seeds_the_counter_from_status_json() {
    let s = Scratch::new("c5r");
    std::fs::write(
        s.root.join("status.json"),
        r#"{"state":"running","ts":0,"key_rotations":7}"#,
    )
    .unwrap();
    keyrotation::init(&s.root);
    assert_eq!(keyrotation::count(), 7);
    assert_eq!(keyrotation::record_handoff(), 8);
    assert_eq!(s.status_rotations(), 8);
    assert_eq!(s.meta_rotations(), 8);
}

#[tokio::test]
async fn c5_cancel_keeps_persisted_handoffs() {
    let s = Scratch::new("c5c");
    let log = s.install_mock_claude();
    s.write_keys("zai", &[("z1", "k1-BAD"), ("z2", "k2-BAD")]);
    let pool = Arc::new(pool_with(&["zai:glm-5:cli"]));
    let p2 = pool.clone();
    let (sys, usr) = uniq("c5c");
    let h = tokio::spawn(async move { p2.complete_routed(Task::Default, "t", &sys, &usr).await });
    for _ in 0..200 {
        if pool.is_paused() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pool.cancel_handle().store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(30), h).await;
    assert_eq!(s.claude_log(&log).len(), 2);
    // k1 → k2 inside one provider's rotation: exactly one handoff, persisted.
    assert_eq!(keyrotation::count(), 1);
    assert_eq!(s.status_rotations(), 1);
    assert_eq!(s.meta_rotations(), 1);
}

#[tokio::test]
async fn c5_concurrent_handoffs_persist_an_exact_count() {
    let s = Scratch::new("c5x");
    let mut hs = Vec::new();
    for _ in 0..2 {
        hs.push(std::thread::spawn(|| {
            for _ in 0..50 {
                keyrotation::record_handoff();
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(keyrotation::count(), 100, "no lost updates under concurrency");
    assert_eq!(s.status_rotations(), 100);
    assert_eq!(s.meta_rotations(), 100);
    let out = s.root.join("with-count.json");
    keyrotation::write_json_with_snapshot(&out, |n, _| format!(r#"{{"key_rotations":{n}}}"#).into_bytes())
        .unwrap();
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["key_rotations"].as_u64().unwrap(), 100);
}
