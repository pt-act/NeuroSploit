//! FEAT-failover-observability acceptance tests (C1–C5, C7): the routing event
//! stream driven end to end through `ModelPool::complete_routed`, in the shared
//! scratch sandbox (`ENV_LOCK` serializes the env-mutating suites).

use super::*;
use crate::keyrotation::acceptance::{
    http_429, http_500, http_mock, paused_clock, pool_with, uniq, HttpResp, Scratch,
};
use crate::keyrotation::{self, Credential, KeyState, RequestScope};
use crate::models::ModelRef;
use crate::pool::{ModelPool, Task};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Every parsed event line of the stream, in emission order.
fn stream(s: &Scratch) -> Vec<Value> {
    let raw = std::fs::read_to_string(s.root.join(STREAM_FILE)).unwrap_or_default();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("truncation stays on line boundaries"))
        .collect()
}

fn count(evs: &[Value], ev: &str) -> usize {
    evs.iter().filter(|e| e["ev"] == ev).count()
}

fn summary(s: &Scratch) -> Value {
    let raw = std::fs::read_to_string(s.root.join("status.json")).unwrap();
    serde_json::from_str::<Value>(&raw).unwrap()["routing"].clone()
}

fn markers(rx: &mut tokio::sync::mpsc::Receiver<String>) -> Vec<String> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn cred(id: &str, key: &str) -> Credential {
    Credential {
        entry_id: id.to_string(),
        key: key.to_string(),
        env: false,
        revision: 0,
        state: KeyState::Eligible,
    }
}

// ---------------------------------------------------------------------------
// C1 — emission completeness per logical request
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c1_every_routed_request_emits_attempts_and_one_terminal() {
    let s = Scratch::new("r-c1a");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![http_500()]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = pool_with(&["litellm:m1"]);
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let (sys, usr) = uniq("r-c1a");
    pool.complete_routed(Task::Exploit, "agent-a", &sys, &usr)
        .await
        .expect_err("a 500 is non-rotating: the request gives up");
    let evs = stream(&s);
    assert_eq!(count(&evs, "attempt"), 1, "exactly one dispatch");
    assert_eq!(count(&evs, "classified"), 1);
    assert_eq!(count(&evs, "served"), 0);
    assert_eq!(count(&evs, "terminal"), 1, "exactly one request-end event");
    let t = evs.iter().find(|e| e["ev"] == "terminal").unwrap();
    assert_eq!(t["code"], "giveup");
    assert_eq!(t["kind"], Value::Null);
    assert_eq!(t["task"], "Exploit");
    assert_eq!(t["label"], "agent-a");
    assert_eq!(t["attempts_used"], 1);
    assert_eq!(t["selections_used"], 1);
    // State-moving events are the only ones that also become markers.
    let ms = markers(&mut rx);
    let routed: Vec<&String> = ms.iter().filter(|m| m.starts_with("routing_json:")).collect();
    assert_eq!(routed.len(), 2, "classified + terminal are markers; attempt is file-only");
}

#[tokio::test]
async fn c1_a_nondispatching_request_still_emits_a_terminal_event() {
    let s = Scratch::new("r-c1b");
    // anthropic is not keyless: no keys means selection exhausts before any
    // provider dispatch — the request still reports its terminal state.
    let pool = pool_with(&["anthropic:claude-x"]);
    let (sys, usr) = uniq("r-c1b");
    pool.complete_routed(Task::Recon, "", &sys, &usr)
        .await
        .expect_err("no keys for anthropic");
    let evs = stream(&s);
    assert_eq!(count(&evs, "attempt"), 0, "nothing was dispatched");
    assert_eq!(count(&evs, "served"), 0);
    assert_eq!(count(&evs, "terminal"), 1);
    let t = evs.iter().find(|e| e["ev"] == "terminal").unwrap();
    assert_eq!(t["code"], "giveup");
    assert_eq!(t["kind"], Value::Null);
    assert_eq!(t["attempts_used"], 0);
    assert_eq!(t["selections_used"], 0);
}

// ---------------------------------------------------------------------------
// C2 — bounded stream (head truncation at a line boundary, explicit loss)
// ---------------------------------------------------------------------------

/// A full-length label makes each line big enough that a few hundred events
/// cross the 256 KiB bound.
fn fat_label() -> String {
    "L".repeat(TEXT_CAP)
}

#[test]
fn c2_stream_head_truncates_at_a_line_boundary_and_flags() {
    let s = Scratch::new("r-c2a");
    let scope = RequestScope::new(keyrotation::system_clock());
    let t = Trace::new("Default", &fat_label());
    let c = cred("e1", "sk-0123456789abcdef0123");
    for i in 0..800 {
        let _ = t.attempt("prov", &format!("m{i}"), Some(&c), &scope);
    }
    let raw = std::fs::read_to_string(s.root.join(STREAM_FILE)).unwrap();
    let evs = stream(&s);
    assert_eq!(
        evs.len(),
        raw.lines().count(),
        "truncation cuts at a line boundary — every surviving line parses"
    );
    assert!(evs.len() < 800, "oldest events were dropped ({})", evs.len());
    assert!(
        raw.len() as u64 <= BOUND_BYTES + 1024,
        "size stays within bound + longest line ({})",
        raw.len()
    );
    assert_ne!(evs.first().unwrap()["model"], "m0", "oldest dropped first");
    assert_eq!(evs.last().unwrap()["model"], "m799", "the newest event is never dropped");
    let sum = summary(&s);
    assert_eq!(sum["truncated"], true, "loss is explicit");
    assert_eq!(sum["events"], 800, "the counter counts appends, not survivors");
}

#[test]
fn c2_truncation_is_sticky_for_the_rest_of_the_run() {
    let s = Scratch::new("r-c2b");
    let scope = RequestScope::new(keyrotation::system_clock());
    let t = Trace::new("Default", &fat_label());
    let c = cred("e1", "sk-0123456789abcdef0123");
    for _ in 0..800 {
        let _ = t.attempt("prov", "m", Some(&c), &scope);
    }
    assert_eq!(summary(&s)["truncated"], true);
    for _ in 0..5 {
        let _ = t.attempt("prov", "m", Some(&c), &scope);
    }
    assert_eq!(summary(&s)["truncated"], true, "sticky after further appends");
    assert_eq!(
        serde_json::from_str::<Value>(&std::fs::read_to_string(s.root.join("status.json")).unwrap())
            .unwrap()["routing"]["truncated"],
        true,
        "status.json mirrors it"
    );
    // A restart re-seeds it: the loss is explicit for the resumed run too.
    crate::routing::init(&s.root);
    assert_eq!(summary_json()["truncated"], true);
}

// ---------------------------------------------------------------------------
// C3 — rotation events mirror the authoritative counter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c3_rotation_events_match_the_authoritative_counter() {
    let s = Scratch::new("r-c3");
    s.install_mock_claude();
    s.write_keys("zai", &[("z1", "k1-BAD"), ("z2", "k2-BAD"), ("z3", "k3-GOOD")]);
    let pool = pool_with(&["zai:glm-5:cli"]);
    let (sys, usr) = uniq("r-c3");
    let (_, text) = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Exploit, "agent-r", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect("the third key succeeds");
    assert_eq!(text, "MOCK-OK");
    let evs = stream(&s);
    let rotations: Vec<&Value> = evs.iter().filter(|e| e["ev"] == "rotation").collect();
    assert_eq!(rotations.len(), 2, "two in-provider credential changes");
    // Exactly one rotation event per counter increment, under the same lock.
    assert_eq!(keyrotation::count(), 2);
    assert_eq!(s.status_rotations(), 2);
    assert_eq!(s.meta_rotations(), 2);
    assert_eq!(summary(&s)["events"], evs.len() as u64);
    // Each event carries from → to entry ids and the failure that caused it.
    assert_eq!(rotations[0]["entry"]["from"], "z1");
    assert_eq!(rotations[0]["entry"]["id"], "z2");
    assert_eq!(rotations[0]["kind"], "auth");
    assert_eq!(rotations[1]["entry"]["from"], "z2");
    assert_eq!(rotations[1]["entry"]["id"], "z3");
    assert_eq!(count(&evs, "served"), 1, "and exactly one served for the success");
}

// ---------------------------------------------------------------------------
// C4 — canary absent from every routing surface
// ---------------------------------------------------------------------------

const KEY_CANARY: &str = "CANARY-POOLKEY-9876543210abcd";
const BODY_CANARY: &str = "CANARY-BODY-XYZ";
const ENV_CANARY: &str = "CANARY-CLIAUTH-XYZ";

#[tokio::test]
async fn c4_canary_absent_from_all_routing_surfaces() {
    let s = Scratch::new("r-c4");
    s.install_mock_claude();
    // (a) saved pool key canary + (b) upstream HTTP error body canary.
    s.write_keys("litellm", &[("k1", KEY_CANARY)]);
    let mock = http_mock(vec![http_429()]); // message carries CANARY-BODY-XYZ
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    // (c) CLI envelope canary: the mock claude fails one key with an
    // authentication_error envelope whose message is CANARY-CLIAUTH-XYZ.
    s.write_keys("zai", &[("z1", "k1-BAD"), ("z2", "k2-GOOD")]);
    let pool = pool_with(&["litellm:m1", "zai:glm-5:cli"]);
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    pool.set_progress(tx);
    let (sys, usr) = uniq("r-c4");
    let (_, text) = tokio::time::timeout(
        Duration::from_secs(60),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect("litellm cools, zai's second key serves");
    assert_eq!(text, "MOCK-OK");
    let evs = stream(&s);
    assert_eq!(count(&evs, "classified"), 2, "both failure paths ran");
    assert_eq!(count(&evs, "rotation"), 1);
    assert_eq!(count(&evs, "served"), 1);
    let raw = std::fs::read_to_string(s.root.join(STREAM_FILE)).unwrap();
    let status = std::fs::read_to_string(s.root.join("status.json")).unwrap();
    let meta = std::fs::read_to_string(s.root.join("meta.json")).unwrap();
    let ms = markers(&mut rx);
    for canary in [KEY_CANARY, BODY_CANARY, ENV_CANARY] {
        assert!(!raw.contains(canary), "routing.jsonl leaks {canary}");
        assert!(!status.contains(canary), "status.json leaks {canary}");
        assert!(!meta.contains(canary), "meta.json leaks {canary}");
        for m in &ms {
            assert!(!m.contains(canary), "marker payload leaks {canary}: {m}");
        }
    }
    // The mask is present where the canary cannot be: last-4 previews only.
    assert!(raw.contains("\"preview\":\"abcd\""), "shipped preview mask: {raw}");
    // The sanitized failure text still classifies both plants as typed events.
    assert_eq!(summary(&s)["served_labeled"], 1);
}

#[test]
fn credential_debug_never_prints_the_key() {
    let c = cred("e-canary", KEY_CANARY);
    let d = format!("{c:?}");
    assert!(!d.contains(KEY_CANARY), "Debug leaked the key: {d}");
    assert!(d.contains("<redacted>"));
}

// ---------------------------------------------------------------------------
// C5 — exact summary under concurrency
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c5_concurrent_events_persist_an_exact_summary() {
    let s = Scratch::new("r-c5");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![http_500()]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = Arc::new(ModelPool::new(vec![ModelRef::parse("litellm:m1")], 4));
    let mut joins = Vec::new();
    for i in 0..4 {
        let p = pool.clone();
        let (sys, usr) = uniq(&format!("r-c5-{i}"));
        joins.push(tokio::spawn(async move {
            let _ = p.complete_routed(Task::Default, "t", &sys, &usr).await;
        }));
    }
    // Handoffs race the events on the same persist lock, as in the SEC-025b
    // counter test (2 threads × 25).
    let threads: Vec<_> = (0..2)
        .map(|_| std::thread::spawn(|| for _ in 0..25 { keyrotation::record_handoff(); }))
        .collect();
    for h in joins {
        h.await.unwrap();
    }
    for t in threads {
        t.join().unwrap();
    }
    let evs = stream(&s);
    assert_eq!(evs.len(), 12, "4 requests × (attempt + classified + terminal)");
    let sum = summary(&s);
    assert_eq!(sum["events"], 12);
    assert_eq!(sum["served"], 0);
    assert_eq!(keyrotation::count(), 50);
    assert_eq!(s.status_rotations(), 50);
    // A status write afterwards embeds both exactly and never regresses.
    let out = s.root.join("status.json");
    for round in 0..2 {
        keyrotation::write_json_with_snapshot(&out, |n, r| {
            format!(r#"{{"state":"running","ts":0,"key_rotations":{n},"routing":{r}}}"#).into_bytes()
        })
        .unwrap();
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(v["key_rotations"], 50, "round {round}");
        assert_eq!(v["routing"]["events"], 12, "round {round}: never regresses");
        assert_eq!(v["routing"]["truncated"], false, "round {round}");
    }
}

// ---------------------------------------------------------------------------
// C7 — attribution: labels, masked credentials, missing labels
// ---------------------------------------------------------------------------

/// Per-label usage derivation (the run detail's attribution rule): labels with
/// stream evidence report exact counts and masked credentials; labels without
/// evidence are unknown, never zero.
fn label_report(evs: &[Value], known: &[&str]) -> BTreeMap<String, Option<(usize, Vec<String>)>> {
    let mut out: BTreeMap<String, Option<(usize, Vec<String>)>> = BTreeMap::new();
    for label in known {
        let rows: Vec<&Value> = evs
            .iter()
            .filter(|e| e["ev"] == "served" && e["label"].as_str().unwrap_or("") == *label)
            .collect();
        let entries: Vec<String> = rows
            .iter()
            .map(|e| {
                format!(
                    "{}:{}",
                    e["entry"]["id"].as_str().unwrap_or(""),
                    e["entry"]["preview"].as_str().unwrap_or("")
                )
            })
            .collect();
        out.insert((*label).to_string(), (!rows.is_empty()).then(|| (rows.len(), entries)));
    }
    out
}

#[tokio::test]
async fn c7_attribution_reports_labels_with_masked_credentials_and_counts_missing() {
    let s = Scratch::new("r-c7");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![
        HttpResp::json(200, r#"{"choices":[{"message":{"content":"A-OK"}}]}"#),
        HttpResp::json(200, r#"{"choices":[{"message":{"content":"B-OK"}}]}"#),
        http_500(),
    ]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let pool = pool_with(&["litellm:m1"]);
    let (s1, u1) = uniq("r-c7-a");
    let (_, t1) = pool.complete_routed(Task::Exploit, "alpha", &s1, &u1).await.unwrap();
    assert_eq!(t1, "A-OK");
    let (s2, u2) = uniq("r-c7-b");
    let (_, t2) = pool.complete_routed(Task::Validate, "", &s2, &u2).await.unwrap();
    assert_eq!(t2, "B-OK");
    let (s3, u3) = uniq("r-c7-c");
    pool.complete_routed(Task::Recon, "ghost", &s3, &u3)
        .await
        .expect_err("the third request fails");
    let evs = stream(&s);
    let served: Vec<&Value> = evs.iter().filter(|e| e["ev"] == "served").collect();
    assert_eq!(served.len(), 2);
    // Every served carries its task + label + masked entry (id + preview).
    assert_eq!(served[0]["task"], "Exploit");
    assert_eq!(served[0]["label"], "alpha");
    assert_eq!(served[0]["entry"]["id"], "k1");
    assert_eq!(served[0]["entry"]["preview"], "1111");
    assert_eq!(served[1]["task"], "Validate");
    assert_eq!(served[1]["label"], "");
    // Denominator honesty: the empty label is counted, not hidden.
    let sum = summary(&s);
    assert_eq!(sum["served"], 2);
    assert_eq!(sum["served_labeled"], 1);
    assert_eq!(sum["label_missing"], 1);
    // Per-label attribution: evidence reports usage; no evidence is unknown.
    let report = label_report(&evs, &["alpha", "", "ghost"]);
    assert_eq!(report["alpha"], Some((1, vec!["k1:1111".to_string()])));
    assert_eq!(report[""], Some((1, vec!["k1:1111".to_string()])));
    assert_eq!(report["ghost"], None, "\"ghost\" has no stream evidence — unknown, never zero");
}

#[tokio::test(start_paused = true)]
async fn terminal_wait_carries_quota_class_and_deadline() {
    let s = Scratch::new("r-c2c");
    s.write_keys("litellm", &[("k1", "sk-KEY1-1111111111111111")]);
    let mock = http_mock(vec![http_429(), http_429(), http_429()]);
    std::env::set_var("LITELLM_BASE_URL", mock.base());
    let mut pool = pool_with(&["litellm:m1"]);
    pool.set_clock(paused_clock());
    let (sys, usr) = uniq("r-c2c");
    tokio::time::timeout(
        Duration::from_secs(3600),
        pool.complete_routed(Task::Default, "t", &sys, &usr),
    )
    .await
    .expect("request completes")
    .expect_err("every key cools, the +1 retry fails too");
    let evs = stream(&s);
    let t = evs.iter().find(|e| e["ev"] == "terminal").unwrap();
    assert_eq!(count(&evs, "terminal"), 1);
    assert_eq!(t["code"], "wait");
    assert_eq!(t["kind"], "quota");
    assert!(t["deadline"].as_i64().is_some(), "the wait carries its deadline");
    assert_eq!(t["provider"], "litellm");
    assert_eq!(summary(&s)["last_terminal"]["kind"], "quota");
}
