use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn denied_cli_run_exits_nonzero_persists_honest_status_and_claims_no_completion() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "ns-sec004b-e2e-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("agents_md")).unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_neurosploit"))
        .current_dir(&root)
        .env("NEUROSPLOIT_BASE", &root)
        .env("NEUROSPLOIT_NO_FETCH", "1")
        .env("NEUROSPLOIT_NO_GATES", "1")
        .env("NEUROSPLOIT_NO_REACTIVE", "1")
        .env("HOME", &home)
        .args(["run", "http://", "--offline"])
        .output()
        .expect("failed to spawn neurosploit binary");

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "denied CLI run exited zero:\n{combined}");
    assert!(combined.contains("RUN REFUSED"), "refusal message missing:\n{combined}");
    assert!(combined.contains("DENY_TARGET_OUTSIDE_GRANT"), "denial code missing:\n{combined}");
    assert!(!combined.contains("✓ COMPLETE"), "denied CLI run claimed completion:\n{combined}");

    let runs = root.join("runs");
    let run_dirs: Vec<_> = std::fs::read_dir(&runs)
        .unwrap_or_else(|e| panic!("runs dir {} missing: {e}\n{combined}", runs.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(run_dirs.len(), 1, "expected one run dir, got {run_dirs:?}\n{combined}");
    let workdir = &run_dirs[0];
    let status_raw = std::fs::read_to_string(workdir.join("status.json")).expect("status.json missing");
    let status: serde_json::Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status["state"], "denied", "status: {status_raw}");
    let reason = status["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("DENY_TARGET_OUTSIDE_GRANT"), "reason: {reason}");
    assert!(reason.contains("target has no host"), "reason: {reason}");

    for name in ["report.md", "report.json", "report.html", "report.pdf"] {
        assert!(!workdir.join(name).exists(), "denied run wrote {name}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
