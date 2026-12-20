use super::*;
use harness::RunOutput;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ns-sec004b-{tag}-{}-{}-{n}",
        std::process::id(),
        now_ts(),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn denied_out(target: &str, workdir: &Path, code: &str) -> RunOutput {
    RunOutput {
        target: target.into(),
        workdir: workdir.display().to_string(),
        denied: Some(code.into()),
        ..Default::default()
    }
}

fn read_status(workdir: &Path) -> serde_json::Value {
    let raw = std::fs::read_to_string(workdir.join("status.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn assert_no_report_files(workdir: &Path) {
    for f in ["report.md", "report.json", "report.html", "report.pdf", "findings.json"] {
        assert!(!workdir.join(f).exists(), "denied run generated {f}");
    }
}

fn fake_spawned(
    out: RunOutput,
    cancel: Arc<AtomicBool>,
    ensure_spawns: Arc<AtomicUsize>,
) -> Spawned {
    let workdir = PathBuf::from(out.workdir.clone());
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(tx);
    let task = tokio::spawn(async move {
        if out.denied.is_none() {
            ensure_spawns.fetch_add(1, Ordering::SeqCst);
        }
        out
    });
    Spawned {
        task,
        rx,
        cancel,
        soft: Arc::new(AtomicBool::new(false)),
        paused: Arc::new(AtomicBool::new(false)),
        resume: Arc::new(tokio::sync::Notify::new()),
        fallback: Arc::new(Mutex::new(Vec::new())),
        workdir,
    }
}

async fn drive_run_mode_denied(code: &str, pre_cancelled: bool) {
    let dir = temp_dir(if pre_cancelled { "runmode-cancel" } else { "runmode" });
    let workdir = dir.join("run");
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(workdir.join("keep.txt"), b"keep").unwrap();
    let out = denied_out("http://", &workdir, code);
    let cancel = Arc::new(AtomicBool::new(pre_cancelled));
    let ensure_spawns = Arc::new(AtomicUsize::new(0));
    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(Vec::<ModeEvent>::new()));
    let ensure = ensure_spawns.clone();
    let prompt_n = prompt_calls.clone();
    let event_log = events.clone();
    let result = run_mode_with(
        move || fake_spawned(out, cancel, ensure),
        move |_q| {
            prompt_n.fetch_add(1, Ordering::SeqCst);
            false
        },
        move |ev| event_log.lock().unwrap().push(ev),
    )
    .await
    .unwrap();
    assert_eq!(result.denied.as_deref(), Some(code));
    assert_eq!(ensure_spawns.load(Ordering::SeqCst), 0, "denied drive entered ensure/spawn");
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 0, "denied run must not prompt for Discard");
    assert!(events.lock().unwrap().is_empty(), "denied run printed completion/report/discard events");
    let status = read_status(&workdir);
    assert_eq!(status["state"], "denied");
    assert_eq!(status["reason"], code);
    assert_ne!(status["state"], "complete");
    assert_ne!(status["state"], "discarded");
    assert!(workdir.is_dir() && workdir.join("keep.txt").is_file(), "denied run removed its workdir");
    assert_no_report_files(&workdir);
}

fn cmd_arm_blocks(src: &str) -> Vec<(String, String)> {
    let match_pos = src.find("    match cmd {").expect("match cmd not found");
    let mut blocks = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in src[match_pos..].lines() {
        if line == "    }" {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
            break;
        }
        if line.starts_with("        Cmd::") {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
            let rest = line.trim_start().strip_prefix("Cmd::").unwrap();
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            current = Some((name, String::new()));
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    blocks
}

async fn verify_sec004b_forced_abort_join() {
    let code = "DENY_TARGET_OUTSIDE_GRANT: target has no host";
    let dir = temp_dir("forced-abort");
    let workdir = dir.join("run");
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::write(workdir.join("keep.txt"), b"keep").unwrap();

    // Completed denied task while the abort branch is chosen: join preserves denial.
    let out = denied_out("http://", &workdir, code);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = ready_tx.send(());
        out
    });
    ready_rx.await.unwrap();
    tokio::task::yield_now().await;
    let completion = abort_and_classify(task).await;
    let preserved = match completion {
        RunCompletion::Output(out) => out,
        RunCompletion::Interrupted => panic!("abort replaced a completed denied output with interruption"),
    };
    assert_eq!(preserved.denied.as_deref(), Some(code));
    let finalized = finalize_run(preserved, &workdir);
    assert_eq!(finalized.denied.as_deref(), Some(code));
    let status = read_status(&workdir);
    assert_eq!(status["state"], "denied");
    assert_eq!(status["reason"], code);
    assert!(workdir.join("keep.txt").is_file());
    assert_no_report_files(&workdir);

    // Abort before any output exists: interruption/error, never fabricated denial or clean success.
    let pending = tokio::spawn(async { std::future::pending::<RunOutput>().await });
    let interrupted = abort_and_classify(pending).await;
    assert!(matches!(interrupted, RunCompletion::Interrupted),
        "unfinished task aborted into an output instead of interruption/error");
    assert!(RunOutput::default().denied.is_none(), "default output must not invent a denial");

    // Failed join (task panicked): interruption/error, never default clean output or denial.
    let panicking = tokio::spawn(async {
        panic!("injected failed join");
    });
    let join_result = panicking.await;
    assert!(join_result.is_err(), "panic must surface as failed join");
    let failed = classify_join(join_result);
    assert!(matches!(failed, RunCompletion::Interrupted),
        "failed join defaulted to clean output/denial");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn drive_tail_seam(
    out: &RunOutput,
    with_gate: bool,
    order: Arc<Mutex<Vec<&'static str>>>,
) -> anyhow::Result<()> {
    report_run_using(out, |_| {})?;
    let integrate_order = order.clone();
    let integrate = Box::pin(async move {
        integrate_order.lock().unwrap().push("integrate");
    }) as TailFut<'_, ()>;
    let gate = if with_gate {
        let gate_order = order.clone();
        Some((
            "High",
            Box::pin(async move {
                gate_order.lock().unwrap().push("gate");
                false
            }) as TailFut<'_, bool>,
        ))
    } else {
        None
    };
    cli_tail(integrate, gate).await
}

fn verify_cli_arm_structure() {
    let src = include_str!("main.rs");
    let blocks = cmd_arm_blocks(src);
    let runner_markers = ["run_mode(", "run_engagement(", "run_greybox_engagement(", "tui::run("];
    let engagement: std::collections::BTreeSet<String> = blocks
        .iter()
        .filter(|(_, body)| runner_markers.iter().any(|m| body.contains(m)))
        .map(|(name, _)| name.clone())
        .collect();
    let expected_with_tui: std::collections::BTreeSet<String> = [
        "Network", "Ad", "Cloud", "Run", "Whitebox", "Greybox", "Mobile", "Container",
        "Host", "Aitest", "Skills", "Pr", "Watch", "Tui",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(engagement, expected_with_tui, "engagement arms drifted from the contract");

    let callers = [
        "Network", "Ad", "Cloud", "Run", "Whitebox", "Greybox", "Mobile", "Container",
        "Host", "Aitest", "Skills", "Pr", "Watch",
    ];
    let mut report_callers = Vec::new();
    for (name, body) in &blocks {
        if body.contains(".denied") {
            panic!("arm Cmd::{name} inspects out.denied itself");
        }
        let calls = body.matches("report_run(&out)?").count();
        if calls > 0 {
            report_callers.push(name.clone());
        }
    }
    assert_eq!(report_callers, callers, "report_run callers differ from the 13 engagement arms");

    for arm in callers {
        let (_, body) = blocks.iter().find(|(n, _)| n == arm).unwrap();
        let lines: Vec<&str> = body.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let runner_idx = lines
            .iter()
            .position(|l| {
                l.contains("run_mode(")
                    || l.contains("run_engagement(")
                    || l.contains("run_greybox_engagement(")
            })
            .unwrap_or_else(|| panic!("{arm}: runner call missing"));
        let report_idx = lines
            .iter()
            .position(|l| l.contains("report_run(&out)?;"))
            .unwrap_or_else(|| panic!("{arm}: report_run missing"));
        assert_eq!(report_idx, runner_idx + 1, "{arm}: report_run must follow the runner immediately");
        let joined = body;
        let report_pos = joined.find("report_run(&out)?").unwrap();
        for tail in ["post_integrations", "gate_pr", "cli_tail"] {
            if let Some(pos) = joined.find(tail) {
                assert!(report_pos < pos, "{arm}: {tail} appears before report_run");
            }
        }
        if matches!(arm, "Run" | "Whitebox" | "Pr" | "Watch") {
            assert!(joined.contains("cli_tail("), "{arm}: successful tail missing cli_tail");
            assert!(lines.last().map(|l| !l.contains("report_run(&out)?;")).unwrap_or(false));
        }
    }
    let tui = blocks.iter().find(|(n, _)| n == "Tui").unwrap();
    assert!(!tui.1.contains("report_run(&out)?"));
    assert!(tui.1.contains("tui::run("));

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut denied_bail_sites = Vec::new();
    for entry in std::fs::read_dir(src_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut from = 0;
        while let Some(rel) = text[from..].find("anyhow::bail!") {
            let pos = from + rel;
            let start = pos.saturating_sub(300);
            let window = &text[start..pos];
            if window.contains(".denied") {
                let fname = text[..pos].rfind("fn ").map(|i| {
                    text[i + 3..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect::<String>()
                }).unwrap_or_default();
                denied_bail_sites.push((path.file_name().unwrap().to_string_lossy().to_string(), fname));
            }
            from = pos + "anyhow::bail!".len();
        }
    }
    assert_eq!(denied_bail_sites.len(), 1, "denied -> bail must have one site: {denied_bail_sites:?}");
    assert_eq!(denied_bail_sites[0].0, "main.rs");
    assert!(denied_bail_sites[0].1.contains("report_run_using"), "bail site is {:?}", denied_bail_sites);
}

#[tokio::test]
async fn a_denied_run_is_surfaced_by_every_dispatcher_seam_with_no_completion_claim() {
    let code = "DENY_TARGET_OUTSIDE_GRANT: target has no host";

    // (a) shared-runner drives: normal denial and denied + cancelled + Discard.
    drive_run_mode_denied(code, false).await;
    drive_run_mode_denied(code, true).await;

    // (b) report_run helper rows and printer output.
    let dir = temp_dir("report");
    let workdir = dir.join("run");
    std::fs::create_dir_all(&workdir).unwrap();
    let denied = denied_out("http://", &workdir, code);
    let (mut outbuf, mut errbuf) = (Vec::new(), Vec::new());
    print_findings_to(&denied, &mut outbuf, &mut errbuf);
    let err = String::from_utf8(errbuf).unwrap();
    assert!(err.contains("⛔ RUN REFUSED") && err.contains(code), "refusal text: {err}");
    assert!(err.contains("Nothing was tested"));
    assert!(String::from_utf8(outbuf).unwrap().is_empty());
    let mut printer_called = 0usize;
    let e = report_run_using(&denied, |o| {
        assert_eq!(o.denied.as_deref(), Some(code));
        printer_called += 1;
    })
    .unwrap_err();
    assert_eq!(printer_called, 1);
    assert_eq!(e.to_string(), code);
    assert!(report_run(&denied).is_err());

    let clean = RunOutput { target: "https://clean.test".into(), ..Default::default() };
    let (mut outbuf, mut errbuf) = (Vec::new(), Vec::new());
    print_findings_to(&clean, &mut outbuf, &mut errbuf);
    assert!(String::from_utf8(outbuf).unwrap().contains("0 finding(s)"));
    assert!(String::from_utf8(errbuf).unwrap().is_empty());
    let mut clean_printer_called = 0usize;
    assert!(report_run_using(&clean, |_| clean_printer_called += 1).is_ok());
    assert_eq!(clean_printer_called, 1);
    assert!(report_run(&clean).is_ok());

    // R4: honest denial persistence failure exposes the failure and stays non-success.
    {
        let missing = dir.join("missing-workdir");
        let bad = denied_out("http://", &missing, code);
        let finalized = finalize_run(bad, &missing);
        let surfaced = finalized.denied.clone().expect("denial must remain non-success");
        assert!(surfaced.contains(code) && surfaced.contains("denial status not persisted"),
            "persistence failure not exposed: {surfaced}");
        let err = report_run_using(&finalized, |_| {}).unwrap_err().to_string();
        assert!(err.contains(code) && err.contains("denial status not persisted"), "err: {err}");
        assert!(!missing.join("status.json").exists(), "unexpected status file on persistence failure");
        assert_no_report_files(&missing);
    }

    // R1: forced abort/join classification.
    verify_sec004b_forced_abort_join().await;

    // (c) mechanical CLI arm enumeration and ordering.
    verify_cli_arm_structure();

    // (e)-(f) TUI and REPL seam drives (including R3 exit ownership).
    tui::verify_sec004b_tui_denial();
    repl::verify_sec004b_repl_denial();
    repl::verify_sec004b_repl_exit_ownership().await;

    // (h) positive and near-miss ordering rows with call-counting tail seams.
    for (label, with_gate) in [("Run", false), ("Whitebox", false), ("Pr", true)] {
        let order = Arc::new(Mutex::new(Vec::new()));
        let res = drive_tail_seam(&denied, with_gate, order.clone()).await;
        assert!(res.is_err(), "{label} denied tail must stop at report_run");
        assert!(order.lock().unwrap().is_empty(), "{label} denied reached post-run tail");

        let order = Arc::new(Mutex::new(Vec::new()));
        let res = drive_tail_seam(&clean, with_gate, order.clone()).await;
        assert!(res.is_ok(), "{label} clean tail must run");
        let observed = order.lock().unwrap().clone();
        if with_gate {
            assert_eq!(observed, vec!["integrate", "gate"], "{label} clean tail/gate order");
        } else {
            assert_eq!(observed, vec!["integrate"], "{label} clean integration tail count");
        }
    }
}
