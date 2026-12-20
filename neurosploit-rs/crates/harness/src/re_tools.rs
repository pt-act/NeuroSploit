//! Reverse-engineering helper scripts and headless drivers.
//!
//! The scripts live in `tools/re/` and are embedded in the binary, so a
//! distributed `neurosploit` can write them next to a run and drive the
//! analysers headlessly without a checkout. Every script is read-only: it
//! reports what it found (callers of unsafe functions with their decompiled
//! bodies, crypto constants, rwx segments, secret-shaped strings, runtime calls)
//! and never patches the artifact or alters a running program.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const R2_AUDIT: &str = include_str!("../../../tools/re/ns_quick_audit.r2");
pub const GHIDRA_DANGEROUS_CALLS: &str = include_str!("../../../tools/re/NsDangerousCalls.java");
pub const GHIDRA_CRYPTO_CONSTANTS: &str = include_str!("../../../tools/re/NsCryptoConstants.java");
pub const IDA_SCAN: &str = include_str!("../../../tools/re/ns_idb_scan.py");
pub const FRIDA_TRACE: &str = include_str!("../../../tools/re/ns_api_trace.js");

/// Write every embedded script into `dir` and return the directory.
pub fn write_scripts(dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    for (name, body) in [
        ("ns_quick_audit.r2", R2_AUDIT),
        ("NsDangerousCalls.java", GHIDRA_DANGEROUS_CALLS),
        ("NsCryptoConstants.java", GHIDRA_CRYPTO_CONSTANTS),
        ("ns_idb_scan.py", IDA_SCAN),
        ("ns_api_trace.js", FRIDA_TRACE),
    ] {
        std::fs::write(dir.join(name), body)?;
    }
    Ok(dir.to_path_buf())
}

/// Resolve `analyzeHeadless` under an explicit Ghidra install directory.
pub fn ghidra_headless_at(dir: &Path) -> Option<PathBuf> {
    let p = dir.join("support").join("analyzeHeadless");
    p.is_file().then_some(p)
}

/// Where Ghidra's `analyzeHeadless` is: on PATH, or under `GHIDRA_INSTALL_DIR`.
pub fn ghidra_headless() -> Option<String> {
    if on_path("analyzeHeadless") {
        return Some("analyzeHeadless".into());
    }
    let dir = std::env::var("GHIDRA_INSTALL_DIR").ok()?;
    ghidra_headless_at(Path::new(&dir)).map(|p| p.display().to_string())
}

/// IDA's batch binary, if installed and on PATH.
pub fn ida_batch() -> Option<&'static str> {
    ["idat64", "idat"].into_iter().find(|b| on_path(b))
}

pub fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(bin).is_file()))
        .unwrap_or(false)
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Argv commands that run both Ghidra scripts headlessly over `binary` and
/// read a bounded excerpt of each result. `work` holds the throwaway project.
pub fn ghidra_argv(
    ghidra: &str,
    binary: &str,
    scripts: &Path,
    work: &Path,
) -> Vec<(String, Vec<String>)> {
    let proj = work.join("ghidra_proj");
    let calls = work.join("ghidra_dangerous_calls.jsonl");
    let crypto = work.join("ghidra_crypto_constants.jsonl");
    let proj_s = proj.display().to_string();
    let calls_s = calls.display().to_string();
    let crypto_s = crypto.display().to_string();
    let scripts_s = scripts.display().to_string();
    vec![
        ("mkdir".to_string(), strings(&["-p", &proj_s])),
        (
            "rm".to_string(),
            strings(&["-f", &calls_s, &crypto_s]),
        ),
        (
            ghidra.to_string(),
            strings(&[
                &proj_s,
                "ns",
                "-import",
                binary,
                "-scriptPath",
                &scripts_s,
                "-postScript",
                "NsDangerousCalls.java",
                &calls_s,
                "-postScript",
                "NsCryptoConstants.java",
                &crypto_s,
                "-deleteProject",
            ]),
        ),
        (
            "head".to_string(),
            strings(&["-c", "9000", &calls_s]),
        ),
        (
            "head".to_string(),
            strings(&["-c", "3000", &crypto_s]),
        ),
    ]
}

/// Argv commands for IDA's batch mode.
pub fn ida_argv(
    ida: &str,
    binary: &str,
    scripts: &Path,
    work: &Path,
) -> Vec<(String, Vec<String>)> {
    let out = work.join("ida_scan.jsonl");
    let copy = work.join("ida_input.bin");
    let out_s = out.display().to_string();
    let copy_s = copy.display().to_string();
    let script_arg = format!(
        "-S\"{}\" \"{}\"",
        scripts.join("ns_idb_scan.py").display(),
        out.display()
    );
    vec![
        ("rm".to_string(), strings(&["-f", &out_s])),
        ("cp".to_string(), strings(&[binary, &copy_s])),
        (
            ida.to_string(),
            vec!["-A".to_string(), script_arg, copy_s],
        ),
        (
            "head".to_string(),
            strings(&["-c", "9000", &out_s]),
        ),
    ]
}

/// Radare2 triage over `binary`.
pub fn r2_argv(binary: &str, scripts: &Path) -> Vec<(String, Vec<String>)> {
    let script = scripts.join("ns_quick_audit.r2").display().to_string();
    vec![(
        "r2".to_string(),
        strings(&[
            "-q",
            "-e",
            "bin.relocs.apply=true",
            "-i",
            &script,
            binary,
        ]),
    )]
}

type DeepCommands = Vec<(String, Vec<String>)>;
type DeepStep = (&'static str, DeepCommands, u64);

/// Run the full deterministic deep pass over ONE native binary: radare2
/// triage, then Ghidra and IDA headless when installed. Returns the text block
/// to append to recon, how many steps produced output, and what was skipped
/// (tool missing / timed out). Used by the mobile/binary pipeline for a local
/// artifact and by the Windows binary harvest for a file pulled off a live host
/// — same tools, same budgets, same report shape either way.
pub async fn deep_native_pass(
    cfg: &crate::types::RunConfig,
    binary_path: &str,
    work_dir: &std::path::Path,
    cancel: &Arc<AtomicBool>,
    drops: &crate::drop_log::DropLog,
) -> (String, usize, Vec<String>) {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    deep_native_pass_with(
        binary_path,
        work_dir,
        cancel,
        drops,
        Vec::new(),
        move |(program, args), secs| {
            let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
            async move {
                crate::recon_funnel::recon_exec(
                    &cfg,
                    &program,
                    &args,
                    crate::sandbox::StderrMode::Captured,
                    Duration::from_secs(secs),
                    &cancel,
                    &drops,
                )
                .await
            }
        },
    )
    .await
}

async fn deep_native_pass_with<F, Fut>(
    binary_path: &str,
    work_dir: &std::path::Path,
    cancel: &Arc<AtomicBool>,
    drops: &crate::drop_log::DropLog,
    extra_steps: Vec<DeepStep>,
    runner: F,
) -> (String, usize, Vec<String>)
where
    F: Fn((String, Vec<String>), u64) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let _ = drops;
    let _ = std::fs::create_dir_all(work_dir);
    let mut block = String::new();
    let mut ran = 0usize;
    let mut skipped = Vec::new();
    match write_scripts(&work_dir.join("re")) {
        Ok(scripts) => {
            block.push_str(&format!(
                "HELPER SCRIPTS (read-only, written for this run): {} — ns_quick_audit.r2, NsDangerousCalls.java, NsCryptoConstants.java, ns_idb_scan.py, ns_api_trace.js\n",
                scripts.display()
            ));
            let mut deep: Vec<DeepStep> = vec![(
                "radare2 triage: protections, sections, imports by group, callers of unsafe imports",
                r2_argv(binary_path, &scripts),
                180,
            )];
            if let Some(g) = ghidra_headless() {
                deep.push((
                    "Ghidra headless: unsafe-call sites with decompiled callers, crypto constants",
                    ghidra_argv(&g, binary_path, &scripts, work_dir),
                    900,
                ));
            }
            if let Some(i) = ida_batch() {
                deep.push((
                    "IDA batch: unsafe-call sites, rwx segments, secret-shaped strings",
                    ida_argv(i, binary_path, &scripts, work_dir),
                    900,
                ));
            }
            deep.extend(extra_steps);
            for (what, commands, secs) in deep {
                if cancel.load(Ordering::Relaxed) { break; }
                let mut group_out = String::new();
                let mut any = false;
                for (program, args) in commands {
                    if cancel.load(Ordering::Relaxed) { break; }
                    if let Some(out) = runner((program, args), secs).await {
                        any = true;
                        if !out.trim().is_empty() {
                            if !group_out.is_empty() {
                                group_out.push('\n');
                            }
                            group_out.push_str(&out);
                        }
                    }
                }
                if any {
                    ran += 1;
                    let clipped: String = group_out.chars().take(12000).collect();
                    block.push_str(&format!("--- {what}\n{}\n", clipped.trim_end()));
                } else if !cancel.load(Ordering::Relaxed) {
                    skipped.push(what.to_string());
                }
            }
        }
        Err(e) => skipped.push(format!("deep pass (could not write helper scripts: {e})")),
    }
    (block, ran, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drops() -> crate::drop_log::DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        crate::drop_log::DropLog::new(tx)
    }

    #[test]
    fn scripts_are_embedded_and_written() {
        let d = std::env::temp_dir().join(format!("ns-re-{}", std::process::id()));
        let out = write_scripts(&d).unwrap();
        for f in ["ns_quick_audit.r2", "NsDangerousCalls.java", "NsCryptoConstants.java", "ns_idb_scan.py", "ns_api_trace.js"] {
            assert!(out.join(f).is_file(), "{f} missing");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_helper_scripts_are_read_only() {
        // They report; none of them may patch, write memory or rewrite arguments.
        for (name, body) in [("r2", R2_AUDIT), ("ghidra", GHIDRA_DANGEROUS_CALLS), ("ghidra2", GHIDRA_CRYPTO_CONSTANTS), ("ida", IDA_SCAN), ("frida", FRIDA_TRACE)] {
            for banned in ["patch_bytes", "idc.patch", "Memory.protect", "writeByteArray", "args[0] = ", "retval.replace"] {
                assert!(!body.contains(banned), "{name} contains {banned:?}");
            }
        }
        // radare2 write commands, only where a command can start (line start).
        for line in R2_AUDIT.lines().map(str::trim_start) {
            for w in ["wx ", "wa ", "wao ", "wv ", "wz ", "w ", "wo "] {
                assert!(!line.starts_with(w), "r2 script has a write command: {line}");
            }
        }
    }

    #[tokio::test]
    async fn cancelling_deep_native_pass_stops_further_analysis_steps() {
        use std::sync::atomic::AtomicUsize;
        let d = std::env::temp_dir().join(format!("ns-re-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let drops = drops();
        let steps = || vec![
            ("second analysis step", vec![("echo".to_string(), vec!["second".to_string()])], 10u64),
            ("third analysis step", vec![("echo".to_string(), vec!["third".to_string()])], 10u64),
        ];

        let pre = Arc::new(AtomicBool::new(true));
        let pre_spawns = Arc::new(AtomicUsize::new(0));
        let s = pre_spawns.clone();
        let (block, ran, _) = deep_native_pass_with("bin", &d, &pre, &drops, steps(), move |(_p, _a), _secs| {
            let s = s.clone();
            async move { s.fetch_add(1, Ordering::SeqCst); Some(String::new()) }
        }).await;
        assert_eq!(pre_spawns.load(Ordering::SeqCst), 0);
        assert_eq!(ran, 0);
        assert!(!block.contains("second analysis step"));

        let cancel = Arc::new(AtomicBool::new(false));
        let spawns = Arc::new(AtomicUsize::new(0));
        let s = spawns.clone();
        let c = cancel.clone();
        let started = std::time::Instant::now();
        let (block, ran, _) = deep_native_pass_with("bin", &d, &cancel, &drops, steps(), move |(_p, _a), _secs| {
            let s = s.clone();
            let c = c.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                c.store(true, Ordering::SeqCst);
                Some("partial output".to_string())
            }
        }).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
        assert_eq!(ran, 1);
        assert!(block.contains("partial output"));
        assert!(!block.contains("second analysis step"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn argv_builders_keep_paths_as_single_elements() {
        let r2 = r2_argv("/tmp/a b'c", Path::new("/tmp/re dir"));
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].0, "r2");
        assert!(r2[0].1.contains(&"/tmp/a b'c".to_string()));
        assert!(r2[0].1.contains(&"/tmp/re dir/ns_quick_audit.r2".to_string()));

        let g = ghidra_argv("analyzeHeadless", "/tmp/x y", Path::new("/s"), Path::new("/w"));
        let g_args = &g.iter().find(|(p, _)| p == "analyzeHeadless").unwrap().1;
        assert!(g_args.contains(&"/tmp/x y".to_string()));
        assert!(g_args.contains(&"-deleteProject".to_string()));

        let ida = ida_argv("idat64", "/tmp/x y", Path::new("/s"), Path::new("/w"));
        let ida_args = &ida.iter().find(|(p, _)| p == "idat64").unwrap().1;
        assert!(ida_args.iter().any(|a| a.contains("/s/ns_idb_scan.py")));
    }
}
