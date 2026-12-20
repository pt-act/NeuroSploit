//! Harvest Windows driver/service binaries from a live, authorized host and run
//! them through the SAME deep binary-analysis pipeline (radare2/Ghidra/IDA) the
//! mobile/binary engagement uses.
//!
//! A `.sys`/`.dll` sitting on a reached Windows host is just a native binary —
//! the interesting question (unsafe calls, crypto, hardening) is identical to
//! the one the mobile/binary pipeline already answers for a local artifact. This
//! module's only job is getting a bounded, sensible set of candidate files off
//! the host (over the operator's already-authorized SMB credential) and handing
//! each one to [`crate::re_tools::deep_native_pass`].
//!
//! Pulling the file is the only "access" this does: nothing is uploaded,
//! modified, or executed on the target.

use crate::creds::Win;
use crate::drop_log::{DropLog, DropReason};
use crate::host_url_value_policy::{
    host_arg, reject, safe_arg_value, safe_host, safe_remote_path,
};
use crate::recon_funnel::ExecOutcome;
use crate::types::RunConfig;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Directories worth a quick listing: third-party drivers and services, not the
/// entire System32 tree (noisy, mostly Microsoft-signed, nothing to gain).
const CANDIDATE_DIRS: &[&str] = &[
    "C$\\Windows\\System32\\drivers",
    "C$\\Program Files\\*\\*.sys",
    "C$\\Program Files (x86)\\*\\*.sys",
    "C$\\Windows\\Temp\\*.dll",
];

const MAX_HARVESTED: usize = 6;

fn smb_auth_args(win: &Win, drops: &DropLog) -> Option<Vec<String>> {
    if !safe_arg_value(&win.user) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let mut args = vec!["-u".to_string(), win.user.clone()];
    if !win.hash.trim().is_empty() {
        if !safe_arg_value(&win.hash) {
            reject(drops, DropReason::UnsafeValue);
            return None;
        }
        args.push("--hash".to_string());
        args.push(win.hash.clone());
    } else {
        if !safe_arg_value(&win.password) {
            reject(drops, DropReason::UnsafeValue);
            return None;
        }
        args.push("-p".to_string());
        args.push(win.password.clone());
    }
    if !win.domain.trim().is_empty() {
        if !safe_arg_value(&win.domain) {
            reject(drops, DropReason::UnsafeValue);
            return None;
        }
        args.push("-d".to_string());
        args.push(win.domain.clone());
    }
    Some(args)
}

fn win_host(win: &Win, drops: &DropLog) -> Option<String> {
    let host = win.host.trim();
    if host.is_empty() {
        return None;
    }
    if !safe_host(host) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let h = host_arg(host);
    if !safe_arg_value(&h) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    Some(h)
}

fn spider_argv(win: &Win, drops: &DropLog) -> Option<(String, Vec<String>)> {
    let h = win_host(win, drops)?;
    let auth = smb_auth_args(win, drops)?;
    let mut args = vec!["smb".to_string(), h];
    args.extend(auth);
    for a in [
        "-M",
        "spider_plus",
        "-o",
        "DOWNLOAD_FLAG=false",
        "MAX_FILE_SIZE=5000000",
        "STATS_FILE=/tmp/.ns_spider.json",
    ] {
        args.push(a.to_string());
    }
    Some(("netexec".to_string(), args))
}

fn smbclient_list_argv(win: &Win, drops: &DropLog) -> Option<(String, Vec<String>)> {
    let h = win_host(win, drops)?;
    let auth = smb_auth_args(win, drops)?;
    let mut args = vec!["-L".to_string(), format!("//{h}/")];
    args.extend(auth);
    args.push("-N".to_string());
    Some(("smbclient".to_string(), args))
}

fn smbclient_ls_argv(
    win: &Win,
    host: &str,
    share: &str,
    pattern: &str,
    drops: &DropLog,
) -> Option<(String, Vec<String>)> {
    if !safe_remote_path(share) || !safe_remote_path(pattern) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let auth = smb_auth_args(win, drops)?;
    let c = format!("ls \"{pattern}\"");
    if !safe_arg_value(&c) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let mut args = vec![format!("//{host}/{share}")];
    args.extend(auth);
    args.push("-N".to_string());
    args.push("-c".to_string());
    args.push(c);
    Some(("smbclient".to_string(), args))
}

fn smbclient_get_argv(
    win: &Win,
    remote_path: &str,
    dest: &Path,
    drops: &DropLog,
) -> Option<(String, Vec<String>)> {
    let h = win_host(win, drops)?;
    if !safe_remote_path(remote_path) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let Some((share, rest)) = remote_path
        .splitn(2, '\\')
        .collect::<Vec<_>>()
        .split_first()
        .map(|(s, r)| (*s, r.join("\\")))
    else {
        reject(drops, DropReason::UnsafeValue);
        return None;
    };
    if !safe_remote_path(share) || !safe_remote_path(&rest) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let dest_s = dest.display().to_string();
    if !safe_arg_value(&dest_s)
        || dest_s
            .bytes()
            .any(|b| b == b'"' || b < 0x20 || b == 0x7f)
    {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let auth = smb_auth_args(win, drops)?;
    let c = format!("get \"{rest}\" \"{dest_s}\"");
    if !safe_arg_value(&c) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let mut args = vec![format!("//{h}/{share}")];
    args.extend(auth);
    args.push("-N".to_string());
    args.push("-c".to_string());
    args.push(c);
    Some(("smbclient".to_string(), args))
}

async fn run_step(
    cfg: &RunConfig,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    step: (String, Vec<String>),
    secs: u64,
) -> Option<ExecOutcome> {
    let (program, args) = step;
    crate::recon_funnel::recon_exec_status(
        cfg,
        &program,
        &args,
        crate::sandbox::StderrMode::Merge,
        Duration::from_secs(secs),
        cancel,
        drops,
    )
    .await
}

/// List `.sys`/`.dll` candidates via `netexec`'s SMB spider (one lightweight
/// listing call, no files transferred yet).
async fn list_candidates(
    cfg: &RunConfig,
    win: &Win,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Vec<String> {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    list_candidates_with(win, cancel, drops, move |step, secs| {
        let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
        async move { run_step(&cfg, &cancel, &drops, step, secs).await }
    })
    .await
}

async fn list_candidates_with<F, Fut>(
    win: &Win,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> Vec<String>
where
    F: Fn((String, Vec<String>), u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<ExecOutcome>>,
{
    if cancel.load(Ordering::Relaxed) { return Vec::new(); }
    let host = win.host.trim();
    if host.is_empty() || win.user.trim().is_empty() {
        return Vec::new();
    }
    let Some(step) = spider_argv(win, drops) else { return Vec::new() };
    let spider = runner(step, 120).await;
    let spider_out = match spider {
        Some(o) if o.code == 0 => o.output,
        Some(_) => {
            if cancel.load(Ordering::Relaxed) { return Vec::new(); }
            match smbclient_list_argv(win, drops) {
                Some(ls) => runner(ls, 120).await.map(|o| o.output).unwrap_or_default(),
                None => String::new(),
            }
        }
        None => {
            if cancel.load(Ordering::Relaxed) { return Vec::new(); }
            match smbclient_list_argv(win, drops) {
                Some(ls) => runner(ls, 120).await.map(|o| o.output).unwrap_or_default(),
                None => String::new(),
            }
        }
    };
    let mut results: Vec<String> = spider_out.lines()
        .filter(|l| {
            let lo = l.to_ascii_lowercase();
            (lo.ends_with(".sys") || lo.ends_with(".dll")) && !lo.contains("microsoft") && !lo.contains("\\winsxs\\")
        })
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .take(MAX_HARVESTED)
        .collect();
    // Fallback: when spider_plus yields nothing, probe known directories via smbclient.
    if results.is_empty() {
        let Some(h) = win_host(win, drops) else { return Vec::new() };
        for dir in CANDIDATE_DIRS {
            if cancel.load(Ordering::Relaxed) { break; }
            let (share, pattern) = dir.splitn(2, '\\').collect::<Vec<_>>()
                .split_first()
                .map(|(s, r)| (*s, r.join("\\")))
                .unwrap_or(("C$", dir.to_string()));
            let Some(step) = smbclient_ls_argv(win, &h, share, &pattern, drops) else { continue };
            if let Some(ls) = runner(step, 30).await {
                for l in ls.output.lines() {
                    let lo = l.to_ascii_lowercase().trim().to_string();
                    if (lo.ends_with(".sys") || lo.ends_with(".dll")) && !lo.contains("microsoft") {
                        let name = l.split_whitespace().next().unwrap_or("").trim();
                        if !name.is_empty() {
                            results.push(format!("{share}\\{pattern}\\{name}").replace("*\\", ""));
                        }
                    }
                    if results.len() >= MAX_HARVESTED { break; }
                }
            }
            if results.len() >= MAX_HARVESTED { break; }
        }
    }
    results.truncate(MAX_HARVESTED);
    results
}

/// Pull one remote file to `dest` over SMB. Returns `true` on success.
async fn fetch_one(
    cfg: &RunConfig,
    win: &Win,
    remote_path: &str,
    dest: &Path,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> bool {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    fetch_one_with(win, remote_path, dest, cancel, drops, move |step, secs| {
        let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
        async move { run_step(&cfg, &cancel, &drops, step, secs).await }
    })
    .await
}

async fn fetch_one_with<F, Fut>(
    win: &Win,
    remote_path: &str,
    dest: &Path,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> bool
where
    F: Fn((String, Vec<String>), u64) -> Fut,
    Fut: std::future::Future<Output = Option<ExecOutcome>>,
{
    if cancel.load(Ordering::Relaxed) { return false; }
    let Some(step) = smbclient_get_argv(win, remote_path, dest, drops) else { return false };
    runner(step, 60).await
        .map(|o| dest.is_file() && !o.output.to_ascii_lowercase().contains("no such file"))
        .unwrap_or(false)
}

/// Harvest a bounded set of candidate binaries from an authorized Windows host
/// and run each through the deep native-binary pass. Returns the combined
/// recon block; empty when nothing was reachable.
pub async fn harvest_and_analyze(
    cfg: &RunConfig,
    win: &Win,
    work_dir: &Path,
    tx: &Sender<String>,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> String {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    harvest_and_analyze_with(cfg, win, work_dir, tx, cancel, drops, move |step, secs| {
        let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
        async move { run_step(&cfg, &cancel, &drops, step, secs).await }
    })
    .await
}

async fn harvest_and_analyze_with<F, Fut>(
    cfg: &RunConfig,
    win: &Win,
    work_dir: &Path,
    tx: &Sender<String>,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> String
where
    F: Fn((String, Vec<String>), u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<ExecOutcome>>,
{
    let _ = tx.send(format!("🪟 binary harvest: listing driver/service candidates on {} over SMB…", win.host)).await;
    let candidates = list_candidates_with(win, cancel, drops, runner.clone()).await;
    if cancel.load(Ordering::Relaxed) { return String::new(); }
    if candidates.is_empty() {
        let _ = tx.send("🪟 binary harvest: nothing reachable or no non-Microsoft .sys/.dll found — skipped".into()).await;
        return String::new();
    }
    let _ = tx.send(format!("🪟 binary harvest: {} candidate(s) found, pulling up to {}", candidates.len(), MAX_HARVESTED)).await;
    let dest_dir = work_dir.join("winbin_harvest");
    let _ = std::fs::create_dir_all(&dest_dir);

    let mut block = format!(
        "\n\nWINDOWS BINARY HARVEST (pulled read-only from {} over the authorized SMB credential; each analysed statically — see \
         the deep-pass sections below per file; CONFIRM before reporting):\n",
        win.host
    );
    let mut fetched = 0usize;
    for remote in &candidates {
        if cancel.load(Ordering::Relaxed) { break; }
        let name = remote.rsplit(['\\', '/']).next().unwrap_or(remote).to_string();
        let local = dest_dir.join(crate::artifact::sanitize_name(&name));
        if !fetch_one_with(win, remote, &local, cancel, drops, runner.clone()).await {
            block.push_str(&format!("- {remote}: could not fetch — skipped\n"));
            continue;
        }
        fetched += 1;
        let info = match crate::artifact::inspect(&local) {
            Ok(i) => i,
            Err(e) => {
                block.push_str(&format!("- {remote}: fetched but could not inspect ({e})\n"));
                continue;
            }
        };
        block.push_str(&format!("\n--- {remote} (sha256 {}, {} bytes, {})\n", info.sha256, info.size, info.kind));
        let (deep, ran, skipped) = crate::re_tools::deep_native_pass(cfg, &info.path, &dest_dir.join(format!("re_{name}")), cancel, drops).await;
        block.push_str(&deep);
        if ran == 0 && !skipped.is_empty() {
            block.push_str(&format!("(no analysis tool produced output: {})\n", skipped.join("; ")));
        }
    }
    let _ = tx.send(format!("🪟 binary harvest: {fetched}/{} file(s) fetched and analysed", candidates.len())).await;
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> RunConfig {
        RunConfig::new("10.0.0.5")
    }

    fn drops() -> DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        DropLog::new(tx)
    }

    #[test]
    fn smb_auth_prefers_a_hash_for_pass_the_hash() {
        let w = Win { host: "h".into(), user: "admin".into(), password: "ignored".into(), domain: "".into(), hash: "aad3b435b51404eeaad3b435b51404ee:deadbeef".into() };
        let a = smb_auth_args(&w, &drops()).unwrap().join(" ");
        assert!(a.contains("--hash") && !a.contains("ignored"));
    }

    #[test]
    fn smb_auth_falls_back_to_password() {
        let w = Win { host: "h".into(), user: "admin".into(), password: "S3cr3t".into(), domain: "CORP".into(), hash: "".into() };
        let d = drops();
        let a = smb_auth_args(&w, &d).unwrap().join(" ");
        assert!(a.contains("S3cr3t") && !a.contains("--hash"));
        assert!(a.contains("-d CORP"));
        assert_eq!(d.count(), 0);
    }

    #[tokio::test]
    async fn a_credential_with_no_host_lists_nothing() {
        let w = Win { host: String::new(), user: "admin".into(), ..Default::default() };
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(list_candidates(&cfg(), &w, &cancel, &drops()).await.is_empty());
    }

    #[tokio::test]
    async fn cancelling_winbin_harvest_stops_further_fetches() {
        use std::sync::atomic::AtomicUsize;
        let w = Win { host: "10.0.0.5".into(), user: "admin".into(), password: "S3cr3t".into(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let d = std::env::temp_dir().join(format!("ns-winharvest-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (dtx, _drx) = tokio::sync::mpsc::channel(8);
        let drops = DropLog::new(dtx);

        let pre = Arc::new(AtomicBool::new(true));
        let pre_spawns = Arc::new(AtomicUsize::new(0));
        let s = pre_spawns.clone();
        let out = harvest_and_analyze_with(&cfg(), &w, &d, &tx, &pre, &drops, move |_step, _secs| {
            let s = s.clone();
            async move { s.fetch_add(1, Ordering::SeqCst); out_str("") }
        }).await;
        assert!(out.is_empty());
        assert_eq!(pre_spawns.load(Ordering::SeqCst), 0);

        let cancel = Arc::new(AtomicBool::new(false));
        let spawns = Arc::new(AtomicUsize::new(0));
        let s = spawns.clone();
        let c = cancel.clone();
        let started = std::time::Instant::now();
        let out = harvest_and_analyze_with(&cfg(), &w, &d, &tx, &cancel, &drops, move |(program, _args), _secs| {
            let s = s.clone();
            let c = c.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                if program == "netexec" {
                    return out_str("C$\\Windows\\System32\\drivers\\a.sys\nC$\\Windows\\System32\\drivers\\b.sys\n");
                }
                c.store(true, Ordering::SeqCst);
                None
            }
        }).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(spawns.load(Ordering::SeqCst), 2, "one listing + one fetch, no further fetch after cancel");
        assert!(out.contains("a.sys"));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn out_str(s: &str) -> Option<ExecOutcome> {
        Some(ExecOutcome { output: s.to_string(), code: 0 })
    }

    #[tokio::test]
    async fn harvest_is_a_noop_when_there_is_nothing_to_fetch() {
        let w = Win { host: String::new(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let d = std::env::temp_dir().join(format!("ns-winharvest-{}", std::process::id()));
        let cancel = Arc::new(AtomicBool::new(false));
        let (dtx, _drx) = tokio::sync::mpsc::channel(8);
        let drops = DropLog::new(dtx);
        assert!(harvest_and_analyze(&cfg(), &w, &d, &tx, &cancel, &drops).await.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_remote_paths_are_dropped_without_spawning() {
        let d = drops();
        let w = Win { host: "10.0.0.5".into(), user: "admin".into(), password: "S3cr3t".into(), ..Default::default() };
        for p in ["C$\\bad\";id.sys", "C$\\$(id).sys", "C$\\a\nb.sys"] {
            assert!(smbclient_get_argv(&w, p, Path::new("/tmp/x.sys"), &d).is_none(), "{p:?}");
        }
        assert_eq!(d.count(), 3);
    }
}

#[cfg(test)]
mod sec004a_probe_tests {
    use super::*;

    fn drops() -> DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        DropLog::new(tx)
    }

    #[test]
    fn winbin_harvest_smb_argv_preserves_credentials_and_validates_paths() {
        let d = drops();
        let user = "ad min;$(id)";
        let password = "p w;$(id)`x`";
        let domain = "CO RP;$(id)";
        let w = Win { host: "10.0.0.5".into(), user: user.into(), password: password.into(), domain: domain.into(), hash: String::new() };
        let (program, args) = smbclient_get_argv(&w, "C$\\Program Files\\*.sys", Path::new("/tmp/out dir/x.sys"), &d).unwrap();
        assert_eq!(program, "smbclient");
        assert_eq!(args, vec![
            "//10.0.0.5/C$".to_string(), "-u".to_string(), user.to_string(),
            "-p".to_string(), password.to_string(), "-d".to_string(), domain.to_string(),
            "-N".to_string(), "-c".to_string(), "get \"Program Files\\*.sys\" \"/tmp/out dir/x.sys\"".to_string(),
        ]);
        assert_eq!(args.iter().filter(|a| *a == password).count(), 1);
        assert_eq!(args.iter().filter(|a| *a == domain).count(), 1);

        let hash = "aad3b435b51404ee:deadbeef";
        let wh = Win { host: "h.example".into(), user: "admin".into(), password: "ignored".into(), domain: String::new(), hash: hash.into() };
        let auth = smb_auth_args(&wh, &d).unwrap();
        assert_eq!(auth, vec!["-u".to_string(), "admin".to_string(), "--hash".to_string(), hash.to_string()]);
        assert!(auth.iter().all(|a| a != "ignored"));

        let before = d.count();
        for p in ["C$\\bad\";id.sys", "C$\\$(id).sys", "C$\\a\nb.sys", "C$\\\\Windows"] {
            assert!(smbclient_get_argv(&w, p, Path::new("/tmp/x.sys"), &d).is_none(), "{p:?}");
        }
        assert_eq!(d.count(), before + 4);
    }
}
