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
use crate::types::RunConfig;
use std::path::Path;
use tokio::sync::mpsc::Sender;

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Directories worth a quick listing: third-party drivers and services, not the
/// entire System32 tree (noisy, mostly Microsoft-signed, nothing to gain).
const CANDIDATE_DIRS: &[&str] = &[
    "C$\\Windows\\System32\\drivers",
    "C$\\Program Files\\*\\*.sys",
    "C$\\Program Files (x86)\\*\\*.sys",
    "C$\\Windows\\Temp\\*.dll",
];

const MAX_HARVESTED: usize = 6;

fn smb_auth(win: &Win) -> String {
    if !win.hash.trim().is_empty() {
        format!("-u {} --hash {}", sq(&win.user), sq(&win.hash))
    } else {
        format!("-u {} -p {}", sq(&win.user), sq(&win.password))
    }
}

/// List `.sys`/`.dll` candidates via `netexec`'s SMB spider (one lightweight
/// listing call, no files transferred yet).
async fn list_candidates(
    cfg: &RunConfig,
    win: &Win,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Vec<String> {
    let cfg = cfg.clone();
    list_candidates_with(win, cancel, move |tool, cmd, secs| {
        let cfg = cfg.clone();
        async move { crate::pipeline::recon_tool_timed(&cfg, &tool, &cmd, secs).await }
    }).await
}

async fn list_candidates_with<F, Fut>(
    win: &Win,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    runner: F,
) -> Vec<String>
where
    F: Fn(String, String, u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(std::sync::atomic::Ordering::Relaxed) { return Vec::new(); }
    let host = win.host.trim();
    if host.is_empty() || win.user.trim().is_empty() {
        return Vec::new();
    }
    let auth = smb_auth(win);
    let domain = if win.domain.trim().is_empty() { String::new() } else { format!(" -d {}", sq(&win.domain)) };
    // A directory listing over the admin share — read-only, no download yet.
    let cmd = format!(
        "netexec smb {} {auth}{domain} -M spider_plus -o DOWNLOAD_FLAG=false MAX_FILE_SIZE=5000000 \
         STATS_FILE=/tmp/.ns_spider.json 2>&1 || smbclient -L //{} {auth}{domain} -N 2>&1",
        sq(host), sq(host)
    );
    let spider_out = runner("netexec".to_string(), cmd, 120).await.unwrap_or_default();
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
        for dir in CANDIDATE_DIRS {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) { break; }
            let (share, pattern) = dir.splitn(2, '\\').collect::<Vec<_>>()
                .split_first()
                .map(|(s, r)| (*s, r.join("\\")))
                .unwrap_or(("C$", dir.to_string()));
            let ls_cmd = format!(
                "smbclient //{} {auth}{domain} -N -c {} 2>&1",
                sq(&format!("{host}/{share}")),
                sq(&format!("ls \"{pattern}\"")),
            );
            if let Some(ls_out) = runner("smbclient".to_string(), ls_cmd, 30).await {
                for l in ls_out.lines() {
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
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> bool {
    let cfg = cfg.clone();
    fetch_one_with(win, remote_path, dest, cancel, move |tool, cmd, secs| {
        let cfg = cfg.clone();
        async move { crate::pipeline::recon_tool_timed(&cfg, &tool, &cmd, secs).await }
    }).await
}

async fn fetch_one_with<F, Fut>(
    win: &Win,
    remote_path: &str,
    dest: &Path,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    runner: F,
) -> bool
where
    F: Fn(String, String, u64) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(std::sync::atomic::Ordering::Relaxed) { return false; }
    let host = win.host.trim();
    let auth = smb_auth(win);
    let domain = if win.domain.trim().is_empty() { String::new() } else { format!(" -d {}", sq(&win.domain)) };
    // remote_path is a Windows path like "C$\Windows\System32\drivers\acme.sys";
    // split into share + in-share path for smbclient's `get`.
    let Some((share, rest)) = remote_path.splitn(2, '\\').collect::<Vec<_>>().split_first().map(|(s, r)| (*s, r.join("\\"))) else { return false };
    let cmd = format!(
        "smbclient //{} {auth}{domain} -N -c {} 2>&1",
        sq(&format!("{host}/{share}")),
        sq(&format!("get \"{rest}\" \"{}\"", dest.display()))
    );
    runner("smbclient".to_string(), cmd, 60).await
        .map(|o| dest.is_file() && !o.to_ascii_lowercase().contains("no such file"))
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
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    drops: &crate::drop_log::DropLog,
) -> String {
    let cfg_run = cfg.clone();
    harvest_and_analyze_with(cfg, win, work_dir, tx, cancel, drops, move |tool, cmd, secs| {
        let cfg = cfg_run.clone();
        async move { crate::pipeline::recon_tool_timed(&cfg, &tool, &cmd, secs).await }
    }).await
}

async fn harvest_and_analyze_with<F, Fut>(
    cfg: &RunConfig,
    win: &Win,
    work_dir: &Path,
    tx: &Sender<String>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    drops: &crate::drop_log::DropLog,
    runner: F,
) -> String
where
    F: Fn(String, String, u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<String>>,
{
    let _ = tx.send(format!("🪟 binary harvest: listing driver/service candidates on {} over SMB…", win.host)).await;
    let candidates = list_candidates_with(win, cancel, runner.clone()).await;
    if cancel.load(std::sync::atomic::Ordering::Relaxed) { return String::new(); }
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
        if cancel.load(std::sync::atomic::Ordering::Relaxed) { break; }
        let name = remote.rsplit(['\\', '/']).next().unwrap_or(remote).to_string();
        let local = dest_dir.join(crate::artifact::sanitize_name(&name));
        if !fetch_one_with(win, remote, &local, cancel, runner.clone()).await {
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

    #[test]
    fn smb_auth_prefers_a_hash_for_pass_the_hash() {
        let w = Win { host: "h".into(), user: "admin".into(), password: "ignored".into(), domain: "".into(), hash: "aad3b435b51404eeaad3b435b51404ee:deadbeef".into() };
        let a = smb_auth(&w);
        assert!(a.contains("--hash") && !a.contains("ignored"));
    }

    #[test]
    fn smb_auth_falls_back_to_password() {
        let w = Win { host: "h".into(), user: "admin".into(), password: "S3cr3t".into(), domain: "CORP".into(), hash: "".into() };
        assert!(smb_auth(&w).contains("S3cr3t") && !smb_auth(&w).contains("--hash"));
    }

    #[tokio::test]
    async fn a_credential_with_no_host_lists_nothing() {
        let w = Win { host: String::new(), user: "admin".into(), ..Default::default() };
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(list_candidates(&cfg(), &w, &cancel).await.is_empty());
    }

    #[tokio::test]
    async fn cancelling_winbin_harvest_stops_further_fetches() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let w = Win { host: "10.0.0.5".into(), user: "admin".into(), password: "S3cr3t".into(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let d = std::env::temp_dir().join(format!("ns-winharvest-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (dtx, _drx) = tokio::sync::mpsc::channel(8);
        let drops = crate::drop_log::DropLog::new(dtx);

        let pre = std::sync::Arc::new(AtomicBool::new(true));
        let pre_spawns = std::sync::Arc::new(AtomicUsize::new(0));
        let s = pre_spawns.clone();
        let out = harvest_and_analyze_with(&cfg(), &w, &d, &tx, &pre, &drops, move |_t, _c, _secs| {
            let s = s.clone();
            async move { s.fetch_add(1, Ordering::SeqCst); Some(String::new()) }
        }).await;
        assert!(out.is_empty());
        assert_eq!(pre_spawns.load(Ordering::SeqCst), 0);

        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let spawns = std::sync::Arc::new(AtomicUsize::new(0));
        let s = spawns.clone();
        let c = cancel.clone();
        let started = std::time::Instant::now();
        let out = harvest_and_analyze_with(&cfg(), &w, &d, &tx, &cancel, &drops, move |tool, _cmd, _secs| {
            let s = s.clone();
            let c = c.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                if tool == "netexec" {
                    return Some("C$\\Windows\\System32\\drivers\\a.sys\nC$\\Windows\\System32\\drivers\\b.sys\n".to_string());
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

    #[tokio::test]
    async fn harvest_is_a_noop_when_there_is_nothing_to_fetch() {
        let w = Win { host: String::new(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let d = std::env::temp_dir().join(format!("ns-winharvest-{}", std::process::id()));
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (dtx, _drx) = tokio::sync::mpsc::channel(8);
        let drops = crate::drop_log::DropLog::new(dtx);
        assert!(harvest_and_analyze(&cfg(), &w, &d, &tx, &cancel, &drops).await.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
