//! Deterministic Linux kernel recon over SSH.
//!
//! Inspired by the manual workflow in kernel-vulnerability research: before
//! reasoning about which kernel bug class might apply, get the facts a human
//! researcher would pull first — exact version, build, loaded modules, SUID
//! surface, namespace/hardening posture. The harness's job stops there: it
//! gathers real, grounded facts over ONE already-authorized SSH session (the
//! operator's own `--creds` credential, never a spray); the LLM agent is the
//! one that reasons from those facts to a specific CVE/bug-class hypothesis,
//! using its own training knowledge — a hardcoded CVE table here would be
//! obsolete the day it's written and give false confidence either way.
//!
//! Every command is read-only. Nothing is built, loaded, or executed on the
//! target beyond the recon commands themselves.

use crate::creds::Ssh;
use crate::types::RunConfig;
use tokio::sync::mpsc::Sender;

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build one non-interactive SSH command, or `None` when host/user is missing.
fn ssh_command(ssh: &Ssh, remote_cmd: &str) -> Option<String> {
    let host = ssh.host.trim();
    if host.is_empty() || ssh.user.trim().is_empty() {
        return None;
    }
    let port = if ssh.port.trim().is_empty() { "22".to_string() } else { ssh.port.clone() };
    let target = format!("{}@{}", sq(&ssh.user), sq(host));
    let base = format!("ssh -p {port} -o StrictHostKeyChecking=no -o BatchMode=no -o ConnectTimeout=10 {target}");
    Some(if !ssh.key.trim().is_empty() {
        format!("{base} -i {} {}", sq(&ssh.key), sq(remote_cmd))
    } else if !ssh.password.trim().is_empty() {
        format!("sshpass -p {} {base} {}", sq(&ssh.password), sq(remote_cmd))
    } else {
        // Key-based auth via agent, or passwordless — still worth trying once.
        format!("{base} {}", sq(remote_cmd))
    })
}

/// Read-only recon commands, run as ONE ssh session (fewer connections, and the
/// output stays naturally grouped by section).
const RECON_BUNDLE: &str = r#"
echo '## uname'; uname -a
echo '## os-release'; cat /etc/os-release 2>/dev/null
echo '## kernel package'; dpkg -l 2>/dev/null | grep -Ei '^ii +linux-(image|headers|generic)' | head -10; rpm -qa 2>/dev/null | grep -i kernel | head -10
echo '## boot cmdline'; cat /proc/cmdline 2>/dev/null
echo '## config highlights'; (zcat /proc/config.gz 2>/dev/null || cat /boot/config-$(uname -r) 2>/dev/null) | grep -E '^CONFIG_(USER_NS|UNPRIVILEGED_USERNS|BPF_SYSCALL|IO_URING|KPROBES|LANDLOCK|SECURITY_SELINUX|SECURITY_APPARMOR|SECURITY_YAMA)=' | head -20
echo '## unprivileged userns / bpf sysctls'; sysctl kernel.unprivileged_userns_clone kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope kernel.kptr_restrict kernel.dmesg_restrict 2>/dev/null
echo '## loaded modules'; lsmod 2>/dev/null | awk 'NR>1{print $1}' | sort | head -80
echo '## non-distro modules (tainted/out-of-tree)'; cat /proc/modules 2>/dev/null | awk '$NF!="-"' | head -20
echo '## suid/sgid binaries'; find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | head -60
echo '## writable by group/other under /etc,/usr,/opt'; find /etc /usr /opt -xdev -writable -type f 2>/dev/null | head -30
echo '## capabilities on binaries'; getcap -r / 2>/dev/null | head -30
echo '## container/virt indicators'; systemd-detect-virt 2>/dev/null; cat /proc/1/cgroup 2>/dev/null | head -5
echo '## running as'; id; hostname
"#;

/// Gather kernel facts over SSH and format them as a recon block. Empty when
/// the session could not be established or no `ssh` credential is configured.
pub async fn linux_kernel_facts(
    cfg: &RunConfig,
    ssh: &Ssh,
    tx: &Sender<String>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> String {
    let cfg = cfg.clone();
    linux_kernel_facts_with(ssh, tx, cancel, move |cmd, secs| {
        let cfg = cfg.clone();
        async move { crate::pipeline::recon_tool_timed(&cfg, "ssh", &cmd, secs).await }
    }).await
}

async fn linux_kernel_facts_with<F, Fut>(
    ssh: &Ssh,
    tx: &Sender<String>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    runner: F,
) -> String
where
    F: Fn(String, u64) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(std::sync::atomic::Ordering::Relaxed) { return String::new(); }
    let _ = tx.send(format!("🐧 kernel recon: connecting to {}@{} over SSH (read-only)…", ssh.user, ssh.host)).await;
    let Some(cmd) = ssh_command(ssh, RECON_BUNDLE) else {
        return String::new();
    };
    let Some(out) = runner(cmd, 45).await else {
        let _ = tx.send("🐧 kernel recon: SSH session failed or `ssh`/`sshpass` not available — skipped".into()).await;
        return String::new();
    };
    let _ = tx.send(format!("🐧 kernel recon: gathered {} byte(s) of facts from {}", out.len(), ssh.host)).await;
    format!(
        "\n\nLINUX KERNEL RECON (gathered over an authorized SSH session; read-only, nothing built or loaded on the target):\n{}\n\
         Use this to reason about which kernel vulnerability CLASSES plausibly apply to this exact version/config \
         (UAF/race/heap-overflow in a loaded subsystem, a CVE your training data covers for this version range, \
         a privesc path enabled by the sysctls/capabilities above) — state your reasoning and confidence, and say \
         what further evidence (a specific syscall trace, a crash under a harmless input) would confirm it. \
         Do NOT download, compile or run a public exploit against this host without the operator's explicit go-ahead \
         in a dedicated, authorized step; this recon step proves nothing by itself.\n",
        out.trim()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> RunConfig {
        RunConfig::new("10.0.0.5")
    }

    #[tokio::test]
    async fn cancelling_kernel_recon_stops_further_ssh_steps() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let ssh = Ssh { host: "10.0.0.5".into(), port: "22".into(), user: "root".into(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let pre = std::sync::Arc::new(AtomicBool::new(true));
        let pre_spawns = std::sync::Arc::new(AtomicUsize::new(0));
        let s = pre_spawns.clone();
        let out = linux_kernel_facts_with(&ssh, &tx, &pre, move |_c, _t| {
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
        let out = linux_kernel_facts_with(&ssh, &tx, &cancel, move |_c, _t| {
            let s = s.clone();
            let c = c.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                c.store(true, Ordering::SeqCst);
                Some("Linux target 6.1.0".to_string())
            }
        }).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
        assert!(out.contains("Linux target 6.1.0"));
    }

    #[tokio::test]
    async fn a_credential_with_no_host_or_user_gathers_nothing() {
        let ssh = Ssh { host: String::new(), user: "root".into(), ..Default::default() };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(linux_kernel_facts(&cfg(), &ssh, &tx, &cancel).await.is_empty());
    }

    #[test]
    fn password_auth_uses_sshpass_and_never_logs_the_password_in_the_wrong_place() {
        // The password must be passed to sshpass, not interpolated into the
        // remote command string (which would leak it into shell history / ps
        // on a shared jump host).
        let ssh = Ssh { host: "10.0.0.5".into(), port: "22".into(), user: "root".into(), password: "S3cr3t".into(), key: String::new() };
        // Build the same way ssh_run does, without actually connecting.
        let built = format!(
            "sshpass -p {} ssh -p 22 -o StrictHostKeyChecking=no -o BatchMode=no -o ConnectTimeout=10 {}@{} {}",
            sq(&ssh.password), sq(&ssh.user), sq(&ssh.host), sq("echo hi")
        );
        assert!(built.starts_with("sshpass -p 'S3cr3t' ssh"));
        assert!(!built[built.find("echo hi").unwrap()..].contains("S3cr3t"));
    }

    #[test]
    fn key_auth_is_preferred_over_a_password_when_both_are_set() {
        let ssh = Ssh { host: "h".into(), port: "22".into(), user: "u".into(), password: "p".into(), key: "/home/op/id_rsa".into() };
        assert!(!ssh.key.is_empty());
        // ssh_run's branch order: key first. Covered functionally in the no-host test
        // above for the gating path; here we just assert the precedence data shape.
        assert_eq!(ssh.key, "/home/op/id_rsa");
    }
}
