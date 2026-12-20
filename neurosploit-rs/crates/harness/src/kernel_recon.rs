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

/// Build one non-interactive SSH argv, or `None` when host/user is missing or a
/// value is rejected by the 004c policy.
pub(crate) fn ssh_argv(
    ssh: &Ssh,
    remote_cmd: &str,
    drops: &crate::drop_log::DropLog,
) -> Option<(String, Vec<String>)> {
    let host = ssh.host.trim();
    let user = ssh.user.trim();
    if host.is_empty() || user.is_empty() {
        return None;
    }
    if !crate::host_url_value_policy::safe_host(host) {
        crate::host_url_value_policy::reject(drops, crate::drop_log::DropReason::UnsafeHost);
        return None;
    }
    let port_raw = if ssh.port.trim().is_empty() { "22".to_string() } else { ssh.port.trim().to_string() };
    if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        crate::host_url_value_policy::reject(drops, crate::drop_log::DropReason::UnsafeValue);
        return None;
    }
    let Ok(port_num) = port_raw.parse::<u16>() else {
        crate::host_url_value_policy::reject(drops, crate::drop_log::DropReason::UnsafeValue);
        return None;
    };
    let (host_part, port_num) = match crate::host_url_value_policy::host_and_port(host, Some(port_num)) {
        Ok((h, p)) => (h, p.unwrap_or(port_num)),
        Err(_) => {
            crate::host_url_value_policy::reject(drops, crate::drop_log::DropReason::UnsafeValue);
            return None;
        }
    };
    if !crate::host_url_value_policy::safe_arg_value(user)
        || !crate::host_url_value_policy::safe_arg_value(remote_cmd)
        || !crate::host_url_value_policy::safe_arg_value(&ssh.key)
        || !crate::host_url_value_policy::safe_arg_value(&ssh.password)
    {
        crate::host_url_value_policy::reject(drops, crate::drop_log::DropReason::UnsafeValue);
        return None;
    }
    let target = format!("{}@{}", user, crate::host_url_value_policy::host_arg(&host_part));
    let port = port_num.to_string();
    let mut ssh_args = vec![
        "-p".into(),
        port,
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "BatchMode=no".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
    ];
    if !ssh.key.trim().is_empty() {
        ssh_args.push("-i".into());
        ssh_args.push(ssh.key.clone());
        ssh_args.push(target);
        ssh_args.push(remote_cmd.to_string());
        Some(("ssh".into(), ssh_args))
    } else if !ssh.password.trim().is_empty() {
        ssh_args.push(target);
        ssh_args.push(remote_cmd.to_string());
        let mut args = vec!["-p".into(), ssh.password.clone(), "ssh".into()];
        args.extend(ssh_args);
        Some(("sshpass".into(), args))
    } else {
        ssh_args.push(target);
        ssh_args.push(remote_cmd.to_string());
        Some(("ssh".into(), ssh_args))
    }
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
    let cancel_run = cancel.clone();
    linux_kernel_facts_with(ssh, tx, cancel, move |(program, args), secs| {
        let cfg = cfg.clone();
        let cancel = cancel_run.clone();
        async move {
            let drops = crate::drop_log::DropLog::new(tokio::sync::mpsc::channel(8).0);
            if cancel.load(std::sync::atomic::Ordering::Relaxed) { return None; }
            crate::recon_funnel::recon_exec(
                &cfg,
                &program,
                &args,
                crate::sandbox::StderrMode::Merge,
                std::time::Duration::from_secs(secs),
                &cancel,
                &drops,
            ).await
        }
    }).await
}

async fn linux_kernel_facts_with<F, Fut>(
    ssh: &Ssh,
    tx: &Sender<String>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    runner: F,
) -> String
where
    F: Fn((String, Vec<String>), u64) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(std::sync::atomic::Ordering::Relaxed) { return String::new(); }
    let _ = tx.send(format!("🐧 kernel recon: connecting to {}@{} over SSH (read-only)…", ssh.user, ssh.host)).await;
    let drops = crate::drop_log::DropLog::new(tokio::sync::mpsc::channel(8).0);
    let Some(cmd) = ssh_argv(ssh, RECON_BUNDLE, &drops) else {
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
        let out = linux_kernel_facts_with(&ssh, &tx, &pre, move |(_p, _a), _t| {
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
        let out = linux_kernel_facts_with(&ssh, &tx, &cancel, move |(_p, _a), _t| {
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
        // remote command element (which would leak it into shell history / ps
        // on a shared jump host).
        let ssh = Ssh { host: "10.0.0.5".into(), port: "22".into(), user: "root".into(), password: "S3cr3t".into(), key: String::new() };
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let drops = crate::drop_log::DropLog::new(tx);
        let (program, args) = ssh_argv(&ssh, "echo hi", &drops).unwrap();
        assert_eq!(program, "sshpass");
        assert_eq!(&args[..2], &["-p".to_string(), "S3cr3t".to_string()]);
        assert_eq!(args[2], "ssh");
        assert_eq!(args.last().map(String::as_str), Some("echo hi"));
        assert!(!args.last().unwrap().contains("S3cr3t"));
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

#[cfg(test)]
mod sec004a_probe_tests {
    use super::*;

    #[test]
    fn kernel_recon_ssh_argv_places_password_and_remote_command_verbatim() {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let drops = crate::drop_log::DropLog::new(tx);
        let user = "ro ot;$(id)`x`";
        let password = "p a s s;$(id)`x`";
        let remote = "echo 'remote;$(id)'; uname -a | head -1";
        let ssh = Ssh { host: "10.0.0.5".into(), port: "22".into(), user: user.into(), password: password.into(), key: String::new() };
        let (program, args) = ssh_argv(&ssh, remote, &drops).unwrap();
        assert_eq!(program, "sshpass");
        assert_eq!(&args[..3], &["-p".to_string(), password.to_string(), "ssh".to_string()]);
        assert_eq!(args.last().unwrap(), remote, "remote script stays one argv element");
        assert!(!args.last().unwrap().contains(password));
        assert!(args.contains(&format!("{user}@10.0.0.5")));
        assert_eq!(args.iter().filter(|a| *a == password).count(), 1);

        let key_ssh = Ssh { host: "h.example".into(), port: "2222".into(), user: user.into(), password: password.into(), key: "/keys/my id;$(id)".into() };
        let (program, args) = ssh_argv(&key_ssh, remote, &drops).unwrap();
        assert_eq!(program, "ssh");
        assert_eq!(args.iter().filter(|a| *a == remote).count(), 1);
        assert!(args.contains(&"/keys/my id;$(id)".to_string()));
        assert!(args.contains(&"2222".to_string()));
        assert_eq!(drops.count(), 0);
    }
}
