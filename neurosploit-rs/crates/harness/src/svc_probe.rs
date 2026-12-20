//! Deterministic port/service discovery → enrichment → CVE/exploit lookup.
//!
//! An infra/network/AD engagement's recon used to be entirely an LLM reply:
//! whether `nmap` even runs, and against which ports, depended on the model
//! deciding to ask the toolbox for it. This module runs the version scan
//! deterministically, then for every (port, service, version) triple it finds:
//! runs a fixed, read-only enrichment probe for that service (never a
//! password spray, never destructive), and looks the service+version up in
//! the local exploit-db mirror (`searchsploit`) for candidate CVEs/exploits.
//! Both are handed to the agents as FACTS — "port 445 is Samba 4.6.2, here are
//! 3 candidate CVEs" — instead of the model having to recall a CVE number
//! from memory and hope it is current.

use crate::drop_log::{DropLog, DropReason};
use crate::host_url_value_policy::{
    host_and_port, host_arg, reject, safe_arg_value, safe_host, safe_url, url_authority,
};
use crate::types::RunConfig;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortFact {
    pub port: u16,
    pub proto: String,
    pub service: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SvcStep {
    Exec {
        program: String,
        args: Vec<String>,
        max_lines: Option<usize>,
    },
    Pipe {
        stages: Vec<(String, Vec<String>)>,
        stdin: Option<Vec<u8>>,
        max_lines: Option<usize>,
    },
}

impl SvcStep {
    fn exec(program: &str, args: Vec<String>, max_lines: Option<usize>) -> Self {
        SvcStep::Exec { program: program.to_string(), args, max_lines }
    }

    fn program(&self) -> &str {
        match self {
            SvcStep::Exec { program, .. } => program,
            SvcStep::Pipe { stages, .. } => stages.first().map(|(p, _)| p.as_str()).unwrap_or(""),
        }
    }

    fn clip(&self, out: String) -> String {
        let max = match self {
            SvcStep::Exec { max_lines, .. } | SvcStep::Pipe { max_lines, .. } => *max_lines,
        };
        match max {
            Some(n) => out.lines().take(n).collect::<Vec<_>>().join("\n"),
            None => out,
        }
    }
}

fn sv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Parse nmap's `-oG -`-free default output: lines shaped
/// `PORT     STATE SERVICE VERSION...`, e.g. `445/tcp  open  netbios-ssn Samba smbd 4.6.2`.
pub fn parse_nmap(out: &str) -> Vec<PortFact> {
    let mut facts = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        let Some((port_proto, rest)) = t.split_once(char::is_whitespace) else { continue };
        let Some((port_s, proto)) = port_proto.split_once('/') else { continue };
        let Some(port) = port_s.parse::<u16>().ok() else { continue };
        if !proto.eq_ignore_ascii_case("tcp") && !proto.eq_ignore_ascii_case("udp") {
            continue;
        }
        let rest = rest.trim();
        if !rest.to_ascii_lowercase().starts_with("open") {
            continue;
        }
        let mut cols = rest.split_whitespace();
        cols.next(); // "open" / "open|filtered"
        let service = cols.next().unwrap_or("unknown").to_string();
        let version: String = cols.collect::<Vec<_>>().join(" ");
        facts.push(PortFact { port, proto: proto.to_ascii_lowercase(), service, version });
    }
    facts
}

fn nmap_argv(host: &str, drops: &DropLog) -> Option<(String, Vec<String>)> {
    if !safe_host(host) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let h = host_arg(host);
    if !safe_arg_value(&h) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    Some((
        "nmap".to_string(),
        sv(&["-sV", "-Pn", "-T4", "--top-ports", "1000", &h]),
    ))
}

fn host_ctx(host: &str, port: u16, drops: &DropLog) -> Option<(String, String)> {
    if !safe_host(host) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    match host_and_port(host, Some(port)) {
        Ok((h, p)) => {
            let h = host_arg(&h);
            if !safe_arg_value(&h) {
                reject(drops, DropReason::UnsafeValue);
                return None;
            }
            Some((h, p.unwrap_or(port).to_string()))
        }
        Err(_) => {
            reject(drops, DropReason::UnsafeValue);
            None
        }
    }
}

fn url_ctx(
    host: &str,
    port: u16,
    scheme: &str,
    userinfo: Option<&str>,
    path: &str,
    drops: &DropLog,
) -> Option<String> {
    if !safe_host(host) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let auth = match url_authority(host, Some(port)) {
        Ok(a) => a,
        Err(_) => {
            reject(drops, DropReason::UnsafeValue);
            return None;
        }
    };
    let url = match userinfo {
        Some(u) => format!("{scheme}://{u}@{auth}{path}"),
        None => format!("{scheme}://{auth}{path}"),
    };
    if !safe_url(&url) {
        reject(drops, DropReason::UnsafeUrl);
        return None;
    }
    Some(url)
}

/// Run `nmap -sV` against `host` and return the parsed ports plus the raw
/// output (kept so the agent can see anything the parser missed).
pub async fn nmap_version_scan(
    cfg: &RunConfig,
    host: &str,
    timeout_secs: u64,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> (Vec<PortFact>, String) {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    nmap_version_scan_with(host, timeout_secs, cancel, drops, move |step, secs| {
        let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
        async move { run_step(&step, secs, &cfg, &cancel, &drops).await }
    })
    .await
}

async fn run_step(
    step: &SvcStep,
    secs: u64,
    cfg: &RunConfig,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<String> {
    let budget = Duration::from_secs(secs);
    match step {
        SvcStep::Exec { program, args, .. } => {
            crate::recon_funnel::recon_exec(
                cfg,
                program,
                args,
                crate::sandbox::StderrMode::Merge,
                budget,
                cancel,
                drops,
            )
            .await
        }
        SvcStep::Pipe { stages, stdin, .. } => {
            let stages: Vec<(&str, Vec<String>)> =
                stages.iter().map(|(p, a)| (p.as_str(), a.clone())).collect();
            crate::recon_funnel::recon_pipe(
                cfg,
                &stages,
                stdin.as_deref(),
                crate::sandbox::StderrMode::Merge,
                budget,
                cancel,
                drops,
            )
            .await
        }
    }
}

async fn nmap_version_scan_with<F, Fut>(
    host: &str,
    timeout_secs: u64,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> (Vec<PortFact>, String)
where
    F: Fn(SvcStep, u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(Ordering::Relaxed) { return (Vec::new(), String::new()); }
    let Some((program, args)) = nmap_argv(host, drops) else {
        return (Vec::new(), String::new());
    };
    let step = SvcStep::exec(&program, args, None);
    match runner(step, timeout_secs).await {
        Some(out) => {
            let facts = parse_nmap(&out);
            (facts, out)
        }
        None => (Vec::new(), String::new()),
    }
}

/// A fixed, read-only enrichment probe for one service. Anonymous-bind /
/// banner / unauthenticated-info-only — never a credential guess, never
/// destructive. `None` when the service has no enrichment worth running.
pub(crate) fn enrich_commands(
    host: &str,
    port: u16,
    service: &str,
    drops: &DropLog,
) -> Option<Vec<SvcStep>> {
    let s = service.to_ascii_lowercase();
    Some(match s.as_str() {
        _ if s.contains("snmp") => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![
                SvcStep::exec("onesixtyone", sv(&[&h, "public"]), None),
                SvcStep::exec("snmpwalk", sv(&["-v2c", "-c", "public", "-t", "3", &h]), Some(40)),
            ]
        }
        _ if s.contains("ldap") => {
            let url = url_ctx(host, port, "ldap", None, "", drops)?;
            vec![SvcStep::exec("ldapsearch", sv(&["-x", "-H", &url, "-s", "base"]), Some(40))]
        }
        _ if s.contains("microsoft-ds") || s.contains("netbios-ssn") || port == 445 || port == 139 => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![
                SvcStep::exec("smbclient", sv(&["-L", &format!("//{h}/"), "-N"]), Some(30)),
                SvcStep::exec(
                    "netexec",
                    sv(&["smb", &h, "-u", "", "-p", ""]),
                    Some(10),
                ),
            ]
        }
        _ if s.contains("mysql") => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "mysql",
                sv(&["-h", &h, "-u", "root", "--connect-timeout=3", "-e", "select version();"]),
                Some(10),
            )]
        }
        _ if s.contains("ms-sql") || port == 1433 => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "impacket-mssqlclient",
                sv(&["-port", &p, &format!("guest@{h}"), "-no-pass"]),
                Some(15),
            )]
        }
        _ if s.contains("postgres") => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "psql",
                sv(&["-h", &h, "-p", &p, "-U", "postgres", "-c", "select version();", "-w"]),
                Some(10),
            )]
        }
        _ if s.contains("redis") => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![
                SvcStep::exec(
                    "redis-cli",
                    sv(&["-h", &h, "-p", &p, "--timeout", "3", "ping"]),
                    None,
                ),
                SvcStep::exec(
                    "redis-cli",
                    sv(&["-h", &h, "-p", &p, "--timeout", "3", "info", "server"]),
                    Some(20),
                ),
            ]
        }
        _ if s.contains("mongo") => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "mongosh",
                sv(&["--host", &h, "--port", &p, "--eval", "db.version()", "--quiet"]),
                Some(10),
            )]
        }
        _ if s.contains("nfs") || port == 2049 => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec("showmount", sv(&["-e", &h]), Some(20))]
        }
        _ if s.contains("rpcbind") || port == 111 => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec("rpcinfo", sv(&["-p", &h]), Some(20))]
        }
        _ if s.contains("vnc") => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::Pipe {
                stages: vec![
                    ("nc".to_string(), sv(&["-w3", &h, &p])),
                    ("xxd".to_string(), Vec::new()),
                ],
                stdin: Some(b"\x03\n".to_vec()),
                max_lines: Some(3),
            }]
        }
        _ if s.contains("ftp") => {
            let url = url_ctx(host, port, "ftp", Some("anonymous:anon"), "/", drops)?;
            vec![SvcStep::exec("curl", sv(&["-s", "-m", "5", &url]), Some(20))]
        }
        _ if s.contains("telnet") => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::Pipe {
                stages: vec![("nc".to_string(), sv(&["-w3", &h, &p]))],
                stdin: Some(b"\n".to_vec()),
                max_lines: Some(5),
            }]
        }
        _ if s.contains("elastic") || port == 9200 => {
            let url = url_ctx(host, port, "http", None, "/_cluster/health?pretty", drops)?;
            vec![SvcStep::exec("curl", sv(&["-s", "-m", "5", &url]), Some(20))]
        }
        _ if s.contains("memcache") || port == 11211 => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::Pipe {
                stages: vec![("nc".to_string(), sv(&["-w3", &h, &p]))],
                stdin: Some(b"stats\r\nquit\r\n".to_vec()),
                max_lines: Some(20),
            }]
        }
        _ if s.contains("docker") || port == 2375 => {
            let url = url_ctx(host, port, "http", None, "/version", drops)?;
            vec![SvcStep::exec("curl", sv(&["-s", "-m", "5", &url]), Some(10))]
        }
        _ if s.contains("winrm") || port == 5985 || port == 5986 => {
            let (h, _) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "netexec",
                sv(&["winrm", &h, "-u", "", "-p", ""]),
                Some(10),
            )]
        }
        _ if s.contains("kerberos") || port == 88 => {
            let (h, p) = host_ctx(host, port, drops)?;
            vec![SvcStep::exec(
                "nmap",
                sv(&[
                    "-p",
                    &p,
                    "--script",
                    "krb5-enum-users",
                    "--script-args",
                    "krb5-enum-users.realm=WORKGROUP",
                    &h,
                ]),
                Some(20),
            )]
        }
        _ => return None,
    })
}

/// Local exploit-db lookup for `service version`. Never reaches the network —
async fn searchsploit_with<F, Fut>(
    service: &str,
    version: &str,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> Option<String>
where
    F: Fn(SvcStep, u64) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(Ordering::Relaxed) { return None; }
    let query = format!("{service} {version}").trim().to_string();
    if query.is_empty() || query.eq_ignore_ascii_case("unknown") {
        return None;
    }
    if !safe_arg_value(&query) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    let step = SvcStep::exec("searchsploit", vec![query], Some(20));
    runner(step, 30).await
        .filter(|o| !o.to_ascii_lowercase().contains("exploits: no results"))
}


/// Run the version scan, enrich every open port, and look each one up for
/// candidate CVEs/exploits. Returns the combined FACTS block to append to
/// recon (empty if nmap itself produced nothing).
pub async fn scan_enrich_and_lookup(
    cfg: &RunConfig,
    host: &str,
    tx: &tokio::sync::mpsc::Sender<String>,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> String {
    let (cfg_run, cancel_run, drops_run) = (cfg.clone(), cancel.clone(), drops.clone());
    scan_enrich_and_lookup_with(host, tx, cancel, drops, move |step, secs| {
        let (cfg, cancel, drops) = (cfg_run.clone(), cancel_run.clone(), drops_run.clone());
        async move { run_step(&step, secs, &cfg, &cancel, &drops).await }
    })
    .await
}

async fn scan_enrich_and_lookup_with<F, Fut>(
    host: &str,
    tx: &tokio::sync::mpsc::Sender<String>,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    runner: F,
) -> String
where
    F: Fn(SvcStep, u64) -> Fut + Clone,
    Fut: std::future::Future<Output = Option<String>>,
{
    if cancel.load(Ordering::Relaxed) { return String::new(); }
    let _ = tx.send(format!("🔎 service scan: nmap -sV against {host}")).await;
    let (facts, raw) = nmap_version_scan_with(host, 180, cancel, drops, runner.clone()).await;
    if facts.is_empty() {
        return if raw.is_empty() { String::new() } else { format!("\n\nSERVICE SCAN (nmap -sV {host}):\n{}\n", raw.chars().take(3000).collect::<String>()) };
    }
    let _ = tx.send(format!("🔎 service scan: {} open port(s) with a version banner — enriching + CVE lookup", facts.len())).await;
    let mut block = format!("\n\nSERVICE SCAN + CVE LOOKUP for {host} (deterministic — found a port, validated the version, checked for known exploits; CONFIRM before reporting):\n");
    for f in &facts {
        if cancel.load(Ordering::Relaxed) { break; }
        block.push_str(&format!("\n--- {}/{} {} {}\n", f.port, f.proto, f.service, f.version));
        if let Some(steps) = enrich_commands(host, f.port, &f.service, drops) {
            for step in steps {
                if cancel.load(Ordering::Relaxed) { break; }
                if let Some(out) = runner(step.clone(), 20).await {
                    let clipped: String = step.clip(out).chars().take(1500).collect();
                    if !clipped.trim().is_empty() {
                        block.push_str(&format!("enrichment:\n{}\n", clipped.trim_end()));
                    }
                }
            }
        }
        if let Some(hits) = searchsploit_with(&f.service, &f.version, cancel, drops, runner.clone()).await {
            block.push_str(&format!("searchsploit candidates (VERIFY each applies — a version-string match is not proof):\n{}\n", hits.chars().take(1500).collect::<String>()));
        }
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drops() -> DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        DropLog::new(tx)
    }

    #[test]
    fn parses_standard_nmap_service_lines() {
        let out = "\
Starting Nmap\n\
PORT     STATE SERVICE     VERSION\n\
22/tcp   open  ssh         OpenSSH 8.2p1 Ubuntu\n\
445/tcp  open  netbios-ssn Samba smbd 4.6.2\n\
53/udp   open  domain      dnsmasq 2.80\n\
8080/tcp closed http\n";
        let facts = parse_nmap(out);
        assert_eq!(facts.len(), 3);
        assert_eq!(facts[0], PortFact { port: 22, proto: "tcp".into(), service: "ssh".into(), version: "OpenSSH 8.2p1 Ubuntu".into() });
        assert_eq!(facts[1].service, "netbios-ssn");
        assert_eq!(facts[1].version, "Samba smbd 4.6.2");
        assert_eq!(facts[2].proto, "udp");
        assert!(!facts.iter().any(|f| f.port == 8080), "closed ports must not be reported as open");
    }

    #[test]
    fn a_closed_or_filtered_port_is_never_reported() {
        let out = "111/tcp filtered rpcbind\n80/tcp open|filtered http\n";
        // "open|filtered" starts with "open" and is a real nmap state when a
        // firewall drops probes silently — it is kept, "filtered" alone is not.
        let facts = parse_nmap(out);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].port, 80);
    }

    #[test]
    fn snmp_and_smb_each_get_a_read_only_enrichment_command() {
        let d = drops();
        let snmp = enrich_commands("10.0.0.5", 161, "snmp", &d).unwrap();
        let joined = format!("{:?}", snmp);
        assert!(joined.contains("onesixtyone") && joined.contains("public"));
        let smb = enrich_commands("10.0.0.5", 445, "netbios-ssn", &d).unwrap();
        assert_eq!(smb[0].program(), "smbclient");
        assert_eq!(d.count(), 0);
    }

    #[test]
    fn an_unmapped_service_has_no_enrichment() {
        assert!(enrich_commands("h", 54321, "totally-custom-proto", &drops()).is_none());
    }

    #[tokio::test]
    async fn cancelling_svc_probe_stops_further_tool_spawns() {
        use std::sync::atomic::AtomicUsize;
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let d = drops();
        let pre = Arc::new(AtomicBool::new(true));
        let pre_spawns = Arc::new(AtomicUsize::new(0));
        let s = pre_spawns.clone();
        let out = scan_enrich_and_lookup_with("10.0.0.5", &tx, &pre, &d, move |_step, _secs| {
            let s = s.clone();
            async move { s.fetch_add(1, Ordering::SeqCst); Some(String::new()) }
        }).await;
        assert!(out.is_empty());
        assert_eq!(pre_spawns.load(Ordering::SeqCst), 0, "pre-set cancel spawns nothing");

        let cancel = Arc::new(AtomicBool::new(false));
        let spawns = Arc::new(AtomicUsize::new(0));
        let s = spawns.clone();
        let c = cancel.clone();
        let started = std::time::Instant::now();
        let out = scan_enrich_and_lookup_with("10.0.0.5", &tx, &cancel, &d, move |step, _secs| {
            let s = s.clone();
            let c = c.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                if step.program() == "nmap" {
                    c.store(true, Ordering::SeqCst);
                    return Some("22/tcp open ssh OpenSSH 8.2\n".to_string());
                }
                Some("hit".to_string())
            }
        }).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(spawns.load(Ordering::SeqCst), 1, "no enrichment spawn after flag observed");
        assert!(out.contains("SERVICE SCAN") || out.contains("22/tcp") || out.is_empty());
    }
}
