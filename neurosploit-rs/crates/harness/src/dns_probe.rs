//! Deterministic DNS reconnaissance probe.
//!
//! Extracts DNS facts before agents run: zone transfer (AXFR), subdomain
//! enumeration, SPF/DKIM/DMARC record analysis, DNSSEC validation, reverse
//! DNS, NS/MX/SOA/TXT record enumeration. All read-only, non-destructive.

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub value: String,
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct SpfAnalysis {
    pub raw: String,
    pub policy: String,
    pub includes: Vec<String>,
    pub permissive: bool,
}

#[derive(Debug, Clone)]
pub struct DmarcAnalysis {
    pub raw: String,
    pub policy: String,
    pub pct: u8,
    pub rua: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DkimInfo {
    pub selector: String,
    pub key_type: String,
    pub key_bits: Option<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct DnsFacts {
    pub records: Vec<DnsRecord>,
    pub spf: Option<SpfAnalysis>,
    pub dmarc: Option<DmarcAnalysis>,
    pub dkim: Vec<DkimInfo>,
    pub zone_transfer: Option<String>,
    pub dnssec: bool,
    pub loot: Vec<String>,
    pub evidence: String,
}

const DKIM_SELECTORS: &[&str] = &["google", "default", "selector1", "selector2", "k1", "dkim", "mail", "s1", "s2"];
const RECORD_TYPES: &[&str] = &["SOA", "NS", "MX", "TXT", "A", "AAAA"];

pub fn parse_dig_output(output: &str) -> Vec<DnsRecord> {
    let mut records = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with(";;") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0].trim_end_matches('.').to_string();
        let ttl = parts[1].parse::<u32>().ok();
        let (record_type, value_start) = if parts.len() >= 5 && (parts[2] == "IN" || parts[2] == "CH" || parts[2] == "HS") {
            (parts[3].to_string(), 4)
        } else if ttl.is_some() {
            (parts[2].to_string(), 3)
        } else {
            continue;
        };
        let value = parts[value_start..].join(" ").trim_end_matches('.').to_string();
        if value.is_empty() {
            continue;
        }
        records.push(DnsRecord { name, record_type, value, ttl });
    }
    records
}

pub fn parse_spf(txt_records: &[String]) -> Option<SpfAnalysis> {
    let spf_record = txt_records.iter().find(|r| {
        let lower = r.to_lowercase();
        lower.starts_with("v=spf1") || lower.contains("v=spf1")
    })?;

    let raw = spf_record.clone();
    let lower = raw.to_lowercase();

    let mut includes = Vec::new();
    for part in lower.split_whitespace() {
        if let Some(inc) = part.strip_prefix("include:") {
            includes.push(inc.to_string());
        } else if let Some(redir) = part.strip_prefix("redirect=") {
            includes.push(format!("redirect:{}", redir));
        }
    }

    let policy = if lower.contains("-all") {
        "reject".to_string()
    } else if lower.contains("~all") {
        "softfail".to_string()
    } else if lower.contains("?all") {
        "neutral".to_string()
    } else if lower.contains("+all") {
        "pass".to_string()
    } else {
        "unknown".to_string()
    };

    let permissive = lower.contains("~all") || lower.contains("?all") || lower.contains("+all") || !lower.contains("all");

    Some(SpfAnalysis { raw, policy, includes, permissive })
}

pub fn parse_dmarc(txt_records: &[String]) -> Option<DmarcAnalysis> {
    let dmarc_record = txt_records.iter().find(|r| {
        let lower = r.to_lowercase();
        lower.starts_with("v=dmarc1") || lower.contains("v=dmarc1")
    })?;

    let raw = dmarc_record.clone();
    let lower = raw.to_lowercase();

    let mut policy = "none".to_string();
    let mut pct: u8 = 100;
    let mut rua = Vec::new();

    for part in lower.split(';') {
        let part = part.trim();
        if let Some(p) = part.strip_prefix("p=") {
            policy = p.trim().to_string();
        } else if let Some(p) = part.strip_prefix("pct=") {
            pct = p.trim().parse().unwrap_or(100);
        } else if let Some(r) = part.strip_prefix("rua=") {
            for addr in r.split(',') {
                rua.push(addr.trim().to_string());
            }
        }
    }

    Some(DmarcAnalysis { raw, policy, pct, rua })
}

pub fn parse_dkim_selector(output: &str, selector: &str) -> Option<DkimInfo> {
    let output = output.trim();
    if output.is_empty() || output.contains("NXDOMAIN") || output.contains("SERVFAIL") || output.contains("no servers") {
        return None;
    }

    let lower = output.to_lowercase();
    let key_type = if lower.contains("k=rsa") {
        "rsa".to_string()
    } else if lower.contains("k=ed25519") {
        "ed25519".to_string()
    } else {
        "unknown".to_string()
    };

    let key_bits = if let Some(p_start) = lower.find("p=") {
        let p_val = &output[p_start + 2..];
        let p_end = p_val.find(';').unwrap_or(p_val.len());
        let p_key = p_val[..p_end].trim().replace('"', "").replace(' ', "");
        if !p_key.is_empty() {
            let decoded_len = (p_key.len() * 3) / 4;
            Some((decoded_len * 8) as u16)
        } else {
            None
        }
    } else {
        None
    };

    Some(DkimInfo { selector: selector.to_string(), key_type, key_bits })
}

use crate::drop_log::{DropLog, DropReason};
use crate::host_url_value_policy::{reject, safe_host, safe_url, url_host};

fn dns_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn dns_owner(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.split('.').all(dns_label)
}

fn valid_domain(s: &str) -> bool {
    safe_host(s) || dns_owner(s)
}

fn valid_nameserver(s: &str) -> bool {
    safe_host(s.trim_end_matches('.')) || dns_owner(s.trim_end_matches('.'))
}

pub fn zone_transfer_command(
    domain: &str,
    nameserver: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !valid_domain(domain) || !valid_nameserver(nameserver) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    Some((
        "dig",
        vec![
            "axfr".into(),
            format!("@{nameserver}"),
            domain.into(),
            "+noall".into(),
            "+answer".into(),
            "+nocmd".into(),
        ],
    ))
}

pub fn record_query_command(
    domain: &str,
    record_type: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !valid_domain(domain) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    if !RECORD_TYPES.contains(&record_type) {
        reject(drops, DropReason::UnsafeValue);
        return None;
    }
    Some((
        "dig",
        vec![domain.into(), record_type.into(), "+short".into()],
    ))
}

pub fn reverse_dns_command(ip: &str, drops: &DropLog) -> Option<(&'static str, Vec<String>)> {
    if !safe_host(ip) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    Some(("dig", vec!["-x".into(), ip.into(), "+short".into()]))
}

pub fn dnssec_check_command(domain: &str, drops: &DropLog) -> Option<(&'static str, Vec<String>)> {
    if !valid_domain(domain) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    Some((
        "dig",
        vec![domain.into(), "DNSKEY".into(), "+dnssec".into(), "+short".into()],
    ))
}

pub fn dkim_query_command(
    domain: &str,
    selector: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !valid_domain(domain) || !dns_owner(selector) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let owner = format!("{selector}._domainkey.{domain}");
    if !dns_owner(&owner) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    Some(("dig", vec![owner, "TXT".into(), "+short".into()]))
}

pub fn subdomain_enum_command(
    domain: &str,
    drops: &DropLog,
) -> Option<Vec<(&'static str, Vec<String>)>> {
    if !safe_host(domain) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let url = format!("https://crt.sh/?q=%.{}&output=json", url_host(domain));
    if !safe_url(&url) {
        reject(drops, DropReason::UnsafeUrl);
        return None;
    }
    Some(vec![
        ("curl", vec!["-s".into(), url]),
        ("grep", vec!["-oP".into(), "\"name_value\":\"[^\"]+\"".into()]),
        ("cut", vec!["-d\"".into(), "-f4".into()]),
    ])
}

/// `sort -u` is Rust glue after the crt.sh pipeline, not a spawned stage.
pub fn parse_crt_names(output: &str) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for l in output.lines() {
        let l = l.trim();
        if !l.is_empty() {
            set.insert(l.to_string());
        }
    }
    set.into_iter().collect()
}

pub async fn probe_dns<F, Fut>(
    domain: &str,
    nameservers: &[String],
    _timeout_secs: u64,
    drops: &DropLog,
    runner: F,
) -> DnsFacts
where
    F: Fn((String, Vec<String>)) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let mut facts = DnsFacts::default();
    let mut evidence_lines: Vec<String> = Vec::new();

    // 1. Query all standard record types
    for rtype in RECORD_TYPES {
        let Some(cmd) = record_query_command(domain, rtype, drops) else { continue };
        if let Some(output) = runner((cmd.0.to_string(), cmd.1)).await {
            if !output.trim().is_empty() {
                evidence_lines.push(format!("[{}] {}: {}", rtype, domain, output.trim()));
                for line in output.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with(';') {
                        continue;
                    }
                    facts.records.push(DnsRecord {
                        name: domain.to_string(),
                        record_type: rtype.to_string(),
                        value: line.to_string(),
                        ttl: None,
                    });
                }
            }
        }
    }

    // Collect TXT values for SPF/DMARC parsing
    let txt_values: Vec<String> = facts.records.iter()
        .filter(|r| r.record_type == "TXT")
        .map(|r| r.value.trim_matches('"').to_string())
        .collect();

    // 2. Parse SPF
    if let Some(spf) = parse_spf(&txt_values) {
        if spf.permissive {
            facts.loot.push(format!(
                "dns:spf-permissive:{} — SPF uses {} (spoofable)",
                domain, spf.policy
            ));
        }
        evidence_lines.push(format!("[SPF] policy={} permissive={} includes={:?}", spf.policy, spf.permissive, spf.includes));
        facts.spf = Some(spf);
    } else {
        facts.loot.push(format!("dns:no-spf:{} — no SPF record", domain));
        evidence_lines.push("[SPF] no record found".to_string());
    }

    // 3. Query DMARC
    let dmarc_cmd = record_query_command(&format!("_dmarc.{}", domain), "TXT", drops);
    let dmarc_out = match dmarc_cmd {
        Some((p, a)) => runner((p.to_string(), a)).await,
        None => None,
    };
    if let Some(dmarc_output) = dmarc_out {
        let dmarc_txts: Vec<String> = dmarc_output.lines()
            .map(|l| l.trim().trim_matches('"').to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if let Some(dmarc) = parse_dmarc(&dmarc_txts) {
            if dmarc.policy == "none" {
                facts.loot.push(format!("dns:dmarc-none:{} — DMARC policy is none", domain));
            }
            evidence_lines.push(format!("[DMARC] policy={} pct={} rua={:?}", dmarc.policy, dmarc.pct, dmarc.rua));
            facts.dmarc = Some(dmarc);
        } else {
            facts.loot.push(format!("dns:no-dmarc:{} — no DMARC record", domain));
            evidence_lines.push("[DMARC] no record found".to_string());
        }
    } else {
        facts.loot.push(format!("dns:no-dmarc:{} — no DMARC record", domain));
        evidence_lines.push("[DMARC] query failed".to_string());
    }

    // 4. Zone transfer attempts
    let ns_records: Vec<String> = if nameservers.is_empty() {
        facts.records.iter()
            .filter(|r| r.record_type == "NS")
            .map(|r| r.value.clone())
            .collect()
    } else {
        nameservers.to_vec()
    };

    for ns in &ns_records {
        let Some(cmd) = zone_transfer_command(domain, ns, drops) else { continue };
        if let Some(output) = runner((cmd.0.to_string(), cmd.1)).await {
            let trimmed = output.trim();
            if !trimmed.is_empty() && !trimmed.contains("Transfer failed") && !trimmed.contains("connection refused") && !trimmed.contains("; Transfer size") {
                let axfr_records = parse_dig_output(trimmed);
                if !axfr_records.is_empty() {
                    facts.zone_transfer = Some(trimmed.to_string());
                    facts.loot.push(format!("dns:axfr:{}@{} — zone transfer ALLOWED", domain, ns));
                    evidence_lines.push(format!("[AXFR] {} allowed transfer ({} records)", ns, axfr_records.len()));
                    for rec in &axfr_records {
                        if rec.record_type == "A" || rec.record_type == "AAAA" {
                            facts.loot.push(format!("dns:subdomain:{}.{} — {}", rec.name, domain, rec.value));
                        }
                    }
                    break;
                }
            }
        }
    }

    // 5. DNSSEC check
    let dnssec_out = match dnssec_check_command(domain, drops) {
        Some((p, a)) => runner((p.to_string(), a)).await,
        None => None,
    };
    if let Some(output) = dnssec_out {
        let trimmed = output.trim();
        facts.dnssec = !trimmed.is_empty() && !trimmed.contains("NXDOMAIN") && !trimmed.contains("SERVFAIL");
        if !facts.dnssec {
            facts.loot.push(format!("dns:no-dnssec:{} — DNSSEC not enabled", domain));
        }
        evidence_lines.push(format!("[DNSSEC] enabled={}", facts.dnssec));
    } else {
        facts.loot.push(format!("dns:no-dnssec:{} — DNSSEC not enabled", domain));
        evidence_lines.push("[DNSSEC] check failed".to_string());
    }

    // 6. DKIM selector probing
    for selector in DKIM_SELECTORS {
        let Some(cmd) = dkim_query_command(domain, selector, drops) else { continue };
        if let Some(output) = runner((cmd.0.to_string(), cmd.1)).await {
            if let Some(info) = parse_dkim_selector(&output, selector) {
                evidence_lines.push(format!("[DKIM] selector={} type={} bits={:?}", selector, info.key_type, info.key_bits));
                facts.dkim.push(info);
            }
        }
    }

    // 7. Reverse DNS on A records
    let a_records: Vec<String> = facts.records.iter()
        .filter(|r| r.record_type == "A")
        .map(|r| r.value.clone())
        .collect();
    for ip in &a_records {
        let Some(cmd) = reverse_dns_command(ip, drops) else { continue };
        if let Some(output) = runner((cmd.0.to_string(), cmd.1)).await {
            let rdns = output.trim().to_string();
            if !rdns.is_empty() && !rdns.contains("NXDOMAIN") {
                evidence_lines.push(format!("[rDNS] {} -> {}", ip, rdns));
                facts.records.push(DnsRecord {
                    name: ip.clone(),
                    record_type: "PTR".to_string(),
                    value: rdns,
                    ttl: None,
                });
            }
        }
    }

    facts.evidence = evidence_lines.join("\n");
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dig_a_record() {
        let output = "example.com.\t\t300\tIN\tA\t93.184.216.34\n";
        let records = parse_dig_output(output);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type, "A");
        assert_eq!(records[0].value, "93.184.216.34");
        assert_eq!(records[0].ttl, Some(300));
    }

    #[test]
    fn parse_dig_mx_record() {
        let output = "example.com.\t3600\tIN\tMX\t10 mail.example.com.\n";
        let records = parse_dig_output(output);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type, "MX");
        assert_eq!(records[0].value, "10 mail.example.com");
    }

    #[test]
    fn parse_dig_txt_record() {
        let output = "example.com.\t3600\tIN\tTXT\t\"v=spf1 include:_spf.google.com ~all\"\n";
        let records = parse_dig_output(output);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type, "TXT");
        assert!(records[0].value.contains("v=spf1"));
    }

    #[test]
    fn parse_dig_skips_comments() {
        let output = ";; ANSWER SECTION:\n;; comment\nexample.com.\t300\tIN\tA\t1.2.3.4\n";
        let records = parse_dig_output(output);
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn parse_dig_multiple_records() {
        let output = "example.com.\t300\tIN\tA\t1.2.3.4\nexample.com.\t300\tIN\tA\t5.6.7.8\n";
        let records = parse_dig_output(output);
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn spf_strict_reject() {
        let txts = vec!["v=spf1 include:_spf.google.com -all".to_string()];
        let spf = parse_spf(&txts).unwrap();
        assert_eq!(spf.policy, "reject");
        assert!(!spf.permissive);
    }

    #[test]
    fn spf_permissive_softfail() {
        let txts = vec!["v=spf1 include:_spf.google.com ~all".to_string()];
        let spf = parse_spf(&txts).unwrap();
        assert_eq!(spf.policy, "softfail");
        assert!(spf.permissive);
    }

    #[test]
    fn spf_permissive_pass_all() {
        let txts = vec!["v=spf1 +all".to_string()];
        let spf = parse_spf(&txts).unwrap();
        assert_eq!(spf.policy, "pass");
        assert!(spf.permissive);
    }

    #[test]
    fn spf_extracts_includes() {
        let txts = vec!["v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all".to_string()];
        let spf = parse_spf(&txts).unwrap();
        assert_eq!(spf.includes.len(), 2);
        assert!(spf.includes.contains(&"_spf.google.com".to_string()));
        assert!(spf.includes.contains(&"spf.protection.outlook.com".to_string()));
    }

    #[test]
    fn spf_extracts_redirect() {
        let txts = vec!["v=spf1 redirect=_spf.example.com".to_string()];
        let spf = parse_spf(&txts).unwrap();
        assert!(spf.includes.iter().any(|i| i.contains("redirect:")));
    }

    #[test]
    fn spf_no_record_returns_none() {
        let txts = vec!["some random txt record".to_string()];
        assert!(parse_spf(&txts).is_none());
    }

    #[test]
    fn dmarc_policy_none() {
        let txts = vec!["v=DMARC1; p=none; rua=mailto:dmarc@example.com".to_string()];
        let dmarc = parse_dmarc(&txts).unwrap();
        assert_eq!(dmarc.policy, "none");
        assert_eq!(dmarc.rua.len(), 1);
    }

    #[test]
    fn dmarc_policy_reject() {
        let txts = vec!["v=DMARC1; p=reject; pct=100".to_string()];
        let dmarc = parse_dmarc(&txts).unwrap();
        assert_eq!(dmarc.policy, "reject");
        assert_eq!(dmarc.pct, 100);
    }

    #[test]
    fn dmarc_extracts_rua() {
        let txts = vec!["v=DMARC1; p=quarantine; rua=mailto:a@x.com,mailto:b@x.com".to_string()];
        let dmarc = parse_dmarc(&txts).unwrap();
        assert_eq!(dmarc.rua.len(), 2);
    }

    #[test]
    fn dmarc_no_record_returns_none() {
        let txts = vec!["not a dmarc record".to_string()];
        assert!(parse_dmarc(&txts).is_none());
    }

    #[test]
    fn dkim_parses_rsa_key() {
        let output = "\"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w\"";
        let info = parse_dkim_selector(output, "google").unwrap();
        assert_eq!(info.selector, "google");
        assert_eq!(info.key_type, "rsa");
    }

    #[test]
    fn dkim_nxdomain_returns_none() {
        assert!(parse_dkim_selector("NXDOMAIN", "default").is_none());
    }

    #[test]
    fn dkim_empty_returns_none() {
        assert!(parse_dkim_selector("", "default").is_none());
    }

    fn drops() -> DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        DropLog::new(tx)
    }

    #[test]
    fn zone_transfer_command_format() {
        let d = drops();
        let (p, a) = zone_transfer_command("example.com", "ns1.example.com", &d).unwrap();
        assert_eq!(p, "dig");
        assert!(a.contains(&"axfr".to_string()));
        assert!(a.contains(&"@ns1.example.com".to_string()));
        assert!(a.contains(&"example.com".to_string()));
    }

    #[test]
    fn record_query_command_format() {
        let d = drops();
        let (p, a) = record_query_command("example.com", "MX", &d).unwrap();
        assert_eq!(p, "dig");
        assert!(a.contains(&"example.com".to_string()));
        assert!(a.contains(&"MX".to_string()));
        assert!(a.contains(&"+short".to_string()));
    }

    #[test]
    fn reverse_dns_command_format() {
        let d = drops();
        let (p, a) = reverse_dns_command("1.2.3.4", &d).unwrap();
        assert_eq!(p, "dig");
        assert!(a.contains(&"-x".to_string()));
        assert!(a.contains(&"1.2.3.4".to_string()));
    }

    #[test]
    fn dnssec_check_command_format() {
        let d = drops();
        let (p, a) = dnssec_check_command("example.com", &d).unwrap();
        assert_eq!(p, "dig");
        assert!(a.contains(&"DNSKEY".to_string()));
        assert!(a.contains(&"+dnssec".to_string()));
    }

    #[test]
    fn dkim_query_command_preserves_owner_as_one_element() {
        let d = drops();
        let (p, a) = dkim_query_command("example.com", "google", &d).unwrap();
        assert_eq!(p, "dig");
        assert_eq!(a[0], "google._domainkey.example.com");
        assert_eq!(a[1], "TXT");
    }

    #[test]
    fn crt_sh_pipeline_is_argv_stages_and_rust_dedup() {
        let d = drops();
        let stages = subdomain_enum_command("example.com", &d).unwrap();
        assert_eq!(stages.len(), 3);
        assert_eq!(stages[0].0, "curl");
        assert_eq!(stages[1].0, "grep");
        assert_eq!(stages[2].0, "cut");
        assert_eq!(stages[0].1[1], "https://crt.sh/?q=%.example.com&output=json");
        assert_eq!(parse_crt_names("b\na\nb\n"), vec!["a", "b"]);
    }

    #[test]
    fn raw_ipv6_crt_url_brackets_once() {
        let d = drops();
        let raw = subdomain_enum_command("::1", &d).unwrap();
        assert_eq!(raw[0].1[1], "https://crt.sh/?q=%.[::1]&output=json");
        let br = subdomain_enum_command("[fd00::1]", &d).unwrap();
        assert_eq!(br[0].1[1], "https://crt.sh/?q=%.[fd00::1]&output=json");
    }

    #[test]
    fn hostile_dns_domains_drop_without_building() {
        let d = drops();
        assert!(record_query_command("example.com;id", "A", &d).is_none());
        assert!(zone_transfer_command("example.com", "ns$(id)", &d).is_none());
        assert!(subdomain_enum_command("bad\"host", &d).is_none());
        assert_eq!(d.count(), 3);
    }

    #[tokio::test]
    async fn probe_dns_axfr_success_produces_loot() {
        let d = drops();
        let runner = |(program, args): (String, Vec<String>)| async move {
            let cmd = format!("{program} {}", args.join(" "));
            if cmd.contains("axfr") {
                Some("sub.example.com.\t300\tIN\tA\t10.0.0.1\nmail.example.com.\t300\tIN\tA\t10.0.0.2\n".to_string())
            } else if cmd.contains("+short") && cmd.contains("NS") {
                Some("ns1.example.com\n".to_string())
            } else if cmd.contains("+short") && cmd.contains("TXT") && cmd.contains("_dmarc") {
                Some("\"v=DMARC1; p=reject\"".to_string())
            } else if cmd.contains("+short") && cmd.contains("TXT") {
                Some("\"v=spf1 -all\"".to_string())
            } else if cmd.contains("+short") && cmd.contains("A") && !cmd.contains("AAAA") {
                Some("93.184.216.34".to_string())
            } else if cmd.contains("DNSKEY") {
                Some("257 3 13 key...".to_string())
            } else if cmd.contains("_domainkey") {
                None
            } else if cmd.contains("-x") {
                Some("host.example.com.".to_string())
            } else {
                None
            }
        };
        let facts = probe_dns("example.com", &[], 10, &d, runner).await;
        assert!(facts.zone_transfer.is_some());
        assert!(facts.loot.iter().any(|l| l.contains("axfr") && l.contains("ALLOWED")));
    }

    #[tokio::test]
    async fn probe_dns_permissive_spf_produces_loot() {
        let d = drops();
        let runner = |(program, args): (String, Vec<String>)| async move {
            let cmd = format!("{program} {}", args.join(" "));
            if cmd.contains("+short") && cmd.contains("TXT") && !cmd.contains("_dmarc") && !cmd.contains("_domainkey") {
                Some("\"v=spf1 include:_spf.google.com ~all\"".to_string())
            } else if cmd.contains("_dmarc") {
                Some("\"v=DMARC1; p=reject\"".to_string())
            } else if cmd.contains("DNSKEY") {
                Some("257 3 13 key...".to_string())
            } else {
                None
            }
        };
        let facts = probe_dns("example.com", &[], 10, &d, runner).await;
        assert!(facts.spf.is_some());
        assert!(facts.spf.as_ref().unwrap().permissive);
        assert!(facts.loot.iter().any(|l| l.contains("spf-permissive")));
    }

    #[tokio::test]
    async fn probe_dns_no_dmarc_produces_loot() {
        let d = drops();
        let runner = |(program, args): (String, Vec<String>)| async move {
            let cmd = format!("{program} {}", args.join(" "));
            if cmd.contains("_dmarc") {
                Some("".to_string())
            } else if cmd.contains("+short") && cmd.contains("TXT") && !cmd.contains("_domainkey") {
                Some("\"v=spf1 -all\"".to_string())
            } else if cmd.contains("DNSKEY") {
                Some("".to_string())
            } else {
                None
            }
        };
        let facts = probe_dns("example.com", &[], 10, &d, runner).await;
        assert!(facts.dmarc.is_none());
        assert!(facts.loot.iter().any(|l| l.contains("no-dmarc")));
    }

    #[tokio::test]
    async fn probe_dns_no_dnssec_produces_loot() {
        let d = drops();
        let runner = |(program, args): (String, Vec<String>)| async move {
            let cmd = format!("{program} {}", args.join(" "));
            if cmd.contains("DNSKEY") {
                Some("".to_string())
            } else if cmd.contains("_dmarc") {
                Some("\"v=DMARC1; p=reject\"".to_string())
            } else if cmd.contains("+short") && cmd.contains("TXT") && !cmd.contains("_domainkey") {
                Some("\"v=spf1 -all\"".to_string())
            } else {
                None
            }
        };
        let facts = probe_dns("example.com", &[], 10, &d, runner).await;
        assert!(!facts.dnssec);
        assert!(facts.loot.iter().any(|l| l.contains("no-dnssec")));
    }

    #[tokio::test]
    async fn probe_dns_collects_evidence() {
        let d = drops();
        let runner = |(program, args): (String, Vec<String>)| async move {
            let cmd = format!("{program} {}", args.join(" "));
            if cmd.contains("+short") && cmd.contains("A") && !cmd.contains("AAAA") && !cmd.contains("_dmarc") && !cmd.contains("_domainkey") {
                Some("1.2.3.4".to_string())
            } else if cmd.contains("DNSKEY") {
                Some("257 3 13 key".to_string())
            } else {
                None
            }
        };
        let facts = probe_dns("example.com", &[], 10, &d, runner).await;
        assert!(!facts.evidence.is_empty());
    }
}
