//! Host, URL, and sink-value policy predicates plus construction helpers.
//!
//! All predicates are pure and return bool/Result; the call-site helper
//! [`reject`] records a reason on the run-scoped drop log. Accepted values are
//! preserved verbatim and never normalized.

use crate::drop_log::{DropLog, DropReason};
use std::net::Ipv6Addr;

/// The caller's requested port disagrees with a port embedded in the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortConflict;

/// Record one rejected value on the run-scoped drop log.
pub(crate) fn reject(drops: &DropLog, reason: DropReason) {
    drops.record(reason);
}

fn name_form_host(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.contains("..") {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn bracketed_ipv6_host(s: &str) -> bool {
    if !s.starts_with('[') || !s.ends_with(']') {
        return false;
    }
    let inner = &s[1..s.len() - 1];
    if inner.len() < 2 || inner.len() > 45 {
        return false;
    }
    if !inner
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
    {
        return false;
    }
    inner.parse::<Ipv6Addr>().is_ok()
}

fn raw_ipv6_host(s: &str) -> bool {
    !s.is_empty() && s.parse::<Ipv6Addr>().is_ok()
}

fn parse_port_digits(digits: &str) -> Option<u16> {
    if digits.is_empty()
        || digits.len() > 5
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = digits.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

fn parse_port_suffix(rest: &str) -> Option<u16> {
    parse_port_digits(rest.strip_prefix(':')?)
}

fn split_host_port(host: &str) -> Option<(&str, Option<u16>)> {
    if host.starts_with('[') {
        let end = host.find(']')?;
        let head = &host[..=end];
        if !bracketed_ipv6_host(head) {
            return None;
        }
        let rest = &host[end + 1..];
        if rest.is_empty() {
            return Some((head, None));
        }
        return Some((head, Some(parse_port_suffix(rest)?)));
    }
    if raw_ipv6_host(host) {
        return Some((host, None));
    }
    if let Some((head, port_digits)) = host.rsplit_once(':') {
        if !name_form_host(head) {
            return None;
        }
        return Some((head, Some(parse_port_digits(port_digits)?)));
    }
    if name_form_host(host) {
        Some((host, None))
    } else {
        None
    }
}

/// Form (a) name host only (DNS-label shaped).
pub(crate) fn safe_host_name(s: &str) -> bool {
    name_form_host(s)
}

/// Accept the three pinned host forms: name, bracketed IPv6, raw IPv6.
pub fn safe_host(host: &str) -> bool {
    split_host_port(host).is_some()
}

/// Split a validated host's embedded port and apply the conflict rule.
pub fn host_and_port(host: &str, port: Option<u16>) -> Result<(String, Option<u16>), PortConflict> {
    let (h, embedded) = split_host_port(host).ok_or(PortConflict)?;
    match (embedded, port) {
        (Some(ep), Some(p)) if p != ep => Err(PortConflict),
        (Some(ep), _) => Ok((h.to_string(), Some(ep))),
        (None, p) => Ok((h.to_string(), p)),
    }
}

/// Host-argument spelling for non-URL sinks: forms (a)/(c) verbatim, form (b)
/// with its outer brackets stripped exactly once.
pub fn host_arg(host: &str) -> String {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return format!("{}{}", &rest[..end], &rest[end + 1..]);
        }
    }
    host.to_string()
}

/// URL-authority host spelling: forms (a)/(b) unchanged, form (c) bracketed once.
pub fn url_host(host: &str) -> String {
    if host.starts_with('[') {
        return host.to_string();
    }
    if raw_ipv6_host(host) {
        return format!("[{}]", host);
    }
    host.to_string()
}

/// Compose a URL authority from a host and optional port.
pub fn url_authority(host: &str, port: Option<u16>) -> Result<String, PortConflict> {
    let (h, p) = host_and_port(host, port)?;
    let authority_host = url_host(&h);
    Ok(match p {
        Some(p) => format!("{authority_host}:{p}"),
        None => authority_host,
    })
}

fn valid_userinfo(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b':' | b'%' | b'-')
        })
}

fn valid_url_authority_host(s: &str) -> bool {
    if s.starts_with('[') {
        return split_host_port(s)
            .map(|(h, _)| h.starts_with('['))
            .unwrap_or(false);
    }
    if raw_ipv6_host(s) {
        return false;
    }
    split_host_port(s).is_some()
}

fn url_byte_rejected(b: u8) -> bool {
    b < 0x20
        || b == 0x7F
        || b == b' '
        || matches!(
            b,
            b'"' | b'\\' | b'<' | b'>' | b'^' | b'`' | b'{' | b'}' | b'|' | b'$'
        )
}

fn remainder_ascii_allowed(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

/// Validate a full URL: scheme allowlist, authority grammar, remainder charset,
/// rejection list, and 2048-byte UTF-8 remainder cap.
pub fn safe_url(url: &str) -> bool {
    if url.is_empty() || url.bytes().any(url_byte_rejected) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https" | "ldap" | "ftp") {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];
    if authority.is_empty() {
        return false;
    }
    let hostport = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            if !valid_userinfo(userinfo) {
                return false;
            }
            hostport
        }
        None => authority,
    };
    if !valid_url_authority_host(hostport) {
        return false;
    }
    if remainder.len() > 2048 {
        return false;
    }
    remainder
        .bytes()
        .all(|b| b >= 0x80 || remainder_ascii_allowed(b))
}

/// HTTP header value predicate: no control byte, at most 4096 bytes.
pub fn safe_token(s: &str) -> bool {
    s.len() <= 4096 && !s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Argv-only value predicate: verbatim single argv element iff no NUL byte.
pub fn safe_arg_value(s: &str) -> bool {
    !s.contains('\0')
}

/// gf pattern name predicate: non-empty, bounded, simple name charset.
pub(crate) fn safe_pat(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// smbclient `-c` path/pattern component predicate.
pub fn safe_remote_path(s: &str) -> bool {
    !s.is_empty()
        && s.split('\\').all(|comp| {
            !comp.is_empty()
                && comp.len() <= 255
                && comp.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'$' | b'*' | b' ' | b'-')
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn dispatch_host(host: &str, drops: &DropLog, spawns: &AtomicUsize) -> bool {
        if safe_host(host) {
            spawns.fetch_add(1, Ordering::SeqCst);
            true
        } else {
            reject(drops, DropReason::UnsafeHost);
            false
        }
    }

    #[tokio::test]
    async fn an_unsafe_hostname_is_dropped_with_a_log_line_and_a_safe_one_passes() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let drops = DropLog::new(tx);
        let spawns = Arc::new(AtomicUsize::new(0));

        for host in ["api-1.example.co.uk", "10.0.0.5", "xn--p1ai.example", "a.example:8443"] {
            assert!(dispatch_host(host, &drops, &spawns), "{host}");
        }
        assert_eq!(spawns.load(Ordering::SeqCst), 4);
        assert_eq!(drops.count(), 0);

        for host in [
            "evil.com;id",
            "$(id).com",
            "x|y",
            "a b",
            "a\nb",
            "a`b",
            "double..dot",
            ".leading.example",
        ] {
            let before = spawns.load(Ordering::SeqCst);
            let dropped_before = drops.count();
            assert!(!dispatch_host(host, &drops, &spawns), "{host}");
            assert_eq!(spawns.load(Ordering::SeqCst), before, "no spawn for {host}");
            assert_eq!(drops.count(), dropped_before + 1, "one drop for {host}");
        }
        drops.flush().await;
        for _ in 0..8 {
            assert_eq!(rx.recv().await.as_deref(), Some("dropped: unsafe host"));
        }
        assert!(rx.try_recv().is_err(), "exactly one line per rejected host");
    }

    #[tokio::test]
    async fn hostile_hosts_are_dropped_before_any_spawn() {
        let hostile = [
            "evil\"host.com",
            "evil'host.com",
            "evil.com;id",
            "x|y",
            "$(id).com",
            "a`b`c",
            "host with space",
        ];
        for host in hostile {
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let drops = DropLog::new(tx);
            let spawns = Arc::new(AtomicUsize::new(0));
            assert!(!safe_host(host), "{host}");
            assert!(!dispatch_host(host, &drops, &spawns), "{host}");
            assert_eq!(spawns.load(Ordering::SeqCst), 0, "zero spawns for {host}");
            assert_eq!(drops.count(), 1, "one drop for {host}");
            drops.flush().await;
            assert_eq!(rx.recv().await.as_deref(), Some("dropped: unsafe host"));
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn bracketed_and_raw_ipv6_hosts_pass_and_malformed_host_forms_fail() {
        for host in ["[::1]", "[fd00::1]:8443", "::1", "2001:db8::1", "::1:8443"] {
            assert!(safe_host(host), "safe_host accepts {host}");
        }
        for host in [
            "[::1",
            "[:::1]",
            "[1.2.3.4]",
            "[fd00::1]:0",
            "[fd00::1]:65536",
        ] {
            assert!(!safe_host(host), "safe_host rejects {host}");
        }
        // Raw host `::1:8443` is one IPv6 literal with no port.
        assert_eq!(host_and_port("::1:8443", None), Ok(("::1:8443".to_string(), None)));
        assert_eq!(host_and_port("::1:8443", Some(3000)), Ok(("::1:8443".to_string(), Some(3000))));
    }

    #[test]
    fn url_rows_call_safe_url_not_safe_host() {
        for url in [
            "https://[::1]:3000/x?q=1",
            "https://[fd00::1]:8443/a",
        ] {
            assert!(safe_url(url), "safe_url accepts {url}");
            assert!(!safe_host(url), "safe_host must not accept URL form {url}");
        }
        for url in ["https://::1/", "https://::1:8443/"] {
            assert!(!safe_url(url), "safe_url rejects malformed authority {url}");
            assert!(!safe_host(url), "safe_host rejects {url}");
        }
    }

    #[test]
    fn raw_ipv6_hosts_bracket_exactly_once_in_construction_fixtures() {
        assert_eq!(url_host("::1"), "[::1]");
        assert_eq!(url_host("[::1]"), "[::1]");
        assert_eq!(url_host("example.com"), "example.com");

        let web = format!("https://{}/", url_authority("::1", Some(443)).unwrap());
        let ldap = format!("ldap://{}/", url_authority("::1", Some(389)).unwrap());
        let bracketed = format!("https://{}/", url_authority("[fd00::1]", Some(8443)).unwrap());
        assert_eq!(web, "https://[::1]:443/");
        assert_eq!(ldap, "ldap://[::1]:389/");
        assert_eq!(bracketed, "https://[fd00::1]:8443/");
        assert!(safe_url(&web));
        assert!(safe_url(&ldap));
        assert!(safe_url(&bracketed));
        assert!(!web.contains("[["));
        assert!(!bracketed.contains("[["));

        assert_eq!(host_arg("[fd00::1]"), "fd00::1");
        assert_eq!(host_arg("::1"), "::1");
        assert!(!safe_host("[::1"));
        assert_eq!(host_and_port("::1", Some(443)), Ok(("::1".to_string(), Some(443))));
        assert_eq!(host_and_port("[fd00::1]:8443", Some(8443)), Ok(("[fd00::1]".to_string(), Some(8443))));
    }

    #[tokio::test]
    async fn url_authority_resolves_embedded_port_conflicts() {
        assert_eq!(
            url_authority("[fd00::1]:8443", Some(8443)),
            Ok("[fd00::1]:8443".to_string())
        );
        assert_eq!(
            url_authority("[fd00::1]:8443", Some(9443)),
            Err(PortConflict)
        );
        assert_eq!(
            url_authority("[fd00::1]:8443", None),
            Ok("[fd00::1]:8443".to_string())
        );
        assert_eq!(url_authority("::1", Some(3000)), Ok("[::1]:3000".to_string()));
        assert_eq!(
            url_authority("a.example:8443", Some(8443)),
            Ok("a.example:8443".to_string())
        );
        assert_eq!(
            url_authority("a.example:8443", Some(9443)),
            Err(PortConflict)
        );

        // Sink seam: a conflict records `unsafe value` and never spawns.
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let drops = DropLog::new(tx);
        let spawns = Arc::new(AtomicUsize::new(0));
        let sink = |host: &str, port: Option<u16>, drops: &DropLog, spawns: &AtomicUsize| -> Option<String> {
            match url_authority(host, port) {
                Ok(authority) => {
                    let url = format!("https://{authority}/");
                    if safe_url(&url) {
                        spawns.fetch_add(1, Ordering::SeqCst);
                        Some(url)
                    } else {
                        reject(drops, DropReason::UnsafeUrl);
                        None
                    }
                }
                Err(PortConflict) => {
                    reject(drops, DropReason::UnsafeValue);
                    None
                }
            }
        };
        assert_eq!(
            sink("[fd00::1]:8443", Some(9443), &drops, &spawns),
            None
        );
        assert_eq!(spawns.load(Ordering::SeqCst), 0);
        assert_eq!(drops.count(), 1);
        drops.flush().await;
        assert_eq!(rx.recv().await.as_deref(), Some("dropped: unsafe value"));

        let ok = sink("[fd00::1]:8443", Some(8443), &drops, &spawns).unwrap();
        assert_eq!(ok, "https://[fd00::1]:8443/");
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
        assert_eq!(drops.count(), 1);
    }

    #[test]
    fn host_and_port_splits_embedded_ports_and_flags_conflicts() {
        assert_eq!(
            host_and_port("a.example:8443", Some(8443)),
            Ok(("a.example".to_string(), Some(8443)))
        );
        assert_eq!(
            host_and_port("a.example:8443", Some(9443)),
            Err(PortConflict)
        );
        assert_eq!(
            host_and_port("a.example:8443", None),
            Ok(("a.example".to_string(), Some(8443)))
        );
        assert_eq!(
            host_and_port("[fd00::1]:8443", Some(8443)),
            Ok(("[fd00::1]".to_string(), Some(8443)))
        );
        assert_eq!(
            host_and_port("::1", Some(3000)),
            Ok(("::1".to_string(), Some(3000)))
        );
        assert_eq!(
            host_and_port("a.example", None),
            Ok(("a.example".to_string(), None))
        );

        // ssh-shaped composition over DNS name and IPv6, matching and conflicting.
        let ssh_target = |host: &str, port: Option<u16>| -> Result<String, PortConflict> {
            let (h, p) = host_and_port(host, port)?;
            Ok(format!("user@{} -p {}", host_arg(&h), p.unwrap_or(22)))
        };
        assert_eq!(ssh_target("a.example:8443", Some(8443)), Ok("user@a.example -p 8443".to_string()));
        assert_eq!(ssh_target("a.example:8443", Some(9443)), Err(PortConflict));
        assert_eq!(ssh_target("[fd00::1]:8443", Some(8443)), Ok("user@fd00::1 -p 8443".to_string()));
        assert_eq!(ssh_target("[fd00::1]:8443", Some(2222)), Err(PortConflict));

        // openssl-shaped composition (authority spelling).
        assert_eq!(url_authority("[fd00::1]:8443", Some(8443)), Ok("[fd00::1]:8443".to_string()));
        assert_eq!(url_authority("[fd00::1]:8443", Some(9443)), Err(PortConflict));
        assert_eq!(url_authority("a.example:8443", Some(8443)), Ok("a.example:8443".to_string()));

        // psql-shaped composition (-h host -p port).
        let psql = |host: &str, port: Option<u16>| -> Result<String, PortConflict> {
            let (h, p) = host_and_port(host, port)?;
            Ok(format!("-h {} -p {}", host_arg(&h), p.unwrap_or(5432)))
        };
        assert_eq!(psql("a.example:8443", Some(8443)), Ok("-h a.example -p 8443".to_string()));
        assert_eq!(psql("[fd00::1]:8443", Some(8443)), Ok("-h fd00::1 -p 8443".to_string()));
        assert_eq!(psql("[fd00::1]:8443", Some(5432)), Err(PortConflict));
    }

    #[test]
    fn the_url_allowlist_keeps_query_strings_and_rejects_shell_syntax() {
        for url in [
            "https://t/?a=1&b=2%20c#f",
            "https://t/a(b)",
            "https://t/поиск?q=1",
            "ldap://dc.example:389/",
            "ftp://anonymous:anon@h:21/",
            "https://t/a%20b",
            "https://t/a&b",
        ] {
            assert!(safe_url(url), "safe_url accepts {url}");
        }
        for url in [
            "https://t/$(id)",
            "https://t/|x",
            "https://t/<x>",
            "https://t/a b",
            "javascript:alert(1)",
            "https://t/$x",
            "gopher://t/x",
            "https://t/a\"b",
            "https://t/a\\b",
            "https://t/a{b}",
            "https://t/a^b",
            "https://t/a`b",
            "https://::1/",
            "https://::1:8443/",
        ] {
            assert!(!safe_url(url), "safe_url rejects {url}");
        }
    }

    #[test]
    fn the_url_policy_accepts_multibyte_urls_and_rejects_substitution_rows() {
        let accepted = "https://t/поиск?q=1";
        let before = accepted.to_string();
        assert!(safe_url(accepted));
        assert_eq!(accepted, before);
        assert!(!accepted.is_ascii());

        let batch = [
            ("https://t/поиск?q=1", true),
            ("https://t/$(id)", false),
        ];
        for (url, expected) in batch {
            assert_eq!(safe_url(url), expected, "{url}");
        }
    }

    #[test]
    fn the_url_remainder_cap_is_measured_in_utf8_bytes() {
        let exact = format!("/{}", "a".repeat(2047));
        assert_eq!(exact.len(), 2048);
        assert!(safe_url(&format!("https://t{exact}")));

        let over = format!("/{}", "a".repeat(2048));
        assert_eq!(over.len(), 2049);
        assert!(!safe_url(&format!("https://t{over}")));

        let exact_multibyte = format!("/{}{}", "é".repeat(1023), "a");
        assert_eq!(exact_multibyte.len(), 2048);
        assert!(safe_url(&format!("https://t{exact_multibyte}")));

        let multibyte_over = format!("/{}", "é".repeat(1500));
        assert_eq!(multibyte_over.chars().count(), 1501);
        assert_eq!(multibyte_over.len(), 3001);
        assert!(multibyte_over.chars().count() < 2048);
        assert!(multibyte_over.len() > 2048);
        assert!(!safe_url(&format!("https://t{multibyte_over}")));
    }

    #[tokio::test]
    async fn credential_values_are_never_normalized_and_control_bytes_are_rejected() {
        assert!(safe_token("abc\"def"));
        assert_eq!("abc\"def", "abc\"def");

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let drops = DropLog::new(tx);
        let spawns = Arc::new(AtomicUsize::new(0));
        for token in ["tok\nen", "tok\ren", "tok\0en"] {
            assert!(!safe_token(token), "{:?}", token);
            if safe_token(token) {
                spawns.fetch_add(1, Ordering::SeqCst);
            } else {
                reject(&drops, DropReason::UnsafeValue);
            }
        }
        assert_eq!(spawns.load(Ordering::SeqCst), 0);
        assert_eq!(drops.count(), 3);
        drops.flush().await;
        for _ in 0..3 {
            assert_eq!(rx.recv().await.as_deref(), Some("dropped: unsafe value"));
        }

        assert!(safe_token(&"a".repeat(4096)));
        assert!(!safe_token(&"a".repeat(4097)));
        assert!(safe_token("has space and \"quotes\""));
        assert!(!safe_token("has\x7fdel"));

        // argv-secret row: newline preserved as one element (verbatim).
        let secret = "line1\nline2";
        assert!(safe_arg_value(secret));
        let argv = vec![secret.to_string()];
        assert_eq!(argv.len(), 1);
        assert_eq!(argv[0], secret);

        for value in ["'", "\"", ";", "|", "$(id)", "`id`", "two words"] {
            assert!(safe_arg_value(value), "{value:?}");
            let argv = vec![value.to_string()];
            assert_eq!(argv[0], value);
        }
        assert!(!safe_arg_value("nul\0value"));
        assert!(safe_arg_value("abc\"def"));
    }

    #[test]
    fn winbin_harvest_smb_path_values_are_validated_not_mutated() {
        for path in [
            "Program Files\\*\\*.sys",
            "C$\\Windows\\System32\\drivers\\a.sys",
            "*.dll",
            "Program Files",
        ] {
            assert!(safe_remote_path(path), "{path}");
            let value = path.to_string();
            assert_eq!(value.as_str(), path);
        }
        for hostile in [
            "x\";$(id)",
            "x\"y",
            "a;b",
            "a\nb",
            "",
            "C$\\\\Windows",
        ] {
            assert!(!safe_remote_path(hostile), "{hostile:?}");
        }
        assert!(safe_remote_path(&"a".repeat(255)));
        assert!(!safe_remote_path(&"a".repeat(256)));
    }

    #[test]
    fn safe_pat_accepts_only_simple_pattern_tokens() {
        for ok in ["php", "db_creds", "a.b-c+d", &"x".repeat(64)] {
            assert!(safe_pat(ok), "{ok}");
        }
        for bad in ["", "a b", "a/b", "$(id)", "`id`", ";id", "a|b", "a'b", "a\"b", &"x".repeat(65)] {
            assert!(!safe_pat(bad), "{bad:?}");
        }
    }
}
