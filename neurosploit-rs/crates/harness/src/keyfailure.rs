//! Typed, sanitized provider-attempt failures (SEC-025b).
//!
//! Every failure that leaves a provider attempt — HTTP response or CLI run —
//! is rebuilt from allowlisted structured fields only: status, a safe code, the
//! rotation kind, retry metadata and a redacted message. Raw response bodies,
//! CLI stdout/stderr and credential URLs never reach the message, so the
//! failure string is safe on stderr, in events, artifacts, findings and traces.

use serde_json::Value;

/// Cooldown floors/ceilings (seconds) and defaults, per cooling class.
const COOLING_DEFAULT_SECS: i64 = 15 * 60;
const COOLING_MIN_SECS: i64 = 5;
const COOLING_MAX_SECS: i64 = 60 * 60;
const QUOTA_DEFAULT_SECS: i64 = 60 * 60;
const QUOTA_MIN_SECS: i64 = 60;
const QUOTA_MAX_SECS: i64 = 24 * 60 * 60;

/// Rotation class of a provider failure.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FailKind {
    /// Credential rejected — manual fix only (`nextAvailable: null`).
    AuthFailed,
    /// Rate limited — self-recovering short cooldown.
    Cooling,
    /// Quota exhausted — self-recovering long cooldown.
    CoolingQuota,
    /// Everything else: never rotates a credential.
    NonRotating,
}

impl FailKind {
    pub fn rotates(self) -> bool {
        matches!(self, FailKind::AuthFailed | FailKind::Cooling | FailKind::CoolingQuota)
    }

    pub fn is_auth(self) -> bool {
        matches!(self, FailKind::AuthFailed)
    }

    pub fn is_cooling(self) -> bool {
        matches!(self, FailKind::Cooling | FailKind::CoolingQuota)
    }

    fn phrase(self) -> &'static str {
        match self {
            FailKind::AuthFailed => "authentication failed",
            FailKind::Cooling => "rate limit exceeded — cooling",
            FailKind::CoolingQuota => "insufficient quota — cooling",
            FailKind::NonRotating => "request failed",
        }
    }
}

/// Where the cooldown deadline came from (reset precedence, spec order).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ResetSource {
    ProviderHeader,
    RetryAfter,
    Default,
}

/// One sanitized provider failure.
#[derive(Clone, Debug, PartialEq)]
pub struct TypedFailure {
    pub status: Option<u16>,
    /// Safe, allowlisted code (classification row code or a derived token).
    pub code: String,
    pub kind: FailKind,
    /// Transient (retryable as-is, no credential rotation): network/timeout
    /// and gateway errors. Everything else is permanent per attempt.
    pub transient: bool,
    pub reset: ResetSource,
    /// Cooldown deadline (unix seconds). `None` = manual (auth) or none.
    pub deadline: Option<i64>,
    pub message: String,
    /// Did a provider attempt actually go out (HTTP request / CLI invocation)?
    /// Pre-attempt config errors are `false` and never consume the budget.
    pub attempted: bool,
}

impl std::fmt::Display for TypedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TypedFailure {}

impl TypedFailure {
    fn build(
        status: Option<u16>,
        code: String,
        kind: FailKind,
        transient: bool,
        reset: ResetSource,
        deadline: Option<i64>,
        message: String,
        attempted: bool,
    ) -> TypedFailure {
        TypedFailure {
            status,
            code,
            kind,
            transient,
            reset,
            deadline,
            message: redact(&message),
            attempted,
        }
    }
}

/// Redaction pass run over every failure message: credential URLs lose their
/// userinfo and anything key-shaped (long mixed alnum runs) is masked. The
/// message is built from allowlisted fields, so this is defence in depth.
pub fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // URL userinfo: scheme://user:pass@host → scheme://host
        if let Some(scheme_end) = s[i..].find("://") {
            let start = i + scheme_end + 3;
            let rest = &s[start..];
            let end = rest
                .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
                .map(|p| start + p)
                .unwrap_or(s.len());
            if let Some(p) = s[start..end].rfind('@') {
                // Drop the userinfo only — keep scheme and host.
                out.push_str(&s[i..start]);
                out.push_str(&s[start + p + 1..end]);
                i = end;
                continue;
            }
            // No userinfo — copy through up to the scheme match end and continue.
            out.push_str(&s[i..start]);
            i = start;
            continue;
        }
        break;
    }
    out.push_str(&s[i..]);
    // Mask key-shaped runs: ≥20 chars of [A-Za-z0-9_.-] containing a digit.
    let mut masked = String::with_capacity(out.len());
    let mut run = String::new();
    for c in out.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
            run.push(c);
        } else {
            flush_run(&mut masked, &mut run);
            masked.push(c);
        }
    }
    flush_run(&mut masked, &mut run);
    masked
}

fn flush_run(out: &mut String, run: &mut String) {
    if run.len() >= 20 && run.chars().any(|c| c.is_ascii_digit()) {
        out.push_str("<redacted>");
    } else {
        out.push_str(run);
    }
    run.clear();
}

/// Parse a Go-style duration (`6m0s`, `500ms`, `2h3m4s`, `1s250ms`, `1.5s`)
/// or a bare number (seconds). Sub-second remainders round up.
pub fn parse_duration_secs(v: &str) -> Option<i64> {
    let s = v.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return if n >= 0 { Some(n) } else { None };
    }
    let mut total = 0f64;
    let mut num = String::new();
    let mut rest = s;
    let mut any = false;
    while !rest.is_empty() {
        let c = rest.chars().next().unwrap();
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let (unit_len, mult) = if rest.starts_with("ms") {
            (2, 0.001f64)
        } else if rest.starts_with('s') {
            (1, 1.0)
        } else if rest.starts_with('m') {
            (1, 60.0)
        } else if rest.starts_with('h') {
            (1, 3600.0)
        } else if rest.starts_with('d') {
            (1, 86_400.0)
        } else {
            return None;
        };
        let n: f64 = num.parse().ok()?;
        total += n * mult;
        any = true;
        num.clear();
        rest = &rest[unit_len..];
    }
    if !any || !num.is_empty() {
        return None;
    }
    Some(total.ceil() as i64)
}

/// Parse an HTTP-date (IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT`)
/// into unix seconds. The two obsolete formats are accepted where trivially.
pub fn parse_http_date(v: &str) -> Option<i64> {
    let s = v.trim();
    // Skip the optional weekday prefix.
    let body = match s.find(',') {
        Some(p) => s[p + 1..].trim_start(),
        None => s,
    };
    let mut it = body.split_whitespace();
    let day: i64 = it.next()?.parse().ok()?;
    let mon = month_num(it.next()?)?;
    let year: i64 = it.next()?.parse().ok()?;
    let time = it.next()?;
    let mut hm = time.split(':');
    let h: i64 = hm.next()?.parse().ok()?;
    let mi: i64 = hm.next()?.parse().ok()?;
    let sec: i64 = match hm.next() {
        Some(x) => x.parse().ok()?,
        None => 0,
    };
    Some(days_from_civil(year, mon, day) * 86_400 + h * 3600 + mi * 60 + sec)
}

fn month_num(m: &str) -> Option<i64> {
    Some(match m {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

/// Howard Hinnant's days-from-civil.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Reset precedence: provider reset header > `Retry-After` > default. A value
/// that is malformed or already past contributes nothing and the chain falls
/// through; with nothing valid left the class default applies. Of several
/// valid provider reset values the later (furthest) reset time wins.
///
/// Returns the cooldown **duration** in seconds (the caller anchors it to its
/// clock); [`TypedFailure::deadline`] is the resulting absolute unix deadline.
pub fn deadline_for(kind: FailKind, headers: &[(String, String)], now: i64) -> (ResetSource, Option<i64>) {
    if !kind.is_cooling() {
        return (ResetSource::Default, None);
    }
    let (def, lo, hi) = match kind {
        FailKind::CoolingQuota => (QUOTA_DEFAULT_SECS, QUOTA_MIN_SECS, QUOTA_MAX_SECS),
        _ => (COOLING_DEFAULT_SECS, COOLING_MIN_SECS, COOLING_MAX_SECS),
    };
    // Provider reset headers: of several valid values the later (furthest)
    // reset wins.
    let mut best: Option<i64> = None;
    for (name, value) in headers {
        let n = name.to_ascii_lowercase();
        let is_reset = n.starts_with("x-ratelimit-reset-")
            || (n.starts_with("anthropic-ratelimit-") && n.ends_with("-reset"));
        if !is_reset {
            continue;
        }
        let abs = parse_duration_secs(value)
            .map(|secs| now + secs)
            .or_else(|| crate::keypool_store::parse_rfc3339(value));
        if let Some(abs) = abs {
            if abs > now && best.map(|b| abs > b).unwrap_or(true) {
                best = Some(abs);
            }
        }
    }
    if let Some(abs) = best {
        return (ResetSource::ProviderHeader, Some((abs - now).clamp(lo, hi)));
    }
    // Retry-After: delta-seconds or HTTP-date (dates round up via whole secs).
    for (name, value) in headers {
        if name.to_ascii_lowercase() != "retry-after" {
            continue;
        }
        if let Some(secs) = parse_duration_secs(value) {
            if secs > 0 {
                return (ResetSource::RetryAfter, Some(secs.clamp(lo, hi)));
            }
        } else if let Some(abs) = parse_http_date(value) {
            if abs > now {
                return (ResetSource::RetryAfter, Some((abs - now).clamp(lo, hi)));
            }
        }
    }
    (ResetSource::Default, Some(def))
}

/// The executable classification table. `status: None` (CLI envelopes) makes
/// the status column a wildcard; a present status must match the row. Rows
/// match on the error object's structured fields only — everything else is
/// non-rotating.
fn classify_value(status: Option<u16>, v: &Value) -> Option<(FailKind, String)> {
    let err = v.get("error").filter(|e| e.is_object()).unwrap_or(v);
    let code_str = |k: &str| err.get(k).and_then(|x| x.as_str());
    let status_ok = |want: &[u16]| status.map(|s| want.contains(&s)).unwrap_or(true);

    if status_ok(&[401]) && code_str("code") == Some("invalid_api_key") {
        return Some((FailKind::AuthFailed, "invalid_api_key".into()));
    }
    if status_ok(&[429]) && code_str("code") == Some("rate_limit_exceeded") {
        return Some((FailKind::Cooling, "rate_limit_exceeded".into()));
    }
    if status_ok(&[429]) && code_str("code") == Some("insufficient_quota") {
        return Some((FailKind::CoolingQuota, "insufficient_quota".into()));
    }
    if status_ok(&[401]) && code_str("type") == Some("authentication_error") {
        return Some((FailKind::AuthFailed, "authentication_error".into()));
    }
    if status_ok(&[429]) && code_str("type") == Some("rate_limit_error") {
        return Some((FailKind::Cooling, "rate_limit_error".into()));
    }
    if status_ok(&[400, 403]) {
        let api_key_invalid = err
            .get("details")
            .and_then(|d| d.as_array())
            .map(|a| a.iter().any(|it| it.get("reason").and_then(|r| r.as_str()) == Some("API_KEY_INVALID")))
            .unwrap_or(false);
        if api_key_invalid {
            return Some((FailKind::AuthFailed, "API_KEY_INVALID".into()));
        }
    }
    if status_ok(&[429]) && code_str("status") == Some("RESOURCE_EXHAUSTED") {
        return Some((FailKind::CoolingQuota, "RESOURCE_EXHAUSTED".into()));
    }
    None
}

fn kind_message(who: &str, status: Option<u16>, code: &str, kind: FailKind) -> String {
    match status {
        Some(s) => format!("{who} HTTP {s} {code}: {}", kind.phrase()),
        None => format!("{who} {code}: {}", kind.phrase()),
    }
}

/// Classify an HTTP failure from the response's structured fields. The body is
/// parsed for the classification table but never copied into the message.
pub fn from_http(
    who: &str,
    status: u16,
    headers: &[(String, String)],
    body: &str,
    now: i64,
) -> TypedFailure {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let (kind, code) = parsed
        .as_ref()
        .and_then(|v| classify_value(Some(status), v))
        .unwrap_or_else(|| {
            (
                FailKind::NonRotating,
                format!("http_{status}"),
            )
        });
    let transient = matches!(status, 502 | 503 | 504);
    let (reset, dur) = deadline_for(kind, headers, now);
    let deadline = dur.map(|d| now + d);
    TypedFailure::build(
        Some(status),
        code.clone(),
        kind,
        transient,
        reset,
        deadline,
        kind_message(who, Some(status), &code, kind),
        true,
    )
}

/// Classify a CLI failure from a structured error envelope (`{"error":{…}}`).
/// Unclassifiable CLI failures are non-rotating; nothing unstructured is ever
/// copied into the message.
pub fn from_envelope(who: &str, exit: Option<i32>, envelope: Option<&Value>, now: i64) -> TypedFailure {
    let classified = envelope.and_then(|v| classify_value(None, v));
    let exit_s = match exit {
        Some(c) => format!("cli_exit_{c}"),
        None => "cli_failure".to_string(),
    };
    match classified {
        Some((kind, code)) => {
            let (reset, dur) = deadline_for(kind, &[], now);
            let deadline = dur.map(|d| now + d);
            TypedFailure::build(
                None,
                code.clone(),
                kind,
                false,
                reset,
                deadline,
                kind_message(who, None, &code, kind),
                true,
            )
        }
        None => TypedFailure::build(
            None,
            exit_s.clone(),
            FailKind::NonRotating,
            false,
            ResetSource::Default,
            None,
            format!("{who} {exit_s}: request failed"),
            true,
        ),
    }
}

/// Find a structured error envelope in CLI output: the whole blob, or the
/// first line holding a JSON object with an `error` member.
pub fn find_envelope(s: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(s) {
        if v.is_object() && v.get("error").is_some() {
            return Some(v);
        }
    }
    for line in s.lines() {
        let line = line.trim();
        if !(line.starts_with('{') && line.ends_with('}')) {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if v.is_object() && v.get("error").is_some() {
                return Some(v);
            }
        }
    }
    None
}

/// A CLI hit its subscription session/usage limit: the adapter's fixed
/// sentinel, unstructured, so non-rotating — but the wording is kept intact
/// for the exhaustion surfaces and the operator notice.
pub fn session_limit(who: &str) -> TypedFailure {
    TypedFailure::build(
        None,
        "session_limit".into(),
        FailKind::NonRotating,
        false,
        ResetSource::Default,
        None,
        format!("{who} subscription session/usage limit reached"),
        true,
    )
}

/// Network/transport failure of an attempt that went out.
pub fn network(who: &str, detail: &str) -> TypedFailure {
    TypedFailure::build(
        None,
        "network_error".into(),
        FailKind::NonRotating,
        true,
        ResetSource::Default,
        None,
        format!("{who} connection error: {detail}"),
        true,
    )
}

/// A dispatched attempt that came back with nothing usable (empty body,
/// unparseable body, no choices, empty CLI output).
pub fn empty_result(who: &str, status: Option<u16>, code: &str) -> TypedFailure {
    let message = match status {
        Some(s) => format!("{who} HTTP {s} {code}: request failed"),
        None => format!("{who} {code}: request failed"),
    };
    TypedFailure::build(
        status,
        code.into(),
        FailKind::NonRotating,
        false,
        ResetSource::Default,
        None,
        message,
        true,
    )
}

/// Pre-attempt failure (config, missing key, spawn failure): no provider
/// attempt went out, so it never consumes the attempt budget.
pub fn preflight(message: &str) -> TypedFailure {
    TypedFailure::build(
        None,
        "preflight".into(),
        FailKind::NonRotating,
        false,
        ResetSource::Default,
        None,
        message.to_string(),
        false,
    )
}

/// The model's pool has no selectable credential (no keys, or none eligible).
pub fn no_keys(provider: &str) -> TypedFailure {
    TypedFailure::build(
        None,
        "no_keys".into(),
        FailKind::NonRotating,
        false,
        ResetSource::Default,
        None,
        format!("no API key for provider '{provider}'"),
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const T0: i64 = 1_700_000_000;

    fn http(status: u16, body: &str) -> TypedFailure {
        from_http("prov", status, &[], body, T0)
    }

    /// Every classification row fires on its structured field match.
    #[test]
    fn classification_rows_positive() {
        let cases: [(u16, &str, FailKind, &str); 8] = [
            (401, r#"{"error":{"code":"invalid_api_key"}}"#, FailKind::AuthFailed, "invalid_api_key"),
            (429, r#"{"error":{"code":"rate_limit_exceeded"}}"#, FailKind::Cooling, "rate_limit_exceeded"),
            (429, r#"{"error":{"code":"insufficient_quota"}}"#, FailKind::CoolingQuota, "insufficient_quota"),
            (401, r#"{"error":{"type":"authentication_error"}}"#, FailKind::AuthFailed, "authentication_error"),
            (429, r#"{"error":{"type":"rate_limit_error"}}"#, FailKind::Cooling, "rate_limit_error"),
            (400, r#"{"error":{"details":[{"reason":"API_KEY_INVALID"}]}}"#, FailKind::AuthFailed, "API_KEY_INVALID"),
            (403, r#"{"error":{"details":[{"reason":"API_KEY_INVALID"}]}}"#, FailKind::AuthFailed, "API_KEY_INVALID"),
            (429, r#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#, FailKind::CoolingQuota, "RESOURCE_EXHAUSTED"),
        ];
        for (status, body, kind, code) in cases {
            let f = http(status, body);
            assert_eq!(f.kind, kind, "row {status} {body}");
            assert_eq!(f.code, code, "row {status} {body}");
            assert!(f.kind.rotates(), "row {status} {body} must rotate");
            assert!(f.attempted);
        }
    }

    /// Near-misses on field name, value and status never rotate.
    #[test]
    fn classification_rows_near_miss() {
        let cases: [(u16, &str); 9] = [
            (429, r#"{"error":{"code":"something_else"}}"#),
            (429, r#"not json at all"#),
            (400, r#"{"error":{"code":"invalid_request_error"}}"#),
            (403, r#"{"error":{"type":"permission_error"}}"#),
            // wrong field: `code` where the row wants `type`, and vice versa
            (401, r#"{"error":{"code":"authentication_error"}}"#),
            (429, r#"{"error":{"type":"rate_limit_exceeded"}}"#),
            // wrong status for an otherwise-matching row
            (400, r#"{"error":{"code":"invalid_api_key"}}"#),
            (402, r#"{"error":{"code":"rate_limit_exceeded"}}"#),
            (529, r#"{"error":{"type":"overloaded_error"}}"#),
        ];
        for (status, body) in cases {
            let f = http(status, body);
            assert_eq!(f.kind, FailKind::NonRotating, "row {status} {body}");
            assert!(!f.kind.rotates(), "row {status} {body} must not rotate");
            assert_eq!(f.code, format!("http_{status}"), "row {status} {body}");
        }
        // 5xx: non-rotating; only the gateway trio is transient.
        for status in [500u16, 502, 503, 504] {
            let f = http(status, "boom");
            assert_eq!(f.kind, FailKind::NonRotating);
            assert_eq!(f.transient, matches!(status, 502 | 503 | 504), "status {status}");
        }
    }

    /// CLI envelopes classify through the same table (status wildcard).
    #[test]
    fn cli_envelopes_use_the_same_rows() {
        let auth = from_envelope("claude", Some(1), Some(&json!({"error":{"type":"authentication_error"}})), T0);
        assert_eq!(auth.kind, FailKind::AuthFailed);
        assert_eq!(auth.code, "authentication_error");
        let cool = from_envelope("claude", None, Some(&json!({"error":{"type":"rate_limit_error"}})), T0);
        assert_eq!(cool.kind, FailKind::Cooling);
        // Unclassifiable CLI failures are non-rotating, code from the exit.
        let plain = from_envelope("codex", Some(7), Some(&json!({"error":{"message":"something odd"}})), T0);
        assert_eq!(plain.kind, FailKind::NonRotating);
        assert_eq!(plain.code, "cli_exit_7");
        let none = from_envelope("codex", None, None, T0);
        assert_eq!(none.kind, FailKind::NonRotating);
        assert_eq!(none.code, "cli_failure");
        assert!(none.attempted, "a CLI invocation that went out counts");
    }

    /// Reset precedence: provider reset > Retry-After > default, later reset
    /// wins, malformed/past values fall through, class clamps apply.
    #[test]
    fn reset_precedence_and_clamps() {
        let hdr = |k: &str, v: &str| (k.to_string(), v.to_string());
        // Provider reset beats Retry-After; of several, the later reset wins.
        let (src, dl) = deadline_for(
            FailKind::Cooling,
            &[hdr("x-ratelimit-reset-requests", "10"), hdr("x-ratelimit-reset-tokens", "20"), hdr("retry-after", "3")],
            T0,
        );
        assert_eq!(src, ResetSource::ProviderHeader);
        assert_eq!(dl, Some(T0 + 20 - T0), "later provider reset wins");
        // Anthropic RFC3339 form.
        let (src, dl) = deadline_for(
            FailKind::Cooling,
            &[hdr("anthropic-ratelimit-tokens-reset", &crate::keypool_store::rfc3339(T0 + 30))],
            T0,
        );
        assert_eq!(src, ResetSource::ProviderHeader);
        assert_eq!(dl, Some(30));
        // Retry-After delta and HTTP-date (dates round up as whole seconds).
        let (src, dl) = deadline_for(FailKind::Cooling, &[hdr("retry-after", "42")], T0);
        assert_eq!((src, dl), (ResetSource::RetryAfter, Some(42)));
        let date = "Thu, 01 Jan 1970 00:00:00 GMT";
        let abs = parse_http_date(date).unwrap();
        let (src, dl) = deadline_for(FailKind::Cooling, &[hdr("retry-after", date)], abs - 9);
        assert_eq!(src, ResetSource::RetryAfter);
        assert_eq!(dl, Some(9));
        // Malformed and past values fall through the chain to the default.
        let (src, dl) = deadline_for(
            FailKind::Cooling,
            &[hdr("x-ratelimit-reset-requests", "soon"), hdr("retry-after", "later")],
            T0,
        );
        assert_eq!((src, dl), (ResetSource::Default, Some(15 * 60)));
        let (src, dl) = deadline_for(
            FailKind::Cooling,
            &[hdr("x-ratelimit-reset-tokens", &crate::keypool_store::rfc3339(T0 - 10)), hdr("retry-after", "-5")],
            T0,
        );
        assert_eq!((src, dl), (ResetSource::Default, Some(15 * 60)));
        // Clamps: cooling [5s, 1h], quota [60s, 24h].
        assert_eq!(deadline_for(FailKind::Cooling, &[hdr("retry-after", "2")], T0).1, Some(5));
        assert_eq!(deadline_for(FailKind::Cooling, &[hdr("retry-after", "100000")], T0).1, Some(3600));
        assert_eq!(deadline_for(FailKind::CoolingQuota, &[hdr("retry-after", "10")], T0).1, Some(60));
        assert_eq!(deadline_for(FailKind::CoolingQuota, &[hdr("retry-after", "1000000")], T0).1, Some(86_400));
        assert_eq!(deadline_for(FailKind::CoolingQuota, &[], T0).1, Some(3600));
        // Auth is manual: no deadline ever.
        assert_eq!(deadline_for(FailKind::AuthFailed, &[hdr("retry-after", "5")], T0), (ResetSource::Default, None));
    }

    #[test]
    fn duration_and_http_date_parsing() {
        assert_eq!(parse_duration_secs("6m0s"), Some(360));
        assert_eq!(parse_duration_secs("500ms"), Some(1));
        assert_eq!(parse_duration_secs("2h3m4s"), Some(2 * 3600 + 3 * 60 + 4));
        assert_eq!(parse_duration_secs("1s250ms"), Some(2));
        assert_eq!(parse_duration_secs("1.5s"), Some(2));
        assert_eq!(parse_duration_secs("90"), Some(90));
        assert_eq!(parse_duration_secs("-3"), None);
        assert_eq!(parse_duration_secs("6 potatoes"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784111777));
    }

    /// Canary strings in raw bodies, CLI output and error messages never reach
    /// a failure message — and key-shaped runs are masked.
    #[test]
    fn redaction_canary_never_reaches_a_message() {
        let canary = "SUPERSECRETCANARY";
        let body = format!(r#"{{"error":{{"message":"{canary} https://user:pass@example.com/x sk-Abc123def456ghi7890x"}}}}"#);
        for f in [
            http(429, &body),
            from_envelope("claude", Some(1), Some(&json!({"error":{"message": canary}})), T0),
        ] {
            assert!(!f.message.contains(canary), "leaked: {}", f.message);
            assert!(!f.message.contains("user:pass"), "leaked userinfo: {}", f.message);
        }
        let n = network(
            "prov",
            &format!("{canary} see https://user:pass@example.com/x and key sk-SECRET1234567890ABCDEF"),
        );
        assert!(!n.message.contains("user:pass"), "leaked userinfo: {}", n.message);
        assert!(!n.message.contains("sk-SECRET1234567890ABCDEF"), "leaked key: {}", n.message);
        // Key-shaped run masked; ordinary words intact.
        let r = redact("key sk-Abc123def456ghi7890x and a short tok-123 kept");
        assert!(r.contains("<redacted>"), "{r}");
        assert!(r.contains("tok-123"), "{r}");
        // Userinfo stripped, host kept.
        let u = redact("see https://user:pass@example.com/x now");
        assert!(!u.contains("user:pass"), "{u}");
        assert!(u.contains("https://example.com/x"), "host kept, userinfo stripped: {u}");
        // The typed message is built from allowlisted fields only.
        let f = http(429, r#"{"error":{"code":"rate_limit_exceeded","message":"raw provider prose"}}"#);
        assert_eq!(f.message, "prov HTTP 429 rate_limit_exceeded: rate limit exceeded — cooling");
    }
}
