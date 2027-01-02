//! Intercepting proxy — owning the request stream, and plugging into the tools
//! that already do.
//!
//! Two capabilities the harness lacked, and one reason they belong together.
//!
//! An operator's toolchain has a proxy in it — Burp, Caido, ZAP, mitmproxy —
//! and the engagement should flow through it, so the human can watch, replay,
//! and pick up where the agent left off. That is the *tool* side: point the
//! harness at `127.0.0.1:8080` and everything it does appears in Burp.
//!
//! But even with no tool running, the harness benefits from seeing its own
//! traffic as a stream rather than as isolated requests: passive discovery
//! (every host, cookie and header that went by), and a faithful record for
//! replay. That is the *own interceptor*: a recording forward proxy the harness
//! runs itself.
//!
//! They compose. The own interceptor records, then forwards upstream to the
//! tool — so the operator gets Burp *and* the harness gets its passive log,
//! from one configuration:
//!
//! ```text
//!   harness + agent curls ──→ own interceptor ──→ [Burp/Caido/mitmproxy] ──→ target
//!                                   │
//!                                   └── records every flow (passive discovery, replay)
//! ```
//!
//! ## Honest about TLS
//!
//! The own interceptor records plaintext HTTP in full. For HTTPS it tunnels
//! (CONNECT) and records the metadata it can see without breaking TLS — host,
//! timing, byte counts — but not the decrypted body. Decrypting HTTPS needs a
//! CA the client trusts, which Burp/Caido/mitmproxy already solved; so for full
//! HTTPS interception you **chain to one of them**, and this module makes that
//! one flag rather than a re-implementation of their certificate machinery.
//! Claiming to MITM TLS without a trusted CA would be a lie the operator finds
//! out about mid-engagement.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A known interception tool, with where it listens by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tool {
    /// Burp Suite — default proxy 127.0.0.1:8080.
    Burp,
    /// Caido — default 127.0.0.1:8080 (shares the convention).
    Caido,
    /// OWASP ZAP — default 127.0.0.1:8080, sometimes :8081.
    Zap,
    /// mitmproxy / mitmdump — default 127.0.0.1:8080.
    Mitmproxy,
    /// Any HTTP proxy at an explicit address.
    Custom(String),
}

impl Tool {
    /// The proxy URL to forward to.
    pub fn proxy_url(&self) -> String {
        match self {
            Tool::Burp | Tool::Caido | Tool::Zap | Tool::Mitmproxy => "http://127.0.0.1:8080".into(),
            Tool::Custom(url) => {
                if url.contains("://") {
                    url.clone()
                } else {
                    format!("http://{url}")
                }
            }
        }
    }
    pub fn name(&self) -> String {
        match self {
            Tool::Burp => "Burp Suite".into(),
            Tool::Caido => "Caido".into(),
            Tool::Zap => "OWASP ZAP".into(),
            Tool::Mitmproxy => "mitmproxy".into(),
            Tool::Custom(u) => format!("proxy {u}"),
        }
    }
    pub fn parse(s: &str) -> Option<Tool> {
        Some(match s.trim().to_lowercase().as_str() {
            "burp" | "burpsuite" => Tool::Burp,
            "caido" => Tool::Caido,
            "zap" | "owasp-zap" => Tool::Zap,
            "mitm" | "mitmproxy" | "mitmdump" => Tool::Mitmproxy,
            "" | "none" | "off" => return None,
            other => Tool::Custom(other.to_string()),
        })
    }
    /// Is a proxy actually listening where this tool expects to be?
    ///
    /// Checked before a run commits to routing through it: an operator who
    /// typed `--intercept burp` but forgot to start Burp should be told, not
    /// have every request fail with a connection error three minutes in.
    pub async fn is_listening(&self) -> bool {
        let url = self.proxy_url();
        let hostport = url.split("://").nth(1).unwrap_or(&url).trim_end_matches('/');
        let addr: Option<SocketAddr> = hostport.to_socket_addrs_first();
        match addr {
            Some(a) => tokio::time::timeout(Duration::from_millis(600), tokio::net::TcpStream::connect(a)).await.map(|r| r.is_ok()).unwrap_or(false),
            None => false,
        }
    }
}

trait ToSocketAddrFirst {
    fn to_socket_addrs_first(&self) -> Option<SocketAddr>;
}
impl ToSocketAddrFirst for str {
    fn to_socket_addrs_first(&self) -> Option<SocketAddr> {
        use std::net::ToSocketAddrs;
        self.to_socket_addrs().ok().and_then(|mut it| it.next())
    }
}

/// One request/response the interceptor saw.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Flow {
    pub at: u64,
    pub method: String,
    pub url: String,
    pub status: u16,
    /// Bytes client→server (request) and server→client (response). For a
    /// tunnelled HTTPS connection this is all we can honestly report.
    pub req_bytes: usize,
    pub resp_bytes: usize,
    /// True when this was a CONNECT tunnel (TLS body not visible to us).
    #[serde(default)]
    pub tunnelled: bool,
    /// Response content-type, when seen in cleartext.
    #[serde(default)]
    pub content_type: String,
    /// True when the scope gate refused this flow (403/400/411/413). Denied
    /// flows record metadata only — never request headers or bodies.
    #[serde(default)]
    pub denied: bool,
}

/// How the harness should route its traffic.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Run the harness's own recording interceptor.
    pub own_interceptor: bool,
    /// Where the own interceptor binds.
    pub bind: SocketAddr,
    /// Forward upstream to this tool after recording (full HTTPS interception).
    pub upstream: Option<Tool>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            own_interceptor: false,
            bind: "127.0.0.1:8899".parse().unwrap(),
            upstream: None,
        }
    }
}

impl ProxyConfig {
    /// Parse an operator spec.
    ///
    /// ```text
    ///   burp | caido | zap | mitmproxy      → route straight through the tool
    ///   own                                 → own interceptor only, no upstream
    ///   own+burp | own+caido | own+…        → own interceptor, recording, then the tool
    ///   http://127.0.0.1:8080               → an explicit upstream proxy
    /// ```
    pub fn parse(spec: &str) -> Result<ProxyConfig, String> {
        let s = spec.trim().to_lowercase();
        if s.is_empty() || s == "off" || s == "none" {
            return Ok(ProxyConfig::default());
        }
        if let Some(rest) = s.strip_prefix("own+") {
            let tool = Tool::parse(rest).ok_or_else(|| format!("unknown upstream tool `{rest}`"))?;
            return Ok(ProxyConfig { own_interceptor: true, upstream: Some(tool), ..Default::default() });
        }
        if s == "own" {
            return Ok(ProxyConfig { own_interceptor: true, upstream: None, ..Default::default() });
        }
        let tool = Tool::parse(&s).ok_or_else(|| format!("unrecognised intercept spec `{spec}`"))?;
        // A bare tool routes straight through it — no own interceptor, because
        // the tool already records. The own interceptor is for adding recording
        // where there is none, or a passive log alongside the tool (own+tool).
        Ok(ProxyConfig { own_interceptor: false, upstream: Some(tool), ..Default::default() })
    }

    /// The proxy URL the HTTP client and child processes should use.
    ///
    /// When the own interceptor is on, that is its address (it forwards upstream
    /// itself). Otherwise it is the tool's address directly. `None` means no
    /// proxying at all.
    pub fn client_proxy_url(&self) -> Option<String> {
        if self.own_interceptor {
            Some(format!("http://{}", self.bind))
        } else {
            self.upstream.as_ref().map(|t| t.proxy_url())
        }
    }

    /// Environment for child processes (curl, tool commands) so they route the
    /// same way the harness does.
    pub fn env(&self) -> Vec<(String, String)> {
        match self.client_proxy_url() {
            Some(p) => vec![
                ("HTTP_PROXY".into(), p.clone()),
                ("HTTPS_PROXY".into(), p.clone()),
                ("http_proxy".into(), p.clone()),
                ("https_proxy".into(), p),
            ],
            None => Vec::new(),
        }
    }

    pub fn summary(&self) -> String {
        match (self.own_interceptor, &self.upstream) {
            (true, Some(t)) => format!("own interceptor on {} → {}", self.bind, t.name()),
            (true, None) => format!("own interceptor on {} (HTTP recorded, HTTPS tunnelled)", self.bind),
            (false, Some(t)) => format!("routing through {}", t.name()),
            (false, None) => "direct (no interception)".into(),
        }
    }
}

/// Extra admission grants beyond the run's target scope: OOB callback
/// suffixes and public model-provider hosts (NO_PROXY consumers).
#[derive(Debug, Clone, Default)]
pub struct ExtraAllow {
    /// Normalized bare domains (no `*.`, non-empty) for OOB callback infra.
    pub oob_suffixes: Vec<String>,
    /// Normalized PUBLIC model-provider hostnames ONLY — never
    /// loopback/localhost/private literals.
    pub passthrough_hosts: Vec<String>,
}

/// Apex and subdomains match; `evil-oob.example` never matches `oob.example`.
pub(crate) fn host_matches_domain(host_norm: &str, domain: &str) -> bool {
    !domain.is_empty() && (host_norm == domain || host_norm.ends_with(&format!(".{domain}")))
}

/// Listener lifecycle: the accept-loop handle plus a stop flag, so dropping
/// the owning `Interceptor` (via `ChokeGuard`) stops the loop and closes
/// active relays within one tick.
struct ListenerLifecycle {
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stopping: Arc<std::sync::atomic::AtomicBool>,
}

impl Default for ListenerLifecycle {
    fn default() -> Self {
        ListenerLifecycle {
            task: Mutex::new(None),
            stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

impl Drop for ListenerLifecycle {
    fn drop(&mut self) {
        self.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut g) = self.task.lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
    }
}

/// The running own interceptor: a recording forward proxy.
///
/// With `policy` set (SEC-010 `scoped`) it is also the scope-checked egress
/// choke: every admission runs `ScopePolicy::check_connect` + rebind-guarded
/// DNS pinning, CONNECT dials pinned IPs, and refusals are 403 + `denied`
/// flows. With `policy: None` it is the legacy unscoped recorder.
#[derive(Clone)]
pub struct Interceptor {
    upstream: Option<String>,
    flows: Arc<Mutex<Vec<Flow>>>,
    jsonl: Option<String>,
    policy: Option<Arc<crate::scope::ScopePolicy>>,
    rebind: Option<Arc<Mutex<crate::netguard::RebindGuard>>>,
    extras: ExtraAllow,
    resolver: Option<Arc<dyn Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync>>,
    lifecycle: Arc<ListenerLifecycle>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Interceptor {
    /// Legacy unscoped interceptor (library default) — behavior byte-for-byte
    /// what it was before the execution boundary existed.
    pub fn new(upstream: Option<String>) -> Self {
        Interceptor {
            upstream,
            flows: Arc::new(Mutex::new(Vec::new())),
            jsonl: None,
            policy: None,
            rebind: None,
            extras: ExtraAllow::default(),
            resolver: None,
            lifecycle: Arc::new(ListenerLifecycle::default()),
            cancel: None,
        }
    }

    /// Scope-checked egress choke: admits by `policy` (plus `extras`), pins
    /// DNS through a per-run `RebindGuard`, and refuses with 403 flows.
    pub fn scoped(policy: crate::scope::ScopePolicy, extras: ExtraAllow, upstream: Option<String>) -> Self {
        Interceptor {
            upstream,
            flows: Arc::new(Mutex::new(Vec::new())),
            jsonl: None,
            policy: Some(Arc::new(policy)),
            rebind: Some(Arc::new(Mutex::new(crate::netguard::RebindGuard::new()))),
            extras,
            resolver: None,
            lifecycle: Arc::new(ListenerLifecycle::default()),
            cancel: None,
        }
    }

    /// Stop admitting (and close relays within a tick) once `cancel` is set.
    pub fn with_cancel(mut self, cancel: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// DNS seam for tests: production leaves `None` and admits use
    /// `netguard::resolve`.
    pub fn with_resolver<F>(mut self, f: F) -> Self
    where
        F: Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync + 'static,
    {
        self.resolver = Some(Arc::new(f));
        self
    }

    /// Also append every flow to a JSONL file, so a run's traffic survives it.
    pub fn logging_to(mut self, path: impl Into<String>) -> Self {
        self.jsonl = Some(path.into());
        self
    }

    pub fn flows(&self) -> Vec<Flow> {
        self.flows.lock().map(|f| f.clone()).unwrap_or_default()
    }

    /// Distinct hosts seen — the passive-discovery product.
    pub fn hosts(&self) -> Vec<String> {
        let mut hs: Vec<String> = self
            .flows()
            .iter()
            .filter_map(|f| f.url.split("://").nth(1).map(|r| r.split('/').next().unwrap_or("").to_string()))
            .filter(|h| !h.is_empty())
            .collect();
        hs.sort();
        hs.dedup();
        hs
    }

    fn record(&self, flow: Flow) {
        if let Some(path) = &self.jsonl {
            if let Ok(line) = serde_json::to_string(&flow) {
                use std::io::Write;
                if let Ok(mut fh) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(fh, "{line}");
                }
            }
        }
        if let Ok(mut f) = self.flows.lock() {
            if f.len() >= 20_000 {
                f.remove(0);
            }
            f.push(flow);
        }
    }

    fn stopping(&self) -> bool {
        self.cancel.as_ref().map(|c| c.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(false)
            || self.lifecycle.stopping.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Stop the accept loop and close relays within a tick (idempotent). The
    /// accept loop holds an `Interceptor` clone, so dropping the owner alone
    /// cannot stop it — the owner (ChokeGuard) calls this explicitly.
    pub fn stop(&self) {
        self.lifecycle.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut g) = self.lifecycle.task.lock() {
            if let Some(h) = g.take() {
                h.abort();
            }
        }
    }

    /// Synchronous admission core: scope gate → rebind-guarded DNS pin.
    /// Returns the pinned addresses a connection may dial, nothing else.
    pub fn admit_with(&self, host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
        let Some(policy) = &self.policy else {
            return Err("scope gate not configured".into());
        };
        if self.stopping() {
            return Err("run cancelled".into());
        }
        if port == 0 {
            return Err("invalid port 0".into());
        }
        let norm = crate::netguard::normalize_host(host);
        if norm.is_empty() {
            return Err("empty host".into());
        }
        let resolve: Arc<dyn Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync> = self
            .resolver
            .clone()
            .unwrap_or_else(|| Arc::new(|h: &str| crate::netguard::resolve(h)));
        let mut g = self
            .rebind
            .as_ref()
            .unwrap()
            .lock()
            .map_err(|_| "rebind lock poisoned".to_string())?;
        // Passthrough (model providers): skip the target scope gate but never
        // the private-resolution and rebind refusals. Loopback/localhost is
        // excluded from `passthrough_hosts` at construction (C6), so this can
        // never whitelist a local loopback service.
        if self.extras.passthrough_hosts.iter().any(|p| p == &norm) {
            return crate::netguard::pin_with(&norm, &mut g, false, |h| resolve(h));
        }
        // OOB callback infra: same non-private + rebind-checked pinning.
        if self.extras.oob_suffixes.iter().any(|d| host_matches_domain(&norm, d)) {
            return crate::netguard::pin_with(&norm, &mut g, false, |h| resolve(h));
        }
        let d = policy.check_connect(&norm, port);
        if !d.allowed() {
            return Err(d.reason().to_string());
        }
        crate::netguard::pin_with(&norm, &mut g, policy.explicitly_hard_host(&norm), |h| resolve(h))
    }

    /// [`admit_with`] off the reactor thread (blocking `to_socket_addrs`).
    pub async fn admit(&self, host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
        let me = self.clone();
        let host = host.to_string();
        tokio::task::spawn_blocking(move || me.admit_with(&host, port))
            .await
            .map_err(|e| format!("admission task join failed: {e}"))?
    }

    /// Start listening; returns the actually-bound address (so port `0` is
    /// usable). Serving continues until this `Interceptor` (or a clone holding
    /// the same lifecycle) is dropped.
    pub async fn listen(&self, bind: SocketAddr) -> std::io::Result<SocketAddr> {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let local = listener.local_addr()?;
        // Detached lifecycle for the loop: same shared stop flag, no task-slot
        // back-reference — so dropping every external clone aborts the loop
        // (ListenerLifecycle::Drop) instead of being kept alive by it.
        let mut loop_me = self.clone();
        loop_me.lifecycle = Arc::new(ListenerLifecycle {
            task: Mutex::new(None),
            stopping: self.lifecycle.stopping.clone(),
        });
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((sock, _)) = accepted else { continue };
                        let me = loop_me.clone();
                        tokio::spawn(async move {
                            let _ = me.serve(sock).await;
                        });
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {
                        if loop_me.stopping() {
                            break;
                        }
                    }
                }
            }
        });
        if let Ok(mut g) = self.lifecycle.task.lock() {
            *g = Some(handle);
        }
        Ok(local)
    }

    async fn serve(&self, mut client: tokio::net::TcpStream) -> std::io::Result<()> {
        // Read the request head (up to the blank line). Proxies see the head
        // before the body, and the first line tells us CONNECT vs absolute-URI.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while head.len() < 32 * 1024 {
            let n = client.read(&mut byte).await?;
            if n == 0 {
                break;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_str = String::from_utf8_lossy(&head).to_string();
        let first = head_str.lines().next().unwrap_or("").to_string();
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let is_connect = method.eq_ignore_ascii_case("CONNECT");

        let (host, port, flow_url) = if is_connect {
            let (h, p) = split_authority(&target, 443);
            (h, p, format!("https://{target}"))
        } else if target.starts_with("http://") {
            let u = reqwest::Url::parse(&target).ok();
            let p = u.as_ref().and_then(|u| u.port_or_known_default()).unwrap_or(80);
            let h = u.as_ref().and_then(|u| u.host_str().map(|s| s.to_string())).unwrap_or_default();
            (h, p, target.clone())
        } else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\nthis proxy handles absolute-form HTTP and CONNECT").await;
            return Ok(());
        };

        if self.policy.is_some() {
            match self.admit(&host, port).await {
                Err(reason) => {
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        reason.len(),
                        reason
                    );
                    let _ = client.write_all(resp.as_bytes()).await;
                    // Denied flows carry metadata only — never request
                    // headers (auth cookies/tokens) or bodies.
                    self.record(Flow {
                        at: now(),
                        method: method.to_uppercase(),
                        url: flow_url,
                        status: 403,
                        req_bytes: 0,
                        resp_bytes: reason.len(),
                        tunnelled: is_connect,
                        content_type: "text/plain".into(),
                        denied: true,
                    });
                    return Ok(());
                }
                Ok(pinned) => {
                    return if is_connect {
                        self.tunnel(client, &target, port, Some(pinned)).await
                    } else {
                        self.forward_http(client, &method, &target, &head_str, Some(pinned)).await
                    };
                }
            }
        }

        // Legacy unscoped: pre-SEC-010 behavior, minus the response
        // duplicate content-length bug (pure fix, applies to both modes).
        if is_connect {
            self.tunnel(client, &target, port, None).await
        } else {
            self.forward_http(client, &method, &target, &head_str, None).await
        }
    }

    /// Plain HTTP: forward via reqwest (honouring an upstream proxy), record
    /// the full flow, and write the response back to the client. `pinned`
    /// gates the scope-checked path: request body forwarded and checked
    /// against the policy, TCP dial pinned to admitted IPs (body forwarding
    /// and the content-length fixes are shared with the legacy path — no
    /// existing behavior test asserts a dropped body).
    async fn forward_http(
        &self,
        mut client: tokio::net::TcpStream,
        method: &str,
        url: &str,
        head: &str,
        pinned: Option<Vec<std::net::IpAddr>>,
    ) -> std::io::Result<()> {
        let method_up = method.to_uppercase();
        let now_at = now();
        // Body framing. v4.5 requires Content-Length: chunked request bodies
        // are refused (411) so the body and the scope check can never be
        // desynchronized.
        if chunked_body(head) {
            self.deny_http(&mut client, &method_up, url, 411, "length required", now_at).await;
            return Ok(());
        }
        let cl = match content_length(head) {
            Ok(n) => n,
            Err(()) => {
                self.deny_http(&mut client, &method_up, url, 400, "invalid content-length", now_at).await;
                return Ok(());
            }
        };
        if cl > MAX_FORWARD_BODY {
            self.deny_http(&mut client, &method_up, url, 413, "request body too large", now_at).await;
            return Ok(());
        }
        let mut body_bytes = vec![0u8; cl];
        if cl > 0 {
            let read = tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut body_bytes)).await;
            if !matches!(read, Ok(Ok(_))) {
                self.deny_http(&mut client, &method_up, url, 400, "request body read failed", now_at).await;
                return Ok(());
            }
        }

        // Scope gate on the real method+body (gated path only). The choke's
        // rate ledger only ever emits Warn, so admit's check_connect plus this
        // check_request causes zero extra denials.
        if let Some(policy) = &self.policy {
            let d = policy.check_request(url, method, &String::from_utf8_lossy(&body_bytes));
            if !d.allowed() {
                let reason = d.reason().to_string();
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    reason.len(),
                    reason
                );
                let _ = client.write_all(resp.as_bytes()).await;
                self.record(Flow {
                    at: now_at,
                    method: method_up.clone(),
                    url: url.to_string(),
                    status: 403,
                    req_bytes: head.len() + body_bytes.len(),
                    resp_bytes: reason.len(),
                    tunnelled: false,
                    content_type: "text/plain".into(),
                    denied: true,
                });
                return Ok(());
            }
        }

        let client_http = if pinned.is_some() {
            // A bad upstream must fail loudly (502), never silently skip.
            if let Some(up) = &self.upstream {
                if reqwest::Proxy::all(up).is_err() {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\ninvalid upstream proxy").await;
                    self.record(Flow { at: now_at, method: method_up.clone(), url: url.to_string(), status: 502, req_bytes: head.len() + body_bytes.len(), resp_bytes: 0, tunnelled: false, content_type: String::new(), denied: false });
                    return Ok(());
                }
            }
            let u = reqwest::Url::parse(url).ok();
            let host = u.as_ref().and_then(|u| u.host_str().map(|s| s.to_string())).unwrap_or_default();
            let port = u.as_ref().and_then(|u| u.port_or_known_default()).unwrap_or(80);
            let is_name = !host.is_empty() && crate::netguard::parse_ip_any(&crate::netguard::normalize_host(&host)).is_none();
            let addrs: Vec<SocketAddr> = pinned
                .as_ref()
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
                .unwrap_or_default();
            let pin_addrs: &[SocketAddr] = if self.upstream.is_none() && is_name { &addrs } else { &[] };
            forward_builder(self.upstream.as_deref(), pin_addrs, &host).build().unwrap_or_default()
        } else {
            let mut b = reqwest::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none());
            if let Some(up) = &self.upstream {
                if let Ok(px) = reqwest::Proxy::all(up) {
                    b = b.proxy(px);
                }
            }
            b.build().unwrap_or_default()
        };

        let m = reqwest::Method::from_bytes(method_up.as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut rb = client_http.request(m, url);
        let req_bytes = head.len() + body_bytes.len();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                // Hop-by-hop headers a proxy must not forward, plus
                // content-length (reqwest recomputes it from the body).
                if !matches!(k.to_lowercase().as_str(), "proxy-connection" | "connection" | "host" | "content-length") {
                    rb = rb.header(k, v.trim());
                }
            }
        }
        rb = rb.body(body_bytes);

        match rb.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let mut out = format!("HTTP/1.1 {status} {}\r\n", resp.status().canonical_reason().unwrap_or(""));
                for (k, v) in resp.headers().iter() {
                    if !matches!(k.as_str(), "transfer-encoding" | "connection" | "content-length") {
                        out.push_str(&format!("{}: {}\r\n", k, v.to_str().unwrap_or("")));
                    }
                }
                let body = resp.bytes().await.unwrap_or_default();
                out.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", body.len()));
                client.write_all(out.as_bytes()).await?;
                client.write_all(&body).await?;
                self.record(Flow {
                    at: now_at,
                    method: method_up,
                    url: url.to_string(),
                    status,
                    req_bytes,
                    resp_bytes: body.len(),
                    tunnelled: false,
                    content_type: ct,
                    denied: false,
                });
            }
            Err(e) => {
                let _ = client.write_all(format!("HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n{e}").as_bytes()).await;
                self.record(Flow { at: now_at, method: method_up, url: url.to_string(), status: 502, req_bytes, resp_bytes: 0, tunnelled: false, content_type: String::new(), denied: false });
            }
        }
        Ok(())
    }

    async fn deny_http(&self, client: &mut tokio::net::TcpStream, method: &str, url: &str, status: u16, reason: &str, at: u64) {
        let line = match status {
            400 => "400 Bad Request",
            403 => "403 Forbidden",
            411 => "411 Length Required",
            413 => "413 Payload Too Large",
            _ => "400 Bad Request",
        };
        let _ = client
            .write_all(format!("HTTP/1.1 {line}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reason}", reason.len()).as_bytes())
            .await;
        self.record(Flow {
            at,
            method: method.to_string(),
            url: url.to_string(),
            status,
            req_bytes: 0,
            resp_bytes: reason.len(),
            tunnelled: false,
            content_type: "text/plain".into(),
            denied: true,
        });
    }

    /// HTTPS: open a tunnel, record what we can see without breaking TLS.
    ///
    /// With `pinned`, the direct dial goes to the admitted addresses only —
    /// never a fresh by-name `TcpStream::connect` (TOCTOU DNS rebind). With an
    /// upstream tool the CONNECT is replayed to it verbatim; its status line is
    /// now actually checked (a refused CONNECT is a 502 to our client, never a
    /// bare `200 Connection Established`).
    async fn tunnel(
        &self,
        mut client: tokio::net::TcpStream,
        target: &str,
        port: u16,
        pinned: Option<Vec<std::net::IpAddr>>,
    ) -> std::io::Result<()> {
        let now_at = now();
        let (mut server, via_upstream) = if let Some(up) = &self.upstream {
            // Upstream is a trusted local proxy: resolving IT by name is
            // expected (same as legacy), but only once and with a timeout.
            let hostport = match reqwest::Url::parse(up) {
                Ok(u) => {
                    let h = u.host_str().unwrap_or("").to_string();
                    let p = u.port_or_known_default().unwrap_or(80);
                    format!("{h}:{p}")
                }
                Err(_) => up.split("://").nth(1).unwrap_or(up).trim_end_matches('/').to_string(),
            };
            let addrs: Vec<std::net::IpAddr> = tokio::net::lookup_host(&hostport)
                .await
                .map(|it| it.map(|s| s.ip()).collect())
                .unwrap_or_default();
            let up_port = hostport.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(80);
            match connect_pinned(&addrs, up_port).await {
                Some(mut s) => {
                    // Replay the CONNECT to the upstream proxy verbatim, then
                    // read its head byte-by-byte (cap 8192, 10s) — a single
                    // slurp can hang and leave header bytes in the stream.
                    let handshake = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                    if s.write_all(handshake.as_bytes()).await.is_err() {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 28\r\n\r\nupstream proxy refused CONNECT").await;
                        self.record(Flow { at: now_at, method: "CONNECT".into(), url: format!("https://{target}"), status: 502, req_bytes: 0, resp_bytes: 0, tunnelled: true, content_type: String::new(), denied: false });
                        return Ok(());
                    }
                    let mut resp_head = Vec::new();
                    let mut byte = [0u8; 1];
                    let mut ok = true;
                    while !resp_head.ends_with(b"\r\n\r\n") {
                        if resp_head.len() >= 8192 {
                            ok = false;
                            break;
                        }
                        match tokio::time::timeout(Duration::from_secs(10), s.read(&mut byte)).await {
                            Ok(Ok(0)) => { ok = false; break; }
                            Ok(Ok(_)) => resp_head.push(byte[0]),
                            _ => { ok = false; break; }
                        }
                    }
                    let status_ok = ok
                        && String::from_utf8_lossy(&resp_head)
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            == Some("200");
                    if !status_ok {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 28\r\n\r\nupstream proxy refused CONNECT").await;
                        self.record(Flow { at: now_at, method: "CONNECT".into(), url: format!("https://{target}"), status: 502, req_bytes: 0, resp_bytes: 0, tunnelled: true, content_type: String::new(), denied: false });
                        return Ok(());
                    }
                    (s, true)
                }
                None => {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 28\r\n\r\nupstream proxy refused CONNECT").await;
                    self.record(Flow { at: now_at, method: "CONNECT".into(), url: format!("https://{target}"), status: 502, req_bytes: 0, resp_bytes: 0, tunnelled: true, content_type: String::new(), denied: false });
                    return Ok(());
                }
            }
        } else {
            // Gated direct: dial the pinned admitted IPs only. Legacy direct
            // keeps the pre-SEC-010 by-name connect.
            let connected = match &pinned {
                Some(ips) => connect_pinned(ips, port).await,
                None => tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target)).await.ok().and_then(|r| r.ok()),
            };
            match connected {
                Some(s) => (s, false),
                None => {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 15\r\n\r\nconnect refused").await;
                    self.record(Flow { at: now_at, method: "CONNECT".into(), url: format!("https://{target}"), status: 502, req_bytes: 0, resp_bytes: 0, tunnelled: true, content_type: String::new(), denied: false });
                    return Ok(());
                }
            }
        };
        // Tell the client the tunnel is open (unless the upstream already did,
        // in which case we still must, since the client spoke to us).
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;

        // Relay both directions, counting bytes. The bodies are TLS ciphertext;
        // we record the shape, not the content — honestly. Cancel/drop closes
        // both sockets within one 100ms tick.
        let (mut cr, mut cw) = client.split();
        let (mut sr, mut sw) = server.split();
        let relay = async {
            let (up, down) = tokio::join!(
                tokio::io::copy(&mut cr, &mut sw),
                tokio::io::copy(&mut sr, &mut cw)
            );
            (up.unwrap_or(0) as usize, down.unwrap_or(0) as usize)
        };
        tokio::pin!(relay);
        let (req_bytes, resp_bytes) = loop {
            tokio::select! {
                r = &mut relay => break r,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if self.stopping() {
                        break (0, 0);
                    }
                }
            }
        };
        let _ = via_upstream;
        self.record(Flow {
            at: now_at,
            method: "CONNECT".into(),
            url: format!("https://{target}"),
            status: 200,
            req_bytes,
            resp_bytes,
            tunnelled: true,
            content_type: String::new(),
            denied: false,
        });
        Ok(())
    }
}

/// Maximum forwarded request body (16 MiB) — over-cap is a 413, not an
/// unbounded read.
const MAX_FORWARD_BODY: usize = 16 * 1024 * 1024;

/// Content-Length of a request head: absent → 0, invalid/negative → Err.
fn content_length(head: &str) -> Result<usize, ()> {
    let mut cl = 0usize;
    let mut seen = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse::<usize>().map_err(|_| ())?;
                seen = true;
            }
        }
    }
    let _ = seen;
    Ok(cl)
}

/// A non-identity `Transfer-Encoding` means a chunked body we refuse in v4.5.
fn chunked_body(head: &str) -> bool {
    head.lines().skip(1).filter_map(|l| l.split_once(':')).any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("transfer-encoding") && {
            let v = v.trim();
            !v.is_empty() && !v.eq_ignore_ascii_case("identity")
        }
    })
}

/// The gated forward client's builder: env proxies cleared FIRST (the choke's
/// own outbound reqwest must never loop back into its own `HTTP_PROXY`), then
/// an explicit upstream proxy if any, then DNS pinning for domain names.
fn forward_builder(upstream: Option<&str>, pinned_addrs: &[SocketAddr], host: &str) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(up) = upstream {
        if let Ok(px) = reqwest::Proxy::all(up) {
            builder = builder.proxy(px);
        }
    }
    if !pinned_addrs.is_empty() && !host.is_empty() {
        builder = builder.resolve_to_addrs(host, pinned_addrs);
    }
    builder
}

/// Dial exactly these IPs — never a by-name connect. First success wins.
async fn connect_pinned(ips: &[std::net::IpAddr], port: u16) -> Option<tokio::net::TcpStream> {
    for ip in ips {
        if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(SocketAddr::new(*ip, port))).await {
            return Some(s);
        }
    }
    None
}

/// Split an authority (`host:port`, `[v6]:port`, bare host or bare v6) into
/// normalized host + port. Unparseable ports become 0 so `admit` refuses
/// (`invalid port 0`) instead of guessing.
pub(crate) fn split_authority(target: &str, default_port: u16) -> (String, u16) {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let tail = tail.trim_start_matches(':');
            if tail.is_empty() {
                return (host.to_string(), default_port);
            }
            return (host.to_string(), tail.parse().unwrap_or(0));
        }
    }
    match t.matches(':').count() {
        0 => (t.to_string(), default_port),
        1 => {
            let (h, p) = t.rsplit_once(':').unwrap();
            (h.to_string(), p.parse().unwrap_or(0))
        }
        _ => {
            if t.parse::<std::net::Ipv6Addr>().is_ok() {
                (t.to_string(), default_port)
            } else {
                (t.to_string(), 0)
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_specs_map_to_the_right_upstream() {
        assert_eq!(Tool::parse("burp"), Some(Tool::Burp));
        assert_eq!(Tool::parse("caido"), Some(Tool::Caido));
        assert_eq!(Tool::parse("mitmproxy"), Some(Tool::Mitmproxy));
        assert_eq!(Tool::parse("off"), None);
        assert_eq!(Tool::Burp.proxy_url(), "http://127.0.0.1:8080");
        assert_eq!(Tool::Custom("127.0.0.1:9000".into()).proxy_url(), "http://127.0.0.1:9000");
    }

    #[test]
    fn a_bare_tool_routes_through_it_without_the_own_interceptor() {
        let c = ProxyConfig::parse("burp").unwrap();
        assert!(!c.own_interceptor, "the tool already records — no need to double up");
        assert_eq!(c.upstream, Some(Tool::Burp));
        assert_eq!(c.client_proxy_url().as_deref(), Some("http://127.0.0.1:8080"));
    }

    #[test]
    fn own_plus_tool_records_then_forwards() {
        let c = ProxyConfig::parse("own+caido").unwrap();
        assert!(c.own_interceptor);
        assert_eq!(c.upstream, Some(Tool::Caido));
        // Clients point at the own interceptor, which forwards to the tool.
        assert_eq!(c.client_proxy_url(), Some(format!("http://{}", c.bind)));
    }

    #[test]
    fn own_alone_records_with_no_upstream() {
        let c = ProxyConfig::parse("own").unwrap();
        assert!(c.own_interceptor && c.upstream.is_none());
        assert!(c.summary().contains("HTTPS tunnelled"), "the summary is honest about not decrypting TLS");
    }

    #[test]
    fn off_means_direct() {
        let c = ProxyConfig::parse("").unwrap();
        assert!(c.client_proxy_url().is_none());
        assert!(c.env().is_empty());
    }

    #[test]
    fn child_env_covers_both_cases_of_the_variable() {
        let c = ProxyConfig::parse("burp").unwrap();
        let env = c.env();
        assert!(env.iter().any(|(k, _)| k == "HTTPS_PROXY"));
        assert!(env.iter().any(|(k, _)| k == "https_proxy"), "curl reads the lowercase one");
    }

    #[tokio::test]
    async fn the_own_interceptor_records_a_plain_http_flow() {
        // A tiny origin server the interceptor will forward to.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = origin.accept().await {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nhi").await;
            }
        });

        let interceptor = Interceptor::new(None);
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let me = interceptor.clone();
        tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let _ = me.serve(sock).await;
            }
        });

        // Speak proxy protocol: absolute-form request line.
        let mut c = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("GET http://{origin_addr}/x HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp)).await;
        assert!(String::from_utf8_lossy(&resp).contains("hi"), "the interceptor relayed the origin's body");

        // Give the record a beat, then check the flow was captured.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let flows = interceptor.flows();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].status, 200);
        assert!(!flows[0].tunnelled);
        assert!(interceptor.hosts().iter().any(|h| h == &origin_addr.to_string()));
    }
}

/// SEC-010 C5 mechanical verifiers: FN-2/3/4/5 (regressions that must turn
/// tests red) and FP-1/2/3 (positive paths that must stay green). Each FN item
/// pairs a behavioral test on live sockets with a deterministic marker/mutation
/// check on this file's own source (`include_str!`), assembled via `format!`
/// so the test never self-matches the marker it counts.
#[cfg(test)]
mod sec010_c5_verifiers {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Loopback origin mock: reads head + Content-Length body, replies through
    /// the closure (which sees the full raw request), counts hits.
    async fn origin<F>(route: F, hits: Option<Arc<AtomicUsize>>) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(String) -> String + Send + Sync + 'static,
    {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                if let Some(c) = &hits {
                    c.fetch_add(1, Ordering::SeqCst);
                }
                let mut req: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let head_end = req.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..head_end]).to_string();
                let cl: usize = head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                while req.len() < head_end + cl {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let resp = route(String::from_utf8_lossy(&req).to_string());
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        (addr, h)
    }

    /// Loopback echo origin — for tunneled-byte proofs.
    async fn echo_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, h)
    }

    fn http_ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    fn policy_allowing(hard: Vec<crate::scope::Pattern>) -> crate::scope::ScopePolicy {
        let mut p = crate::scope::ScopePolicy::for_target("http://127.0.0.1/");
        p.hard = hard;
        p.soft.max_requests_per_minute = 0;
        p
    }

    fn scoped<F>(policy: crate::scope::ScopePolicy, resolve: F) -> Interceptor
    where
        F: Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync + 'static,
    {
        Interceptor::scoped(policy, ExtraAllow::default(), None).with_resolver(resolve)
    }

    fn loopback() -> std::net::IpAddr {
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    }

    /// One absolute-form (or CONNECT) request through a listening interceptor.
    async fn wire(proxy_addr: SocketAddr, req: &str) -> String {
        let mut c = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut resp)).await;
        String::from_utf8_lossy(&resp).to_string()
    }

    fn fn_slice<'a>(src: &'a str, head: &str) -> &'a str {
        let i = src.find(head).expect("function head present");
        let rest = &src[i + head.len()..];
        let end = [
            "\nfn ", "\npub fn ", "\npub async fn ", "\nasync fn ", "\n    fn ", "\n    pub fn ",
            "\n    async fn ", "\n    pub async fn ", "\nconst ", "\npub const ", "\nimpl ", "\n/// ",
        ]
        .iter()
        .filter_map(|m| rest.find(*m))
        .min()
        .unwrap_or(rest.len());
        &rest[..end]
    }

    /// FN-2 behavioral: the host gate is the scope policy, not the resolver —
    /// `evil.test` RESOLVES (to a public IP, so the rebind/private refusals
    /// cannot mask the scope gate) and is still refused at the wire, while an
    /// allowed host delivers and the origin sees only the allowed request.
    /// If `admit` stopped enforcing the scope check, `evil.test` would be
    /// admitted and the 403s below would disappear.
    #[tokio::test]
    async fn fn2_hosts_outside_the_scope_are_refused_even_when_they_resolve() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (o_addr, oh) = origin(|_| http_ok("OK-BODY"), Some(hits.clone())).await;
        let policy = policy_allowing(vec![crate::scope::Pattern::Host("app.example.com".into())]);
        let icept = scoped(policy, |h: &str| match h {
            // evil.test resolves PUBLIC: without the scope gate, admission
            // would succeed and the wire test below would go red.
            "evil.test" => vec!["93.184.216.35".parse::<std::net::IpAddr>().unwrap()],
            "app.example.com" => vec![loopback()],
            _ => vec![],
        });
        let err = icept.admit_with("evil.test", 443).expect_err("resolving is not authorizing");
        assert!(err.contains("outside the authorized scope"), "{err}");
        assert!(icept.admit_with("app.example.com", 443).is_ok());

        let proxy_addr = icept.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let r1 = wire(proxy_addr, "GET http://evil.test/x HTTP/1.1\r\nHost: evil.test\r\n\r\n").await;
        assert!(r1.starts_with("HTTP/1.1 403"), "{r1}");
        let r2 = wire(proxy_addr, "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n").await;
        assert!(r2.starts_with("HTTP/1.1 403"), "{r2}");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a refused host must never reach an origin");

        let p = o_addr.port();
        let ok = wire(proxy_addr, &format!("GET http://app.example.com:{p}/ok HTTP/1.1\r\nHost: app.example.com:{p}\r\n\r\n")).await;
        assert!(ok.starts_with("HTTP/1.1 200") && ok.contains("OK-BODY"), "{ok}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "the allowed request is the only one that dials");
        let flows = icept.flows();
        assert_eq!(flows.iter().filter(|f| f.denied).count(), 2);
        assert!(flows.iter().any(|f| !f.denied && f.status == 200));
        oh.abort();
    }

    /// FN-2 marker pair: the scope gate exists exactly once, inside
    /// `admit_with`; the fixture mutation replaces it with an unconditional
    /// allow (which is what the reverted logic looks like) and removes the
    /// marker. Neighbor (the async admission wrapper) is unchanged.
    #[test]
    fn fn2_admit_scope_gate_marker_pair() {
        let src = include_str!("proxy.rs");
        let m = format!("policy.check_connect(&norm, {})", "port");
        assert_eq!(src.split(&m).count() - 1, 1, "the scope gate must run exactly once per admission");
        let slice = fn_slice(src, "pub fn admit_with(");
        assert_eq!(slice.split(&m).count() - 1, 1, "the gate must live inside admit_with");
        let mutated = src.replace(&m, "crate::scope::Decision::Allow");
        assert_ne!(mutated, src);
        assert_eq!(mutated.split(&m).count() - 1, 0, "mutation must remove the gate marker");
        let neighbor = format!("pub async fn {}(", "admit");
        assert_eq!(src.split(&neighbor).count() - 1, 1);
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "neighbor marker unchanged");
    }

    /// FN-3 behavioral: the tunnel dials the ADMITTED IPs, never the name —
    /// `pinned-only.invalid` is RFC-reserved (guaranteed NXDOMAIN), so a
    /// by-name dial could only fail; the 200 and the echoed bytes prove the
    /// connection went to the pinned loopback address instead. Reverting the
    /// gated branch to a name dial turns this red (502, no echo).
    #[tokio::test]
    async fn fn3_the_tunnel_dials_the_pinned_ip_never_the_name() {
        let (o_addr, oh) = echo_origin().await;
        let policy = policy_allowing(vec![crate::scope::Pattern::Host("pinned-only.invalid".into())]);
        let icept = scoped(policy, |h: &str| {
            if h == "pinned-only.invalid" {
                vec![loopback()]
            } else {
                vec![]
            }
        });
        let proxy_addr = icept.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let p = o_addr.port();
        let mut c = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let handshake = format!("CONNECT pinned-only.invalid:{p} HTTP/1.1\r\nHost: pinned-only.invalid:{p}\r\n\r\n");
        c.write_all(handshake.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut byte)).await.unwrap().unwrap();
            if n == 0 {
                break;
            }
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&head));
        c.write_all(b"PING").await.unwrap();
        let mut echo = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"PING", "the bytes round-tripped through the loopback origin");
        oh.abort();
    }

    /// FN-3 marker pair: the pinned dial helper exists, dials literal
    /// IP+port sockets only, and the gated tunnel branch calls it. Reverting
    /// to a by-name connect removes both markers and fails the wire test.
    #[test]
    fn fn3_connect_pinned_marker_pair() {
        let src = include_str!("proxy.rs");
        let dial = format!("TcpStream::connect(SocketAddr::new(*{}, port))", "ip");
        assert_eq!(src.split(&dial).count() - 1, 1, "the only dial must be literal IP + port");
        let head = format!("async fn connect_{}(ips: &[std::net::IpAddr], port: u16)", "pinned");
        assert_eq!(src.split(&head).count() - 1, 1, "the pinned dial helper must exist");
        let gated = format!("Some(ips) => connect_{}(ips, port)", "pinned");
        assert_eq!(src.split(&gated).count() - 1, 1, "the gated tunnel branch must call it");
        let slice = fn_slice(src, "async fn tunnel(");
        assert_eq!(slice.split(&gated).count() - 1, 1, "the gated call must live inside the tunnel");
    }

    /// FN-4 behavioral: the forwarded request body reaches the origin byte
    /// exact. If forwarding silently dropped bodies again, the origin would
    /// see an empty body and the echo would be empty.
    #[tokio::test]
    async fn fn4_the_forwarded_request_body_reaches_the_origin() {
        let seen = Arc::new(Mutex::new(String::new()));
        let s2 = seen.clone();
        let (o_addr, oh) = origin(
            move |req| {
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                *s2.lock().unwrap() = body.clone();
                http_ok(&body)
            },
            None,
        )
        .await;
        let policy = policy_allowing(vec![crate::scope::Pattern::Host("app.test".into())]);
        let icept = scoped(policy, |h: &str| {
            if h == "app.test" {
                vec![loopback()]
            } else {
                vec![]
            }
        });
        let proxy_addr = icept.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let p = o_addr.port();
        let req = format!("POST http://app.test:{p}/echo HTTP/1.1\r\nHost: app.test:{p}\r\ncontent-length: 12\r\n\r\npayload-1234");
        let resp = wire(proxy_addr, &req).await;
        assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("payload-1234"), "{resp}");
        assert_eq!(*seen.lock().unwrap(), "payload-1234", "the origin must receive the exact 12 body bytes");
        let flows = icept.flows();
        assert!(flows.iter().any(|f| !f.denied && f.status == 200), "{flows:?}");
        oh.abort();
    }

    /// FN-4 marker pair: the forward request carries the read body exactly
    /// once, inside `forward_http`; the fixture mutation drops it.
    #[test]
    fn fn4_forward_body_marker_pair() {
        let src = include_str!("proxy.rs");
        let m = format!(".body(body_{})", "bytes");
        assert_eq!(src.split(&m).count() - 1, 1, "the request body must be attached exactly once");
        let neighbor = format!("async fn {}_http(", "forward");
        let slice = fn_slice(src, &neighbor);
        assert_eq!(slice.split(&m).count() - 1, 1, "it must be attached inside forward_http");
        let mutated = src.replace(&m, ".body(Vec::new())");
        assert_ne!(mutated, src);
        assert_eq!(mutated.split(&m).count() - 1, 0, "mutation must drop the body attachment");
        assert_eq!(src.split(&neighbor).count() - 1, 1);
        assert_eq!(mutated.split(&neighbor).count() - 1, 1, "neighbor marker unchanged");
    }

    /// FN-5 primary mechanical verifier (order + count — the loop proof needs
    /// a process `HTTP_PROXY`, which tests never set): the gated forward
    /// builder clears env proxies exactly once, BEFORE any explicit proxy and
    /// BEFORE DNS pinning, so the choke's own outbound request cannot loop
    /// back into its own listener. Removing the clearing call breaks the
    /// invariant.
    #[test]
    fn fn5_forward_builder_clears_env_proxies_first() {
        let src = include_str!("proxy.rs");
        let slice = fn_slice(src, "fn forward_builder(");
        let clear = format!(".no_{}", "proxy()");
        let explicit = format!(".{}(", "proxy");
        let resolve = format!(".resolve_to_{}(", "addrs");
        assert_eq!(slice.split(&clear).count() - 1, 1, "env proxies must be cleared exactly once");
        assert_eq!(slice.split(&explicit).count() - 1, 1, "one explicit upstream proxy call");
        assert_eq!(slice.split(&resolve).count() - 1, 1, "one DNS pinning call");
        let order_ok = |s: &str| match (s.find(&clear), s.find(&explicit), s.find(&resolve)) {
            (Some(a), Some(b), Some(c)) => a < b && a < c,
            _ => false,
        };
        assert!(order_ok(slice), "env-proxy clearing must precede proxy() and DNS pinning");
        let mutated_slice = slice.replace(&clear, "");
        assert_eq!(mutated_slice.split(&clear).count() - 1, 0);
        assert!(!order_ok(&mutated_slice), "removing the clearing call must break the order invariant");
        let neighbor = format!("async fn {}_pinned(", "connect");
        assert_eq!(src.split(&neighbor).count() - 1, 1);
        let mutated_src = src.replace(&clear, "");
        assert_eq!(mutated_src.split(&neighbor).count() - 1, 1, "neighbor marker unchanged");
    }

    /// FN-5 behavioral half: the builder (no upstream) actually delivers one
    /// loopback request through its pinned address.
    #[tokio::test]
    async fn fn5_forward_builder_delivers_direct_without_an_upstream() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (o_addr, oh) = origin(|_| http_ok("OK-BODY"), Some(hits.clone())).await;
        let pinned = [SocketAddr::new(loopback(), o_addr.port())];
        let client = forward_builder(None, &pinned, "app.test").build().unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://app.test:{}/x", o_addr.port())).send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.text().await.unwrap(), "OK-BODY");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        oh.abort();
    }

    /// FP-1: a public in-scope host is admitted, normalized IP spellings are
    /// canonicalized rather than bypassed, and port 0 is always refused.
    #[test]
    fn fp1_public_and_normalized_ip_admission() {
        let public = scoped(policy_allowing(vec![crate::scope::Pattern::Host("app.example.com".into())]), |h: &str| {
            if h == "app.example.com" {
                vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
            } else {
                vec![]
            }
        });
        let ips = public.admit_with("app.example.com", 443).expect("public in-scope host is admitted");
        assert!(ips.contains(&"93.184.216.34".parse::<std::net::IpAddr>().unwrap()));

        // Decimal spelling of 127.0.0.1: canonicalized to loopback, so the
        // same rules apply — refused when loopback is not authorized…
        let not_authorized = scoped(policy_allowing(vec![crate::scope::Pattern::Host("app.example.com".into())]), |_| vec![]);
        assert!(not_authorized.admit_with("2130706433", 80).is_err(), "decimal spelling must not bypass the host gate");
        // …and admitted when the operator authorized loopback exactly.
        let loopback_ok = scoped(policy_allowing(vec![crate::scope::Pattern::Host("127.0.0.1".into())]), |_| vec![]);
        assert_eq!(loopback_ok.admit_with("2130706433", 80).unwrap(), vec![loopback()]);
        assert_eq!(loopback_ok.admit_with("127.0.0.1", 0).expect_err("port 0 is always refused"), "invalid port 0");
    }

    /// FP-2 (anti-deny-all): a real scoped interceptor delivers a full request
    /// end to end — 200 with the origin body and a non-denied flow — and the
    /// target-only run plan admits its own target URL.
    #[tokio::test]
    async fn fp2_a_scoped_interceptor_delivers_end_to_end() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (o_addr, oh) = origin(|_| http_ok("OK-BODY"), Some(hits.clone())).await;
        let policy = policy_allowing(vec![crate::scope::Pattern::Host("app.test".into())]);
        let icept = scoped(policy, |h: &str| {
            if h == "app.test" {
                vec![loopback()]
            } else {
                vec![]
            }
        });
        let proxy_addr = icept.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let p = o_addr.port();
        let resp = wire(proxy_addr, &format!("GET http://app.test:{p}/ok HTTP/1.1\r\nHost: app.test:{p}\r\n\r\n")).await;
        assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("OK-BODY"), "{resp}");
        let flows = icept.flows();
        assert!(flows.iter().any(|f| f.status == 200 && !f.denied && !f.tunnelled), "{flows:?}");

        let cfg = crate::types::RunConfig::new("http://app.test:8080");
        let plan = crate::choke::choke_plan(&cfg).expect("a scoped target-only run has a plan");
        assert!(
            plan.policy.check("http://app.test:8080/", crate::scope::Action::Probe).allowed(),
            "the folded target must be in its own scope"
        );
        oh.abort();
    }

    /// FP-2 lifecycle half: dropping every owner stops the accept loop and
    /// closes the listener within the bounded window (zero env touched).
    #[tokio::test]
    async fn fp2_dropping_the_interceptor_closes_the_listener() {
        let (o_addr, oh) = origin(|_| http_ok("OK-BODY"), None).await;
        let policy = policy_allowing(vec![crate::scope::Pattern::Host("app.test".into())]);
        let icept = scoped(policy, |h: &str| {
            if h == "app.test" {
                vec![loopback()]
            } else {
                vec![]
            }
        });
        let proxy_addr = icept.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let p = o_addr.port();
        let resp = wire(proxy_addr, &format!("GET http://app.test:{p}/ok HTTP/1.1\r\nHost: app.test:{p}\r\n\r\n")).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

        drop(icept);
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        let mut closed = false;
        while std::time::Instant::now() < deadline {
            if tokio::net::TcpStream::connect(proxy_addr).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "dropping the interceptor must close the listener within 500ms");
        oh.abort();
    }

    /// FP-3: an exact `Host` entry authorizes the operator's internal name
    /// (private resolution allowed for it), a wildcard does not (the
    /// private-name refusal stands), and an exclusion beats the allowlist.
    #[test]
    fn fp3_exact_host_scope_and_exclude_precedence() {
        let resolve = |h: &str| {
            if h == "internal.corp" {
                vec!["10.0.0.5".parse::<std::net::IpAddr>().unwrap()]
            } else {
                vec![]
            }
        };
        let exact = scoped(policy_allowing(vec![crate::scope::Pattern::Host("internal.corp".into())]), resolve);
        assert!(exact.admit_with("internal.corp", 443).is_ok(), "an exact hard Host admits its private resolution");

        let wildcard = scoped(policy_allowing(vec![crate::scope::Pattern::parse("*.corp").unwrap()]), resolve);
        let err = wildcard.admit_with("internal.corp", 443).expect_err("wildcards must not whitelist private resolution");
        assert!(err.contains("private"), "{err}");

        let mut p = policy_allowing(vec![crate::scope::Pattern::Host("internal.corp".into())]);
        p.exclude = vec![crate::scope::Pattern::Host("internal.corp".into())];
        let excluded = scoped(p, resolve);
        let err = excluded.admit_with("internal.corp", 443).expect_err("exclusions beat the allowlist");
        assert!(err.contains("excluded"), "{err}");
    }
}
