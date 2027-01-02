//! Run-level execution boundary: the scope-checked egress choke.
//!
//! In `scoped` mode every run root starts a loopback forward proxy that is
//! the ONE place host-side HTTP(S) leaves the harness: `HTTP_PROXY`/
//! `HTTPS_PROXY`/`ALL_PROXY` (both cases) + `NO_PROXY` + `NEUROSPLOIT_PROXY`
//! all point at it, so any proxy-honoring client is scope-checked at the
//! boundary instead of trusted to police itself. An `--intercept` tool, an
//! operator proxy or an HTTP transport becomes the choke's UPSTREAM — never a
//! bypass around it.
//!
//! Failure is closed: bind or admission-infra failure aborts the run with
//! `DENY_EGRESS_CHOKE_UNAVAILABLE` (never "route direct"), `isolated` aborts
//! (`DENY_ISOLATED_UNAVAILABLE`), and `yolo` runs only with an explicit
//! acknowledgement (`DENY_EXECUTION_MODE_UNACKNOWLEDGED`) and only then as the
//! legacy unfenced path with a `SCOPE PROMISE OFF` banner.
//!
//! What the choke does NOT mediate (stated, not silently claimed): raw
//! sockets / non-HTTP tools, non-proxy-aware binaries, sandbox bridge
//! containers (they would need the host loopback, so they get NO proxy env),
//! and inner redirects inside an established CONNECT tunnel.

use crate::proxy::{ExtraAllow, Interceptor};
use crate::types::{ExecutionMode, RunConfig};
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// The honesty banner for a mode that turns enforcement off. `None` for modes
/// whose traffic is choke-enforced.
pub fn scope_banner(mode: ExecutionMode) -> Option<&'static str> {
    match mode {
        ExecutionMode::Yolo => Some("SCOPE PROMISE OFF — execution-mode yolo: the harness scope choke is OFF and target traffic is NOT scope-enforced by the harness"),
        _ => None,
    }
}

/// What `start_for_run` decided, before any socket or env change.
pub struct ChokePlan {
    pub mode: ExecutionMode,
    pub enabled: bool,
    pub bind: SocketAddr,
    pub upstream: Option<String>,
    pub policy: crate::scope::ScopePolicy,
    pub extras: ExtraAllow,
    pub passthrough: Vec<String>,
}

/// Model/OOB provider hosts for `NO_PROXY` (`no_proxy_provider_hosts`) and the
/// public hostnames the choke admits WITHOUT a target scope entry
/// (`choke_passthrough_public_hosts`).
///
/// Security invariant: `localhost` and IP literals never enter the admission
/// passthrough list — passthrough must not become a doorway to arbitrary
/// loopback ports. Resolution is not checked here; admission rebind-pins on
/// demand.
pub fn model_passthrough_hosts_from<F>(env: F, custom_base_urls: &[String]) -> (Vec<String>, Vec<String>)
where
    F: Fn(&str) -> Option<String>,
{
    let mut bases: Vec<String> = crate::models::providers().into_iter().map(|p| p.base_url.to_string()).collect();
    bases.push(
        env("ZAI_ANTHROPIC_BASE_URL")
            .or_else(|| env("ZAI_CODING_BASE_URL"))
            .unwrap_or_else(|| "https://api.z.ai/api/anthropic".to_string()),
    );
    for k in [
        "LITELLM_BASE_URL",
        "OLLAMA_BASE_URL",
        "LLAMACPP_BASE_URL",
        "VLLM_BASE_URL",
        "LMSTUDIO_BASE_URL",
        "AZURE_OPENAI_ENDPOINT",
        "ANTHROPIC_BASE_URL",
    ] {
        if let Some(v) = env(k).filter(|v| !v.trim().is_empty()) {
            bases.push(v);
        }
    }
    bases.extend(custom_base_urls.iter().cloned());
    let mut no_proxy: Vec<String> = Vec::new();
    let mut passthrough: Vec<String> = Vec::new();
    for b in bases {
        let host = reqwest::Url::parse(&b)
            .ok()
            .and_then(|u| u.host_str().map(crate::netguard::normalize_host))
            .unwrap_or_default();
        if host.is_empty() {
            continue;
        }
        if !no_proxy.contains(&host) {
            no_proxy.push(host.clone());
        }
        let is_ip = crate::netguard::parse_ip_any(&host).is_some();
        if host != "localhost" && !is_ip && !passthrough.contains(&host) {
            passthrough.push(host);
        }
    }
    (passthrough, no_proxy)
}

/// [`model_passthrough_hosts_from`] off the real environment and the
/// operator's custom-provider registry.
pub fn model_passthrough_hosts() -> (Vec<String>, Vec<String>) {
    let customs: Vec<String> = crate::custom_providers::list(&crate::custom_providers::install_base()).into_values().collect();
    model_passthrough_hosts_from(|k| std::env::var(k).ok(), &customs)
}

/// The proxy environment every run exports. Eight pairs in fixed order: the
/// six proxy vars all point at `url`; `NO_PROXY`/`no_proxy` keep loopback plus
/// the provider/OOB hosts direct (wildcards and paths are rejected — a `*`
/// here would silently un-fence everything).
pub fn proxy_env(url: &str, no_proxy_hosts: &[String]) -> Vec<(String, String)> {
    let mut rest: BTreeSet<String> = BTreeSet::new();
    for h in no_proxy_hosts {
        let n = crate::netguard::normalize_host(h);
        if n.is_empty() || n.contains('*') || n.contains('/') {
            continue;
        }
        if n == "localhost" || n == "127.0.0.1" || n == "::1" {
            continue;
        }
        rest.insert(n);
    }
    let mut all = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
    all.extend(rest);
    let no_proxy_value = all.join(",");
    let u = url.to_string();
    vec![
        ("HTTP_PROXY".into(), u.clone()),
        ("HTTPS_PROXY".into(), u.clone()),
        ("http_proxy".into(), u.clone()),
        ("https_proxy".into(), u.clone()),
        ("ALL_PROXY".into(), u.clone()),
        ("all_proxy".into(), u),
        ("NO_PROXY".into(), no_proxy_value.clone()),
        ("no_proxy".into(), no_proxy_value),
    ]
}

/// HTTP(S) upstream from `--transport`, if any. SOCKS cannot traverse an HTTP
/// CONNECT choke — fail closed instead of silently dropping the transport.
pub(crate) fn transport_http_upstream(spec: &str) -> Result<Option<String>, String> {
    let egress = crate::transport::Egress::parse(spec)
        .map_err(|e| format!("DENY_EGRESS_CHOKE_UNAVAILABLE: invalid transport: {e}"))?;
    match egress.proxy_url() {
        None => Ok(None),
        Some(u) if u.starts_with("http://") || u.starts_with("https://") => Ok(Some(u)),
        Some(_) => Err("DENY_EGRESS_CHOKE_UNAVAILABLE: socks transport cannot compose with the v4.5 HTTP egress choke".into()),
    }
}

/// Proxy env for a sandbox bridge container. A host-loopback choke URL points
/// at the CONTAINER's own loopback — a dead proxy — so those get NO proxy env
/// at all (bridge containers are honestly declared unmediated).
pub(crate) fn sandbox_proxy_env(proxy_url: Option<&str>) -> Vec<(String, String)> {
    let Some(raw) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let Ok(u) = reqwest::Url::parse(raw) else {
        return Vec::new();
    };
    let Some(host) = u.host_str() else {
        return Vec::new();
    };
    let norm = crate::netguard::normalize_host(host);
    let loopback = norm == "localhost"
        || crate::netguard::parse_ip_any(&norm).map(|ip| ip.is_loopback()).unwrap_or(false);
    if loopback {
        return Vec::new();
    }
    let v = raw.to_string();
    let noproxy = "localhost,127.0.0.1,::1".to_string();
    vec![
        ("HTTP_PROXY".into(), v.clone()),
        ("HTTPS_PROXY".into(), v.clone()),
        ("http_proxy".into(), v.clone()),
        ("https_proxy".into(), v.clone()),
        ("ALL_PROXY".into(), v.clone()),
        ("all_proxy".into(), v),
        ("NO_PROXY".into(), noproxy.clone()),
        ("no_proxy".into(), noproxy),
    ]
}

/// Pure plan builder with injected model hosts (hermetic tests never read the
/// process environment). All fail-closed validation happens here, before any
/// banner, bind or env write.
fn choke_plan_from(cfg: &RunConfig, model_hosts: (Vec<String>, Vec<String>)) -> Result<ChokePlan, String> {
    if cfg.execution_mode == ExecutionMode::Yolo && !cfg.accept_unfenced {
        return Err("DENY_EXECUTION_MODE_UNACKNOWLEDGED: yolo requires accept-unfenced".into());
    }
    if cfg.execution_mode == ExecutionMode::Isolated {
        return Err("DENY_ISOLATED_UNAVAILABLE: isolated execution mode is deferred to v4.6".into());
    }
    let policy = crate::pipeline::effective_scope(cfg);
    if cfg.execution_mode == ExecutionMode::Yolo {
        return Ok(ChokePlan {
            mode: ExecutionMode::Yolo,
            enabled: false,
            bind: "127.0.0.1:8899".parse().unwrap(),
            upstream: None,
            policy,
            extras: ExtraAllow::default(),
            passthrough: vec![],
        });
    }
    let mut upstream: Option<String> = None;
    let mut bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    // Checked even when `intercept` sets an upstream: a socks transport must
    // fail closed before bind, never be silently dropped in scoped.
    let transport_upstream = transport_http_upstream(cfg.transport.as_deref().unwrap_or("direct"))?;
    if let Some(spec) = cfg.intercept.as_deref().filter(|s| !s.trim().is_empty()) {
        let pc = crate::proxy::ProxyConfig::parse(spec)
            .map_err(|e| format!("DENY_EGRESS_CHOKE_UNAVAILABLE: bad intercept spec: {e}"))?;
        if let Some(t) = &pc.upstream {
            upstream = Some(t.proxy_url());
        }
        if pc.own_interceptor {
            bind = pc.bind;
        }
    } else if let Some(p) = cfg.proxy.as_deref().map(str::trim).filter(|p| !p.is_empty() && *p != "off") {
        upstream = Some(p.to_string());
    } else {
        upstream = transport_upstream;
    }
    if let Some(u) = &upstream {
        if u.starts_with("socks") {
            return Err("DENY_EGRESS_CHOKE_UNAVAILABLE: socks transport cannot compose with the v4.5 HTTP egress choke".into());
        }
        if !(u.starts_with("http://") || u.starts_with("https://")) || reqwest::Url::parse(u).is_err() {
            return Err(format!("DENY_EGRESS_CHOKE_UNAVAILABLE: upstream must be http(s): {u}"));
        }
    }
    let oob: Vec<String> = cfg
        .oob_domain
        .as_deref()
        .map(crate::netguard::normalize_host)
        .map(|h| h.trim_start_matches("*.").trim_start_matches('.').to_string())
        .filter(|h| !h.is_empty())
        .into_iter()
        .collect();
    let (passthrough_hosts, mut passthrough) = model_hosts;
    for h in &oob {
        if !passthrough.contains(h) {
            passthrough.push(h.clone());
        }
    }
    let extras = ExtraAllow {
        oob_suffixes: oob,
        passthrough_hosts,
    };
    Ok(ChokePlan { mode: ExecutionMode::Scoped, enabled: true, bind, upstream, policy, extras, passthrough })
}

/// [`choke_plan_from`] with the real environment's model hosts.
pub fn choke_plan(cfg: &RunConfig) -> Result<ChokePlan, String> {
    choke_plan_from(cfg, model_passthrough_hosts())
}

/// Run-scoped choke ownership: the listener and the proxy environment die
/// with the run. `Drop` restores every env var it set and stops the listener.
pub struct ChokeGuard {
    pub proxy_url: String,
    interceptor: Option<Interceptor>,
    env_saved: Vec<(String, Option<std::ffi::OsString>)>,
}

impl Drop for ChokeGuard {
    fn drop(&mut self) {
        if let Some(i) = self.interceptor.take() {
            i.stop();
        }
        for (k, prev) in self.env_saved.drain(..) {
            match prev {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

fn save_set_env(saved: &mut Vec<(String, Option<std::ffi::OsString>)>, k: &str, v: &str) {
    saved.push((k.to_string(), std::env::var_os(k)));
    std::env::set_var(k, v);
}

/// Start the run's execution boundary. On `Err` the caller aborts the run
/// (`DENY_*` strings are the operator-facing reason).
pub async fn start_for_run(
    cfg: &RunConfig,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tx: &tokio::sync::mpsc::Sender<String>,
) -> Result<ChokeGuard, String> {
    start_for_run_at(cfg, cancel, tx, None).await
}

/// [`start_for_run`] with a bind override — test seam for pre-env failure
/// cases (bind collision, `Isolated`, unacknowledged `yolo`, socks). Never
/// called on a path that reaches `set_var` from tests.
pub(crate) async fn start_for_run_at(
    cfg: &RunConfig,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tx: &tokio::sync::mpsc::Sender<String>,
    bind_override: Option<SocketAddr>,
) -> Result<ChokeGuard, String> {
    let plan = choke_plan(cfg)?;
    if let Some(b) = scope_banner(cfg.execution_mode) {
        eprintln!("{b}");
        let _ = tx.send(format!("notify: {b}")).await;
    }
    if plan.mode == ExecutionMode::Yolo {
        // Legacy unfenced path: intercept handling as it always was — the
        // interceptor is held in the guard so its listener outlives this block.
        let mut guard = ChokeGuard { proxy_url: String::new(), interceptor: None, env_saved: vec![] };
        if let Some(spec) = cfg.intercept.as_deref().filter(|s| !s.trim().is_empty()) {
            match crate::proxy::ProxyConfig::parse(spec) {
                Ok(pc) => {
                    if pc.own_interceptor {
                        let jsonl = cfg.workdir.as_deref().map(|d| format!("{}/flows.jsonl", d.trim_end_matches('/')));
                        let upstream = pc.upstream.as_ref().map(|t| t.proxy_url());
                        let mut interceptor = crate::proxy::Interceptor::new(upstream);
                        if let Some(j) = jsonl {
                            interceptor = interceptor.logging_to(j);
                        }
                        match interceptor.listen(pc.bind).await {
                            Ok(_bound) => { let _ = tx.send(format!("notify: 🕵 {}", pc.summary())).await; }
                            Err(e) => { let _ = tx.send(format!("notify: ⚠ own interceptor did not bind ({e}) — routing direct")).await; }
                        }
                        guard.interceptor = Some(interceptor);
                    } else if let Some(t) = &pc.upstream {
                        if !t.is_listening().await {
                            let _ = tx.send(format!("notify: ⚠ {} is configured but nothing is listening at {} — start it or requests will fail", t.name(), t.proxy_url())).await;
                        } else {
                            let _ = tx.send(format!("notify: 🕵 {}", pc.summary())).await;
                        }
                    }
                    if let Some(url) = pc.client_proxy_url() {
                        save_set_env(&mut guard.env_saved, "NEUROSPLOIT_PROXY", &url);
                        for (k, v) in pc.env() {
                            save_set_env(&mut guard.env_saved, &k, &v);
                        }
                        guard.proxy_url = url;
                    }
                }
                Err(e) => { let _ = tx.send(format!("notify: ⚠ intercept: {e} — routing direct")).await; }
            }
        }
        return Ok(guard);
    }
    // Scoped: one choke, fail closed.
    let mut interceptor = Interceptor::scoped(plan.policy.clone(), plan.extras.clone(), plan.upstream.clone()).with_cancel(cancel);
    if let Some(wd) = &cfg.workdir {
        interceptor = interceptor.logging_to(format!("{}/flows.jsonl", wd.trim_end_matches('/')));
    }
    let bind_addr = bind_override.unwrap_or(plan.bind);
    let bound = interceptor
        .listen(bind_addr)
        .await
        .map_err(|e| format!("DENY_EGRESS_CHOKE_UNAVAILABLE: bind {} failed: {e}", bind_addr))?;
    let url = format!("http://{bound}");
    // Guard first: from here on, any failure restores env via Drop.
    let mut guard = ChokeGuard { proxy_url: url.clone(), interceptor: Some(interceptor), env_saved: vec![] };
    for (k, v) in proxy_env(&url, &plan.passthrough) {
        save_set_env(&mut guard.env_saved, &k, &v);
    }
    save_set_env(&mut guard.env_saved, "NEUROSPLOIT_PROXY", &url);
    if let Some(wd) = &cfg.workdir {
        let path = std::path::Path::new(wd).join(".mcp.json");
        if path.exists() {
            let patch = || -> Result<(), String> {
                let txt = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let mut v: serde_json::Value = serde_json::from_str(&txt).map_err(|e| e.to_string())?;
                let obj = match v.get_mut("mcpServers").and_then(|m| m.as_object_mut()) {
                    Some(o) => o,
                    None => v.as_object_mut().ok_or_else(|| "not a JSON object".to_string())?,
                };
                crate::models::apply_playwright_proxy(obj, &url);
                let pretty = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
                crate::state::write_atomic(&path, pretty.as_bytes()).map_err(|e| e.to_string())
            };
            if let Err(e) = patch() {
                return Err(format!("DENY_EGRESS_CHOKE_UNAVAILABLE: .mcp.json patch failed: {e}"));
            }
        }
    }
    let _ = tx
        .send(format!(
            "notify: 🕵 scope choke listening on {url} (upstream: {}; NO_PROXY direct for loopback + {} provider/OOB hosts; raw sockets & bridge containers unmediated)",
            plan.upstream.as_deref().unwrap_or("direct"),
            plan.passthrough.len()
        ))
        .await;
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model_none() -> (Vec<String>, Vec<String>) {
        (vec![], vec![])
    }

    // FN-1 — the choke's policy is `effective_scope(cfg)`, never raw
    // `cfg.scope` (which is empty for target-only configs and would deny all).
    #[test]
    fn fn1_choke_policy_is_effective_scope_not_raw_cfg_scope() {
        let c = RunConfig::new("http://app.test:8080");
        assert!(c.scope.hard.is_empty(), "precondition: target-only config");
        let plan = choke_plan_from(&c, model_none()).unwrap();
        assert!(!plan.policy.hard.is_empty(), "target fold must produce hard entries");
        assert!(plan.policy.check("http://app.test:8080/x", crate::scope::Action::Probe).allowed());
        // Explicit cfg.scope.hard entries survive (effective_scope folds the
        // target only when hard is empty).
        let mut c2 = RunConfig::new("http://app.test:8080");
        c2.scope.allow("other.test");
        let plan2 = choke_plan_from(&c2, model_none()).unwrap();
        assert!(plan2.policy.check("http://other.test/", crate::scope::Action::Probe).allowed());
    }

    #[test]
    fn fn1_marker_effective_scope_once() {
        let src = include_str!("choke.rs");
        let marker = format!("crate::pipeline::effective_{}(cfg)", "scope");
        assert_eq!(src.split(&marker).count() - 1, 1, "effective_scope used exactly once");
        let repl = format!("cfg.{}.clone()", "scope");
        let mutated = src.replace(&marker, &repl);
        assert_eq!(mutated.split(&marker).count() - 1, 0, "fixture mutation removes the marker");
        assert_eq!(mutated.matches(&repl).count(), 1);
        let neighbor = format!("pub fn choke_{}", "plan");
        assert_eq!(src.split(&neighbor).count() - 1, 1, "neighbor marker stable");
        assert_eq!(mutated.split(&neighbor).count() - 1, 1);
    }

    // FN-6 — scoped bind failure aborts (never routes direct) and happens
    // before any env mutation.
    #[tokio::test]
    async fn fn6_bind_collision_denies_before_env() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let c = RunConfig::new("http://app.test:8080");
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let r = start_for_run_at(&c, cancel, &tx, Some(addr)).await;
        let e = r.err().expect("bind collision must fail closed");
        assert!(e.starts_with("DENY_EGRESS_CHOKE_UNAVAILABLE"), "{e}");
        let out = crate::pipeline::aborted_with(&c, Some(e.clone()));
        assert_eq!(out.denied, Some(e));
    }

    #[test]
    fn fn6_marker_bind_failure_once() {
        let src = include_str!("choke.rs");
        let marker = format!("DENY_EGRESS_CHOKE_UNAVAILABLE: {}", "bind");
        assert_eq!(src.split(&marker).count() - 1, 1, "bind refusal marker exactly once");
        let at = src.find("start_for_run_at").expect("seam present");
        assert!(src[at..].contains(&marker), "marker lives in start_for_run_at");
    }

    #[test]
    fn fn6_choke_call_sites_cover_all_nine_roots() {
        let pipe = include_str!("pipeline.rs");
        let react = include_str!("reactive_bridge.rs");
        let roots = [
            ("pipeline.rs", "pub async fn run("),
            ("pipeline.rs", "pub async fn run_whitebox("),
            ("pipeline.rs", "pub async fn run_greybox("),
            ("pipeline.rs", "pub async fn run_container("),
            ("pipeline.rs", "pub async fn run_mobile("),
            ("pipeline.rs", "pub async fn run_host("),
            ("pipeline.rs", "pub async fn run_ai("),
            ("pipeline.rs", "pub async fn run_skills_audit("),
            ("reactive_bridge.rs", "pub async fn run_reactive("),
        ];
        let call = format!("let _choke = match crate::choke::start_for_{}(", "run");
        for (file, sig) in roots {
            let src = if file == "pipeline.rs" { pipe } else { react };
            let start = src.find(sig).unwrap_or_else(|| panic!("missing root {sig}"));
            let rest = &src[start + sig.len()..];
            let end = rest.find("\npub async fn ").or_else(|| rest.find("\npub fn ")).unwrap_or(rest.len());
            let body = &src[start..start + sig.len() + end];
            assert_eq!(body.split(&call).count() - 1, 1, "{sig}: exactly one choke wiring");
            let entry = body.find("run_context_entry(").unwrap_or_else(|| panic!("{sig} lacks run_context_entry"));
            let choke = body.find(&call).unwrap();
            assert!(entry < choke, "{sig}: run_context_entry must precede choke start");
        }
        let legacy = "own interceptor did not bind";
        assert_eq!(pipe.matches(legacy).count(), 0, "legacy direct-fallback block deleted from pipeline.rs");
    }

    // FN-9 — yolo needs an explicit ack, isolated never runs, socks never
    // composes. Exact refusal strings, exact banners.
    #[test]
    fn fn9_ack_gates_exact_errors() {
        let mut c = RunConfig::new("http://app.test:8080");
        c.execution_mode = ExecutionMode::Yolo;
        let ack_missing = format!("DENY_EXECUTION_MODE_{}: yolo requires accept-unfenced", "UNACKNOWLEDGED");
        match choke_plan_from(&c, model_none()) {
            Err(e) => assert_eq!(e, ack_missing),
            Ok(_) => panic!("yolo without ack must be refused"),
        }
        c.accept_unfenced = true;
        let p = choke_plan_from(&c, model_none()).unwrap();
        assert!(!p.enabled && p.mode == ExecutionMode::Yolo);
        let mut ci = RunConfig::new("http://app.test:8080");
        ci.execution_mode = ExecutionMode::Isolated;
        let iso = format!("DENY_ISOLATED_{}: isolated execution mode is deferred to v4.6", "UNAVAILABLE");
        match choke_plan_from(&ci, model_none()) {
            Err(e) => assert_eq!(e, iso),
            Ok(_) => panic!("isolated must be refused"),
        }
        let socks = transport_http_upstream("socks5://127.0.0.1:1080").unwrap_err();
        assert!(socks.starts_with("DENY_EGRESS_CHOKE_UNAVAILABLE"), "{socks}");
        assert_eq!(transport_http_upstream("direct").unwrap(), None);
        assert!(transport_http_upstream("http://127.0.0.1:8080").unwrap().unwrap().starts_with("http://"));
    }

    #[test]
    fn fn9_markers_denial_literals_once() {
        let src = include_str!("choke.rs");
        let iso = format!("DENY_ISOLATED_{}: isolated execution mode is deferred to v4.6", "UNAVAILABLE");
        assert_eq!(src.split(&iso).count() - 1, 1, "isolated denial literal exactly once");
        let ack = format!("DENY_EXECUTION_MODE_{}: yolo requires accept-unfenced", "UNACKNOWLEDGED");
        assert_eq!(src.split(&ack).count() - 1, 1, "ack denial literal exactly once");
        let cond = format!("!cfg.{}", "accept_unfenced");
        assert_eq!(src.split(&cond).count() - 1, 1, "ack condition exactly once");
        let mutated = src.replace(&cond, "false");
        let field = format!("cfg.{}", "accept_unfenced");
        assert!(src.split(&field).count() - 1 >= 1);
        assert_eq!(mutated.split(&field).count() - 1, 0, "mutation removes the ack condition");
    }

    // FN-11 — proxy env keeps NO_PROXY/ALL_PROXY; sandbox env never hands a
    // host loopback proxy to a bridge container.
    #[test]
    fn fn11_proxy_env_and_sandbox_env() {
        let env = proxy_env("http://127.0.0.1:12345", &["api.anthropic.com".into()]);
        assert_eq!(env.len(), 8);
        let np = env.iter().find(|(k, _)| k == "NO_PROXY").unwrap().1.clone();
        assert_eq!(env.iter().find(|(k, _)| k == "no_proxy").unwrap().1, np);
        for h in ["localhost", "127.0.0.1", "api.anthropic.com"] {
            assert!(np.contains(h), "{h} must sit in NO_PROXY");
        }
        for k in ["ALL_PROXY", "all_proxy"] {
            assert_eq!(env.iter().find(|(n, _)| n == k).unwrap().1, "http://127.0.0.1:12345");
        }
        assert!(sandbox_proxy_env(Some("http://127.0.0.1:12345")).is_empty(), "loopback proxy is dead inside a container");
        let s = sandbox_proxy_env(Some("http://10.0.0.2:8080"));
        assert!(!s.is_empty());
        assert!(s.iter().any(|(k, _)| k == "HTTP_PROXY"));
    }

    #[test]
    fn fn11_marker_pairs() {
        let src = include_str!("choke.rs");
        let env_marker = format!("pub fn proxy_{}(", "env");
        let env_slice = slice_to_next_fn(src, &env_marker).expect("proxy_env slice");
        assert!(env_slice.contains("\"NO_PROXY\""));
        assert!(env_slice.contains("\"ALL_PROXY\""));
        let sb_marker = format!("pub(crate) fn sandbox_proxy_{}(", "env");
        let sb_slice = slice_to_next_fn(src, &sb_marker).expect("sandbox_proxy_env slice");
        assert_eq!(sb_slice.matches(".is_loopback()").count(), 1, "loopback check exactly once");
        let mutated = sb_slice.replace("ip.is_loopback()", "false");
        assert_eq!(mutated.matches(".is_loopback()").count(), 0);
    }

    fn slice_to_next_fn<'a>(src: &'a str, marker: &str) -> Option<&'a str> {
        if src.matches(marker).count() != 1 {
            return None;
        }
        let start = src.find(marker)?;
        let rest = &src[start + marker.len()..];
        let headers = ["\nfn ", "\n    fn ", "\npub fn ", "\n    pub fn ", "\npub async fn ", "\n    pub async fn "];
        let end = headers.iter().filter_map(|h| rest.find(h)).min().unwrap_or(rest.len());
        Some(&rest[..end])
    }

    // FN-12 (marker half) — operator-infra clients never traverse the target
    // choke: every listed builder carries `.no_proxy()`.
    fn non_target_sites() -> Vec<(String, String)> {
        vec![
            (include_str!("integrations.rs").into(), "fn client() -> reqwest::Client {".into()),
            (include_str!("logship.rs").into(), "pub async fn ship(".into()),
            (include_str!("logship.rs").into(), "pub async fn ping(".into()),
            (include_str!("inbox.rs").into(), "pub async fn mail_tm()".into()),
            (include_str!("inbox.rs").into(), "pub fn twilio(".into()),
            (include_str!("inbox.rs").into(), "pub fn webhook(".into()),
            (include_str!("cve_lookup.rs").into(), "pub async fn lookup_online(".into()),
            (include_str!("mcp_client.rs").into(), "pub fn new(url: &str, headers: Vec<(String, String)>) -> Self {".into()),
            (include_str!("neo4j_managed.rs").into(), "async fn http_ready(".into()),
            (include_str!("graph_memory.rs").into(), "pub fn with_credentials(uri: &str".into()),
            (include_str!("graph_memory.rs").into(), "pub fn new(uri: &str) -> Neo4j {".into()),
            (include_str!("oob.rs").into(), "async fn poll_remote(".into()),
            (include_str!("oob.rs").into(), "pub async fn preflight(".into()),
            (include_str!("typesafe.rs").into(), "pub fn from_env() -> Option<TypeSafe> {".into()),
            (include_str!("typesafe.rs").into(), "pub fn new(key: &str) -> TypeSafe {".into()),
            (include_str!("exfil.rs").into(), "pub async fn upload_https(".into()),
            (include_str!("lib.rs").into(), "pub async fn fetch_bytes(".into()),
            (include_str!("pipeline.rs").into(), "fn crtsh_client() -> reqwest::Client".into()),
        ]
    }

    fn non_target_no_proxy_ok(sites: &[(String, String)]) -> bool {
        sites.iter().all(|(src, marker)| {
            slice_to_next_fn(src, marker).map(|s| s.contains(".no_proxy()")).unwrap_or(false)
        })
    }

    #[test]
    fn fn12_non_target_clients_keep_no_proxy() {
        let sites = non_target_sites();
        assert_eq!(sites.len(), 18);
        assert!(non_target_no_proxy_ok(&sites), "all 18 non-target sites must carry .no_proxy()");
        // Fixture mutation: stripping .no_proxy() from one row turns the
        // CONTROL red — the check is non-vacuous.
        let mut mutated = sites.clone();
        for (src, m) in mutated.iter_mut() {
            if m.starts_with("pub fn from_env") {
                *src = src.replace(".no_proxy()", "");
            }
        }
        assert!(!non_target_no_proxy_ok(&mutated));
    }

    // FP-4 (choke half) — OOB suffixes and model passthrough are admitted
    // without a target scope entry, but never a near-miss name or loopback.
    #[test]
    fn fp4_oob_suffix_and_passthrough_admission() {
        let public = |_h: &str| vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()];
        let extras = ExtraAllow {
            oob_suffixes: vec!["oob.test".into()],
            passthrough_hosts: vec!["api.anthropic.com".into()],
        };
        let it = Interceptor::scoped(crate::scope::ScopePolicy::default(), extras, None).with_resolver(public);
        assert!(it.admit_with("oob.test", 443).is_ok());
        assert!(it.admit_with("a.b.oob.test", 443).is_ok());
        assert!(it.admit_with("evil-oob.test", 443).is_err(), "near-miss domain is not OOB infra");
        assert!(it.admit_with("api.anthropic.com", 443).is_ok());
    }

    // FP-4 / FN-3 (choke half) — passthrough never whitelists loopback.
    #[test]
    fn fp4_model_passthrough_never_contains_localhost() {
        let env = |k: &str| match k {
            "OLLAMA_BASE_URL" => Some("http://localhost:11434".to_string()),
            _ => None,
        };
        let (passthrough, no_proxy) = model_passthrough_hosts_from(env, &["https://api.anthropic.com/v1".into()]);
        assert!(!passthrough.iter().any(|h| h == "localhost" || h.starts_with("127.")), "{passthrough:?}");
        assert!(passthrough.contains(&"api.anthropic.com".to_string()));
        assert!(no_proxy.contains(&"localhost".to_string()), "localhost is fine in NO_PROXY");
        assert!(no_proxy.contains(&"api.anthropic.com".to_string()));
    }

    // FP-7 (choke half) — the yolo banner is honest and emitted once.
    #[test]
    fn fp7_scope_banner_table() {
        assert!(scope_banner(ExecutionMode::Scoped).is_none());
        assert!(scope_banner(ExecutionMode::Isolated).is_none());
        let b = scope_banner(ExecutionMode::Yolo).unwrap();
        assert!(b.starts_with("SCOPE PROMISE OFF —"), "{b}");
        assert!(b.contains("NOT scope-enforced"));
        let src = include_str!("choke.rs");
        let ep = format!("e{}!", "println");
        assert_eq!(src.matches(&ep).count(), 1, "exactly one banner eprintln");
    }

    #[test]
    fn scoped_plan_shapes() {
        let mut c = RunConfig::new("http://app.test:8080");
        c.intercept = Some("own+burp".into());
        let p = choke_plan_from(&c, model_none()).unwrap();
        assert!(p.enabled && p.mode == ExecutionMode::Scoped);
        assert_eq!(p.bind, "127.0.0.1:8899".parse::<SocketAddr>().unwrap(), "own interceptor keeps its bind");
        assert_eq!(p.upstream.as_deref(), Some("http://127.0.0.1:8080"));
        let mut c2 = RunConfig::new("http://app.test:8080");
        c2.intercept = Some("burp".into());
        let p2 = choke_plan_from(&c2, model_none()).unwrap();
        assert_eq!(p2.bind, "127.0.0.1:0".parse::<SocketAddr>().unwrap(), "bare tool: ephemeral choke bind");
        assert_eq!(p2.upstream.as_deref(), Some("http://127.0.0.1:8080"), "tool becomes upstream, not a bypass");
        let mut c3 = RunConfig::new("http://app.test:8080");
        c3.oob_domain = Some("*.oob.test".into());
        let p3 = choke_plan_from(&c3, (vec!["api.anthropic.com".into()], vec!["api.anthropic.com".into()])).unwrap();
        assert_eq!(p3.extras.oob_suffixes, vec!["oob.test".to_string()]);
        assert_eq!(p3.extras.passthrough_hosts, vec!["api.anthropic.com".to_string()]);
        assert!(p3.passthrough.contains(&"oob.test".to_string()), "self-hosted OOB domain goes NO_PROXY");
    }
}
