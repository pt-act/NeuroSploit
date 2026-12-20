//! Sandbox container lifecycle: per-container operation leases, creation/adoption
//! registry, reap barrier, and checked fail-closed recycle/quarantine.

use crate::sandbox::LeaseToken;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub(crate) const REAP_BARRIER_PROBE_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const REAP_BARRIER_INTERVAL: Duration = Duration::from_millis(100);
pub(crate) const REAP_BARRIER_OVERALL: Duration = Duration::from_secs(5);
pub(crate) const FOLLOWUP_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const RM_BUDGET: Duration = Duration::from_secs(30);
pub(crate) const ABSENCE_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const CREATE_BUDGET: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContainerState {
    Usable,
    Suspect,
    Quarantined(String),
}

fn lifecycle_map() -> &'static Mutex<HashMap<String, ContainerState>> {
    static MAP: OnceLock<Mutex<HashMap<String, ContainerState>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn creator_map() -> &'static Mutex<HashMap<String, String>> {
    static MAP: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lease_map() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static MAP: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn container_state(name: &str) -> ContainerState {
    lifecycle_map()
        .lock()
        .ok()
        .and_then(|m| m.get(name).cloned())
        .unwrap_or(ContainerState::Usable)
}

pub(crate) fn set_state(name: &str, state: ContainerState) {
    if let Ok(mut m) = lifecycle_map().lock() {
        m.insert(name.to_string(), state);
    }
}

pub(crate) fn quarantine(name: &str, reason: impl Into<String>) {
    set_state(name, ContainerState::Quarantined(reason.into()));
}

/// Refuse execution on a name that is Suspect or Quarantined.
pub(crate) fn check_usable(name: &str) -> Result<(), String> {
    match container_state(name) {
        ContainerState::Usable => Ok(()),
        ContainerState::Suspect => Err(format!("container suspect: {name}")),
        ContainerState::Quarantined(r) => Err(format!("container quarantined: {name}: {r}")),
    }
}

pub(crate) fn note_created(name: &str, run_id: &str) {
    if let Ok(mut m) = creator_map().lock() {
        m.insert(name.to_string(), run_id.to_string());
    }
}

pub(crate) fn creator_of(name: &str) -> Option<String> {
    creator_map().lock().ok().and_then(|m| m.get(name).cloned())
}

/// Pure adoption decision over the label + creation-registry + lifecycle state.
pub(crate) fn adoption_decision(
    name: &str,
    state: &ContainerState,
    label: Option<&str>,
    creator: Option<&str>,
    my_run_id: &str,
) -> Result<(), String> {
    match state {
        ContainerState::Quarantined(r) => {
            return Err(format!("container quarantined: {name}: {r}"));
        }
        ContainerState::Suspect => return Err(format!("container suspect: {name}")),
        ContainerState::Usable => {}
    }
    if label != Some(my_run_id) {
        return Err(format!("refusing to adopt container `{name}`: run_id label mismatch"));
    }
    if creator != Some(my_run_id) {
        return Err(format!("refusing to adopt container `{name}`: not created by this run"));
    }
    Ok(())
}

fn lease_mutex(name: &str) -> Arc<tokio::sync::Mutex<()>> {
    if let Ok(mut m) = lease_map().lock() {
        return m
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
    }
    Arc::new(tokio::sync::Mutex::new(()))
}

/// Acquire the per-container operation lease. Tokio's mutex is FIFO between
/// leases; clients under one lease do not re-acquire it and overlap freely.
pub(crate) async fn acquire_lease(name: &str) -> Result<LeaseToken, String> {
    check_usable(name)?;
    let m = lease_mutex(name);
    let guard = m.lock_owned().await;
    check_usable(name)?;
    Ok(LeaseToken {
        name: name.to_string(),
        guard,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct BarrierTiming {
    pub probe_budget: Duration,
    pub interval: Duration,
    pub overall: Duration,
}

impl BarrierTiming {
    pub(crate) fn pinned() -> Self {
        BarrierTiming {
            probe_budget: REAP_BARRIER_PROBE_BUDGET,
            interval: REAP_BARRIER_INTERVAL,
            overall: REAP_BARRIER_OVERALL,
        }
    }
}

/// Parse `ps -eo stat=` lines: returns the number of zombie (`Z*`) rows.
pub(crate) fn parse_zombie_states(stdout: &str) -> Result<usize, String> {
    let mut zombies = 0;
    for line in stdout.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let first = s.chars().next().unwrap();
        if !first.is_ascii_alphabetic() {
            return Err(format!("unparseable ps stat row: {s}"));
        }
        if !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '<' | '>' | '|' | 's' | 'l'))
        {
            return Err(format!("unparseable ps stat row: {s}"));
        }
        if first == 'Z' {
            zombies += 1;
        }
    }
    Ok(zombies)
}

/// Bounded zombie barrier: first probe immediately, then every interval, with
/// an overall deadline. Any probe error/timeout or unparseable output fails
/// closed; a zombie persisting past the deadline fails closed.
pub(crate) async fn reap_barrier<F, Fut>(mut probe: F, timing: BarrierTiming) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    let deadline = tokio::time::Instant::now() + timing.overall;
    loop {
        let out = match tokio::time::timeout(timing.probe_budget, probe()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => return Err(format!("reap barrier probe failed: {e}")),
            Err(_) => return Err("reap barrier probe timed out".into()),
        };
        if parse_zombie_states(&out)? == 0 {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("reap barrier deadline exceeded".into());
        }
        let sleep = timing.interval.min(deadline - now);
        tokio::time::sleep(sleep).await;
        if tokio::time::Instant::now() >= deadline {
            return Err("reap barrier deadline exceeded".into());
        }
    }
}

/// Checked fail-closed recycle: mark Suspect, fallible verified removal
/// (`rm` then bounded absence), then create-only fresh incarnation. Any
/// failure quarantines the name permanently and hard-errors.
pub(crate) async fn checked_recycle_timed<Rm, RmFut, Present, PresentFut, Create, CreateFut>(
    name: &str,
    absence_budget: Duration,
    mut rm: Rm,
    mut present: Present,
    mut create: Create,
) -> Result<(), String>
where
    Rm: FnMut() -> RmFut,
    RmFut: Future<Output = Result<(), String>>,
    Present: FnMut() -> PresentFut,
    PresentFut: Future<Output = Result<bool, String>>,
    Create: FnMut() -> CreateFut,
    CreateFut: Future<Output = Result<(), String>>,
{
    set_state(name, ContainerState::Suspect);
    if let Err(e) = rm().await {
        let reason = format!("removal failed: {e}");
        quarantine(name, reason.clone());
        return Err(format!("container quarantined: {name}: {reason}"));
    }
    let deadline = tokio::time::Instant::now() + absence_budget;
    loop {
        match present().await {
            Ok(false) => break,
            Ok(true) => {
                if tokio::time::Instant::now() >= deadline {
                    let reason = "container still present after removal".to_string();
                    quarantine(name, reason.clone());
                    return Err(format!("container quarantined: {name}: {reason}"));
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => {
                let reason = format!("absence verification failed: {e}");
                quarantine(name, reason.clone());
                return Err(format!("container quarantined: {name}: {reason}"));
            }
        }
    }
    match create().await {
        Ok(()) => {
            set_state(name, ContainerState::Usable);
            Ok(())
        }
        Err(e) => {
            let reason = format!("recreate failed: {e}");
            quarantine(name, reason.clone());
            Err(format!("container quarantined: {name}: {reason}"))
        }
    }
}

pub(crate) async fn checked_recycle<Rm, RmFut, Present, PresentFut, Create, CreateFut>(
    name: &str,
    rm: Rm,
    present: Present,
    create: Create,
) -> Result<(), String>
where
    Rm: FnMut() -> RmFut,
    RmFut: Future<Output = Result<(), String>>,
    Present: FnMut() -> PresentFut,
    PresentFut: Future<Output = Result<bool, String>>,
    Create: FnMut() -> CreateFut,
    CreateFut: Future<Output = Result<(), String>>,
{
    checked_recycle_timed(name, ABSENCE_BUDGET, rm, present, create).await
}
