//! Host process-group spawn guard.
//!
//! Every spawned client is placed in its own process group (`setsid`) so a
//! timeout, cancel, or dropped future kills the client and its descendants.
//! `Drop` never awaits: it kills the group synchronously and hands the child to
//! the process-global reaper task (or a spawned task when the reaper channel is
//! full) so the child is reaped (`wait`) rather than left as a zombie.

use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};

pub(crate) async fn reap_child(mut child: Child) -> std::io::Result<std::process::ExitStatus> {
    // Callers may wrap this in a timeout; bounded externally for guard drops.
    child.wait().await
}

pub(crate) const REAP_WAIT: Duration = Duration::from_secs(1);

pub(crate) fn configure_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

pub(crate) fn kill_group(pgid: i32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
    let _ = pgid;
}

type ReapFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;

fn reaper_sender() -> Option<&'static tokio::sync::mpsc::Sender<ReapFuture>> {
    use std::sync::OnceLock;
    static TX: OnceLock<Option<tokio::sync::mpsc::Sender<ReapFuture>>> = OnceLock::new();
    TX.get_or_init(|| {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ReapFuture>(64);
        handle.spawn(async move {
            while let Some(job) = rx.recv().await {
                tokio::spawn(job);
            }
        });
        Some(tx)
    })
    .as_ref()
}

fn hand_off(job: ReapFuture) {
    if let Some(tx) = reaper_sender() {
        match tx.try_send(job) {
            Ok(()) => return,
            Err(tokio::sync::mpsc::error::TrySendError::Full(job)) => {
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::spawn(job);
                }
                return;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(job)) => {
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::spawn(job);
                }
                return;
            }
        }
    }
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(job);
    }
}

/// Bounded reap used by the reaper task; ignores errors.
pub(crate) async fn reap_child_bounded(child: Child) {
    let _ = tokio::time::timeout(REAP_WAIT, reap_child(child)).await;
}

/// Cleanup continuation run by the reaper when a sandbox guard is dropped.
pub(crate) struct SandboxCleanup {
    pub(crate) sandbox: crate::sandbox::Sandbox,
    pub(crate) lease: Option<Arc<crate::sandbox::LeaseToken>>,
}

/// Guard owning a live child in its own process group.
pub(crate) struct SpawnGuard {
    child: Option<Child>,
    pgid: Option<i32>,
    sandbox: Option<SandboxCleanup>,
    completed: bool,
}

impl SpawnGuard {
    pub(crate) fn new(child: Child) -> Self {
        let pgid = child.id().map(|id| id as i32);
        SpawnGuard {
            child: Some(child),
            pgid,
            sandbox: None,
            completed: false,
        }
    }

    pub(crate) fn with_sandbox(mut self, cleanup: SandboxCleanup) -> Self {
        self.sandbox = Some(cleanup);
        self
    }

    pub(crate) fn set_sandbox(&mut self, cleanup: SandboxCleanup) {
        self.sandbox = Some(cleanup);
    }

    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub(crate) fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    pub(crate) fn take_child(&mut self) -> Option<Child> {
        self.child.take()
    }

    pub(crate) fn pgid(&self) -> Option<i32> {
        self.pgid
    }

    pub(crate) fn disarm(&mut self) {
        self.completed = true;
    }

    pub(crate) fn take_sandbox(&mut self) -> Option<SandboxCleanup> {
        self.sandbox.take()
    }

    pub(crate) async fn wait_reap(&mut self) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let wait = tokio::time::timeout(REAP_WAIT, child.wait());
        match wait.await {
            Ok(Ok(status)) => {
                self.completed = true;
                Some(status)
            }
            _ => None,
        }
    }
}

impl Drop for SpawnGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Some(pgid) = self.pgid {
            kill_group(pgid);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let mut child = Some(child);
            if let Some(cleanup) = self.sandbox.take() {
                let job: ReapFuture = Box::pin(async move {
                    if let Some(c) = child.take() {
                        reap_child_bounded(c).await;
                    }
                    let _ = cleanup.sandbox.run_dropped_cleanup(cleanup.lease).await;
                });
                hand_off(job);
            } else if let Some(child) = child.take() {
                let job: ReapFuture = Box::pin(async move {
                    reap_child_bounded(child).await;
                });
                hand_off(job);
            }
        } else if let Some(cleanup) = self.sandbox.take() {
            let job: ReapFuture = Box::pin(async move {
                let _ = cleanup.sandbox.run_dropped_cleanup(cleanup.lease).await;
            });
            hand_off(job);
        }
    }
}

/// Shared guarded spawn used by the host wait primitive: `setsid` + kill-on-drop.
pub(crate) fn spawn_guarded(cmd: &mut Command) -> Result<SpawnGuard, String> {
    configure_group(cmd);
    cmd.kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    Ok(SpawnGuard::new(child))
}
