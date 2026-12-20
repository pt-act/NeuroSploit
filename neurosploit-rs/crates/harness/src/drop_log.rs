//! Run-scoped drop log: synchronous rejection recording plus one async flush owner.
//!
//! Rejections happen at synchronous boundaries (pure builders, loot parsing) and
//! async execution paths alike. `record` is therefore synchronous and
//! context-safe: it increments the authoritative rejected-value count and appends
//! one `dropped: <reason>` line to an unbounded in-memory sink. The run's
//! emission context drains that sink into the bounded event channel with
//! `flush`.

use crate::types::RunConfig;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::mpsc::Sender;

/// Why a value was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropReason {
    UnsafeHost,
    UnsafeUrl,
    UnsafeValue,
    ShellProgram,
    WrapperProgram,
}

impl DropReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DropReason::UnsafeHost => "unsafe host",
            DropReason::UnsafeUrl => "unsafe url",
            DropReason::UnsafeValue => "unsafe value",
            DropReason::ShellProgram => "shell program",
            DropReason::WrapperProgram => "wrapper program",
        }
    }
}

struct DropLogInner {
    count: AtomicUsize,
    sink: Mutex<VecDeque<String>>,
    tx: Sender<String>,
}

/// One run-scoped drop log. Cloning shares the same count and sink.
#[derive(Clone)]
pub(crate) struct DropLog {
    inner: Arc<DropLogInner>,
}

impl DropLog {
    pub(crate) fn new(tx: Sender<String>) -> Self {
        DropLog {
            inner: Arc::new(DropLogInner {
                count: AtomicUsize::new(0),
                sink: Mutex::new(VecDeque::new()),
                tx,
            }),
        }
    }

    /// Record one rejected value. Synchronous, never awaits, never panics.
    pub(crate) fn record(&self, reason: DropReason) {
        self.inner.count.fetch_add(1, Ordering::SeqCst);
        let line = format!("dropped: {}", reason.as_str());
        if let Ok(mut sink) = self.inner.sink.lock() {
            sink.push_back(line);
        }
    }

    /// Authoritative rejected-value count. Monotonic and independent of channel
    /// state.
    pub(crate) fn count(&self) -> usize {
        self.inner.count.load(Ordering::SeqCst)
    }

    /// Drain the unbounded sink into the bounded event channel. On a full
    /// channel this waits for capacity; on a closed channel the remaining lines
    /// are discarded while `count()` stays unchanged.
    pub(crate) async fn flush(&self) {
        let lines: Vec<String> = match self.inner.sink.lock() {
            Ok(mut sink) => sink.drain(..).collect(),
            Err(_) => return,
        };
        for line in lines {
            if self.inner.tx.send(line).await.is_err() {
                break;
            }
        }
    }

    /// Number of recorded lines not yet flushed (test/diagnostic helper).
    pub(crate) fn pending(&self) -> usize {
        self.inner.sink.lock().map(|s| s.len()).unwrap_or(0)
    }
}

/// Process-global admission registry: each run id may enter at most once.
fn admitted() -> &'static Mutex<std::collections::HashSet<String>> {
    static ADMITTED: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    ADMITTED.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

/// Validate and admit `cfg.run_id`, then construct the run's sole DropLog.
///
/// Never generates an id: the field is non-optional and both construction paths
/// (`RunConfig::new` and the serde default) fill it. An empty or invalid id, or
/// a duplicate admission, fails closed with a machine-readable reason code.
pub(crate) fn run_context_entry(cfg: &RunConfig, tx: &Sender<String>) -> Result<DropLog, String> {
    if !crate::types::RunId::valid(&cfg.run_id) {
        return Err("DENY_INVALID_RUN_ID".to_string());
    }
    let mut set = admitted().lock().map_err(|_| "DENY_RUN_ID_REGISTRY".to_string())?;
    if !set.insert(cfg.run_id.clone()) {
        return Err("DENY_DUPLICATE_RUN_ID".to_string());
    }
    Ok(DropLog::new(tx.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn record_is_synchronous_and_flush_delivers_one_line_per_drop() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let log = DropLog::new(tx);
        log.record(DropReason::UnsafeHost);
        log.record(DropReason::ShellProgram);
        assert_eq!(log.count(), 2);
        assert_eq!(log.pending(), 2);
        log.flush().await;
        assert_eq!(rx.recv().await.as_deref(), Some("dropped: unsafe host"));
        assert_eq!(rx.recv().await.as_deref(), Some("dropped: shell program"));
        assert_eq!(log.count(), 2);
    }

    #[tokio::test]
    async fn the_drop_log_count_is_exact_under_a_saturated_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let log = DropLog::new(tx);
        for _ in 0..150 {
            log.record(DropReason::UnsafeHost);
        }
        let mut tasks = Vec::new();
        for _ in 0..150 {
            let l = log.clone();
            tasks.push(tokio::spawn(async move {
                l.record(DropReason::UnsafeUrl);
            }));
        }
        for t in tasks { t.await.unwrap(); }
        assert_eq!(log.count(), 300, "count is rejected values, not delivered lines");

        let drained = Arc::new(AtomicUsize::new(0));
        let d2 = drained.clone();
        let consumer = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                assert!(line.starts_with("dropped: "), "{line}");
                d2.fetch_add(1, Ordering::SeqCst);
                if d2.load(Ordering::SeqCst) == 300 { break; }
            }
        });
        log.flush().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), consumer)
            .await
            .expect("flush owner delivers every recorded line once capacity frees")
            .unwrap();
        assert_eq!(drained.load(Ordering::SeqCst), 300);
        assert_eq!(log.count(), 300);
        assert_eq!(log.pending(), 0);
    }

    #[tokio::test]
    async fn closed_channel_summary_stays_exact_without_panic_or_block() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let log = DropLog::new(tx);
        log.record(DropReason::UnsafeValue);
        log.record(DropReason::WrapperProgram);
        log.flush().await;
        assert_eq!(log.count(), 2);
        let summary = format!("dropped: {}", log.count());
        assert_eq!(summary, "dropped: 2");
    }

    #[tokio::test]
    async fn closed_channel_keeps_count_exact() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let log = DropLog::new(tx);
        for _ in 0..5 {
            log.record(DropReason::UnsafeUrl);
        }
        log.flush().await;
        assert_eq!(log.count(), 5);
        assert_eq!(log.pending(), 0);
    }
}
