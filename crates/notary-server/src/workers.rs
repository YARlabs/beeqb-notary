//! Background jobs. A job that fails or panics is reported in `/readyz` and `/metrics` and runs
//! again; it never just disappears.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use notary_core::Timestamp;
use serde::Serialize;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

#[derive(Debug, Clone, Default, Serialize)]
pub struct WorkerStatus {
    pub runs: u64,
    pub failures: u64,
    pub failing_in_a_row: u64,
    pub last_ok: Option<Timestamp>,
}

#[derive(Default)]
pub struct Workers {
    status: Mutex<BTreeMap<&'static str, WorkerStatus>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Workers {
    /// Run `job` every `every`, starting one interval from now, and at once when `wake` is notified.
    pub fn spawn<F, Fut>(
        self: &Arc<Self>,
        name: &'static str,
        every: Duration,
        wake: Option<Arc<Notify>>,
        job: F,
    ) where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        self.status.lock().unwrap().entry(name).or_default();
        let workers = Arc::clone(self);
        let wake = wake.unwrap_or_default();
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval_at(Instant::now() + every, every);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    () = wake.notified() => {}
                }
                // In a task of its own, so that a panic ends this run and not the worker.
                let result = match tokio::spawn(job()).await {
                    Ok(result) => result,
                    Err(e) => Err(format!("panicked: {e}")),
                };
                workers.record(name, result);
            }
        });
        self.tasks.lock().unwrap().push(task);
    }

    fn record(&self, name: &'static str, result: Result<(), String>) {
        let mut all = self.status.lock().unwrap();
        let status = all.entry(name).or_default();
        status.runs += 1;
        match result {
            Ok(()) => {
                if status.failing_in_a_row > 0 {
                    tracing::info!(worker = name, "background job works again");
                }
                status.failing_in_a_row = 0;
                status.last_ok = Some(Timestamp::now());
            }
            Err(error) => {
                status.failures += 1;
                status.failing_in_a_row += 1;
                // The first failure and then every 60th: a lasting fault must not flood the log.
                if status.failing_in_a_row % 60 == 1 {
                    tracing::warn!(
                        worker = name,
                        in_a_row = status.failing_in_a_row,
                        error,
                        "background job failed"
                    );
                }
            }
        }
    }

    pub fn status(&self) -> BTreeMap<&'static str, WorkerStatus> {
        self.status.lock().unwrap().clone()
    }

    pub fn stop(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn a_panicking_job_keeps_running() {
        let workers = Arc::new(Workers::default());
        let count = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&count);
        workers.spawn("test", Duration::from_millis(5), None, move || {
            let n = seen.fetch_add(1, Ordering::SeqCst);
            async move {
                assert!(n != 0, "first run panics");
                Ok(())
            }
        });
        while count.load(Ordering::SeqCst) < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let status = workers.status()["test"].clone();
        assert_eq!(status.failures, 1);
        assert_eq!(status.failing_in_a_row, 0);
        workers.stop();
    }
}
