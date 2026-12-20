//! Helpers shared by the integration test binaries (`proxy_integration`,
//! `chain_sandboxed`). Each integration file is its own crate, so the
//! shared pieces live here and are pulled in with `mod common;`.

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Poll `pred` until it is true or `secs` elapse (5 ms steps). The
/// repo's standard "wait for a condition" loop — the fixed-sleep
/// replacement for the probe-settle windows (quality-sweep-2026-12-b
/// .md #24).
pub fn wait_until(pred: impl Fn() -> bool, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !pred() {
        assert!(Instant::now() < deadline, "condition never became true");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The audit capture sink: records the rendered lines in emission
/// order, for assertion after the session.
#[derive(Clone)]
pub struct CaptureSink {
    pub lines: Arc<Mutex<Vec<String>>>,
}

impl apse::proxy::AuditSink for CaptureSink {
    fn audit(&self, app: &str, instance: &str, record: &apse::proxy::AuditRecord) {
        self.lines
            .lock()
            .unwrap()
            .push(apse::proxy::format_audit(app, instance, record));
    }
}

/// Wait until the audit capture holds at least `n` lines (the
/// probe-settle replacement: the relay's size probes tick at 250 ms,
/// so a settled record lags the transfer by one or two ticks — wait
/// for the record instead of sleeping past it).
pub fn wait_for_lines(lines: &Arc<Mutex<Vec<String>>>, n: usize, secs: u64) {
    wait_until(|| lines.lock().unwrap().len() >= n, secs);
}
