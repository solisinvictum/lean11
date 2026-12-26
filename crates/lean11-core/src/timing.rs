//! Wall-clock timings of build sub-phases for profiling (HL-313).
//!
//! Logged at debug level under the target `lean11_timing`; enable with
//! `RUST_LOG=info,lean11_timing=debug`.

use std::time::Instant;

/// Logs the time from its creation to its drop (or to [`Phase::next`]).
pub struct Phase {
    label: String,
    start: Instant,
}

impl Phase {
    pub fn new(label: impl Into<String>) -> Self {
        Phase { label: label.into(), start: Instant::now() }
    }

    /// Ends the current sub-phase and starts the next one.
    pub fn next(&mut self, label: impl Into<String>) {
        self.report();
        self.label = label.into();
        self.start = Instant::now();
    }

    fn report(&self) {
        // (the image thread's name tells the parallel images apart)
        let t = std::thread::current();
        let who = t.name().filter(|n| *n != "main").map(|n| format!("[{n}] ")).unwrap_or_default();
        log::debug!(target: "lean11_timing", "time {:>8.1} s  {who}{}", self.start.elapsed().as_secs_f64(), self.label);
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        self.report();
    }
}
