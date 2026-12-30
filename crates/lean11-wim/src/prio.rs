//! Background work: threads of work that has time to spare (the WinRE and boot.wim servicing that
//! runs next to install.wim, deleting work folders) run with low I/O and memory priority on
//! Windows, so the critical path's disk accesses go first (HL-313: on a latency-bound disk the side
//! jobs slowed install.wim's serial reads several fold). Threads they start inherit the mode
//! (`inherit`). Once someone waits for the work (`Boost::raise`), it goes back to normal priority:
//! the threads switch when they next start a thread (each step starts its own workers), new threads
//! start normal. Elsewhere nothing changes.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

thread_local! {
    static BACKGROUND: Cell<bool> = const { Cell::new(false) };
    static BOOST: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Ends the background mode of a piece of work (see `background_until`).
#[derive(Clone, Default)]
pub struct Boost(Arc<AtomicBool>);

impl Boost {
    pub fn new() -> Self {
        Self::default()
    }

    /// The work's threads go back to normal priority (when they next start a thread).
    pub fn raise(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Whether the current thread does background work.
pub fn current() -> bool {
    BACKGROUND.with(Cell::get)
}

fn boosted() -> bool {
    BOOST.with(|b| b.borrow().as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
}

/// Puts the current thread into background mode (it stays until the thread ends or the work is
/// boosted).
pub fn enter_background() {
    if !current() && !boosted() {
        set(true);
    }
}

/// Leaves background mode if the work was boosted (`Boost::raise`).
pub fn poll() {
    if current() && boosted() {
        set(false);
    }
}

/// Runs `f` with normal priority (threads it starts too), e.g. work others may wait for under a
/// lock, so a background thread holding it does not slow the critical path (priority inversion).
pub fn foreground<R>(f: impl FnOnce() -> R) -> R {
    if !current() {
        return f();
    }
    set(false);
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            enter_background();
        }
    }
    let _back = Back;
    f()
}

fn set(bg: bool) {
    BACKGROUND.with(|b| b.set(bg));
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END};
        let mode = if bg { THREAD_MODE_BACKGROUND_BEGIN } else { THREAD_MODE_BACKGROUND_END };
        // SAFETY: the pseudo handle of the calling thread; failure only leaves the priority as is
        if unsafe { SetThreadPriority(GetCurrentThread(), mode) } == 0 {
            log::debug!("background mode not changed: {}", std::io::Error::last_os_error());
        }
    }
}

/// Wraps a thread body so it runs in background mode.
pub fn background<R>(f: impl FnOnce() -> R) -> impl FnOnce() -> R {
    move || {
        enter_background();
        f()
    }
}

/// Wraps a thread body so it runs in background mode until `boost` is raised.
pub fn background_until<R>(boost: Boost, f: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let flag = boost.0;
    move || {
        BOOST.with(|b| *b.borrow_mut() = Some(flag));
        enter_background();
        f()
    }
}

/// Wraps a thread body so it runs in the mode of the thread that calls `inherit` (the spawning one).
pub fn inherit<R>(f: impl FnOnce() -> R) -> impl FnOnce() -> R {
    poll();
    let bg = current();
    let flag = BOOST.with(|b| b.borrow().clone());
    move || {
        if bg {
            BOOST.with(|b| *b.borrow_mut() = flag);
            enter_background();
        }
        f()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child_mode() -> bool {
        std::thread::spawn(inherit(current)).join().unwrap()
    }

    #[test]
    fn inherits_the_spawning_threads_mode() {
        assert!(!child_mode());
        assert!(std::thread::spawn(background(child_mode)).join().unwrap());
        let fg = std::thread::spawn(background(|| foreground(child_mode) || !current())).join().unwrap();
        assert!(!fg);
    }

    #[test]
    fn boost_ends_background_mode() {
        let boost = Boost::new();
        let (ready, started) = std::sync::mpsc::channel::<(bool, bool)>();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(background_until(boost.clone(), move || {
            ready.send((current(), child_mode())).unwrap();
            wait.recv().unwrap();
            (child_mode(), current())
        }));
        assert_eq!(started.recv().unwrap(), (true, true));
        boost.raise();
        go.send(()).unwrap();
        assert_eq!(h.join().unwrap(), (false, false));
    }
}
