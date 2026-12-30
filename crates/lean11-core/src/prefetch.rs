//! Ordered prefetch: worker threads compute items `0..n` ahead of a serial consumer, at most `window`
//! items past the one it took last and while the finished items it has not taken stay below `budget`
//! bytes (each item's size as `work` reports it), and the consumer takes them in its own order (HL-313: the
//! component loop hydrates on many threads but applies one component after the other, so its result
//! does not depend on the timing).

use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

struct State<T> {
    /// next index a worker picks up
    next: usize,
    /// lowest index the consumer may still ask for
    floor: usize,
    done: HashMap<usize, (T, usize)>,
    /// bytes of the items in `done`
    held: usize,
    stop: bool,
    /// heavy items not started yet (ascending) and heavy items started out of order
    early: Vec<usize>,
    started: HashSet<usize>,
    /// statistics (HL-313): worker time held back by window or budget, compute time and consumer
    /// wait per item
    blocked: Duration,
    compute: Vec<(Duration, usize)>,
    waits: Vec<(Duration, usize)>,
}

pub struct Ordered<T> {
    n: usize,
    window: usize,
    budget: usize,
    horizon: usize,
    state: Mutex<State<T>>,
    cv: Condvar,
}

impl<T: Send> Ordered<T> {
    pub fn new(n: usize, window: usize, budget: usize) -> Self {
        let state = State { next: 0, floor: 0, done: HashMap::new(), held: 0, stop: false, early: Vec::new(), started: HashSet::new(), blocked: Duration::ZERO, compute: Vec::new(), waits: Vec::new() };
        Ordered { n, window: window.max(1), budget, horizon: 0, state: Mutex::new(state), cv: Condvar::new() }
    }

    /// Items that take long (`early`, any order) start as soon as they are within `horizon` items of
    /// the consumer, ahead of the window, so the consumer does not wait for them (HL-313: one
    /// component of 18000 took 28 s and came into the window only seconds before it was needed).
    pub fn with_early(mut self, mut early: Vec<usize>, horizon: usize) -> Self {
        early.sort_unstable();
        early.dedup();
        early.retain(|&i| i < self.n);
        self.horizon = horizon;
        self.state.get_mut().unwrap().early = early;
        self
    }

    /// Worker loop: computes items in index order until all are done or `stop` was called; `size`
    /// tells the bytes an item holds.
    pub fn work(&self, f: impl Fn(usize) -> T, size: impl Fn(&T) -> usize) {
        loop {
            let i = {
                let mut st = self.state.lock().unwrap();
                loop {
                    // (the consumer went past: no need for what it skipped)
                    st.next = st.next.max(st.floor);
                    // (a heavy item started early is not computed again)
                    while st.started.contains(&st.next) {
                        let i = st.next;
                        st.started.remove(&i);
                        st.next += 1;
                    }
                    if st.stop || (st.next >= self.n && st.early.is_empty()) {
                        return;
                    }
                    // (the item the consumer waits for is always computed)
                    if st.next < self.n && (st.next == st.floor || (st.next < st.floor + self.window && st.held < self.budget)) {
                        let i = st.next;
                        st.next += 1;
                        // (it is no longer early)
                        if let Ok(k) = st.early.binary_search(&i) {
                            st.early.remove(k);
                        }
                        break i;
                    }
                    let floor = st.floor;
                    st.early.retain(|&e| e >= floor);
                    if let Some(&e) = st.early.first()
                        && e < floor + self.horizon
                        && st.held < self.budget
                    {
                        st.early.remove(0);
                        st.started.insert(e);
                        break e;
                    }
                    if st.next >= self.n && st.early.is_empty() {
                        return;
                    }
                    let w = Instant::now();
                    st = self.cv.wait(st).unwrap();
                    st.blocked += w.elapsed();
                }
            };
            // a panic stops the prefetch (the consumer then does the rest itself) and goes on
            let t0 = Instant::now();
            let (v, bytes) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let v = f(i);
                let b = size(&v);
                (v, b)
            })) {
                Ok(x) => x,
                Err(e) => {
                    self.stop();
                    std::panic::resume_unwind(e);
                }
            };
            let took = t0.elapsed();
            let mut st = self.state.lock().unwrap();
            st.compute.push((took, i));
            if i >= st.floor {
                st.held += bytes;
                st.done.insert(i, (v, bytes));
            }
            drop(st);
            self.cv.notify_all();
        }
    }

    /// The item at `i` (waits for it); items below `i` the consumer did not take are dropped.
    /// Indexes must not decrease between calls. None after `stop` or for an index out of range: the
    /// consumer then computes the item itself.
    pub fn take(&self, i: usize) -> Option<T> {
        if i >= self.n {
            return None;
        }
        let mut st = self.state.lock().unwrap();
        // (an index the consumer already passed is never computed again)
        if i < st.floor {
            return None;
        }
        if i > st.floor {
            let mut freed = 0;
            st.done.retain(|&k, (_, b)| {
                if k < i {
                    freed += *b;
                }
                k >= i
            });
            st.held -= freed;
            st.floor = i;
            self.cv.notify_all();
        }
        let t0 = Instant::now();
        loop {
            if let Some((v, bytes)) = st.done.remove(&i) {
                let waited = t0.elapsed();
                if waited >= Duration::from_millis(1) {
                    st.waits.push((waited, i));
                }
                st.held -= bytes;
                st.floor = i + 1;
                drop(st);
                self.cv.notify_all();
                return Some(v);
            }
            if st.stop {
                return None;
            }
            st = self.cv.wait(st).unwrap();
        }
    }

    /// One line of statistics: worker time held back, total compute, the items the consumer waited
    /// for longest and the slowest items (`name` labels an index).
    pub fn report(&self, name: impl Fn(usize) -> String) -> String {
        let mut st = self.state.lock().unwrap();
        let total: Duration = st.compute.iter().map(|c| c.0).sum();
        let waited: Duration = st.waits.iter().map(|c| c.0).sum();
        st.waits.sort_unstable_by(|a, b| b.cmp(a));
        st.compute.sort_unstable_by(|a, b| b.cmp(a));
        let top = |v: &[(Duration, usize)]| v.iter().take(8).map(|(d, i)| format!("{} #{i} {:.2} s", name(*i), d.as_secs_f64())).collect::<Vec<_>>().join(", ");
        format!(
            "workers held back {:.1} s, computed {} items in {:.1} s, consumer waited {:.1} s on {} items; longest waits: {}; slowest items: {}",
            st.blocked.as_secs_f64(),
            st.compute.len(),
            total.as_secs_f64(),
            waited.as_secs_f64(),
            st.waits.len(),
            top(&st.waits),
            top(&st.compute)
        )
    }

    /// Ends the workers after their current item (the consumer is done or failed).
    pub fn stop(&self) {
        self.state.lock().unwrap().stop = true;
        self.cv.notify_all();
    }
}

/// Calls `stop` when dropped, so workers never wait for a consumer that left early.
pub struct StopOnDrop<'a, T: Send>(pub &'a Ordered<T>);

impl<T: Send> Drop for StopOnDrop<'_, T> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Items a prefetch may run ahead of its consumer (LEAN11_PREFETCH_WINDOW overrides, HL-313).
pub fn window() -> usize {
    std::env::var("LEAN11_PREFETCH_WINDOW").ok().and_then(|v| v.parse().ok()).unwrap_or(1024)
}

/// Bytes a prefetch may hold ahead of its consumer: LEAN11_PREFETCH_MB, default 2 GiB.
pub fn budget() -> usize {
    std::env::var("LEAN11_PREFETCH_MB").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(2048) << 20
}

/// Worker threads for a prefetch: the machine's parallelism, at most 16.
pub fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16)
}

/// Maps `items` with `f` on [`threads`] worker threads, results in the order of `items` (HL-313:
/// the serial writers parse their manifests ahead with it and consume the results in order).
pub fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    par_map_on(threads(), items, f)
}

/// [`par_map`] for work that mostly waits on the disk: twice the threads, at most 32 (HL-313: few
/// cores and a cold cache, the reads of one thread per core left the cores idle).
pub fn par_map_io<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    par_map_on((2 * std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)).min(32), items, f)
}

/// [`par_map`] on `workers` threads.
pub fn par_map_on<T: Sync, R: Send>(workers: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let n = items.len();
    let workers = workers.min(n);
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut parts: Vec<Vec<(usize, R)>> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..workers)
            .map(|_| {
                sc.spawn(lean11_wim::prio::inherit(|| {
                    let mut got = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n {
                            break got;
                        }
                        got.push((i, f(&items[i])));
                    }
                }))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
    });
    let mut slots: Vec<Option<R>> = (0..n).map(|_| None).collect();
    for (i, r) in parts.drain(..).flatten() {
        slots[i] = Some(r);
    }
    slots.into_iter().map(|r| r.expect("every index mapped once")).collect()
}

/// A queued write: its sequence number, the path and the shared data.
type Queued = (u64, std::path::PathBuf, std::sync::Arc<Vec<u8>>);

/// Writes files on background threads while the caller goes on (HL-313: the component loop spends
/// most of its write time in the file system). Writes to the same path keep their order (one
/// thread per path); the writer creates the parent folders. Nothing written is guaranteed on disk
/// before [`finish`](Self::finish).
pub struct BgWriter {
    senders: Vec<std::sync::mpsc::SyncSender<Queued>>,
    handles: Vec<std::thread::JoinHandle<()>>,
    /// the failed write queued first (sequence number, error)
    error: std::sync::Arc<Mutex<Option<(u64, anyhow::Error)>>>,
    /// bytes queued and not written yet, bounded by BG_BYTES
    held: std::sync::Arc<(Mutex<usize>, Condvar)>,
    seq: std::sync::atomic::AtomicU64,
    /// every file written, when recording: (path, length, modification time, content hash)
    record: Option<std::sync::Arc<Mutex<Vec<Written>>>>,
}

/// A file the background writer wrote: path, length and modification time right after the write
/// ([`file_stamp`]) and a hash of its bytes ([`content_hash`]).
pub type Written = (std::path::PathBuf, u64, u128, u64);

/// The modification time of a file in nanoseconds since 1970 (0 when unknown).
pub fn file_stamp(m: &std::fs::Metadata) -> u128 {
    m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos())
}

/// A hash of `data` (fixed keys: equal bytes give equal hashes in every run of the same build).
pub fn content_hash(data: &[u8]) -> u64 {
    use std::hash::Hasher as _;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(data);
    h.write_usize(data.len());
    h.finish()
}

/// Bytes the background writer holds at most (a single bigger file still goes through alone).
const BG_BYTES: usize = 512 << 20;

impl BgWriter {
    pub fn new(workers: usize) -> BgWriter {
        Self::with(workers, false)
    }

    /// Like [`new`](Self::new), and notes every file written ([`finish_recorded`](Self::finish_recorded)).
    pub fn new_recording(workers: usize) -> BgWriter {
        Self::with(workers, true)
    }

    fn with(workers: usize, record: bool) -> BgWriter {
        let record: Option<std::sync::Arc<Mutex<Vec<Written>>>> = record.then(Default::default);
        let error: std::sync::Arc<Mutex<Option<(u64, anyhow::Error)>>> = Default::default();
        let held: std::sync::Arc<(Mutex<usize>, Condvar)> = Default::default();
        let (mut senders, mut handles) = (Vec::new(), Vec::new());
        for _ in 0..workers.max(1) {
            // (bounded: at most 64 files per thread wait in memory, and BG_BYTES in all)
            let (tx, rx) = std::sync::mpsc::sync_channel::<Queued>(64);
            let (error, held, record) = (error.clone(), held.clone(), record.clone());
            handles.push(std::thread::spawn(lean11_wim::prio::inherit(move || {
                let mut made: std::collections::HashSet<std::path::PathBuf> = Default::default();
                for (n, p, data) in rx {
                    let dir = p.parent().filter(|d| !made.contains(*d)).map(|d| std::fs::create_dir_all(d).map(|_| made.insert(d.to_path_buf())));
                    match dir.unwrap_or(Ok(true)).and_then(|_| std::fs::write(&p, data.as_slice())) {
                        Err(e) => {
                            let mut slot = error.lock().unwrap_or_else(|e| e.into_inner());
                            if slot.as_ref().is_none_or(|(m, _)| n < *m) {
                                *slot = Some((n, anyhow::Error::new(e).context(p.display().to_string())));
                            }
                        }
                        // (the time after the file is closed: what a later look at it sees)
                        Ok(()) => {
                            if let Some(r) = &record
                                && let Ok(m) = std::fs::metadata(&p)
                            {
                                let w = (p.clone(), m.len(), file_stamp(&m), content_hash(&data));
                                r.lock().unwrap_or_else(|e| e.into_inner()).push(w);
                            }
                        }
                    }
                    let mut h = held.0.lock().unwrap_or_else(|e| e.into_inner());
                    *h = h.saturating_sub(data.len());
                    held.1.notify_all();
                }
            })));
            senders.push(tx);
        }
        BgWriter { senders, handles, error, held, seq: Default::default(), record }
    }

    /// Queues `data` for `path` (its folder is created); fails once a queued write has failed.
    /// (`data` is shared: one payload file goes to several paths without a copy)
    pub fn write(&self, path: std::path::PathBuf, data: impl Into<std::sync::Arc<Vec<u8>>>) -> anyhow::Result<()> {
        use std::hash::{Hash, Hasher};
        let data = data.into();
        if let Some((_, e)) = self.error.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            anyhow::bail!("{e:#}");
        }
        {
            let mut h = self.held.0.lock().unwrap_or_else(|e| e.into_inner());
            while *h > 0 && *h + data.len() > BG_BYTES {
                h = self.held.1.wait(h).unwrap_or_else(|e| e.into_inner());
            }
            *h += data.len();
        }
        let n = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut h = std::collections::hash_map::DefaultHasher::new();
        // (one thread per path also where file names ignore case)
        path.to_string_lossy().to_lowercase().hash(&mut h);
        let i = (h.finish() % self.senders.len() as u64) as usize;
        self.senders[i].send((n, path, data)).map_err(|_| anyhow::anyhow!("background writer stopped"))
    }

    /// Waits for every queued write; the first failed one is the error.
    pub fn finish(mut self) -> anyhow::Result<()> {
        self.join();
        match self.error.lock().unwrap_or_else(|e| e.into_inner()).take() {
            Some((_, e)) => Err(e),
            None => Ok(()),
        }
    }

    /// Like [`finish`](Self::finish), with the files written (empty when not recording); a path
    /// written twice is in it twice, the later write last.
    pub fn finish_recorded(mut self) -> anyhow::Result<Vec<Written>> {
        self.join();
        if let Some((_, e)) = self.error.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Err(e);
        }
        Ok(self.record.take().map(|r| std::mem::take(&mut *r.lock().unwrap_or_else(|e| e.into_inner()))).unwrap_or_default())
    }

    fn join(&mut self) {
        self.senders.clear();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for BgWriter {
    fn drop(&mut self) {
        self.join();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bg_writer_keeps_last_write_per_path() {
        let dir = std::env::temp_dir().join(format!("lean11-bgw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = super::BgWriter::new(4);
        for round in 0..50u8 {
            for i in 0..20 {
                w.write(dir.join(format!("f{i}")), vec![round; 1000]).unwrap();
            }
        }
        w.finish().unwrap();
        for i in 0..20 {
            assert_eq!(std::fs::read(dir.join(format!("f{i}"))).unwrap(), vec![49u8; 1000]);
        }
        let w = super::BgWriter::new(2);
        w.write(dir.join("sub/deeper/x"), vec![1]).unwrap();
        w.finish().unwrap();
        assert_eq!(std::fs::read(dir.join("sub/deeper/x")).unwrap(), vec![1]);
        std::fs::write(dir.join("file"), b"").unwrap();
        let w = super::BgWriter::new(2);
        w.write(dir.join("file/x"), vec![1]).unwrap();
        assert!(w.finish().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn par_map_keeps_order() {
        let v: Vec<usize> = (0..1000).collect();
        assert_eq!(super::par_map(&v, |x| x * 3), v.iter().map(|x| x * 3).collect::<Vec<_>>());
        assert!(super::par_map(&Vec::<usize>::new(), |x| *x).is_empty());
    }

    use super::*;

    #[test]
    fn ordered_take_and_skip() {
        let o = Ordered::new(100, 8, 1 << 20);
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| o.work(|i| i * 2, |_| 1));
            }
            let _g = StopOnDrop(&o);
            assert_eq!(o.take(0), Some(0));
            assert_eq!(o.take(1), Some(2));
            // skipped indexes are dropped, later ones still arrive
            assert_eq!(o.take(50), Some(100));
            assert_eq!(o.take(99), Some(198));
            assert_eq!(o.take(100), None);
        });
    }

    #[test]
    fn early_items_start_ahead_and_run_once() {
        // window 2: without the early list item 150 would start only when the consumer is at 148
        let o = Ordered::new(200, 2, 1 << 20).with_early(vec![150, 30, 199, 500], 1000);
        let runs: Vec<std::sync::atomic::AtomicUsize> = (0..200).map(|_| Default::default()).collect();
        let early_done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|sc| {
            for _ in 0..3 {
                sc.spawn(|| {
                    o.work(
                        |i| {
                            runs[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i == 150 {
                                early_done.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                            i * 3
                        },
                        |_| 1,
                    )
                });
            }
            let _g = StopOnDrop(&o);
            for i in 0..200 {
                if i == 100 {
                    // the consumer is far from 150, yet it was computed already
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    assert!(early_done.load(std::sync::atomic::Ordering::Relaxed));
                }
                assert_eq!(o.take(i), Some(i * 3));
            }
        });
        assert!(runs.iter().all(|r| r.load(std::sync::atomic::Ordering::Relaxed) == 1));
    }

    #[test]
    fn budget_limits_items_ahead() {
        // every item holds 10 bytes, 25 may be held: at most 3 finished items wait (one more may be
        // in flight per worker), the consumer still gets all of them
        let o = Ordered::new(50, 50, 25);
        let peak = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..2 {
                sc.spawn(|| {
                    o.work(
                        |i| {
                            let held = o.state.lock().unwrap().held;
                            peak.fetch_max(held, std::sync::atomic::Ordering::Relaxed);
                            i
                        },
                        |_| 10,
                    )
                });
            }
            let _g = StopOnDrop(&o);
            for i in 0..50 {
                assert_eq!(o.take(i), Some(i));
            }
        });
        assert!(peak.into_inner() <= 25 + 2 * 10);
    }

    #[test]
    fn early_stop_releases_workers() {
        let o = Ordered::new(1000, 4, 1 << 20);
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| o.work(|i| i, |_| 1));
            }
            let _g = StopOnDrop(&o);
            assert_eq!(o.take(3), Some(3));
        });
    }
}
