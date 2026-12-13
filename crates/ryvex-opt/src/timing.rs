//! The time each pass takes, when `RYVEX_TIME_PASSES` asks for it: summed
//! by pass over a run of [`crate::optimize_for`], and written on the
//! standard error at its end.

use std::cell::RefCell;
use std::time::{Duration, Instant};

/// The time of a pass: its name, the time it took, the times it ran.
pub(crate) type Entry = (&'static str, Duration, usize);

thread_local! {
    /// The passes timed in this thread, in the order of their first run.
    /// `None` when nothing is being timed.
    static TIMES: RefCell<Option<Vec<Entry>>> = const { RefCell::new(None) };
}

/// Whether the environment asks for the times.
fn wanted() -> bool {
    static WANTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WANTED.get_or_init(|| std::env::var_os("RYVEX_TIME_PASSES").is_some_and(|v| !v.is_empty() && v != "0"))
}

/// Runs a pass, adding its time to its name when the times are kept.
pub(crate) fn time<T>(name: &'static str, pass: impl FnOnce() -> T) -> T {
    if !TIMES.with(|t| t.borrow().is_some()) {
        return pass();
    }
    let start = Instant::now();
    let out = pass();
    let spent = start.elapsed();
    TIMES.with(|t| {
        if let Some(times) = t.borrow_mut().as_mut() {
            match times.iter_mut().find(|e| e.0 == name) {
                Some(e) => {
                    e.1 += spent;
                    e.2 += 1;
                }
                None => times.push((name, spent, 1)),
            }
        }
    });
    out
}

/// Whether this thread keeps the times of the passes: a thread that works
/// for it keeps them too ([`in_thread`]), and gives them back ([`add`]).
pub(crate) fn active() -> bool {
    TIMES.with(|t| t.borrow().is_some())
}

/// The times of what `work` runs on this thread, when `keep` asks for
/// them: for a thread that works for one that keeps them.
pub(crate) fn in_thread<T>(keep: bool, work: impl FnOnce() -> T) -> (T, Vec<Entry>) {
    if !keep {
        return (work(), vec![]);
    }
    let outer = TIMES.with(|t| t.borrow_mut().replace(vec![]));
    let out = work();
    let times = TIMES.with(|t| std::mem::replace(&mut *t.borrow_mut(), outer)).unwrap_or_default();
    (out, times)
}

/// Adds the times another thread kept ([`in_thread`]) to those of this one.
pub(crate) fn add(entries: Vec<Entry>) {
    TIMES.with(|t| {
        if let Some(times) = t.borrow_mut().as_mut() {
            for (name, spent, runs) in entries {
                match times.iter_mut().find(|e| e.0 == name) {
                    Some(e) => {
                        e.1 += spent;
                        e.2 += runs;
                    }
                    None => times.push((name, spent, runs)),
                }
            }
        }
    });
}

/// The times of one run of the optimizer: started when it starts, written
/// when it ends. A run inside another one adds to the outer one.
pub(crate) struct Report {
    start: Option<Instant>,
}

impl Report {
    pub(crate) fn start() -> Report {
        let outer = TIMES.with(|t| t.borrow().is_some());
        if !wanted() || outer {
            return Report { start: None };
        }
        TIMES.with(|t| *t.borrow_mut() = Some(vec![]));
        Report { start: Some(Instant::now()) }
    }

    pub(crate) fn finish(self) {
        let Some(start) = self.start else { return };
        let total = start.elapsed();
        let mut times = TIMES.with(|t| t.borrow_mut().take()).unwrap_or_default();
        times.sort_by_key(|e| std::cmp::Reverse(e.1));
        let mut out = format!("ryvex-opt: {:.1} ms in all\n", total.as_secs_f64() * 1e3);
        for (name, spent, runs) in times {
            let share = 100.0 * spent.as_secs_f64() / total.as_secs_f64().max(1e-9);
            out += &format!("  {name:<14} {:>10.1} ms {share:>5.1}% {runs:>9} runs\n", spent.as_secs_f64() * 1e3);
        }
        eprint!("{out}");
    }
}
