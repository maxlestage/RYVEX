//! The work on each function of a module, in threads.
//!
//! A function pass reads and writes one function and nothing else: the
//! passes on the functions of a module can run at once, each on its own
//! function, and give what they would give one after the other. What runs
//! here is that work, between the module passes (which see the whole
//! module and stay on the thread of the optimizer): the threads are those
//! of [`std::thread::scope`], and they end with the step.
//!
//! The order of the functions, their names and what each becomes do not
//! depend on the threads: each function is changed in its place, and the
//! results come back in the order of the functions. The threads take the
//! largest functions first, then the next free one, so that one large
//! function does not leave the others waiting behind it.
//!
//! How many threads: [`set_jobs`] (the `--jobs N` of a build), or the
//! cores of the machine. Below [`MIN_WORK`] instructions, the work stays on
//! the thread of the optimizer: threads would cost more than they save.

use crate::{timing, util};
use ryvex_ir::Function;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The threads the optimizer may use; 0 for the cores of the machine.
static JOBS: AtomicUsize = AtomicUsize::new(0);

/// The stack of a thread that optimizes: deep functions recurse in some
/// passes, as on the thread of the build.
const STACK: usize = 64 << 20;

/// The instructions, at least, of the functions of a step for it to be
/// shared between threads.
pub const MIN_WORK: usize = 2048;

/// Sets how many threads the optimizer uses at most (and the verification
/// of a module, for those who ask [`jobs`]): 1 for none but the one that
/// calls it, 0 for the cores of the machine (the default).
pub fn set_jobs(n: usize) {
    JOBS.store(n, Ordering::Relaxed);
}

/// How many threads the optimizer uses at most: [`set_jobs`], or the cores
/// of the machine.
pub fn jobs() -> usize {
    match JOBS.load(Ordering::Relaxed) {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
        n => n,
    }
}

/// Whether the functions at `chosen` are worth threads.
pub(crate) fn worth(functions: &[Function], chosen: &[usize], jobs: usize) -> bool {
    jobs > 1 && chosen.len() > 1 && chosen.iter().map(|&i| functions[i].size()).sum::<usize>() >= MIN_WORK
}

/// Runs `work` on each function at `chosen` (indices in increasing order),
/// in `jobs` threads at most, the calling one included: what each gave, in
/// the order of `chosen`. The bits of a pointer, the context of the alias
/// analysis, and the times of the passes when they are kept, are those of
/// the calling thread.
pub(crate) fn map<T: Send>(
    functions: &mut [Function],
    chosen: &[usize],
    jobs: usize,
    work: impl Fn(&mut Function) -> T + Sync,
) -> Vec<T> {
    debug_assert!(chosen.windows(2).all(|w| w[0] < w[1]));
    let mut slots: Vec<Mutex<&mut Function>> = Vec::with_capacity(chosen.len());
    let mut wanted = chosen.iter().peekable();
    for (i, f) in functions.iter_mut().enumerate() {
        if wanted.next_if_eq(&&i).is_some() {
            slots.push(Mutex::new(f));
        }
    }
    // The largest first; between functions of a size, the order of the
    // module.
    let mut order: Vec<usize> = (0..slots.len()).collect();
    let sizes: Vec<usize> = slots.iter().map(|s| s.lock().map_or(0, |f| f.size())).collect();
    order.sort_by_key(|&k| (std::cmp::Reverse(sizes[k]), k));
    let next = AtomicUsize::new(0);
    let (mask, keep_times) = (util::pointer_mask(), timing::active());
    let context = crate::alias::context();
    let run = || {
        let mut done = vec![];
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(&k) = order.get(at) else { break };
            let mut f = slots[k].lock().unwrap_or_else(|e| e.into_inner());
            done.push((k, work(&mut f)));
        }
        done
    };
    let mut all: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads = jobs.min(slots.len()).max(1);
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("ryvex-opt".into())
                    .stack_size(STACK)
                    .spawn_scoped(scope, || {
                        timing::in_thread(keep_times, || {
                            crate::alias::with_context(context.clone(), || util::with_pointer_mask(mask, run))
                        })
                    })
                    .ok()
            })
            .collect();
        // This thread works too; a thread that could not start leaves its
        // share to the others.
        let mut all = run();
        for h in helpers {
            match h.join() {
                Ok((done, times)) => {
                    all.extend(done);
                    timing::add(times);
                }
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        all
    });
    drop(slots);
    all.sort_unstable_by_key(|e| e.0);
    all.into_iter().map(|e| e.1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_come_in_the_order_of_the_functions() {
        let mut fs: Vec<Function> = (0..40)
            .map(|i| {
                let mut f = Function::new(format!("f{i}"), vec![], None);
                for _ in 0..(i * 7) % 13 {
                    let b = f.add_block();
                    f.block_mut(b).term = ryvex_ir::Term::Trap;
                }
                f
            })
            .collect();
        let chosen: Vec<usize> = (0..40).filter(|i| i % 3 != 1).collect();
        for jobs in [1, 2, 3, 8, 64] {
            let names = map(&mut fs, &chosen, jobs, |f| {
                f.name.push('!');
                f.name.clone()
            });
            let expected: Vec<String> = chosen.iter().map(|&i| fs[i].name.clone()).collect();
            assert_eq!(names, expected, "{jobs} threads");
        }
        // Each chosen function was changed once per run, the others never.
        assert!(fs.iter().enumerate().all(|(i, f)| f.name.ends_with('!') == (i % 3 != 1)));
        assert_eq!(fs[0].name, "f0!!!!!");
    }
}
