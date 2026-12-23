//! The stack the front-end works on.
//!
//! The parser, the lowering and the release of the trees go down them, as
//! deep as the program is nested ([`crate::parse::MAX_NESTING`]) and as its
//! chains of operators are long ([`crate::parse::MAX_HEIGHT`]): deeper than
//! the few megabytes of the stack of a thread allow. They run on a thread of
//! their own, whose stack has room for both limits.

use std::cell::Cell;

/// What the stack is made of: address space, of which the system gives the
/// pages that are touched only.
const SIZES: [usize; 2] = [if cfg!(target_pointer_width = "64") { 1 << 30 } else { 128 << 20 }, 64 << 20];

/// A value handed from a thread that waits to the thread it waits for, or
/// back.
struct Handed<T>(T);

// SAFETY: the values given are of the front-end only, some with `Rc` in them
// (the texts of the tokens). `on_large_stack` alone makes a `Handed`, and one
// of its two threads runs at a time: the first does nothing from the start
// of the second to its end, so that no count is written by both at once, and
// the start and the end order what each has written. Nothing in these values
// belongs to a thread (no guard of a lock, no thread-local).
unsafe impl<T> Send for Handed<T> {}

/// Runs `work` on a large stack, with the settings of the target of this
/// thread that the front-end reads; on this one where no thread starts.
pub(crate) fn on_large_stack<T>(work: impl FnOnce() -> T) -> T {
    let (features, profile) = (ryvex_codegen::cpu::current(), ryvex_codegen::arm::current());
    let run = move |work: Handed<_>| {
        let Handed(work) = work;
        Handed(ryvex_codegen::cpu::with(features, || ryvex_codegen::arm::with(profile, take(work))))
    };
    let work = Cell::new(Some(work));
    std::thread::scope(|scope| {
        for size in SIZES {
            let thread = std::thread::Builder::new().name("ryvex-c".into()).stack_size(size);
            let work = Handed(&work);
            if let Ok(thread) = thread.spawn_scoped(scope, move || run(work)) {
                return thread.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)).0;
            }
        }
        run(Handed(&work)).0
    })
}

/// The work, which is run once.
fn take<F>(work: &Cell<Option<F>>) -> F {
    work.take().expect("run once")
}
