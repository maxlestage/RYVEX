//! What a build optimizes for, as the command line of clang says it
//! (`-O0`, `-O2`, `-O3`, `-Os`, `-Oz`...): the objects of ARMv7 record it
//! in their build attributes (`Tag_ABI_optimization_goals` of
//! `.ARM.attributes`), with the value clang writes for the same option,
//! for the linkers and the tools that read them.
//!
//! RYVEX's own levels are fewer (`-O3` is its `-O2`, `-Os` and `-Oz` its
//! `-O2` for code that is small, [`ryvex_ir::DataLayout::small`]):
//! the goal is that of the option, not of the level, so that an object
//! says what clang's would. clang writes it on Linux (`arm-linux-gnueabihf`)
//! and not for Android (`armv7a-linux-androideabi`, no EABI of GNU), and
//! the backend of ARMv7 does the same.
//!
//! Whether one is set is per thread ([`with`], [`scoped`]), as the
//! instruction set of ARMv7 ([`crate::thumb`]) is: none by default, when
//! no attribute is written. It is not part of the keys of the code kept
//! between builds ([`crate::reuse`]): the code does not depend on it, only
//! the attributes of the object, and the space between the functions of
//! i686, which are written with each object.

use std::cell::Cell;

/// A goal of `Tag_ABI_optimization_goals`, by its value there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Goal {
    /// `-O1`, `-O2`, `-Og`, `-O`.
    Speed = 1,
    /// `-O3` and above, `-Ofast`.
    AggressiveSpeed = 2,
    /// `-Os`.
    Size = 3,
    /// `-Oz`.
    AggressiveSize = 4,
    /// `-O0`, and no `-O` option.
    BestDebugging = 6,
}

impl Goal {
    /// The goal of an option `-O...` of clang's command line (`level` is
    /// what follows `-O`), as clang 21 records it; `None` for an option
    /// that is not one.
    pub fn of_option(level: &str) -> Option<Goal> {
        Some(match level {
            "0" => Goal::BestDebugging,
            "" | "1" | "2" | "g" => Goal::Speed,
            "s" => Goal::Size,
            "z" => Goal::AggressiveSize,
            "fast" => Goal::AggressiveSpeed,
            n if n.parse::<u32>().is_ok() => Goal::AggressiveSpeed,
            _ => return None,
        })
    }

    /// The goal of a build at RYVEX's level `level` (0, 1, 2): best
    /// debugging at 0, speed above.
    pub fn of_level(level: u8) -> Goal {
        if level == 0 { Goal::BestDebugging } else { Goal::Speed }
    }
}

thread_local! {
    static CURRENT: Cell<Option<Goal>> = const { Cell::new(None) };
}

/// The goal of the build on this thread: none unless [`with`] says one.
pub fn current() -> Option<Goal> {
    CURRENT.with(Cell::get)
}

/// Runs `body` with the goal `goal` for the objects made on this thread.
pub fn with<R>(goal: Option<Goal>, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(goal);
    body()
}

/// `goal` for the objects made on this thread until the value returned is
/// dropped, when the goal of before comes back.
#[must_use]
pub fn scoped(goal: Option<Goal>) -> Scope {
    Scope(CURRENT.with(|c| c.replace(goal)))
}

/// What [`scoped`] gives: the goal to restore.
pub struct Scope(Option<Goal>);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_of_clang() {
        let goals: Vec<Option<Goal>> =
            ["0", "", "1", "2", "g", "3", "4", "fast", "s", "z", "x"].iter().map(|o| Goal::of_option(o)).collect();
        use Goal::*;
        let want = [BestDebugging, Speed, Speed, Speed, Speed, AggressiveSpeed, AggressiveSpeed, AggressiveSpeed];
        assert_eq!(goals[..8], want.map(Some));
        assert_eq!(goals[8..], [Some(Size), Some(AggressiveSize), None]);
        assert_eq!((Goal::of_level(0) as u8, Goal::of_level(2) as u8), (6, 1));
    }

    #[test]
    fn it_is_per_thread_and_none_by_default() {
        assert_eq!(current(), None);
        with(Some(Goal::Size), || {
            assert_eq!(current(), Some(Goal::Size));
            std::thread::spawn(|| assert_eq!(current(), None)).join().unwrap();
        });
        assert_eq!(current(), None);
    }
}
