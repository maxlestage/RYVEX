//! What a loop computes, read after it: each program gives the same exit
//! code in the interpreter and built for every target, at `-O0` and at
//! `-O2`. The backends compute some values where they are read (a
//! comparison at its branch, an address in its access, a truncation in the
//! register of its operand): after the loop, these read what the last turn
//! left, not what the next would have had. With them, a counter extended
//! with zeros whose step does not fit a signed number, two equal constants
//! of which the first is not kept, and two shapes of loops whose counters
//! become 64 bits.
//!
//! The executables of other processors run under qemu, when it is
//! installed.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The targets, with the qemu that runs each, whether its pointers have
/// 64 bits and whether its least significant byte comes first.
const TARGETS: [(&str, &str, bool, bool); 11] = [
    ("x86_64", "qemu-x86_64", true, true),
    ("aarch64", "qemu-aarch64", true, true),
    ("riscv64", "qemu-riscv64", true, true),
    ("loongarch64", "qemu-loongarch64", true, true),
    ("ppc64le", "qemu-ppc64le", true, true),
    ("mips64el", "qemu-mips64el", true, true),
    ("s390x", "qemu-s390x", true, false),
    ("sparc64", "qemu-sparc64", true, false),
    ("i686", "qemu-i386", false, true),
    ("armv7", "qemu-arm", false, true),
    ("riscv32", "qemu-riscv32", false, true),
];

/// What a program asks of a target.
#[derive(Clone, Copy, PartialEq)]
enum Needs {
    Nothing,
    /// Its data is written least significant byte first.
    Little,
    /// And it computes addresses in 64 bits.
    LittleAnd64,
}

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("after-loops-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `ryvex ir ARGS` in `dir`: its exit code and what it wrote of errors.
fn ryvex(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("ir").args(args).current_dir(dir).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The exit code of an executable of `target`, or `None` when nothing runs
/// it here.
fn execute(exe: &Path, target: &str, qemu: &str) -> Option<i32> {
    let host = std::env::consts::ARCH == target || (target == "i686" && std::env::consts::ARCH == "x86_64");
    if host {
        return Some(Command::new(exe).output().unwrap().status.code().expect("the program ends"));
    }
    if !Command::new(qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
        return None;
    }
    Some(Command::new(qemu).arg(exe).output().unwrap().status.code().expect("the program ends"))
}

/// `text` gives `want` in the interpreter and built for every target it
/// can be built for, at each level.
fn check(name: &str, text: &str, want: i32, needs: Needs) {
    let dir = TempDir::new(name);
    let file = format!("{name}.ry-ir");
    std::fs::write(dir.0.join(&file), text).unwrap();
    for level in ["-O0", "-O2"] {
        let (got, err) = ryvex(&dir.0, &["run", &file, level]);
        assert_eq!(got, Some(want), "ir run {file} {level}: {err}");
    }
    let mut ran = 0;
    for (target, qemu, bits64, little) in TARGETS {
        if (needs != Needs::Nothing && !little) || (needs == Needs::LittleAnd64 && !bits64) {
            continue;
        }
        for level in ["-O0", "-O1", "-O2"] {
            let exe = format!("{name}-{target}{level}");
            let (built, err) = ryvex(&dir.0, &["build", &file, "--target", target, level, "-o", &exe]);
            assert_eq!(built, Some(0), "ir build {file} --target {target} {level}: {err}");
            if let Some(got) = execute(&dir.0.join(&exe), target, qemu) {
                assert_eq!(got, want, "{file} built for {target} at {level}");
                ran += 1;
            }
        }
    }
    assert!(ran > 0, "no executable ran");
}

#[test]
fn a_comparison_of_the_loop_read_by_a_branch_after_it() {
    check("compare", include_str!("after_loops/compare.ry-ir"), 10, Needs::Nothing);
}

#[test]
fn comparisons_of_the_loop_under_an_and_read_after_it() {
    check("chain", include_str!("after_loops/chain.ry-ir"), 10, Needs::LittleAnd64);
}

#[test]
fn a_bit_of_a_truncated_counter_tested_after_the_loop() {
    check("bit", include_str!("after_loops/bit.ry-ir"), 77, Needs::LittleAnd64);
}

#[test]
fn a_truncated_counter_read_after_the_loop() {
    check("truncation", include_str!("after_loops/truncation.ry-ir"), 4, Needs::Nothing);
}

#[test]
fn an_address_of_the_loop_read_by_a_load_after_it() {
    check("address", include_str!("after_loops/address.ry-ir"), 6, Needs::Little);
}

#[test]
fn what_the_last_turn_computed_read_two_blocks_after_it() {
    check("values", include_str!("after_loops/values.ry-ir"), 81, Needs::Nothing);
}

#[test]
fn a_step_that_only_fits_an_unsigned_number() {
    check("step", include_str!("after_loops/step.ry-ir"), 148, Needs::Nothing);
}

#[test]
fn the_second_of_two_equal_constants_is_computed() {
    check("twin", include_str!("after_loops/twin.ry-ir"), 1, Needs::Nothing);
    check("twin_phi", include_str!("after_loops/twin_phi.ry-ir"), 1, Needs::Nothing);
}

#[test]
fn counters_of_two_signs_one_loop_in_the_other() {
    check("plans", include_str!("after_loops/plans.ry-ir"), 94, Needs::Nothing);
}

/// The optimizer leaves a valid function of a loop entered from a call
/// that may unwind.
#[test]
fn a_loop_after_a_call_that_may_unwind_stays_valid() {
    let dir = TempDir::new("invoke");
    std::fs::write(dir.0.join("invoke.ry-ir"), include_str!("after_loops/invoke.ry-ir")).unwrap();
    for target in ["x86_64", "aarch64", "riscv64"] {
        let (status, err) = ryvex(&dir.0, &["opt", "invoke.ry-ir", "-O2", "--target", target]);
        assert_eq!(status, Some(0), "ir opt invoke.ry-ir -O2 --target {target}: {err}");
    }
}
