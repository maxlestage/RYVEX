//! C for Android, with the NDK that `ANDROID_NDK_ROOT` names (else
//! `ANDROID_NDK_HOME` or `ANDROID_NDK`): AArch64 and x86-64 at API level 21,
//! the oldest the NDK has, and RISC-V 64 at the oldest level it has for it.
//! The programs are linked statically with bionic (`libc.a`, the start
//! files of the NDK, `libclang_rt.builtins`) by the clang of the NDK, and
//! run under qemu (AArch64, RISC-V 64) or natively (x86-64 on an x86-64
//! Linux host): a static executable of bionic runs on Linux.
//!
//! - the programs of `tests/c`, `tests/real` and `crates/ryvex-llvm/tests/c`,
//!   compiled by ryvex-c at -O0 and -O2 with the headers of bionic, print
//!   what they print compiled by the clang of the NDK (-O0), with the same
//!   status (three at the later API level whose functions they use);
//! - the calling convention between ryvex-c and the clang of the NDK: the
//!   two sides of `abi/abi.c`, `abi/registers.c`, `abi/variable.c`,
//!   `abi/many_variable.c`, `abi/int128.c`, `abi/bitint.c`,
//!   `abi/vectors.c`, `abi/packed.c`,
//!   `abi/long_double.c` and `abi/long_double_records.c`, each side by
//!   each compiler, ryvex-c at -O0 and -O2, with the binary128 `long double`
//!   of Android: in vector registers on AArch64 and in those of SSE on
//!   x86-64, not the x87 type of Linux. `abi/aligned_records.c` on AArch64
//!   only, and `abi/long_double_records.c` not on RISC-V 64, where RYVEX
//!   refuses some of its structures by value, as on Linux;
//! - thread-local variables, emulated below API level 29 as clang does
//!   there (`__emutls_get_address`): the two sides of
//!   `android/thread_local.c`, each by each compiler, with threads, at API
//!   level 21 on AArch64, x86-64, ARMv7 and i686; from API level 29 on (35
//!   on RISC-V 64, the oldest the NDK has for it), those of ELF: the same,
//!   and the objects of either compiler, for an executable (-fPIE) and for
//!   a shared library (-fPIC), have the same relocations of thread-local
//!   variables (local-exec and initial-exec; TLSDESC on AArch64 and RISC-V
//!   64, `__tls_get_addr` on x86-64 and ARMv7, `___tls_get_addr` on i686),
//!   those for a shared library linked into a static executable that runs
//!   as clang's (the linker relaxes them, or resolves them in the static
//!   executable on ARMv7) and into a shared library with the same dynamic
//!   relocations as clang's; the segment of the thread-local variables
//!   (`PT_TLS`) is aligned as clang's (64 bytes on AArch64, as bionic wants
//!   there);
//! - the stack realigned on i686 (`-mstackrealign`): `abi/stack_realign.c`,
//!   whose caller by the clang of the NDK leaves the stack aligned to 4
//!   only, runs with it and crashes without it, and the programs above,
//!   compiled with it, print what they print by clang;
//! - the instruction set of ARMv7: A32 when none is asked, as the clang of
//!   the NDK writes it for `armv7a-linux-androideabiNN` (the build systems
//!   of the NDK pass `-mthumb` themselves), Thumb-2 with `-mthumb`, with the
//!   build attributes of clang's; and the calls between the two sets
//!   (`android/interworking.c`: `blx`, the veneers of ld.lld, pointers to
//!   functions with bit 0, `qsort` of bionic), ryvex-c's code in one and
//!   clang's in the other, each way, run under qemu-arm;
//! - `_FORTIFY_SOURCE=2` with the headers of bionic (their overloads of
//!   clang, `pass_object_size`, `enable_if`, `diagnose_if`), at the oldest
//!   API level from 30 on the NDK has, on every architecture: `fortify/checks.c`, by
//!   ryvex-c at -O0 and -O2, prints what it prints by the clang of the NDK
//!   at the same level; `fortify/overflow.c` stops with bionic's message
//!   (`FORTIFY: strcpy: prevented ...`) where clang's stops: past an array
//!   of the frame at both levels, past memory of `malloc` at -O2, whose
//!   size is known once optimized; and the calls the headers refuse (a
//!   size larger than the object, `open` with `O_CREAT` and no mode...)
//!   are refused with clang's message, those they accept compile.
//!
//! The tests are skipped, with a message, when no NDK is named (none of
//! the three variables is set). When one is named but cannot be used (no
//! toolchain, no clang, no API level for the target, no qemu), they are
//! skipped too, but fail when `CI` is set: a test that passes there has
//! run.

use ryvex_c::{Arch, Level, Options, StackProtector, Target};
use ryvex_codegen::android::Ndk;
use ryvex_codegen::{Backend, elf, pic};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ryvex-c-android-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An Android target, the NDK that has it, and what runs its programs.
struct Android {
    target: Target,
    ndk: Ndk,
    /// None: this host runs them.
    qemu: Option<&'static str>,
    /// What the clang of the NDK is told for the code (`-mthumb`).
    flags: &'static [&'static str],
    /// The architecture of the triple of an older version of 32-bit ARM
    /// (`arm`, `armv5te`, `armv6`: [`ryvex_codegen::arm`]), which clang
    /// is told and RYVEX writes code for; None for `armv7a`.
    older: Option<&'static str>,
}

/// What a program printed and its status.
type Outcome = (String, i32);

/// Whether the tests run in continuous integration: `CI` is set (GitHub
/// Actions sets it to `true`), to anything but nothing, `0` or `false`.
fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

/// Whether the environment names an NDK: `ANDROID_NDK_ROOT`,
/// `ANDROID_NDK_HOME` or `ANDROID_NDK`, set to something.
fn ndk_named() -> bool {
    ["ANDROID_NDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|d| !d.is_empty()))
}

/// A test that cannot run, for `why`: without an NDK named, it says so and
/// passes, skipped. With one named, it fails in CI, where what the tests
/// need is installed: a test that passes there has run.
fn cannot_run(why: impl std::fmt::Display) {
    assert!(!(in_ci() && ndk_named()), "an NDK is named but cannot be used, and CI is set: {why}");
    eprintln!("{why}: skipped");
}

impl Android {
    /// The target at the oldest API level the NDK has for it.
    fn find(arch: Arch) -> Option<Android> {
        Android::find_at(arch, 0)
    }

    /// The target at the oldest API level, `least` or later, the NDK has
    /// for it; None, with a message ([`cannot_run`]), when the NDK, that
    /// level or the emulator is missing.
    fn find_at(arch: Arch, least: u16) -> Option<Android> {
        let ndk = match Ndk::find(Target::android(arch, 0)) {
            Ok(ndk) => ndk,
            Err(why) => {
                cannot_run(why);
                return None;
            }
        };
        let Some(api) = ndk.api_levels().into_iter().find(|&api| api >= least) else {
            cannot_run(format!("no API level from {least} on for {} in {}", arch.name(), ndk.arch_lib_dir().display()));
            return None;
        };
        let target = Target::android(arch, api);
        let ndk = Ndk { target, ..ndk };
        let native =
            matches!(arch, Arch::X86_64 | Arch::I686) && cfg!(all(target_arch = "x86_64", target_os = "linux"));
        let qemu = match arch {
            _ if native => None,
            Arch::Aarch64 => Some("qemu-aarch64"),
            Arch::Riscv64 => Some("qemu-riscv64"),
            Arch::Armv7 => Some("qemu-arm"),
            Arch::I686 => Some("qemu-i386"),
            _ => Some("qemu-x86_64"),
        };
        if let Some(q) = qemu
            && !Command::new(q).arg("--version").output().is_ok_and(|o| o.status.success())
        {
            cannot_run(format!("no {q}"));
            return None;
        }
        if !ndk.clang().is_file() {
            cannot_run(format!("no {}", ndk.clang().display()));
            return None;
        }
        Some(Android { target, ndk, qemu, flags: &[], older: None })
    }

    /// ARM at the oldest API level, in an older version (`arch` the name
    /// of its triple: `arm`, `armv5te`, `armv6`). The NDK has bionic for
    /// ARMv7 only: its programs run on the processor qemu emulates by
    /// default.
    fn older(arch: &'static str) -> Option<Android> {
        Some(Android { older: Some(arch), ..Android::find(Arch::Armv7)? })
    }

    /// The triple clang is told: that of the target, or of the older
    /// version of ARM (`arm-linux-androideabi21`).
    fn name(&self) -> String {
        match self.older {
            Some(arch) => format!("{arch}-linux-androideabi{}", self.target.android_api().unwrap_or(0)),
            None => self.target.name(),
        }
    }

    /// The profile of ARM RYVEX writes code for.
    fn profile(&self) -> ryvex_codegen::arm::Profile {
        match self.older {
            Some(arch) => ryvex_codegen::arm::Profile::of_triple(arch, false).expect("ARM").expect("a version"),
            None => ryvex_codegen::arm::current(),
        }
    }

    /// The clang of the NDK for the target.
    fn clang(&self) -> Command {
        let mut c = Command::new(self.ndk.clang());
        c.arg(format!("--target={}", self.name()));
        c.args(self.flags);
        c
    }

    /// A C file by ryvex-c, as an ELF object of position-independent code,
    /// as `ryvex cc` makes it for Android.
    fn by_ryvex(&self, path: &Path, level: Level, defines: &[&str]) -> Result<Vec<u8>, String> {
        self.by_ryvex_for(path, level, defines, pic::Model::Pie)
    }

    /// [`Android::by_ryvex`], for an executable (`Pie`) or a shared library
    /// (`Pic`).
    fn by_ryvex_for(&self, path: &Path, level: Level, defines: &[&str], model: pic::Model) -> Result<Vec<u8>, String> {
        self.by_ryvex_with(path, level, defines, model, StackProtector::Off)
    }

    /// [`Android::by_ryvex_for`], with a stack protector.
    fn by_ryvex_with(
        &self,
        path: &Path,
        level: Level,
        defines: &[&str],
        model: pic::Model,
        stack_protector: StackProtector,
    ) -> Result<Vec<u8>, String> {
        let mut options = Options::for_target(self.target, level);
        options.stack_protector = stack_protector;
        for d in defines {
            options.define(d);
        }
        let _arm = ryvex_codegen::arm::scoped(self.profile());
        let c = ryvex_c::compile_unit(path, &options).map_err(|e| format!("{}: ryvex-c:\n{e}", path.display()))?;
        let position = pic::Position::new(model, []);
        pic::with(position, || {
            let object = match self.target.arch {
                Arch::X86_64 => ryvex_x64::X64.compile(&c.module),
                Arch::Aarch64 => ryvex_a64::A64.compile(&c.module),
                // `armeabi-v7a`: the floats of the calls in the integer
                // registers.
                Arch::Armv7 => ryvex_armv7::Armv7Softfp.compile(&c.module),
                Arch::I686 => ryvex_x86::I686.compile(&c.module),
                _ => ryvex_rv64::Rv64.compile(&c.module),
            }
            .map_err(|e| format!("{}: backend: {e}", path.display()))?;
            elf::write_object(&object).map_err(|e| e.to_string())
        })
    }

    /// A C file by the clang of the NDK, as an object.
    fn by_clang(&self, path: &Path, defines: &[&str], dir: &TempDir) -> Vec<u8> {
        self.by_clang_with(path, defines, &[], dir)
    }

    /// [`Android::by_clang`], with more options.
    fn by_clang_with(&self, path: &Path, defines: &[&str], flags: &[&str], dir: &TempDir) -> Vec<u8> {
        let o = dir.path("clang.o");
        let out = self
            .clang()
            .args(["-std=gnu17", "-O1", "-fno-stack-protector", "-w", "-c"])
            .args(flags)
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(path)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}: clang: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&o).unwrap()
    }

    /// Links files (objects or C) statically with bionic, the clang of the
    /// NDK driving the link.
    fn link(&self, inputs: &[PathBuf], exe: &Path) -> Result<(), String> {
        let out = self
            .clang()
            .args(["-std=gnu17", "-O0", "-w", "-static"])
            .args(inputs)
            .args(["-lm", "-o"])
            .arg(exe)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("{}: link: {}", self.name(), String::from_utf8_lossy(&out.stderr)))
        }
    }

    /// Links objects and runs the program.
    fn run_objects(&self, objects: &[&[u8]], dir: &TempDir, name: &str) -> Result<Outcome, String> {
        let mut inputs = vec![];
        for (i, o) in objects.iter().enumerate() {
            let p = dir.path(&format!("{name}.{i}.o"));
            std::fs::write(&p, o).unwrap();
            inputs.push(p);
        }
        let exe = dir.path(name);
        self.link(&inputs, &exe)?;
        self.run(&exe)
    }

    /// Links objects and runs the program: what it prints, whether it
    /// succeeds, and what it writes to its error output.
    fn run_objects_whole(&self, objects: &[&[u8]], dir: &TempDir, name: &str) -> (String, bool, String) {
        let mut inputs = vec![];
        for (i, o) in objects.iter().enumerate() {
            let p = dir.path(&format!("{name}.{i}.o"));
            std::fs::write(&p, o).unwrap();
            inputs.push(p);
        }
        let exe = dir.path(name);
        self.link(&inputs, &exe).unwrap();
        let out = match self.qemu {
            Some(q) => Command::new(q).arg(&exe).output(),
            None => Command::new(&exe).output(),
        }
        .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (text(&out.stdout), out.status.success(), text(&out.stderr))
    }

    fn run(&self, exe: &Path) -> Result<Outcome, String> {
        let out = match self.qemu {
            Some(q) => Command::new(q).arg(exe).output(),
            None => Command::new(exe).output(),
        }
        .map_err(|e| format!("{}: {e}", exe.display()))?;
        Ok((String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1)))
    }
}

/// The lines that differ, for a message a reader can use.
fn difference(got: &str, wanted: &str) -> String {
    let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), wanted.lines().collect());
    let mut text = format!("{} lines for {}\n", g.len(), w.len());
    let differing = (0..g.len().max(w.len())).filter(|&i| g.get(i) != w.get(i));
    for i in differing.take(12) {
        text.push_str(&format!("  got {:?}, wanted {:?}\n", g.get(i).unwrap_or(&""), w.get(i).unwrap_or(&"")));
    }
    text
}

/// The programs: those of `tests/c` and `tests/real`, and those of
/// `crates/ryvex-llvm/tests/c`. `RYVEX_C_ONLY=name` keeps those whose file
/// name contains `name`.
fn programs() -> Vec<PathBuf> {
    let only = std::env::var("RYVEX_C_ONLY").unwrap_or_default();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = vec![];
    for dir in [root.join("tests/c"), root.join("tests/real"), root.join("../ryvex-llvm/tests/c")] {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut v: Vec<PathBuf> = entries
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "c"))
            .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
            .collect();
        v.sort();
        out.extend(v);
    }
    out
}

/// The programs that use what bionic declares from a later API level than
/// 21 on: `stdout` a variable that can be assigned (23; a macro before),
/// `open_memstream` (23), `glob` (28). They are compiled for that level.
const LATER: &[(&str, u16)] = &[("externs", 23), ("json", 23), ("gnu_attributes", 28)];

/// The programs left out on ARMv7 and i686, whose `long` has 32 bits, and
/// why: what they print there is undefined, or clang refuses them.
const NOT_FOR_ILP32: &[(&str, &str)] = &[
    ("floats.c", "converts to long a number that does not fit in its 32 bits: any result is right"),
    ("int_arith.c", "shifts a long by more than its 32 bits: any result is right"),
    ("sieve.c", "shifts an unsigned long by up to 63 bits: any result is right"),
    ("int128_arith.c", "uses __int128, which clang does not have on these targets"),
    ("int128.c", "uses __int128, which clang does not have on these targets"),
];

/// A program by the clang of the NDK, then by ryvex-c at -O0 and -O2: the
/// same output and status.
fn check_program(a: &Android, path: &Path, dir: &TempDir) -> Result<(), String> {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let later = LATER.iter().find(|(name, _)| *name == stem).map(|&(_, api)| api);
    if let Some(api) = later.filter(|&api| a.target.android_api().is_some_and(|at| at < api)) {
        let target = Target::android(a.target.arch, api);
        let at_level =
            Android { target, ndk: Ndk { target, ..a.ndk.clone() }, qemu: a.qemu, flags: a.flags, older: a.older };
        return check_program(&at_level, path, dir);
    }
    // Setting an element of a vector of 128 booleans in memory, the clang of
    // the NDK for RISC-V loses the others when it uses the vector
    // instructions, and only then: what it gives without them is right.
    if stem == "bits128" && a.target.arch == Arch::Riscv64 && a.flags.is_empty() {
        let flags: &[&str] = &["-march=rv64gc"];
        let scalar = Android { target: a.target, ndk: a.ndk.clone(), qemu: a.qemu, flags, older: a.older };
        return check_program(&scalar, path, dir);
    }
    let parent = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    let name = format!("{parent}-{stem}");
    let reference = dir.path(&format!("{name}.ref"));
    a.link(&[path.to_path_buf()], &reference)?;
    let wanted = a.run(&reference)?;
    for level in [Level::O0, Level::O2] {
        let object = a.by_ryvex(path, level, &[])?;
        let got = a.run_objects(&[&object], dir, &format!("{name}.{level:?}"))?;
        if got != wanted {
            return Err(format!("at {level:?}: status {} for {}\n{}", got.1, wanted.1, difference(&got.0, &wanted.0)));
        }
    }
    Ok(())
}

fn c_programs(arch: Arch) {
    c_programs_with(arch, false, false);
}

/// [`c_programs`], the stack realigned by every function of ryvex-c when
/// `realign` says so (`-mstackrealign`, [`ryvex_codegen::realign`]), its
/// code and clang's in Thumb-2 when `thumb` says so (`-mthumb`,
/// [`ryvex_codegen::thumb`]).
fn c_programs_with(arch: Arch, realign: bool, thumb: bool) {
    let Some(a) = Android::find(arch) else { return };
    c_programs_of(a, realign, thumb);
}

/// [`c_programs_with`] for a target found.
fn c_programs_of(mut a: Android, realign: bool, thumb: bool) {
    let arch = a.target.arch;
    if thumb {
        a.flags = &["-mthumb"];
    }
    let how = match (realign, thumb) {
        (true, _) => "-stackrealign",
        (_, true) => "-thumb",
        _ => "",
    };
    let dir = TempDir::new(&format!("programs-{}{how}", a.older.unwrap_or(arch.name())));
    let ilp32 = matches!(arch, Arch::Armv7 | Arch::I686);
    let mut programs = programs();
    programs.retain(|p| !ilp32 || !NOT_FOR_ILP32.iter().any(|(name, _)| p.file_name().is_some_and(|f| f == *name)));
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).min(4);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = programs.get(i) else { break };
                    let check = || ryvex_codegen::thumb::with(thumb, || check_program(&a, p, &dir));
                    let checked = ryvex_codegen::realign::with(realign, check);
                    if let Err(e) = checked {
                        eprintln!("{}: {}: FAILED\n{e}", a.name(), p.display());
                        failed.lock().unwrap().push(p.file_name().unwrap().to_string_lossy().into_owned());
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "{}: {} of {} programs failed: {failed:?}", a.name(), failed.len(), programs.len());
    eprintln!(
        "{}: {} programs by ryvex-c at -O0 and -O2{} print what they print by the clang of the NDK{}",
        a.name(),
        programs.len(),
        if realign { " with the stack realigned" } else { "" },
        if thumb { " (both in Thumb-2)" } else { "" }
    );
}

#[test]
fn c_programs_for_aarch64_android() {
    c_programs(Arch::Aarch64);
}

#[test]
fn c_programs_for_x86_64_android() {
    c_programs(Arch::X86_64);
}

#[test]
fn c_programs_for_riscv64_android() {
    c_programs(Arch::Riscv64);
}

#[test]
fn c_programs_for_armv7_android() {
    c_programs(Arch::Armv7);
}

/// The programs in Thumb-2, ryvex-c's and clang's (`-mthumb`), linked
/// statically with bionic, whose code is in Thumb-2 too.
#[test]
fn c_programs_for_armv7_android_in_thumb() {
    c_programs_with(Arch::Armv7, false, true);
}

/// The programs for the older versions of ARM (`arm-linux-androideabi21`,
/// ARMv4T without VFP, whose floats the functions of the run-time ABI of
/// compiler-rt compute, and `armv6-linux-androideabi21`, ARMv6 with VFPv2),
/// by ryvex-c and by the clang of the NDK for the same triple, linked with
/// bionic, which the NDK has for ARMv7.
#[test]
fn c_programs_for_older_arm_android() {
    for arch in ["arm", "armv6"] {
        let Some(a) = Android::older(arch) else { return };
        c_programs_of(a, false, false);
    }
}

#[test]
fn c_programs_for_i686_android() {
    c_programs(Arch::I686);
}

/// `-mstackrealign` on i686 Android, whose callbacks may come with the
/// stack aligned to 4 bytes only: `abi/stack_realign.c`, whose caller by
/// the clang of the NDK calls a function of ryvex-c with such a stack,
/// which calls a function of clang that keeps a vector in its frame with
/// `movaps`. Realigned, at -O0 and -O2, the program prints what it should;
/// not realigned, it stops at the first call with the stack shifted. Then
/// every program with the stack realigned.
#[test]
fn the_stack_realigned_on_i686_android() {
    let Some(a) = Android::find(Arch::I686) else { return };
    let dir = TempDir::new("stack-realign-i686");
    let path = abi_source("stack_realign.c");
    let caller = a.by_clang(&path, &["SIDE_A"], &dir);
    let mut wanted = String::new();
    let mut sum = 0;
    for shift in [0, 4, 8, 12] {
        let x = 10 + shift;
        let r = 2 * x + (x..=x + x % 7).sum::<i32>() + shift;
        wanted += &format!("sse_user({x}): vector at 0 modulo 16\nshift {shift}: {r}\n");
        sum += r;
    }
    wanted += &format!("sum {sum}\n");
    for level in [Level::O0, Level::O2] {
        let realigned = ryvex_codegen::realign::with(true, || a.by_ryvex(&path, level, &[])).unwrap();
        let got = a.run_objects(&[&caller, &realigned], &dir, &format!("realigned-{level:?}")).unwrap();
        assert!(got == (wanted.clone(), 0), "{} realigned at {level:?}: {got:?}", a.name());
        let plain = a.by_ryvex(&path, level, &[]).unwrap();
        let got = a.run_objects(&[&caller, &plain], &dir, &format!("plain-{level:?}")).unwrap();
        assert!(got.1 != 0 && !got.0.contains("shift 4"), "{} not realigned at {level:?}: {got:?}", a.name());
    }
    eprintln!("{}: a stack aligned to 4 realigned at -O0 and -O2, a fault without", a.name());
    c_programs_with(Arch::I686, true, false);
}

/// The two sides of a file, each by either compiler, with
/// `abi/bare_support.c` (its `main`) by ryvex-c: the four combinations print
/// the same, with the same status. The number of lines.
fn both_ways(a: &Android, path: &Path, support: Option<&Path>, least: usize) -> usize {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let dir = TempDir::new(&format!("{}-{stem}", a.target.arch.name()));
    let sides: [&[&str]; 2] = [&["SIDE_A"], &[]];
    let by_clang: Vec<Vec<u8>> = sides.iter().map(|d| a.by_clang(path, d, &dir)).collect();
    let support = |level| {
        support.map(|s| a.by_ryvex(s, level, &[]).unwrap_or_else(|e| panic!("{}: {e}", a.name()))).unwrap_or_default()
    };
    let run = |name: &str, objects: [&[u8]; 3]| {
        let objects: Vec<&[u8]> = objects.into_iter().filter(|o| !o.is_empty()).collect();
        a.run_objects(&objects, &dir, name).unwrap_or_else(|e| panic!("{e}"))
    };
    let (wanted, status) = run(&format!("{stem}-cc"), [&support(Level::O0), &by_clang[0], &by_clang[1]]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{} {stem}: {lines} lines:\n{wanted}", a.name());
    for level in [Level::O0, Level::O2] {
        let by_ryvex: Vec<Vec<u8>> = sides
            .iter()
            .map(|d| a.by_ryvex(path, level, d).unwrap_or_else(|e| panic!("{} {stem}: {e}", a.name())))
            .collect();
        for (ra, rb) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
            let who = |ryvex: bool| if ryvex { "ryvex-c" } else { "clang" };
            let name = format!("{stem}-{level:?}-{}{}", if ra { 'r' } else { 'c' }, if rb { 'r' } else { 'c' });
            let (got, code) = run(&name, [&support(level), pick(ra, 0), pick(rb, 1)]);
            assert!(
                got == wanted,
                "{} {stem} at {level:?}: side A by {}, side B by {}: {}",
                a.name(),
                who(ra),
                who(rb),
                difference(&got, &wanted)
            );
            assert_eq!(code, status, "{} {name}", a.name());
        }
    }
    lines
}

fn abi_source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/abi").join(name)
}

fn calling_convention(arch: Arch) {
    let Some(a) = Android::find(arch) else { return };
    calling_convention_of(&a);
}

fn calling_convention_of(a: &Android) {
    let arch = a.target.arch;
    let support = abi_source("bare_support.c");
    let files = [
        ("abi.c", 600),
        ("registers.c", 640),
        ("variable.c", 150),
        ("many_variable.c", 52),
        ("long_double.c", 140),
        ("long_double_records.c", 240),
        ("int128.c", 120),
        ("bitint.c", 120),
        ("vectors.c", 100),
        ("packed.c", 400),
        ("aligned_records.c", 150),
        ("complex.c", 1000),
    ];
    let mut checks = 0;
    for (file, least) in files {
        // RYVEX refuses some of the structures of a `long double` by
        // value of these files on RISC-V 64 and x86-64, as on Linux; those
        // of 16 bytes aligned to 16 are a matter of AArch64.
        // ARMv7 and i686 have no `__int128` (which the files of `long
        // double` use too), a `long double` that is a `double` on Android,
        // and RYVEX refuses vectors in the calls of other modules there.
        let bits32 = matches!(arch, Arch::Armv7 | Arch::I686);
        let skip = match file {
            "long_double_records.c" => arch == Arch::Riscv64 || bits32,
            // `long double` in a structure, which RYVEX refuses there.
            "complex.c" => arch == Arch::Riscv64,
            "aligned_records.c" => arch != Arch::Aarch64,
            "int128.c" | "bitint.c" | "long_double.c" | "vectors.c" => bits32,
            _ => false,
        };
        if skip {
            continue;
        }
        checks += both_ways(a, &abi_source(file), Some(&support), least);
    }
    eprintln!(
        "{}: {checks} checks (long double as binary128), each in both directions at -O0 and -O2, against the clang \
         of the NDK",
        a.name()
    );
}

#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_aarch64_android() {
    calling_convention(Arch::Aarch64);
}

#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_x86_64_android() {
    calling_convention(Arch::X86_64);
}

#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_riscv64_android() {
    calling_convention(Arch::Riscv64);
}

#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_armv7_android() {
    calling_convention(Arch::Armv7);
}

/// The same in Thumb-2: ryvex-c's code and clang's (`-mthumb`), then each
/// in one set and the other in the other.
#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_armv7_android_in_thumb() {
    let Some(mut a) = Android::find(Arch::Armv7) else { return };
    for (ryvex, clang) in [(true, &["-mthumb"]), (true, &["-marm"]), (false, &["-mthumb"])] {
        a.flags = clang;
        ryvex_codegen::thumb::with(ryvex, || calling_convention_of(&a));
        eprintln!("  (ryvex-c in {}, clang {})", if ryvex { "Thumb-2" } else { "A32" }, clang[0]);
    }
}

/// The calling convention with the older versions of ARM: ARMv4T and
/// ARMv5TE without VFP, ARMv6 with VFPv2, each compiler for the same
/// triple.
#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_older_arm_android() {
    for arch in ["arm", "armv5te", "armv6"] {
        let Some(a) = Android::older(arch) else { return };
        calling_convention_of(&a);
    }
}

#[test]
fn ryvex_c_and_the_ndk_call_each_other_on_i686_android() {
    calling_convention(Arch::I686);
}

impl Android {
    /// The value of each symbol of a function of an object or executable,
    /// by `llvm-readelf -sW`: bit 0 set for one of Thumb code.
    fn functions(&self, file: &Path) -> std::collections::BTreeMap<String, u64> {
        let listing = self.readelf(&["-sW"], file);
        listing
            .lines()
            .filter_map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                (w.len() == 8 && w[3] == "FUNC").then(|| (w[7].to_string(), u64::from_str_radix(w[1], 16).unwrap()))
            })
            .collect()
    }

    /// Whether the function `name` of a file is of Thumb code (bit 0 of its
    /// symbol).
    fn is_thumb(&self, file: &Path, name: &str) -> bool {
        let functions = self.functions(file);
        let value = functions.get(name).unwrap_or_else(|| panic!("{}: no function {name}", file.display()));
        value & 1 == 1
    }

    /// The descriptions of `Tag_ARM_ISA_use` and `Tag_THUMB_ISA_use` in the
    /// build attributes of an object (`llvm-readelf -A`).
    fn isa_attributes(&self, file: &Path) -> Vec<String> {
        let listing = self.readelf(&["-A"], file);
        let lines: Vec<&str> = listing.lines().map(str::trim).collect();
        let mut out = vec![];
        for (i, l) in lines.iter().enumerate() {
            if let Some(tag) = l.strip_prefix("TagName: ").filter(|t| t.ends_with("ISA_use")) {
                let description = lines[i + 1..].iter().find_map(|l| l.strip_prefix("Description: ")).unwrap_or("");
                out.push(format!("{tag}: {description}"));
            }
        }
        out
    }

    /// The instructions of a function of an executable, by `llvm-objdump
    /// -d` (which reads the sets from the mapping symbols `$a` and `$t`).
    fn instructions(&self, exe: &Path, name: &str) -> Vec<String> {
        let out = Command::new(self.ndk.toolchain.join("bin/llvm-objdump"))
            .args(["-d", "--no-show-raw-insn"])
            .arg(exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-objdump {}: {}", exe.display(), String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        let start = format!("<{name}>:");
        text.lines()
            .skip_while(|l| !l.ends_with(&start))
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .map(|l| l.split_once(':').map_or(l, |(_, i)| i).trim().to_string())
            .collect()
    }
}

/// The instruction set of ARMv7 Android when the command names none, as
/// clang 21 of the NDK has it: A32 (the symbols of functions even, `$a`, no
/// `__thumb__`), for each spelling of the triple (that of the NDK's guide,
/// `armv7-none-linux-androideabi` of its CMake toolchain file, and
/// `thumbv7a-`) and at the oldest and the latest API levels of the NDK;
/// `-mthumb` makes Thumb-2, the last of `-marm` and `-mthumb` counting.
/// ryvex-c's code is A32 unless Thumb-2 is asked ([`ryvex_codegen::thumb`],
/// `-mthumb` of `ryvex cc`), Thumb-2 when it is, with the build attributes
/// of the instruction sets (`Tag_ARM_ISA_use`, `Tag_THUMB_ISA_use`) of
/// clang's in both.
#[test]
fn the_instruction_set_of_armv7_android_is_clang_s_by_default() {
    let Some(a) = Android::find(Arch::Armv7) else { return };
    let dir = TempDir::new("default-isa-armv7");
    let path = dir.path("isa.c");
    std::fs::write(&path, "int f(int x) { return x * 3 + 1; }\n#ifdef __thumb__\nint thumb_macro;\n#endif\n").unwrap();
    let levels = a.ndk.api_levels();
    let (oldest, latest) = (levels[0], levels[levels.len() - 1]);
    let clang = |triple: &str, flags: &[&str], name: &str| {
        let o = dir.path(name);
        let out = Command::new(a.ndk.clang())
            .arg(format!("--target={triple}"))
            .args(flags)
            .args(["-O2", "-c"])
            .arg(&path)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang --target={triple} {flags:?}: {}", String::from_utf8_lossy(&out.stderr));
        let thumb = a.is_thumb(&o, "f");
        let symbols = a.readelf(&["-sW"], &o);
        assert_eq!(symbols.contains(" thumb_macro"), thumb, "{triple} {flags:?}: __thumb__");
        assert_eq!(symbols.contains(" $t"), thumb, "{triple} {flags:?}: $t");
        (thumb, a.isa_attributes(&o))
    };
    let mut attributes = None;
    for triple in [
        format!("armv7a-linux-androideabi{oldest}"),
        format!("armv7a-linux-androideabi{latest}"),
        format!("armv7-none-linux-androideabi{oldest}"),
        format!("thumbv7a-linux-androideabi{oldest}"),
    ] {
        for (flags, wanted) in [
            (&[][..], false),
            (&["-marm"][..], false),
            (&["-mthumb"][..], true),
            (&["-mthumb", "-marm"][..], false),
            (&["-marm", "-mthumb"][..], true),
        ] {
            let (thumb, isa) = clang(&triple, flags, "clang.o");
            assert_eq!(thumb, wanted, "clang --target={triple} {flags:?}");
            assert_eq!(*attributes.get_or_insert(isa.clone()), isa, "clang --target={triple} {flags:?}");
        }
    }
    let attributes = attributes.unwrap();
    assert_eq!(attributes, ["ARM_ISA_use: Permitted", "THUMB_ISA_use: Thumb-2"]);
    for thumb in [false, true] {
        let object = ryvex_codegen::thumb::with(thumb, || a.by_ryvex(&path, Level::O2, &[])).unwrap();
        let o = dir.path("ryvex.o");
        std::fs::write(&o, &object).unwrap();
        assert_eq!(a.is_thumb(&o, "f"), thumb, "ryvex-c, Thumb-2 asked: {thumb}");
        assert_eq!(a.isa_attributes(&o), attributes, "ryvex-c, Thumb-2 asked: {thumb}");
    }
    assert!(!ryvex_codegen::thumb::current(), "A32 unless asked");
    eprintln!(
        "{}: A32 by default as for clang of the NDK (API levels {oldest} and {latest}, three spellings of the \
         triple), Thumb-2 with -mthumb; {}",
        a.name(),
        attributes.join(", ")
    );
}

/// Calls between A32 and Thumb-2 on ARMv7 Android: the two sides of
/// `android/interworking.c` (calls both ways, tail calls, pointers to
/// functions in data and in code, compared across the sides and given to
/// `qsort` and `bsearch` of bionic, whose libc.a has functions of both
/// sets, 64-bit and `double` returns, variadic calls, recursion through the
/// two sides), each by either compiler, ryvex-c in A32 with clang in
/// Thumb-2 and the reverse, then each in the set of the other, at -O0 and
/// -O2, linked statically with bionic by the ld.lld of the NDK and run.
/// Then, in the executables of ryvex-c's side A (-O2) with clang's side B
/// and the reverse: the symbols have bit 0 of the set of their compiler,
/// and where the sets differ the calls of each side to the other are `blx`
/// (the linker's, from `bl`) and clang's tail calls to the other side go
/// through a veneer of the linker; where they are the same, `bl`.
#[test]
fn calls_between_a32_and_thumb_on_armv7_android() {
    let Some(mut a) = Android::find(Arch::Armv7) else { return };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/android/interworking.c");
    let dir = TempDir::new("interworking-armv7");
    let mut runs = 0;
    for (ryvex, clang) in [(false, true), (true, false), (true, true), (false, false)] {
        a.flags = if clang { &["-mthumb"] } else { &["-marm"] };
        let set = |thumb: bool| if thumb { "Thumb-2" } else { "A32" };
        let lines = ryvex_codegen::thumb::with(ryvex, || both_ways(&a, &path, None, 20));
        let by_ryvex: Vec<Vec<u8>> = [&["SIDE_A"][..], &[]]
            .iter()
            .map(|d| ryvex_codegen::thumb::with(ryvex, || a.by_ryvex(&path, Level::O2, d)).unwrap())
            .collect();
        let by_clang: Vec<Vec<u8>> = [&["SIDE_A"][..], &[]].iter().map(|d| a.by_clang(&path, d, &dir)).collect();
        for (name, side_a, side_b, a_thumb, b_thumb) in [
            ("ryvex-clang", &by_ryvex[0], &by_clang[1], ryvex, clang),
            ("clang-ryvex", &by_clang[0], &by_ryvex[1], clang, ryvex),
        ] {
            let what = format!("{}: side A in {} by {name}", a.name(), set(a_thumb));
            let (out, status) =
                a.run_objects(&[side_a.as_slice(), side_b.as_slice()], &dir, name).unwrap_or_else(|e| panic!("{e}"));
            assert!(status == 0 && out.contains("tail: 112\n") && out.contains("same: 1 1 1 1\n"), "{what}: {out}");
            let exe = dir.path(name);
            for (function, thumb) in [("a_twice", a_thumb), ("a_recurse", a_thumb), ("b_leaf", b_thumb)] {
                assert_eq!(a.is_thumb(&exe, function), thumb, "{what}: {function}");
            }
            let calls = |from: &str, to: &str| {
                let target = format!("<{to}>");
                let listing = a.instructions(&exe, from);
                let call = listing.iter().find(|i| i.starts_with("bl") && i.contains(&target));
                call.unwrap_or_else(|| panic!("{what}: no call of {to} in {from}: {listing:?}")).clone()
            };
            let call = if a_thumb == b_thumb { "bl\t" } else { "blx\t" };
            for (from, to) in [("a_recurse", "b_recurse"), ("b_recurse", "a_recurse")] {
                let found = calls(from, to);
                assert!(found.starts_with(call), "{what}: {from} calls {to} by {found}");
            }
            // clang's tail calls to the other side: a_tail (side A) and
            // b_compare_down (side B), a `b` of the linker's veneer where
            // the sets differ.
            let (from, to) = if name == "clang-ryvex" { ("a_tail", "b_leaf") } else { ("b_compare_down", "a_compare") };
            let listing = a.instructions(&exe, from);
            let (direct, veneer) = (format!("<{to}>"), format!("Thunk_{to}>"));
            let branch = listing
                .iter()
                .find(|i| i.starts_with('b') && !i.starts_with("bl") && (i.contains(&direct) || i.contains(&veneer)));
            let branch = branch.unwrap_or_else(|| panic!("{what}: no tail call in {from}: {listing:?}"));
            assert_eq!(branch.contains(&veneer), a_thumb != b_thumb, "{what}: {from}: {branch}");
            runs += 1;
        }
        eprintln!(
            "{}: ryvex-c in {}, clang in {}: {lines} lines alike each way at -O0 and -O2",
            a.name(),
            set(ryvex),
            set(clang)
        );
    }
    eprintln!("{}: {runs} executables of both sets checked for blx, bl and veneers", a.name());
}

/// `_Thread_local` between the two compilers, at the oldest API level
/// `least` or later the NDK has for the architecture: emulated below 29,
/// those of ELF from it on, as clang has them.
fn thread_locals(arch: Arch, least: u16) {
    thread_locals_in(arch, least, false);
}

/// [`thread_locals`], ryvex-c's code and clang's in Thumb-2 when `thumb`
/// says so: the functions that reach the variables of ELF are of Thumb-2,
/// with the same relocations.
fn thread_locals_in(arch: Arch, least: u16, thumb: bool) {
    let Some(mut a) = Android::find_at(arch, least) else { return };
    if thumb {
        a.flags = &["-mthumb"];
    }
    let _thumb = ryvex_codegen::thumb::scoped(thumb);
    assert_eq!(a.target.emulated_tls(), least < 29, "{}", a.name());
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/android/thread_local.c");
    let lines = both_ways(&a, &path, None, 5);
    if a.target.emulated_tls() {
        eprintln!("{}: thread-local variables in {lines} threads, emulated, both directions", a.name());
        return;
    }
    let checks = elf_thread_locals(&a, &path);
    eprintln!(
        "{}: thread-local variables of ELF in {lines} threads, both directions; {checks} objects with the \
         relocations of clang's, for an executable and for a shared library",
        a.name()
    );
}

/// The relocations of thread-local variables that `llvm-readelf -rW`
/// lists, by name; `R_RISCV_TPREL_ADD` aside, which only marks the `add` of
/// local-exec for the linker to relax. The low bits of the offset of
/// local-exec that clang puts in the load or the store of the variable
/// (`R_RISCV_TPREL_LO12_S`, `R_AARCH64_TLSLE_LDST*`) count as those of the
/// `add` that computes its address.
fn tls_relocations(listing: &str) -> BTreeSet<String> {
    listing
        .split_whitespace()
        .filter(|w| w.starts_with("R_") && ["TLS", "TPREL", "TPOFF", "DTP"].iter().any(|k| w.contains(k)))
        .filter(|w| *w != "R_RISCV_TPREL_ADD")
        .map(|w| match w {
            "R_RISCV_TPREL_LO12_S" => "R_RISCV_TPREL_LO12_I".into(),
            _ if w.starts_with("R_AARCH64_TLSLE_LDST") => "R_AARCH64_TLSLE_ADD_TPREL_LO12_NC".into(),
            _ => w.to_string(),
        })
        .collect()
}

impl Android {
    /// What `llvm-readelf` of the NDK prints of a file.
    fn readelf(&self, args: &[&str], file: &Path) -> String {
        let out = Command::new(self.ndk.toolchain.join("bin/llvm-readelf")).args(args).arg(file).output().unwrap();
        assert!(out.status.success(), "llvm-readelf {}: {}", file.display(), String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The alignment of the segment of the thread-local variables of an
    /// executable (`PT_TLS`).
    fn tls_alignment(&self, exe: &Path) -> u64 {
        let listing = self.readelf(&["-lW"], exe);
        let line = listing.lines().find(|l| l.trim_start().starts_with("TLS ")).expect("a PT_TLS segment");
        let align = line.split_whitespace().last().unwrap();
        u64::from_str_radix(align.trim_start_matches("0x"), 16).unwrap()
    }
}

/// The objects of `android/thread_local.c` for thread-local variables of
/// ELF, by ryvex-c (-O0, -O2) and by clang, for an executable and for a
/// shared library: the same relocations of thread-local variables, and
/// `.tdata` and `.tbss` of thread-local data. Those for a shared library
/// run linked statically (the linker relaxes their models), each side by
/// either compiler, and the side without `main` linked into a shared
/// library has the dynamic relocations of clang's. The executables have
/// the `PT_TLS` alignment of clang's. The number of objects compared.
fn elf_thread_locals(a: &Android, path: &Path) -> usize {
    let dir = TempDir::new(&format!("elf-tls-{}", a.target.arch.name()));
    let sides: [&[&str]; 2] = [&["SIDE_A"], &[]];
    let write = |bytes: &[u8], name: &str| {
        let p = dir.path(name);
        std::fs::write(&p, bytes).unwrap();
        p
    };
    let mut checks = 0;
    for (model, flags) in [(pic::Model::Pie, &[][..]), (pic::Model::Pic, &["-fPIC"][..])] {
        let by_clang: Vec<Vec<u8>> = sides.iter().map(|d| a.by_clang_with(path, d, flags, &dir)).collect();
        let shared = |object: &[u8], name: &str| {
            let so = dir.path(&format!("{name}.so"));
            let input = write(object, &format!("{name}.o"));
            let out = a.clang().args(["-shared", "-nostdlib"]).arg(input).arg("-o").arg(&so).output().unwrap();
            assert!(out.status.success(), "{}: -shared: {}", a.name(), String::from_utf8_lossy(&out.stderr));
            tls_relocations(&a.readelf(&["-rW"], &so))
        };
        let clang_library = (model == pic::Model::Pic).then(|| shared(&by_clang[0], "clang-library"));
        let wanted = (model == pic::Model::Pic)
            .then(|| a.run_objects(&[&by_clang[0], &by_clang[1]], &dir, "pic-cc").unwrap_or_else(|e| panic!("{e}")));
        for level in [Level::O0, Level::O2] {
            let by_ryvex: Vec<Vec<u8>> = sides
                .iter()
                .map(|d| a.by_ryvex_for(path, level, d, model).unwrap_or_else(|e| panic!("{}: {e}", a.name())))
                .collect();
            let what = format!("{} {model:?} {level:?}", a.name());
            for side in 0..2 {
                let read = |bytes: &[u8], who: &str, args: &[&str]| a.readelf(args, &write(bytes, &format!("{who}.o")));
                let want = tls_relocations(&read(&by_clang[side], "clang", &["-rW"]));
                let got = tls_relocations(&read(&by_ryvex[side], "ryvex", &["-rW"]));
                assert!(!want.is_empty(), "{what}: side {side}: no relocation of clang's");
                assert_eq!(got, want, "{what}: side {side}: the relocations of thread-local variables");
                // Side A has variables of zeros (.tbss) and others
                // (.tdata), side B the latter.
                let sections = read(&by_ryvex[side], "ryvex", &["-SW"]);
                let has = |name: &str, kind: &str| {
                    sections.lines().any(|l| l.contains(name) && l.contains(kind) && l.contains(" WAT "))
                };
                assert!(has(".tdata", "PROGBITS") && (side == 1 || has(".tbss", "NOBITS")), "{what}:\n{sections}");
                let symbols = read(&by_ryvex[side], "ryvex", &["-sW"]);
                let tls = if side == 0 { "counter" } else { "b_value" };
                assert!(symbols.lines().any(|l| l.contains(" TLS ") && l.ends_with(tls)), "{what}:\n{symbols}");
                checks += 1;
            }
            if let (Some(wanted), Some(library)) = (&wanted, &clang_library) {
                for (ra, rb) in [(true, false), (false, true), (true, true)] {
                    let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
                    let name = format!("pic-{level:?}-{ra}-{rb}");
                    let got = a.run_objects(&[pick(ra, 0), pick(rb, 1)], &dir, &name).unwrap_or_else(|e| panic!("{e}"));
                    assert_eq!(&got, wanted, "{what}: {name}, linked statically");
                }
                assert_eq!(&shared(&by_ryvex[0], &format!("ryvex-library-{level:?}")), library, "{what}: -shared");
            }
            if model == pic::Model::Pie {
                // The segment of the executable, aligned as clang's.
                let objects = [write(&by_ryvex[0], "pie-a.o"), write(&by_ryvex[1], "pie-b.o")];
                let exe = dir.path(&format!("pie-{level:?}"));
                a.link(&objects, &exe).unwrap();
                let reference = dir.path("pie-clang");
                a.link(&[write(&by_clang[0], "clang-a.o"), write(&by_clang[1], "clang-b.o")], &reference).unwrap();
                let (got, want) = (a.tls_alignment(&exe), a.tls_alignment(&reference));
                assert_eq!(got, want, "{what}: the alignment of PT_TLS");
                assert!(a.target.arch != Arch::Aarch64 || got >= 64, "{what}: PT_TLS aligned to {got}");
            }
        }
    }
    checks
}

#[test]
fn thread_locals_of_aarch64_android_are_emulated_as_clang_does() {
    thread_locals(Arch::Aarch64, 21);
}

#[test]
fn thread_locals_of_x86_64_android_are_emulated_as_clang_does() {
    thread_locals(Arch::X86_64, 21);
}

#[test]
fn thread_locals_of_aarch64_android_29_are_those_of_elf() {
    thread_locals(Arch::Aarch64, 29);
}

#[test]
fn thread_locals_of_x86_64_android_29_are_those_of_elf() {
    thread_locals(Arch::X86_64, 29);
}

#[test]
fn thread_locals_of_riscv64_android_are_those_of_elf() {
    thread_locals(Arch::Riscv64, 35);
}

#[test]
fn thread_locals_of_armv7_android_are_emulated_as_clang_does() {
    thread_locals(Arch::Armv7, 21);
}

#[test]
fn thread_locals_of_i686_android_are_emulated_as_clang_does() {
    thread_locals(Arch::I686, 21);
}

#[test]
fn thread_locals_of_armv7_android_29_are_those_of_elf() {
    thread_locals(Arch::Armv7, 29);
}

#[test]
fn thread_locals_of_armv7_android_in_thumb() {
    thread_locals_in(Arch::Armv7, 21, true);
    thread_locals_in(Arch::Armv7, 29, true);
}

#[test]
fn thread_locals_of_i686_android_29_are_those_of_elf() {
    thread_locals(Arch::I686, 29);
}

/// The predefined macros and the types of Android, as clang has them.
#[test]
fn the_macros_and_types_of_android() {
    for arch in [Arch::Aarch64, Arch::X86_64, Arch::Riscv64, Arch::Armv7, Arch::I686] {
        let Some(a) = Android::find(arch) else { continue };
        let dir = TempDir::new(&format!("macros-{}", arch.name()));
        let path = dir.path("macros.c");
        std::fs::write(
            &path,
            "#include <stdio.h>\n#include <float.h>\nint main(void) {\n\
             printf(\"%d %d %d %d %d\\n\", __ANDROID__, __ANDROID_API__, __BIONIC__, __PIE__, __linux__);\n\
             printf(\"%d %d %d\\n\", (int)sizeof(long double), LDBL_MANT_DIG, (int)sizeof(wchar_t));\n\
             printf(\"%d\\n\", (wchar_t)-1 < 0);\n\
             #ifdef __gnu_linux__\nputs(\"gnu\");\n#endif\n#ifdef __GLIBC__\nputs(\"glibc\");\n#endif\n\
             return 0;\n}\n",
        )
        .unwrap();
        a.link(std::slice::from_ref(&path), &dir.path("ref")).unwrap();
        let wanted = a.run(&dir.path("ref")).unwrap();
        let object = a.by_ryvex(&path, Level::O0, &[]).unwrap();
        let got = a.run_objects(&[&object], &dir, "ryvex").unwrap();
        assert_eq!(got, wanted, "{}", a.name());
        // `long double` is binary128 on the 64-bit architectures, a
        // `double` on ARMv7 and i686.
        let long_double = if matches!(arch, Arch::Armv7 | Arch::I686) { "8 53" } else { "16 113" };
        let api = a.target.android_api().unwrap();
        assert!(wanted.0.starts_with(&format!("1 {api} 1 2 1\n{long_double} 4\n")), "{}: {}", a.name(), wanted.0);
        eprintln!("{}: {}", a.name(), wanted.0.replace('\n', " | "));
    }
}

/// The functions of `android/stack_protector.c`.
const GUARDED: &[&str] = &[
    "keep",
    "scalars",
    "char_buffer",
    "small_chars",
    "int_array",
    "struct_buffer",
    "address_taken",
    "from_alloca",
    "variable_length",
    "fill",
    "inlines_a_buffer",
    "smash",
    "main",
];

impl Android {
    /// The functions of [`GUARDED`] an object has that call
    /// `__stack_chk_fail`, by the listing of `llvm-objdump -dr`.
    fn guarded(&self, object: &[u8], dir: &TempDir, name: &str) -> BTreeSet<String> {
        let p = dir.path(name);
        std::fs::write(&p, object).unwrap();
        let out = Command::new(self.ndk.toolchain.join("bin/llvm-objdump")).arg("-dr").arg(&p).output().unwrap();
        assert!(out.status.success(), "llvm-objdump {}: {}", p.display(), String::from_utf8_lossy(&out.stderr));
        let mut function = String::new();
        let mut out_set = BTreeSet::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            // Local labels (`.Lpcrel_hi1` on RISC-V) are in the function.
            if let Some((_, label)) = line.strip_suffix(">:").and_then(|l| l.split_once(" <"))
                && !label.starts_with('.')
            {
                function = label.to_string();
            } else if line.contains("__stack_chk_fail") && GUARDED.contains(&function.as_str()) {
                out_set.insert(function.clone());
            }
        }
        out_set
    }
}

/// The stack protector (`-fstack-protector`, `-strong`, `-all`): the
/// functions of `android/stack_protector.c` that ryvex-c protects at each
/// level are those clang protects, at -O0 and at -O2 (where a function
/// gets a buffer by inlining), and the program prints what clang's prints,
/// and with an array that overflows stops as clang's does
/// (`__stack_chk_fail`, which aborts), each side by either compiler.
fn stack_protector(arch: Arch) {
    let Some(a) = Android::find(arch) else { return };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/android/stack_protector.c");
    let dir = TempDir::new(&format!("stack-protector-{}", arch.name()));
    let mut lines = vec![];
    for level in [StackProtector::Basic, StackProtector::Strong, StackProtector::All] {
        let flag = level.option();
        let clang = |o: &str| a.guarded(&a.by_clang_with(&path, &[], &[o, flag], &dir), &dir, "clang.o");
        let (at_o0, at_o2) = (clang("-O0"), clang("-O2"));
        assert!(at_o2.contains("char_buffer") && !at_o2.contains("scalars") || level == StackProtector::All);
        // `fill` is inlined at -O2 only: its caller is protected then.
        assert!(at_o0.contains("fill") && !at_o2.contains("fill"), "{} {flag}: {at_o0:?} {at_o2:?}", a.name());
        assert!(at_o2.contains("inlines_a_buffer"), "{} {flag}: {at_o2:?}", a.name());
        assert_eq!(at_o0.contains("inlines_a_buffer"), level == StackProtector::All, "{} {flag}", a.name());
        for (opt, wanted) in [(Level::O0, &at_o0), (Level::O2, &at_o2)] {
            let object = a.by_ryvex_with(&path, opt, &[], pic::Model::Pie, level).unwrap();
            let got = a.guarded(&object, &dir, "ryvex.o");
            assert_eq!(got, *wanted, "{} {flag} {opt:?}: the functions protected", a.name());
        }
        lines.push(format!("{flag}: {} at -O0, {} at -O2", at_o0.len(), at_o2.len()));
    }
    let level = StackProtector::Strong;
    for overflow in [false, true] {
        let defines: &[&str] = if overflow { &["OVERFLOW"] } else { &[] };
        let by_clang = a.by_clang_with(&path, defines, &["-O2", level.option()], &dir);
        let wanted = a.run_objects(&[&by_clang], &dir, "clang").unwrap();
        assert_eq!(wanted.0.lines().count(), if overflow { 3 } else { 4 }, "{}: {wanted:?}", a.name());
        assert_eq!(wanted.1 != 0, overflow, "{}: {wanted:?}", a.name());
        for opt in [Level::O0, Level::O2] {
            let object = a.by_ryvex_with(&path, opt, defines, pic::Model::Pie, level).unwrap();
            let got = a.run_objects(&[&object], &dir, &format!("ryvex-{opt:?}")).unwrap();
            assert_eq!(got, wanted, "{} {opt:?}, overflow {overflow}", a.name());
        }
    }
    eprintln!(
        "{}: the functions protected as clang's ({}), the overflow stopped as clang stops it",
        a.name(),
        lines.join(", ")
    );
}

#[test]
fn the_stack_protector_of_aarch64_android_is_clang_s() {
    stack_protector(Arch::Aarch64);
}

#[test]
fn the_stack_protector_of_x86_64_android_is_clang_s() {
    stack_protector(Arch::X86_64);
}

#[test]
fn the_stack_protector_of_riscv64_android_is_clang_s() {
    stack_protector(Arch::Riscv64);
}

#[test]
fn the_stack_protector_of_armv7_android_is_clang_s() {
    stack_protector(Arch::Armv7);
}

#[test]
fn the_stack_protector_of_i686_android_is_clang_s() {
    stack_protector(Arch::I686);
}

fn fortify_source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fortify").join(name)
}

/// `_FORTIFY_SOURCE=2` with the headers of bionic: see the module.
fn fortified(arch: Arch) {
    let Some(a) = Android::find_at(arch, 30) else { return };
    let dir = TempDir::new(&format!("fortify-{}", arch.name()));
    let (checks, overflow) = (fortify_source("checks.c"), fortify_source("overflow.c"));
    let mut stopped = 0;
    for (level, flag) in [(Level::O0, "-O0"), (Level::O2, "-O2")] {
        let defines = ["_FORTIFY_SOURCE=2"];
        let theirs = a.by_clang_with(&checks, &defines, &[flag], &dir);
        let want = a.run_objects_whole(&[&theirs], &dir, "checks-clang");
        assert!(want.1, "{} checks by clang at {level:?}: {}", a.name(), want.2);
        let ours = a.by_ryvex(&checks, level, &defines).unwrap();
        let got = a.run_objects_whole(&[&ours], &dir, "checks-ryvex");
        assert!(got == want, "{} checks at {level:?}: {} {}", a.name(), got.2, difference(&got.0, &want.0));
        for stack in [true, false] {
            let defines: &[&str] = if stack { &["_FORTIFY_SOURCE=2", "ON_STACK"] } else { &defines };
            let what = format!("{} overflow {defines:?} at {level:?}", a.name());
            let theirs = a.by_clang_with(&overflow, defines, &[flag], &dir);
            let want = a.run_objects_whole(&[&theirs], &dir, "overflow-clang");
            assert_eq!(want.1, !stack && level == Level::O0, "{what}: clang's program: {}", want.2);
            let ours = a.by_ryvex(&overflow, level, defines).unwrap();
            let got = a.run_objects_whole(&[&ours], &dir, "overflow-ryvex");
            assert_eq!((got.0.as_str(), got.1), (want.0.as_str(), want.1), "{what}: {}", got.2);
            if !got.1 {
                assert!(got.2.contains("FORTIFY: strcpy: prevented"), "{what}: {}", got.2);
                stopped += 1;
            }
        }
    }
    eprintln!("{}: _FORTIFY_SOURCE=2 as clang's, {stopped} overflows stopped", a.name());
}

#[test]
fn fortified_programs_on_aarch64_android() {
    fortified(Arch::Aarch64);
}

#[test]
fn fortified_programs_on_x86_64_android() {
    fortified(Arch::X86_64);
}

#[test]
fn fortified_programs_on_riscv64_android() {
    fortified(Arch::Riscv64);
}

#[test]
fn fortified_programs_on_armv7_android() {
    fortified(Arch::Armv7);
}

#[test]
fn fortified_programs_on_i686_android() {
    fortified(Arch::I686);
}

/// Calls the fortified headers of bionic refuse, and calls they accept:
/// the body of a function with an array `b` of 4 bytes, an array `p` of
/// one `struct pollfd`, a string `s` and a pointer `out`.
const FORTIFIED_CALLS: &[&str] = &[
    "sprintf(b, \"toolong\")",
    "sprintf(b, \"ok\")",
    "sprintf(b, \"%d\", 5)",
    "open(s, O_CREAT)",
    "open(s, O_RDONLY, 0644)",
    "open(s, O_RDONLY, 0644, 1)",
    "open(s, O_CREAT, 0644)",
    "umask(01000)",
    "umask(022)",
    "realpath(s, b)",
    "realpath(0, out)",
    "realpath(s, 0)",
    "strlcpy(b, s, 10)",
    "strlcpy(b, s, 4)",
    "strcat(b, \"toolong\")",
    "strcpy(b, \"abc\")",
    "stpcpy(b, \"abcd\")",
    "fgets(b, 10, stdin)",
    "fgets(b, 4, stdin)",
    "read(0, b, 10)",
    "read(0, b, 4)",
    "poll(p, 2, 0)",
    "poll(p, 1, 0)",
    "memset(b, 0, 0)",
    "memcpy(b, s, 10)",
    "(&strlcpy)(b, s, 10)",
];

/// Each of [`FORTIFIED_CALLS`] with `_FORTIFY_SOURCE=2`: ryvex-c refuses it
/// with the message of the clang of the NDK, or compiles it as clang does.
#[test]
fn fortified_calls_refused_as_clang_refuses_them() {
    let Some(a) = Android::find_at(Arch::Aarch64, 30) else { return };
    let dir = TempDir::new("fortify-calls");
    let mut refused = 0;
    for (i, call) in FORTIFIED_CALLS.iter().enumerate() {
        let path = dir.path(&format!("call{i}.c"));
        std::fs::write(
            &path,
            format!(
                "#include <fcntl.h>\n#include <poll.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
                 #include <string.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
                 int f(const char *s, char *out) {{\n  char b[4];\n  struct pollfd p[1];\n  {call};\n\
                 return b[0] + p[0].fd + out[0];\n}}\n"
            ),
        )
        .unwrap();
        let out =
            a.clang().args(["-std=gnu17", "-O2", "-D_FORTIFY_SOURCE=2", "-fsyntax-only"]).arg(&path).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let theirs = stderr.lines().find_map(|l| l.split_once("error: ").map(|(_, m)| m.to_string()));
        assert_eq!(out.status.success(), theirs.is_none(), "{call}: {stderr}");
        for level in [Level::O0, Level::O2] {
            let ours = a.by_ryvex(&path, level, &["_FORTIFY_SOURCE=2"]);
            match (&ours, &theirs) {
                (Ok(_), None) => {}
                (Err(e), Some(m)) => assert!(e.contains(&format!("error: {m}")), "{call}: {e}, clang: {m}"),
                _ => panic!("{call} at {level:?}: ryvex-c {:?}, clang {theirs:?}", ours.err()),
            }
        }
        refused += theirs.is_some() as usize;
    }
    eprintln!("{} calls, {refused} refused by both", FORTIFIED_CALLS.len());
}
