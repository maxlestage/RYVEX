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
//!   `abi/many_variable.c`, `abi/int128.c`, `abi/vectors.c`, `abi/packed.c`,
//!   `abi/long_double.c` and `abi/long_double_records.c`, each side by
//!   each compiler, ryvex-c at -O0 and -O2, with the binary128 `long double`
//!   of Android: in vector registers on AArch64 and in those of SSE on
//!   x86-64, not the x87 type of Linux. `abi/aligned_records.c` on AArch64
//!   only, and `abi/long_double_records.c` not on RISC-V 64, where RYVEX
//!   refuses some of its structures by value, as on Linux;
//! - thread-local variables, emulated below API level 29 as clang does
//!   there (`__emutls_get_address`): the two sides of
//!   `android/thread_local.c`, each by each compiler, with threads.
//!
//! The tests are skipped, with a message, when the NDK or qemu is missing.

use ryvex_c::{Arch, Level, Options, Target};
use ryvex_codegen::android::Ndk;
use ryvex_codegen::{Backend, elf, pic};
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
}

/// What a program printed and its status.
type Outcome = (String, i32);

impl Android {
    /// The target at the oldest API level the NDK has for it; None, with a
    /// message, when the NDK or the emulator is missing.
    fn find(arch: Arch) -> Option<Android> {
        let ndk = match Ndk::find(Target::android(arch, 0)) {
            Ok(ndk) => ndk,
            Err(why) => {
                eprintln!("{why}: skipped");
                return None;
            }
        };
        let Some(&api) = ndk.api_levels().first() else {
            eprintln!("no API level for {} in {}: skipped", arch.name(), ndk.arch_lib_dir().display());
            return None;
        };
        let target = Target::android(arch, api);
        let ndk = Ndk { target, ..ndk };
        let native = arch == Arch::X86_64 && cfg!(all(target_arch = "x86_64", target_os = "linux"));
        let qemu = match arch {
            _ if native => None,
            Arch::Aarch64 => Some("qemu-aarch64"),
            Arch::Riscv64 => Some("qemu-riscv64"),
            _ => Some("qemu-x86_64"),
        };
        if let Some(q) = qemu
            && !Command::new(q).arg("--version").output().is_ok_and(|o| o.status.success())
        {
            eprintln!("no {q}: skipped");
            return None;
        }
        if !ndk.clang().is_file() {
            eprintln!("no {}: skipped", ndk.clang().display());
            return None;
        }
        Some(Android { target, ndk, qemu })
    }

    fn name(&self) -> String {
        self.target.name()
    }

    /// The clang of the NDK for the target.
    fn clang(&self) -> Command {
        let mut c = Command::new(self.ndk.clang());
        c.arg(format!("--target={}", self.name()));
        c
    }

    /// A C file by ryvex-c, as an ELF object of position-independent code,
    /// as `ryvex cc` makes it for Android.
    fn by_ryvex(&self, path: &Path, level: Level, defines: &[&str]) -> Result<Vec<u8>, String> {
        let mut options = Options::for_target(self.target, level);
        for d in defines {
            options.define(d);
        }
        let c = ryvex_c::compile_unit(path, &options).map_err(|e| format!("{}: ryvex-c:\n{e}", path.display()))?;
        let position = pic::Position::new(pic::Model::Pie, []);
        pic::with(position, || {
            let object = match self.target.arch {
                Arch::X86_64 => ryvex_x64::X64.compile(&c.module),
                Arch::Aarch64 => ryvex_a64::A64.compile(&c.module),
                _ => ryvex_rv64::Rv64.compile(&c.module),
            }
            .map_err(|e| format!("{}: backend: {e}", path.display()))?;
            elf::write_object(&object).map_err(|e| e.to_string())
        })
    }

    /// A C file by the clang of the NDK, as an object.
    fn by_clang(&self, path: &Path, defines: &[&str], dir: &TempDir) -> Vec<u8> {
        let o = dir.path("clang.o");
        let out = self
            .clang()
            .args(["-std=gnu17", "-O1", "-fno-stack-protector", "-w", "-c"])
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

/// A program by the clang of the NDK, then by ryvex-c at -O0 and -O2: the
/// same output and status.
fn check_program(a: &Android, path: &Path, dir: &TempDir) -> Result<(), String> {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let later = LATER.iter().find(|(name, _)| *name == stem).map(|&(_, api)| api);
    if let Some(api) = later.filter(|&api| a.target.android_api().is_some_and(|at| at < api)) {
        let target = Target::android(a.target.arch, api);
        let at_level = Android { target, ndk: Ndk { target, ..a.ndk.clone() }, qemu: a.qemu };
        return check_program(&at_level, path, dir);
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
    let Some(a) = Android::find(arch) else { return };
    let dir = TempDir::new(&format!("programs-{}", arch.name()));
    let programs = programs();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).min(4);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = programs.get(i) else { break };
                    if let Err(e) = check_program(&a, p, &dir) {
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
        "{}: {} programs by ryvex-c at -O0 and -O2 print what they print by the clang of the NDK",
        a.name(),
        programs.len()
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
    let support = abi_source("bare_support.c");
    let files = [
        ("abi.c", 600),
        ("registers.c", 640),
        ("variable.c", 150),
        ("many_variable.c", 52),
        ("long_double.c", 140),
        ("long_double_records.c", 240),
        ("int128.c", 120),
        ("vectors.c", 100),
        ("packed.c", 400),
        ("aligned_records.c", 150),
    ];
    let mut checks = 0;
    for (file, least) in files {
        // RYVEX refuses some of the structures of a `long double` by
        // value of these files on RISC-V 64 and x86-64, as on Linux; those
        // of 16 bytes aligned to 16 are a matter of AArch64.
        let skip = match file {
            "long_double_records.c" => arch == Arch::Riscv64,
            "aligned_records.c" => arch != Arch::Aarch64,
            _ => false,
        };
        if skip {
            continue;
        }
        checks += both_ways(&a, &abi_source(file), Some(&support), least);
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

/// `_Thread_local` between the two compilers, where Android emulates it
/// (below API level 29: AArch64 and x86-64 at 21).
fn thread_locals(arch: Arch) {
    let Some(a) = Android::find(arch) else { return };
    assert!(a.target.emulated_tls(), "{}", a.name());
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/android/thread_local.c");
    let lines = both_ways(&a, &path, None, 5);
    eprintln!("{}: thread-local variables in {lines} threads, emulated, both directions", a.name());
}

#[test]
fn thread_locals_of_aarch64_android_are_emulated_as_clang_does() {
    thread_locals(Arch::Aarch64);
}

#[test]
fn thread_locals_of_x86_64_android_are_emulated_as_clang_does() {
    thread_locals(Arch::X86_64);
}

/// The predefined macros and the types of Android, as clang has them.
#[test]
fn the_macros_and_types_of_android() {
    for arch in [Arch::Aarch64, Arch::X86_64, Arch::Riscv64] {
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
        assert!(wanted.0.starts_with(&format!("1 {} 1 2 1\n16 113 4\n", a.target.android_api().unwrap())));
        eprintln!("{}: {}", a.name(), wanted.0.replace('\n', " | "));
    }
}
