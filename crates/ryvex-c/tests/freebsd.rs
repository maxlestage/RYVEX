//! C for FreeBSD 15 on x86-64 and AArch64, with the base system of FreeBSD
//! that `RYVEX_FREEBSD_SYSROOT` names: a directory with `amd64` and
//! `aarch64` in it, each the root of a base system (`usr/include`,
//! `usr/lib`, `lib`, `libexec`), or that root itself. Nothing here runs a
//! program of FreeBSD: there is no FreeBSD, nor a qemu that runs its
//! programs (bsd-user). So:
//!
//! - the programs of `tests/c`, `tests/real` and `crates/ryvex-llvm/tests/c`,
//!   compiled by ryvex-c at -O0 and -O2 with the headers of FreeBSD, are
//!   linked by `ld.lld` (clang driving it, as it does for FreeBSD) with the C
//!   library of the base system, dynamically and statically, as clang's
//!   own builds of them are. Linked, not run: the executables have the
//!   header of FreeBSD (`ELFOSABI_FREEBSD`), its interpreter
//!   (`/libexec/ld-elf.so.1`) and the notes of its start files, as clang's
//!   have; the dynamic ones ask the dynamic linker for no relocation clang's
//!   do not ask for, and the static ones have nothing undefined;
//! - the calling convention between ryvex-c and clang for FreeBSD, run on
//!   Linux: the two sides of `abi/abi.c`, `abi/registers.c` and
//!   `abi/many_variable.c`, and on x86-64 and AArch64 of `abi/variable.c`,
//!   `abi/long_double.c` and `abi/long_double_records.c` (and on AArch64
//!   `abi/aligned_records.c`), each side compiled for FreeBSD by each
//!   compiler, freestanding, linked
//!   by `ld.lld` with a program for Linux that calls them, natively on
//!   x86-64 and under qemu on AArch64 and RISC-V 64. A function compiled
//!   for FreeBSD runs on Linux alike when it calls no system: what is
//!   checked is that each compiler calls the other's functions. `long
//!   double` is the 80-bit type of x87 on x86-64 and binary128 on AArch64;
//!   `libgcc.a` of the base system (compiler-rt) has the functions of its
//!   arithmetic that the code of both compilers calls;
//! - the predefined macros of FreeBSD against those of clang.
//!
//! The tests are skipped, with a message, when the base system, `ld.lld`,
//! clang or qemu is missing; the calling convention needs the base system
//! only for `abi/long_double.c`, whose arithmetic calls its `libgcc.a`.

#[path = "../../ryvex-codegen/tests/common/freebsd.rs"]
mod common;

use common::{Elf, Link, VERSION, backend, compare, have};
use ryvex_c::{Arch, Level, Options, Target};
use ryvex_codegen::{elf, freebsd};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ryvex-c-freebsd-{name}-{}-{n}", std::process::id()));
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

/// A FreeBSD target and the tools of the tests.
struct FreeBsd {
    target: Target,
    /// The root of its base system, if there is one.
    root: Option<PathBuf>,
}

impl FreeBsd {
    /// None, with a message, when `ld.lld` or a clang that compiles for
    /// FreeBSD is missing.
    fn find(arch: Arch) -> Option<FreeBsd> {
        let target = Target::freebsd(arch, 15);
        if !have("ld.lld") || !have("clang") {
            eprintln!("no ld.lld or no clang: skipped");
            return None;
        }
        let root = freebsd::sysroot(target).ok();
        Some(FreeBsd { target, root })
    }

    /// The same, with the base system; None, with a message, without it.
    fn with_root(arch: Arch) -> Option<FreeBsd> {
        let f = FreeBsd::find(arch)?;
        if f.root.is_none() {
            eprintln!("{}: skipped", freebsd::sysroot(f.target).unwrap_err());
            return None;
        }
        Some(f)
    }

    fn name(&self) -> String {
        self.target.name()
    }

    fn triple(&self) -> String {
        format!("--target={}-unknown-freebsd{VERSION}", self.target.arch.name())
    }

    /// clang for the target, with the base system when there is one.
    fn clang(&self) -> Command {
        let mut c = Command::new("clang");
        c.arg(self.triple());
        if let Some(root) = &self.root {
            c.arg(format!("--sysroot={}", root.display()));
        }
        if self.target.arch == Arch::Riscv64 {
            c.arg("-mno-relax");
        }
        c
    }

    /// A C file by ryvex-c, as the ELF object `ryvex cc -c` writes for
    /// FreeBSD.
    fn by_ryvex(&self, path: &Path, level: Level, defines: &[&str]) -> Result<Vec<u8>, String> {
        let mut options = Options::for_target(self.target, level);
        for d in defines {
            options.define(d);
        }
        let c = ryvex_c::compile_unit(path, &options).map_err(|e| format!("{}: ryvex-c:\n{e}", path.display()))?;
        let object = backend(self.target.arch, &c.module, self.target.os)
            .map_err(|e| format!("{}: backend: {e}", path.display()))?;
        assert_eq!(object.os, self.target.os);
        elf::write_object(&object).map_err(|e| e.to_string())
    }

    /// A C file by clang for FreeBSD, freestanding: an object.
    fn by_clang(&self, path: &Path, defines: &[&str], dir: &TempDir) -> Vec<u8> {
        let o = dir.path("clang.o");
        let out = self
            .clang()
            .args(["-std=gnu17", "-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector", "-w", "-c"])
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(path)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}: clang: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&o).unwrap()
    }

    /// Links files (objects or C) with the C library of the base system,
    /// clang driving `ld.lld` as it does for FreeBSD.
    fn link(&self, inputs: &[PathBuf], exe: &Path, link: Link) -> Result<(), String> {
        let out = self
            .clang()
            .args(["-std=gnu17", "-O0", "-w", "-fuse-ld=lld"])
            .args(if link == Link::Static { &["-static"][..] } else { &[] })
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

/// What ryvex-c's builds of the programs import that clang's do not, and
/// the reverse: what a reader of the output compares.
#[derive(Default)]
struct Imports {
    only_ryvex: BTreeSet<String>,
    only_clang: BTreeSet<String>,
}

/// A program by clang and by ryvex-c at -O0 and -O2, linked dynamically
/// and statically: what [`compare`] checks.
fn check_program(f: &FreeBsd, path: &Path, dir: &TempDir, imports: &std::sync::Mutex<Imports>) -> Result<(), String> {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let parent = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    let name = format!("{parent}-{stem}");
    for link in [Link::Dynamic, Link::Static] {
        let reference = dir.path(&format!("{name}.{link:?}.ref"));
        f.link(&[path.to_path_buf()], &reference, link)?;
        let wanted = Elf::read(&std::fs::read(&reference).unwrap());
        for level in [Level::O0, Level::O2] {
            let object = f.by_ryvex(path, level, &[])?;
            let o = Elf::read(&object);
            if o.osabi != freebsd::ELFOSABI_FREEBSD {
                return Err(format!("the object at {level:?} has OS/ABI {}", o.osabi));
            }
            let o = dir.path(&format!("{name}.{level:?}.o"));
            std::fs::write(&o, object).unwrap();
            let exe = dir.path(&format!("{name}.{link:?}.{level:?}"));
            f.link(&[o], &exe, link)?;
            let got = Elf::read(&std::fs::read(&exe).unwrap());
            compare(&got, &wanted, link).map_err(|e| format!("{link:?} at {level:?}: {e}"))?;
            if link == Link::Dynamic && level == Level::O2 {
                let mut i = imports.lock().unwrap();
                i.only_ryvex.extend(got.imports.difference(&wanted.imports).cloned());
                i.only_clang.extend(wanted.imports.difference(&got.imports).cloned());
            }
        }
    }
    Ok(())
}

/// The programs whose build of reference clang cannot link for a machine,
/// with why.
const CLANG_CANNOT: [(Arch, &str, &str); 1] = [(
    Arch::X86_64,
    "rounding.c",
    "without SSE4.1 the program of clang calls roundeven and roundevenf, which the libm of FreeBSD does not have",
)];

fn c_programs(arch: Arch) {
    let Some(f) = FreeBsd::with_root(arch) else { return };
    let dir = TempDir::new(&format!("programs-{}", arch.name()));
    let mut programs = programs();
    programs.retain(|p| !CLANG_CANNOT.iter().any(|(a, name, _)| *a == arch && p.ends_with(name)));
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).min(4);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(vec![]);
    let imports = std::sync::Mutex::new(Imports::default());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = programs.get(i) else { break };
                    if let Err(e) = check_program(&f, p, &dir, &imports) {
                        eprintln!("{}: {}: FAILED\n{e}", f.name(), p.display());
                        failed.lock().unwrap().push(p.file_name().unwrap().to_string_lossy().into_owned());
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "{}: {} of {} programs failed: {failed:?}", f.name(), failed.len(), programs.len());
    let imports = imports.into_inner().unwrap();
    eprintln!(
        "{}: {} programs by ryvex-c at -O0 and -O2 linked with the base system, dynamically and statically, with \
         the header, interpreter, notes and kinds of dynamic relocations of clang's builds\n  imported by ryvex-c's \
         alone: {:?}\n  by clang's alone: {:?}",
        f.name(),
        programs.len(),
        imports.only_ryvex,
        imports.only_clang
    );
}

#[test]
fn c_programs_link_with_the_base_system_of_x86_64_freebsd() {
    c_programs(Arch::X86_64);
}

#[test]
fn c_programs_link_with_the_base_system_of_aarch64_freebsd() {
    c_programs(Arch::Aarch64);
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

/// Links objects with `ld.lld` and runs the program on Linux: see
/// [`common::run_on_linux`].
fn run(f: &FreeBsd, dir: &TempDir, name: &str, objects: &[&[u8]]) -> (String, Option<i32>) {
    common::run_on_linux(f.target.arch, f.root.as_deref(), &dir.0, name, objects)
}

fn abi_source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/abi").join(name)
}

/// The two sides of a file, each by either compiler for FreeBSD, with
/// `abi/bare_support.c` (its `main`) by ryvex-c for FreeBSD and the program
/// for Linux: the four combinations print the same, with the same status.
/// The number of lines.
fn both_ways(f: &FreeBsd, file: &str, least: usize, defines: &[&str]) -> usize {
    let path = abi_source(file);
    let stem = file.trim_end_matches(".c");
    let dir = TempDir::new(&format!("{}-{stem}", f.target.arch.name()));
    let side_a: Vec<&str> = std::iter::once("SIDE_A").chain(defines.iter().copied()).collect();
    let sides: [&[&str]; 2] = [&side_a, defines];
    let system = common::linux_system(f.target.arch);
    let support = |level| f.by_ryvex(&abi_source("bare_support.c"), level, &[]).unwrap_or_else(|e| panic!("{e}"));
    let by_clang: Vec<Vec<u8>> = sides.iter().map(|d| f.by_clang(&path, d, &dir)).collect();
    let (wanted, status) =
        run(f, &dir, &format!("{stem}-cc"), &[&system, &support(Level::O0), &by_clang[0], &by_clang[1]]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{} {file}: {lines} lines:\n{wanted}", f.name());
    assert_eq!(status, Some((lines % 100 + 1) as i32), "{} {file}", f.name());
    for level in [Level::O0, Level::O2] {
        let by_ryvex: Vec<Vec<u8>> = sides
            .iter()
            .map(|d| f.by_ryvex(&path, level, d).unwrap_or_else(|e| panic!("{} {file}: {e}", f.name())))
            .collect();
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
            let who = |ryvex: bool| if ryvex { "ryvex-c" } else { "clang" };
            let name = format!("{stem}-{level:?}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let (got, code) = run(f, &dir, &name, &[&system, &support(level), pick(a, 0), pick(b, 1)]);
            assert!(
                got == wanted,
                "{} {file} at {level:?}: side A by {}, side B by {}: {}",
                f.name(),
                who(a),
                who(b),
                difference(&got, &wanted)
            );
            assert_eq!(code, status, "{} {name}", f.name());
        }
    }
    lines
}

fn calling_convention(arch: Arch) {
    let Some(f) = FreeBsd::find(arch) else { return };
    if let Some(q) = common::qemu(arch).filter(|q| !have(q)) {
        eprintln!("no {q}: skipped");
        return;
    }
    let mut files = vec![
        ("abi.c", 600, &["WIDE=double"][..]),
        ("registers.c", 640, &["WIDE=double"][..]),
        ("many_variable.c", 52, &[][..]),
        ("bitint.c", 120, &[][..]),
        ("complex.c", 1000, if arch == Arch::Riscv64 { &["NO_WIDE_RECORDS"][..] } else { &[][..] }),
    ];
    if arch != Arch::Riscv64 {
        files.push(("variable.c", 150, &[][..]));
    }
    // `long double` passed and returned, with no arithmetic.
    if arch != Arch::Riscv64 {
        files.push(("long_double_records.c", 240, &[][..]));
    }
    if arch == Arch::Aarch64 {
        files.push(("aligned_records.c", 150, &[][..]));
    }
    // Its arithmetic: binary128 by libgcc of the base system, and on x86-64
    // its conversions with `__int128` (the rest by x87).
    if f.root.is_some() {
        files.push(("long_double.c", 140, &[][..]));
    } else {
        eprintln!("{}: long_double.c skipped: {}", f.name(), freebsd::sysroot(f.target).unwrap_err());
    }
    let mut checks = 0;
    let mut names = vec![];
    for (file, least, defines) in files {
        checks += both_ways(&f, file, least, defines);
        names.push(file);
    }
    eprintln!(
        "{}: {checks} checks ({}), each in both directions at -O0 and -O2, against clang for FreeBSD, run on Linux",
        f.name(),
        names.join(", ")
    );
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_x86_64_freebsd() {
    calling_convention(Arch::X86_64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_aarch64_freebsd() {
    calling_convention(Arch::Aarch64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_riscv64_freebsd() {
    calling_convention(Arch::Riscv64);
}

/// The predefined macros of FreeBSD, as clang has them: the system, the
/// types, `long double`.
#[test]
fn the_macros_of_freebsd() {
    if !have("clang") {
        eprintln!("no clang: skipped");
        return;
    }
    let names = [
        "__FreeBSD__",
        "__FreeBSD_cc_version",
        "__ELF__",
        "__unix__",
        "__unix",
        "__linux__",
        "__linux",
        "linux",
        "__gnu_linux__",
        "__ANDROID__",
        "__KPRINTF_ATTRIBUTE__",
        "__STDC_MB_MIGHT_NEQ_WC__",
        "__NO_MATH_ERRNO__",
        "__LP64__",
        "_LP64",
        "__CHAR_UNSIGNED__",
        "__SIZEOF_LONG_DOUBLE__",
        "__LDBL_MANT_DIG__",
        "__LDBL_MAX_EXP__",
        "__SIZEOF_WCHAR_T__",
        "__WCHAR_TYPE__",
        "__WINT_TYPE__",
        "__SIZE_TYPE__",
        "__PTRDIFF_TYPE__",
        "__INTPTR_TYPE__",
        "__INTMAX_TYPE__",
        "__INT64_TYPE__",
        "__UINT64_TYPE__",
        "__INT_FAST8_TYPE__",
        "__INT_FAST16_TYPE__",
        "__INT_FAST32_TYPE__",
        "__INT_FAST64_TYPE__",
        "__INT_LEAST64_TYPE__",
        "__CHAR16_TYPE__",
        "__CHAR32_TYPE__",
        "__SIG_ATOMIC_WIDTH__",
        "__USER_LABEL_PREFIX__",
        "__ORDER_LITTLE_ENDIAN__",
        "__BYTE_ORDER__",
    ];
    let source: String = names.iter().map(|n| format!("M {n} = [{n}]\n")).collect();
    let dir = TempDir::new("macros");
    let file = dir.path("macros.c");
    std::fs::write(&file, &source).unwrap();
    let expand = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| l.trim_start().starts_with("M "))
            .map(|l| {
                // One spelling of each type, without the spaces of either
                // preprocessor.
                let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
                l.replace("[ ", "[").replace(" ]", "]").replace("short unsigned int", "unsigned short")
            })
            .collect()
    };
    for (arch, version) in [(Arch::X86_64, 15), (Arch::Aarch64, 15), (Arch::Riscv64, 15), (Arch::X86_64, 0)] {
        let target = Target::freebsd(arch, version);
        let triple = if version == 0 {
            format!("{}-unknown-freebsd", arch.name())
        } else {
            format!("{}-unknown-freebsd{version}", arch.name())
        };
        let out = Command::new("clang")
            .args([&format!("--target={triple}"), "-E", "-P", "-std=gnu17"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(out.status.success(), "{triple}: {}", String::from_utf8_lossy(&out.stderr));
        let wanted = expand(&String::from_utf8_lossy(&out.stdout));
        let got = ryvex_c::preprocess_str("macros.c", &source, &Options::for_target(target, Level::O0))
            .unwrap_or_else(|e| panic!("{triple}: {e}"));
        let got = expand(&got);
        assert_eq!(got.len(), names.len(), "{triple}");
        let differing: Vec<String> =
            got.iter().zip(&wanted).filter(|(g, w)| g != w).map(|(g, w)| format!("{g} (clang: {w})")).collect();
        assert!(differing.is_empty(), "{triple}: {differing:#?}");
    }
    eprintln!(
        "{} macros of FreeBSD 15 and of no version, x86-64, AArch64 and RISC-V 64, as clang has them",
        names.len()
    );
}
