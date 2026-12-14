//! LLVM IR for FreeBSD 15 from clang (`--target=x86_64-unknown-freebsd15.1`,
//! `aarch64-unknown-freebsd15.1`), with the base system of FreeBSD that
//! `RYVEX_FREEBSD_SYSROOT` names (see `crates/ryvex-c/tests/freebsd.rs`):
//! imported for the target of its triple, compiled by RYVEX, as is and
//! optimized:
//!
//! - the C programs of `tests/c`, at -O0 and -O2, linked by `ld.lld` (clang
//!   driving it) with the C library of the base system, dynamically and
//!   statically, and compared with the executables clang makes of them
//!   alone: the header, interpreter and notes of FreeBSD, the kinds of
//!   relocations left to the dynamic linker, nothing undefined. Linked, not
//!   run: nothing here runs a program of FreeBSD;
//! - the calling convention, run on Linux: the two sides of
//!   `crates/ryvex-c/tests/abi/abi.c`, `variable.c` and `many_variable.c`,
//!   each side from the IR of clang for FreeBSD (freestanding) or compiled
//!   by clang, linked by `ld.lld` with a program for Linux that calls them,
//!   natively on x86-64 and under qemu on AArch64. Not `long_double.c`:
//!   the importer does not read the constants of `x86_fp80` and `fp128`
//!   (`crates/ryvex-c/tests/freebsd.rs` has it, compiled by ryvex-c).
//!
//! The programs are skipped, with a message, without the base system; the
//! tests, when `ld.lld`, clang or qemu is missing.

#[path = "../../ryvex-codegen/tests/common/freebsd.rs"]
mod common;

use common::{Elf, Link, VERSION, backend, compare, have};
use ryvex_codegen::{Arch, Target, elf, freebsd};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-llvm-freebsd-{name}-{}", std::process::id()));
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

/// A FreeBSD target, and the root of its base system if there is one.
struct FreeBsd {
    target: Target,
    root: Option<PathBuf>,
}

impl FreeBsd {
    /// None, with a message, when `ld.lld` or clang is missing.
    fn find(arch: Arch) -> Option<FreeBsd> {
        let target = Target::freebsd(arch, 15);
        if !have("ld.lld") || !have("clang") {
            eprintln!("no ld.lld or no clang: skipped");
            return None;
        }
        Some(FreeBsd { target, root: freebsd::sysroot(target).ok() })
    }

    fn name(&self) -> String {
        self.target.name()
    }

    fn clang(&self) -> Command {
        let mut c = Command::new("clang");
        c.arg(format!("--target={}-unknown-freebsd{VERSION}", self.target.arch.name()));
        if let Some(root) = &self.root {
            c.arg(format!("--sysroot={}", root.display()));
        }
        c
    }

    /// The IR of a C file by clang.
    fn ir(&self, src: &Path, flags: &[&str], ll: &Path) -> Result<String, String> {
        let out = self
            .clang()
            .args(["-fno-stack-protector", "-w", "-S", "-emit-llvm"])
            .args(flags)
            .arg(src)
            .arg("-o")
            .arg(ll)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("clang: {}", String::from_utf8_lossy(&out.stderr)));
        }
        std::fs::read_to_string(ll).map_err(|e| e.to_string())
    }

    /// Imports LLVM IR for the target its triple names (which must be this
    /// one), as is and optimized: the two objects.
    fn import(&self, text: &str) -> Result<[Vec<u8>; 2], String> {
        let triple = text
            .lines()
            .find_map(|l| l.strip_prefix("target triple = \"")?.split('"').next())
            .ok_or("no target triple")?;
        let target = ryvex_llvm::triple_target(triple).ok_or_else(|| format!("{triple}: no target"))?;
        if target != self.target {
            return Err(format!("{triple} is read as {}", target.name()));
        }
        let m = ryvex_llvm::import_for(text, target).map_err(|e| format!("import: {e}"))?.module;
        ryvex_ir::verify::module(&m).map_err(|e| format!("verify: {e}"))?;
        let mut opt = m.clone();
        ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, self.target.arch.data_layout());
        ryvex_ir::verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
        let compile = |m: &ryvex_ir::Module| {
            let object = backend(self.target.arch, m, self.target.os).map_err(|e| e.to_string())?;
            elf::write_object(&object).map_err(|e| e.to_string())
        };
        Ok([compile(&m)?, compile(&opt)?])
    }

    /// Links files with the C library of the base system, clang driving
    /// `ld.lld`.
    fn link(&self, inputs: &[PathBuf], extra: &[&str], exe: &Path, link: Link) -> Result<Elf, String> {
        let out = self
            .clang()
            .args(["-w", "-fuse-ld=lld", "-fno-stack-protector"])
            .args(if link == Link::Static { &["-static"][..] } else { &[] })
            .args(inputs)
            .args(extra)
            .args(["-lm", "-o"])
            .arg(exe)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("{}: link: {}", self.name(), String::from_utf8_lossy(&out.stderr)));
        }
        Ok(Elf::read(&std::fs::read(exe).map_err(|e| e.to_string())?))
    }
}

fn c_sources() -> Vec<PathBuf> {
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c");
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    v.sort();
    v
}

fn c_programs(arch: Arch) {
    let Some(f) = FreeBsd::find(arch) else { return };
    if f.root.is_none() {
        eprintln!("{}: skipped", freebsd::sysroot(f.target).unwrap_err());
        return;
    }
    let dir = TempDir::new(&format!("c-{}", arch.name()));
    let mut failures = vec![];
    let sources = c_sources();
    for src in &sources {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let r = (|| -> Result<(), String> {
                let text = f.ir(src, &[level], &dir.path(&format!("{name}{level}.ll")))?;
                let objects = f.import(&text)?;
                for link in [Link::Dynamic, Link::Static] {
                    let reference = dir.path(&format!("{name}{level}-{link:?}-ref"));
                    let wanted = f.link(std::slice::from_ref(src), &[level], &reference, link)?;
                    for (what, object) in ["", "-opt"].into_iter().zip(&objects) {
                        let o = dir.path(&format!("{name}{level}{what}.o"));
                        std::fs::write(&o, object).unwrap();
                        let exe = dir.path(&format!("{name}{level}{what}-{link:?}"));
                        let got = f.link(&[o], &[], &exe, link)?;
                        compare(&got, &wanted, link).map_err(|e| format!("RYVEX{what}, {link:?}: {e}"))?;
                    }
                }
                Ok(())
            })();
            if let Err(e) = r {
                eprintln!("FAIL {} {name} {level}: {e}", f.name());
                failures.push(format!("{name} {level}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}: {} failures: {failures:?}", f.name(), failures.len());
    eprintln!(
        "{}: {} programs from the IR of clang at -O0 and -O2, imported as is and optimized, linked with the base \
         system, dynamically and statically, as clang's executables are",
        f.name(),
        sources.len()
    );
}

#[test]
fn c_programs_from_the_ir_of_clang_for_x86_64_freebsd() {
    c_programs(Arch::X86_64);
}

#[test]
fn c_programs_from_the_ir_of_clang_for_aarch64_freebsd() {
    c_programs(Arch::Aarch64);
}

/// The two sides of a file of `crates/ryvex-c/tests/abi`, each from the IR
/// of clang for FreeBSD or compiled by clang, with `bare_support.c` by clang
/// and the program for Linux: the three combinations with the IR print what
/// clang's objects alone print, with the same status. The number of lines.
fn both_ways(f: &FreeBsd, file: &str, least: usize, defines: &[&str]) -> usize {
    let abi = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/abi");
    let stem = file.trim_end_matches(".c");
    let dir = TempDir::new(&format!("{}-{stem}", f.target.arch.name()));
    let code = ["-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector", "-w"];
    let object = |src: &Path, defines: &[String], out: &str| -> Vec<u8> {
        let o = dir.path(out);
        let r = f.clang().args(code).arg("-c").args(defines).arg(src).arg("-o").arg(&o).output().unwrap();
        assert!(r.status.success(), "{}: clang: {}", f.name(), String::from_utf8_lossy(&r.stderr));
        std::fs::read(&o).unwrap()
    };
    let defines_of = |side_a: bool| -> Vec<String> {
        side_a.then(|| "-DSIDE_A".to_string()).into_iter().chain(defines.iter().map(|d| format!("-D{d}"))).collect()
    };
    let support = object(&abi.join("bare_support.c"), &[], "support.o");
    let system = common::linux_system(f.target.arch);
    let by_clang =
        [object(&abi.join(file), &defines_of(true), "a.o"), object(&abi.join(file), &defines_of(false), "b.o")];
    let run = |name: &str, a: &[u8], b: &[u8]| {
        common::run_on_linux(f.target.arch, f.root.as_deref(), &dir.0, name, &[&system, &support, a, b])
    };
    let (wanted, status) = run(&format!("{stem}-cc"), &by_clang[0], &by_clang[1]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{} {file}: {lines} lines:\n{wanted}", f.name());
    assert_eq!(status, Some((lines % 100 + 1) as i32), "{} {file}", f.name());
    for level in ["-O0", "-O2"] {
        let mut sides = vec![];
        for (side_a, ll) in [(true, "a.ll"), (false, "b.ll")] {
            let flags: Vec<String> =
                [level, "-ffreestanding"].iter().map(|s| s.to_string()).chain(defines_of(side_a)).collect();
            let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
            let text =
                f.ir(&abi.join(file), &flags, &dir.path(ll)).unwrap_or_else(|e| panic!("{} {file}: {e}", f.name()));
            sides.push(f.import(&text).unwrap_or_else(|e| panic!("{} {file} {level}: {e}", f.name())));
        }
        for (i, what) in ["", "-opt"].iter().enumerate() {
            let combinations = [
                (&sides[0][i], &by_clang[1], "ic"),
                (&by_clang[0], &sides[1][i], "ci"),
                (&sides[0][i], &sides[1][i], "ii"),
            ];
            for (a, b, who) in combinations {
                let name = format!("{stem}{level}{what}-{who}");
                let (got, code) = run(&name, a, b);
                assert!(got == wanted, "{} {file} {name}: the output differs from clang's", f.name());
                assert_eq!(code, status, "{} {name}", f.name());
            }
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
    // Not `long_double.c`: the importer does not read the constants of
    // `x86_fp80` and `fp128`, whatever the system.
    let checks = both_ways(&f, "abi.c", 600, &["WIDE=double"])
        + both_ways(&f, "variable.c", 150, &[])
        + both_ways(&f, "many_variable.c", 52, &["WIDE=double"]);
    eprintln!(
        "{}: {checks} checks from the IR of clang for FreeBSD (as is and optimized, at -O0 and -O2) against \
         clang's objects, in both directions, run on Linux",
        f.name()
    );
}

#[test]
fn the_ir_of_clang_and_clang_call_each_other_on_x86_64_freebsd() {
    calling_convention(Arch::X86_64);
}

#[test]
fn the_ir_of_clang_and_clang_call_each_other_on_aarch64_freebsd() {
    calling_convention(Arch::Aarch64);
}

/// The triples of FreeBSD, read with the major version of the system.
#[test]
fn the_triples_of_freebsd() {
    for (triple, arch, version) in [
        ("x86_64-unknown-freebsd15.1", Arch::X86_64, 15),
        ("amd64-unknown-freebsd14.3", Arch::X86_64, 14),
        ("aarch64-unknown-freebsd15.1", Arch::Aarch64, 15),
        ("aarch64-freebsd", Arch::Aarch64, 0),
        ("riscv64-unknown-freebsd15.0", Arch::Riscv64, 15),
    ] {
        let target = ryvex_llvm::triple_target(triple);
        assert_eq!(target, Some(Target::freebsd(arch, version)), "{triple}");
        assert!(target.unwrap().is_freebsd() && ryvex_llvm::foreign_system(triple).is_none(), "{triple}");
    }
    for triple in ["powerpc64-unknown-freebsd15.1", "powerpc64le-unknown-freebsd15.1", "i386-unknown-freebsd15.1"] {
        assert_eq!(ryvex_llvm::triple_target(triple), None, "{triple}");
        assert!(ryvex_llvm::foreign_system(triple).is_some(), "{triple}");
    }
}

/// IR for FreeBSD is imported for FreeBSD of any version, not for Linux.
#[test]
fn ir_for_freebsd_is_imported_for_freebsd() {
    let text = "target triple = \"x86_64-unknown-freebsd14.3\"\n\
                define i32 @f(i32 %x) {\n  %y = add i32 %x, 1\n  ret i32 %y\n}\n";
    assert!(ryvex_llvm::import_for(text, Target::freebsd(Arch::X86_64, 15)).is_ok());
    assert!(ryvex_llvm::import_for(text, Target::freebsd(Arch::X86_64, 0)).is_ok());
    let linux = ryvex_llvm::import_for(text, Target::new(Arch::X86_64, ryvex_codegen::Os::Linux));
    assert!(linux.is_err_and(|e| e.to_string().contains("x86_64-unknown-freebsd14.3")));
}
