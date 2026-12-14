//! LLVM IR for Android, from the clang of the NDK that `ANDROID_NDK_ROOT`
//! names (else `ANDROID_NDK_HOME` or `ANDROID_NDK`) and from rustc:
//! imported for the target of its triple, compiled by RYVEX (as is and
//! optimized), linked statically with bionic by the clang of the NDK, run
//! under qemu (AArch64) or natively (x86-64 on an x86-64 Linux host), and
//! compared with the program the compilers make alone:
//!
//! - the C programs of `tests/c`, at -O0 and -O2, for
//!   `aarch64-linux-android35` and `x86_64-linux-android35`;
//! - the two sides of `crates/ryvex-c/tests/android/thread_local.c` for API
//!   level 21, whose thread-local variables clang reaches through
//!   `llvm.threadlocal.address` and the importer, as clang's backend there,
//!   through `__emutls_get_address`: each side from the IR or by clang;
//! - `tests/rust/program.rs` (no standard library), whose IR rustc writes
//!   for `aarch64-linux-android` and `x86_64-linux-android`, linked with the
//!   rlibs of core of those targets. The `libc.a` of the NDK holds code of
//!   Rust of its own (core, and the std of the ICU4X of bionic), so the
//!   linker keeps the first definition of a symbol
//!   (`--allow-multiple-definition`): the program's.
//!
//! `tests/rust/library.rs`, with the standard library, is linked by rustc
//! into an executable of position for `/system/bin/linker64`, against the
//! `libc.so` of the NDK, and not run: only Android loads it (statically,
//! the std of rustc and that of `libc.a` do not go together, even for the
//! program of rustc alone).
//!
//! The tests are skipped, with a message, when the NDK, qemu or the targets
//! of rustc are missing.

use ryvex_codegen::android::Ndk;
use ryvex_codegen::{Arch, Backend, Target, pic};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-llvm-android-{name}-{}", std::process::id()));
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

fn works(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success())
}

/// What a program printed and its status.
type Outcome = (String, i32);

/// An Android target at an API level, the NDK and what runs its programs.
struct Android {
    target: Target,
    ndk: Ndk,
    qemu: Option<&'static str>,
}

impl Android {
    fn find(arch: Arch, api: u16) -> Option<Android> {
        let target = Target::android(arch, api);
        let ndk = match Ndk::find(target) {
            Ok(ndk) => ndk,
            Err(why) => {
                eprintln!("{why}: skipped");
                return None;
            }
        };
        if !ndk.api_levels().contains(&api) || !ndk.clang().is_file() {
            eprintln!("{}: the NDK has no clang or no API level {api}: skipped", target.name());
            return None;
        }
        let native = arch == Arch::X86_64 && cfg!(all(target_arch = "x86_64", target_os = "linux"));
        let qemu = match arch {
            _ if native => None,
            Arch::Aarch64 => Some("qemu-aarch64"),
            _ => Some("qemu-x86_64"),
        };
        if let Some(q) = qemu
            && !works(q, &["--version"])
        {
            eprintln!("no {q}: skipped");
            return None;
        }
        Some(Android { target, ndk, qemu })
    }

    fn name(&self) -> String {
        self.target.name()
    }

    fn clang(&self) -> Command {
        let mut c = Command::new(self.ndk.clang());
        c.arg(format!("--target={}", self.name()));
        c
    }

    fn backend(&self) -> &'static dyn Backend {
        match self.target.arch {
            Arch::Aarch64 => &ryvex_a64::A64,
            _ => &ryvex_x64::X64,
        }
    }

    /// Imports LLVM IR for the target its triple names (which must be this
    /// one), as is and optimized: the two objects, of position-independent
    /// code as Android has it.
    fn import(&self, text: &str) -> Result<[Vec<u8>; 2], String> {
        let triple = text
            .lines()
            .find_map(|l| l.strip_prefix("target triple = \"")?.split('"').next())
            .ok_or("no target triple")?;
        let target = ryvex_llvm::triple_target(triple).ok_or_else(|| format!("{triple}: no target"))?;
        if target.arch != self.target.arch || !target.is_android() {
            return Err(format!("{triple} is read as {}", target.name()));
        }
        let m = ryvex_llvm::import_for(text, target).map_err(|e| format!("import: {e}"))?.module;
        ryvex_ir::verify::module(&m).map_err(|e| format!("verify: {e}"))?;
        let mut opt = m.clone();
        ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, self.target.arch.data_layout());
        ryvex_ir::verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
        let position = pic::Position::new(pic::Model::Pie, []);
        let compile = |m: &ryvex_ir::Module| {
            // The object too: its data that holds addresses goes to
            // `.data.rel.ro`.
            pic::with(position.clone(), || {
                let object = self.backend().compile(m).map_err(|e| e.to_string())?;
                ryvex_codegen::elf::write_object(&object).map_err(|e| e.to_string())
            })
        };
        Ok([compile(&m)?, compile(&opt)?])
    }

    /// Links files statically with bionic, the clang of the NDK driving.
    fn link(&self, inputs: &[PathBuf], extra: &[&str], exe: &Path) -> Result<(), String> {
        let out = self
            .clang()
            .args(["-O0", "-w", "-static"])
            .args(inputs)
            .args(extra)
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

    fn run(&self, exe: &Path) -> Result<Outcome, String> {
        let out = match self.qemu {
            Some(q) => Command::new(q).arg(exe).output(),
            None => Command::new(exe).output(),
        }
        .map_err(|e| format!("{}: {e}", exe.display()))?;
        Ok((String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1)))
    }

    /// The IR of a C file by the clang of the NDK.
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

    /// Writes objects and links them with more files.
    fn run_objects(
        &self,
        objects: &[&[u8]],
        more: &[PathBuf],
        extra: &[&str],
        dir: &TempDir,
        name: &str,
    ) -> Result<Outcome, String> {
        let mut inputs = vec![];
        for (i, o) in objects.iter().enumerate() {
            let p = dir.path(&format!("{name}.{i}.o"));
            std::fs::write(&p, o).unwrap();
            inputs.push(p);
        }
        inputs.extend(more.iter().cloned());
        let exe = dir.path(name);
        self.link(&inputs, extra, &exe)?;
        self.run(&exe)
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
    let Some(a) = Android::find(arch, 35) else { return };
    let dir = TempDir::new(&format!("c-{}", arch.name()));
    let mut failures = vec![];
    let sources = c_sources();
    for src in &sources {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let r = (|| -> Result<(), String> {
                let reference = dir.path(&format!("{name}{level}-ref"));
                a.link(std::slice::from_ref(src), &[level, "-fno-stack-protector"], &reference)?;
                let wanted = a.run(&reference)?;
                let text = a.ir(src, &[level], &dir.path(&format!("{name}{level}.ll")))?;
                for (what, object) in ["", "-opt"].into_iter().zip(a.import(&text)?) {
                    let got = a.run_objects(&[&object], &[], &[], &dir, &format!("{name}{level}{what}"))?;
                    if got != wanted {
                        return Err(format!("RYVEX{what}: got {got:?}, want {wanted:?}"));
                    }
                }
                Ok(())
            })();
            match r {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("FAIL {} {name} {level}: {e}", a.name());
                    failures.push(format!("{name} {level}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}: {} failures: {failures:?}", a.name(), failures.len());
    eprintln!(
        "{}: {} programs from the IR of the NDK's clang at -O0 and -O2, imported as is and optimized, print what \
         clang's do",
        a.name(),
        sources.len()
    );
}

#[test]
fn c_programs_from_the_ir_of_the_ndk_on_aarch64() {
    c_programs(Arch::Aarch64);
}

#[test]
fn c_programs_from_the_ir_of_the_ndk_on_x86_64() {
    c_programs(Arch::X86_64);
}

/// Thread-local variables of the IR for API level 21, emulated.
fn thread_locals(arch: Arch) {
    let Some(a) = Android::find(arch, 21) else { return };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/thread_local.c");
    let dir = TempDir::new(&format!("tls-{}", arch.name()));
    let sides: [&[&str]; 2] = [&["-O1", "-DSIDE_A"], &["-O1"]];
    let mut by_clang = vec![];
    let mut by_ryvex = vec![];
    for (i, flags) in sides.iter().enumerate() {
        let o = dir.path(&format!("clang{i}.o"));
        let out = a.clang().args(*flags).args(["-fno-stack-protector", "-c"]).arg(&src).arg("-o").arg(&o).output();
        assert!(out.is_ok_and(|o| o.status.success()), "{}: clang", a.name());
        by_clang.push(std::fs::read(&o).unwrap());
        let text = a.ir(&src, flags, &dir.path(&format!("side{i}.ll"))).unwrap();
        assert!(text.contains("thread_local") && text.contains("llvm.threadlocal.address"), "{}", a.name());
        by_ryvex.push(a.import(&text).unwrap_or_else(|e| panic!("{}: {e}", a.name())));
    }
    let (wanted, status) = a.run_objects(&[&by_clang[0], &by_clang[1]], &[], &[], &dir, "clang").unwrap();
    assert_eq!(wanted.lines().count(), 5, "{wanted}");
    for (k, what) in ["", "-opt"].iter().enumerate() {
        for (ra, rb) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side][k] } else { &by_clang[side] };
            let name = format!("tls{what}-{ra}-{rb}");
            let got = a.run_objects(&[pick(ra, 0), pick(rb, 1)], &[], &[], &dir, &name).unwrap();
            assert_eq!(got, (wanted.clone(), status), "{}: {name}", a.name());
        }
    }
    eprintln!("{}: thread-local variables of the IR, emulated, both directions", a.name());
}

#[test]
fn thread_locals_of_the_ir_for_aarch64_android_21() {
    thread_locals(Arch::Aarch64);
}

#[test]
fn thread_locals_of_the_ir_for_x86_64_android_21() {
    thread_locals(Arch::X86_64);
}

/// A file of the rlibs of a target of rustc: `libNAME-*.rlib`.
fn rlib(libdir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(libdir).ok()?.map(|e| e.ok().unwrap().path()).find(|p| {
        let f = p.file_name().unwrap().to_string_lossy().into_owned();
        f.starts_with(&format!("lib{name}-")) && f.ends_with(".rlib")
    })
}

/// The directory of the rlibs of an installed target of rustc.
fn rust_target(triple: &str) -> Option<PathBuf> {
    if !works("rustc", &["--version"]) {
        eprintln!("rustc is missing: skipped");
        return None;
    }
    let out = Command::new("rustc").args(["--print", "target-libdir", "--target", triple]).output().ok()?;
    let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !dir.is_dir() || rlib(&dir, "core").is_none() {
        eprintln!("the Rust target {triple} is not installed (rustup target add {triple}): skipped");
        return None;
    }
    Some(dir)
}

fn rustc(args: &[&str]) -> Result<(), String> {
    let out = Command::new("rustc").args(args).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
}

fn rust_program(arch: Arch) {
    let Some(a) = Android::find(arch, 21) else { return };
    let triple = ryvex_codegen::android::triple(arch);
    let Some(libdir) = rust_target(triple) else { return };
    let (Some(core), Some(builtins)) = (rlib(&libdir, "core"), rlib(&libdir, "compiler_builtins")) else {
        eprintln!("no rlib of core for {triple}: skipped");
        return;
    };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust/program.rs");
    let dir = TempDir::new(&format!("rust-{}", arch.name()));
    let rlibs = [core, builtins];
    let extra = ["-Wl,--allow-multiple-definition"];
    for level in ["0", "2"] {
        let opt = format!("opt-level={level}");
        let common = [
            "--edition",
            "2024",
            "--target",
            triple,
            "-C",
            "panic=abort",
            "-C",
            &opt,
            "-C",
            "overflow-checks=off",
            "-C",
            "debug-assertions=off",
            "--crate-type=lib",
        ];
        let (ll, o) = (dir.path(&format!("program{level}.ll")), dir.path(&format!("program{level}.o")));
        let emit = |kind: &str, out: &Path| {
            let mut args = common.to_vec();
            args.extend([kind, src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
            rustc(&args).unwrap_or_else(|e| panic!("rustc for {triple}: {e}"));
        };
        emit("--emit=llvm-ir", &ll);
        emit("--emit=obj", &o);
        let mut inputs = vec![o];
        inputs.extend(rlibs.iter().cloned());
        let reference = dir.path(&format!("program{level}-ref"));
        a.link(&inputs, &extra, &reference).unwrap();
        let wanted = a.run(&reference).unwrap();
        assert!(wanted.0.lines().count() > 5, "{}: {wanted:?}", a.name());
        let text = std::fs::read_to_string(&ll).unwrap();
        for (what, object) in ["", "-opt"].into_iter().zip(a.import(&text).unwrap()) {
            let got = a.run_objects(&[&object], &rlibs, &extra, &dir, &format!("program{level}{what}")).unwrap();
            assert_eq!(got, wanted, "{}: opt-level={level}, RYVEX{what}", a.name());
        }
    }
    eprintln!("{triple}: program.rs from the IR of rustc at opt-level 0 and 2 prints what rustc's does");
}

#[test]
fn rust_program_for_aarch64_android() {
    rust_program(Arch::Aarch64);
}

#[test]
fn rust_program_for_x86_64_android() {
    rust_program(Arch::X86_64);
}

/// `tests/rust/library.rs`, with the standard library, from the IR of
/// rustc, linked by rustc with `library_main.rs` into an executable of
/// position for Android: what can be checked without Android.
fn rust_library(arch: Arch) {
    let Some(a) = Android::find(arch, 21) else { return };
    let triple = ryvex_codegen::android::triple(arch);
    if rust_target(triple).is_none() {
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust");
    let (library, main) = (src.join("library.rs"), src.join("library_main.rs"));
    let dir = TempDir::new(&format!("rust-library-{}", arch.name()));
    let common = ["--edition", "2024", "--target", triple, "-C", "panic=abort", "-C", "codegen-units=1"];
    let ll = dir.path("library.ll");
    let mut args = common.to_vec();
    args.extend(["-C", "opt-level=2", "--crate-type=lib", "--emit=llvm-ir"]);
    args.extend([library.to_str().unwrap(), "-o", ll.to_str().unwrap()]);
    rustc(&args).unwrap();
    let [_, object] = a.import(&std::fs::read_to_string(&ll).unwrap()).unwrap();
    let o = dir.path("library.o");
    std::fs::write(&o, object).unwrap();
    let exe = dir.path("program");
    let linker = format!("linker={}", a.ndk.clang().display());
    let target = format!("link-arg=--target={}", a.name());
    let object = format!("link-arg={}", o.display());
    let mut args = common.to_vec();
    args.extend(["-C", &linker, "-C", &target, "-C", &object, main.to_str().unwrap()]);
    args.extend(["-o", exe.to_str().unwrap()]);
    rustc(&args).unwrap_or_else(|e| panic!("rustc links for {triple}: {e}"));
    let bytes = std::fs::read(&exe).unwrap();
    // An ELF executable of position (ET_DYN) with the dynamic linker of
    // Android.
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), 3, "{triple}: not of position");
    let interpreter = b"/system/bin/linker64\0";
    assert!(bytes.windows(interpreter.len()).any(|w| w == interpreter), "{triple}: no /system/bin/linker64");
    eprintln!("{triple}: library.rs from the IR of rustc, linked by rustc with the std for Android (not run)");
}

#[test]
fn rust_library_links_for_aarch64_android() {
    rust_library(Arch::Aarch64);
}

#[test]
fn rust_library_links_for_x86_64_android() {
    rust_library(Arch::X86_64);
}

/// The triples of Android, read with their API levels.
#[test]
fn the_triples_of_android() {
    for (triple, arch, api) in [
        ("aarch64-unknown-linux-android35", Arch::Aarch64, 35),
        ("aarch64-linux-android", Arch::Aarch64, 0),
        ("x86_64-unknown-linux-android21", Arch::X86_64, 21),
        ("riscv64-linux-android35", Arch::Riscv64, 35),
    ] {
        assert_eq!(ryvex_llvm::triple_target(triple), Some(Target::android(arch, api)), "{triple}");
    }
    for triple in ["armv7-none-linux-androideabi21", "i686-linux-android21"] {
        assert_eq!(ryvex_llvm::triple_target(triple), None, "{triple}");
        assert!(ryvex_llvm::foreign_system(triple).is_some(), "{triple}");
    }
    assert!(Target::android(Arch::X86_64, 21).emulated_tls());
    assert!(!Target::android(Arch::X86_64, 29).emulated_tls());
}
