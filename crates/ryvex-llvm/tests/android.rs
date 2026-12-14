//! LLVM IR for Android, from the clang of the NDK that `ANDROID_NDK_ROOT`
//! names (else `ANDROID_NDK_HOME` or `ANDROID_NDK`) and from rustc:
//! imported for the target of its triple, compiled by RYVEX (as is and
//! optimized), linked statically with bionic by the clang of the NDK, run
//! under qemu (AArch64) or natively (x86-64 on an x86-64 Linux host), and
//! compared with the program the compilers make alone:
//!
//! - the C programs of `tests/c`, at -O0 and -O2, for
//!   `aarch64-linux-android35`, `x86_64-linux-android35`,
//!   `armv7-linux-android35` (`armeabi-v7a`: the floats of the calls in
//!   the integer registers, run under qemu-arm) and `i686-linux-android35`
//!   (natively on an x86-64 Linux host);
//! - the two sides of `crates/ryvex-c/tests/android/thread_local.c` for API
//!   level 21, whose thread-local variables clang reaches through
//!   `llvm.threadlocal.address` and the importer, as clang's backend there,
//!   through `__emutls_get_address`: each side from the IR or by clang; and
//!   for API level 29 (35 on RISC-V 64, run under qemu), where they are
//!   those of ELF, in `.tdata` and `.tbss`, reached with the relocations of
//!   clang's objects; on ARMv7 and i686 at API level 21 (emulated), and
//!   refused from 29 on, where RYVEX has no thread-local variables of ELF
//!   for them;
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
//! The tests are skipped, with a message, when no NDK is named (none of the
//! three variables is set), or the targets of rustc are missing. When an
//! NDK is named but cannot be used (no toolchain, no clang, no API level
//! for the target, no qemu), they are skipped too, but fail when `CI` is
//! set: a test that passes there has run.

use ryvex_codegen::android::Ndk;
use ryvex_codegen::{Arch, Backend, Target, pic};
use std::collections::BTreeSet;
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

/// An Android target at an API level, the NDK and what runs its programs.
struct Android {
    target: Target,
    ndk: Ndk,
    qemu: Option<&'static str>,
}

impl Android {
    /// The target at the oldest API level, `least` or later, that the NDK
    /// has for it; None, with a message ([`cannot_run`]), when the NDK, that
    /// level, its clang or qemu is missing.
    fn find(arch: Arch, least: u16) -> Option<Android> {
        let ndk = match Ndk::find(Target::android(arch, 0)) {
            Ok(ndk) => ndk,
            Err(why) => {
                cannot_run(why);
                return None;
            }
        };
        let Some(api) = ndk.api_levels().into_iter().find(|&api| api >= least) else {
            cannot_run(format!("{}: the NDK has no API level from {least} on", Target::android(arch, least).name()));
            return None;
        };
        let target = Target::android(arch, api);
        let ndk = Ndk { target, ..ndk };
        if !ndk.clang().is_file() {
            cannot_run(format!("{}: no {}", target.name(), ndk.clang().display()));
            return None;
        }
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
            && !works(q, &["--version"])
        {
            cannot_run(format!("no {q}"));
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
            Arch::Riscv64 => &ryvex_rv64::Rv64,
            // `armeabi-v7a`: the floats of the calls in the integer
            // registers.
            Arch::Armv7 => &ryvex_armv7::Armv7Softfp,
            Arch::I686 => &ryvex_x86::I686,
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
        let mut m = ryvex_llvm::import_for(text, target).map_err(|e| format!("import: {e}"))?.module;
        ryvex_ir::verify::module(&m).map_err(|e| format!("verify: {e}"))?;
        let mut opt = m.clone();
        ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, self.target.arch.data_layout());
        ryvex_ir::verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
        // The stack protector the functions ask for, as `ryvex ir build`
        // adds it once they are optimized.
        for m in [&mut m, &mut opt] {
            ryvex_codegen::stack_protector::protect_module(m, self.target);
            ryvex_ir::verify::module(m).map_err(|e| format!("verify with the stack protector: {e}"))?;
        }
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
        if !out.status.success() || !out.stderr.is_empty() {
            // Shown with the test when it fails: how the program ended,
            // and what it wrote on its error output.
            use std::os::unix::process::ExitStatusExt;
            eprintln!(
                "{} {}: {} (signal {:?}), stdout {} bytes, stderr:\n{}",
                self.name(),
                exe.display(),
                out.status,
                out.status.signal(),
                out.stdout.len(),
                String::from_utf8_lossy(&out.stderr)
            );
            // bionic of 32 bits stops a program whose process id is above
            // 65535, which Android never gives (the CI keeps them below).
            assert!(
                !String::from_utf8_lossy(&out.stderr).contains("only supports pids <= 65535"),
                "{}: the process ids of this system go above 65535, which bionic of 32 bits refuses: \
                 `echo 65535 | sudo tee /proc/sys/kernel/pid_max`",
                self.name()
            );
        }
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

/// The programs left out on ARMv7 and i686, and why.
const NOT_FOR_ILP32: &[(&str, &str)] = &[("int128.c", "uses __int128, which clang does not have on these targets")];

fn c_programs(arch: Arch) {
    let Some(a) = Android::find(arch, 35) else { return };
    let dir = TempDir::new(&format!("c-{}", arch.name()));
    let mut failures = vec![];
    let ilp32 = matches!(arch, Arch::Armv7 | Arch::I686);
    let mut sources = c_sources();
    sources.retain(|p| !ilp32 || !NOT_FOR_ILP32.iter().any(|(name, _)| p.file_name().is_some_and(|f| f == *name)));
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

#[test]
fn c_programs_from_the_ir_of_the_ndk_on_armv7() {
    c_programs(Arch::Armv7);
}

#[test]
fn c_programs_from_the_ir_of_the_ndk_on_i686() {
    c_programs(Arch::I686);
}

/// The functions of `android/stack_protector.c` of ryvex-c.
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
        let mut found = BTreeSet::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            // Local labels (`.Lpcrel_hi1` on RISC-V) are in the function.
            if let Some((_, label)) = line.strip_suffix(">:").and_then(|l| l.split_once(" <"))
                && !label.starts_with('.')
            {
                function = label.to_string();
            } else if line.contains("__stack_chk_fail") && GUARDED.contains(&function.as_str()) {
                found.insert(function.clone());
            }
        }
        found
    }

    /// The object clang compiles from a C file with these flags.
    fn object(&self, src: &Path, flags: &[&str], dir: &TempDir) -> Vec<u8> {
        let o = dir.path("clang.o");
        let out = self.clang().args(["-w", "-c"]).args(flags).arg(src).arg("-o").arg(&o).output().unwrap();
        assert!(out.status.success(), "{}: clang: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&o).unwrap()
    }
}

/// The stack protector clang asks for in its IR (`ssp`, `sspstrong` and
/// `sspreq`, from `-fstack-protector`, `-strong` and `-all`), on
/// `android/stack_protector.c` of ryvex-c: the functions that call
/// `__stack_chk_fail` in the objects of its IR at -O0 (imported as is)
/// and at -O2 (as is and optimized) are those of clang's objects at the
/// same level; from the IR of clang before its optimizer
/// (`-Xclang -disable-llvm-passes`), optimized by RYVEX, they are those of
/// -O2, where `fill` is inlined and its caller protected. With an array
/// that overflows, the program stops as clang's does.
fn stack_protector(arch: Arch) {
    let Some(a) = Android::find(arch, 21) else { return };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/stack_protector.c");
    let dir = TempDir::new(&format!("ssp-{}", arch.name()));
    let mut counts = vec![];
    for flag in ["-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all"] {
        let clang = |level: &str| a.guarded(&a.object(&src, &[level, flag], &dir), &dir, "clang.o");
        let (at_o0, at_o2) = (clang("-O0"), clang("-O2"));
        assert!(
            at_o0.contains("fill") && at_o2.contains("inlines_a_buffer"),
            "{} {flag}: {at_o0:?} {at_o2:?}",
            a.name()
        );
        let ryvex = |flags: &[&str], name: &str| -> [BTreeSet<String>; 2] {
            let mut all = vec![flag];
            all.extend(flags);
            let text = a.ir(&src, &all, &dir.path(&format!("{name}.ll"))).unwrap();
            let objects = a.import(&text).unwrap_or_else(|e| panic!("{} {flag} {name}: {e}", a.name()));
            [0, 1].map(|k| a.guarded(&objects[k], &dir, "ryvex.o"))
        };
        let [plain, _] = ryvex(&["-O0"], "O0");
        assert_eq!(plain, at_o0, "{} {flag}: from the IR of -O0", a.name());
        let [plain, opt] = ryvex(&["-O2"], "O2");
        assert_eq!(plain, at_o2, "{} {flag}: from the IR of -O2", a.name());
        assert_eq!(opt, at_o2, "{} {flag}: from the IR of -O2, optimized", a.name());
        let [_, opt] = ryvex(&["-O2", "-Xclang", "-disable-llvm-passes"], "unoptimized");
        assert_eq!(opt, at_o2, "{} {flag}: from the IR of clang before its optimizer, optimized", a.name());
        counts.push(format!("{flag}: {} at -O0, {} at -O2", at_o0.len(), at_o2.len()));
    }
    for overflow in [false, true] {
        let defines: &[&str] = if overflow {
            &["-O2", "-fstack-protector-strong", "-DOVERFLOW"]
        } else {
            &["-O2", "-fstack-protector-strong"]
        };
        let wanted = a.run_objects(&[&a.object(&src, defines, &dir)], &[], &[], &dir, "clang").unwrap();
        assert_eq!(wanted.1 != 0, overflow, "{}: {wanted:?}", a.name());
        let text = a.ir(&src, defines, &dir.path("overflow.ll")).unwrap();
        for (k, object) in a.import(&text).unwrap().iter().enumerate() {
            let got = a.run_objects(&[object], &[], &[], &dir, &format!("ryvex{k}")).unwrap();
            assert_eq!(got, wanted, "{}: overflow {overflow}, object {k}", a.name());
        }
    }
    eprintln!(
        "{}: the functions protected from clang's IR as clang's ({}), the overflow stopped as clang stops it",
        a.name(),
        counts.join(", ")
    );
}

#[test]
fn the_stack_protector_of_the_ir_for_aarch64_android() {
    stack_protector(Arch::Aarch64);
}

#[test]
fn the_stack_protector_of_the_ir_for_x86_64_android() {
    stack_protector(Arch::X86_64);
}

#[test]
fn the_stack_protector_of_the_ir_for_riscv64_android() {
    stack_protector(Arch::Riscv64);
}

#[test]
fn the_stack_protector_of_the_ir_for_armv7_android() {
    stack_protector(Arch::Armv7);
}

#[test]
fn the_stack_protector_of_the_ir_for_i686_android() {
    stack_protector(Arch::I686);
}

/// The relocations of thread-local variables that `llvm-readelf -rW`
/// lists, by name; `R_RISCV_TPREL_ADD` aside, which only marks the `add` of
/// local-exec for the linker to relax. The low bits of the offset of
/// local-exec that clang puts in the load or the store of the variable
/// count as those of the `add` that computes its address.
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

/// Thread-local variables of the IR at the oldest API level `least` or
/// later the NDK has: emulated below 29, those of ELF from it on, where
/// the objects of the IR also have the relocations of thread-local
/// variables of clang's.
fn thread_locals(arch: Arch, least: u16) {
    let Some(a) = Android::find(arch, least) else { return };
    assert_eq!(a.target.emulated_tls(), !a.target.elf_tls(), "{}", a.name());
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/thread_local.c");
    let dir = TempDir::new(&format!("tls-{}-{least}", arch.name()));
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
    if a.target.elf_tls() {
        let readelf = a.ndk.toolchain.join("bin/llvm-readelf");
        let relocations = |bytes: &[u8], name: &str| {
            let p = dir.path(name);
            std::fs::write(&p, bytes).unwrap();
            let out = Command::new(&readelf).arg("-rW").arg(&p).output().unwrap();
            assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
            tls_relocations(&String::from_utf8_lossy(&out.stdout))
        };
        for side in 0..2 {
            let want = relocations(&by_clang[side], "clang.o");
            assert!(!want.is_empty(), "{}: side {side}", a.name());
            for (k, what) in ["", "-opt"].iter().enumerate() {
                let got = relocations(&by_ryvex[side][k], "ryvex.o");
                assert_eq!(
                    got,
                    want,
                    "{}: side {side}, RYVEX{what}: the relocations of thread-local variables",
                    a.name()
                );
            }
        }
    }
    let (wanted, status) = a.run_objects(&[&by_clang[0], &by_clang[1]], &[], &[], &dir, "clang").unwrap();
    assert_eq!(wanted.lines().count(), 5, "{}: status {status}:\n{wanted}", a.name());
    for (k, what) in ["", "-opt"].iter().enumerate() {
        for (ra, rb) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side][k] } else { &by_clang[side] };
            let name = format!("tls{what}-{ra}-{rb}");
            let got = a.run_objects(&[pick(ra, 0), pick(rb, 1)], &[], &[], &dir, &name).unwrap();
            assert_eq!(got, (wanted.clone(), status), "{}: {name}", a.name());
        }
    }
    let kind = if a.target.elf_tls() { "of ELF, with the relocations of clang's objects" } else { "emulated" };
    eprintln!("{}: thread-local variables of the IR, {kind}, both directions", a.name());
}

#[test]
fn thread_locals_of_the_ir_for_aarch64_android_21() {
    thread_locals(Arch::Aarch64, 21);
}

#[test]
fn thread_locals_of_the_ir_for_x86_64_android_21() {
    thread_locals(Arch::X86_64, 21);
}

#[test]
fn thread_locals_of_the_ir_for_aarch64_android_29() {
    thread_locals(Arch::Aarch64, 29);
}

#[test]
fn thread_locals_of_the_ir_for_x86_64_android_29() {
    thread_locals(Arch::X86_64, 29);
}

#[test]
fn thread_locals_of_the_ir_for_riscv64_android() {
    thread_locals(Arch::Riscv64, 35);
}

#[test]
fn thread_locals_of_the_ir_for_armv7_android_21() {
    thread_locals(Arch::Armv7, 21);
}

#[test]
fn thread_locals_of_the_ir_for_i686_android_21() {
    thread_locals(Arch::I686, 21);
}

/// From API level 29 on, the thread-local variables of ARMv7 and i686 are
/// those of ELF, which RYVEX does not compile there: the IR is refused,
/// with what to do.
#[test]
fn thread_locals_of_the_ir_for_armv7_and_i686_android_29_are_refused() {
    for arch in [Arch::Armv7, Arch::I686] {
        let Some(a) = Android::find(arch, 29) else { continue };
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/thread_local.c");
        let dir = TempDir::new(&format!("tls-refused-{}", arch.name()));
        let text = a.ir(&src, &["-O1", "-DSIDE_A"], &dir.path("side.ll")).unwrap();
        let e = a.import(&text).err().unwrap_or_else(|| panic!("{}: imported", a.name()));
        assert!(e.contains("below 29"), "{}: {e}", a.name());
    }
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
    for (triple, arch) in [("armv7-none-linux-androideabi21", Arch::Armv7), ("i686-linux-android21", Arch::I686)] {
        assert_eq!(ryvex_llvm::triple_target(triple), Some(Target::android(arch, 21)), "{triple}");
        assert!(ryvex_llvm::foreign_system(triple).is_none(), "{triple}");
    }
    for triple in ["mips64el-linux-android21", "loongarch64-linux-android"] {
        assert_eq!(ryvex_llvm::triple_target(triple), None, "{triple}");
        assert!(ryvex_llvm::foreign_system(triple).is_some(), "{triple}");
    }
    assert!(Target::android(Arch::X86_64, 21).emulated_tls() && !Target::android(Arch::X86_64, 21).elf_tls());
    assert!(!Target::android(Arch::X86_64, 29).emulated_tls() && Target::android(Arch::X86_64, 29).elf_tls());
    assert!(
        Target::android(Arch::Aarch64, 0).emulated_tls()
            && !Target::new(Arch::Aarch64, ryvex_codegen::Os::Linux).elf_tls()
    );
}
