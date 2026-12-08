//! Programs in C, C++ and Rust, turned into LLVM IR by their compilers,
//! imported, optimized and compiled by RYVEX, linked by the system's C
//! compiler, run, and compared with the same programs compiled by clang (or
//! rustc) alone. The tests are skipped, with a message, when the compilers are
//! missing.
//!
//! `RYVEX_LLVM_ONLY=name` runs only the programs whose file name contains
//! `name`.

use ryvex_codegen::{Arch, Backend};
use ryvex_ir::{Inst, Module, interp, verify};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-llvm-{name}-{}", std::process::id()));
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

fn run_tool(cmd: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{cmd} {}:\n{}", args.join(" "), String::from_utf8_lossy(&out.stderr)))
    }
}

/// Runs an executable: its standard output and its status. Retries while
/// another test holds the file open for writing (ETXTBSY).
fn run_exe(path: &Path) -> Result<(String, i32), String> {
    let mut tries = 0;
    loop {
        match Command::new(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(o) => return Ok((String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))),
        }
    }
}

fn sources(dir: &str, ext: &str) -> Vec<PathBuf> {
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(dir);
    let mut v: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    v.sort();
    v
}

/// The functions of the C library the interpreter knows.
const INTERP_BUILTINS: &[&str] = &[
    "memcpy", "memmove", "memset", "memcmp", "bcmp", "malloc", "calloc", "realloc", "free", "write", "putchar", "exit",
    "_exit", "abort",
];

/// Whether the module only calls functions the interpreter provides.
fn interpretable(m: &Module) -> bool {
    let mut ok = true;
    for f in &m.functions {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Call(name, ..) | Inst::Addr(name) = f.inst(v)
                && !m.defines(name)
                && !INTERP_BUILTINS.contains(&name.as_str())
            {
                ok = false;
            }
        }
    }
    for d in &m.data {
        ok &= d.relocs.iter().all(|r| m.defines(&r.symbol));
    }
    ok
}

/// Imports LLVM IR, checks it, and optimizes it.
fn import(text: &str, arch: ryvex_llvm::Arch) -> Result<(Module, Module), String> {
    let m = ryvex_llvm::import(text, arch).map_err(|e| format!("import: {e}"))?;
    verify::module(&m).map_err(|e| format!("verify: {e}"))?;
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    verify::module(&opt).map_err(|e| format!("verify after the optimizer: {e}"))?;
    Ok((m, opt))
}

/// What a test compiles: the compiler, its flags, and the linker.
struct Lang {
    compiler: &'static str,
    flags: &'static [&'static str],
    linker: &'static str,
}

const C: Lang = Lang { compiler: "clang", flags: &["-fno-stack-protector"], linker: "cc" };
const CPP: Lang =
    Lang { compiler: "clang++", flags: &["-fno-exceptions", "-fno-rtti", "-fno-stack-protector"], linker: "c++" };

/// Compiles a program with clang at `level`, through RYVEX and alone, and
/// compares what both executables print and return.
fn check_native(lang: &Lang, src: &Path, level: &str, dir: &TempDir) -> Result<String, String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    let src_s = src.to_str().unwrap();
    let levels: Vec<&str> = level.split(' ').collect();
    let level = level.replace(' ', "");
    let ll = dir.path(&format!("{name}{level}.ll"));
    let mut args: Vec<&str> = lang.flags.to_vec();
    args.extend(&levels);
    args.extend(["-S", "-emit-llvm", src_s, "-o", ll.to_str().unwrap()]);
    run_tool(lang.compiler, &args)?;
    let text = std::fs::read_to_string(&ll).unwrap();
    let (plain, opt) = import(&text, ryvex_llvm::Arch::X86_64)?;
    // The reference: the program compiled by clang alone.
    let reference = dir.path(&format!("{name}{level}-ref"));
    let mut args: Vec<&str> = lang.flags.to_vec();
    args.extend(&levels);
    args.extend([src_s, "-o", reference.to_str().unwrap(), "-lm"]);
    run_tool(lang.compiler, &args)?;
    let want = run_exe(&reference)?;
    let mut notes = String::new();
    // The interpreter, when the program needs nothing it lacks.
    if interpretable(&plain) {
        let main = plain.function("main").ok_or("no main")?;
        let args: Vec<u64> = if main.params.is_empty() { vec![] } else { vec![1, 0] };
        // Deep recursion in the interpreter needs a large stack.
        let m = plain.clone();
        let got = std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(move || interp::run(&m, "main", &args, 500_000_000))
            .unwrap()
            .join()
            .unwrap()
            .map_err(|e| format!("interpreter: {e}"))?;
        let got = (String::from_utf8_lossy(&got.stdout).into_owned(), (got.code & 0xff) as i32);
        if got != want {
            return Err(format!("interpreter: got {got:?}, want {want:?}"));
        }
        notes.push_str(" +interp");
    }
    for (what, m) in [("", &plain), ("-opt", &opt)] {
        let obj = ryvex_x64::X64.compile(m).map_err(|e| format!("x64: {e}"))?;
        let bytes = ryvex_codegen::elf::write_object(&obj).map_err(|e| format!("object: {e}"))?;
        let o = dir.path(&format!("{name}{level}{what}.o"));
        std::fs::write(&o, bytes).unwrap();
        let exe = dir.path(&format!("{name}{level}{what}"));
        run_tool(lang.linker, &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie", "-lm"])?;
        let got = run_exe(&exe)?;
        if got != want {
            return Err(format!("RYVEX{what}: got {got:?}, want {want:?}"));
        }
    }
    Ok(notes)
}

/// Imports the IR of a program for another target and compiles it to an object.
fn check_cross(lang: &Lang, arch: Arch, src: &Path, level: &str, dir: &TempDir) -> Result<(), String> {
    let name = src.file_stem().unwrap().to_string_lossy().into_owned();
    // The base ISAs RYVEX generates code for: some distributions make clang
    // assume the vector extensions (RVV, SVE) by default.
    let (target, backend): (&[&str], &dyn Backend) = match arch {
        Arch::Aarch64 => (&["--target=aarch64-linux-gnu", "-march=armv8-a"], &ryvex_a64::A64),
        Arch::Riscv64 => (&["--target=riscv64-linux-gnu", "-march=rv64gc"], &ryvex_rv64::Rv64),
        _ => unreachable!(),
    };
    let ll = dir.path(&format!("{name}{}-{}.ll", level.replace(' ', ""), arch.name()));
    let mut args: Vec<&str> = lang.flags.to_vec();
    args.extend(target);
    args.extend(level.split(' '));
    args.extend(["-S", "-emit-llvm", src.to_str().unwrap(), "-o", ll.to_str().unwrap()]);
    run_tool(lang.compiler, &args)?;
    let text = std::fs::read_to_string(&ll).unwrap();
    let (plain, opt) = import(&text, arch)?;
    for m in [&plain, &opt] {
        let obj = backend.compile(m).map_err(|e| format!("{}: {e}", arch.name()))?;
        ryvex_codegen::elf::write_object(&obj).map_err(|e| format!("object: {e}"))?;
    }
    Ok(())
}

/// Runs every program of `dir_name` natively on x86-64, or only compiles it for `arch`.
fn run_all(lang: &Lang, dir_name: &str, ext: &str, arch: Arch) {
    if !works(lang.compiler, &["--version"]) || !works(lang.linker, &["--version"]) {
        eprintln!("{} or {} is missing: skipped", lang.compiler, lang.linker);
        return;
    }
    let dir = TempDir::new(&format!("{dir_name}-{}", arch.name()));
    let mut failures = vec![];
    for src in sources(dir_name, ext) {
        let name = src.file_name().unwrap().to_string_lossy().into_owned();
        // `-g` checks that debug records and metadata attachments are skipped.
        for level in ["-O0", "-O2", "-O1 -g"] {
            let r = if arch == Arch::X86_64 {
                check_native(lang, &src, level, &dir)
            } else {
                check_cross(lang, arch, &src, level, &dir).map(|_| String::new())
            };
            match r {
                Ok(notes) => eprintln!("ok   {name} {level}{notes}"),
                Err(e) => {
                    eprintln!("FAIL {name} {level}: {e}");
                    failures.push(format!("{name} {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// `tests/linked/main.c`, imported, linked with `library.c` compiled by
/// `cc`: float variable arguments to the C library and to functions
/// compiled by `cc` (which read `%al`), directly and through pointers, a
/// variadic function of the program called back by the library, `stdout`
/// and `stderr`.
#[test]
fn c_program_linked_with_a_library_compiled_by_cc() {
    if !works(C.compiler, &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("clang or cc is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked");
    let (main_c, library_c) = (src.join("main.c"), src.join("library.c"));
    let (main_s, library_s) = (main_c.to_str().unwrap(), library_c.to_str().unwrap());
    let dir = TempDir::new("linked");
    let reference = dir.path("reference");
    run_tool("cc", &["-O0", "-w", main_s, library_s, "-o", reference.to_str().unwrap()]).unwrap();
    let want = run_exe(&reference).unwrap();
    let library = dir.path("library.o");
    run_tool("cc", &["-O0", "-c", library_s, "-o", library.to_str().unwrap()]).unwrap();
    for level in ["-O0", "-O2"] {
        let ll = dir.path(&format!("main{level}.ll"));
        let mut args: Vec<&str> = C.flags.to_vec();
        args.extend([level, "-S", "-emit-llvm", main_s, "-o", ll.to_str().unwrap()]);
        run_tool(C.compiler, &args).unwrap();
        let (plain, opt) = import(&std::fs::read_to_string(&ll).unwrap(), ryvex_llvm::Arch::X86_64).unwrap();
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let obj = ryvex_x64::X64.compile(m).unwrap();
            let o = dir.path(&format!("main{level}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            let exe = dir.path(&format!("main{level}{what}"));
            let (o, exe_s, lib) = (o.to_str().unwrap(), exe.to_str().unwrap(), library.to_str().unwrap());
            run_tool("cc", &[o, lib, "-o", exe_s, "-no-pie"]).unwrap();
            assert_eq!(run_exe(&exe).unwrap(), want, "{level}{what}");
        }
    }
}

/// `tests/linked/results.c`, imported from clang's IR for AArch64, linked by
/// `ld.lld` with `results_library.c` compiled by clang: structures larger
/// than 16 bytes returned across the two modules, their address in x8 (the
/// `sret` parameters of LLVM). A static executable without C library, run
/// under `qemu-aarch64`; the program checks its results and exits with 0.
#[test]
fn aarch64_structures_returned_through_x8() {
    let tools = [C.compiler, "ld.lld", "qemu-aarch64"];
    if tools.iter().any(|t| !works(t, &["--version"])) {
        eprintln!("clang, ld.lld or qemu-aarch64 is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked");
    let dir = TempDir::new("aarch64-sret");
    let flags = ["--target=aarch64-linux-gnu", "-march=armv8-a", "-ffreestanding", "-fno-stack-protector"];
    let library = dir.path("library.o");
    let lib_src = src.join("results_library.c");
    let mut args = flags.to_vec();
    args.extend(["-O1", "-c", lib_src.to_str().unwrap(), "-o", library.to_str().unwrap()]);
    run_tool(C.compiler, &args).unwrap();
    for level in ["-O0", "-O2"] {
        let ll = dir.path(&format!("results{level}.ll"));
        let main_src = src.join("results.c");
        let mut args = flags.to_vec();
        args.extend([level, "-S", "-emit-llvm", main_src.to_str().unwrap(), "-o", ll.to_str().unwrap()]);
        run_tool(C.compiler, &args).unwrap();
        let (plain, opt) = import(&std::fs::read_to_string(&ll).unwrap(), ryvex_llvm::Arch::Aarch64).unwrap();
        for (what, mut m) in [("", plain), ("-opt", opt)] {
            // The memory functions the code of clang may call.
            for mut f in ryvex_codegen::runtime::module().functions {
                if !m.defines(&f.name) {
                    f.linkage = ryvex_ir::Linkage::Export;
                    m.functions.push(f);
                }
            }
            let mut obj = ryvex_a64::A64.compile(&m).unwrap();
            obj.functions.insert(0, ryvex_a64::start(true));
            let o = dir.path(&format!("results{level}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            let exe = dir.path(&format!("results{level}{what}"));
            let (o, lib, exe_s) = (o.to_str().unwrap(), library.to_str().unwrap(), exe.to_str().unwrap());
            run_tool("ld.lld", &["-static", "-e", "_start", o, lib, "-o", exe_s]).unwrap();
            let out = Command::new("qemu-aarch64").arg(&exe).output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{level}{what}: the check that failed");
        }
    }
}

#[test]
fn c_programs() {
    run_all(&C, "c", "c", Arch::X86_64);
}

#[test]
fn c_programs_for_aarch64() {
    run_all(&C, "c", "c", Arch::Aarch64);
}

#[test]
fn c_programs_for_riscv64() {
    run_all(&C, "c", "c", Arch::Riscv64);
}

#[test]
fn cpp_programs() {
    run_all(&CPP, "cpp", "cpp", Arch::X86_64);
}

#[test]
fn cpp_programs_for_aarch64() {
    run_all(&CPP, "cpp", "cpp", Arch::Aarch64);
}

fn command_output(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// The rlib of a crate of the standard library (`core`...), for the linker:
/// the paths of panics the program never takes still name functions of core.
fn rlib(name: &str) -> Option<PathBuf> {
    let sysroot = command_output("rustc", &["--print", "sysroot"])?;
    let host = command_output("rustc", &["-vV"])?.lines().find_map(|l| l.strip_prefix("host: ").map(String::from))?;
    let dir = Path::new(&sysroot).join("lib/rustlib").join(host).join("lib");
    std::fs::read_dir(dir).ok()?.map(|e| e.ok().unwrap().path()).find(|p| {
        let f = p.file_name().unwrap().to_string_lossy().into_owned();
        f.starts_with(&format!("lib{name}-")) && f.ends_with(".rlib")
    })
}

/// A Rust program without the standard library: rustc writes its LLVM IR,
/// RYVEX compiles it, `cc` links it with libc and the rlib of core.
#[test]
fn rust_program() {
    if !works("rustc", &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("rustc or cc is missing: skipped");
        return;
    }
    let (Some(core), Some(builtins)) = (rlib("core"), rlib("compiler_builtins")) else {
        eprintln!("the rlib of core is missing: skipped");
        return;
    };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust/program.rs");
    let src = src.to_str().unwrap();
    let dir = TempDir::new("rust");
    let mut failures = vec![];
    for level in ["0", "1", "2", "s"] {
        let r = (|| -> Result<(), String> {
            let opt = format!("opt-level={level}");
            let common = [
                "--edition",
                "2024",
                "-C",
                "panic=abort",
                "-C",
                &opt,
                "-C",
                "overflow-checks=off",
                "-C",
                "debug-assertions=off",
            ];
            let ll = dir.path(&format!("program{level}.ll"));
            let mut args = common.to_vec();
            args.extend(["--crate-type=lib", "--emit=llvm-ir", src, "-o", ll.to_str().unwrap()]);
            run_tool("rustc", &args)?;
            let reference = dir.path(&format!("program{level}-ref"));
            let mut args = common.to_vec();
            args.extend([src, "-o", reference.to_str().unwrap(), "-C", "link-arg=-lc"]);
            run_tool("rustc", &args)?;
            let want = run_exe(&reference)?;
            let text = std::fs::read_to_string(&ll).unwrap();
            let (plain, opt) = import(&text, ryvex_llvm::Arch::X86_64)?;
            for (what, m) in [("", &plain), ("-opt", &opt)] {
                let obj = ryvex_x64::X64.compile(m).map_err(|e| format!("x64: {e}"))?;
                let bytes = ryvex_codegen::elf::write_object(&obj).map_err(|e| format!("object: {e}"))?;
                let o = dir.path(&format!("program{level}{what}.o"));
                std::fs::write(&o, bytes).unwrap();
                let exe = dir.path(&format!("program{level}{what}"));
                let (core, builtins) = (core.to_str().unwrap(), builtins.to_str().unwrap());
                run_tool("cc", &[o.to_str().unwrap(), core, builtins, "-o", exe.to_str().unwrap(), "-no-pie"])?;
                let got = run_exe(&exe)?;
                if got != want {
                    return Err(format!("RYVEX{what}: got {got:?}, want {want:?}"));
                }
            }
            Ok(())
        })();
        match r {
            Ok(()) => eprintln!("ok   program.rs -C opt-level={level}"),
            Err(e) => {
                eprintln!("FAIL program.rs -C opt-level={level}: {e}");
                failures.push(format!("opt-level={level}: {e}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
