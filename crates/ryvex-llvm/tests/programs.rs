//! Programs in C, C++ and Rust, turned into LLVM IR by their compilers,
//! imported, optimized and compiled by RYVEX, linked by the system's C
//! compiler, run, and compared with the same programs compiled by clang (or
//! rustc) alone. The tests are skipped, with a message, when the compilers are
//! missing.
//!
//! `RYVEX_LLVM_ONLY=name` runs only the programs whose file name contains
//! `name`. `RYVEX_LLVM_KEEP=1` keeps the directories of the tests, with
//! their objects and programs.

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
        if std::env::var("RYVEX_LLVM_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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

/// Imports LLVM IR, checks it, and optimizes it, with the data layout of
/// the target (the width of its pointers).
fn import(text: &str, arch: ryvex_llvm::Arch) -> Result<(Module, Module), String> {
    let m = ryvex_llvm::import(text, arch).map_err(|e| format!("import: {e}"))?;
    verify::module(&m).map_err(|e| format!("verify: {e}"))?;
    let mut opt = m.clone();
    ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, arch.data_layout());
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
        // Deep recursion in the interpreter needs a large stack. It has no
        // C library: `main` calls the static constructors.
        let mut m = plain.clone();
        ryvex_llvm::translate::structors_in_main(&mut m).map_err(|e| e.to_string())?;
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

/// Constructors and destructors of several priorities, the program
/// `windows/c/constructors.c` of ryvex-c in two halves: each from clang's
/// IR (at -O0 and -O2) imported by RYVEX or compiled by clang (-O2), in
/// every combination, linked by `cc` (GNU ld) and by `ld.lld`: they print
/// what clang's program prints, the importer writing the sections of each
/// priority as clang does (`.init_array.101`, `.fini_array.300`).
#[test]
fn constructors_and_destructors_mixed_with_objects_of_clang() {
    if !works(C.compiler, &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("clang or cc is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/windows/c/constructors.c");
    let src = src.to_str().unwrap();
    let dir = TempDir::new("structors");
    let mut linkers = vec![vec!["cc", "-no-pie"]];
    if works("ld.lld", &["--version"]) {
        linkers.push(vec!["clang", "-fuse-ld=lld", "-no-pie"]);
    }
    let link = |objects: [&Path; 2], name: &str| -> Vec<(String, i32)> {
        let objects = objects.map(|o| o.to_str().unwrap());
        let runs = linkers.iter().enumerate().map(|(i, linker)| {
            let exe = dir.path(&format!("{name}-{i}"));
            let args: Vec<&str> =
                linker[1..].iter().copied().chain(objects).chain(["-o", exe.to_str().unwrap()]).collect();
            run_tool(linker[0], &args).unwrap();
            run_exe(&exe).unwrap()
        });
        runs.collect()
    };
    let halves = ["-DFIRST", "-DSECOND"];
    let by_clang = halves.map(|half| {
        let o = dir.path(&format!("clang{half}.o"));
        run_tool(C.compiler, &["-O2", "-c", half, src, "-o", o.to_str().unwrap()]).unwrap();
        o
    });
    let want = link([&by_clang[0], &by_clang[1]], "clang");
    assert!(want.iter().all(|w| *w == want[0]) && want[0].1 == 0, "{want:?}");
    assert_eq!(want[0].0.lines().count(), 13, "{}", want[0].0);
    for level in ["-O0", "-O2"] {
        let by_ryvex = halves.map(|half| {
            let ll = dir.path(&format!("ryvex{half}{level}.ll"));
            run_tool(C.compiler, &[level, "-S", "-emit-llvm", half, src, "-o", ll.to_str().unwrap()]).unwrap();
            let (m, _) = import(&std::fs::read_to_string(&ll).unwrap(), ryvex_llvm::Arch::X86_64).unwrap();
            let obj = ryvex_x64::X64.compile(&m).unwrap();
            let o = ll.with_extension("o");
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            o
        });
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, half: usize| if ryvex { &by_ryvex[half] } else { &by_clang[half] };
            let name = format!("{level}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            for (got, linker) in link([pick(a, 0), pick(b, 1)], &name).iter().zip(&linkers) {
                assert_eq!(*got, want[0], "{name}, linked by {}", linker.join(" "));
            }
        }
    }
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

/// `tests/linked/vectors16.c`: vectors of 16 bytes between the importer and
/// clang, in both directions, on x86-64 (run here) and AArch64 (static
/// executables without C library, under `qemu-aarch64`): whole in one
/// vector register, then on the stack, as the C conventions pass them. Each
/// side imported from clang's IR at -O0 and -O2 (with the optimizer of
/// RYVEX) or compiled by clang, in the three combinations with RYVEX, prints
/// what the program of clang alone prints.
#[test]
fn vectors_of_16_bytes_cross_calls_whole() {
    sides_against_clang("vectors16.c", &[Arch::X86_64, Arch::Aarch64], 288);
}

/// The extensions of x86-64 a module allows: those of the `"target-cpu"`
/// and the `"target-features"` of each function defined, in a group of
/// attributes or written with it, that all have in common.
#[test]
fn the_processor_of_x86_64_is_read_from_the_attributes() {
    use ryvex_codegen::cpu::Features;
    let module = |attrs: &str, more: &str| {
        format!(
            "target triple = \"x86_64-unknown-linux-gnu\"
define i32 @f(i32 %x) #0 {{
  ret i32 %x
}}
define i32 @g(i32 %x) {more} {{
  ret i32 %x
}}
declare i32 @h(i32) #1
attributes #0 = {{ nounwind {attrs} \"tune-cpu\"=\"generic\" }}
attributes #1 = {{ \"target-features\"=\"+avx2\" }}
"
        )
    };
    let x64 = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    let cpu = |attrs: &str, more: &str| ryvex_llvm::import_for(&module(attrs, more), x64).unwrap().cpu;
    let sse41 = r#""target-cpu"="x86-64" "target-features"="+cmov,+cx8,+sse,+sse2,+sse3,+sse4.1,+ssse3,+x87""#;
    assert_eq!(cpu(sse41, "#0"), Features::BASELINE.with(Features::SSE4_1));
    // @g has nothing: the baseline for both.
    assert_eq!(cpu(sse41, ""), Features::BASELINE);
    let haswell = cpu(r#""target-cpu"="haswell""#, "#0");
    assert!(haswell == Features::of_cpu("haswell").unwrap() && haswell.has(Features::X86_64_V3));
    let without_avx = cpu(r#""target-cpu"="x86-64-v3" "target-features"="-avx""#, "#0");
    assert_eq!(without_avx, Features::X86_64_V3.without(Features::AVX));
    assert!(without_avx.has(Features::X86_64_V2) && !without_avx.has(Features::AVX2));
    // @g asks for more than @f: what @f has.
    assert_eq!(cpu(r#""target-cpu"="x86-64-v2""#, r#""target-cpu"="x86-64-v3""#), Features::X86_64_V2);
    let aarch64 = ryvex_codegen::Target::new(Arch::Aarch64, ryvex_codegen::Os::Linux);
    let text = module(r#""target-cpu"="haswell""#, "#0").replace("x86_64-unknown", "aarch64-unknown");
    assert_eq!(ryvex_llvm::import_for(&text, aarch64).unwrap().cpu, Features::BASELINE);
}

/// A function that asks for more than the others of its module says so in
/// the IR, and the others say what they have: one with AVX2 is not put in
/// one without, the other way it is. The vectors of 32 bytes that such a
/// function and another module would not pass alike are refused.
#[test]
fn a_function_for_a_better_processor_says_so() {
    use ryvex_codegen::{Os, Target};
    let text = "define i32 @plain(i32 %x) {
  %r = add i32 %x, 1
  ret i32 %r
}
define i32 @better(i32 %x) #0 {
  %r = call i32 @plain(i32 %x)
  ret i32 %r
}
define i32 @calls(i32 %x) {
  %r = call i32 @better(i32 %x)
  ret i32 %r
}
attributes #0 = { \"target-features\"=\"+avx2,+sse4.2,+avx512f\" }
";
    for arch in [Arch::X86_64, Arch::I686] {
        let imported = ryvex_llvm::import_for(text, Target::new(arch, Os::Linux)).unwrap();
        assert_eq!(imported.cpu.names(), "baseline");
        let mut m = imported.module;
        let cpu = |m: &ryvex_ir::Module, name: &str| m.functions.iter().find(|f| f.name == name).unwrap().cpu.clone();
        assert_eq!(cpu(&m, "plain").as_deref(), Some("baseline"));
        assert_eq!(cpu(&m, "better").as_deref(), Some("sse3,ssse3,sse4.1,sse4.2,popcnt,avx,avx2,crc32"));
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        let code = |name: &str| m.functions.iter().find(|f| f.name == name).unwrap().to_string();
        assert!(!code("better").contains("call") && code("calls").contains("call"), "{m}");
    }
    // Where all have the same, the module says it, not the functions.
    let same = text.replace(") {", ") #0 {");
    let imported = ryvex_llvm::import_for(&same, Target::new(Arch::X86_64, Os::Linux)).unwrap();
    assert!(imported.module.functions.iter().all(|f| f.cpu.is_none()));
    assert!(imported.cpu.has(ryvex_codegen::cpu::Features::AVX2));
    // Windows, where RYVEX passes such a vector by halves.
    let windows = Target::new(Arch::X86_64, Os::Windows);
    let shared = [
        "define <8 x float> @f() #0 {\n  ret <8 x float> zeroinitializer\n}",
        "define void @f(<4 x double> %x) #0 {\n  ret void\n}",
        "declare <8 x i32> @o()\ndefine void @f() #0 {\n  %r = call <8 x i32> @o()\n  ret void\n}",
        "declare void @o(...)\ndefine void @f() #0 {\n  call void (...) @o(<8 x i32> zeroinitializer)\n  ret void\n}",
    ];
    for text in shared {
        let avx = format!("{text}\nattributes #0 = {{ \"target-features\"=\"+avx\" }}\n");
        let e = ryvex_llvm::import_for(&avx, windows).unwrap_err();
        assert!(e.message.contains("a function made for AVX on Windows"), "{text}: {e}");
        ryvex_llvm::import_for(&avx.replace("+avx", "+sse4.2"), windows).unwrap();
        let ours = avx.replace("define", "define internal").replace("declare", "define internal");
        if !ours.contains("@o") {
            ryvex_llvm::import_for(&ours, windows).unwrap();
        }
    }
}

/// `"stackrealign"`, which clang `-mstackrealign` writes in the groups of
/// attributes of the functions, a key without a value: a module asks for
/// the stack realigned when one function it defines has it, written with
/// it or in a group; not when only a declaration has it, nor for the name
/// of a section.
#[test]
fn the_realignment_of_the_stack_is_read_from_the_attributes() {
    let module = |f: &str, g: &str| {
        format!(
            "target triple = \"i686-unknown-linux-gnu\"
define i32 @f(i32 %x) {f} {{
  ret i32 %x
}}
define i32 @g(i32 %x) {g} {{
  ret i32 %x
}}
declare i32 @h(i32) #1
attributes #0 = {{ noinline nounwind \"frame-pointer\"=\"all\" \"stackrealign\" \"target-cpu\"=\"pentium4\" }}
attributes #1 = {{ \"stackrealign\" }}
attributes #2 = {{ nounwind \"target-cpu\"=\"pentium4\" }}
"
        )
    };
    let realign = |f: &str, g: &str| {
        let m = ryvex_llvm::parse(&module(f, g)).unwrap();
        (ryvex_llvm::stack_realign(&m), m.functions[0].string_attr(&m, "target-cpu").map(str::to_string))
    };
    assert_eq!(realign("#0", "#2"), (true, Some("pentium4".into())));
    assert_eq!(realign("#2", "\"stackrealign\""), (true, Some("pentium4".into())));
    assert_eq!(realign("#2", "#2"), (false, Some("pentium4".into())));
    assert_eq!(realign("#2", "section \"stackrealign\""), (false, Some("pentium4".into())));
    let i686 = ryvex_codegen::Target::new(Arch::I686, ryvex_codegen::Os::Linux);
    assert!(ryvex_llvm::import_for(&module("#0", "#2"), i686).unwrap().stack_realign);
    assert!(!ryvex_llvm::import_for(&module("#2", "#2"), i686).unwrap().stack_realign);
}

/// The LLVM IR of the older versions of 32-bit ARM, which clang reads
/// from `arm-linux-gnueabi` (ARMv4T) or `armv6-...`, and of the soft-float
/// convention of ARMv7 Linux, is refused with the reason, not imported as
/// ARMv7-A with hard float; ARMv7-A with `gnueabihf` and Android are not.
#[test]
fn the_ir_of_the_older_arm_is_refused() {
    for (triple, why) in [
        ("armv4t-unknown-linux-gnueabi", "armv4t"),
        ("armv5e-unknown-linux-gnueabi", "armv5te"),
        ("armv6kz-unknown-linux-gnueabihf", "armv6kz"),
        ("armv4t-unknown-linux-android21", "armv4t"),
        ("armv7-unknown-linux-gnueabi", "core registers"),
    ] {
        assert_eq!(ryvex_llvm::triple_target(triple), None, "{triple}");
        let text = format!("target triple = \"{triple}\"\ndefine i32 @f() {{\n  ret i32 1\n}}\n");
        let armv7 = ryvex_codegen::Target::new(Arch::Armv7, ryvex_codegen::Os::Linux);
        let e = ryvex_llvm::import_for(&text, armv7).err().unwrap_or_else(|| panic!("{triple}: imported"));
        assert!(e.to_string().contains(why), "{triple}: {e}");
    }
    for triple in ["armv7-unknown-linux-gnueabihf", "thumbv7-unknown-linux-gnueabihf", "armv7-unknown-linux-android21"]
    {
        assert_eq!(ryvex_llvm::refused_arm(triple), None, "{triple}");
        assert_eq!(ryvex_llvm::triple_target(triple).map(|t| t.arch), Some(Arch::Armv7), "{triple}");
    }
}

/// rustc writes a triple `arm-...` for its targets of ARMv7-A, and the
/// version in the `"target-features"` of each function; those of its
/// targets of ARMv6 have the same triple and are refused, as is a module
/// where one function says another version, or none says one.
#[test]
fn the_arm_of_a_module_is_that_of_its_functions() {
    let says = |features: &str| match features {
        "" => "nounwind".to_string(),
        _ => format!("\"target-features\"=\"{features}\""),
    };
    let import = |triple: &str, f: &str, g: &str| {
        let text = format!(
            "target triple = \"{triple}\"\ndefine i32 @f() #0 {{\n  ret i32 1\n}}\ndefine i32 @g() #1 {{\n  ret i32 1\n}}\n\
             declare void @h()\nattributes #0 = {{ {} }}\nattributes #1 = {{ {} }}\n",
            says(f),
            says(g)
        );
        let target = ryvex_llvm::module_target(triple).unwrap_or_else(|| panic!("{triple}: no target"));
        assert_eq!(target.arch, Arch::Armv7, "{triple}");
        ryvex_llvm::import_for(&text, target).map(|_| ()).map_err(|e| e.to_string())
    };
    let (v7, v6) = ("+v7,+db,+dsp,+aclass,+perfmon,+vfp3d16,+thumb2", "+strict-align,+v6,+vfp2");
    for triple in ["arm-unknown-linux-gnueabihf", "arm-unknown-linux-musleabihf", "arm-none-linux-android"] {
        assert_eq!(import(triple, v7, v7), Ok(()), "{triple}");
        assert_eq!(import(triple, v7, ""), Ok(()), "{triple}");
        for (f, g) in [(v6, v6), (v7, v6), ("", ""), (v6, ""), (v7, "+v7,+rclass"), (v7, "+v7,+aclass,-v7")] {
            let e = import(triple, f, g).expect_err(triple);
            assert!(e.contains("RYVEX imports the LLVM IR of 32-bit ARM for ARMv7-A"), "{triple}: {e}");
        }
    }
    // The convention without registers of floats is still refused.
    for triple in ["arm-unknown-linux-gnueabi", "armv6-unknown-linux-gnueabihf", "arm-none-eabi"] {
        assert_eq!(ryvex_llvm::module_target(triple), None, "{triple}");
    }
}

/// Thumb-2 as clang `-mthumb` says it: a triple `thumbv7...` and
/// `+thumb-mode` among the `"target-features"` of the functions (which say
/// it alone with another triple, and `-thumb-mode` for A32); the triple
/// decides when the functions disagree. Only for ARMv7.
#[test]
fn thumb_is_read_from_the_triple_and_the_features() {
    let module = |triple: &str, f: &str, g: &str| {
        format!(
            "target triple = \"{triple}\"
define i32 @f(i32 %x) #{f} {{
  ret i32 %x
}}
define i32 @g(i32 %x) #{g} {{
  ret i32 %x
}}
attributes #0 = {{ nounwind \"target-cpu\"=\"generic\" \"target-features\"=\"+armv7-a,+thumb-mode,+vfp3d16\" }}
attributes #1 = {{ nounwind \"target-features\"=\"+armv7-a,-thumb-mode,+vfp3d16\" }}
attributes #2 = {{ nounwind }}
"
        )
    };
    let thumb =
        |triple: &str, f: &str, g: &str| ryvex_llvm::thumb_mode(&ryvex_llvm::parse(&module(triple, f, g)).unwrap());
    let (thumbv7, armv7) = ("thumbv7-unknown-linux-gnueabihf", "armv7-unknown-linux-gnueabihf");
    assert!(thumb(thumbv7, "0", "0"));
    assert!(thumb(thumbv7, "2", "2"));
    assert!(!thumb(thumbv7, "1", "1"));
    assert!(thumb(thumbv7, "0", "1"));
    assert!(thumb(armv7, "0", "2"));
    assert!(!thumb(armv7, "2", "2"));
    assert!(!thumb(armv7, "0", "1"));
    assert_eq!(ryvex_llvm::triple_target(thumbv7).map(|t| t.arch), Some(Arch::Armv7));
    let target = ryvex_llvm::triple_target(thumbv7).unwrap();
    assert!(ryvex_llvm::import_for(&module(thumbv7, "0", "0"), target).unwrap().thumb);
    assert!(!ryvex_llvm::import_for(&module(armv7, "2", "2"), target).unwrap().thumb);
}

/// The functions of `android/stack_protector.c` of ryvex-c that an
/// object calls `__stack_chk_fail` from, by the listing of `llvm-objdump
/// -dr`.
fn guarded(object: &Path) -> Result<std::collections::BTreeSet<String>, String> {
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
    let out = Command::new("llvm-objdump").arg("-dr").arg(object).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("llvm-objdump: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let mut function = String::new();
    let mut found = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((_, label)) = line.strip_suffix(">:").and_then(|l| l.split_once(" <")) {
            function = label.to_string();
        } else if line.contains("__stack_chk_fail") && GUARDED.contains(&function.as_str()) {
            found.insert(function.clone());
        }
    }
    Ok(found)
}

/// The stack protector clang asks for in its IR for x86-64 Linux (`ssp`,
/// `sspstrong` and `sspreq`, from `-fstack-protector`, `-strong` and
/// `-all`), on `android/stack_protector.c` of ryvex-c, natively: the
/// functions that call `__stack_chk_fail` in the objects of RYVEX are
/// those of clang's objects at the same level, from the IR of -O0 as is,
/// of -O2 as is and optimized, and of clang before its optimizer
/// (`-Xclang -disable-llvm-passes`) optimized by RYVEX, whose inliner
/// gives `fill`'s buffer to its caller as clang's does. With an array that
/// overflows, the program of the IR stops as clang's does.
#[test]
fn the_stack_protector_of_the_ir_is_clang_s() {
    let test = "the stack protector of the IR";
    if Arch::host() != Some(Arch::X86_64) || !cfg!(target_os = "linux") {
        eprintln!("{test}: for x86-64 Linux: skipped");
        return;
    }
    if !works("clang", &["--version"]) || !works("llvm-objdump", &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("{test}: no clang, llvm-objdump or cc: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/stack_protector.c");
    let src_s = src.to_str().unwrap();
    let dir = TempDir::new("stack-protector");
    let target = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    // The objects of RYVEX from the IR of clang with these flags: as it is
    // imported, and optimized; each with the stack protector.
    let ryvex = |flags: &[&str], name: &str| -> Result<[PathBuf; 2], String> {
        let ll = dir.path(&format!("{name}.ll"));
        let mut args = flags.to_vec();
        args.extend(["-S", "-emit-llvm", src_s, "-o", ll.to_str().unwrap()]);
        run_tool("clang", &args)?;
        let text = std::fs::read_to_string(&ll).unwrap();
        let (plain, opt) = import(&text, Arch::X86_64)?;
        let mut objects = vec![];
        for (what, mut m) in [("", plain), ("-opt", opt)] {
            ryvex_codegen::stack_protector::protect_module(&mut m, target);
            verify::module(&m).map_err(|e| format!("verify with the stack protector: {e}"))?;
            let obj = ryvex_x64::X64.compile(&m).map_err(|e| format!("x64: {e}"))?;
            let o = dir.path(&format!("{name}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).map_err(|e| e.to_string())?).unwrap();
            objects.push(o);
        }
        Ok([objects[0].clone(), objects[1].clone()])
    };
    let clang = |flags: &[&str]| -> Result<PathBuf, String> {
        let o = dir.path("clang.o");
        let mut args = flags.to_vec();
        args.extend(["-c", src_s, "-o", o.to_str().unwrap()]);
        run_tool("clang", &args)?;
        Ok(o)
    };
    let mut counts = vec![];
    for flag in ["-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all"] {
        let at_o0 = guarded(&clang(&["-O0", flag]).unwrap()).unwrap();
        let at_o2 = guarded(&clang(&["-O2", flag]).unwrap()).unwrap();
        assert!(at_o0.contains("fill") && at_o2.contains("inlines_a_buffer"), "{flag}: {at_o0:?} {at_o2:?}");
        let [plain, _] = ryvex(&["-O0", flag], "O0").unwrap();
        assert_eq!(guarded(&plain).unwrap(), at_o0, "{flag}: from the IR of -O0");
        let [plain, opt] = ryvex(&["-O2", flag], "O2").unwrap();
        assert_eq!(guarded(&plain).unwrap(), at_o2, "{flag}: from the IR of -O2");
        assert_eq!(guarded(&opt).unwrap(), at_o2, "{flag}: from the IR of -O2, optimized");
        let [_, opt] = ryvex(&["-O2", "-Xclang", "-disable-llvm-passes", flag], "unoptimized").unwrap();
        assert_eq!(guarded(&opt).unwrap(), at_o2, "{flag}: from the IR before clang's optimizer, optimized");
        counts.push(format!("{flag}: {} at -O0, {} at -O2", at_o0.len(), at_o2.len()));
    }
    for overflow in [false, true] {
        let mut flags = vec!["-O2", "-fstack-protector-strong"];
        if overflow {
            flags.push("-DOVERFLOW");
        }
        let reference = dir.path("reference");
        let mut args = flags.clone();
        args.extend([src_s, "-o", reference.to_str().unwrap()]);
        run_tool("clang", &args).unwrap();
        let want = run_exe(&reference).unwrap();
        assert_eq!(want.1 != 0, overflow, "{want:?}");
        for object in ryvex(&flags, "overflow").unwrap() {
            let exe = object.with_extension("exe");
            run_tool("cc", &[object.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie"]).unwrap();
            assert_eq!(run_exe(&exe).unwrap(), want, "{}: overflow {overflow}", object.display());
        }
    }
    eprintln!(
        "{test}: the functions protected as clang's ({}), the overflow stopped as clang stops it",
        counts.join(", ")
    );
}

/// The vectors of `simd.c`, `simd_lanes.c` and `simd32.c` of ryvex-c,
/// compiled by clang with `-msse4.1` and `-march=x86-64-v3` at -O0 and -O2
/// (as far as this processor has them): RYVEX reads the extensions in the
/// attributes of the IR and uses them, and its programs print what clang's
/// print. The vectors of 32 bytes of `simd32.c` cross calls in ymm
/// registers with AVX, in memory and in xmm0 and xmm1 without.
#[test]
fn vectors_with_the_extensions_clang_names() {
    use ryvex_codegen::cpu::{self, Features};
    let Some(native) = Features::native().filter(|_| Arch::host() == Some(Arch::X86_64)) else {
        eprintln!("skipped: not an x86-64");
        return;
    };
    if !works("clang", &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("skipped: clang or cc is missing");
        return;
    }
    let dir = TempDir::new("cpu");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/c");
    let x64 = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    let mut checked = 0;
    for (flag, features) in
        [("-msse4.1", Features::BASELINE.with(Features::SSE4_1)), ("-march=x86-64-v3", Features::X86_64_V3)]
    {
        if !native.has(features) {
            eprintln!("{flag}: this processor does not have it");
            continue;
        }
        for name in ["simd", "simd_lanes", "simd32"] {
            let src = root.join(format!("{name}.c"));
            let src = src.to_str().unwrap();
            for level in ["-O0", "-O2"] {
                let stem = format!("{name}{flag}{level}");
                let (ll, reference) = (dir.path(&format!("{stem}.ll")), dir.path(&format!("{stem}-ref")));
                let ll_s = ll.to_str().unwrap();
                run_tool("clang", &[flag, level, "-fno-stack-protector", "-S", "-emit-llvm", src, "-o", ll_s]).unwrap();
                run_tool("clang", &[flag, level, "-fno-stack-protector", src, "-o", reference.to_str().unwrap()])
                    .unwrap();
                let want = run_exe(&reference).unwrap();
                let imported = ryvex_llvm::import_for(&std::fs::read_to_string(&ll).unwrap(), x64).unwrap();
                assert_eq!(imported.cpu, features, "{stem}");
                let mut m = imported.module;
                ryvex_opt::optimize_for(&mut m, ryvex_opt::Level::O2, Arch::X86_64.data_layout());
                let obj = cpu::with(imported.cpu, || ryvex_x64::X64.compile(&m)).unwrap();
                let o = dir.path(&format!("{stem}.o"));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                let exe = dir.path(&stem);
                run_tool("cc", &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie"]).unwrap();
                assert_eq!(run_exe(&exe).unwrap(), want, "{stem}");
                checked += 1;
            }
        }
    }
    eprintln!("{checked} programs");
}

/// Whether this processor runs the code of clang for `-mavx2`
/// (`-march=x86-64-v4`: AVX-512 as well).
fn runs_here(flag: &str) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        match flag {
            "-mavx2" => std::arch::is_x86_feature_detected!("avx2"),
            _ => std::arch::is_x86_feature_detected!("avx512f") && std::arch::is_x86_feature_detected!("avx512vl"),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = flag;
        false
    }
}

/// The loads and stores under a mask that the vectorizer of clang writes
/// with `-mavx2` and `-march=x86-64-v4` at -O2 and -O3 (`@llvm.masked.load`,
/// `.store`, `.gather`, `.scatter`, and the vectors of addresses of a
/// `getelementptr` of vector indices): `tests/linked/masked.c`, whose
/// arrays end at a page that may not be touched, `sort.c` and `vla.c`, and
/// `vla.c` of ryvex-c. The IR imported, and optimized by RYVEX, prints what
/// clang's program prints.
#[test]
fn loads_and_stores_under_a_mask_of_the_vectorizer() {
    use ryvex_codegen::cpu;
    if Arch::host() != Some(Arch::X86_64) || !works("clang", &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("skipped: not an x86-64, or clang or cc is missing");
        return;
    }
    let dir = TempDir::new("masked");
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources = [
        here.join("tests/linked/masked.c"),
        here.join("tests/c/sort.c"),
        here.join("tests/c/vla.c"),
        here.join("../ryvex-c/tests/c/vla.c"),
    ];
    let x64 = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    let mut checked = 0;
    for flag in ["-mavx2", "-march=x86-64-v4"] {
        if !runs_here(flag) {
            eprintln!("{flag}: this processor does not have it");
            continue;
        }
        for (k, src) in sources.iter().enumerate() {
            let src = src.to_str().unwrap();
            for level in ["-O2", "-O3"] {
                let stem = format!("{k}{flag}{level}");
                let (ll, reference) = (dir.path(&format!("{stem}.ll")), dir.path(&format!("{stem}-ref")));
                let common = [flag, level, "-fno-stack-protector", "-w"];
                let mut args = common.to_vec();
                args.extend(["-S", "-emit-llvm", src, "-o", ll.to_str().unwrap()]);
                run_tool("clang", &args).unwrap();
                let text = std::fs::read_to_string(&ll).unwrap();
                assert!(k > 0 || text.contains("@llvm.masked."), "{stem}: no load or store under a mask");
                let mut args = common.to_vec();
                args.extend([src, "-o", reference.to_str().unwrap(), "-lm"]);
                run_tool("clang", &args).unwrap();
                let want = run_exe(&reference).unwrap();
                let imported = ryvex_llvm::import_for(&text, x64).unwrap();
                let plain = imported.module;
                verify::module(&plain).unwrap();
                let mut opt = plain.clone();
                ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, Arch::X86_64.data_layout());
                verify::module(&opt).unwrap();
                for (what, m) in [("", &plain), ("-opt", &opt)] {
                    let obj = cpu::with(imported.cpu, || ryvex_x64::X64.compile(m)).unwrap();
                    let o = dir.path(&format!("{stem}{what}.o"));
                    std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                    let exe = dir.path(&format!("{stem}{what}"));
                    run_tool("cc", &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie", "-lm"]).unwrap();
                    assert_eq!(run_exe(&exe).unwrap(), want, "{src} {flag} {level}{what}");
                    checked += 1;
                }
            }
        }
    }
    eprintln!("{checked} programs");
}

/// The functions of `<immintrin.h>` that clang has an intrinsic of the
/// processor for (`@llvm.x86.ssse3.pshuf.b.128`), `tests/processor/x86.c`:
/// with SSE alone, in the encodings of VEX for AVX2, and with the extensions
/// that x86-64-v3 leaves out. What each gives is what clang's program gives.
#[test]
fn intrinsics_of_x86() {
    use ryvex_codegen::cpu;
    if !runs_here("-mavx2") || !works("clang", &["--version"]) || !works("cc", &["--version"]) {
        eprintln!("skipped: not an x86-64 with AVX2, or clang or cc is missing");
        return;
    }
    let dir = TempDir::new("processor");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/processor/x86.c");
    let src = src.to_str().unwrap();
    let x64 = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    for (n, flags) in [&["-mssse3"][..], &["-march=x86-64-v3", "-maes", "-mpclmul", "-mxsave"]].iter().enumerate() {
        for level in ["-O0", "-O2"] {
            let stem = format!("{n}{level}");
            let (ll, reference) = (dir.path(&format!("{stem}.ll")), dir.path(&format!("{stem}-ref")));
            let mut args = flags.to_vec();
            args.extend([level, "-fno-stack-protector", src, "-o"]);
            let common = args.clone();
            args.extend([ll.to_str().unwrap(), "-S", "-emit-llvm"]);
            run_tool("clang", &args).unwrap();
            let mut args = common;
            args.push(reference.to_str().unwrap());
            run_tool("clang", &args).unwrap();
            let want = run_exe(&reference).unwrap();
            let text = std::fs::read_to_string(&ll).unwrap();
            assert!(text.contains("@llvm.x86."), "no intrinsic of the processor");
            let imported = ryvex_llvm::import_for(&text, x64).unwrap_or_else(|e| panic!("{stem}: {e}"));
            verify::module(&imported.module).unwrap();
            let mut opt = imported.module.clone();
            ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, Arch::X86_64.data_layout());
            for (what, m) in [("", &imported.module), ("-opt", &opt)] {
                let obj = cpu::with(imported.cpu, || ryvex_x64::X64.compile(m)).unwrap();
                let o = dir.path(&format!("{stem}{what}.o"));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                let exe = dir.path(&format!("{stem}{what}"));
                run_tool("cc", &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie"]).unwrap();
                let got = run_exe(&exe).unwrap();
                assert!(got == want, "{stem}{what}: {}", first_difference(&got.0, &want.0));
            }
        }
    }
}

/// The functions of `<arm_neon.h>` and `<arm_acle.h>` that clang has an
/// intrinsic of the processor for, `tests/processor/aarch64.c`, as
/// `x86.c` above, under QEMU.
#[test]
fn intrinsics_of_aarch64() {
    let tools = ["clang", "ld.lld", "qemu-aarch64"];
    if tools.iter().any(|t| !works(t, &["--version"])) {
        eprintln!("clang, ld.lld or qemu-aarch64 is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let (src, support) = (src.join("processor/aarch64.c"), src.join("linked/vectors16_support.c"));
    let dir = TempDir::new("processor_a64");
    let clang = |file: &Path, out: &str, args: &[&str]| -> PathBuf {
        let out = dir.path(out);
        let mut all = vec!["--target=aarch64-linux-gnu", "-march=armv8.6-a+crypto+sha3", "-ffreestanding"];
        all.extend(["-fno-stack-protector", "-w", file.to_str().unwrap(), "-o", out.to_str().unwrap()]);
        all.extend(args);
        run_tool("clang", &all).unwrap();
        out
    };
    let around = clang(&support, "support.o", &["-O1", "-c"]);
    let printed = |object: &Path, name: &str| -> String {
        let exe = dir.path(name);
        let args = [object, &around].map(|o| o.to_str().unwrap());
        run_tool("ld.lld", &[args[0], args[1], "-o", exe.to_str().unwrap(), "-static", "-e", "_start"]).unwrap();
        let out = Command::new("qemu-aarch64").args(["-cpu", "max"]).arg(&exe).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{name}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for level in ["-O0", "-O2"] {
        let want = printed(&clang(&src, &format!("ref{level}.o"), &[level, "-c"]), &format!("ref{level}"));
        assert!(want.lines().count() > 2000, "{}", want.lines().count());
        let ll = clang(&src, &format!("a{level}.ll"), &[level, "-S", "-emit-llvm"]);
        let text = std::fs::read_to_string(&ll).unwrap();
        assert!(text.contains("@llvm.aarch64."), "no intrinsic of the processor");
        let (plain, opt) = import(&text, Arch::Aarch64).unwrap();
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let o = dir.path(&format!("a{level}{what}.o"));
            let obj = ryvex_a64::A64.compile(m).unwrap();
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            let got = printed(&o, &format!("a{level}{what}"));
            assert!(got == want, "{level}{what}: {}", first_difference(&got, &want));
        }
    }
}

/// `llvm.fptosi.sat` and `llvm.fptoui.sat` to `i128`: the bounds past them,
/// and 0 of a NaN.
#[test]
fn floats_to_i128_that_saturate() {
    if !works("cc", &["--version"]) || !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: not an x86-64, or cc is missing");
        return;
    }
    let (min, max) = (i128::MIN, i128::MAX);
    // 0xFFFFFF00 in the high word of the greatest `float`.
    let greatest = -(1i128 << 104);
    let cases: &[(&str, &str, i128, i128)] = &[
        ("double", "-1.5", -1, 0),
        ("double", "1.0e30", 1e30 as i128, 1e30 as i128),
        ("double", "0x47E0000000000000", max, min),
        ("double", "0xC7E0000000000000", min, 0),
        ("double", "0xC7F0000000000000", min, 0),
        ("double", "0x47F0000000000000", max, -1),
        ("double", "0x7FF0000000000000", max, -1),
        ("double", "0xFFF0000000000000", min, 0),
        ("double", "0x7FF8000000000000", 0, 0),
        ("float", "7.0", 7, 7),
        ("float", "0x47EFFFFFE0000000", max, greatest),
        ("float", "0x7FF0000000000000", max, -1),
        ("float", "0xFFF0000000000000", min, 0),
        ("float", "0x7FF8000000000000", 0, 0),
    ];
    let (mut functions, mut body, mut n) = (String::new(), String::new(), 0);
    for &(ty, x, signed, unsigned) in cases {
        let bits = if ty == "float" { 32 } else { 64 };
        for (op, want) in [("fptosi", signed), ("fptoui", unsigned)] {
            functions += &format!(
                "define i32 @f{n}({ty} %x) noinline {{\n  %v = call i128 @llvm.{op}.sat.i128.f{bits}({ty} %x)\n  \
                 %c = icmp ne i128 %v, {want}\n  %r = zext i1 %c to i32\n  ret i32 %r\n}}\n"
            );
            // The number of the last case that is wrong, from 1.
            let before = if n == 0 { "0".to_string() } else { format!("%s{}", n - 1) };
            body += &format!(
                "  %r{n} = call i32 @f{n}({ty} {x})\n  %w{n} = icmp ne i32 %r{n}, 0\n  \
                 %s{n} = select i1 %w{n}, i32 {}, i32 {before}\n",
                n + 1
            );
            n += 1;
        }
    }
    let text = format!("{functions}define i32 @main() {{\n{body}  ret i32 %s{}\n}}\n", n - 1);
    let dir = TempDir::new("saturate");
    let (plain, optimized) = import(&text, Arch::X86_64).unwrap();
    for (name, m) in [("plain", &plain), ("optimized", &optimized)] {
        let (o, exe) = (dir.path(&format!("{name}.o")), dir.path(name));
        let obj = ryvex_x64::X64.compile(m).unwrap();
        std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
        run_tool("cc", &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie"]).unwrap();
        assert_eq!(run_exe(&exe).unwrap().1, 0, "{name}: {text}");
    }
}

/// x86-64: vectors of integers of 8 bytes or less between a module RYVEX
/// makes and one clang makes, as arguments, results and members of a result,
/// in the low bytes of a register of SSE: rustc passes the masks of
/// `core::simd` so.
#[test]
fn small_vectors_of_integers_cross_calls_in_sse_registers() {
    if !works("clang", &["--version"]) || !works("cc", &["--version"]) || !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: not an x86-64, or clang or cc is missing");
        return;
    }
    let types = ["<8 x i8>", "<4 x i8>", "<2 x i8>", "<4 x i16>", "<2 x i16>", "<2 x i32>"];
    let triple = "target triple = \"x86_64-unknown-linux-gnu\"\n";
    let (mut callee, mut caller, mut body) = (triple.to_string(), triple.to_string(), String::new());
    for (i, ty) in types.iter().enumerate() {
        let head = format!("{ty} @f{i}({ty} %a, i32 %n, {ty} %b, double %d)");
        let pair = format!("{{ {ty}, {ty} }} @g{i}({ty} %a, {ty} %b)");
        callee += &format!(
            "define {head} {{\n  %s = shl {ty} %b, splat ({0} 1)\n  %r = sub {ty} %a, %s\n  ret {ty} %r\n}}\n\
             define {pair} {{\n  %x = insertvalue {{ {ty}, {ty} }} poison, {ty} %b, 0\n  \
             %y = insertvalue {{ {ty}, {ty} }} %x, {ty} %a, 1\n  ret {{ {ty}, {ty} }} %y\n}}\n",
            &ty[5..ty.len() - 1],
        );
        caller += &format!("declare {head}\ndeclare {pair}\n@v{i} = global {ty} zeroinitializer\n");
        let n = ty[1..2].parse::<u32>().unwrap();
        let e = &ty[5..ty.len() - 1];
        let list = |from: u32| (0..n).map(|k| format!("{e} {}", 7 * k + from)).collect::<Vec<_>>().join(", ");
        body += &format!(
            "  store volatile {ty} <{}>, ptr @v{i}\n  %a{i} = load volatile {ty}, ptr @v{i}\n  \
             %r{i} = call {ty} @f{i}({ty} %a{i}, i32 1, {ty} <{}>, double 1.0)\n  \
             %p{i} = call {{ {ty}, {ty} }} @g{i}({ty} %r{i}, {ty} %a{i})\n  \
             %x{i} = extractvalue {{ {ty}, {ty} }} %p{i}, 0\n  %y{i} = extractvalue {{ {ty}, {ty} }} %p{i}, 1\n  \
             %z{i} = xor {ty} %x{i}, %y{i}\n",
            list(3),
            list(90),
        );
        for k in 0..n {
            body += &format!(
                "  %e{i}.{k} = extractelement {ty} %z{i}, i32 {k}\n  %w{i}.{k} = sext {e} %e{i}.{k} to i64\n  \
                 call i32 (ptr, ...) @printf(ptr @text, i64 %w{i}.{k})\n"
            );
        }
    }
    caller += "@text = constant [5 x i8] c\"%ld\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\n";
    caller += &format!("define i32 @main() {{\n{body}  ret i32 0\n}}\n");
    calls_of_clang("small_vectors", &callee, &caller, 22);
}

/// x86-64: two modules, `caller` that has `main` and `callee`, each compiled
/// by clang and by RYVEX: every pair prints the `lines` lines of the one
/// clang compiles alone.
fn calls_of_clang(name: &str, callee: &str, caller: &str, lines: usize) {
    let dir = TempDir::new(name);
    let mut objects = vec![];
    for (name, text) in [("callee", callee), ("caller", caller)] {
        let ll = dir.path(&format!("{name}.ll"));
        std::fs::write(&ll, text).unwrap();
        let theirs = dir.path(&format!("{name}-clang.o"));
        run_tool("clang", &["-O1", "-w", "-c", ll.to_str().unwrap(), "-o", theirs.to_str().unwrap()]).unwrap();
        let (plain, optimized) = import(text, Arch::X86_64).unwrap();
        let mut all = vec![theirs];
        for (level, m) in [("plain", &plain), ("optimized", &optimized)] {
            let ours = dir.path(&format!("{name}-{level}.o"));
            let obj = ryvex_x64::X64.compile(m).unwrap();
            std::fs::write(&ours, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            all.push(ours);
        }
        objects.push(all);
    }
    let run = |i: usize, j: usize| {
        let exe = dir.path(&format!("{i}{j}"));
        let (a, b) = (objects[0][i].to_str().unwrap(), objects[1][j].to_str().unwrap());
        run_tool("cc", &[a, b, "-o", exe.to_str().unwrap(), "-no-pie"]).unwrap();
        run_exe(&exe).unwrap()
    };
    let want = run(0, 0);
    assert_eq!(want.0.lines().count(), lines);
    for (i, j) in [(0, 1), (0, 2), (1, 0), (2, 0), (1, 1), (2, 2)] {
        assert_eq!(run(i, j), want, "{i} {j}");
    }
}

/// x86-64: the vectors of 8 bytes or less that find no register of SSE left
/// take 16 bytes of the stack each, aligned, as LLVM passes them: named and
/// variable, among values of 8 bytes.
#[test]
fn small_vectors_cross_calls_on_the_stack() {
    if !works("clang", &["--version"]) || !works("cc", &["--version"]) || !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: not an x86-64, or clang or cc is missing");
        return;
    }
    let types = [("<2 x float>", 8), ("<8 x i8>", 8), ("<4 x i8>", 4), ("<2 x i32>", 8), ("<2 x half>", 4)];
    let triple = "target triple = \"x86_64-unknown-linux-gnu\"\n";
    let (mut callee, mut caller, mut body) = (triple.to_string(), triple.to_string(), String::new());
    caller += "@text = constant [6 x i8] c\"%llx\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\n";
    caller += "@bits = global i64 u0x4142434445464748\n";
    let doubles = |name: &str| (0..7).map(|k| format!("double {name}{k}")).collect::<Vec<_>>().join(", ");
    for (i, (ty, size)) in types.iter().enumerate() {
        for (kind, rest) in [("n", ""), ("v", ", ...")] {
            // The last register, then the stack: `a` is in xmm7.
            callee += &format!(
                "define void @{kind}{i}(ptr %to, {}, {ty} %a, {ty} %b, i64 %n, double %d, {ty} %c{rest}) {{\n",
                doubles("%x")
            );
            for (k, x) in [("a", ty.to_string()), ("b", ty.to_string()), ("c", ty.to_string()), ("d", "double".into())]
                .into_iter()
                .enumerate()
                .map(|(k, (x, t))| (k, format!("{t} %{x}")))
            {
                callee += &format!("  %p{k} = getelementptr i64, ptr %to, i64 {k}\n  store {x}, ptr %p{k}, align 1\n");
            }
            callee += "  ret void\n}\n";
            caller += &format!(
                "declare void @{kind}{i}(ptr, {}, {ty}, {ty}, i64, double, {ty}{rest})\n",
                ["double"; 7].join(", ")
            );
            let t = format!("{kind}{i}");
            let signature = if rest.is_empty() {
                "void".to_string()
            } else {
                format!("void (ptr, {}, {ty}, {ty}, i64, double, {ty}, ...)", ["double"; 7].join(", "))
            };
            body += &format!("  %to{t} = alloca [4 x i64]\n  store [4 x i64] zeroinitializer, ptr %to{t}\n");
            for (x, by) in [("a", 1u64), ("b", 3), ("c", 7)] {
                body += &format!(
                    "  %w{x}{t} = load volatile i{0}, ptr @bits\n  %m{x}{t} = mul i{0} %w{x}{t}, {by}\n  \
                     %{x}{t} = bitcast i{0} %m{x}{t} to {ty}\n",
                    8 * size
                );
            }
            body += &format!(
                "  call {signature} @{t}(ptr %to{t}, {}, {ty} %a{t}, {ty} %b{t}, i64 5, double 2.5, {ty} %c{t})\n",
                (0..7).map(|k| format!("double {k}.0")).collect::<Vec<_>>().join(", ")
            );
            for k in 0..4 {
                body += &format!(
                    "  %q{k}{t} = getelementptr i64, ptr %to{t}, i64 {k}\n  %r{k}{t} = load i64, ptr %q{k}{t}\n  \
                     call i32 (ptr, ...) @printf(ptr @text, i64 %r{k}{t})\n"
                );
            }
        }
    }
    caller += &format!("define i32 @main() {{\n{body}  ret i32 0\n}}\n");
    calls_of_clang("stack_vectors", &callee, &caller, 4 * 2 * types.len());
}

/// The vectors RYVEX passes by their elements and LLVM otherwise are refused
/// between two modules, as arguments and as results, alone and in an
/// aggregate; within a module they are not. Those of an aggregate that is an
/// argument are passed as they are alone, whole on x86-64 and AArch64.
#[test]
fn vectors_passed_otherwise_than_llvm_are_refused() {
    let cases: &[(&str, &[Arch])] = &[
        (
            "<4 x i8>",
            &[
                Arch::Aarch64,
                Arch::Riscv64,
                Arch::S390x,
                Arch::Loongarch64,
                Arch::Mips64el,
                Arch::Sparc64,
                Arch::Ppc64le,
            ],
        ),
        ("<2 x i64>", &[Arch::Riscv64, Arch::S390x, Arch::Loongarch64, Arch::Mips64el, Arch::Sparc64, Arch::Ppc64le]),
        ("<1 x i32>", &[Arch::Aarch64, Arch::S390x]),
        ("{ <2 x i64> }", &[Arch::X86_64, Arch::S390x, Arch::I686]),
        ("{ float, <2 x i64> }", &[Arch::X86_64, Arch::Aarch64]),
        ("{ <2 x float>, i32 }", &[Arch::Aarch64, Arch::I686]),
    ];
    for (ty, archs) in cases {
        for &arch in *archs {
            for (what, given, text) in [
                ("a result", true, format!("define {ty} @f(ptr %p) {{\n  %x = load {ty}, ptr %p\n  ret {ty} %x\n}}\n")),
                ("an argument", true, format!("define void @f({ty} %x) {{\n  ret void\n}}\n")),
                (
                    "a result",
                    true,
                    format!("declare {ty} @g()\ndefine void @f(ptr %p) {{\n  %x = call {ty} @g()\n  ret void\n}}\n"),
                ),
                (
                    "",
                    false,
                    format!(
                        "define internal {ty} @g(ptr %p) {{\n  %x = load {ty}, ptr %p\n  ret {ty} %x\n}}\n\
                         define void @f(ptr %p) {{\n  %x = call {ty} @g(ptr %p)\n  store {ty} %x, ptr %p\n  ret void\n}}\n"
                    ),
                ),
            ] {
                let got = ryvex_llvm::import(&text, arch);
                // A target of 32 bits takes no vector in a call at all.
                let words32 = arch == Arch::I686 && (ty.starts_with('<') || what == "an argument");
                let whole =
                    what == "an argument" && ty.starts_with('{') && matches!(arch, Arch::X86_64 | Arch::Aarch64);
                let given = given && !whole;
                match got {
                    Err(e) => assert!(given && e.message.contains(what) || words32, "{}: {text}{e}", arch.name()),
                    Ok(_) => assert!(!given, "{} takes {text}", arch.name()),
                }
            }
        }
    }
    let windows = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Windows);
    let text =
        "define { <2 x float> } @f(ptr %p) {\n  %x = load { <2 x float> }, ptr %p\n  ret { <2 x float> } %x\n}\n";
    let e = ryvex_llvm::import_for(text, windows).expect_err("refused");
    assert!(e.message.contains("a result of type"), "{e}");
}

/// `tests/linked/vectors8.c`, as `vectors16.c` on AArch64: vectors of 8
/// bytes in `d` registers then in 8 bytes of the stack, homogeneous
/// aggregates of vectors of 8 and of 16 bytes in vector registers in a row
/// or whole on the stack, as arguments and results, named and variable,
/// and the operations of NEON on vectors of 8 bytes.
#[test]
fn vectors_of_8_bytes_cross_calls_in_d_registers() {
    sides_against_clang("vectors8.c", &[Arch::Aarch64], 588);
}

/// The two sides of a file of `tests/linked`, with `vectors16_support.c`
/// around, on each architecture: compiled by clang, then imported by
/// RYVEX at -O0 and -O2 for one side or both. Every program prints the
/// `lines` lines of the one clang compiles alone, the same on every
/// architecture.
fn sides_against_clang(file: &str, archs: &[Arch], lines: usize) {
    let tools = [C.compiler, "cc", "ld.lld", "qemu-aarch64"];
    if tools.iter().any(|t| !works(t, &["--version"])) {
        eprintln!("clang, cc, ld.lld or qemu-aarch64 is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked");
    let (sides, support) = (src.join(file), src.join("vectors16_support.c"));
    let dir = TempDir::new(file.trim_end_matches(".c"));
    let mut want = None;
    for &arch in archs {
        let flags: &[&str] = match arch {
            Arch::X86_64 => &["-ffreestanding", "-fno-stack-protector", "-w"],
            _ => &["--target=aarch64-linux-gnu", "-march=armv8-a", "-ffreestanding", "-fno-stack-protector", "-w"],
        };
        let clang = |file: &Path, out: &str, args: &[&str]| -> PathBuf {
            let out = dir.path(&format!("{}-{out}", arch.name()));
            let mut all = flags.to_vec();
            all.extend(args);
            all.extend([file.to_str().unwrap(), "-o", out.to_str().unwrap()]);
            run_tool(C.compiler, &all).unwrap();
            out
        };
        let around = clang(&support, "support.o", &["-O1", "-c"]);
        let link = |objects: [&Path; 2], name: &str| -> String {
            let exe = dir.path(&format!("{}-{name}", arch.name()));
            let mut args: Vec<&str> = objects.iter().map(|o| o.to_str().unwrap()).collect();
            args.extend([around.to_str().unwrap(), "-o", exe.to_str().unwrap()]);
            let out = if arch == Arch::X86_64 {
                run_tool("cc", &args).unwrap();
                Command::new(&exe).output().unwrap()
            } else {
                args.extend(["-static", "-e", "_start"]);
                run_tool("ld.lld", &args).unwrap();
                Command::new("qemu-aarch64").arg(&exe).output().unwrap()
            };
            assert_eq!(out.status.code(), Some(0), "{name} for {}", arch.name());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let by_clang = [clang(&sides, "a.o", &["-O1", "-c", "-DSIDE_A"]), clang(&sides, "b.o", &["-O1", "-c"])];
        let printed = link([&by_clang[0], &by_clang[1]], "clang");
        assert_eq!(printed.lines().count(), lines, "{printed}");
        // The architectures print the same.
        assert_eq!(want.get_or_insert_with(|| printed.clone()), &printed);
        for level in ["-O0", "-O2"] {
            let mut by_ryvex = vec![];
            for (side, define) in [("a", &["-DSIDE_A"][..]), ("b", &[])] {
                let mut args = vec![level, "-S", "-emit-llvm"];
                args.extend(define);
                let ll = clang(&sides, &format!("{side}{level}.ll"), &args);
                let (plain, opt) = import(&std::fs::read_to_string(&ll).unwrap(), arch).unwrap();
                let backend: &dyn Backend = if arch == Arch::X86_64 { &ryvex_x64::X64 } else { &ryvex_a64::A64 };
                let obj = backend.compile(if level == "-O2" { &opt } else { &plain }).unwrap();
                let o = dir.path(&format!("{}-{side}{level}.o", arch.name()));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                by_ryvex.push(o);
            }
            for (a, b) in [(true, false), (false, true), (true, true)] {
                let name = format!("{}{}{level}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
                let pick =
                    |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
                let got = link([&pick(a, 0), &pick(b, 1)], &name);
                assert!(got == printed, "{name} for {}: {}", arch.name(), first_difference(&got, &printed));
            }
        }
    }
}

/// A Linux target this machine has no C library for: the target and the
/// flags of clang, and the emulator its programs run under. They are static
/// executables linked by `ld.lld`: the code of RYVEX with objects of clang.
struct Bare {
    arch: Arch,
    clang: &'static [&'static str],
    qemu: &'static str,
}

const LOONGARCH64: Bare =
    Bare { arch: Arch::Loongarch64, clang: &["--target=loongarch64-unknown-linux-gnu"], qemu: "qemu-loongarch64" };
const PPC64LE: Bare =
    Bare { arch: Arch::Ppc64le, clang: &["--target=powerpc64le-unknown-linux-gnu"], qemu: "qemu-ppc64le" };
// ELFv2, which clang takes for big-endian PowerPC64 with musl and which
// RYVEX implements: the triple of glibc would be ELFv1.
const PPC64: Bare =
    Bare { arch: Arch::Ppc64, clang: &["--target=powerpc64-unknown-linux-gnu", "-mabi=elfv2"], qemu: "qemu-ppc64" };
const SPARC64: Bare =
    Bare { arch: Arch::Sparc64, clang: &["--target=sparc64-unknown-linux-gnu"], qemu: "qemu-sparc64" };
const MIPS64EL: Bare =
    Bare { arch: Arch::Mips64el, clang: &["--target=mips64el-unknown-linux-gnuabi64"], qemu: "qemu-mips64el" };
const MIPS64: Bare =
    Bare { arch: Arch::Mips64, clang: &["--target=mips64-unknown-linux-gnuabi64"], qemu: "qemu-mips64" };
const S390X: Bare =
    Bare { arch: Arch::S390x, clang: &["--target=s390x-unknown-linux-gnu", "-march=z196"], qemu: "qemu-s390x" };
// x86-64 itself, which runs its programs: static ones, as for the others.
const X86_64: Bare = Bare { arch: Arch::X86_64, clang: &["--target=x86_64-linux-gnu"], qemu: "qemu-x86_64" };
// The base ISAs RYVEX generates code for, as in `check_cross`.
const AARCH64: Bare =
    Bare { arch: Arch::Aarch64, clang: &["--target=aarch64-linux-gnu", "-march=armv8-a"], qemu: "qemu-aarch64" };
const RISCV64: Bare =
    Bare { arch: Arch::Riscv64, clang: &["--target=riscv64-linux-gnu", "-march=rv64gc"], qemu: "qemu-riscv64" };
// The targets of 32-bit pointers, as RYVEX has them: i686 (run by an
// x86-64 Linux host itself), RISC-V 32 with the D extension and the ILP32D
// convention, ARMv7 in A32 with VFPv3-D16 and the hard-float EABI.
const I686: Bare = Bare { arch: Arch::I686, clang: &["--target=i686-linux-gnu", "-fno-pic"], qemu: "qemu-i386" };
const RISCV32: Bare = Bare {
    arch: Arch::Riscv32,
    clang: &["--target=riscv32-unknown-linux-gnu", "-march=rv32imafd", "-mabi=ilp32d", "-fno-pic", "-mno-relax"],
    qemu: "qemu-riscv32",
};
const ARMV7: Bare = Bare {
    arch: Arch::Armv7,
    clang: &["--target=armv7-unknown-linux-gnueabihf", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm", "-fno-pic"],
    qemu: "qemu-arm",
};

/// What every C file of these tests is compiled with: no C library, no
/// function of one called in place of a loop, and a `long double` of 64
/// bits (the one of these targets has 128, which RYVEX refuses and which
/// clang computes with a library the tests do not have).
const BARE_FLAGS: [&str; 6] =
    ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w", "-Xclang", "-mlong-double-64"];

impl Bare {
    fn backend(&self) -> &'static dyn Backend {
        match self.arch {
            Arch::Loongarch64 => &ryvex_la64::La64,
            Arch::Ppc64le => &ryvex_ppc64::Ppc64,
            Arch::Ppc64 => &ryvex_ppc64::Ppc64be,
            Arch::Sparc64 => &ryvex_sparc64::Sparc64,
            Arch::Mips64el => &ryvex_mips64::Mips64el,
            Arch::Mips64 => &ryvex_mips64::Mips64,
            Arch::S390x => &ryvex_s390x::S390x,
            Arch::Aarch64 => &ryvex_a64::A64,
            Arch::Riscv64 => &ryvex_rv64::Rv64,
            Arch::I686 => &ryvex_x86::I686,
            Arch::Riscv32 => &ryvex_rv32::Rv32,
            Arch::Armv7 => &ryvex_armv7::Armv7,
            Arch::X86_64 => &ryvex_x64::X64,
            _ => unreachable!(),
        }
    }

    /// Whether its pointers, its `long` and its `size_t` have 32 bits.
    fn ilp32(&self) -> bool {
        self.arch.pointer_bits() == 32
    }

    /// The emulator its programs run under: none for x86-64 and i686 on an
    /// x86-64 Linux host, which runs them itself.
    fn emulator(&self) -> Option<&'static str> {
        let native =
            matches!(self.arch, Arch::I686 | Arch::X86_64) && cfg!(all(target_arch = "x86_64", target_os = "linux"));
        (!native).then_some(self.qemu)
    }

    /// The entry of a program, which calls `main` and leaves with what it
    /// returns.
    fn start(&self) -> ryvex_codegen::CompiledFunction {
        match self.arch {
            Arch::Loongarch64 => ryvex_la64::start(true),
            Arch::Ppc64le => ryvex_ppc64::start(true),
            Arch::Ppc64 => ryvex_ppc64::start_in(self.arch.byte_order(), true),
            Arch::Sparc64 => ryvex_sparc64::start(true),
            Arch::Mips64el | Arch::Mips64 => ryvex_mips64::start_in(self.arch.byte_order(), true),
            Arch::S390x => ryvex_s390x::start(true),
            Arch::Aarch64 => ryvex_a64::start(true),
            Arch::Riscv64 => ryvex_rv64::start(true),
            Arch::I686 => ryvex_x86::start(true),
            Arch::Riscv32 => ryvex_rv32::start(true),
            Arch::Armv7 => ryvex_armv7::start(true),
            Arch::X86_64 => ryvex_x64::start(true),
            _ => unreachable!(),
        }
    }

    /// The clang that writes the objects of reference and the IR, if it,
    /// the linker and the emulator are there; says which one is not. For a
    /// target the code generator of `clang` lacks, both are those of
    /// another clang of this machine.
    fn tools(&self, test: &str, dir: &TempDir) -> Option<&'static str> {
        let missing = [C.compiler, "ld.lld"].into_iter().chain(self.emulator()).find(|t| !works(t, &["--version"]));
        if let Some(tool) = missing {
            eprintln!("{test} for {}: no {tool}: skipped", self.arch.name());
            return None;
        }
        let empty = dir.path("empty.c");
        std::fs::write(&empty, "").unwrap();
        let generates = |cc: &&str| {
            works(cc, &[self.clang[0], "-c", empty.to_str().unwrap(), "-o", dir.path("empty.o").to_str().unwrap()])
        };
        let cc = [C.compiler, "clang-21", "clang-20", "clang-19", "clang-18"].into_iter().find(generates);
        if cc.is_none() {
            eprintln!("{test} for {}: no clang that generates code for it: skipped", self.arch.name());
        }
        cc
    }

    fn clang(&self, cc: &str, src: &Path, level: &str, more: &[&str], out: &Path) -> Result<(), String> {
        let mut args: Vec<&str> = self.clang.to_vec();
        args.extend(BARE_FLAGS);
        args.extend(self.emulator_flags(cc));
        args.extend(level.split(' '));
        args.extend(more);
        args.extend([src.to_str().unwrap(), "-o", out.to_str().unwrap()]);
        run_tool(cc, &args)
    }

    /// What clang must be given for the emulator to run its code right.
    /// QEMU 8.2 (that of Ubuntu 24.04) runs the VIS instructions `fzero`
    /// and `fone` on a register of doubles from %f32 up as if on another:
    /// `fzero %f48` zeroes %f16 and leaves %f48 as it was. The clang 21 of
    /// Ubuntu generates VIS for SPARC64 by default, and zeroes a double so
    /// where the registers run short (`matmul.c` at -O2): its program of
    /// reference then prints a wrong sum, that of RYVEX (which writes no
    /// VIS) the right one. Under such an emulator, clang writes no VIS;
    /// under one that runs `fzero` right (QEMU 10), clang is as it is.
    fn emulator_flags(&self, cc: &str) -> &'static [&'static str] {
        static VIS_WRONG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if self.arch != Arch::Sparc64 || !*VIS_WRONG.get_or_init(|| self.vis_wrong(cc)) {
            return &[];
        }
        &["-mno-vis"]
    }

    /// Whether the emulator gets `fzero %f48` wrong: a program that loads
    /// 1 in %f16 and %f48, zeroes %f48 (the word of the instruction, which
    /// any assembler of clang takes) and returns 0 if only %f48 is zero.
    fn vis_wrong(&self, cc: &str) -> bool {
        let dir = TempDir::new("vis-probe");
        let (src, obj, system, exe) = (dir.path("vis.c"), dir.path("vis.o"), dir.path("system.o"), dir.path("vis"));
        let probe = r#"
int main(void) {
    static double one = 1, f16, f48;
    __asm__ volatile("ldd [%0], %%f16\n\tldd [%0], %%f48\n\t.word 0xa3b00c00\n\t" /* fzero %f48 */
                     "std %%f16, [%1]\n\tstd %%f48, [%2]"
                     :: "r"(&one), "r"(&f16), "r"(&f48) : "f16", "f17", "f48", "memory");
    return f16 == 1 && f48 == 0 ? 0 : 1;
}
"#;
        std::fs::write(&src, probe).unwrap();
        let mut args: Vec<&str> = self.clang.to_vec();
        args.extend(BARE_FLAGS);
        args.extend(["-O1", "-c", src.to_str().unwrap(), "-o", obj.to_str().unwrap()]);
        run_tool(cc, &args).unwrap();
        self.system(&system).unwrap();
        self.link(&[&obj, &system], &exe).unwrap();
        let (_, status) = self.run(&exe).unwrap();
        if status != 0 {
            eprintln!("{} runs `fzero %f48` wrong: clang's code for it without VIS", self.qemu);
        }
        status != 0
    }

    /// A C file compiled into an object by the clang given.
    fn compiled(&self, cc: &str, src: &Path, level: &str, more: &[&str], out: &Path) -> Result<(), String> {
        let mut flags = vec!["-c"];
        flags.extend(more);
        self.clang(cc, src, level, &flags, out)
    }

    /// A C file as LLVM IR of the clang given, imported: the module as it
    /// is, and optimized. The IR is of the clang that writes the objects:
    /// the conventions of a target change between versions of LLVM (an
    /// `i128` argument of SPARC64 starts at an even doubleword since LLVM
    /// 20), and RYVEX follows those of the IR it imports.
    fn imported(
        &self,
        cc: &str,
        src: &Path,
        level: &str,
        more: &[&str],
        ll: &Path,
    ) -> Result<(Module, Module), String> {
        let mut flags = vec!["-S", "-emit-llvm"];
        flags.extend(more);
        self.clang(cc, src, level, &flags, ll)?;
        import(&std::fs::read_to_string(ll).unwrap(), self.arch)
    }

    /// The object of a module.
    fn object(&self, m: &Module, out: &Path) -> Result<(), String> {
        let obj = self.backend().compile(m).map_err(|e| format!("{}: {e}", self.arch.name()))?;
        let bytes = ryvex_codegen::elf::write_object(&obj).map_err(|e| format!("object: {e}"))?;
        std::fs::write(out, bytes).map_err(|e| e.to_string())
    }

    /// What the programs have in place of a system: the entry, `write` and
    /// `exit` as system calls, and the memory functions a compiler calls
    /// (`memcpy`...), all compiled by RYVEX. On the targets of 32 bits,
    /// `write` and the memory functions take a `size_t` of 32 bits, and the
    /// functions of 64-bit integers the code of clang calls (those of
    /// compiler-rt or libgcc; on ARMv7, those of the run-time ABI of ARM)
    /// are written in the IR.
    fn system(&self, out: &Path) -> Result<(), String> {
        let bytes = ryvex_codegen::elf::write_object(&self.system_object()?).map_err(|e| format!("object: {e}"))?;
        std::fs::write(out, bytes).map_err(|e| e.to_string())
    }

    /// The object of [`Bare::system`], for the linker of RYVEX.
    fn system_object(&self) -> Result<ryvex_codegen::Object, String> {
        if self.ilp32() {
            return self.system32();
        }
        let text = r#"
export fn @write(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = sys write(v0, v1, v2)
  ret v3
}

export fn @exit(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}
"#;
        let mut m = ryvex_ir::parse::module(text).unwrap();
        for mut f in ryvex_codegen::runtime::module().functions {
            f.linkage = ryvex_ir::Linkage::Export;
            m.functions.push(f);
        }
        let mut obj = self.backend().compile(&m).map_err(|e| format!("{}: {e}", self.arch.name()))?;
        obj.functions.insert(0, self.start());
        Ok(obj)
    }

    fn system32(&self) -> Result<ryvex_codegen::Object, String> {
        let mut text = String::from(
            "export fn @write(i32, ptr, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
             v2:i32 = param 2\n  v3:i64 = zext v2\n  v4:i64 = sys write(v0, v1, v3)\n  v5:i32 = trunc v4\n  \
             ret v5\n}\nexport fn @exit(i32) {\nb0:\n  v0:i32 = param 0\n  sys exit(v0)\n  trap\n}\n",
        );
        if self.arch != Arch::Armv7 {
            for (name, op) in [("__divdi3", "sdiv"), ("__udivdi3", "udiv"), ("__moddi3", "srem"), ("__umoddi3", "urem")]
            {
                text += &format!(
                    "export fn @{name}(i64, i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
                     v2:i64 = {op} v0, v1\n  ret v2\n}}\n"
                );
            }
            let conversions = [
                ("__fixsfdi", "f32", "fptosi", "i64"),
                ("__fixdfdi", "f64", "fptosi", "i64"),
                ("__fixunssfdi", "f32", "fptoui", "i64"),
                ("__fixunsdfdi", "f64", "fptoui", "i64"),
                ("__floatdisf", "i64", "sitofp", "f32"),
                ("__floatdidf", "i64", "sitofp", "f64"),
                ("__floatundisf", "i64", "uitofp", "f32"),
                ("__floatundidf", "i64", "uitofp", "f64"),
            ];
            for (name, from, op, to) in conversions {
                text += &format!(
                    "export fn @{name}({from}) -> {to} {{\nb0:\n  v0:{from} = param 0\n  v1:{to} = {op} v0\n  \
                     ret v1\n}}\n"
                );
            }
        }
        let mut m = ryvex_ir::parse::module(&text).unwrap();
        if self.arch == Arch::Armv7 {
            m.functions.extend(ryvex_armv7::aeabi().functions);
        }
        for mut f in ryvex_codegen::runtime::module_32().functions {
            f.linkage = ryvex_ir::Linkage::Export;
            m.functions.push(f);
        }
        let mut obj = self.backend().compile(&m).map_err(|e| format!("{}: {e}", self.arch.name()))?;
        for f in &mut obj.functions {
            f.linkage = ryvex_ir::Linkage::Export;
        }
        obj.functions.insert(0, self.start());
        Ok(obj)
    }

    fn link(&self, objects: &[&Path], exe: &Path) -> Result<(), String> {
        let entry = self.start().name;
        let mut args = vec!["-static", "-e", entry.as_str()];
        if matches!(self.arch, Arch::Ppc64le | Arch::Ppc64) {
            // The code of RYVEX has no TOC pointer: the linker gives the
            // callees that want one a stub, which must not be of POWER10
            // (the emulator is an older machine by default).
            args.push("--no-power10-stubs");
        }
        args.extend(objects.iter().map(|o| o.to_str().unwrap()));
        args.extend(["-o", exe.to_str().unwrap()]);
        run_tool("ld.lld", &args)
    }

    /// Runs a program under the emulator: what it printed and its status.
    fn run(&self, exe: &Path) -> Result<(String, i32), String> {
        let Some(qemu) = self.emulator() else { return run_exe(exe) };
        let out = Command::new(qemu).arg(exe).output().map_err(|e| format!("{qemu}: {e}"))?;
        Ok((String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1)))
    }
}

/// The programs of `tests/c`, run for a target without a C library: each
/// one imported from clang's IR and compiled by RYVEX must print and return
/// what the same program compiled by clang alone does, both linked with
/// `tests/freestanding/libc.c` compiled by clang, which they call and which
/// calls them back, and run under the emulator.
fn run_bare(bare: &Bare) {
    run_bare_with(bare, &[], "");
}

/// [`run_bare`], clang given `more` for the programs (of reference and of
/// IR), a directory of its own named with `tag`. With `-mstackrealign`,
/// clang's IR has the attribute `"stackrealign"` on every function, which
/// the code of RYVEX then follows ([`ryvex_llvm::stack_realign`]); with
/// `-mthumb`, a triple `thumbv7` and `+thumb-mode` ([`ryvex_llvm::thumb_mode`]),
/// the code of RYVEX in Thumb-2, linked with what the others are in A32.
fn run_bare_with(bare: &Bare, more: &[&str], tag: &str) {
    let dir = TempDir::new(&format!("bare-{}{tag}", bare.arch.name()));
    let Some(cc) = bare.tools("the C programs", &dir) else { return };
    let realign_asked = more.contains(&"-mstackrealign");
    let thumb_asked = more.contains(&"-mthumb");
    let (system, libc) = (dir.path("system.o"), dir.path("libc.o"));
    bare.system(&system).unwrap();
    let libc_c = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/freestanding/libc.c");
    bare.compiled(cc, &libc_c, "-O2", &["-fno-math-errno"], &libc).unwrap();
    let mut failures = vec![];
    let mut runs = 0;
    let mut skipped = 0;
    for src in sources("c", "c") {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        // clang 18 gets signed divisions of 32 bits or less wrong on
        // SPARC64 (-77 / 45 gives 2147483647): its program of reference
        // prints other values at each level, none those of every other
        // target. Left out there whatever the clang.
        if bare.arch == Arch::Sparc64 && name == "arith" {
            eprintln!("skip {name} ({}): clang 18 miscompiles its signed divisions", bare.arch.name());
            skipped += 3;
            continue;
        }
        if bare.ilp32() && name == "int128" {
            eprintln!("skip {name} ({}): clang has no __int128 for a target of 32 bits", bare.arch.name());
            skipped += 3;
            continue;
        }
        for level in ["-O0", "-O2", "-O1 -g"] {
            let r = (|| -> Result<(), String> {
                let tag = format!("{name}{}", level.replace(' ', ""));
                let renamed: Vec<&str> = std::iter::once("-Dmain=test_main").chain(more.iter().copied()).collect();
                let reference = dir.path(&format!("{tag}-ref.o"));
                bare.compiled(cc, &src, level, &renamed, &reference)?;
                let exe = dir.path(&format!("{tag}-ref"));
                bare.link(&[&reference, &libc, &system], &exe)?;
                let want = bare.run(&exe)?;
                if want.0.is_empty() {
                    return Err(format!("the program of clang prints nothing: status {}", want.1));
                }
                let ll = dir.path(&format!("{tag}.ll"));
                let (plain, opt) = bare.imported(cc, &src, level, &renamed, &ll)?;
                let parsed = ryvex_llvm::parse(&std::fs::read_to_string(&ll).unwrap()).map_err(|e| e.to_string())?;
                let realign = ryvex_llvm::stack_realign(&parsed);
                if realign != realign_asked {
                    return Err(format!("\"stackrealign\" read as {realign} in the IR of clang {more:?}"));
                }
                let thumb = ryvex_llvm::thumb_mode(&parsed);
                if thumb != thumb_asked {
                    return Err(format!("Thumb-2 read as {thumb} in the IR of clang {more:?}"));
                }
                for (what, m) in [("", &plain), ("-opt", &opt)] {
                    let o = dir.path(&format!("{tag}{what}.o"));
                    let mode = || ryvex_codegen::thumb::with(thumb, || bare.object(m, &o));
                    ryvex_codegen::realign::with(realign, mode)?;
                    let exe = dir.path(&format!("{tag}{what}"));
                    bare.link(&[&o, &libc, &system], &exe)?;
                    let got = bare.run(&exe)?;
                    if got != want {
                        return Err(format!("RYVEX{what}: got {got:?}, want {want:?}"));
                    }
                }
                Ok(())
            })();
            runs += 1;
            match r {
                Ok(()) => eprintln!("ok   {name} {level} ({})", bare.arch.name()),
                Err(e) => {
                    eprintln!("FAIL {name} {level} ({}): {e}", bare.arch.name());
                    failures.push(format!("{name} {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}: {} of {runs} fail:\n{}", bare.arch.name(), failures.len(), failures.join("\n"));
    if std::env::var("RYVEX_LLVM_ONLY").is_err() {
        assert!(runs + skipped >= 51, "{runs} runs");
    }
}

/// The calling convention of a target between RYVEX and clang: the two
/// sides of `abi.c` (the file the tests of ryvex-c use: structures of every
/// size and kind as arguments and results, scalars of every type in
/// registers and on the stack, variable arguments, lists of arguments,
/// calls through addresses), one imported from clang's IR and compiled by
/// RYVEX, the other compiled by clang, in both orders, then both by RYVEX.
/// Whatever compiles a side, the program prints the same under the emulator.
fn calls_bare(bare: &Bare) {
    calls_bare_in(bare, "abi.c", 600);
}

/// [`calls_bare`] with a file of the tests of ryvex-c, which prints at
/// least `least` lines.
fn calls_bare_in(bare: &Bare, file: &str, least: usize) {
    let stem = file.trim_end_matches(".c");
    let dir = TempDir::new(&format!("{stem}-{}", bare.arch.name()));
    let Some(cc) = bare.tools("the calls between RYVEX and clang", &dir) else { return };
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/abi");
    let (abi, support_c) = (tests.join(file), tests.join("bare_support.c"));
    let (system, support) = (dir.path("system.o"), dir.path("support.o"));
    bare.system(&system).unwrap();
    bare.compiled(cc, &support_c, "-O1", &[], &support).unwrap();
    // The conversions of `half` that the code of clang calls.
    let halves = file.starts_with("half").then(|| {
        let (ll, o) = (dir.path("half_support.ll"), dir.path("half_support.o"));
        let (_, m) = bare.imported(cc, &tests.join("half_support.c"), "-O2", &[], &ll).unwrap();
        bare.object(&m, &o).unwrap();
        o
    });
    // On SPARC64 the importer refuses a `float` and an `i32` in one
    // doubleword, which clang writes for the padding after a last float.
    let more: &[&str] = match bare.arch {
        Arch::Sparc64 => &["-DPAIRED_FLOATS"],
        Arch::Mips64 | Arch::Mips64el => &["-DNO_VARIABLE_RECORDS"],
        // Without the integers of 128 bits, whose conversions clang calls.
        _ if file == "half_values.c" => &["-DWIDE=double"],
        _ => &[],
    };
    let sides = [[&["-DSIDE_A"][..], more].concat(), more.to_vec()];
    let by_clang = [dir.path("a.clang.o"), dir.path("b.clang.o")];
    for (out, defines) in by_clang.iter().zip(&sides) {
        bare.compiled(cc, &abi, "-O1", defines, out).unwrap();
    }
    let run = |a: &Path, b: &Path, name: &str| {
        let exe = dir.path(name);
        let mut objects = vec![&*support, a, b, &system];
        objects.extend(halves.as_deref());
        bare.link(&objects, &exe).unwrap();
        bare.run(&exe).unwrap()
    };
    // Both sides by clang: what the others must print.
    let want = run(&by_clang[0], &by_clang[1], "cc");
    let lines = want.0.lines().count();
    assert!(lines > least, "{file}: {lines} lines: {want:?}");
    assert_eq!(want.1, (lines % 100 + 1) as i32);
    for level in ["-O0", "-O2"] {
        let modules = [0, 1].map(|i| {
            let ll = dir.path(&format!("{}{level}.ll", ["a", "b"][i]));
            bare.imported(cc, &abi, level, &sides[i], &ll).unwrap_or_else(|e| panic!("{}: {e}", bare.arch.name()))
        });
        for (what, optimized) in [("", false), ("-opt", true)] {
            let by_ryvex = [0, 1].map(|i| {
                let o = dir.path(&format!("{}{level}{what}.o", ["a", "b"][i]));
                bare.object(if optimized { &modules[i].1 } else { &modules[i].0 }, &o).unwrap();
                o
            });
            for (a, b) in [(true, false), (false, true), (true, true)] {
                let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
                let name = format!("{}{}{level}{what}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
                let got = run(pick(a, 0), pick(b, 1), &name);
                let who = |ryvex: bool| if ryvex { "RYVEX" } else { "clang" };
                assert!(
                    got == want,
                    "{} {file} {level}{what}: side A by {}, side B by {}:\n{}",
                    bare.arch.name(),
                    who(a),
                    who(b),
                    first_difference(&got.0, &want.0)
                );
            }
        }
    }
}

/// Integers of 128 bits between RYVEX and clang: the two sides of
/// `tests/linked/wide.c`, the program and the functions it calls, each
/// imported from clang's IR and compiled by RYVEX while clang compiles the
/// other, then both by RYVEX. The values are named and variable arguments,
/// at even and odd places, alone and in structures, and results.
fn wide_bare(bare: &Bare) {
    let dir = TempDir::new(&format!("wide-{}", bare.arch.name()));
    let Some(cc) = bare.tools("the integers of 128 bits", &dir) else { return };
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let (wide, libc_c) = (tests.join("linked/wide.c"), tests.join("freestanding/libc.c"));
    let (system, libc) = (dir.path("system.o"), dir.path("libc.o"));
    bare.system(&system).unwrap();
    bare.compiled(cc, &libc_c, "-O2", &["-fno-math-errno"], &libc).unwrap();
    // clang for MIPS passes a variable `__int128` in the next two
    // registers, and its `va_arg` looks for it in an aligned pair: the two
    // sides of clang itself do not agree there.
    let unaligned = matches!(bare.arch, Arch::Mips64 | Arch::Mips64el);
    let more: &[&str] = if unaligned { &["-DNO_VARIABLE"] } else { &[] };
    let sides = [[&["-DSIDE_A", "-Dmain=test_main"][..], more].concat(), more.to_vec()];
    let by_clang = [dir.path("a.clang.o"), dir.path("b.clang.o")];
    for (out, defines) in by_clang.iter().zip(&sides) {
        bare.compiled(cc, &wide, "-O1", defines, out).unwrap();
    }
    let run = |a: &Path, b: &Path, name: &str| {
        let exe = dir.path(name);
        bare.link(&[a, b, &libc, &system], &exe).unwrap();
        bare.run(&exe).unwrap()
    };
    let want = run(&by_clang[0], &by_clang[1], "cc");
    let lines = 9 - unaligned as usize + (bare.arch == Arch::Aarch64) as usize;
    assert!(want.0.lines().count() == lines && want.1 == 0, "{}: the program of clang: {want:?}", bare.arch.name());
    for level in ["-O0", "-O2"] {
        let modules = [0, 1].map(|i| {
            let ll = dir.path(&format!("{}{level}.ll", ["a", "b"][i]));
            bare.imported(cc, &wide, level, &sides[i], &ll).unwrap_or_else(|e| panic!("{}: {e}", bare.arch.name()))
        });
        for (what, optimized) in [("", false), ("-opt", true)] {
            let by_ryvex = [0, 1].map(|i| {
                let o = dir.path(&format!("{}{level}{what}.o", ["a", "b"][i]));
                bare.object(if optimized { &modules[i].1 } else { &modules[i].0 }, &o).unwrap();
                o
            });
            for (a, b) in [(true, false), (false, true), (true, true)] {
                let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
                let name = format!("{}{}{level}{what}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
                let got = run(pick(a, 0), pick(b, 1), &name);
                let who = |ryvex: bool| if ryvex { "RYVEX" } else { "clang" };
                assert!(
                    got == want,
                    "{} {level}{what}: the program by {}, the functions by {}:\ngot {got:?}\nwant {want:?}",
                    bare.arch.name(),
                    who(a),
                    who(b)
                );
            }
        }
    }
}

/// The symbols the linker chooses, between RYVEX and clang: the two sides
/// of `tests/linked/weak.cpp`, one imported from clang's IR and compiled by
/// RYVEX, the other compiled by clang, then both by RYVEX, linked in both
/// orders (the first weak definition is taken when none is strong) by
/// `ld.lld`, by GNU ld and gold for the targets the ones of this machine
/// link, and, when both are of RYVEX, by its own linker. The program prints
/// what the one of clang prints in the same order.
fn weak_bare(bare: &Bare) {
    let dir = TempDir::new(&format!("weak-{}", bare.arch.name()));
    let Some(cc) = bare.tools("the symbols the linker chooses", &dir) else { return };
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let (weak, support_c) = (tests.join("linked/weak.cpp"), tests.join("../../ryvex-c/tests/abi/bare_support.c"));
    let (system, support) = (dir.path("system.o"), dir.path("support.o"));
    bare.system(&system).unwrap();
    bare.compiled(cc, &support_c, "-O1", &[], &support).unwrap();
    let (support_module, _) = bare.imported(cc, &support_c, "-O1", &[], &dir.path("support.ll")).unwrap();
    let compile = |m: &Module| bare.backend().compile(m).unwrap_or_else(|e| panic!("{}: {e}", bare.arch.name()));
    let around = [compile(&support_module), bare.system_object().unwrap()];
    let cpp = ["-std=c++17", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"];
    let sides = [[&["-DSIDE_A"][..], &cpp].concat(), cpp.to_vec()];
    let emulation = match bare.arch {
        Arch::X86_64 => Some("elf_x86_64"),
        Arch::I686 => Some("elf_i386"),
        _ => None,
    };
    let mut linkers = vec!["ld.lld"];
    linkers.extend(["ld.bfd", "ld.gold"].iter().filter(|l| emulation.is_some() && works(l, &["--version"])));
    let run = |first: &Path, second: &Path, name: &str, linker: &str| {
        let exe = dir.path(&format!("{name}-{linker}"));
        let objects = [&support, first, second, &system];
        match emulation {
            Some(m) if linker != "ld.lld" => {
                let entry = bare.start().name;
                let mut args = vec!["-m", m, "-static", "-e", entry.as_str()];
                args.extend(objects.iter().map(|o| o.to_str().unwrap()));
                args.extend(["-o", exe.to_str().unwrap()]);
                run_tool(linker, &args).unwrap();
            }
            _ => bare.link(&objects, &exe).unwrap(),
        }
        bare.run(&exe).unwrap()
    };
    for level in ["-O0", "-O2"] {
        let by_clang = ["a", "b"].map(|n| dir.path(&format!("{n}{level}.clang.o")));
        for (out, flags) in by_clang.iter().zip(&sides) {
            bare.compiled(cc, &weak, level, flags, out).unwrap();
        }
        // By order: A then B, B then A.
        let want = [
            run(&by_clang[0], &by_clang[1], &format!("cc{level}-ab"), "ld.lld"),
            run(&by_clang[1], &by_clang[0], &format!("cc{level}-ba"), "ld.lld"),
        ];
        for w in &want {
            assert!(w.0.lines().count() > 90, "{}: the program of clang: {w:?}", bare.arch.name());
        }
        assert!(want[0] != want[1], "the order of link changes nothing");
        let modules = [0, 1].map(|i| {
            let ll = dir.path(&format!("{}{level}.ll", ["a", "b"][i]));
            bare.imported(cc, &weak, level, &sides[i], &ll).unwrap_or_else(|e| panic!("{}: {e}", bare.arch.name()))
        });
        for (what, optimized) in [("", false), ("-opt", true)] {
            let objects = [0, 1].map(|i| compile(if optimized { &modules[i].1 } else { &modules[i].0 }));
            let by_ryvex = [0, 1].map(|i| {
                let o = dir.path(&format!("{}{level}{what}.o", ["a", "b"][i]));
                std::fs::write(&o, ryvex_codegen::elf::write_object(&objects[i]).unwrap()).unwrap();
                o
            });
            let check = |got: (String, i32), order: usize, who: &str, linker: &str| {
                assert!(
                    got == want[order],
                    "{} {level}{what}: {who}, {} first, linked by {linker}: status {} for {}: {}",
                    bare.arch.name(),
                    ["A", "B"][order],
                    got.1,
                    want[order].1,
                    first_difference(&got.0, &want[order].0)
                );
            };
            for (a, b) in [(true, false), (false, true), (true, true)] {
                let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
                let who = |ryvex: bool| if ryvex { "RYVEX" } else { "clang" };
                let who = format!("side A by {}, side B by {}", who(a), who(b));
                let name = format!("{}{}{level}{what}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
                for linker in &linkers {
                    check(run(pick(a, 0), pick(b, 1), &format!("{name}-ab"), linker), 0, &who, linker);
                    check(run(pick(b, 1), pick(a, 0), &format!("{name}-ba"), linker), 1, &who, linker);
                }
            }
            for order in [0, 1] {
                let program = [&around[0], &objects[order], &objects[1 - order], &around[1]]
                    .map(|o: &ryvex_codegen::Object| o.clone());
                let entry = bare.start().name;
                // As the objects are, and without what the entry does not
                // reach (the copies of the inline functions not taken).
                for (name, options) in [("own", None), ("own-gc", Some(ryvex_codegen::linkopt::Options::all()))] {
                    let linked = ryvex_codegen::elf::link_executable_with(&program, &entry, options.as_ref());
                    let exe = dir.path(&format!("{name}{level}{what}-{order}"));
                    write_program(&exe, &linked.unwrap().0);
                    check(bare.run(&exe).unwrap(), order, "both sides by RYVEX", name);
                }
            }
        }
    }
}

/// Writes an executable file.
fn write_program(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The first line two outputs differ at, with the lines around.
fn first_difference(got: &str, want: &str) -> String {
    let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), want.lines().collect());
    let at = (0..g.len().max(w.len())).find(|&i| g.get(i) != w.get(i)).unwrap_or(0);
    let from = at.saturating_sub(2);
    format!(
        "line {}: got {:?}, want {:?} ({} and {} lines)",
        at + 1,
        &g[from.min(g.len())..(at + 1).min(g.len())],
        &w[from.min(w.len())..(at + 1).min(w.len())],
        g.len(),
        w.len()
    )
}

#[test]
fn c_programs() {
    run_all(&C, "c", "c", Arch::X86_64);
}

/// `packed.c` of ryvex-c: the members of packed structures at every
/// misalignment, whose loads and stores clang's IR says are aligned to 1
/// or 2 (`load i32, ptr %p, align 1`, and its `llvm.memcpy` of such
/// structures). The importer keeps what the IR says, and the backends of
/// the processors that refuse a misaligned access split them as clang
/// does (SPARC64 and MIPS64 stop the program on one under QEMU). At -O0
/// and -O2, the IR as clang writes it and optimized by RYVEX, the programs
/// print what clang's print.
#[test]
fn the_misaligned_accesses_of_clang_s_ir() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/c/packed.c");
    let mut failures = vec![];
    for bare in [&SPARC64, &MIPS64, &MIPS64EL, &RISCV64, &RISCV32, &ARMV7, &PPC64LE, &S390X, &X86_64] {
        let dir = TempDir::new(&format!("misaligned-{}", bare.arch.name()));
        let Some(cc) = bare.tools("packed.c", &dir) else { continue };
        let (system, libc) = (dir.path("system.o"), dir.path("libc.o"));
        bare.system(&system).unwrap();
        let libc_c = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/freestanding/libc.c");
        bare.compiled(cc, &libc_c, "-O2", &["-fno-math-errno"], &libc).unwrap();
        for level in ["-O0", "-O2"] {
            let r = (|| -> Result<(), String> {
                let renamed = ["-Dmain=test_main"];
                let reference = dir.path(&format!("packed{level}-ref.o"));
                bare.compiled(cc, &src, level, &renamed, &reference)?;
                let exe = dir.path(&format!("packed{level}-ref"));
                bare.link(&[&reference, &libc, &system], &exe)?;
                let want = bare.run(&exe)?;
                if want.0.lines().count() < 28 {
                    return Err(format!("the program of clang prints {want:?}"));
                }
                let ll = dir.path(&format!("packed{level}.ll"));
                let (plain, opt) = bare.imported(cc, &src, level, &renamed, &ll)?;
                let said = |m: &Module| {
                    m.functions.iter().any(|f| f.blocks.iter().flat_map(|b| &b.insts).any(|&v| f.align(v) == Some(1)))
                };
                if !said(&plain) || !said(&opt) {
                    return Err("no access of the imported module says it is aligned to 1".into());
                }
                for (what, m) in [("", &plain), ("-opt", &opt)] {
                    let o = dir.path(&format!("packed{level}{what}.o"));
                    bare.object(m, &o)?;
                    let exe = dir.path(&format!("packed{level}{what}"));
                    bare.link(&[&o, &libc, &system], &exe)?;
                    let got = bare.run(&exe)?;
                    if got != want {
                        return Err(format!("RYVEX{what}: {}", first_difference(&got.0, &want.0)));
                    }
                }
                Ok(())
            })();
            match r {
                Ok(()) => eprintln!("ok   packed {level} ({})", bare.arch.name()),
                Err(e) => failures.push(format!("{} {level}: {e}", bare.arch.name())),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn c_programs_run_on_loongarch64() {
    run_bare(&LOONGARCH64);
}

#[test]
fn c_programs_run_on_ppc64le() {
    run_bare(&PPC64LE);
}

#[test]
fn c_programs_run_on_ppc64() {
    run_bare(&PPC64);
}

#[test]
fn c_programs_run_on_sparc64() {
    run_bare(&SPARC64);
}

#[test]
fn c_programs_run_on_mips64el() {
    run_bare(&MIPS64EL);
}

#[test]
fn c_programs_run_on_mips64() {
    run_bare(&MIPS64);
}

#[test]
fn c_programs_run_on_s390x() {
    run_bare(&S390X);
}

#[test]
fn ryvex_and_clang_call_each_other_on_loongarch64() {
    calls_bare(&LOONGARCH64);
    wide_bare(&LOONGARCH64);
}

/// `abi/aligned_stack.c` of ryvex-c: `__int128` and structures aligned to 16
/// bytes past the registers, with an even and an odd number of words of the
/// stack before them, on every target of 64 bits. MIPS leaves out the
/// structures among the variable arguments, where clang itself does not put
/// them where its `va_arg` looks for them.
#[test]
fn ryvex_and_clang_align_the_stack_alike() {
    for bare in [&X86_64, &AARCH64, &RISCV64, &LOONGARCH64] {
        calls_bare_in(bare, "aligned_stack.c", 270);
    }
}

/// `abi/half.c` and `abi/half_values.c` of ryvex-c: `half`s in the calls of
/// clang (alone, in structures, in vectors of 2 to 8 on x86-64), each of
/// their 65,536 values made each of the wider floats and back, and the
/// roundings of the ties.
fn halves_bare(bare: &Bare) {
    calls_bare_in(bare, "half.c", 500);
    calls_bare_in(bare, "half_values.c", 15);
}

#[test]
fn floats_of_16_bits_of_x86() {
    halves_bare(&X86_64);
    halves_bare(&I686);
}

#[test]
fn floats_of_16_bits_of_arm() {
    halves_bare(&AARCH64);
    halves_bare(&ARMV7);
}

#[test]
fn floats_of_16_bits_of_riscv_and_loongarch64() {
    halves_bare(&RISCV64);
    halves_bare(&RISCV32);
    halves_bare(&LOONGARCH64);
}

/// `float16.c` of ryvex-c and `tests/linked/half_x87.c`, which check
/// themselves: from the IR of clang at each level, for x86-64 with the
/// functions of RYVEX and with F16C.
#[test]
fn programs_with_floats_of_16_bits() {
    use ryvex_codegen::cpu::{self, Features};
    let native = Features::native().filter(|_| Arch::host() == Some(Arch::X86_64));
    let (Some(native), true, true) = (native, works("clang", &["--version"]), works("cc", &["--version"])) else {
        eprintln!("skipped: not an x86-64, or clang or cc is missing");
        return;
    };
    let x64 = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources = [here.join("../ryvex-c/tests/c/float16.c"), here.join("tests/linked/half_x87.c")];
    let levels = ["-O0", "-O1", "-O2"];
    let dir = TempDir::new("float16");
    let (ll, o, exe) = (dir.path("p.ll"), dir.path("p.o"), dir.path("p"));
    for (flag, features) in [("-march=x86-64", Features::BASELINE), ("-march=x86-64-v3", Features::X86_64_V3)] {
        if !native.has(features) {
            eprintln!("{flag}: this processor does not have it");
            continue;
        }
        for (src, level) in sources.iter().flat_map(|s| levels.map(|l| (s, l))) {
            let (src, ll) = (src.to_str().unwrap(), ll.to_str().unwrap());
            run_tool("clang", &[flag, level, "-w", "-S", "-emit-llvm", src, "-o", ll]).unwrap();
            let text = std::fs::read_to_string(ll).unwrap();
            assert!(text.contains("half"));
            let imported = ryvex_llvm::import_for(&text, x64).unwrap();
            verify::module(&imported.module).unwrap();
            let mut opt = imported.module.clone();
            ryvex_opt::optimize_for(&mut opt, ryvex_opt::Level::O2, Arch::X86_64.data_layout());
            for m in [&imported.module, &opt] {
                let obj = cpu::with(imported.cpu, || ryvex_x64::X64.compile(m)).unwrap();
                std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
                run_tool("cc", &[o.to_str().unwrap(), "-o", exe.to_str().unwrap(), "-no-pie", "-lm"]).unwrap();
                let (got, status) = run_exe(&exe).unwrap();
                assert!(got.ends_with("0 errors\n") && status == 0, "{src} {flag} {level}: {got} {status}");
            }
        }
    }
}

#[test]
fn ryvex_and_clang_align_the_stack_alike_on_the_other_targets() {
    for bare in [&PPC64LE, &PPC64, &SPARC64, &MIPS64EL, &MIPS64, &S390X] {
        calls_bare_in(bare, "aligned_stack.c", 270);
    }
}

#[test]
fn ryvex_and_clang_call_each_other_on_ppc64le() {
    calls_bare(&PPC64LE);
    wide_bare(&PPC64LE);
}

#[test]
fn ryvex_and_clang_call_each_other_on_ppc64() {
    calls_bare(&PPC64);
    wide_bare(&PPC64);
}

#[test]
fn ryvex_and_clang_call_each_other_on_sparc64() {
    calls_bare(&SPARC64);
    wide_bare(&SPARC64);
}

#[test]
fn ryvex_and_clang_call_each_other_on_mips64el() {
    calls_bare(&MIPS64EL);
    wide_bare(&MIPS64EL);
}

#[test]
fn ryvex_and_clang_call_each_other_on_mips64() {
    calls_bare(&MIPS64);
    wide_bare(&MIPS64);
}

#[test]
fn ryvex_and_clang_call_each_other_on_s390x() {
    calls_bare(&S390X);
    wide_bare(&S390X);
}

#[test]
fn c_programs_run_on_i686() {
    run_bare(&I686);
}

/// The same from the IR of clang `-mstackrealign`, whose functions all ask
/// for the stack to be realigned: the code of RYVEX realigns it too.
#[test]
fn c_programs_run_on_i686_with_the_stack_realigned() {
    run_bare_with(&I686, &["-mstackrealign"], "-stackrealign");
}

#[test]
fn c_programs_run_on_riscv32() {
    run_bare(&RISCV32);
}

#[test]
fn c_programs_run_on_armv7() {
    run_bare(&ARMV7);
}

/// The IR of clang `-mthumb` (`thumbv7-unknown-linux-gnueabihf`), whose
/// programs RYVEX writes in Thumb-2: they run as clang's `-mthumb` do,
/// with the C library of the tests and the system in A32.
#[test]
fn c_programs_run_on_armv7_in_thumb() {
    run_bare_with(&ARMV7, &["-mthumb"], "-thumb");
}

/// The conventions of the targets of 32 bits between RYVEX and clang: the
/// arguments and results of `abi.c` and `registers.c` (every register and
/// the stack), and the structures among the variable arguments of
/// `variable.c`, which `va_arg` reads from the words the function received.
fn calls_bare_32(bare: &Bare) {
    calls_bare_in(bare, "abi.c", 600);
    calls_bare_in(bare, "registers.c", 640);
    calls_bare_in(bare, "variable.c", 150);
}

#[test]
fn ryvex_and_clang_call_each_other_on_i686() {
    calls_bare_32(&I686);
}

#[test]
fn ryvex_and_clang_call_each_other_on_riscv32() {
    calls_bare_32(&RISCV32);
}

#[test]
fn ryvex_and_clang_call_each_other_on_armv7() {
    calls_bare_32(&ARMV7);
}

#[test]
fn the_linker_chooses_the_symbols_on_x86_64() {
    weak_bare(&X86_64);
}

#[test]
fn the_linker_chooses_the_symbols_on_aarch64() {
    weak_bare(&AARCH64);
}

#[test]
fn the_linker_chooses_the_symbols_on_riscv64() {
    weak_bare(&RISCV64);
}

#[test]
fn the_linker_chooses_the_symbols_on_loongarch64() {
    weak_bare(&LOONGARCH64);
}

#[test]
fn the_linker_chooses_the_symbols_on_ppc64le() {
    weak_bare(&PPC64LE);
}

#[test]
fn the_linker_chooses_the_symbols_on_ppc64() {
    weak_bare(&PPC64);
}

#[test]
fn the_linker_chooses_the_symbols_on_sparc64() {
    weak_bare(&SPARC64);
}

#[test]
fn the_linker_chooses_the_symbols_on_mips64el() {
    weak_bare(&MIPS64EL);
}

#[test]
fn the_linker_chooses_the_symbols_on_mips64() {
    weak_bare(&MIPS64);
}

#[test]
fn the_linker_chooses_the_symbols_on_s390x() {
    weak_bare(&S390X);
}

#[test]
fn the_linker_chooses_the_symbols_on_i686() {
    weak_bare(&I686);
}

#[test]
fn the_linker_chooses_the_symbols_on_riscv32() {
    weak_bare(&RISCV32);
}

#[test]
fn the_linker_chooses_the_symbols_on_armv7() {
    weak_bare(&ARMV7);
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

/// What a program does with a label that its number would not do as its
/// address is refused, in each function here, at -O0 and at -O2.
/// `tests/c/labels.c` has what is accepted.
#[test]
fn the_labels_whose_address_matters_are_refused() {
    if !works("clang", &["--version"]) {
        eprintln!("clang is missing: skipped");
        return;
    }
    let leaves = "a label that leaves the module";
    let computes = "arithmetic on the address of a label";
    let cases = [
        // Given to a function, returned, stored through a pointer.
        ("void use(void *); int f(void) { use(&&a); a: return 1; }", leaves),
        ("void *f(void) { a: return &&a; }", leaves),
        ("int f(void **p) { *p = &&a; a: return 1; }", leaves),
        ("extern void *seen; int f(void) { seen = &&a; a: return 1; }", leaves),
        ("void *seen; int f(void) { seen = &&a; a: return 1; }", leaves),
        // In a table another module may read.
        (
            "void use(void *); int f(int i) { static void *t[2] = {&&a, &&b}; use(t); goto *t[i]; a: return 1; b: return 2; }",
            leaves,
        ),
        (
            "void use(void *); int f(int i) { void *t[2] = {&&a, &&b}; use(t); goto *t[i]; a: return 1; b: return 2; }",
            leaves,
        ),
        (
            "struct s { void **t; } extern *g; int f(int i) { static void *t[2] = {&&a, &&b}; g->t = t; goto *t[i]; a: return 1; b: return 2; }",
            leaves,
        ),
        (
            "void *copy(void *, const void *, long) __asm__(\"memcpy\"); int f(void *to) { static void *t[2]; t[0] = &&a; __builtin_memcpy(to, t, 16); a: return 1; }",
            leaves,
        ),
        // The code between two labels, or the place of one in the code.
        ("int f(char *to) { __builtin_memcpy(to, &&a, 16); a: return 1; }", "memory read or written"),
        ("int f(void) { a: return *(volatile int *)&&a; }", "memory read or written"),
        ("long f(void) { a: return (char *)&&a - (char *)f; }", computes),
        ("int f(int i) { goto *(&&a + 8 * i); a: return 1; }", computes),
        // An order, and a value that is no label.
        (
            "int f(int i) { static void *t[2] = {&&a, &&b}; if (t[i] < t[i ^ 1]) return 3; goto *t[i]; a: return 1; b: return 2; }",
            "a comparison",
        ),
        (
            "int f(int i, void *p) { static void *t[2] = {&&a, &&b}; if (t[i] == p) return 3; goto *t[i]; a: return 1; b: return 2; }",
            "a comparison",
        ),
    ];
    let dir = TempDir::new("labels");
    let (c, ll) = (dir.path("f.c"), dir.path("f.ll"));
    for (text, why) in cases {
        std::fs::write(&c, text).unwrap();
        for level in ["-O0", "-O2"] {
            let args = [level, "-w", "-S", "-emit-llvm", c.to_str().unwrap(), "-o", ll.to_str().unwrap()];
            run_tool("clang", &args).unwrap();
            let ir = std::fs::read_to_string(&ll).unwrap();
            if !ir.contains("blockaddress") {
                eprintln!("{level}: clang left no label in: {text}");
                continue;
            }
            match import(&ir, Arch::X86_64) {
                Ok(_) => panic!("{level}: accepted: {text}"),
                Err(e) => assert!(e.contains(why), "{level}: {text}: {e}"),
            }
        }
    }
}

/// The barriers of `<arm_acle.h>` and of LoongArch, which clang writes as
/// intrinsics with a number: the object of RYVEX has each instruction clang's
/// has, and no other barrier.
#[test]
fn barriers_with_a_number_are_the_instructions_of_clang() {
    let arm = "void f(volatile int *p) {\n  *p = 1; __builtin_arm_dmb(11); *p = 2; __builtin_arm_dmb(9);\n  \
               __builtin_arm_dmb(10); __builtin_arm_dsb(15); __builtin_arm_dsb(1); __builtin_arm_isb(15);\n}\n";
    let loongarch = "void f(volatile int *p) {\n  *p = 1; __builtin_loongarch_dbar(0x700); *p = 2;\n  \
                     __builtin_loongarch_dbar(20); __builtin_loongarch_ibar(0);\n}\n";
    // The bits of a barrier but its number: `dsb`, `dmb` and `isb`; `dbar`
    // and `ibar`.
    let is_arm = |w: u32| w & 0xffff_f0ff & !0x60 == 0xd503_309f && w & 0x60 != 0x60;
    let is_loongarch = |w: u32| w & 0xffff_0000 == 0x3872_0000;
    type Case<'a> = (&'a str, &'a str, Arch, &'a dyn Backend, &'a dyn Fn(u32) -> bool, usize);
    let cases: [Case; 2] = [
        ("aarch64-linux-gnu", arm, Arch::Aarch64, &ryvex_a64::A64, &is_arm, 6),
        ("loongarch64-linux-gnu", loongarch, Arch::Loongarch64, &ryvex_la64::La64, &is_loongarch, 3),
    ];
    let dir = TempDir::new("barriers");
    for (triple, text, arch, backend, is, count) in cases {
        let (c, ll, o) = (dir.path("f.c"), dir.path("f.ll"), dir.path("f.o"));
        std::fs::write(&c, text).unwrap();
        let target = format!("--target={triple}");
        let compile = |how: &[&str], out: &Path| {
            let args = [&[target.as_str(), "-O1", c.to_str().unwrap(), "-o", out.to_str().unwrap()], how].concat();
            ["clang", "clang-18"].iter().any(|cc| works(cc, &["--version"]) && run_tool(cc, &args).is_ok())
        };
        if !compile(&["-S", "-emit-llvm"], &ll) || !compile(&["-c"], &o) {
            eprintln!("{triple}: no clang that compiles for it: skipped");
            continue;
        }
        let barriers = |code: &[u8]| -> Vec<u32> {
            let words = code.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c));
            let mut found: Vec<u32> = words.filter(|w| is(*w)).collect();
            found.sort();
            found
        };
        // The sections of the object of clang are aligned to 4 bytes.
        let want = barriers(&std::fs::read(&o).unwrap());
        assert_eq!(want.len(), count, "{triple}: {want:x?}");
        let (plain, opt) = import(&std::fs::read_to_string(&ll).unwrap(), arch).unwrap();
        for m in [&plain, &opt] {
            let code: Vec<u8> = backend.compile(m).unwrap().functions.into_iter().flat_map(|f| f.code).collect();
            assert_eq!(barriers(&code), want, "{triple}");
        }
    }
}

/// Where a Rust library is built for and how it runs there: the triple of
/// rustc (the host without one), the architecture, its backend, its emulator.
type RustTarget<'a> = (Option<&'a str>, Arch, &'a dyn Backend, Option<&'a str>);

/// `tests/rust/library.rs`: a Rust library that uses the standard library,
/// built with `panic=abort` (a panic that unwinds needs tables only x86-64,
/// AArch64 and RISC-V have). rustc writes its LLVM IR for the target, RYVEX
/// compiles it, and rustc links the object with `library_main.rs` and the
/// standard library of the target: statically with the C library the target
/// comes with (musl), by `rust-lld`, when it is not the host. The program
/// runs, under the emulator of the target, and must print and return what
/// the same library compiled by rustc does there, which is also what it
/// prints on this machine.
fn rust_library(target: RustTarget) {
    let (triple, arch, backend, emulator) = target;
    if !works("rustc", &["--version"]) {
        eprintln!("rustc is missing: skipped");
        return;
    }
    let mut cross: Vec<&str> = vec![];
    if let Some(t) = triple {
        let libdir = command_output("rustc", &["--print", "target-libdir", "--target", t]).unwrap_or_default();
        if libdir.is_empty() || !Path::new(&libdir).is_dir() {
            eprintln!("the Rust target {t} is not installed (rustup target add {t}): skipped");
            return;
        }
        cross.extend(["--target", t, "-C", "linker=rust-lld"]);
        match arch {
            // These targets link to a shared C library unless told
            // otherwise.
            Arch::Riscv64 | Arch::Loongarch64 => cross.extend(["-C", "target-feature=+crt-static"]),
            // The stubs between code with and without a TOC pointer must
            // not be of POWER10: the emulator is an older machine.
            Arch::Ppc64le => cross.extend(["-C", "link-arg=--no-power10-stubs"]),
            _ => {}
        }
    }
    if let Some(e) = emulator
        && !works(e, &["--version"])
    {
        eprintln!("{e} is missing: skipped");
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rust");
    let (library, main) = (src.join("library.rs"), src.join("library_main.rs"));
    let dir = TempDir::new(&format!("rust-library-{}", arch.name()));
    let run = |exe: &Path| -> (String, i32) {
        match emulator {
            Some(e) => {
                let o = Command::new(e).arg(exe).output().unwrap();
                (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))
            }
            None => run_exe(exe).unwrap(),
        }
    };
    let common = ["--edition", "2024", "-C", "panic=abort", "-C", "codegen-units=1"];
    // The library as rustc compiles it, for a target: its IR or its object.
    let emit = |cross: &[&str], level: &str, kind: &str, out: &Path| {
        let opt_level = format!("opt-level={level}");
        let mut args = common.to_vec();
        args.extend(cross);
        args.extend([
            "-C",
            &opt_level,
            "--crate-type=lib",
            kind,
            library.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ]);
        run_tool("rustc", &args).unwrap();
    };
    // rustc links: the object is one more file for its linker.
    let link = |cross: &[&str], object: &Path, exe: &Path| {
        let arg = format!("link-arg={}", object.display());
        let mut args = common.to_vec();
        args.extend(cross);
        args.extend(["-C", "relocation-model=static", "-C", &arg, main.to_str().unwrap()]);
        args.extend(["-o", exe.to_str().unwrap()]);
        run_tool("rustc", &args).unwrap();
    };
    // What the program prints on this machine, compiled by rustc alone.
    let (native_o, native) = (dir.path("native.o"), dir.path("native"));
    emit(&[], "2", "--emit=obj", &native_o);
    link(&[], &native_o, &native);
    let native = run_exe(&native).unwrap();
    assert!(
        native.0.lines().count() >= 20 && native.0.contains("30! = 265252859812191058636308480000000"),
        "{native:?}"
    );
    // With "z" the search in a `HashMap` is a function of its own, whose
    // result is a vector of i1 in memory.
    for level in ["0", "2", "z"] {
        let (ll, reference_o) = (dir.path(&format!("library{level}.ll")), dir.path(&format!("reference{level}.o")));
        emit(&cross, level, "--emit=llvm-ir", &ll);
        emit(&cross, level, "--emit=obj", &reference_o);
        let reference = dir.path(&format!("reference{level}"));
        link(&cross, &reference_o, &reference);
        assert_eq!(run(&reference), native, "{}: opt-level={level}, the program of rustc", arch.name());
        let text = std::fs::read_to_string(&ll).unwrap();
        let (plain, opt) = import(&text, arch).unwrap_or_else(|e| panic!("{}: opt-level={level}: {e}", arch.name()));
        for (what, m) in [("", &plain), ("-opt", &opt)] {
            let obj = backend.compile(m).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
            let o = dir.path(&format!("library{level}{what}.o"));
            std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
            let exe = dir.path(&format!("library{level}{what}"));
            link(&cross, &o, &exe);
            assert_eq!(run(&exe), native, "{}: opt-level={level}, RYVEX{what}", arch.name());
        }
    }
}

#[test]
fn rust_library_with_the_standard_library() {
    rust_library((None, Arch::X86_64, &ryvex_x64::X64, None));
}

#[test]
fn rust_library_with_the_standard_library_on_aarch64() {
    rust_library((Some("aarch64-unknown-linux-musl"), Arch::Aarch64, &ryvex_a64::A64, Some("qemu-aarch64")));
}

#[test]
fn rust_library_with_the_standard_library_on_riscv64() {
    rust_library((Some("riscv64gc-unknown-linux-musl"), Arch::Riscv64, &ryvex_rv64::Rv64, Some("qemu-riscv64")));
}

#[test]
fn rust_library_with_the_standard_library_on_loongarch64() {
    let target = "loongarch64-unknown-linux-musl";
    rust_library((Some(target), Arch::Loongarch64, &ryvex_la64::La64, Some("qemu-loongarch64")));
}

#[test]
fn rust_library_with_the_standard_library_on_ppc64le() {
    rust_library((Some("powerpc64le-unknown-linux-musl"), Arch::Ppc64le, &ryvex_ppc64::Ppc64, Some("qemu-ppc64le")));
}

#[test]
fn c_programs_run_on_aarch64() {
    run_bare(&AARCH64);
}

#[test]
fn c_programs_run_on_riscv64() {
    run_bare(&RISCV64);
}

/// The System V convention of x86-64 between RYVEX and clang, natively:
/// the arguments and results of `abi.c`, and the structures of `packed.c`,
/// among which those whose eightbytes hold two floats, which clang writes
/// as `<2 x float>` (alone, `{ <2 x float>, double }`, `{ double, <2 x
/// float> }`, `{ <2 x float>, <2 x float> }`, `{ <2 x float>, float }`).
#[test]
fn ryvex_and_clang_call_each_other_on_x86_64() {
    calls_bare_in(&X86_64, "abi.c", 600);
    calls_bare_in(&X86_64, "packed.c", 400);
}

#[test]
fn ryvex_and_clang_call_each_other_on_aarch64() {
    calls_bare(&AARCH64);
    wide_bare(&AARCH64);
}

#[test]
fn ryvex_and_clang_call_each_other_on_riscv64() {
    calls_bare(&RISCV64);
    wide_bare(&RISCV64);
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types (`long`, `int`, `double`, structures of 8 and 16 bytes, `long
/// double`, a `double` here), most on the stack, after named parameters
/// some of which are on the stack too: the two sides of
/// `abi/many_variable.c` of ryvex-c, which call each other, their own side
/// and through pointers, and read a `va_list` the other compiler made, one
/// imported from clang's IR and compiled by RYVEX, the other compiled by
/// clang, in both orders, then both by RYVEX. Each prints 52 lines.
fn many_variable_bare(bare: &Bare) {
    calls_bare_in(bare, "many_variable.c", 51);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_x86_64() {
    many_variable_bare(&X86_64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_aarch64() {
    many_variable_bare(&AARCH64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_riscv64() {
    many_variable_bare(&RISCV64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_loongarch64() {
    many_variable_bare(&LOONGARCH64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_ppc64le() {
    many_variable_bare(&PPC64LE);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_ppc64() {
    many_variable_bare(&PPC64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_sparc64() {
    many_variable_bare(&SPARC64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_mips64el() {
    many_variable_bare(&MIPS64EL);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_mips64() {
    many_variable_bare(&MIPS64);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_s390x() {
    many_variable_bare(&S390X);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_i686() {
    many_variable_bare(&I686);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_riscv32() {
    many_variable_bare(&RISCV32);
}

#[test]
fn ryvex_and_clang_pass_many_variable_arguments_on_armv7() {
    many_variable_bare(&ARMV7);
}
