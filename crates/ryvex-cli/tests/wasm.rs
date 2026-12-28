//! LLVM IR of `wasm32` compiled by RYVEX: complete modules, objects that
//! `wasm-ld` links with those of clang and with the C and C++ libraries of
//! WASI, and the commands that make them. The programs run in Node.js, and
//! print what the same ones print when clang or rustc compiles them.
//!
//! A test says what it lacks and is skipped: `node`, `clang`, `clang++`,
//! `wasm-ld`, `rustc` with `wasm32-wasip1`, or the libraries of WASI, which
//! are those of the packages `wasi-libc`, `libc++-dev-wasm32`,
//! `libc++abi-dev-wasm32` and `libclang-rt-dev-wasm32` of Debian and Ubuntu,
//! under `/` or the root that `RYVEX_WASI_ROOT` names.
#![cfg(unix)]

mod cross;

use cross::{TempDir, build, ir_build, tool, works};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const LEVELS: [&str; 3] = ["-O0", "-O1", "-O2"];

fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wasm").join(name)
}

/// Whether these tools are there; what is not is said.
fn has(tools: &[&str]) -> bool {
    let missing: Vec<_> = tools.iter().filter(|t| !works(t, &["--version"])).collect();
    if !missing.is_empty() {
        eprintln!("skipped: missing: {missing:?}");
    }
    missing.is_empty()
}

/// The libraries of WASI: their `usr`, and the archive of the functions
/// that clang calls.
struct Wasi {
    usr: PathBuf,
    builtins: PathBuf,
}

impl Wasi {
    fn find() -> Option<Wasi> {
        let root = std::env::var_os("RYVEX_WASI_ROOT").map_or(PathBuf::from("/"), PathBuf::from);
        let usr = root.join("usr");
        let inside = |dir: PathBuf| {
            let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
            entries.map(|e| e.path()).collect::<Vec<_>>()
        };
        let versions = inside(usr.join("lib")).into_iter().filter(|p| p.to_string_lossy().contains("/llvm-"));
        let versions = versions.flat_map(|p| inside(p.join("lib/clang")));
        let builtins = versions.map(|p| p.join("lib/wasi/libclang_rt.builtins-wasm32.a")).find(|p| p.exists());
        let found = builtins.filter(|_| usr.join("lib/wasm32-wasi/libc.a").exists());
        if found.is_none() {
            eprintln!("skipped: no libraries of WASI under {} (RYVEX_WASI_ROOT)", root.display());
        }
        Some(Wasi { usr, builtins: found? })
    }

    fn has_cxx(&self) -> bool {
        let there = self.usr.join("lib/wasm32-wasi/libc++abi.a").exists();
        if !there {
            eprintln!("skipped: no C++ library of WASI");
        }
        there
    }

    fn target(&self) -> [String; 4] {
        // The headers of C++, which only the clang of the same packages
        // looks for there.
        let headers = self.usr.join("include/wasm32-wasi/c++/v1").display().to_string();
        ["--target=wasm32-wasi".into(), format!("--sysroot={}", self.usr.display()), "-isystem".into(), headers]
    }

    /// The libraries of a program of C, or of C++.
    fn libraries(&self, cxx: bool) -> Vec<String> {
        let names: &[&str] =
            if cxx { &["-nodefaultlibs", "-lc++", "-lc++abi", "-lc"] } else { &["-nodefaultlibs", "-lc"] };
        names.iter().map(|s| s.to_string()).chain([self.builtins.display().to_string()]).collect()
    }
}

fn clang(dir: &TempDir, program: &str, wasi: &Wasi, args: &[&str]) {
    tool(dir, Command::new(program).args(wasi.target()).arg("-w").args(args));
}

/// Links objects by clang++ (`cxx`) or clang, the linker silent.
fn link(dir: &TempDir, wasi: &Wasi, cxx: bool, objects: &[&str], out: &str) {
    let mut c = Command::new(if cxx { "clang++" } else { "clang" });
    c.args(wasi.target()).args(objects).args(wasi.libraries(cxx));
    // The stack has 64 KiB if nothing is said, which some programs overflow.
    c.args(["-Wl,--fatal-warnings,-z,stack-size=1048576", "-o", out]);
    tool(dir, &mut c);
}

/// What a program of WASI prints, and its status.
fn wasi_run(dir: &TempDir, wasm: &str, args: &[&str]) -> (String, String, Option<i32>) {
    let mut c = Command::new("node");
    let o = c.arg("--no-warnings").arg(source("wasi.mjs")).arg(wasm).args(args).current_dir(&dir.0).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (text(&o.stdout), text(&o.stderr), o.status.code())
}

/// What a module that has no system prints, with what `main` returns.
fn run_alone(dir: &TempDir, wasm: &str) -> String {
    tool(dir, Command::new("node").arg(source("run.js")).arg(wasm))
}

/// The C ABI, and the calls of another type, in modules RYVEX makes alone.
#[test]
fn modules_of_c() {
    if !has(&["clang", "node"]) {
        return;
    }
    let dir = TempDir::new("wasm-modules");
    for name in ["abi", "types"] {
        let expected = std::fs::read_to_string(source(&format!("{name}.expected"))).unwrap();
        for front in LEVELS {
            let mut c = Command::new("clang");
            c.args(["--target=wasm32", "-ffreestanding", "-w", front, "-S", "-emit-llvm", "-o", "m.ll"]);
            tool(&dir, c.arg(source(&format!("{name}.c"))));
            for level in LEVELS {
                build(&dir, &["m.ll", level, "-o", "m.wasm"]);
                assert_eq!(run_alone(&dir, "m.wasm"), expected, "{name}: clang {front}, ryvex {level}");
            }
        }
    }
}

/// Names for the host, constructors, the size of the memory, a function
/// that is another name of one, and what an address below the first page
/// reads: all from the text of the module.
#[test]
fn the_interface_of_a_module() {
    if !has(&["node"]) {
        return;
    }
    let dir = TempDir::new("wasm-interface");
    let text = r#"target datalayout = "e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128-ni:1:10:20"
target triple = "wasm32-unknown-unknown"
%pair = type { ptr, i32 }
@n = global i32 5
@pairs = global [2 x %pair] [%pair { ptr @n, i32 1 }, %pair { ptr @add, i32 2 }]
@llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @last, ptr null }, { i32, ptr, ptr } { i32 100, ptr @start, ptr null }]
@same = alias i32 (i32, i32), ptr @add
declare i32 @give(i32) #0
declare i32 @llvm.wasm.memory.size.i32(i32)
declare i32 @llvm.wasm.memory.grow.i32(i32, i32)
define internal void @start() {
  store i32 40, ptr @n
  ret void
}
define internal void @last() {
  %a = load i32, ptr @n
  %b = mul i32 %a, 2
  store i32 %b, ptr @n
  ret void
}
define i32 @add(i32 %a, i32 %b) #1 {
  %r = add i32 %a, %b
  ret i32 %r
}
define hidden i32 @main() {
  %p = load ptr, ptr @pairs
  %a = load i32, ptr %p
  %f = load ptr, ptr getelementptr ([2 x %pair], ptr @pairs, i32 0, i32 1)
  %b = call i32 %f(i32 %a, i32 1)
  %c = call i32 @same(i32 %b, i32 1)
  %d = call i32 @give(i32 %c)
  ret i32 %d
}
define i32 @pages(i32 %more) {
  %a = call i32 @llvm.wasm.memory.size.i32(i32 0)
  %o = call i32 @llvm.wasm.memory.grow.i32(i32 0, i32 %more)
  %b = call i32 @llvm.wasm.memory.size.i32(i32 0)
  %same = icmp eq i32 %a, %o
  %d = sub i32 %b, %a
  %r = select i1 %same, i32 %d, i32 -1
  ret i32 %r
}
attributes #0 = { "wasm-import-module"="host" "wasm-import-name"="give me" }
attributes #1 = { "wasm-export-name"="plus" }
"#;
    std::fs::write(dir.0.join("m.ll"), text).unwrap();
    let js = "const m = new WebAssembly.Module(require('fs').readFileSync('m.wasm'));\n\
              const { exports: e } = new WebAssembly.Instance(m, { host: { 'give me': x => x + 1000 } });\n\
              // `main` calls the constructors.\n\
              const result = e.main(), n = new Uint32Array(e.memory.buffer)[e.n.value / 4];\n\
              console.log(result, e.pages(3), e.plus(2, 3), typeof e.start, n);\n";
    std::fs::write(dir.0.join("run.js"), js).unwrap();
    for level in LEVELS {
        build(&dir, &["m.ll", level, "-o", "m.wasm"]);
        assert_eq!(tool(&dir, Command::new("node").arg("run.js")), "1082 3 5 undefined 80\n", "{level}");
    }
}

/// What RYVEX would compile to something else than what the module says is
/// refused, by its name.
#[test]
fn what_is_refused() {
    let dir = TempDir::new("wasm-refused");
    let refused = |body: &str, args: &[&str], why: &str| {
        let text = format!("target triple = \"wasm32-unknown-unknown\"\n{body}");
        std::fs::write(dir.0.join("m.ll"), text).unwrap();
        let (done, said) = ir_build(&dir, &[&["m.ll", "-o", "m.wasm"], args].concat());
        assert!(!done && said.contains(why) && !dir.0.join("m.wasm").exists(), "{why}: {said}");
    };
    let threads =
        "define i32 @main() #0 {\n  ret i32 0\n}\nattributes #0 = { \"target-features\"=\"+atomics,+bulk-memory\" }\n";
    refused(threads, &[], "+atomics");
    refused("@t = addrspace(1) global i32 0\ndefine i32 @main() {\n  ret i32 0\n}\n", &[], "addrspace(1)");
    let vector = "define <4 x i32> @f(<4 x i32> %x) #0 {\n  ret <4 x i32> %x\n}\nattributes #0 = { \"target-features\"=\"+simd128\" }\n";
    refused(vector, &[], "+simd128");
    let catches = "declare i32 @__gxx_wasm_personality_v0(...)\ndeclare void @g()\n\
                   define void @f() personality ptr @__gxx_wasm_personality_v0 {\n  invoke void @g() to label %a unwind label %b\n\
                   a:\n  ret void\nb:\n  %p = cleanuppad within none []\n  cleanupret from %p unwind to caller\n}\n";
    refused(catches, &[], "-fwasm-exceptions");
    refused(
        "declare ptr @llvm.returnaddress(i32)\ndefine ptr @f() {\n  %r = call ptr @llvm.returnaddress(i32 0)\n  ret ptr %r\n}\n",
        &[],
        "returnaddress",
    );
    // Nothing calls the constructors of a module without `main`.
    let orphan = "@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 1, ptr @c, ptr null }]\n\
                  define internal void @c() {\n  ret void\n}\n";
    refused(orphan, &[], "main");
    // A program of a system needs its C library.
    std::fs::write(
        dir.0.join("s.ll"),
        "target triple = \"wasm32-unknown-wasip1\"\ndefine i32 @main() {\n  ret i32 0\n}\n",
    )
    .unwrap();
    let (done, said) = ir_build(&dir, &["s.ll"]);
    assert!(!done && said.contains("wasip1") && said.contains("--object"), "{said}");
}

/// The programs of C of the tests of the import, their objects by RYVEX
/// linked with the C library of WASI.
#[test]
fn programs_of_c_for_wasi() {
    if !has(&["clang", "wasm-ld", "node"]) {
        return;
    }
    let Some(wasi) = Wasi::find() else { return };
    let dir = TempDir::new("wasm-wasi-c");
    let programs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/c");
    let mut names: Vec<_> = std::fs::read_dir(&programs).unwrap().map(|e| e.unwrap().path()).collect();
    names.retain(|p| p.extension().is_some_and(|e| e == "c"));
    names.sort();
    assert!(names.len() > 15);
    let mut ran = 0;
    for path in names {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let c = path.to_str().unwrap();
        for front in ["-O0", "-O2"] {
            clang(&dir, "clang", &wasi, &[front, "-S", "-emit-llvm", c, "-o", "p.ll"]);
            // What has no code there, as the address a function returns to.
            let mut theirs = Command::new("clang");
            theirs.args(wasi.target()).args(["-w", front, "-c", "p.ll", "-o", "p.o"]).current_dir(&dir.0);
            if !theirs.output().unwrap().status.success() {
                eprintln!("skipped: {name} {front}: clang does not compile it for WASI");
                continue;
            }
            ran += 1;
            link(&dir, &wasi, false, &["p.o"], "theirs.wasm");
            let theirs = wasi_run(&dir, "theirs.wasm", &[]);
            for level in ["-O0", "-O2"] {
                build(&dir, &["p.ll", "--object", level, "-o", "p.o"]);
                link(&dir, &wasi, false, &["p.o"], "ours.wasm");
                assert_eq!(wasi_run(&dir, "ours.wasm", &[]), theirs, "{name}: clang {front}, ryvex {level}");
            }
        }
    }
    assert!(ran > 30, "{ran} programs");
}

/// Symbols of every kind between two objects, one or both compiled by RYVEX:
/// aliases, weak ones defined or not, hidden ones, those the linker makes
/// for a section, addresses inside data, one address for each function.
#[test]
fn symbols_with_those_of_clang() {
    if !has(&["clang", "wasm-ld", "node"]) {
        return;
    }
    let Some(wasi) = Wasi::find() else { return };
    let dir = TempDir::new("wasm-symbols");
    // What nothing names is kept: the entries of the section.
    const ALL: &str = "-Wl,--no-gc-sections";
    for front in ["-O0", "-O2"] {
        for name in ["symbols", "symbols_other"] {
            let (c, ll) = (source(&format!("{name}.c")), format!("{name}.ll"));
            clang(&dir, "clang", &wasi, &[front, "-S", "-emit-llvm", c.to_str().unwrap(), "-o", &ll]);
            clang(&dir, "clang", &wasi, &[front, "-c", &ll, "-o", &format!("{name}.clang.o")]);
        }
        link(&dir, &wasi, false, &["symbols.clang.o", "symbols_other.clang.o", ALL], "theirs.wasm");
        let theirs = wasi_run(&dir, "theirs.wasm", &[]);
        assert!(theirs.0.starts_with("3 6 2\ntail 1\n2 8 42\n1 -1\n3 94 3\n"), "{theirs:?}");
        for level in LEVELS {
            for name in ["symbols", "symbols_other"] {
                build(&dir, &[&format!("{name}.ll"), "--object", level, "-o", &format!("{name}.o")]);
            }
            for [a, b] in [
                ["symbols.o", "symbols_other.o"],
                ["symbols.clang.o", "symbols_other.o"],
                ["symbols.o", "symbols_other.clang.o"],
            ] {
                link(&dir, &wasi, false, &[a, b, ALL], "ours.wasm");
                assert_eq!(wasi_run(&dir, "ours.wasm", &[]), theirs, "{a} {b}: clang {front}, ryvex {level}");
            }
        }
    }
}

/// Two files of a program of C++, one or both compiled by RYVEX: what both
/// define is there once, and the constructors and the destructors run in
/// their order.
#[test]
fn objects_of_cxx_with_those_of_clang() {
    if !has(&["clang++", "wasm-ld", "node"]) {
        return;
    }
    let Some(wasi) = Wasi::find().filter(Wasi::has_cxx) else { return };
    let dir = TempDir::new("wasm-wasi-cxx");
    let file = |name: &str| source(name).to_str().unwrap().to_string();
    clang(&dir, "clang++", &wasi, &["-c", &file("throw.cpp"), "-o", "throw.o"]);
    for front in ["-O0", "-O2"] {
        for name in ["first", "second"] {
            let (cpp, ll, o) = (file(&format!("{name}.cpp")), format!("{name}.ll"), format!("{name}.clang.o"));
            // With exceptions: an `invoke` is a call.
            clang(&dir, "clang++", &wasi, &["-std=c++20", front, "-S", "-emit-llvm", &cpp, "-o", &ll]);
            clang(&dir, "clang++", &wasi, &[front, "-c", &ll, "-o", &o]);
        }
        let run = |a: &str, b: &str| {
            link(&dir, &wasi, true, &[a, b, "throw.o"], "p.wasm");
            wasi_run(&dir, "p.wasm", &["one", "two words"])
        };
        // The order of the objects is that of their constructors.
        let theirs = run("first.clang.o", "second.clang.o");
        let turned = run("second.clang.o", "first.clang.o");
        assert!(theirs.2 == Some(7) && theirs.0.contains("two words\n-second\nends\n-first\n"), "{theirs:?}");
        for level in ["-O0", "-O2"] {
            for name in ["first", "second"] {
                build(&dir, &[&format!("{name}.ll"), "--object", level, "-o", &format!("{name}.o")]);
            }
            assert_eq!(run("first.o", "second.o"), theirs, "clang {front}, ryvex {level}");
            assert_eq!(run("first.clang.o", "second.o"), theirs, "the second alone: clang {front}, ryvex {level}");
            assert_eq!(run("second.clang.o", "first.o"), turned, "the first alone: clang {front}, ryvex {level}");
        }
    }
}

/// A program of Rust: its crate by RYVEX, its standard library as rustc has
/// it.
#[test]
fn a_program_of_rust_for_wasi() {
    let has_target = || {
        let o = Command::new("rustc").args(["--print", "target-libdir", "--target", "wasm32-wasip1"]).output();
        let dir = o.ok().map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
        let there = dir.is_some_and(|d| d.join("self-contained/crt1-command.o").exists());
        if !there {
            eprintln!("skipped: rustc has no standard library for wasm32-wasip1");
        }
        there
    };
    if !has(&["rustc", "wasm-ld", "node"]) || !has_target() {
        return;
    }
    let dir = TempDir::new("wasm-wasi-rust");
    std::fs::copy(source("program.rs"), dir.0.join("program.rs")).unwrap();
    // The linker rustc runs, which takes the object of RYVEX for that of
    // the crate.
    std::fs::create_dir(dir.0.join("bin")).unwrap();
    let linker = dir.0.join("bin/wasm-ld");
    let shell = "#!/bin/bash\nargs=()\nfor x in \"$@\"; do\n  case \"$x\" in *cgu.0.rcgu.o) x=ours.o;; esac\n  args+=(\"$x\")\n\
                 done\n[ \"${args[0]}\" = -flavor ] && args=(\"${args[@]:2}\")\nexec wasm-ld \"${args[@]}\"\n";
    std::fs::write(&linker, shell).unwrap();
    std::fs::set_permissions(&linker, std::fs::Permissions::from_mode(0o755)).unwrap();
    for front in ["-Copt-level=0", "-Copt-level=3"] {
        let rustc = |args: &[&str]| {
            let mut c = Command::new("rustc");
            c.args(["--edition=2024", "--target=wasm32-wasip1", "-Ccodegen-units=1", front, "program.rs"]);
            tool(&dir, c.args(args));
        };
        rustc(&["--emit=llvm-ir=p.ll,link=theirs.wasm"]);
        let theirs = wasi_run(&dir, "theirs.wasm", &["one", "two words"]);
        assert_eq!(theirs.2, Some(3), "{theirs:?}");
        for level in ["-O0", "-O2"] {
            build(&dir, &["p.ll", "--object", level, "-o", "ours.o"]);
            rustc(&["-Clinker=bin/wasm-ld", "--emit=link=ours.wasm"]);
            assert_eq!(wasi_run(&dir, "ours.wasm", &["one", "two words"]), theirs, "rustc {front}, ryvex {level}");
        }
    }
}

/// `ryvex c++ --target=wasm32-wasi`, with each compiler.
#[test]
fn the_command_of_cxx() {
    if !has(&["clang++", "wasm-ld", "node"]) {
        return;
    }
    let Some(wasi) = Wasi::find().filter(Wasi::has_cxx) else { return };
    let dir = TempDir::new("wasm-command");
    let files = ["first.cpp", "second.cpp", "throw.cpp"].map(source);
    let mut printed = vec![];
    for (compiler, level) in [("llvm", "-O2"), ("ryvex", "-O2"), ("ryvex", "-O0")] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        c.args(["c++", "--compiler", compiler, level, "-std=c++20"]).args(wasi.target()).args(&files);
        tool(&dir, c.args(wasi.libraries(true)).args(["-o", "p.wasm"]).env("RYVEX_HOME", dir.0.join("home")));
        printed.push(wasi_run(&dir, "p.wasm", &["word"]));
    }
    assert!(printed[0].2 == Some(7) && printed.iter().all(|p| *p == printed[0]), "{printed:?}");
}
