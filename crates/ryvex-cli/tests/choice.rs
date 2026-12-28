//! The choice of the user between RYVEX and LLVM: where it comes from, that
//! neither compiler ever replaces the other in silence, and the drivers of
//! C++ and Swift (`ryvex c++`, `ryvex swiftc`), of C (`ryvex cc --compiler
//! llvm`) and of LLVM IR (`ryvex ir build --compiler llvm`) with both.
//!
//! Every test has a `RYVEX_HOME` of its own. Those that need clang++ or
//! swiftc say it and are skipped where they are missing.
#![cfg(unix)]

mod cross;

use cross::{TempDir, works};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

/// What a command printed, and its status.
#[derive(Debug, PartialEq)]
struct Outcome {
    out: String,
    err: String,
    code: Option<i32>,
}

fn run(command: &mut Command) -> Outcome {
    let o = command.output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    Outcome {
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
        code: o.status.code(),
    }
}

/// A command in `dir` with a `RYVEX_HOME` of its own, and none of the
/// variables of the user that choose.
fn at(dir: &TempDir, program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(program);
    c.current_dir(&dir.0).env("RYVEX_HOME", dir.0.join("home"));
    for v in [
        "RYVEX_COMPILER",
        "RYVEX_BACKEND",
        "RYVEX_CACHE",
        "RYVEX_CLANG",
        "RYVEX_CLANGXX",
        "RYVEX_SWIFTC",
        "RYVEX_LLC",
        "RYVEX_SYSTEM_CC",
        "CXX",
        "CC",
        "SWIFTC",
        "RUSTC",
    ] {
        c.env_remove(v);
    }
    c
}

fn ryvex(dir: &TempDir, args: &[&str]) -> Command {
    let mut c = at(dir, RYVEX);
    c.args(args);
    c
}

fn done(command: &mut Command) -> Outcome {
    let o = run(command);
    assert_eq!(o.code, Some(0), "{command:?}: {}", o.err);
    o
}

/// The command must fail; what it says.
fn refused(command: &mut Command) -> String {
    let o = run(command);
    assert_ne!(o.code, Some(0), "{command:?} did it: {}", o.err);
    o.err
}

fn sources(dir: &TempDir, names: &[&str]) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/choice");
    for name in names {
        std::fs::copy(from.join(name), dir.0.join(name)).unwrap();
    }
}

fn write(dir: &TempDir, name: &str, text: &str) {
    std::fs::write(dir.0.join(name), text).unwrap();
}

fn script(path: &Path, text: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{text}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Whether RYVEX compiles C++ with its exceptions for this host, from
/// clang++.
fn cxx() -> bool {
    let host = cfg!(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")));
    let ok = host && works("clang++", &["--version"]);
    if !ok {
        eprintln!("skipped: no clang++, or not a Linux host whose exceptions RYVEX compiles");
    }
    ok
}

fn swift() -> bool {
    let host = cfg!(all(target_os = "linux", target_arch = "x86_64"));
    let ok = host && works("swiftc", &["--version"]);
    if !ok {
        eprintln!("skipped: no swiftc for x86-64 Linux");
    }
    ok
}

/// LLVM signs its objects (`.comment`), RYVEX does not.
fn by_llvm(file: &Path) -> bool {
    let bytes = std::fs::read(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    bytes.windows(14).any(|w| w == b"clang version ")
}

/// The compiler `ryvex compiler list` gives a language, and why.
fn chosen(command: &mut Command, language: &str) -> (String, String) {
    let list = done(command.args(["compiler", "list"])).out;
    let line = list.lines().find(|l| l.split_whitespace().next() == Some(language)).unwrap_or_else(|| panic!("{list}"));
    (line[12..22].trim().to_string(), line[22..64].trim().to_string())
}

#[test]
fn where_the_choice_comes_from() {
    let dir = TempDir::new("choice-order");
    let list = |language: &str| chosen(&mut at(&dir, RYVEX), language);
    let is = |got: (String, String), name: &str, why: &str| {
        assert!(got.0 == name && got.1.contains(why), "{got:?}: {name}, {why}");
    };
    is(list("swift"), "ryvex", "the default");
    is(list("rust"), "llvm", "no RYVEX backend");
    // The configuration of the versions before the languages.
    std::fs::create_dir_all(dir.0.join("home")).unwrap();
    write(&dir, "home/config", "other=1\ncompiler=llvm\n");
    for language in ["rust", "c++", "swift", "llvm-ir", "c"] {
        is(list(language), "llvm", "kept for all");
    }
    let o = done(&mut ryvex(&dir, &["compiler", "use", "ryvex", "--for", "swift"]));
    assert_eq!(o.out, "ryvex builds swift with ryvex from now on\n");
    is(list("swift"), "ryvex", "kept for swift");
    is(list("c++"), "llvm", "kept for all");
    is(chosen(at(&dir, RYVEX).env("RYVEX_COMPILER", "llvm"), "swift"), "llvm", "RYVEX_COMPILER");
    // The choice for all does not take the place of that of a language,
    // which is said.
    let o = done(&mut ryvex(&dir, &["compiler", "use", "llvm"]));
    assert!(o.err.contains("swift keeps its own choice, ryvex"), "{}", o.err);
    let config = std::fs::read_to_string(dir.0.join("home/config")).unwrap();
    assert_eq!(config, "other=1\ncompiler.swift=ryvex\ncompiler=llvm\n");
    done(&mut ryvex(&dir, &["compiler", "forget", "--for", "swift"]));
    is(list("swift"), "llvm", "kept for all");
    done(&mut ryvex(&dir, &["compiler", "forget"]));
    is(list("swift"), "ryvex", "the default");
    done(&mut ryvex(&dir, &["compiler", "use", "llvm", "--for=cpp"]));
    is(list("c++"), "llvm", "kept for c++");
    done(&mut ryvex(&dir, &["compiler", "forget", "--all"]));
    is(list("c++"), "ryvex", "the default");
    assert_eq!(std::fs::read_to_string(dir.0.join("home/config")).unwrap(), "other=1\n");
}

/// The option is stronger than the variable, which is stronger than the
/// configuration: seen from what compiles.
#[test]
fn the_strongest_choice_compiles() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-strongest");
    write(&dir, "f.cpp", "int f(int n) { return n + 1; }\n");
    let compiled = |options: &[&str], variable: Option<&str>| {
        let mut c = ryvex(&dir, &["c++", "-c", "f.cpp"]);
        c.args(options);
        if let Some(v) = variable {
            c.env("RYVEX_COMPILER", v);
        }
        let o = done(&mut c);
        assert_eq!((o.out.as_str(), o.err.as_str()), ("", ""), "a build that works says nothing");
        if by_llvm(&dir.0.join("f.o")) { "llvm" } else { "ryvex" }
    };
    assert_eq!(compiled(&[], None), "ryvex");
    done(&mut ryvex(&dir, &["compiler", "use", "llvm", "--for", "c++"]));
    assert_eq!(compiled(&[], None), "llvm");
    assert_eq!(compiled(&[], Some("ryvex")), "ryvex");
    assert_eq!(compiled(&["--compiler", "llvm"], Some("ryvex")), "llvm");
    assert_eq!(compiled(&["--compiler=ryvex"], Some("llvm")), "ryvex");
    // -v says it.
    let said = |c: &str| done(&mut ryvex(&dir, &["c++", "-v", "-c", "f.cpp", "--compiler", c])).err;
    assert!(said("llvm").contains("ryvex c++ with llvm (--compiler)"));
    assert!(said("ryvex").contains(" with ryvex\n"));
}

#[test]
fn unknown_names_are_errors() {
    let dir = TempDir::new("choice-unknown");
    let names = "ryvex or llvm";
    assert!(refused(&mut ryvex(&dir, &["compiler", "use", "gcc"])).contains(names));
    assert!(refused(&mut ryvex(&dir, &["c++", "--compiler", "gcc", "x.cpp"])).contains(names));
    assert!(refused(ryvex(&dir, &["cc", "x.c"]).env("RYVEX_COMPILER", "gcc")).contains(names));
    let languages = refused(&mut ryvex(&dir, &["compiler", "use", "llvm", "--for", "zig"]));
    assert!(languages.contains("rust, c++, swift, llvm-ir, c"), "{languages}");
    std::fs::create_dir_all(dir.0.join("home")).unwrap();
    write(&dir, "home/config", "compiler.swift=lvm\n");
    let said = refused(&mut ryvex(&dir, &["swiftc", "x.swift"]));
    assert!(said.contains(names) && said.contains("home/config"), "{said}");
    // The command that chooses repairs it.
    done(&mut ryvex(&dir, &["compiler", "use", "llvm", "--for", "swift"]));
    assert_eq!(chosen(&mut at(&dir, RYVEX), "swift").0, "llvm");
}

/// LLVM chosen, by any way, and its tools missing: an error that says what to
/// install, and nothing built by RYVEX.
#[test]
fn llvm_missing_is_not_replaced() {
    let dir = TempDir::new("choice-no-llvm");
    std::fs::create_dir(dir.0.join("empty")).unwrap();
    write(&dir, "x.cpp", "int main() { return 0; }\n");
    write(&dir, "x.c", "int main(void) { return 0; }\n");
    write(&dir, "x.swift", "print(1)\n");
    write(&dir, "x.ll", "define i32 @main() {\n  ret i32 0\n}\n");
    let builds: [(&[&str], &str); 4] = [
        (&["c++", "x.cpp", "-o", "out"], "clang++ is not in the path: install clang"),
        (&["cc", "x.c", "-o", "out"], "clang is not in the path: install clang"),
        (&["swiftc", "x.swift", "-o", "out"], "swiftc is not in the path: install the Swift toolchain"),
        (&["ir", "build", "x.ll", "-o", "out"], "clang is not in the path: install clang"),
    ];
    let check = |c: &mut Command, why: &str, origin: &str| {
        let said = refused(c.env("PATH", dir.0.join("empty")));
        assert!(said.contains(why) && said.contains(origin), "{c:?}: {said}");
        assert!(!dir.0.join("out").exists(), "{c:?} built it");
    };
    for (args, why) in builds {
        check(ryvex(&dir, args).args(["--compiler", "llvm"]), why, "(--compiler)");
        check(ryvex(&dir, args).env("RYVEX_COMPILER", "llvm"), why, "(RYVEX_COMPILER)");
    }
    done(&mut ryvex(&dir, &["compiler", "use", "llvm"]));
    for (args, why) in builds {
        check(&mut ryvex(&dir, args), why, "kept for all");
    }
    let mut c = ryvex(&dir, &["build"]);
    check(c.env_remove("CARGO"), "cargo, which is not installed: rustup", "kept for all");
    // The tool a variable names is not replaced either.
    let said = refused(ryvex(&dir, &["ir", "build", "x.ll", "-o", "out"]).env("RYVEX_CLANG", "/nowhere/clang"));
    assert!(said.contains("RYVEX_CLANG=/nowhere/clang: no such program") && !dir.0.join("out").exists(), "{said}");
}

/// RYVEX chosen, or nobody chose, and it refuses the program, or its front-end
/// is missing: an error that says how LLVM builds it, and nothing built.
#[test]
fn what_ryvex_refuses_is_not_given_to_llvm() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-refused");
    write(&dir, "n.cpp", "int main() { long double x = 1; asm(\"fchs\" : \"+t\"(x)); return x > 0; }\n");
    write(&dir, "n.c", "int main(void) { long double x = 1; asm(\"fchs\" : \"+t\"(x)); return x > 0; }\n");
    done(at(&dir, "clang++").args(["-S", "-emit-llvm", "n.cpp", "-o", "n.ll"]));
    for (args, language) in [
        (&["c++", "n.cpp", "-o", "out"][..], "c++"),
        (&["ir", "build", "n.ll", "-o", "out"], "llvm-ir"),
        (&["cc", "n.c", "-o", "out"], "c"),
    ] {
        for choice in [&[][..], &["--compiler", "ryvex"]] {
            let said = refused(ryvex(&dir, args).args(choice));
            let hint = said.lines().last().unwrap_or("");
            assert!(said.contains("assembly"), "{args:?}: {said}");
            assert!(hint.contains("--compiler llvm") && hint.contains(&format!("--for {language})")), "{said}");
            assert!(!dir.0.join("out").exists(), "{args:?} built it");
        }
        done(ryvex(&dir, args).args(["--compiler", "llvm"]));
        std::fs::remove_file(dir.0.join("out")).unwrap();
    }
    // An error of the program is that of clang++, with its status.
    write(&dir, "bad.cpp", "int main() { return missing; }\n");
    let theirs = run(at(&dir, "clang++").args(["-c", "bad.cpp"]));
    for compiler in ["ryvex", "llvm"] {
        let ours = run(&mut ryvex(&dir, &["c++", "-c", "bad.cpp", "--compiler", compiler]));
        assert_eq!(ours, theirs, "{compiler}");
    }
}

/// A Rust program: the backend of RYVEX missing is an error where it is
/// chosen, and LLVM says that it builds where nobody chose.
#[test]
fn the_cargo_commands_choose_too() {
    let dir = TempDir::new("choice-cargo");
    std::fs::create_dir(dir.0.join("src")).unwrap();
    write(&dir, "Cargo.toml", "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n");
    write(&dir, "src/main.rs", "fn main() { println!(\"{:?}\", std::env::args().skip(1).collect::<Vec<_>>()); }\n");
    let cargo = |args: &[&str]| {
        let mut c = ryvex(&dir, args);
        // Not the target of this test, nor its options.
        for v in ["CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
            c.env_remove(v);
        }
        c.env("RYVEX_BACKEND", "/nowhere/backend.so");
        c
    };
    let said = refused(&mut cargo(&["build", "--compiler", "ryvex"]));
    assert!(
        said.contains("ryvex is chosen for Rust (--compiler)") && said.contains("ryvex build --compiler llvm"),
        "{said}"
    );
    let said = refused(cargo(&["build"]).env("RYVEX_COMPILER", "ryvex"));
    assert!(said.contains("(RYVEX_COMPILER)") && !dir.0.join("ryvex-out").exists(), "{said}");
    if !works("cargo", &["--version"]) {
        eprintln!("skipped: no cargo in the path");
        return;
    }
    let o = done(&mut cargo(&["run", "--offline", "--", "--compiler", "gcc"]));
    assert_eq!(o.out, "[\"--compiler\", \"gcc\"]\n");
    let line = o.err.lines().find(|l| l.contains("LLVM builds this")).unwrap_or_else(|| panic!("{}", o.err));
    assert!(line.contains("not installed") && line.contains("ryvex compiler use llvm --for rust"), "{line}");
    let o = done(&mut cargo(&["run", "--offline", "--compiler=llvm"]));
    assert!(o.err.contains("ryvex run with llvm") && !o.err.contains("LLVM builds this"), "{}", o.err);
}

const LEVELS: [&str; 2] = ["-O0", "-O2"];

#[test]
fn a_program_of_cxx_by_both() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-cxx");
    sources(&dir, &["shapes.h", "shapes.cpp", "main.cpp"]);
    let flags = ["-std=c++17", "-Wall", "-Werror", "-D", "FACTOR=3"];
    done(at(&dir, "clang++").args(flags).args(["main.cpp", "shapes.cpp", "-o", "theirs"]));
    let want = run(&mut at(&dir, dir.0.join("theirs")));
    assert_eq!(want.code, Some(4), "{want:?}");
    for compiler in ["ryvex", "llvm"] {
        let cxx = |args: &[&str]| done(ryvex(&dir, &["c++", "--compiler", compiler]).args(flags).args(args));
        let same = |what: &str| {
            assert_eq!(run(&mut at(&dir, dir.0.join("ours"))), want, "{compiler}: {what}");
            std::fs::remove_file(dir.0.join("ours")).unwrap();
        };
        for level in LEVELS {
            cxx(&[level, "main.cpp", "shapes.cpp", "-o", "ours"]);
            same(level);
            // An object of each file, a library, and the link apart.
            cxx(&[level, "-c", "main.cpp", "shapes.cpp"]);
            assert_eq!(by_llvm(&dir.0.join("main.o")), compiler == "llvm");
            cxx(&["main.o", "shapes.o", "-o", "ours"]);
            same("objects");
            done(at(&dir, "ar").args(["rcs", "libshapes.a", "shapes.o"]));
            cxx(&[level, "main.cpp", "-L.", "-lshapes", "-oours"]);
            same("a library");
            // A shared library, and an executable of fixed address.
            cxx(&[level, "-fPIC", "-shared", "shapes.cpp", "-o", "libshared.so"]);
            cxx(&[level, "-no-pie", "-fno-pie", "main.cpp", "libshared.so", "-Wl,-rpath,$ORIGIN", "-o", "ours"]);
            same("a shared library");
        }
    }
    // Objects of the two in one program.
    done(ryvex(&dir, &["c++", "--compiler", "llvm", "-c", "main.cpp"]).args(flags));
    done(ryvex(&dir, &["c++", "--compiler", "ryvex", "main.o", "shapes.cpp", "-o", "ours"]).args(flags));
    assert_eq!(run(&mut at(&dir, dir.0.join("ours"))), want, "both");
}

#[test]
fn a_program_of_swift_by_both() {
    if !swift() {
        return;
    }
    let dir = TempDir::new("choice-swift");
    sources(&dir, &["main.swift", "shape.swift"]);
    let both = ["main.swift", "shape.swift"];
    done(at(&dir, "swiftc").args(both).args(["-O", "-o", "shapes"]));
    let want = run(&mut at(&dir, dir.0.join("shapes")));
    // The name of the module, that of the output, is in what it prints.
    assert!(want.out.contains("shapes.Shape(") && want.out.contains("refused -1"), "{want:?}");
    std::fs::remove_file(dir.0.join("shapes")).unwrap();
    for compiler in ["ryvex", "llvm"] {
        let swiftc = |args: &[&str]| done(ryvex(&dir, &["swiftc", "--compiler", compiler]).args(args));
        for level in ["-Onone", "-O"] {
            swiftc(&[level, "main.swift", "shape.swift", "-o", "shapes"]);
            assert_eq!(run(&mut at(&dir, dir.0.join("shapes"))), want, "{compiler} {level}");
            std::fs::remove_file(dir.0.join("shapes")).unwrap();
            swiftc(&[level, "-c", "main.swift", "shape.swift", "-module-name", "shapes"]);
            assert!(dir.0.join("main.o").exists() && dir.0.join("shape.o").exists());
            swiftc(&["main.o", "shape.o", "-o", "shapes"]);
            assert_eq!(run(&mut at(&dir, dir.0.join("shapes"))), want, "{compiler} {level}, objects");
            for f in ["shapes", "main.o", "shape.o"] {
                std::fs::remove_file(dir.0.join(f)).unwrap();
            }
        }
    }
    // Without -o, the output has the name swiftc gives it.
    write(&dir, "alone.swift", "print(\"alone\")\n");
    done(&mut ryvex(&dir, &["swiftc", "alone.swift"]));
    assert_eq!(run(&mut at(&dir, dir.0.join("alone"))).out, "alone\n");
    for option in ["-emit-library", "-sanitize=address", "-Xllvm"] {
        let said = refused(&mut ryvex(&dir, &["swiftc", "alone.swift", option, "x"]));
        assert!(said.contains(&format!("{option}: ")) && said.contains("ryvex swiftc --compiler llvm"), "{said}");
    }
}

/// What RYVEX does not honour is refused by its name, or a line names it
/// where the program does not change; the options of RYVEX are refused with
/// llvm.
#[test]
fn options_are_not_dropped_in_silence() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-options");
    write(&dir, "f.cpp", "int f() { return 1; }\n");
    for option in ["-flto", "-fsanitize=address", "-S", "-mcmodel=large", "--coverage", "-funheard-of"] {
        let said = refused(&mut ryvex(&dir, &["c++", "-c", "f.cpp", option]));
        assert!(said.contains(&format!("{option}: ")), "{said}");
        assert!(said.contains("ryvex c++ --compiler llvm"), "{said}");
        assert!(!dir.0.join("f.o").exists());
    }
    let o = done(&mut ryvex(&dir, &["c++", "-c", "f.cpp", "-g", "-gz", "-ffunction-sections"]));
    // `-g` is honoured, and not named.
    assert!(o.err.contains("no such thing: -gz -ffunction-sections"), "{}", o.err);
    let with_llvm = |args: &[&str]| refused(ryvex(&dir, args).args(["--compiler", "llvm"]));
    assert!(with_llvm(&["c++", "-c", "f.cpp", "--cache", "off"]).contains("--cache is an option of RYVEX"));
    write(&dir, "f.c", "int f(void) { return 1; }\n");
    assert!(with_llvm(&["cc", "-c", "f.c", "--explain"]).contains("--explain is an option of RYVEX"));
    // Shown, and not run.
    std::fs::remove_file(dir.0.join("f.o")).unwrap();
    let o = done(&mut ryvex(&dir, &["c++", "-###", "-O2", "f.cpp", "-o", "p"]));
    let steps: Vec<&str> = o.err.lines().collect();
    assert_eq!(steps.len(), 3, "{}", o.err);
    assert!(steps[0].contains("-S -emit-llvm") && steps[1].contains("ryvex ir build") && steps[2].ends_with("-o p"));
    assert!(!dir.0.join("p").exists());
    // Neither is taken for the other.
    let version = |c: &str| done(&mut ryvex(&dir, &["c++", "--version", "--compiler", c])).out;
    assert!(version("ryvex").starts_with("ryvex c++ ") && version("ryvex").contains("This is not clang++"));
    assert_eq!(version("llvm"), done(at(&dir, "clang++").arg("--version")).out);
}

/// Links named as the compilers to `ryvex`, first in the path: the real tools
/// are found behind them, and a script that comes back to RYVEX is stopped.
#[test]
fn a_link_does_not_find_itself() {
    let dir = TempDir::new("choice-loop");
    let links = dir.0.join("links");
    std::fs::create_dir(&links).unwrap();
    for name in ["c++", "g++", "clang++", "clang", "cc", "swiftc", "x86_64-linux-gnu-clang++"] {
        symlink(RYVEX, links.join(name)).unwrap();
    }
    write(&dir, "p.cpp", "#include <cstdio>\nint main() { try { throw 0; } catch (int) { std::puts(\"p\"); } }\n");
    // Nothing behind the links.
    for (name, args) in [("clang++", ["p.cpp", "-o", "p"]), ("g++", ["--compiler=llvm", "p.cpp", "-op"])] {
        let said = refused(at(&dir, links.join(name)).env("PATH", &links).args(args));
        assert!(said.contains("clang++ is not in the path"), "{name}: {said}");
    }
    // A script of the name of the real one that comes back.
    let around = dir.0.join("around");
    std::fs::create_dir(&around).unwrap();
    for name in ["clang++", "swiftc"] {
        script(&around.join(name), &format!("exec {} \"$@\"", links.join(name).display()));
    }
    for compiler in ["ryvex", "llvm"] {
        let mut c = at(&dir, links.join("c++"));
        c.env("PATH", format!("{}:/usr/bin:/bin", around.display())).env("RYVEX_COMPILER", compiler);
        let said = refused(c.args(["p.cpp", "-o", "p"]));
        assert!(said.contains("RYVEX_CLANGXX"), "{compiler}: {said}");
        let said = refused(
            at(&dir, links.join("swiftc"))
                .env("PATH", format!("{}:/usr/bin:/bin", around.display()))
                .env("RYVEX_COMPILER", compiler)
                .args(["p.swift", "-module-name", "p", "-o", "p"]),
        );
        assert!(said.contains("RYVEX_SWIFTC"), "{compiler}: {said}");
    }
    if !cxx() {
        return;
    }
    let mut path = vec![links.clone()];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(path).unwrap();
    for name in ["c++", "g++", "clang++"] {
        for compiler in ["ryvex", "llvm"] {
            let mut c = at(&dir, links.join(name));
            done(c.env("PATH", &path).env("RYVEX_COMPILER", compiler).args(["-c", "p.cpp", "-o", "p.o"]));
            assert_eq!(by_llvm(&dir.0.join("p.o")), compiler == "llvm", "{name}");
        }
    }
    // The link of a module of C++, with the links in the path and in CXX.
    done(at(&dir, "clang++").args(["-S", "-emit-llvm", "p.cpp", "-o", "p.ll"]));
    for cxx in ["ryvex c++", "c++"] {
        let mut c = ryvex(&dir, &["ir", "build", "p.ll", "-o", "p"]);
        done(c.env("PATH", &path).env("CXX", cxx));
        assert_eq!(run(&mut at(&dir, dir.0.join("p"))).out, "p\n");
    }
}

/// The rules of make are those of clang++, byte for byte, for every way to
/// name the output; and make builds again what a header changes.
#[test]
fn the_rules_of_make() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-make");
    sources(&dir, &["shapes.h", "shapes.cpp", "main.cpp"]);
    std::fs::create_dir(dir.0.join("obj")).unwrap();
    for args in [
        &["-MD", "-c", "shapes.cpp"][..],
        &["-MMD", "-c", "shapes.cpp", "-o", "obj/s.o"],
        &["-MMD", "-MP", "-MF", "obj/s.d", "-c", "shapes.cpp", "-o", "obj/s.o"],
        &["-MD", "-MT", "a b", "-MF", "obj/s.d", "-c", "shapes.cpp"],
        &["-MMD", "main.cpp", "shapes.cpp", "-o", "prog"],
        &["-Wp,-MMD,obj/s.d", "-c", "shapes.cpp", "-o", "obj/s.o"],
    ] {
        let rules = |c: &mut Command| {
            done(c.args(["-DFACTOR=3"]).args(args));
            let mut found = vec![];
            for d in [dir.0.clone(), dir.0.join("obj")] {
                for e in std::fs::read_dir(&d).unwrap().flatten().filter(|e| e.path().extension() == Some("d".as_ref()))
                {
                    found.push((e.path(), std::fs::read_to_string(e.path()).unwrap()));
                    std::fs::remove_file(e.path()).unwrap();
                }
            }
            found
        };
        let theirs = rules(&mut at(&dir, "clang++"));
        assert_eq!(theirs.len(), 1, "{args:?}");
        assert_eq!(rules(&mut ryvex(&dir, &["c++"])), theirs, "{args:?}");
    }
    if !works("make", &["--version"]) {
        eprintln!("skipped: no make");
        return;
    }
    write(
        &dir,
        "Makefile",
        "CXXFLAGS = -O2 -DFACTOR=3 -MMD -MP\nOBJS = main.o shapes.o\nprog: $(OBJS)\n\t$(CXX) $^ -o $@\n-include \
         $(OBJS:.o=.d)\n",
    );
    for compiler in ["ryvex", "llvm"] {
        for f in ["main.o", "shapes.o", "prog"] {
            let _ = std::fs::remove_file(dir.0.join(f));
        }
        let make = || {
            let mut c = at(&dir, "make");
            for v in ["MAKEFLAGS", "MFLAGS", "MAKELEVEL"] {
                c.env_remove(v);
            }
            done(c.arg(format!("CXX={RYVEX} c++")).env("RYVEX_COMPILER", compiler)).out
        };
        assert_eq!(make().matches(" c++ ").count(), 3);
        assert_eq!(by_llvm(&dir.0.join("main.o")), compiler == "llvm");
        assert_eq!(run(&mut at(&dir, dir.0.join("prog"))).code, Some(4));
        assert_eq!(make().matches(" c++ ").count(), 0);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        std::fs::File::options().append(true).open(dir.0.join("shapes.h")).unwrap().set_modified(later).unwrap();
        assert_eq!(make().matches(" c++ ").count(), 3, "the header changed");
        let before = later - std::time::Duration::from_secs(60);
        std::fs::File::options().append(true).open(dir.0.join("shapes.h")).unwrap().set_modified(before).unwrap();
    }
}

/// The files of a directory, sorted.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().is_dir() { out.extend(files(&e.path())) } else { out.push(e.path()) }
    }
    out.sort();
    out
}

/// What LLVM compiles does not enter the store of RYVEX, and what the store
/// holds is not given to LLVM.
#[test]
fn the_caches_are_kept_apart() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-cache");
    sources(&dir, &["shapes.h", "shapes.cpp"]);
    done(at(&dir, "clang++").args(["-O1", "-DFACTOR=3", "-S", "-emit-llvm", "shapes.cpp", "-o", "s.ll"]));
    let store = || files(&dir.0.join("home/store"));
    let builds: [(&[&str], &str); 2] = [
        (&["ir", "build", "s.ll", "--object", "-o", "s.o"], "s.o"),
        (&["c++", "-O2", "-DFACTOR=3", "-c", "shapes.cpp"], "shapes.o"),
    ];
    for (args, out) in builds {
        let build = |compiler: &str| {
            done(ryvex(&dir, args).args(["--compiler", compiler]).env("RYVEX_CACHE", "ttl=1h"));
            assert_eq!(by_llvm(&dir.0.join(out)), compiler == "llvm");
            std::fs::read(dir.0.join(out)).unwrap()
        };
        let before = store();
        let llvm = build("llvm");
        assert_eq!(store(), before, "{args:?}: llvm wrote in the store");
        let ours = build("ryvex");
        assert_ne!(store(), before, "{args:?}: nothing was kept");
        assert_eq!(build("llvm"), llvm, "{args:?}: after a build of RYVEX");
        assert_eq!(build("ryvex"), ours, "{args:?}: after a build of LLVM");
    }
}

#[test]
fn llvm_ir_by_llvm() {
    if !cxx() {
        return;
    }
    let dir = TempDir::new("choice-ir");
    sources(&dir, &["shapes.h", "shapes.cpp", "main.cpp"]);
    write(&dir, "one.cpp", "#define FACTOR 3\n#include \"shapes.cpp\"\n#include \"main.cpp\"\n");
    done(at(&dir, "clang++").args(["-std=c++17", "-g", "-S", "-emit-llvm", "one.cpp", "-o", "one.ll"]));
    let build = |args: &[&str]| done(ryvex(&dir, &["ir", "build", "one.ll", "-o", "p"]).args(args)).err;
    let said = build(&[]);
    assert!(said.contains(", linked by c++), by RYVEX"), "{said}");
    let want = run(&mut at(&dir, dir.0.join("p")));
    assert_eq!(want.code, Some(4));
    for args in [&["-O0"][..], &["-O2", "-g"], &["-pie", "-fPIE"]] {
        let said = build(&[&["--compiler", "llvm"], args].concat());
        assert!(said.contains(", linked by c++), by LLVM: "), "{said}");
        assert_eq!(run(&mut at(&dir, dir.0.join("p"))), want, "{args:?}");
    }
    build(&["--compiler", "llvm", "--object"]);
    done(at(&dir, "clang++").args(["-no-pie", "p", "-o", "q"]));
    assert_eq!(run(&mut at(&dir, dir.0.join("q"))), want, "--object");
    // What only RYVEX has.
    for option in ["--link-opt", "--explain", "--cache", "--workers", "--passes", "-mavx2"] {
        let said = refused(&mut ryvex(&dir, &["ir", "build", "one.ll", option, "x", "--compiler", "llvm"]));
        assert!(said.contains(option) && said.contains("llvm is chosen"), "{option}: {said}");
    }
    // The files of the other languages.
    write(&dir, "m.ry-ir", "func @main() -> i32 {\nb0:\n  v0 = const.i32 5\n  ret v0\n}\n");
    for (file, why) in [("m.ry-ir", "IR of RYVEX"), ("m.wasm", "WebAssembly"), ("M.class", "Java bytecode")] {
        let said = refused(&mut ryvex(&dir, &["ir", "build", file, "--compiler", "llvm"]));
        assert!(said.contains(why) && said.contains("RYVEX alone"), "{said}");
    }
    let said = run(ryvex(&dir, &["ir", "build", "m.ry-ir", "-o", "m"]).env("RYVEX_COMPILER", "llvm")).err;
    assert!(said.contains("RYVEX builds it, llvm (RYVEX_COMPILER) is not for it"), "{said}");
    let said = refused(&mut ryvex(&dir, &["ir", "run", "m.ry-ir", "--compiler", "llvm"]));
    assert!(said.contains("RYVEX alone"), "{said}");
}

/// The objects of LLVM for the other systems are linked as RYVEX links them,
/// or refused with what links them.
#[test]
fn llvm_ir_by_llvm_for_other_systems() {
    let dir = TempDir::new("choice-systems");
    write(&dir, "x.ll", "define i32 @main() {\n  ret i32 3\n}\n");
    write(&dir, "m.ll", "target triple = \"x86_64-pc-windows-msvc19.40.0\"\ndefine i32 @main() {\n  ret i32 3\n}\n");
    let build = |args: &[&str]| ryvex(&dir, &[&["ir", "build", "--compiler", "llvm"], args].concat());
    if !works("clang", &["--version"]) {
        eprintln!("skipped: no clang");
        return;
    }
    let said = refused(&mut build(&["m.ll", "-o", "m.exe"]));
    assert!(said.contains("lld-link") && !dir.0.join("m.exe").exists(), "{said}");
    let said = refused(&mut build(&["m.ll", "--target", "aarch64"]));
    assert!(said.contains("m.ll is for x86_64-pc-windows-msvc19.40.0"), "{said}");
    for (target, magic) in [("x86_64-windows", &b"MZ"[..]), ("aarch64-macos", b"\xcf\xfa\xed\xfe")] {
        let o = run(&mut build(&["x.ll", "--target", target, "-o", "x"]));
        if o.code != Some(0) {
            let missing = ["MinGW", "ld64.lld", "LLVM older"].iter().any(|w| o.err.contains(w));
            assert!(missing && !dir.0.join("x").exists(), "{target}: {}", o.err);
            eprintln!("skipped: {target}: {}", o.err.trim());
            continue;
        }
        assert!(std::fs::read(dir.0.join("x")).unwrap().starts_with(magic), "{target}");
        std::fs::remove_file(dir.0.join("x")).unwrap();
    }
}

/// A module of WebAssembly by LLVM is linked by wasm-ld as RYVEX writes its
/// own: `main` and what is not hidden exported, the rest imported from `env`;
/// one for a system is not linked alone, by neither.
#[test]
fn webassembly_by_both() {
    let dir = TempDir::new("choice-wasm");
    let body = "@t = internal constant [2 x i32] [i32 40, i32 2]\ndeclare i32 @twice(i32)\n\
                define hidden i32 @main() {\n  %a = load volatile i32, ptr @t\n  %q = getelementptr i32, ptr @t, i32 1\n  \
                %b = load volatile i32, ptr %q\n  %s = add i32 %a, %b\n  %r = call i32 @twice(i32 %s)\n  ret i32 %r\n}\n\
                define i32 @seen() {\n  ret i32 7\n}\ndefine hidden i32 @kept() {\n  ret i32 8\n}\n";
    write(&dir, "m.ll", &format!("target triple = \"wasm32-unknown-unknown\"\n{body}"));
    write(&dir, "s.ll", &format!("target triple = \"wasm32-unknown-wasip1\"\n{body}"));
    if !works("clang", &["--version"]) || !works("wasm-ld", &["--version"]) {
        eprintln!("skipped: no clang, or no wasm-ld");
        return;
    }
    let build = |args: &[&str]| ryvex(&dir, &[&["ir", "build", "--compiler", "llvm"], args].concat());
    for said in [refused(&mut build(&["s.ll"])), refused(&mut ryvex(&dir, &["ir", "build", "s.ll"]))] {
        assert!(said.contains("wasip1") && said.contains("--object"), "{said}");
    }
    let said = refused(build(&["m.ll"]).env("RYVEX_WASM_LD", "no-such-linker"));
    assert!(said.contains("no-such-linker") && !dir.0.join("m.wasm").exists(), "{said}");
    let said = done(&mut build(&["m.ll"])).err;
    assert!(said.contains("linked by wasm-ld") && said.contains("by LLVM"), "{said}");
    assert!(std::fs::read(dir.0.join("m.wasm")).unwrap().starts_with(b"\0asm\x01\0\0\0"));
    write(
        &dir,
        "run.js",
        "const m = new WebAssembly.Module(require('fs').readFileSync('m.wasm'));\n\
         const { exports: e } = new WebAssembly.Instance(m, { env: { twice: x => 2 * x } });\n\
         console.log(e.main(), e.seen(), typeof e.kept, e.memory instanceof WebAssembly.Memory);\n",
    );
    if !works("node", &["--version"]) {
        eprintln!("skipped: no node");
        return;
    }
    assert_eq!(done(at(&dir, "node").arg("run.js")).out, "84 7 undefined true\n");
    done(&mut ryvex(&dir, &["ir", "build", "m.ll"]));
    assert_eq!(done(at(&dir, "node").arg("run.js")).out, "84 7 undefined true\n");
}

/// The message of a clang too old for the file is shown, with its version.
#[test]
fn an_older_llvm_says_what_it_does_not_read() {
    let dir = TempDir::new("choice-old");
    write(&dir, "x.ll", "define i32 @main() {\n  ret i32 0\n}\n");
    let old = dir.0.join("clang");
    script(
        &old,
        "[ \"$1\" = --version ] && echo 'clang version 3.0' && exit 0\necho 'x.ll:1:1: error: expected type' >&2\nexit 1",
    );
    let said = refused(ryvex(&dir, &["ir", "build", "x.ll", "--compiler", "llvm"]).env("RYVEX_CLANG", &old));
    for part in ["x.ll:1:1: error: expected type\n", "(clang version 3.0)", "RYVEX_CLANG"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!dir.0.join("x").exists());
}

/// A module for an architecture RYVEX does not know is not built for this
/// host.
#[test]
fn an_unknown_architecture_is_refused() {
    let dir = TempDir::new("choice-triple");
    write(&dir, "x.ll", "target triple = \"hexagon-unknown-linux-musl\"\ndefine i32 @main() {\n  ret i32 0\n}\n");
    let said = refused(&mut ryvex(&dir, &["ir", "build", "x.ll"]));
    assert!(said.contains("hexagon") && !dir.0.join("x").exists(), "{said}");
}

#[test]
fn c_by_clang() {
    let dir = TempDir::new("choice-c");
    let who = "#include <stdio.h>\nint main(int c, char **v) {\n#ifdef __clang__\n  puts(\"clang\");\n#else\n  \
               puts(\"ryvex\");\n#endif\n  return c + 1;\n}\n";
    write(&dir, "who.c", who);
    if !works("clang", &["--version"]) || !cfg!(target_os = "linux") {
        eprintln!("skipped: no clang on Linux");
        return;
    }
    let built = |args: &[&str]| {
        done(ryvex(&dir, &["cc", "-O2", "who.c", "-o", "who"]).args(args));
        run(&mut at(&dir, dir.0.join("who")))
    };
    let is = |out: &str| Outcome { out: format!("{out}\n"), err: String::new(), code: Some(2) };
    assert_eq!(built(&[]), is("ryvex"), "the default does not change");
    assert_eq!(built(&["--compiler", "llvm"]), is("clang"));
    done(&mut ryvex(&dir, &["compiler", "use", "llvm", "--for", "c"]));
    assert_eq!(built(&[]), is("clang"));
    // The output and the status are those of clang.
    write(&dir, "bad.c", "int f(void) { return x; }\n");
    let theirs = run(at(&dir, "clang").args(["-c", "bad.c"]));
    assert_eq!(run(&mut ryvex(&dir, &["cc", "-c", "bad.c"])), theirs);
    // The targets keep the names RYVEX gives them.
    write(&dir, "f.c", "int f(void) { return 1; }\n");
    done(&mut ryvex(&dir, &["cc", "-c", "--target", "aarch64", "f.c"]));
    let object = std::fs::read(dir.0.join("f.o")).unwrap();
    assert_eq!((&object[..4], object[18]), (&b"\x7fELF"[..], 183), "an ELF object of AArch64");
}
