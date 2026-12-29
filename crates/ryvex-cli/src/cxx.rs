//! `ryvex c++`: the command line of clang++, for the compiler the user
//! chooses ([`crate::compiler`]).
//!
//! With `llvm`, it is clang++ with the same command line. With `ryvex`,
//! clang++ reads the C++ and writes its LLVM IR at the level of the command
//! (its passes on the IR run, as in the tests of the importer), RYVEX
//! optimizes it at its own level and writes the object, and clang++ links.
//! Every option goes to the step it is for, or is refused by its name: those
//! that ask something of the code that the LLVM IR does not say are not
//! honoured by RYVEX.

use crate::compiler::{self, Choice, Language, Origin};
use crate::driver;
use crate::steps::{self, Driver, Scratch, Steps, Stop};
use crate::tools::{self, Tool};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const HELP: &str = "\
usage: ryvex c++ [--compiler ryvex|llvm] FILE.cpp... [the options of clang++]

The command line of clang++ (make CXX=\"ryvex c++\", CMAKE_CXX_COMPILER, or a link named c++,
g++, clang++ or ryvex-c++ to the ryvex executable; a link named TRIPLE-clang++ is
ryvex c++ --target=TRIPLE).

The compiler is yours to choose: --compiler, then RYVEX_COMPILER, then ryvex compiler use NAME
[--for c++]; ryvex where nobody chose. One is never replaced by the other: what RYVEX refuses
is an error that says how to build it with LLVM.

  ryvex   clang++ reads the C++ and writes its LLVM IR, with its passes on the IR at the -O of
          the command; RYVEX optimizes it (-O0: -O0; -O, -Og, -O1: -O1; the others: -O2) and
          writes the object; clang++ links. -v shows each step, -### shows them and runs none.
          Files of assembly are assembled by clang++; -E, -M, -MM, -fsyntax-only, -emit-llvm
          and the precompiled headers are the work of clang++ alone.
  llvm    clang++ with the same command line: its output and its exit status.

clang++ is that of the path which is not a link to ryvex, or the one RYVEX_CLANGXX names.

With ryvex:
  several files, -c, -o, -x, -O..., -std=, -I, -D, -U, -include, -W..., -MD, -MMD, -MF, -MT,
  -MQ, -MP, -f... of the language, of the numbers, of the position of the code and of the stack
  (-fstack-protector..., -fstack-clash-protection for x86-64), -march=, -mavx2..., --target=, --sysroot=, -stdlib=, -pthread, -l, -L, -Wl,...,
  -shared, -static, -pie, objects, archives, @FILE: honoured
  --target=wasm32-wasi (wasip1), with the --sysroot= of wasi-libc and libc++: objects of
          WebAssembly, which clang++ links with wasm-ld; no exceptions, no threads
  -g, -g1 to -g3, -ggdb, -gdwarf-N, -gline-tables-only: the debug information of clang++ (DWARF 5),
          on the ELF targets: lines, functions, types, variables, inlined calls; with the optimizer,
          a variable whose value is not known for sure is shown as optimized out
  -gz, -gsplit-dwarf, -ffunction-sections, -fdata-sections: without effect,
  and a line says so
  -fsanitize=undefined and its parts but vptr and function (left aside, or refused by their names),
  -fsanitize-trap=, -fno-sanitize-recover=: the tests are those of clang++, what they call is of RYVEX
  -S, -flto, the other sanitizers, -fprofile-..., --coverage, -pg, -mcmodel= but small and kernel, -mllvm, -Xclang,
  -save-temps and every option that is not known: refused, by name
  --cache POLICY, --explain, --workers ADDR,... (RYVEX_WORKERS): as for ryvex cc; refused with llvm
";

const CXX: Driver = Driver { name: "ryvex c++", language: Language::Cxx };

/// Which step an option is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    /// The front-end.
    Front,
    Link,
    Both,
    /// The assembler alone: RYVEX has no such thing.
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    /// A file to compile, in the language `-x` says.
    Source {
        path: String,
        language: Option<String>,
        assembly: bool,
    },
    Option(For, Vec<String>),
}

/// What the command makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Link,
    Object,
    /// A header alone, to precompile: clang++ does it.
    Header,
}

/// A command line of clang++, read for RYVEX.
#[derive(Debug)]
struct Line {
    items: Vec<Item>,
    stage: Stage,
    out: Option<String>,
    /// `-MD` or `-MMD`, `-MF`, and whether `-MT` or `-MQ` names the target.
    deps: Option<String>,
    deps_file: Option<String>,
    deps_named: bool,
    /// The level of RYVEX.
    level: &'static str,
    /// The debug information: the last of the options that ask for it, or
    /// for none.
    debug: bool,
    verbose: bool,
    dry: bool,
    without_effect: Vec<String>,
    /// Whether the program may call what the tests of `-fsanitize=` call.
    tests: bool,
}

/// The options `-fNAME` and `-fno-NAME` that the front-end follows and says
/// in the LLVM IR, or that change nothing in the code.
const F_FRONT: &[&str] = &[
    // What the code says of its jumps, which the importer reads.
    "cf-protection",
    "jump-tables",
    // The language.
    "exceptions",
    "cxx-exceptions",
    "rtti",
    "rtti-data",
    "threadsafe-statics",
    "access-control",
    "char8_t",
    "coroutines",
    "coro-aligned-allocation",
    "sized-deallocation",
    "aligned-allocation",
    "aligned-new",
    "assume-sane-operator-new",
    "force-emit-vtables",
    "elide-constructors",
    "operator-names",
    "ms-extensions",
    "gnu-keywords",
    "gnu89-inline",
    "signed-char",
    "unsigned-char",
    "short-wchar",
    "short-enums",
    "strict-enums",
    "strict-return",
    "strict-aliasing",
    "strict-overflow",
    "wrapv",
    "wrapv-pointer",
    "delete-null-pointer-checks",
    "strict-vtable-pointers",
    "relaxed-template-template-args",
    "builtin",
    "freestanding",
    "hosted",
    "trigraphs",
    "digraphs",
    "dollars-in-identifiers",
    "raw-string-literals",
    "declspec",
    "openmp-simd",
    "merge-all-constants",
    "common",
    "use-cxa-atexit",
    // The numbers.
    "math-errno",
    "unsafe-math-optimizations",
    "associative-math",
    "reciprocal-math",
    "signed-zeros",
    "honor-nans",
    "honor-infinities",
    "finite-math-only",
    "approx-func",
    "trapping-math",
    "rounding-math",
    "protect-parens",
    "strict-float-cast-overflow",
    // The passes on the IR.
    "inline",
    "inline-functions",
    "inline-hint-functions",
    "vectorize",
    "slp-vectorize",
    "tree-vectorize",
    "tree-slp-vectorize",
    "unroll-loops",
    // The symbols and the stack.
    "visibility-inlines-hidden",
    "visibility-inlines-hidden-static-local-var",
    "semantic-interposition",
    "direct-access-external-data",
    "omit-frame-pointer",
    "asynchronous-unwind-tables",
    "unwind-tables",
    "stack-protector",
    "stack-protector-strong",
    "stack-protector-all",
    "stack-clash-protection",
    // What the messages say, and names.
    "color-diagnostics",
    "ansi-escape-codes",
    "caret-diagnostics",
    "show-column",
    "show-source-location",
    "spell-checking",
    "elide-type",
    "ident",
    "verbose-asm",
    "discard-value-names",
    "working-directory",
];

/// The options `-fNAME=VALUE` of the same kinds, and `-f...` with these
/// beginnings.
const F_FRONT_PREFIX: &[&str] = &[
    "fcf-protection=",
    "fpatchable-function-entry=",
    "fzero-call-used-regs=used-gpr",
    "fzero-call-used-regs=all-gpr",
    "fzero-call-used-regs=skip",
    "ffp-contract=",
    "ffp-model=",
    "ffp-eval-method=",
    "ffp-exception-behavior=",
    "fvisibility=",
    "ftls-model=",
    "ftrivial-auto-var-init",
    "fstrict-flex-arrays=",
    "fclang-abi-compat=",
    "fgnuc-version=",
    "fpack-struct",
    "fmax-type-align=",
    "finput-charset=",
    "fexec-charset=",
    "fdiagnostics-",
    "fno-diagnostics-",
    "fmessage-length=",
    "ftemplate-depth=",
    "ftemplate-backtrace-limit=",
    "fconstexpr-depth=",
    "fconstexpr-steps=",
    "fconstexpr-backtrace-limit=",
    "fbracket-depth=",
    "ferror-limit=",
    "fmacro-backtrace-limit=",
    "fmacro-prefix-map=",
    "ffile-prefix-map=",
    "fno-lto",
    "fno-modules",
    "fno-profile-",
    "fno-coverage-mapping",
    "foptimize-sibling-calls",
    "fno-optimize-sibling-calls",
];

/// The options `-f...` for both steps: the position of the code, and the
/// options of the numbers that add a start file.
const F_BOTH: &[&str] = &[
    "fPIC",
    "fpic",
    "fPIE",
    "fpie",
    "fno-PIC",
    "fno-pic",
    "fno-PIE",
    "fno-pie",
    "ffast-math",
    "fno-fast-math",
    "fopenmp",
    "fno-openmp",
];

/// What RYVEX does not do, and that changes nothing in what a program does.
const F_NOTHING: &[&str] = &[
    "ffunction-sections",
    "fno-function-sections",
    "fdata-sections",
    "fno-data-sections",
    "fplt",
    "fno-plt",
    "fdebug-types-section",
    "flimit-debug-info",
    "fno-limit-debug-info",
    "fstandalone-debug",
    "fno-standalone-debug",
];

/// The options of the linker alone, and the beginnings of others.
const LINK: &[&str] = &[
    "-shared",
    "-static",
    "-static-pie",
    "-pie",
    "-no-pie",
    "-nopie",
    "-static-libstdc++",
    "-static-libgcc",
    "-shared-libgcc",
    "-rdynamic",
    "-s",
    "-r",
    "-nostdlib",
    "-nodefaultlibs",
    "-nostartfiles",
    "-nostdlib++",
    "-nolibc",
];
const LINK_PREFIX: &[&str] = &["-Wl,", "-fuse-ld=", "--ld-path=", "-rtlib=", "--rtlib=", "-unwindlib=", "--unwindlib="];

/// The options with a value after them or joined to them.
const VALUED: &[(&str, For)] = &[
    ("-include-pch", For::Front),
    ("-include", For::Front),
    ("-isystem", For::Front),
    ("-iquote", For::Front),
    ("-idirafter", For::Front),
    ("-imacros", For::Front),
    ("-isysroot", For::Both),
    ("-I", For::Front),
    ("-D", For::Front),
    ("-U", For::Front),
    ("-B", For::Both),
    ("-L", For::Link),
    ("-l", For::Link),
    ("-Xlinker", For::Link),
    ("-T", For::Link),
    ("-u", For::Link),
    ("-z", For::Link),
];

/// Why a known option is refused.
fn refusal(a: &str) -> Option<&'static str> {
    let starts = |p: &[&str]| p.iter().any(|p| a.starts_with(p));
    Some(match a {
        _ if starts(&["-flto"]) => "RYVEX writes machine code in the objects, and has no link-time optimization",
        _ if starts(&["-fsanitize"]) => "RYVEX has no such sanitizer (it has 'undefined' and its parts)",
        _ if starts(&["-fprofile", "-fcoverage", "-ftest-coverage", "--coverage", "-coverage", "-fcs-profile"]) => {
            "RYVEX has no profiles nor coverage of C++"
        }
        "-pg" | "-p" => "RYVEX has no profiles of C++",
        _ if starts(&["-finstrument", "-fxray", "-mfentry", "-mrecord-mcount"]) => {
            "RYVEX does not instrument the functions"
        }
        _ if starts(&["-save-temps", "--save-temps", "-ftime-trace", "-fstack-usage", "-MJ", "-fcrash-diag"]) => {
            "ryvex c++ does not write these files"
        }
        _ if starts(&["-mcmodel="]) => "the code of RYVEX is that of the small model and of the kernel",
        _ if starts(&["-Wa,", "-Xassembler", "-fno-integrated-as", "-no-integrated-as"]) => {
            "RYVEX writes the objects without an assembler"
        }
        _ if starts(&["-mllvm", "-Xclang", "-fplugin", "-fpass-plugin", "-Xarch"]) => {
            "an option of the inside of clang, which may ask something of the code of LLVM"
        }
        _ if starts(&["-fmodule", "-fprebuilt-module", "-fimplicit-module"]) => {
            "the modules of C++ are not read here yet"
        }
        "-S" => "RYVEX writes no assembly for C++: -c and a disassembler, or -S -emit-llvm for its LLVM IR",
        _ => return None,
    })
}

/// The options of the processor that the LLVM IR of the functions says.
fn processor(a: &str) -> bool {
    let Some(name) = a.strip_prefix("-m") else { return false };
    if ["arch=", "cpu=", "tune="].iter().any(|p| name.starts_with(p))
        || ["32", "64", "cmodel=small", "cmodel=kernel"].contains(&name)
    {
        return true;
    }
    let name = name.strip_prefix("no-").unwrap_or(name);
    const SETS: &[&str] = &[
        "sse",
        "ssse3",
        "avx",
        "fma",
        "f16c",
        "bmi",
        "popcnt",
        "lzcnt",
        "movbe",
        "cx16",
        "sahf",
        "aes",
        "pclmul",
        "vaes",
        "vpclmulqdq",
        "sha",
        "gfni",
        "adx",
        "rdrnd",
        "rdseed",
        "mmx",
        "fxsr",
        "xsave",
        "crc32",
    ];
    SETS.iter().any(|s| name.starts_with(s))
        || matches!(
            name,
            "general-regs-only" | "soft-float" | "80387" | "stackrealign" | "omit-leaf-frame-pointer" | "red-zone"
        )
}

/// The kinds of input by their extension, as clang++ reads them.
enum Kind {
    Source,
    Assembly,
    Header,
    Foreign,
    Link,
}

fn kind_of(path: &str) -> Kind {
    match Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("") {
        "cc" | "cp" | "cxx" | "cpp" | "CPP" | "c++" | "C" | "CC" | "CXX" | "C++" | "c" | "i" | "ii" | "ll" | "bc" => {
            Kind::Source
        }
        "s" | "S" | "sx" => Kind::Assembly,
        "h" | "hh" | "hpp" | "hxx" | "H" | "h++" | "hp" => Kind::Header,
        "m" | "mm" | "M" | "mi" | "mii" | "cu" | "cui" | "hip" | "cl" | "clcpp" | "cppm" | "ccm" | "cxxm" | "c++m"
        | "ixx" | "f" | "F" | "f90" | "F90" | "rs" | "swift" => Kind::Foreign,
        _ => Kind::Link,
    }
}

/// Whether the command asks for nothing of a compiler back-end: clang++
/// alone answers it, whatever its options.
fn front_alone(args: &[String]) -> bool {
    const ASKED: &[&str] = &["-E", "-M", "-MM", "-fsyntax-only", "--precompile", "-emit-llvm", "-emit-pch"];
    args.iter().any(|a| ASKED.contains(&a.as_str()))
}

/// What clang tests of C++ beside what [`ryvex_c::sanitize`] tests of C.
const TESTS_OF_CLANG: &[&str] = &["object-size", "nonnull-attribute", "returns-nonnull-attribute"];

/// The words for clang++ of an option `-fsanitize...`, whose tests call the
/// functions of RYVEX; `tests` is whether some do. `None`: the option asks
/// for something else, which is refused.
fn tests_of(a: &str, tests: &mut bool) -> Result<Option<Vec<String>>, String> {
    let mut words = vec![a.to_string()];
    if let Some(list) = a.strip_prefix("-fsanitize=") {
        for name in list.split(',') {
            if ["vptr", "function"].contains(&name) {
                return Err(format!("RYVEX does not look for '{name}' ('undefined' leaves it aside)"));
            }
            if !TESTS_OF_CLANG.contains(&name) {
                ryvex_c::sanitize::Checks::parse(name, false)?;
            }
        }
        // What wants the names of the classes, or a mark before each function.
        words.push("-fno-sanitize=vptr,function".into());
        *tests = true;
    } else if a == "-fno-sanitize=undefined" || a == "-fno-sanitize=all" {
        *tests = false;
    } else if !["-fno-sanitize", "-fsanitize-trap", "-fsanitize-undefined-trap", "-fsanitize-recover"]
        .iter()
        .any(|p| a.starts_with(p))
    {
        return Ok(None);
    }
    Ok(Some(words))
}

/// Reads a command line for RYVEX.
fn parse(args: Vec<String>) -> Result<Line, Stop> {
    let mut line = Line {
        items: vec![],
        stage: Stage::Link,
        out: None,
        deps: None,
        deps_file: None,
        deps_named: false,
        level: "-O0",
        debug: false,
        verbose: false,
        dry: false,
        without_effect: vec![],
        tests: false,
    };
    let mut language: Option<String> = None;
    let mut args = std::collections::VecDeque::from(args);
    while let Some(a) = args.pop_front() {
        let mut next = |flag: &str| args.pop_front().ok_or(format!("{}: {flag} needs a value", CXX.name));
        let mut option = |step: For, words: Vec<String>| line.items.push(Item::Option(step, words));
        if a == "-" || !a.starts_with('-') {
            let foreign = |what: &str| CXX.refused(&format!("{a}: {what}"));
            let kind = match language.as_deref() {
                None if a == "-" => return Err(foreign("the standard input needs its language, -x c++")),
                None => kind_of(&a),
                Some("c" | "c++" | "cpp-output" | "c++-cpp-output" | "ir") => Kind::Source,
                Some("assembler" | "assembler-with-cpp") => Kind::Assembly,
                Some(l) if l.ends_with("-header") || l.ends_with("-header-cpp-output") => Kind::Header,
                Some(l) => return Err(foreign(&format!("ryvex c++ does not compile the language {l}"))),
            };
            let assembly = matches!(kind, Kind::Assembly);
            match kind {
                Kind::Source | Kind::Assembly => {
                    line.items.push(Item::Source { path: a, language: language.clone(), assembly })
                }
                // A header alone makes a precompiled header.
                Kind::Header => line.stage = Stage::Header,
                Kind::Foreign => return Err(foreign("ryvex c++ compiles C++ and C, not this language")),
                Kind::Link => option(For::Link, vec![a]),
            }
            continue;
        }
        match a.as_str() {
            "-c" => {
                if line.stage == Stage::Link {
                    line.stage = Stage::Object;
                }
                continue;
            }
            "-x" => {
                let l = next("-x")?;
                language = (l != "none").then_some(l);
                continue;
            }
            "-o" => {
                line.out = Some(next("-o")?);
                continue;
            }
            "-v" => {
                line.verbose = true;
                option(For::Both, vec![a]);
                continue;
            }
            "-###" => {
                line.dry = true;
                continue;
            }
            "-MD" | "-MMD" => {
                line.deps = Some(a);
                continue;
            }
            "-MF" => {
                line.deps_file = Some(next("-MF")?);
                continue;
            }
            "-MT" | "-MQ" => {
                line.deps_named = true;
                let name = next(&a)?;
                option(For::Front, vec![a, name]);
                continue;
            }
            "-MP" | "-MG" | "-MV" => {
                option(For::Front, vec![a]);
                continue;
            }
            "-target" | "--target" | "--sysroot" => {
                let v = next(&a)?;
                let name = format!("--{}", a.trim_start_matches('-'));
                let v = if name == "--target" { clang_target(&v) } else { v };
                option(For::Both, vec![format!("{name}={v}")]);
                continue;
            }
            // The precompiled headers, as CMake asks for them.
            "-Xclang" => {
                let v = next("-Xclang")?;
                let mut words = vec![a, v.clone()];
                match v.as_str() {
                    "-include-pch" | "-include" => words.extend([next("-Xclang")?, next(&v)?]),
                    "-fno-pch-timestamp" => {}
                    _ => return Err(CXX.option(&words.join(" "), refusal("-Xclang").unwrap_or(""))),
                }
                option(For::Front, words);
                continue;
            }
            "-e" => {
                let v = next("-e")?;
                option(For::Link, vec![a, v]);
                continue;
            }
            "-Xpreprocessor" => {
                let v = next(&a)?;
                option(For::Front, vec![a, v]);
                continue;
            }
            "-pthread" | "-pipe" | "-no-canonical-prefixes" => {
                option(For::Both, vec![a]);
                continue;
            }
            "-w" | "-ansi" | "-pedantic" | "-pedantic-errors" | "-nostdinc" | "-nostdinc++" | "-nobuiltininc"
            | "-nostdlibinc" | "-undef" | "-H" | "-Qunused-arguments" | "-fpermissive" | "-trigraphs" => {
                option(For::Front, vec![a]);
                continue;
            }
            _ => {}
        }
        if let Some(name) = a.strip_prefix("--target=") {
            option(For::Both, vec![format!("--target={}", clang_target(name))]);
        } else if let Some(level) = a.strip_prefix("-O") {
            line.level = match level {
                "0" => "-O0",
                "" | "1" | "g" => "-O1",
                "2" | "3" | "4" | "s" | "z" | "fast" => "-O2",
                _ => return Err(CXX.option(&a, "not a level of the optimizer")),
            };
            option(For::Both, vec![a]);
        } else if let Some(file) = a.strip_prefix("-Wp,-MD,").or(a.strip_prefix("-Wp,-MMD,")) {
            line.deps = Some(if a.starts_with("-Wp,-MD") { "-MD" } else { "-MMD" }.into());
            line.deps_file = Some(file.into());
        } else if let Some(file) = a.strip_prefix("-MF") {
            line.deps_file = Some(file.into());
        } else if a.starts_with("-MT") || a.starts_with("-MQ") {
            line.deps_named = true;
            option(For::Front, vec![a]);
        } else if let Some(l) = a.strip_prefix("-x") {
            language = (l != "none").then(|| l.to_string());
        } else if let Some(out) = a.strip_prefix("-o") {
            line.out = Some(out.into());
        } else if (a.starts_with("-fsanitize") || a.starts_with("-fno-sanitize"))
            && let Some(words) = tests_of(&a, &mut line.tests).map_err(|why| CXX.option(&a, &why))?
        {
            option(For::Front, words);
        } else if let Some(why) = refusal(&a).filter(|_| !["-mcmodel=small", "-mcmodel=kernel"].contains(&&*a)) {
            return Err(CXX.option(&a, why));
        } else if ["-gz", "-gsplit-dwarf", "-gcodeview"].iter().any(|p| a.starts_with(p)) {
            line.debug |= !a.starts_with("-gz");
            line.without_effect.push(a.clone());
            option(For::Nothing, vec![a]);
        } else if a.starts_with("-g") {
            match a.as_str() {
                "-g0" | "-ggdb0" => line.debug = false,
                "-gcolumn-info" | "-gstrict-dwarf" | "-grecord-command-line" | "-grecord-gcc-switches" => {}
                _ => line.debug |= !a.starts_with("-gno-"),
            }
            option(For::Front, vec![a]);
        } else if a.starts_with("-fdebug-prefix-map=") || a.starts_with("-fdebug-compilation-dir=") {
            option(For::Front, vec![a]);
        } else if LINK.contains(&a.as_str()) || LINK_PREFIX.iter().any(|p| a.starts_with(p)) {
            option(For::Link, vec![a]);
        } else if let Some((flag, step)) = VALUED.iter().find(|(flag, _)| a.starts_with(flag)) {
            let words = if a == *flag { vec![a, next(flag)?] } else { vec![a] };
            option(*step, words);
        } else if a.starts_with("-mbranch-protection=")
            || a.starts_with("-Wp,")
            || a.starts_with("-W")
            || a.starts_with("-std=")
            || a.starts_with("--std=")
        {
            option(For::Front, vec![a]);
        } else if [
            "--sysroot=",
            "--gcc-toolchain=",
            "--gcc-install-dir=",
            "--gcc-triple=",
            "-stdlib=",
            "-resource-dir=",
        ]
        .iter()
        .any(|p| a.starts_with(p))
            || processor(&a)
        {
            option(For::Both, vec![a]);
        } else if let Some(name) = a.strip_prefix('-')
            && F_BOTH.contains(&name)
        {
            option(For::Both, vec![a]);
        } else if let Some(name) = a.strip_prefix('-')
            && (F_NOTHING.contains(&name) || name.starts_with("fdebug-"))
        {
            // What takes away a thing RYVEX has not, or gives what it has,
            // asks nothing.
            const HAS: &[&str] = &["plt"];
            let (taken, thing) = match name.strip_prefix("fno-") {
                Some(thing) => (true, thing),
                None => (false, &name[1..]),
            };
            if taken == HAS.contains(&thing) {
                line.without_effect.push(a.clone());
            }
            option(For::Nothing, vec![a]);
        } else if let Some(name) = a.strip_prefix("-f")
            && F_FRONT.contains(&name.strip_prefix("no-").unwrap_or(name))
        {
            option(For::Front, vec![a]);
        } else if a.strip_prefix('-').is_some_and(|name| F_FRONT_PREFIX.iter().any(|p| name.starts_with(p))) {
            option(For::Front, vec![a]);
        } else if a.strip_prefix("-f").is_some_and(driver::is_pass_of_gcc) {
            // Clang does not know most of them either, and says so.
            line.without_effect.push(a.clone());
            option(For::Nothing, vec![a]);
        } else {
            return Err(CXX.option(&a, "ryvex c++ does not know this option, nor whether RYVEX would honour it"));
        }
    }
    Ok(line)
}

/// The triple of clang for a target named as RYVEX names it (`aarch64`,
/// `x86_64-linux`: `aarch64` alone is a machine without a system for clang),
/// and any other name as it is.
pub fn clang_target(name: &str) -> String {
    let own = ryvex_codegen::Target::parse(name)
        .filter(|t| t.name() == name || ryvex_codegen::Arch::from_name(name).is_some());
    own.map_or(name.to_string(), driver::triple)
}

/// The command line of clang or clang++ out of that of RYVEX: the targets
/// under the names clang gives them.
pub fn for_clang(args: Vec<String>) -> Vec<String> {
    let mut out = vec![];
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--target" {
            match it.next() {
                Some(name) => out.push(format!("--target={}", clang_target(&name))),
                None => out.push(a),
            }
        } else if let Some(name) = a.strip_prefix("--target=") {
            out.push(format!("--target={}", clang_target(name)));
        } else {
            out.push(a);
        }
    }
    out
}

/// Runs clang or clang++ with the command line, in the place of RYVEX, whose
/// own options are refused.
pub fn by_llvm(name: &str, tool: Tool, origin: Origin, args: Vec<String>) -> Result<ExitCode, String> {
    let program = tool.find().map_err(|why| format!("{name}: llvm is chosen ({origin}), and {why}"))?;
    const OWN: &[&str] = &[
        "--cache",
        "--explain",
        "--link-opt",
        "--gc-sections",
        "--icf",
        "--order",
        "--order-file",
        "--emit-relocs",
        "--import",
        "--print-headers",
        "--mingw",
        "--workers",
        "--worker-timeout",
        "--key",
        "--trusted-network",
    ];
    let own = |a: &&String| {
        OWN.contains(&a.split('=').next().unwrap_or(a)) || tool == Tool::Clang && a.as_str() == "-emit-ir"
    };
    if let Some(a) = args.iter().find(own) {
        return Err(format!("{name}: {a} is an option of RYVEX, not of {}: llvm is chosen ({origin})", tool.name()));
    }
    let args = for_clang(args);
    if args.iter().any(|a| a == "-v") {
        eprintln!("     {name} with llvm ({origin}): {}", program.display());
    }
    tools::become_tool(&program, &args)
}

pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    tools::refuse_loop(Tool::ClangXx)?;
    let given = compiler::take_option(&mut args)?;
    let selected = compiler::choose(&ryvex_cache::Home::locate(), Language::Cxx, given)?;
    if args.iter().any(|a| a == "--help") && given != Some(Choice::Llvm) {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    if selected.choice == Choice::Llvm {
        return by_llvm(CXX.name, Tool::ClangXx, selected.origin, args);
    }
    match by_ryvex(args) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(Stop::Status(code)) => Ok(code),
        Err(Stop::Message(message)) => Err(message),
    }
}

/// The options of the store of RYVEX for each object: `--cache POLICY`,
/// `--explain`.
pub fn take_cache_options(args: &mut Vec<String>) -> Result<Vec<String>, String> {
    let mut own = vec![];
    if let Some(i) = args.iter().position(|a| a == "--cache") {
        if i + 1 >= args.len() {
            return Err("--cache needs a policy: ephemeral, off, or a lifetime such as ttl=2h".into());
        }
        own.extend(args.drain(i..i + 2));
    }
    if let Some(i) = args.iter().position(|a| a == "--explain") {
        own.push(args.remove(i));
    }
    Ok(own)
}

/// The workers of the command, with the options [`take_cache_options`]
/// took.
pub fn take_workers(args: &mut Vec<String>, own: &[String]) -> Result<Option<crate::unit::Workers>, String> {
    let explain = own.iter().any(|a| a == "--explain") || ryvex_cache::incremental::explain_of_environment();
    crate::dist::take_unit_options(args, explain)
}

fn by_ryvex(args: Vec<String>) -> Result<(), Stop> {
    let clang = || Tool::ClangXx.find().map_err(|why| format!("ryvex c++ reads C++ with clang++, and {why}"));
    let query = |a: &String| a.starts_with("-print-") || a.starts_with("--print-") || a.starts_with("-dump");
    if args.iter().any(|a| a == "--version") {
        let front = clang().map(|c| tools::version(&c).unwrap_or_else(|| c.display().to_string()));
        println!(
            "ryvex c++ {} (RYVEX compiles; the C++ is read by {})",
            env!("CARGO_PKG_VERSION"),
            front.unwrap_or_else(|_| "clang++, which is not installed".into())
        );
        println!("This is not clang++: it reads its command line (ryvex c++ --help).");
        return Ok(());
    }
    if args.iter().any(query) {
        let steps = Steps { shown: false, dry: false, workers: None };
        let targets = for_clang(args.clone());
        let targets = targets.iter().filter(|a| a.starts_with("--target=") || a.starts_with("--sysroot=") || query(a));
        return steps.run(&clang()?, &targets.cloned().collect::<Vec<_>>());
    }
    let mut args = driver::expand_response_files(args)?;
    let cache = take_cache_options(&mut args)?;
    let workers = take_workers(&mut args, &cache)?;
    if front_alone(&args) {
        return Steps::given(&clang()?, for_clang(args));
    }
    let whole = args.clone();
    let line = parse(args)?;
    let steps = Steps { shown: line.verbose, dry: line.dry, workers };
    let has = |wanted: fn(&Item) -> bool| line.items.iter().any(wanted);
    let sources = line.items.iter().filter(|i| matches!(i, Item::Source { .. })).count();
    let link_inputs =
        has(|i| matches!(i, Item::Option(For::Link, w) if !w[0].starts_with('-') || w[0].starts_with("-l")));
    if steps.shown {
        eprintln!("ryvex c++ {} with ryvex", env!("CARGO_PKG_VERSION"));
    }
    if line.stage == Stage::Header || sources == 0 && (link_inputs || line.verbose || line.dry) {
        // Nothing for RYVEX to compile.
        return Steps::given(&clang()?, for_clang(whole));
    }
    if sources == 0 {
        return Err("ryvex c++: no input files (ryvex c++ --help)".to_string().into());
    }
    if sources > 1 && line.stage == Stage::Object && line.out.is_some() {
        return Err("ryvex c++: -o names one object: with -c, one file (each of several gets FILE.o)"
            .to_string()
            .into());
    }
    let clang = clang()?;
    let scratch = Scratch::new("c++")?;
    steps::say_without_effect(&CXX, &line.without_effect);
    let objects = compile(&line, &clang, &steps, &scratch, &cache)?;
    if line.stage == Stage::Object {
        return Ok(());
    }
    let mut objects = objects.into_iter();
    let mut link = vec!["-Qunused-arguments".to_string()];
    for item in &line.items {
        match item {
            Item::Source { .. } => link.extend(objects.next().map(|o| o.to_string_lossy().into_owned())),
            Item::Option(For::Link | For::Both, words) => link.extend(words.iter().cloned()),
            Item::Option(..) => {}
        }
    }
    let without = |i: &Item| matches!(i, Item::Option(_, w) if ["-nostdlib", "-nodefaultlibs", "-r"].contains(&&*w[0]));
    if line.tests && !line.items.iter().any(without) {
        link.push(functions_of_tests(&line, &clang, &steps, &scratch)?.to_string_lossy().into_owned());
    }
    link.extend(["-o".to_string(), line.out.clone().unwrap_or_else(|| "a.out".into())]);
    steps.run(&clang, &link)
}

/// The object of the functions that the tests of `-fsanitize=` call: C, read
/// by clang++ for the target of the command.
fn functions_of_tests(line: &Line, clang: &Path, steps: &Steps, scratch: &Scratch) -> Result<PathBuf, Stop> {
    let [source, ll, object] = ["tests.c", "tests.ll", "tests.o"].map(|name| scratch.file(name));
    std::fs::write(&source, ryvex_c::sanitize::RUNTIME)
        .map_err(|e| format!("cannot write {}: {e}", source.display()))?;
    let mut front = vec!["-Qunused-arguments".to_string()];
    for item in &line.items {
        if let Item::Option(For::Both, words) = item {
            front.extend(words.iter().cloned());
        }
    }
    let text = |p: &Path| p.to_string_lossy().into_owned();
    front.extend(["-O2", "-fPIC", "-w", "-x", "c", "-S", "-emit-llvm"].map(String::from));
    front.extend([text(&source), "-o".into(), text(&ll)]);
    steps.run(clang, &front)?;
    steps.ryvex(&CXX, &ll, "<tests>", &["-O2".to_string()], &object)?;
    Ok(object)
}

/// Compiles each file to an object: where the command says with `-c`, else
/// among the files between the steps.
fn compile(
    line: &Line,
    clang: &Path,
    steps: &Steps,
    scratch: &Scratch,
    cache: &[String],
) -> Result<Vec<PathBuf>, Stop> {
    let mut objects = vec![];
    for item in &line.items {
        let Item::Source { path, language, assembly } = item else { continue };
        let stem = steps::stem(path);
        let object = match (&line.out, line.stage) {
            (Some(out), Stage::Object) => PathBuf::from(out),
            (None, Stage::Object) => PathBuf::from(format!("{stem}.o")),
            _ => scratch.file(&format!("{}-{stem}.o", objects.len())),
        };
        let mut front = vec!["-Qunused-arguments".to_string()];
        for item in &line.items {
            match item {
                Item::Option(For::Front | For::Both, words) => front.extend(words.iter().cloned()),
                Item::Option(For::Nothing, words) if *assembly => front.extend(words.iter().cloned()),
                _ => {}
            }
        }
        if let Some(deps) = &line.deps {
            // The rule names the output of the command, not the LLVM IR.
            let file = match (&line.deps_file, &line.out) {
                (Some(file), _) => file.clone(),
                (None, Some(out)) => Path::new(out).with_extension("d").to_string_lossy().into_owned(),
                (None, None) => format!("{stem}.d"),
            };
            front.extend([deps.clone(), "-MF".into(), file]);
            if !line.deps_named {
                front.extend(["-MQ".into(), line.out.clone().unwrap_or_else(|| format!("{stem}.o"))]);
            }
        }
        if let Some(l) = language {
            front.extend(["-x".to_string(), l.clone()]);
        }
        let ll = scratch.file(&format!("{}-{stem}.ll", objects.len()));
        let (what, out) = if *assembly { (&["-c"][..], &object) } else { (&["-S", "-emit-llvm"][..], &ll) };
        front.extend(what.iter().map(|s| s.to_string()));
        front.extend([path.clone(), "-o".to_string(), out.to_string_lossy().into_owned()]);
        steps.run(clang, &front)?;
        if !assembly {
            let mut options = vec![line.level.to_string()];
            options.extend(line.debug.then(|| "-g".to_string()));
            options.extend(cache.iter().cloned());
            steps.ryvex(&CXX, &ll, path, &options, &object)?;
        }
        objects.push(object);
    }
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str) -> Result<Line, String> {
        parse(line.split_whitespace().map(str::to_string).collect()).map_err(|e| match e {
            Stop::Message(m) => m,
            Stop::Status(_) => "a status".into(),
        })
    }

    #[test]
    fn each_option_goes_to_its_step() {
        let line = read("-O3 -std=c++20 -I inc -DA -c a.cpp b.o -lm -Wl,-s -fPIC -MMD -o x.o").unwrap();
        let of = |step: For| {
            let options = line.items.iter().filter_map(move |i| match i {
                Item::Option(s, words) if *s == step => Some(words.join(" ")),
                _ => None,
            });
            options.collect::<Vec<_>>()
        };
        assert_eq!(of(For::Front), ["-std=c++20", "-I inc", "-DA"]);
        assert_eq!(of(For::Both), ["-O3", "-fPIC"]);
        assert_eq!(of(For::Link), ["b.o", "-lm", "-Wl,-s"]);
        assert_eq!((line.stage, line.level, line.deps.as_deref()), (Stage::Object, "-O2", Some("-MMD")));
    }

    #[test]
    fn what_is_not_honoured_is_refused_by_name() {
        for option in [
            "-flto=thin",
            "-fsanitize=address",
            "-S",
            "-mcmodel=large",
            "-Xclang x",
            "-funheard-of",
            "-pg",
            "--coverage",
            "-Wa,-a",
            "-fzero-call-used-regs=all",
            "-MJ",
        ] {
            let why = read(&format!("-c a.cpp {option}")).unwrap_err();
            assert!(why.contains(&format!("{option}: ")) && why.contains("--compiler llvm"), "{option}: {why}");
        }
        assert!(read("-c a.mm").unwrap_err().contains("a.mm"));
        assert_eq!(
            read("-c -g -ffunction-sections -fno-data-sections -fno-plt -fplt a.cpp").unwrap().without_effect,
            ["-ffunction-sections", "-fno-plt"]
        );
        let of_gcc = "-c -fschedule-insns2 -fno-ipa-cp -mno-omit-leaf-frame-pointer a.cpp";
        assert_eq!(read(of_gcc).unwrap().without_effect, ["-fschedule-insns2", "-fno-ipa-cp"]);
        let debug = |line: &str| read(line).unwrap().debug;
        for on in ["-g", "-g1", "-g3", "-ggdb", "-gdwarf-4", "-gline-tables-only", "-g0 -g", "-g -gno-column-info"] {
            assert!(debug(&format!("-c {on} a.cpp")), "{on}");
        }
        for off in ["", "-g0", "-g -g0", "-ggdb -ggdb0", "-gcolumn-info", "-gz"] {
            assert!(!debug(&format!("-c {off} a.cpp")), "{off}");
        }
        assert_eq!(read("-c -g -gz a.cpp").unwrap().without_effect, ["-gz"]);
        assert!(front_alone(&["-S", "-emit-llvm", "a.cpp"].map(String::from)));
        assert!(!front_alone(&["-c", "a.cpp"].map(String::from)));
    }

    #[test]
    fn targets_have_the_names_of_clang() {
        assert_eq!(clang_target("aarch64"), "aarch64-linux-gnu");
        assert_eq!(clang_target("x86_64-linux"), "x86_64-linux-gnu");
        assert_eq!(clang_target("aarch64-linux-gnu"), "aarch64-linux-gnu");
        assert_eq!(clang_target("arm64-apple-macosx14.0"), "arm64-apple-macosx14.0");
    }
}
