//! `ryvex swiftc`: the command line of swiftc, for the compiler the user
//! chooses ([`crate::compiler`]).
//!
//! With `llvm`, it is swiftc with the same command line. With `ryvex`,
//! swiftc writes the LLVM IR at the `-O` of the command, RYVEX optimizes it
//! and writes the objects, and swiftc links them with the Swift runtime, at
//! a fixed address. swiftc only writes the LLVM IR of several files to files
//! when it compiles them as one module: `-wmo` is added there.

use crate::compiler::{self, Choice, Language};
use crate::cxx;
use crate::steps::{self, Driver, Scratch, Steps, Stop};
use crate::tools::{self, Tool};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const HELP: &str = "\
usage: ryvex swiftc [--compiler ryvex|llvm] FILE.swift... [the options of swiftc]

The command line of swiftc (or a link named swiftc or ryvex-swiftc to the ryvex executable).

The compiler is yours to choose: --compiler, then RYVEX_COMPILER, then ryvex compiler use NAME
[--for swift]; ryvex where nobody chose. One is never replaced by the other: what RYVEX refuses
is an error that says how to build it with LLVM.

  ryvex   swiftc writes the LLVM IR at the -O of the command (several files as one module, as
          with -wmo), RYVEX optimizes it (-Onone: -O0; the others: -O2) and writes the objects,
          swiftc links them at a fixed address (-no-pie): the Linux of x86-64. -v shows each
          step, -### shows them and runs none. -emit-ir, -emit-sil, -typecheck, -dump-ast...
          are the work of swiftc alone.
  llvm    swiftc with the same command line: its output and its exit status.

swiftc is that of the path which is not a link to ryvex, or the one RYVEX_SWIFTC names.

With ryvex:
  several files, -c, -o, -Onone, -O, -Osize, -Ounchecked, -wmo, -module-name, -swift-version,
  -parse-as-library, -enable-testing, -D, -I, -F, -Xcc, -L, -l, -Xlinker, -Xclang-linker,
  -framework, -sdk, -target, -static-stdlib, objects and archives: honoured
  -g, -gline-tables-only: the lines, the functions and the variables for gdb (DWARF 5); the numbers
          and Bool have their values, the other types their names, without their members, as with
          swiftc; with the optimizer, a value not known for sure is shown as optimized out
  -gdwarf-types, -debug-info-format=...: without effect, and a line says so
  -emit-library, -emit-module, -emit-assembly, -emit-dependencies, -output-file-map,
  -incremental, -sanitize=, -profile-..., -Xllvm, -Xfrontend, -save-temps and every option that
  is not known: refused, by name
  --cache POLICY, --explain, --workers ADDR,... (RYVEX_WORKERS): as for ryvex cc; refused with llvm
";

const SWIFT: Driver = Driver { name: "ryvex swiftc", language: Language::Swift };

/// Which step an option is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    Front,
    Link,
    Both,
}

/// The options with a value after them.
const VALUED: &[(&str, For)] = &[
    ("-I", For::Front),
    ("-D", For::Front),
    ("-Xcc", For::Front),
    ("-module-name", For::Front),
    ("-swift-version", For::Front),
    ("-module-cache-path", For::Front),
    ("-package-name", For::Front),
    ("-enable-upcoming-feature", For::Front),
    ("-enable-experimental-feature", For::Front),
    ("-disable-upcoming-feature", For::Front),
    ("-default-isolation", For::Front),
    ("-assert-config", For::Front),
    ("-file-prefix-map", For::Front),
    ("-debug-prefix-map", For::Front),
    ("-plugin-path", For::Front),
    ("-external-plugin-path", For::Front),
    ("-load-plugin-executable", For::Front),
    ("-load-plugin-library", For::Front),
    ("-Werror", For::Front),
    ("-Wwarning", For::Front),
    ("-F", For::Both),
    ("-sdk", For::Both),
    ("-target", For::Both),
    ("-resource-dir", For::Both),
    ("-tools-directory", For::Both),
    ("-L", For::Link),
    ("-l", For::Link),
    ("-framework", For::Link),
    ("-Xlinker", For::Link),
    ("-Xclang-linker", For::Link),
];

const FLAGS: &[(&str, For)] = &[
    ("-parse-as-library", For::Front),
    ("-enable-testing", For::Front),
    ("-suppress-warnings", For::Front),
    ("-suppress-remarks", For::Front),
    ("-warnings-as-errors", For::Front),
    ("-no-warnings-as-errors", For::Front),
    ("-warn-concurrency", For::Front),
    ("-warn-implicit-overrides", For::Front),
    ("-strict-memory-safety", For::Front),
    ("-enable-bare-slash-regex", For::Front),
    ("-color-diagnostics", For::Front),
    ("-no-color-diagnostics", For::Front),
    ("-continue-building-after-errors", For::Front),
    ("-static-stdlib", For::Both),
    ("-no-static-stdlib", For::Both),
    ("-static-executable", For::Both),
    ("-no-toolchain-stdlib-rpath", For::Link),
    ("-toolchain-stdlib-rpath", For::Link),
    ("-nostartfiles", For::Link),
];

/// The beginnings of options with a value joined to them.
const JOINED: &[(&str, For)] = &[
    ("-swift-version=", For::Front),
    ("-strict-concurrency=", For::Front),
    ("-enforce-exclusivity=", For::Front),
    ("-cxx-interoperability-mode=", For::Front),
    ("-diagnostic-style=", For::Front),
    ("-I", For::Front),
    ("-D", For::Front),
    ("-F", For::Both),
    ("-L", For::Link),
    ("-l", For::Link),
    ("-use-ld=", For::Link),
    ("-ld-path=", For::Link),
];

/// What swiftc does alone: nothing of it is machine code.
const FRONT_ALONE: &[&str] = &[
    "-typecheck",
    "-parse",
    "-resolve-imports",
    "-emit-ir",
    "-emit-irgen",
    "-emit-bc",
    "-emit-sil",
    "-emit-silgen",
    "-emit-sib",
    "-emit-sibgen",
    "-emit-pch",
    "-emit-pcm",
    "-emit-imported-modules",
    "-dump-ast",
    "-dump-parse",
    "-dump-scope-maps",
    "-dump-type-info",
    "-dump-pcm",
    "-print-ast",
    "-print-target-info",
    "-scan-dependencies",
];

/// Why a known option is refused.
fn refusal(a: &str) -> &'static str {
    let starts = |p: &[&str]| p.iter().any(|p| a.starts_with(p));
    if starts(&["-emit-library", "-static"]) {
        "RYVEX links the code of Swift into executables of fixed address only"
    } else if starts(&["-emit-module", "-emit-objc-header", "-emit-tbd", "-emit-clang-header"]) {
        "ryvex swiftc writes objects and executables: swiftc -emit-module alone writes the module"
    } else if starts(&["-emit-assembly", "-S"]) {
        "RYVEX writes no assembly for Swift: -c and a disassembler, or -emit-ir for its LLVM IR"
    } else if starts(&["-emit-dependencies", "-output-file-map", "-incremental", "-save-temps", "-index-"]) {
        "ryvex swiftc does not write these files"
    } else if starts(&["-sanitize", "-profile"]) {
        "RYVEX has no sanitizers, profiles nor coverage of Swift"
    } else if starts(&["-lto", "-embed-bitcode"]) {
        "RYVEX writes machine code in the objects, and has no link-time optimization"
    } else if starts(&["-Xllvm", "-Xfrontend"]) {
        "an option of the inside of swiftc, which may ask something of the code of LLVM"
    } else {
        "ryvex swiftc does not know this option, nor whether RYVEX would honour it"
    }
}

#[derive(Debug)]
struct Line {
    sources: Vec<String>,
    front: Vec<String>,
    /// The options and the inputs of the link; the objects of the sources
    /// come first.
    link: Vec<String>,
    object: bool,
    out: Option<String>,
    module: Option<String>,
    /// `-wmo`, and the count of `-num-threads`.
    whole: bool,
    threads: bool,
    level: &'static str,
    /// The debug information: the last of the options that ask for it, or
    /// for none.
    debug: bool,
    verbose: bool,
    dry: bool,
    without_effect: Vec<String>,
}

fn parse(args: Vec<String>) -> Result<Line, Stop> {
    let mut line = Line {
        sources: vec![],
        front: vec![],
        link: vec![],
        object: false,
        out: None,
        module: None,
        whole: false,
        threads: false,
        level: "-O0",
        debug: false,
        verbose: false,
        dry: false,
        without_effect: vec![],
    };
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or(format!("{}: {a} needs a value", SWIFT.name));
        let step = |line: &mut Line, step: For, words: &[&str]| {
            let words = || words.iter().map(|w| w.to_string());
            if step != For::Link {
                line.front.extend(words());
            }
            if step != For::Front {
                line.link.extend(words());
            }
        };
        if !a.starts_with('-') {
            let extension = Path::new(&a).extension().and_then(|e| e.to_str());
            match extension {
                Some("swift") => line.sources.push(a),
                Some("o" | "a" | "so" | "dylib" | "tbd" | "obj" | "lib") => line.link.push(a),
                _ if a.contains(".so.") => line.link.push(a),
                _ => return Err(SWIFT.option(&a, "neither a file of Swift nor an object or a library")),
            }
            continue;
        }
        match a.as_str() {
            "-c" | "-emit-object" => line.object = true,
            "-emit-executable" => line.object = false,
            "-o" => line.out = Some(next()?),
            "-Onone" => line.level = "-O0",
            "-O" | "-Osize" | "-Ounchecked" => line.level = "-O2",
            "-wmo" | "-whole-module-optimization" => line.whole = true,
            "-no-whole-module-optimization" => line.whole = false,
            "-num-threads" => line.threads = next()? != "0",
            "-j" => drop(next()?),
            "-v" => line.verbose = true,
            "-###" | "-driver-print-jobs" => line.dry = true,
            "-gnone" => {
                line.debug = false;
                line.front.push(a.clone());
            }
            "-g" | "-gline-tables-only" => {
                line.debug = true;
                line.front.push(a.clone());
            }
            _ if a.starts_with("-g") || a.starts_with("-debug-info-format") => line.without_effect.push(a.clone()),
            _ if a.starts_with("-j") && a[2..].parse::<u32>().is_ok() => {}
            _ => {
                if let Some((_, f)) = VALUED.iter().find(|(name, _)| *name == a) {
                    let v = next()?;
                    if a == "-module-name" {
                        line.module = Some(v);
                    } else {
                        step(&mut line, *f, &[&a, &v]);
                    }
                } else if let Some((_, f)) = FLAGS.iter().find(|(name, _)| *name == a) {
                    step(&mut line, *f, &[&a]);
                } else if a.starts_with("-load-plugin") || a.starts_with("-emit") || a.starts_with("-lto") {
                    return Err(SWIFT.option(&a, refusal(&a)));
                } else if let Some((_, f)) = JOINED.iter().find(|(name, _)| a.starts_with(name)) {
                    step(&mut line, *f, &[&a]);
                } else {
                    return Err(SWIFT.option(&a, refusal(&a)));
                }
            }
        }
        if a.starts_with("-O") {
            line.front.push(a);
        }
    }
    if line.verbose {
        line.front.push("-v".into());
        line.link.push("-v".into());
    }
    Ok(line)
}

pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    tools::refuse_loop(Tool::Swiftc)?;
    let given = compiler::take_option(&mut args)?;
    let selected = compiler::choose(&ryvex_cache::Home::locate(), Language::Swift, given)?;
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-help" | "-h")) && given != Some(Choice::Llvm) {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    if selected.choice == Choice::Llvm {
        return cxx::by_llvm(SWIFT.name, Tool::Swiftc, selected.origin, args);
    }
    match by_ryvex(args) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(Stop::Status(code)) => Ok(code),
        Err(Stop::Message(message)) => Err(message),
    }
}

fn by_ryvex(args: Vec<String>) -> Result<(), Stop> {
    let swiftc = || Tool::Swiftc.find().map_err(|why| format!("ryvex swiftc reads Swift with swiftc, and {why}"));
    if args.iter().any(|a| matches!(a.as_str(), "--version" | "-version")) {
        let front = swiftc().map(|c| tools::version(&c).unwrap_or_else(|| c.display().to_string()));
        println!(
            "ryvex swiftc {} (RYVEX compiles; the Swift is read by {})",
            env!("CARGO_PKG_VERSION"),
            front.unwrap_or_else(|_| "swiftc, which is not installed".into())
        );
        println!("This is not swiftc: it reads its command line (ryvex swiftc --help).");
        return Ok(());
    }
    let mut args = crate::driver::expand_response_files(args)?;
    let cache = cxx::take_cache_options(&mut args)?;
    let workers = cxx::take_workers(&mut args, &cache)?;
    if args.iter().any(|a| FRONT_ALONE.contains(&a.as_str())) {
        return Steps::given(&swiftc()?, args);
    }
    let line = parse(args.clone())?;
    let steps = Steps { shown: line.verbose, dry: line.dry, workers };
    if line.sources.is_empty() {
        if line.link.is_empty() {
            return Err("ryvex swiftc: no input files (ryvex swiftc --help)".to_string().into());
        }
        // The objects of RYVEX have a fixed address.
        let mut link = line.link.clone();
        link.extend(["-Xclang-linker", "-no-pie", "-lm"].map(String::from));
        link.extend(line.out.iter().flat_map(|out| ["-o".to_string(), out.clone()]));
        return steps.run(&swiftc()?, &link);
    }
    if steps.shown {
        eprintln!("ryvex swiftc {} with ryvex", env!("CARGO_PKG_VERSION"));
    }
    let swiftc = swiftc()?;
    let (module, default_out) = names(&swiftc, &line, &args)?;
    steps::say_without_effect(&SWIFT, &line.without_effect);
    let scratch = Scratch::new("swiftc")?;
    let mut front = line.front.clone();
    front.extend(["-module-name".to_string(), module.clone()]);
    // One module of LLVM IR for all the files, or, for the objects of
    // several files, one for each.
    let several = line.object && (line.sources.len() > 1 && !line.whole || line.whole && line.threads);
    if several && line.out.is_some() {
        return Err("ryvex swiftc: -o names one object: with -c, one file (each of several gets FILE.o)"
            .to_string()
            .into());
    }
    let mut units: Vec<(PathBuf, String, PathBuf)> = vec![];
    if several {
        // The first entry, for the module as a whole, is not read: without
        // it, swiftc names each file twice to its front-end, and that of
        // Swift 6.4.3 crashes.
        let whole = scratch.file("module.ll");
        let mut map = format!("{{\n\"\": {{\"llvm-ir\": {}}},\n", quoted(&whole.to_string_lossy()));
        for (i, source) in line.sources.iter().enumerate() {
            let stem = steps::stem(source);
            let ll = scratch.file(&format!("{i}-{stem}.ll"));
            let comma = if i + 1 < line.sources.len() { "," } else { "" };
            map += &format!("{}: {{\"llvm-ir\": {}}}{comma}\n", quoted(source), quoted(&ll.to_string_lossy()));
            units.push((ll, source.clone(), PathBuf::from(format!("{stem}.o"))));
        }
        let file = scratch.file("outputs.json");
        std::fs::write(&file, map + "}\n").map_err(|e| format!("cannot write {}: {e}", file.display()))?;
        front.extend(["-wmo", "-num-threads", "1", "-output-file-map"].map(String::from));
        front.push(file.to_string_lossy().into_owned());
    } else {
        let ll = scratch.file(&format!("{module}.ll"));
        let object = match (&line.out, line.object) {
            (Some(out), true) => PathBuf::from(out),
            (None, true) if line.whole => PathBuf::from(format!("{module}.o")),
            (None, true) => PathBuf::from(format!("{}.o", steps::stem(&line.sources[0]))),
            _ => scratch.file(&format!("{module}.o")),
        };
        if line.whole || line.sources.len() > 1 {
            front.push("-wmo".into());
        }
        front.extend(["-o".to_string(), ll.to_string_lossy().into_owned()]);
        let name = if let [source] = &line.sources[..] { source.clone() } else { format!("the module {module}") };
        units.push((ll, name, object));
    }
    front.push("-emit-ir".into());
    front.extend(line.sources.iter().cloned());
    steps.run(&swiftc, &front)?;
    let mut options = vec![line.level.to_string()];
    options.extend(line.debug.then(|| "-g".to_string()));
    options.extend(cache);
    for (ll, name, object) in &units {
        steps.ryvex(&SWIFT, ll, name, &options, object)?;
    }
    if line.object {
        return Ok(());
    }
    let mut link: Vec<String> = units.iter().map(|(_, _, o)| o.to_string_lossy().into_owned()).collect();
    link.extend(line.link.iter().cloned());
    // As `ryvex ir build` links the modules of Swift.
    link.extend(["-Xclang-linker", "-no-pie", "-lm", "-o"].map(String::from));
    link.push(line.out.clone().unwrap_or(default_out));
    steps.run(&swiftc, &link)
}

/// A string of JSON.
fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if (c as u32) < 0x20 => out += &format!("\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}

/// The name of the module and that of the output swiftc gives this command:
/// it is asked, with `-###`, where the command does not say them. The name of
/// the module is in the symbols and in what the program prints of its types.
fn names(swiftc: &Path, line: &Line, args: &[String]) -> Result<(String, String), Stop> {
    if let (Some(module), true) = (&line.module, line.out.is_some() || line.object) {
        return Ok((module.clone(), String::new()));
    }
    let asked = tools::command(swiftc)
        .args(args.iter().filter(|a| *a != "-v" && *a != "-###"))
        .arg("-###")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", swiftc.display()))?;
    if !asked.status.success() {
        return Err(Stop::Status(crate::exit_code(asked.status)));
    }
    let text = String::from_utf8_lossy(&asked.stdout).into_owned();
    let words = |l: &str| crate::driver::split_response(l);
    let after =
        |words: &[String], flag: &str| words.iter().rposition(|w| w == flag).and_then(|i| words.get(i + 1).cloned());
    let module = text.lines().find_map(|l| after(&words(l), "-module-name"));
    let out = text.lines().rev().find(|l| !l.trim().is_empty()).and_then(|l| after(&words(l), "-o"));
    match (module, out) {
        (Some(module), Some(out)) => Ok((module, out)),
        _ => Err("ryvex swiftc: swiftc -### does not say the name of the module: give -module-name and -o"
            .to_string()
            .into()),
    }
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
        let line = read("-O main.swift b.swift -DX -D Y -lz -L lib -Xlinker -s c.o -o p -swift-version 5").unwrap();
        assert_eq!(line.sources, ["main.swift", "b.swift"]);
        assert_eq!(line.front, ["-O", "-DX", "-D", "Y", "-swift-version", "5"]);
        assert_eq!(line.link, ["-lz", "-L", "lib", "-Xlinker", "-s", "c.o"]);
        assert_eq!((line.level, line.out.as_deref()), ("-O2", Some("p")));
    }

    #[test]
    fn what_is_not_honoured_is_refused_by_name() {
        for option in [
            "-emit-library",
            "-emit-module",
            "-sanitize=address",
            "-Xfrontend",
            "-Xllvm",
            "-output-file-map",
            "-emit-dependencies",
            "-lto=llvm-full",
            "-unheard-of",
        ] {
            let why = read(&format!("a.swift {option} x")).unwrap_err();
            assert!(why.contains(&format!("{option}: ")) && why.contains("--compiler llvm"), "{option}: {why}");
        }
        assert_eq!(read("a.swift -g -gdwarf-types").unwrap().without_effect, ["-gdwarf-types"]);
        let debug = |line: &str| read(line).unwrap().debug;
        assert!(debug("a.swift -g") && debug("a.swift -gnone -gline-tables-only"));
        assert!(!debug("a.swift") && !debug("a.swift -g -gnone"));
    }
}
