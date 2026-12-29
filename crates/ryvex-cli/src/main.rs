//! `ryvex`: type it where you would type `cargo`.
//!
//! Every Cargo command runs in a `target` that destroys itself at the end of the
//! command (see `ryvex-cache`); `ryvex build` copies the executables and
//! libraries it made to `ryvex-out/` first. RYVEX or LLVM builds, as the user
//! chooses (`ryvex compiler`, `--compiler`).

mod abi;
mod cc;
mod cdebug;
mod channel;
mod compiler;
mod counters;
mod crosslink;
mod crypto;
mod cxx;
mod dist;
mod driver;
mod fuzz;
mod incremental;
mod ir;
mod irdebug;
mod json;
mod linkopt;
mod llvm_build;
mod lsp;
mod mingw;
mod session;
mod settings;
mod steps;
mod swiftc;
mod targets;
mod tools;
mod tune;
mod unit;
mod watch;
mod worker_cache;

use ryvex_cache::rust::{CargoHome, find_targets};
use ryvex_cache::store::Store;
use ryvex_cache::{Home, Policy, Retention, format_size};
use session::Session;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
ryvex — Native Rust Compiler Infrastructure. Beyond LLVM. Built in Rust.

Usage: ryvex <command> [arguments]

Cargo commands (in a target that destroys itself at the end):
  build [args]        build, then copy the executables and libraries to ryvex-out/
  run [args]          build and run
  test [args]         build and run the tests
  check, clippy, bench, doc [args]
  cargo <cmd> [args]  any other Cargo command, the same way

Caches and targets:
  cache               what the caches hold, and the policy
  cache list          every entry of the store
  cache sweep         reclaim what is expired or left by dead processes
  clean               destroy every target and cache of RYVEX
  clean --rust        also empty Cargo's caches (registry, git)
  clean --targets DIR destroy the target directories found under DIR

The compiler, RYVEX or LLVM (your choice; never replaced by the other in silence):
  --compiler NAME     ryvex or llvm, for this command: the Cargo commands, ryvex c++, swiftc,
                      cc and ir build FILE.ll
  compiler list       which one builds each language, and where the choice comes from
  compiler use NAME [--for LANG]
                      build with ryvex or llvm from now on: every language, or one of
                      rust, c++, swift, llvm-ir, c
  compiler forget [--for LANG | --all]
                      forget such a choice
  doctor              what RYVEX finds on this machine, the tools of LLVM among it
  version

RYVEX's own toolchain:
  cc FILE.c [-o OUT] [-O0|-O1|-O2] [-c] [--target ARCH] [-I DIR] [-D NAME[=VALUE]]
                      compile C with RYVEX's C front-end; it reads the command line of
                      GCC and clang: make CC=\"ryvex cc\", or a link named cc (ryvex cc --help)
  c++ FILE.cpp... [the options of clang++]
                      compile C++: clang++ writes the LLVM IR and RYVEX the code, or clang++
                      does it all with --compiler llvm: make CXX=\"ryvex c++\", or a link
                      named c++, g++ or clang++ (ryvex c++ --help)
  swiftc FILE.swift... [the options of swiftc]
                      the same for Swift, with swiftc (ryvex swiftc --help)
  ir check|print|opt|run|jit|build|bench|tune FILE
                      on its IR (.ry-ir), LLVM IR (.ll) or WebAssembly (.wasm) (ryvex ir help)
  ir lsp              a language server for .ry-ir files
  worker --listen ADDR
                      compile functions for the distributed builds of other machines
                      (ryvex ir build FILE --workers ADDR,...; ryvex worker --help); on
                      another address than 127.0.0.1 with a key both have (--key FILE)
  link-opt IN -o OUT  optimize again an executable RYVEX linked with --emit-relocs: dead
                      functions and data out, identical functions folded, the order of the
                      call graph or of a profile (ryvex link-opt --help)
  abi [--target T | --all-targets] [--check] FILE.c [FUNC]
                      how a C function's arguments and result are passed on each target
                      (registers, stack, by reference, sret), checked against clang with --check
                      (ryvex abi --help)
  fuzz [--against interpreter|llvm] [--seeds A..B] [--target T,...]
                      differential testing: random programs of the IR against the
                      interpreter, or random C programs built by clang and by RYVEX,
                      run natively or under QEMU (ryvex fuzz --help)

Options of the Cargo commands:
  --out-dir DIR       where `build` copies its artifacts (default: ryvex-out)
  --keep-target       keep the target of this command (a sweep still reclaims it within 24 h)
  --quiet-ryvex       no ryvex lines

Environment:
  RYVEX_CACHE         ephemeral (default) | off | ttl=2h | 7d ... (7 days at most)
                      | session (until the terminal session ends; session=4h);
                      with a lifetime, ryvex ir build, ryvex cc and the rustc
                      backend (ryvex build) reuse the work of earlier builds
                      function by function (ryvex ir help)
  RYVEX_CACHE_MAX     the budget of the store (default 2G)
  RYVEX_CACHE_USES    how many uses an entry survives
  RYVEX_KEEP_RUST_DOWNLOADS=1   keep what builds add to Cargo's caches
  RYVEX_HOME          where RYVEX keeps its directories (default ~/.ryvex)
  RYVEX_JOBS          threads that read, verify and optimize the functions of a module
                      (default: the cores; the output is the same whatever the number)
  RYVEX_COMPILER      ryvex | llvm, for the commands that see it: weaker than --compiler,
                      stronger than ryvex compiler use
  RYVEX_CLANG, RYVEX_CLANGXX, RYVEX_SWIFTC, RYVEX_LLC
                      the tools of LLVM, where those of the path are not the right ones
";

fn main() -> ExitCode {
    ryvex_cache::interrupt::install();
    ryvex_asm::apart::allow();
    let mut args: Vec<String> = std::env::args().collect();
    let argv0 = if args.is_empty() { String::new() } else { args.remove(0) };
    // Named cc, gcc, clang or ryvex-cc (a link to this executable), or a
    // target and one of those (armv7a-linux-androideabi21-clang): the C
    // compiler of a build, for that target. Named c++, g++ or clang++, its
    // C++ compiler; named swiftc, its Swift compiler.
    if let Some(target) = driver::target_of_name(&argv0) {
        args.insert(0, format!("--target={target}"));
    }
    let result = jobs_of_environment().and_then(|()| {
        if driver::invoked_as_cc(&argv0) {
            ryvex_cache::interrupt::end_at_once();
            cc::command(args)
        } else if driver::invoked_as_cxx(&argv0) {
            ryvex_cache::interrupt::end_at_once();
            cxx::command(args)
        } else if driver::invoked_as_swiftc(&argv0) {
            ryvex_cache::interrupt::end_at_once();
            swiftc::command(args)
        } else {
            dispatch(args)
        }
    });
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

/// The threads of the work on the functions of a module (reading,
/// verification, optimizer), when `RYVEX_JOBS` says it; `--jobs N` of a
/// build says it for that build.
fn jobs_of_environment() -> Result<(), String> {
    if let Ok(v) = std::env::var("RYVEX_JOBS")
        && !v.is_empty()
    {
        ryvex_opt::set_jobs(v.trim().parse().ok().filter(|&n| n > 0).ok_or(format!("RYVEX_JOBS: {v} is not a count"))?);
    }
    Ok(())
}

fn dispatch(mut args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let command = args.remove(0);
    let home = Home::locate();
    match command.as_str() {
        "help" | "-h" | "--help" => {
            print!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        "version" | "-V" | "--version" => {
            println!("ryvex {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        "build" | "b" => cargo_command(&home, "build", args, true),
        "run" | "r" => cargo_command(&home, "run", args, false),
        "test" | "t" => cargo_command(&home, "test", args, false),
        "check" | "c" | "clippy" | "bench" | "doc" => {
            let deliver = command == "doc";
            let sub = if command == "c" { "check".to_string() } else { command };
            cargo_command(&home, &sub, args, deliver)
        }
        "cargo" => {
            if args.is_empty() {
                return Err("ryvex cargo <command>: which Cargo command?".into());
            }
            let sub = args.remove(0);
            cargo_command(&home, &sub, args, false)
        }
        "cache" => cache(&home, args),
        "clean" => clean(&home, args),
        "compiler" => compiler::command(&home, args).map(|()| ExitCode::SUCCESS),
        "doctor" => doctor(&home),
        "abi" => abi::command(args),
        "fuzz" => fuzz::command(args),
        "cc" | "c++" | "swiftc" | "ir" | "link-opt" => {
            ryvex_cache::interrupt::end_at_once();
            match command.as_str() {
                "cc" => cc::command(args),
                "c++" => cxx::command(args),
                "swiftc" => swiftc::command(args),
                "ir" => ir::command(args),
                _ => linkopt::command(args),
            }
        }
        "worker" => dist::command(args),
        other => Err(format!("unknown command \"{other}\" (ryvex help lists them)")),
    }
}

/// Takes RYVEX's own options out of the arguments given to Cargo.
struct Options {
    out_dir: PathBuf,
    keep_target: bool,
    quiet: bool,
}

fn take_options(args: &mut Vec<String>) -> Result<Options, String> {
    let mut opts = Options { out_dir: PathBuf::from("ryvex-out"), keep_target: false, quiet: false };
    let mut i = 0;
    // What comes after `--` belongs to the program, not to Cargo or RYVEX.
    while i < args.len() && args[i] != "--" {
        match args[i].as_str() {
            "--out-dir" => {
                args.remove(i);
                if i >= args.len() {
                    return Err("--out-dir needs a directory".into());
                }
                opts.out_dir = PathBuf::from(args.remove(i));
            }
            "--keep-target" => {
                args.remove(i);
                opts.keep_target = true;
            }
            "--quiet-ryvex" => {
                args.remove(i);
                opts.quiet = true;
            }
            _ => i += 1,
        }
    }
    Ok(opts)
}

fn workspace_root() -> Option<PathBuf> {
    let out = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let manifest = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    manifest.parent().map(Path::to_path_buf)
}

fn exit_code(status: std::process::ExitStatus) -> ExitCode {
    if ryvex_cache::interrupt::interrupted() {
        return ExitCode::from(130);
    }
    match status.code() {
        Some(0) => ExitCode::SUCCESS,
        Some(c) => ExitCode::from(c.clamp(1, 255) as u8),
        None => ExitCode::from(1),
    }
}

fn cargo_command(home: &Home, sub: &str, mut args: Vec<String>, deliver: bool) -> Result<ExitCode, String> {
    let given = compiler::take_option(&mut args)?;
    let opts = take_options(&mut args)?;
    let policy = Policy::from_env()?;
    let (compiler, origin) = compiler::select_rust(home, given)?;
    if origin == compiler::Origin::Default && compiler == compiler::Compiler::Llvm && !opts.quiet {
        eprintln!(
            "     ryvex: LLVM builds this, as RYVEX's backend of rustc is not installed and no compiler is chosen: \
             ryvex compiler use llvm --for rust keeps it so, ryvex doctor says where the backend is looked for"
        );
    }
    let by_ryvex = compiler != compiler::Compiler::Llvm;
    let workspace = workspace_root();
    let mut session = Session::start(home.clone(), policy, compiler, opts.quiet)?;
    if !opts.quiet {
        eprintln!("     ryvex {} with {} · target {}", sub, session.compiler.name(), session.target_dir().display());
    }
    if let Some(ws) = &workspace {
        session.restore(ws, &args);
    }
    let status;
    if deliver && sub == "build" && !args.iter().any(|a| a.starts_with("--message-format")) {
        let outcome = session.build(sub, &args)?;
        status = outcome.status;
        if status.success() {
            let base = workspace.clone().unwrap_or_default().join(&opts.out_dir);
            let delivered = session.deliver(&outcome.artifacts, &base);
            if !opts.quiet {
                for d in &delivered {
                    eprintln!("     ryvex delivered {}", d.display());
                }
            }
        }
    } else {
        let mut cmd = session.cargo(sub);
        cmd.args(&args);
        status = session.run(&mut cmd)?;
        if deliver && sub == "doc" && status.success() {
            let doc = session.target_dir().join("doc");
            let base = workspace.clone().unwrap_or_default().join(&opts.out_dir);
            let delivered = session.deliver(&[doc], &base);
            if !opts.quiet && !delivered.is_empty() {
                eprintln!("     ryvex delivered the documentation to {}", base.join("doc").display());
            }
        }
    }
    if opts.keep_target {
        // A kept target is reclaimed by a sweep within a day: it still destroys itself.
        eprintln!(
            "     ryvex keeps the target of this command until its lease ends: {}",
            session.target_dir().display()
        );
        let kept = session.target_dir().to_path_buf();
        std::mem::forget(session);
        let _ = kept;
    } else {
        session.finish(status.success());
    }
    // Cargo itself failed (101 is its status, and that of a panic), where
    // the compiler makes code.
    if status.code() == Some(101) && !matches!(sub, "check" | "clippy" | "doc") {
        if by_ryvex {
            eprintln!(
                "     ryvex: if it is RYVEX that refuses this code (the errors above say so):\n{}",
                compiler::with_llvm(&format!("ryvex {sub} --compiler llvm"), compiler::Language::Rust)
            );
        } else if std::env::var_os("RUSTC").is_none() && !compiler::rustc_found() {
            eprintln!("     ryvex: rustc is not installed: {}", compiler::RUSTUP);
        }
    }
    Ok(exit_code(status))
}

fn cache(home: &Home, args: Vec<String>) -> Result<ExitCode, String> {
    let policy = Policy::from_env()?;
    match args.first().map(String::as_str) {
        None | Some("status") | Some("list") => {
            let store = Store::open(home.store_dir());
            let entries = store.entries();
            let held = ryvex_cache::dir_size(&home.ephemeral_dir());
            println!("home        {}", home.root.display());
            println!(
                "policy      {}",
                match policy.retention {
                    Retention::Ephemeral => "ephemeral: everything is destroyed at the end of each command".to_string(),
                    Retention::Off => "off: nothing is cached".to_string(),
                    Retention::Ttl(d) => format!("ttl {}s after the last use", d.as_secs()),
                    Retention::Session(d) => format!(
                        "session: until this terminal session ends, and {}s after the last use at most",
                        d.as_secs()
                    ),
                }
            );
            println!("budget      {}", format_size(policy.max_bytes));
            println!("ephemeral   {} (targets of the commands running now)", format_size(held));
            println!(
                "store       {} entries, {}",
                entries.len(),
                format_size(entries.iter().map(|e| e.meta.size).sum())
            );
            let now = ryvex_cache::now();
            // What the entries are: targets of Cargo, the work of `ryvex ir
            // build` on functions (opt, code), together for each file
            // (bundle), whole modules (of earlier versions), fingerprints.
            let mut kinds: std::collections::BTreeMap<&str, (usize, u64)> = std::collections::BTreeMap::new();
            for e in &entries {
                let kind = kinds.entry(e.meta.label.split(' ').next().unwrap_or("")).or_default();
                kind.0 += 1;
                kind.1 += e.meta.size;
            }
            for (kind, (count, size)) in &kinds {
                let what = match *kind {
                    "opt" => "the work of the optimizer on a function",
                    "code" => "the machine code of a function",
                    "module" => "a module compiled whole",
                    "prints" => "the fingerprints of the last build of a file",
                    "bundle" => "the opt and code entries the last build of a file used, together",
                    "target" => "a target of Cargo",
                    _ => "",
                };
                println!("  {kind:<8} {count:>7} entries {:>10}  {what}", format_size(*size));
            }
            if entries.iter().map(|e| e.meta.label.split(' ').next()).any(|k| k == Some("opt") || k == Some("code")) {
                println!("  (ryvex cache list shows every entry)");
            }
            let list = args.first().map(String::as_str) == Some("list")
                || entries.iter().all(|e| !e.meta.label.starts_with("opt ") && !e.meta.label.starts_with("code "));
            for e in entries.into_iter().filter(|_| list) {
                let left = if e.meta.expires == 0 {
                    "never".to_string()
                } else {
                    format!("{}s", e.meta.expires.saturating_sub(now))
                };
                println!(
                    "  {}  {:>10}  {} uses  expires in {}  {}",
                    &e.key[..12],
                    format_size(e.meta.size),
                    e.meta.uses,
                    left,
                    e.meta.label
                );
            }
            let cargo = CargoHome::locate();
            println!("cargo       {} in {} (registry and git)", format_size(cargo.size()), cargo.root.display());
            Ok(ExitCode::SUCCESS)
        }
        Some("sweep") => {
            let r = ryvex_cache::sweep(home, &policy);
            println!(
                "reclaimed {} ({} directories, {} cache entries)",
                format_size(r.bytes),
                r.directories,
                r.store_entries
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(format!("ryvex cache {other}: use status or sweep")),
    }
}

fn clean(home: &Home, args: Vec<String>) -> Result<ExitCode, String> {
    let mut rust = false;
    let mut targets: Option<PathBuf> = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rust" => rust = true,
            "--targets" => targets = Some(PathBuf::from(it.next().ok_or("--targets needs a directory")?)),
            other => return Err(format!("ryvex clean: unknown option {other}")),
        }
    }
    let r = ryvex_cache::clean_all(home);
    println!(
        "ryvex: {} destroyed ({} directories, {} cache entries)",
        format_size(r.bytes),
        r.directories,
        r.store_entries
    );
    if rust {
        let cargo = CargoHome::locate();
        let (count, bytes) = cargo.purge_all();
        println!("cargo: {} destroyed ({count} caches in {})", format_size(bytes), cargo.root.display());
    }
    if let Some(dir) = targets {
        let mut total = 0;
        let found = find_targets(&dir);
        for t in &found {
            let size = ryvex_cache::dir_size(t);
            if ryvex_cache::remove_all(t).is_ok() {
                total += size;
                println!("  destroyed {}", t.display());
            }
        }
        println!("targets: {} destroyed ({} directories)", format_size(total), found.len());
    }
    Ok(ExitCode::SUCCESS)
}

fn doctor(home: &Home) -> Result<ExitCode, String> {
    println!("ryvex       {VERSION}");
    println!("home        {}", home.root.display());
    for (name, available, what) in compiler::list(home) {
        println!("compiler    {name}: {} — {what}", if available { "ok" } else { "missing" });
    }
    let version = |prog: &str, args: &[&str]| {
        Command::new(prog)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string())
    };
    println!("cargo       {}", version("cargo", &["--version"]).unwrap_or_else(|| "missing".into()));
    println!("rustc       {}", version("rustc", &["--version"]).unwrap_or_else(|| "missing".into()));
    println!(
        "nightly     {} ({} for the backend)",
        version("rustc", &[&format!("+{}", compiler::BACKEND_TOOLCHAIN), "--version"])
            .unwrap_or_else(|| "missing".into()),
        compiler::BACKEND_TOOLCHAIN
    );
    for tool in tools::Tool::ALL {
        let found = match tool.find() {
            Ok(path) => {
                let version = tools::version(&path).unwrap_or_else(|| "does not answer --version".into());
                format!("{version} — {}", path.display())
            }
            Err(why) => format!("missing: {why}"),
        };
        println!("{:<11} {found}", tool.name());
    }
    let policy = Policy::from_env()?;
    println!("caches      {:?}, budget {}", policy.retention, format_size(policy.max_bytes));
    Ok(ExitCode::SUCCESS)
}
