//! `ryvex fuzz`: differential testing of RYVEX, against its interpreter or
//! against LLVM (see `ryvex-fuzz`).

use ryvex_fuzz::llvm::{self, Build, Culprit, MACHINES, Machine};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

pub const USAGE: &str = "\
usage: ryvex fuzz [--against interpreter|llvm] [--seeds A..B|N] [--target T,...|all] [--levels 0,2]
                  [--batch N] [--jobs N] [--time SECS] [--out DIR] [--no-reduce] [--budget N]
       ryvex fuzz --against llvm --file FILE.c [--target T,...|all] [--levels 0,2]
       ryvex fuzz --emit-c SEED | --emit-ir SEED | --emit-ir A..B (the programs in one module)
       ryvex fuzz [--target T] --emit-lanes A..B (functions of LLVM IR on vectors, see ryvex-fuzz)

--against interpreter (the default): random programs of the IR run by the
  interpreter, after the optimizer at -O1 and -O2, and compiled by every
  backend at each level, run natively or under qemu-user (and in Node.js for
  wasm32): all must behave as the interpreter.
--against llvm: random C programs, defined by construction (no signed
  overflow, guarded division, shifts and conversions, nothing read before it
  is written), built for each target by clang -O0 and -O2 (the references)
  and by RYVEX at each level: `ryvex cc` (ryvex-c, ryvex-opt, the backend),
  and clang's LLVM IR at that level imported by ryvex-llvm then compiled by
  RYVEX (--no-import leaves it out). They run natively on the target of this
  machine (and i686 on x86-64) and under qemu-user for the others; every
  build must print what clang prints. On x86-64, clang -fsanitize=undefined
  runs too. When the references disagree, the generator is reported, not
  RYVEX. A program RYVEX builds wrong is reduced, the interpreter of RYVEX
  tells which part is wrong (front-end or import, optimizer, backend), and
  the reproduction is written in --out (default: ryvex-fuzz-llvm): the C
  file, and the module of RYVEX reduced when it can be. --file builds and
  compares one C file that way.

  --seeds A..B     the programs of the seeds A to B-1 (N: 0..N; default 0..100)
  --target T,...   targets by name (x86_64, aarch64, riscv64, loongarch64, powerpc64le,
                   powerpc64, mips64el, mips64, s390x, sparc64, i686, riscv32, armv7,
                   x86_64_v3 (of -march=x86-64-v3), and wasm32 against the interpreter), or all; default: all against the interpreter,
                   x86_64 against llvm
  --levels 0,2     the levels of RYVEX (default 0,1,2 against the interpreter, 0,2 against llvm)
  --batch N        programs per executable
  --time SECS      start no new batch after SECS seconds
  --no-reduce      report failing programs as they are
  --budget N       tries of the reducer of C programs (default 400)

The exit status is 1 when a program differs, 0 otherwise.";

/// `A..B`, or `N` for `0..N`.
fn seeds(text: &str) -> Result<std::ops::Range<u64>, String> {
    let bad = || format!("--seeds {text}: A..B or N expected");
    match text.split_once("..") {
        Some((a, b)) => {
            let a: u64 = a.parse().map_err(|_| bad())?;
            let b: u64 = b.parse().map_err(|_| bad())?;
            if b < a { Err(bad()) } else { Ok(a..b) }
        }
        None => Ok(0..text.parse().map_err(|_| bad())?),
    }
}

pub fn command(args: Vec<String>) -> Result<ExitCode, String> {
    let mut against = "interpreter".to_string();
    let mut range = None;
    let mut targets: Option<String> = None;
    let mut levels: Option<String> = None;
    let mut batch = None;
    let mut jobs = None;
    let mut time = None;
    let mut out = None;
    let mut reduce = true;
    let mut budget = None;
    let mut import = true;
    let mut file = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| it.next().ok_or_else(|| format!("{flag} needs a value\n{USAGE}"));
        let number = |flag: &str, v: String| v.parse::<u64>().map_err(|_| format!("{flag} {v}: a number expected"));
        match a.as_str() {
            "--against" => against = value("--against")?,
            "--seeds" => range = Some(seeds(&value("--seeds")?)?),
            "--target" | "--targets" => targets = Some(value("--target")?),
            "--levels" => levels = Some(value("--levels")?),
            "--batch" => batch = Some(number("--batch", value("--batch")?)?.max(1) as usize),
            "--jobs" | "-j" => jobs = Some(number("--jobs", value("--jobs")?)?.max(1) as usize),
            "--time" => time = Some(Duration::from_secs(number("--time", value("--time")?)?)),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--budget" => budget = Some(number("--budget", value("--budget")?)? as usize),
            "--no-reduce" => reduce = false,
            "--no-import" => import = false,
            "--file" => file = Some(PathBuf::from(value("--file")?)),
            "--emit-c" => {
                let seed = number("--emit-c", value("--emit-c")?)?;
                print!("{}", ryvex_fuzz::cprog::generate(seed).text());
                return Ok(ExitCode::SUCCESS);
            }
            "--emit-ir" => {
                let v = value("--emit-ir")?;
                if v.contains("..") {
                    // Programs of a range in one module, a large one to build.
                    let programs: Vec<_> = seeds(&v)?.map(ryvex_fuzz::generate).collect();
                    print!("{}", ryvex_fuzz::combine(&programs.iter().collect::<Vec<_>>()));
                } else {
                    print!("{}", ryvex_fuzz::generate(number("--emit-ir", v)?));
                }
                return Ok(ExitCode::SUCCESS);
            }
            "--emit-lanes" => {
                let range = seeds(&value("--emit-lanes")?)?;
                let name = targets.as_deref().unwrap_or("x86_64");
                let m = Machine::by_name(name).ok_or_else(|| format!("--target {name}: unknown"))?;
                print!("{}", ryvex_fuzz::lanes::module(&range.collect::<Vec<_>>(), m.triple, "nounwind"));
                return Ok(ExitCode::SUCCESS);
            }
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("ryvex fuzz: unknown option {other}\n{USAGE}")),
        }
    }
    match against.as_str() {
        "llvm" | "clang" => {
            let mut opts = llvm::Options::from_env(100);
            opts.seeds = range.unwrap_or(0..100);
            opts.machines = match targets.as_deref() {
                None => vec![&MACHINES[0]],
                Some("all") => MACHINES.iter().collect(),
                Some(list) => list
                    .split(',')
                    .map(|n| Machine::by_name(n.trim()).ok_or_else(|| format!("--target {n}: not a Linux target")))
                    .collect::<Result<_, _>>()?,
            };
            if let Some(l) = levels {
                opts.levels = llvm::parse_levels(&l);
            }
            opts.batch = batch.unwrap_or(opts.batch);
            opts.jobs = jobs.unwrap_or(opts.jobs);
            opts.time = time;
            opts.reduce = reduce;
            opts.budget = budget.unwrap_or(opts.budget);
            opts.imported = import;
            opts.out = Some(out.unwrap_or_else(|| PathBuf::from("ryvex-fuzz-llvm")));
            if let Some(file) = file {
                return compare_file(&file, &opts);
            }
            let report = llvm::fuzz(&opts);
            print!("{report}");
            if report.clangs.is_empty() {
                return Err("nothing compared: no target has its tools here (clang, ld.lld, qemu-user)".into());
            }
            for f in &report.findings {
                if let Some(first) = f.files.first() {
                    let what = match f.culprit {
                        Culprit::Generator => "the generator".to_string(),
                        Culprit::Ryvex(_) => f.build.name(),
                    };
                    println!("  seed {} on {} ({what}): {}", f.seeds[0], f.machine, first.display());
                }
            }
            Ok(if report.findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        "interpreter" | "interp" => {
            for (given, flag) in [
                (file.is_some(), "--file"),
                (out.is_some(), "--out"),
                (budget.is_some(), "--budget"),
                (!import, "--no-import"),
            ] {
                if given {
                    return Err(format!("{flag} is for --against llvm"));
                }
            }
            let range = range.unwrap_or(0..100);
            let mut opts = ryvex_fuzz::Options::from_env(range.end - range.start);
            opts.seeds = range;
            if let Some(list) = targets.filter(|t| t != "all") {
                opts.targets = list
                    .split(',')
                    .map(|n| ryvex_fuzz::Target::by_name(n.trim()).ok_or_else(|| format!("--target {n}: unknown")))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .filter(|t| {
                        let ok = t.available();
                        if !ok {
                            eprintln!("ryvex fuzz: {} cannot run here (no {}): skipped", t.name, t.runner);
                        }
                        ok
                    })
                    .collect();
            }
            if let Some(l) = levels {
                opts.levels = llvm::parse_levels(&l);
            }
            opts.batch = batch.unwrap_or(opts.batch);
            opts.jobs = jobs.unwrap_or(opts.jobs);
            opts.time = time;
            opts.reduce = reduce;
            let report = ryvex_fuzz::fuzz(&opts);
            print!("{report}");
            Ok(if report.failures.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        other => Err(format!("--against {other}: interpreter or llvm")),
    }
}

/// `--file`: one C file built by clang and by RYVEX on each target.
fn compare_file(file: &std::path::Path, opts: &llvm::Options) -> Result<ExitCode, String> {
    let source = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let mut differs = false;
    for &m in &opts.machines {
        let results = llvm::compare_file(&source, m, opts).map_err(|e| format!("{}: {e}", m.name))?;
        let reference = results[0].1.clone();
        println!("{}:", m.name);
        for (b, got) in &results {
            let verdict = if *b == Build::Clang(ryvex_opt::Level::O0) {
                "(the reference)"
            } else if *got == reference {
                "same"
            } else {
                differs = true;
                "DIFFERS"
            };
            println!("  {:<40} {verdict}: {got}", b.name());
        }
    }
    Ok(if differs { ExitCode::from(1) } else { ExitCode::SUCCESS })
}
