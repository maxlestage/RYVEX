//! Differential testing of RYVEX.
//!
//! [`program::generate`] makes a random program from a seed (see [`program`] for what
//! it covers and what it avoids). [`fuzz`] runs programs with the reference
//! interpreter, then again after the optimizer at O1 and O2, and compiles
//! them with each Linux backend at each level asked, run natively or under
//! qemu-user, and to WebAssembly, run in Node.js: every run must write the
//! same bytes and end with the same
//! status as the interpreter, told the byte order and the width of the
//! pointers of the target (4 bytes on RISC-V 32 and ARMv7). A program that does not is reduced
//! ([`reduce`]) and reported with its seed.
//!
//! [`llvm`] compares RYVEX with LLVM itself: random C programs
//! ([`cprog`]) built by clang and by RYVEX (`ryvex cc`, and clang's LLVM IR
//! imported by `ryvex-llvm`) for the same target must print the same.
//! [`lanes`] does so of random functions of LLVM IR on vectors.
//!
//! Programs are checked in batches: one module calls the `main` of each, so
//! that one executable runs many programs. A batch that differs is taken
//! apart to find the programs that do.

pub mod cprog;
pub mod lanes;
pub mod llvm;
pub mod pages;
pub mod program;
pub mod reduce;
pub mod run;

pub use program::{Rng, generate};
pub use run::{TARGETS, Target};

use ryvex_ir::{BinOp, Builder, ByteOrder, DataLayout, Function, Inst, Linkage, Module, Selects, Type, interp, verify};
use ryvex_opt::Level;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// The steps the interpreter may take for one program.
pub const FUEL: u64 = 30_000_000;

/// What a run did: what it wrote on stdout, and its exit status (the low
/// byte of what `main` returned), or how it failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Behavior {
    pub stdout: Vec<u8>,
    pub status: Result<u8, String>,
}

impl Behavior {
    fn failed(why: String) -> Behavior {
        Behavior { stdout: vec![], status: Err(why) }
    }

    /// What kind of run it was: one that ended, or how it failed.
    fn class(&self) -> &str {
        match &self.status {
            Ok(_) => "ended",
            Err(e) => e.split(':').next().unwrap_or(e),
        }
    }
}

impl fmt::Display for Behavior {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.status {
            Ok(code) => write!(f, "status {code}")?,
            Err(e) => write!(f, "{e}")?,
        }
        write!(f, ", stdout {:?}", String::from_utf8_lossy(&self.stdout))
    }
}

/// Where a program is run besides the plain interpreter.
#[derive(Clone, Copy, Debug)]
pub enum Stage {
    /// The interpreter, after the optimizer for a target of this byte order
    /// and width of pointers.
    Optimizer(Level, DataLayout),
    /// An executable of a backend, after the optimizer.
    Native(&'static Target, Level),
}

impl Stage {
    pub fn order(&self) -> ByteOrder {
        self.layout().order
    }

    pub fn level(&self) -> Level {
        match self {
            Stage::Optimizer(level, _) | Stage::Native(_, level) => *level,
        }
    }

    /// The memory the interpreter is told of, for what the stage must do.
    pub fn layout(&self) -> DataLayout {
        match self {
            Stage::Optimizer(_, layout) => *layout,
            Stage::Native(t, _) => t.layout,
        }
    }

    pub fn name(&self) -> String {
        match self {
            Stage::Optimizer(level, layout) => {
                let order = if layout.order == ByteOrder::Big { " big-endian" } else { "" };
                let width = if layout.pointer_bytes == 4 { " 32-bit pointers" } else { "" };
                let selects = if layout.selects == Selects::Branches { "" } else { " selects" };
                format!("interpreter {level:?}{order}{width}{selects}")
            }
            Stage::Native(t, level) => format!("{} {level:?}", t.name),
        }
    }
}

/// Runs `f`, a panic turned into an error.
fn catching<T>(what: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|e| {
        let msg = e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        format!("{what}: panic: {msg}")
    })
}

/// What the interpreter makes of `main`, memory in the byte order (or the
/// data layout) given; an error when it cannot run the program to its end,
/// or when it reads a page `protect` took away ([`pages`]).
pub fn interpret(m: &Module, layout: impl Into<DataLayout>, fuel: u64) -> Result<Behavior, String> {
    let out = interp::run_in(layout, &pages::interpreted(m), "main", &[], fuel).map_err(|e| e.message)?;
    Ok(Behavior { stdout: out.stdout, status: Ok(out.code as u8) })
}

/// A copy of `m` optimized at `level` for a byte order (or a data layout),
/// checked by the verifier; `protect` ([`pages`]) is then a function it
/// knows nothing of.
pub fn optimized(m: &Module, level: Level, layout: impl Into<DataLayout>) -> Result<Module, String> {
    let mut o = pages::opened(m).into_owned();
    let layout = layout.into();
    catching("optimizer", || ryvex_opt::optimize_for(&mut o, level, layout))?;
    verify::module(&o).map_err(|e| format!("optimizer: broken module: {e}"))?;
    Ok(o)
}

/// Runs `m` as `stage` says.
pub fn run_stage(m: &Module, stage: Stage, fuel: u64, limit: Duration) -> Behavior {
    run_optimized(&optimized(m, stage.level(), stage.layout()), stage, fuel, limit)
}

/// [`run_stage`] on what the optimizer made of the program for the level and
/// the layout of the stage.
fn run_optimized(o: &Result<Module, String>, stage: Stage, fuel: u64, limit: Duration) -> Behavior {
    let o = match o {
        Ok(o) => o,
        Err(e) => return Behavior::failed(e.clone()),
    };
    match stage {
        Stage::Optimizer(_, layout) => interpret(o, layout, fuel)
            .unwrap_or_else(|e| Behavior::failed(format!("interpreter: on the optimized program: {e}"))),
        Stage::Native(t, _) => {
            let exe = match catching("compile", || t.compile(o)) {
                Ok(Ok(exe)) => exe,
                Ok(Err(e)) => return Behavior::failed(format!("compile: {e}")),
                Err(e) => return Behavior::failed(e),
            };
            let (stdout, status) = t.run(&exe, limit);
            let status = status.map_err(|e| format!("run: {e}"));
            Behavior { stdout, status }
        }
    }
}

/// A copy of a module whose symbols all start with `prefix`.
fn rename(m: &Module, prefix: &str) -> Module {
    let mut m = m.clone();
    let defined: Vec<String> =
        m.functions.iter().map(|f| f.name.clone()).chain(m.data.iter().map(|d| d.name.clone())).collect();
    let new = |s: &mut String| {
        if defined.contains(s) && s != pages::PROTECT {
            *s = format!("{prefix}{s}");
        }
    };
    for f in &mut m.functions {
        new(&mut f.name);
        f.linkage = Linkage::Local;
        for d in &mut f.insts {
            if let Inst::Call(s, ..) | Inst::Addr(s) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) = &mut d.inst {
                new(s);
            }
        }
    }
    for d in &mut m.data {
        new(&mut d.name);
        for r in &mut d.relocs {
            new(&mut r.symbol);
        }
    }
    m
}

/// One module running programs in turn: its `main` calls the `main` of
/// each, and returns what they returned, combined.
pub fn combine(programs: &[&Module]) -> Module {
    let mut all = Module::default();
    let mut main = Function::new("main", vec![], Some(Type::I64));
    let mut b = Builder::new(&mut main);
    let mut acc = b.iconst(Type::I64, 0);
    for (i, p) in programs.iter().enumerate() {
        let prefix = format!("p{i}_");
        let r = b.call(format!("{prefix}main"), vec![], Some(Type::I64));
        acc = b.bin(BinOp::Xor, acc, r);
        let mut renamed = rename(p, &prefix);
        // One `protect` for all the programs.
        if all.defines(pages::PROTECT) {
            renamed.functions.retain(|f| f.name != pages::PROTECT);
        }
        all.functions.extend(renamed.functions);
        all.data.extend(renamed.data);
    }
    b.ret(Some(acc));
    all.functions.insert(0, main);
    all
}

/// A program that does not behave as the interpreter says.
#[derive(Clone, Debug)]
pub struct Failure {
    /// The seed of the program; several when only the batch fails.
    pub seeds: Vec<u64>,
    /// Every stage that differs.
    pub stages: Vec<String>,
    /// The stage the module was reduced for, and what it gives there.
    pub stage: String,
    pub expected: Behavior,
    pub actual: Behavior,
    /// The module, reduced when it could be.
    pub module: Module,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let seeds: Vec<String> = self.seeds.iter().map(|s| s.to_string()).collect();
        writeln!(f, "seed {}: differs on {}", seeds.join(", "), self.stages.join(", "))?;
        writeln!(f, "  {}:", self.stage)?;
        writeln!(f, "    interpreter: {}", self.expected)?;
        writeln!(f, "    here:        {}", self.actual)?;
        writeln!(f, "{}", self.module)
    }
}

/// What to check.
#[derive(Clone, Debug)]
pub struct Options {
    pub seeds: std::ops::Range<u64>,
    /// Programs per batch.
    pub batch: usize,
    /// The levels of the optimizer the executables are compiled at.
    pub levels: Vec<Level>,
    pub targets: Vec<&'static Target>,
    /// Whether failing programs are reduced.
    pub reduce: bool,
    /// Threads.
    pub jobs: usize,
    /// How long an executable may run.
    pub limit: Duration,
    /// No batch starts after this time.
    pub time: Option<Duration>,
}

impl Options {
    /// The options for `count` seeds from 0, changed by the environment:
    /// `RYVEX_FUZZ_SEEDS` (the number of seeds), `RYVEX_FUZZ_START` (the
    /// first), `RYVEX_FUZZ_TARGETS` (names separated by commas, or `none`),
    /// `RYVEX_FUZZ_LEVELS` (such as `0,2`), `RYVEX_FUZZ_JOBS`,
    /// `RYVEX_FUZZ_BATCH`, `RYVEX_FUZZ_REDUCE=0`. Targets whose executables
    /// cannot run here are left out, with a message.
    pub fn from_env(count: u64) -> Options {
        let var = |name: &str| std::env::var(name).ok().filter(|s| !s.is_empty());
        let num = |name: &str| var(name).and_then(|s| s.parse::<u64>().ok());
        let start = num("RYVEX_FUZZ_START").unwrap_or(0);
        let count = num("RYVEX_FUZZ_SEEDS").unwrap_or(count);
        let wanted: Vec<&'static Target> = match var("RYVEX_FUZZ_TARGETS") {
            Some(list) => list.split(',').filter_map(|n| Target::by_name(n.trim())).collect(),
            None => TARGETS.iter().collect(),
        };
        let targets = wanted
            .into_iter()
            .filter(|t| {
                let ok = t.available();
                if !ok {
                    eprintln!("ryvex-fuzz: {} cannot run here (no {}): skipped", t.name, t.runner);
                }
                ok
            })
            .collect();
        let levels = match var("RYVEX_FUZZ_LEVELS") {
            Some(list) => list
                .split(',')
                .filter_map(|l| match l.trim().trim_start_matches(['O', 'o']) {
                    "0" => Some(Level::O0),
                    "1" => Some(Level::O1),
                    "2" => Some(Level::O2),
                    _ => None,
                })
                .collect(),
            None => vec![Level::O0, Level::O1, Level::O2],
        };
        let jobs = std::thread::available_parallelism().map_or(2, |n| n.get());
        Options {
            seeds: start..start + count,
            batch: num("RYVEX_FUZZ_BATCH").unwrap_or(25).max(1) as usize,
            levels,
            targets,
            reduce: var("RYVEX_FUZZ_REDUCE").is_none_or(|v| v != "0"),
            jobs: num("RYVEX_FUZZ_JOBS").map_or(jobs, |j| j.max(1) as usize),
            limit: Duration::from_secs(60),
            time: None,
        }
    }

    /// The stages to check, the cheapest first.
    pub fn stages(&self) -> Vec<Stage> {
        let mut stages = vec![];
        // The layouts of 64-bit pointers in both orders, and those of the
        // targets.
        let mut layouts = vec![DataLayout::LP64, DataLayout::LP64_BIG];
        for t in &self.targets {
            if !layouts.contains(&t.layout) {
                layouts.push(t.layout);
            }
        }
        for layout in layouts {
            for level in [Level::O1, Level::O2] {
                stages.push(Stage::Optimizer(level, layout));
            }
        }
        for &level in &self.levels {
            for &t in &self.targets {
                stages.push(Stage::Native(t, level));
            }
        }
        stages
    }
}

/// What a run of [`fuzz`] found.
#[derive(Debug, Default)]
pub struct Report {
    /// Programs checked.
    pub programs: u64,
    /// Seeds whose program the interpreter could not finish.
    pub skipped: Vec<u64>,
    /// The programs checked, by stage.
    pub runs: BTreeMap<String, u64>,
    pub failures: Vec<Failure>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "{} programs, {} skipped, {} failing", self.programs, self.skipped.len(), self.failures.len())?;
        for (stage, n) in &self.runs {
            writeln!(f, "  {stage}: {n}")?;
        }
        Ok(())
    }
}

/// A stage a program differs on: what the interpreter did, what it did.
type Found = (Stage, Behavior, Behavior);

/// Maps `items` on `jobs` threads, keeping the order.
fn par_map<T: Sync, R: Send>(items: &[T], jobs: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<R>>> = items.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..jobs.min(items.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(&items[i]);
                    *results[i].lock().unwrap() = Some(r);
                }
            });
        }
    });
    results.into_iter().map(|r| r.into_inner().unwrap().expect("computed")).collect()
}

/// Reduces a program that differs on `stage`: smaller programs that the
/// interpreter runs to the end and that still differ there in the same way.
pub fn reduce_for(m: &Module, stage: Stage, limit: Duration) -> Module {
    let layout = stage.layout();
    if interpret(m, layout, FUEL).is_err() {
        return m.clone();
    }
    let original = run_stage(m, stage, FUEL, limit).class().to_string();
    let budget = if matches!(stage, Stage::Optimizer(..)) { 20_000 } else { 3_000 };
    let fails = |cand: &Module| {
        let Ok(want) = interpret(cand, layout, FUEL) else { return false };
        let got = run_stage(cand, stage, FUEL, limit);
        got != want && got.class() == original
    };
    reduce::reduce(m, fails, budget)
}

/// Checks the programs of `opts.seeds`, those the time leaves room for.
pub fn fuzz(opts: &Options) -> Report {
    let mut report = Report::default();
    let stages = opts.stages();
    // The layouts the stages run in, each program interpreted in each.
    let mut layouts: Vec<DataLayout> = vec![];
    for stage in &stages {
        if !layouts.contains(&stage.layout()) {
            layouts.push(stage.layout());
        }
    }
    let mut works: Vec<(Level, DataLayout)> = vec![];
    for stage in &stages {
        if !works.contains(&(stage.level(), stage.layout())) {
            works.push((stage.level(), stage.layout()));
        }
    }
    let layout_index = |layout: DataLayout| layouts.iter().position(|&l| l == layout).expect("a layout of a stage");
    let seeds: Vec<u64> = opts.seeds.clone().collect();
    let started = std::time::Instant::now();
    for chunk in seeds.chunks(opts.batch) {
        if opts.time.is_some_and(|t| started.elapsed() > t) {
            break;
        }
        let mut batch: Vec<(u64, Module)> = vec![];
        for &seed in chunk {
            let m = generate(seed);
            if let Err(e) = verify::module(&m) {
                report.failures.push(Failure {
                    seeds: vec![seed],
                    stages: vec!["generator".into()],
                    stage: format!("verifier: {e}"),
                    expected: Behavior::failed(String::new()),
                    actual: Behavior::failed(String::new()),
                    module: m,
                });
                continue;
            }
            batch.push((seed, m));
        }
        // The programs the interpreter finishes, with what they do in each
        // layout.
        let wants = par_map(&batch, opts.jobs, |(_, m)| {
            layouts.iter().map(|&layout| interpret(m, layout, FUEL)).collect::<Result<Vec<_>, _>>()
        });
        let mut kept = vec![];
        for ((seed, m), want) in batch.into_iter().zip(wants) {
            match want {
                Ok(wants) => kept.push((seed, m, wants)),
                Err(e) => {
                    if !e.contains("out of fuel") && !e.contains("nested calls") {
                        report.failures.push(Failure {
                            seeds: vec![seed],
                            stages: vec!["generator".into()],
                            stage: format!("interpreter: {e}"),
                            expected: Behavior::failed(String::new()),
                            actual: Behavior::failed(e),
                            module: m,
                        });
                    } else {
                        report.skipped.push(seed);
                    }
                }
            }
        }
        if kept.is_empty() {
            continue;
        }
        report.programs += kept.len() as u64;
        let combined = combine(&kept.iter().map(|p| &p.1).collect::<Vec<_>>());
        let fuel = FUEL * kept.len() as u64;
        let combined_wants: Vec<_> = layouts.iter().map(|&layout| interpret(&combined, layout, fuel)).collect();
        // What the optimizer makes of the batch, once for all the stages of
        // a level and a layout.
        let optimizations = par_map(&works, opts.jobs, |&(level, layout)| optimized(&combined, level, layout));
        // Each stage on the whole batch, then on each program of a batch
        // that differs.
        let found: Vec<Vec<(u64, Behavior, Behavior)>> = par_map(&stages, opts.jobs, |&stage| {
            let at = layout_index(stage.layout());
            let want = &combined_wants[at];
            let work = works.iter().position(|w| *w == (stage.level(), stage.layout())).expect("the work of a stage");
            let got = run_optimized(&optimizations[work], stage, fuel, opts.limit);
            if want.as_ref().is_ok_and(|w| *w == got) {
                return vec![];
            }
            let mut bad = vec![];
            for (seed, m, wants) in &kept {
                let want = &wants[at];
                let got = run_stage(m, stage, FUEL, opts.limit);
                if got != *want {
                    bad.push((*seed, want.clone(), got));
                }
            }
            if bad.is_empty() {
                bad.push((u64::MAX, want.clone().unwrap_or_else(Behavior::failed), got));
            }
            bad
        });
        for stage in &stages {
            *report.runs.entry(stage.name()).or_default() += kept.len() as u64;
        }
        // By seed: every stage it fails, the first for its reduction.
        let mut by_seed: BTreeMap<u64, Vec<Found>> = BTreeMap::new();
        for (&stage, bad) in stages.iter().zip(found) {
            for (seed, want, got) in bad {
                by_seed.entry(seed).or_default().push((stage, want, got));
            }
        }
        let cases: Vec<(u64, Vec<Found>)> = by_seed.into_iter().collect();
        let failures = par_map(&cases, opts.jobs, |(seed, list)| {
            let (stage, want, got) = list[0].clone();
            let stages = list.iter().map(|x| x.0.name()).collect();
            if *seed == u64::MAX {
                return Failure {
                    seeds: kept.iter().map(|p| p.0).collect(),
                    stages,
                    stage: stage.name(),
                    expected: want,
                    actual: got,
                    module: combined.clone(),
                };
            }
            let m = &kept.iter().find(|p| p.0 == *seed).expect("a program of the batch").1;
            let limit = opts.limit.min(Duration::from_secs(10));
            let module = if opts.reduce { reduce_for(m, stage, limit) } else { m.clone() };
            let expected = interpret(&module, stage.layout(), FUEL).unwrap_or(want);
            let actual = run_stage(&module, stage, FUEL, limit);
            Failure { seeds: vec![*seed], stages, stage: stage.name(), expected, actual, module }
        });
        for f in &failures {
            // At once, for long runs.
            eprintln!("{f}");
        }
        report.failures.extend(failures);
    }
    report
}
