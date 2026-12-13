//! `ryvex ir tune`: RYVEX Auto-Tuning. Pipelines of passes are tried on the
//! program itself, and the fastest (or, with `--size`, the smallest) is
//! written to a file that `ryvex ir build --passes` and `ryvex ir opt
//! --passes` read.
//!
//! The search starts from `-O1` and `-O2` written out as pipelines
//! ([`ryvex_opt::Pipeline::level`]), then mutates the best ones found so far:
//! a pass dropped, inserted, moved, repeated or replaced, more or fewer
//! rounds. It is deterministic for a seed: the same seed tries the same
//! pipelines in the same order.
//!
//! Each pipeline optimizes the module, which is compiled to an executable
//! for the target and run: natively when the target is this machine, under
//! qemu-user for another Linux target. Its output (stdout, stderr) and its
//! status must be those of the reference interpreter on the module as
//! written; a pipeline that changes them is rejected, and since that is a
//! bug of the optimizer or of a backend, the pipeline is reduced to the
//! fewest passes that still show it, the program too when it can be, and
//! both are written next to the output as a reproduction. The others are
//! timed by `ryvex ir bench`'s measure: `--runs` runs, their median, and
//! their noise (the median of the distances to the median, in percent).
//! Two pipelines that give the same module share one executable and one
//! measure.
//!
//! At the end the winner and `-O2` are timed again, their runs interleaved,
//! and the winner is kept only when it beats `-O2` by more than the noise:
//! otherwise `-O2` is written. Under an emulator the times are those of the
//! emulated code, indicative of the target only.

use ryvex_codegen::{Arch, Os, Target};
use ryvex_ir::Module;
use ryvex_opt::{Level, Pipeline, pipeline};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

pub const HELP: &str = "\
ryvex ir tune FILE [OPTIONS]: search the pipeline of passes that makes FILE fastest

Pipelines of passes are tried on the program itself: -O1 and -O2 first, then
mutations of the best ones (a pass dropped, inserted, moved, repeated or
replaced, more or fewer rounds), in an order fixed by the seed. Each one is
compiled for the target and run: its output and its status must be those of
the interpreter, or it is rejected and a reduced reproduction is written (a
bug of RYVEX). The others are timed; the winner is timed again against -O2
and kept only if it is faster by more than the noise. The program's @main
takes no arguments; it must end in the interpreter.

  --target TARGET  a Linux architecture (this machine by default); another one
                   than this machine's runs under qemu-user (qemu-ARCH), where
                   the times are those of the emulator: relative, indicative
  --budget N       pipelines to try, -O1 and -O2 included (20 by default)
  --time S         or: try pipelines for S seconds
  --runs R         timed runs of each executable (5 by default), median
  --seed N         the seed of the search (1 by default)
  --size           keep the smallest code instead (then the fastest)
  -o OUT           where to write the pipeline (default: FILE's name, .passes)

ryvex ir build FILE --passes OUT and ryvex ir opt FILE --passes OUT use it.
";

/// The steps the interpreter may take: those of `ryvex ir run`.
const FUEL: u64 = 10_000_000_000;

/// A small deterministic generator: xorshift64*.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n`.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Changes a pipeline once, at random: a pass dropped, inserted, moved,
/// repeated or replaced by another, or the rounds of either kind changed.
/// Gives the new pipeline and what changed, in a few characters.
pub(crate) fn mutate_once(p: &Pipeline, rng: &mut Rng) -> (Pipeline, String) {
    let names = pipeline::pass_names();
    let mut q = p.clone();
    let len = q.passes.len();
    let kind = if len == 0 { 1 } else { rng.below(7) };
    let what = match kind {
        0 if len > 1 => {
            let at = rng.below(len);
            format!("-{}@{at}", q.passes.remove(at))
        }
        1 => {
            let at = rng.below(len + 1);
            let name = names[rng.below(names.len())];
            q.passes.insert(at, name);
            format!("+{name}@{at}")
        }
        2 if len > 1 => {
            let from = rng.below(len);
            let to = (from + 1 + rng.below(len - 1)) % len;
            let name = q.passes.remove(from);
            q.passes.insert(to, name);
            format!("{name}@{from}>{to}")
        }
        3 => {
            let at = rng.below(len);
            let name = q.passes[at];
            q.passes.insert(at, name);
            format!("{name}@{at}x2")
        }
        4 => {
            let at = rng.below(len);
            let name = names[rng.below(names.len())];
            let old = std::mem::replace(&mut q.passes[at], name);
            format!("{old}@{at}={name}")
        }
        5 => {
            q.rounds = other_rounds(q.rounds, rng);
            format!("rounds {}", q.rounds)
        }
        _ => {
            q.module_rounds = other_rounds(q.module_rounds, rng);
            format!("module-rounds {}", q.module_rounds)
        }
    };
    (q, what)
}

/// A number of rounds near `n` and not `n`, from 1 to 8.
fn other_rounds(n: usize, rng: &mut Rng) -> usize {
    let choices: Vec<usize> = (1..=8).filter(|&k| k != n && k.abs_diff(n) <= 2).collect();
    choices[rng.below(choices.len())]
}

/// One to three changes of a pipeline, and what they were.
pub(crate) fn mutate(p: &Pipeline, rng: &mut Rng) -> (Pipeline, String) {
    let mut q = p.clone();
    let mut said = vec![];
    for _ in 0..1 + rng.below(3) {
        let (next, what) = mutate_once(&q, rng);
        q = next;
        said.push(what);
    }
    (q, said.join(" "))
}

/// What a run of the program did: its output and its status, or how it
/// ended otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Behaviour {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: Result<u8, String>,
}

impl std::fmt::Display for Behaviour {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self.status {
            Ok(code) => write!(f, "status {code}")?,
            Err(e) => write!(f, "{e}")?,
        }
        let show = |b: &[u8]| {
            let text = String::from_utf8_lossy(&b[..b.len().min(60)]).into_owned();
            if b.len() > 60 { format!("{text:?}... ({} bytes)", b.len()) } else { format!("{text:?}") }
        };
        write!(f, ", stdout {}, stderr {}", show(&self.stdout), show(&self.stderr))
    }
}

/// How the executables of the target run here: `None` natively, or the
/// qemu-user emulator.
fn runner(target: Target) -> Result<Option<String>, String> {
    if target.os != Os::Linux || target.arch == Arch::Wasm32 {
        return Err(format!(
            "ryvex ir tune runs Linux executables (natively or under qemu-user), not those of {}",
            target.name()
        ));
    }
    if Arch::host() == Some(target.arch) && Os::host() == Some(Os::Linux) {
        return Ok(None);
    }
    let qemu = match target.arch {
        Arch::I686 => "qemu-i386".to_string(),
        arch => format!("qemu-{}", arch.name()),
    };
    match Command::new(&qemu).arg("-version").stdin(Stdio::null()).output() {
        Ok(o) if o.status.success() => Ok(Some(qemu)),
        _ => Err(format!("{} executables do not run here: {qemu} (qemu-user) is not installed", target.arch.name())),
    }
}

/// The command that runs an executable.
fn command(runner: &Option<String>, exe: &Path) -> Command {
    match runner {
        Some(qemu) => {
            let mut c = Command::new(qemu);
            c.arg(exe);
            c
        }
        None => Command::new(exe),
    }
}

/// Runs an executable once, killed after `limit`, to see what it does.
fn behaviour(runner: &Option<String>, exe: &Path, limit: Duration) -> Behaviour {
    let mut cmd = command(runner, exe);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Behaviour { stdout: vec![], stderr: vec![], status: Err(format!("cannot run: {e}")) },
    };
    let read = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = vec![];
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = read(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = read(child.stderr.take().map(|p| Box::new(p) as _));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().map(|c| c as u8).ok_or(format!("ended by {s}")),
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("still running after {} s: stopped", limit.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(e) => break Err(e.to_string()),
        }
    };
    Behaviour { stdout: stdout.join().unwrap_or_default(), stderr: stderr.join().unwrap_or_default(), status }
}

/// The median of the distances to the median, in percent of the median.
fn noise(times: &[f64]) -> f64 {
    let m = crate::ir::median(times.to_vec());
    if m <= 0.0 {
        return 0.0;
    }
    100.0 * crate::ir::median(times.iter().map(|t| (t - m).abs()).collect()) / m
}

/// What became of a pipeline.
enum Outcome {
    /// It ran as the interpreter does: the size of its code and the
    /// times of its runs, and the pipeline tried earlier that gave the same
    /// module, if one did.
    Measured { size: usize, times: Vec<f64>, exe: PathBuf, same_as: Option<usize> },
    /// The backend refused the module: not a wrong program, no reproduction.
    Refused(String),
    /// It changed what the program does, or broke the optimizer.
    Wrong(String),
}

struct Candidate {
    pipeline: Pipeline,
    /// Where it comes from: a level, or a candidate and its changes.
    origin: String,
    outcome: Outcome,
}

impl Candidate {
    fn median(&self) -> Option<f64> {
        match &self.outcome {
            Outcome::Measured { times, .. } => Some(crate::ir::median(times.clone())),
            _ => None,
        }
    }

    fn size(&self) -> Option<usize> {
        match &self.outcome {
            Outcome::Measured { size, .. } => Some(*size),
            _ => None,
        }
    }
}

/// What the search needs to try a pipeline.
struct Tuner<'a> {
    module: &'a Module,
    target: Target,
    runner: Option<String>,
    reference: Behaviour,
    /// The steps the interpreter took on the module as written.
    steps: u64,
    runs: usize,
    dir: PathBuf,
    /// The text of each module measured, the candidate that measured it and
    /// what it measured.
    seen: HashMap<String, (usize, usize, Vec<f64>, PathBuf)>,
    /// How long a run may take before it is taken as stuck.
    limit: Duration,
}

/// The text of a panic.
fn panic_text(e: Box<dyn std::any::Any + Send>) -> String {
    e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default()
}

/// Optimizes a copy of `m` by a pipeline: the module, or why the optimizer
/// failed (a panic, a module the verifier refuses).
fn optimized(m: &Module, p: &Pipeline, layout: ryvex_ir::DataLayout) -> Result<Module, String> {
    let mut o = m.clone();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ryvex_opt::optimize_pipeline(&mut o, p, layout)))
        .map_err(|e| format!("the optimizer panicked: {}", panic_text(e)))?;
    ryvex_ir::verify::module(&o).map_err(|e| format!("the optimizer broke the module: {e}"))?;
    Ok(o)
}

impl Tuner<'_> {
    /// Optimizes, compiles and runs `m` by `p` once: `Ok` with the
    /// executable when it does what the interpreter does, else what went
    /// wrong (`Err(Ok)` for a refusal of the backend, `Err(Err)` for a wrong
    /// program or a broken optimizer).
    fn check(
        &self,
        m: &Module,
        reference: &Behaviour,
        p: &Pipeline,
        exe: &Path,
    ) -> Result<Module, Result<String, String>> {
        let o = optimized(m, p, self.target.arch.data_layout()).map_err(Err)?;
        let bytes = crate::targets::compile_for(&o, self.target, false).map_err(|e| Ok(format!("backend: {}", e.0)))?;
        write_executable(exe, &bytes).map_err(Ok)?;
        let got = behaviour(&self.runner, exe, self.limit);
        if &got != reference {
            return Err(Err(format!("runs as {got}; the interpreter: {reference}")));
        }
        Ok(o)
    }

    /// Tries a pipeline: the outcome, and the module it gave when there was one.
    fn try_pipeline(&mut self, index: usize, p: &Pipeline) -> Outcome {
        let layout = self.target.arch.data_layout();
        let o = match optimized(self.module, p, layout) {
            Ok(o) => o,
            Err(e) => return Outcome::Wrong(e),
        };
        let text = o.to_string();
        if let Some((k, size, times, exe)) = self.seen.get(&text) {
            return Outcome::Measured { size: *size, times: times.clone(), exe: exe.clone(), same_as: Some(*k) };
        }
        let bytes = match crate::targets::compile_for(&o, self.target, false) {
            Ok(b) => b,
            Err(e) => return Outcome::Refused(format!("backend: {}", e.0)),
        };
        let exe = self.dir.join(format!("candidate{index}"));
        if let Err(e) = write_executable(&exe, &bytes) {
            return Outcome::Refused(e);
        }
        let got = behaviour(&self.runner, &exe, self.limit);
        if got != self.reference {
            return Outcome::Wrong(format!("runs as {got}; the interpreter: {}", self.reference));
        }
        let timed = match crate::ir::time_runs(|| command(&self.runner, &exe), self.runs) {
            Ok(t) => t,
            Err(e) => return Outcome::Refused(format!("cannot run: {e}")),
        };
        if timed.stdout != self.reference.stdout || Ok(timed.code as u8) != self.reference.status {
            return Outcome::Wrong(format!(
                "a timed run gave status {} and {} bytes on stdout; the interpreter: {}",
                timed.code,
                timed.stdout.len(),
                self.reference
            ));
        }
        let size = code_size(&bytes);
        self.seen.insert(text, (index, size, timed.times.clone(), exe.clone()));
        Outcome::Measured { size, times: timed.times, exe, same_as: None }
    }

    /// A pipeline that makes `m` run wrong reduced to the fewest passes and
    /// rounds that still do, then the program when the reducer of
    /// `ryvex-fuzz` can work on it; written as `STEM.tune-bug-N.ry-ir` and
    /// `.passes` in `dir`.
    fn reproduce(&self, p: &Pipeline, why: &str, out_dir: &Path, stem: &str, n: usize) -> Result<PathBuf, String> {
        let exe = self.dir.join("reduce");
        let fails =
            |m: &Module, reference: &Behaviour, p: &Pipeline| matches!(self.check(m, reference, p, &exe), Err(Err(_)));
        let mut p = p.clone();
        if fails(self.module, &self.reference, &p) {
            // Fewer passes, then fewer rounds, while it still fails.
            let mut i = 0;
            while i < p.passes.len() {
                let mut q = p.clone();
                q.passes.remove(i);
                if fails(self.module, &self.reference, &q) { p = q } else { i += 1 }
            }
            for _ in 0..2 {
                for which in [0, 1] {
                    while (if which == 0 { p.rounds } else { p.module_rounds }) > 1 {
                        let mut q = p.clone();
                        if which == 0 {
                            q.rounds -= 1
                        } else {
                            q.module_rounds -= 1
                        }
                        if !fails(self.module, &self.reference, &q) {
                            break;
                        }
                        p = q;
                    }
                }
            }
        }
        // The program, when it has the guards of the programs of
        // ryvex-fuzz: a reduction keeps them, and so keeps it defined.
        let layout = self.target.arch.data_layout();
        let fuel = self.steps.saturating_mul(2).saturating_add(1_000_000);
        let mut m = self.module.clone();
        if ryvex_fuzz::reduce::guarded(&m) {
            m = ryvex_fuzz::reduce::reduce(
                &m,
                |c| match interpret(c, layout, fuel) {
                    Ok((reference, _)) => fails(c, &reference, &p),
                    Err(_) => false,
                },
                200,
            );
        }
        let (reference, _) = interpret(&m, layout, fuel.max(FUEL)).unwrap_or((self.reference.clone(), 0));
        let module_file = out_dir.join(format!("{stem}.tune-bug-{n}.ry-ir"));
        let passes_file = out_dir.join(format!("{stem}.tune-bug-{n}.passes"));
        let what = |prefix: &str| {
            format!(
                "{prefix} ryvex ir tune: this program and this pipeline run wrong for {}\n\
                 {prefix} when it was found: {}\n\
                 {prefix} the interpreter: {reference}\n\
                 {prefix} ryvex ir build {} --target {} --passes {}\n",
                self.target.name(),
                why.replace('\n', " "),
                module_file.display(),
                self.target.name(),
                passes_file.display()
            )
        };
        std::fs::write(&module_file, format!("{}{m}", what(";")))
            .map_err(|e| format!("cannot write {}: {e}", module_file.display()))?;
        std::fs::write(&passes_file, format!("{}{p}", what("#")))
            .map_err(|e| format!("cannot write {}: {e}", passes_file.display()))?;
        Ok(module_file)
    }
}

/// The bytes of code of an ELF executable: those of its executable
/// segments (the code, and the read-only data the linker puts with it);
/// the whole file when it is not ELF.
pub(crate) fn code_size(elf: &[u8]) -> usize {
    let read = |at: usize, n: usize| -> Option<u64> {
        let b = elf.get(at..at + n)?;
        let big = elf.get(5) == Some(&2);
        Some(if big {
            b.iter().fold(0u64, |v, &x| v << 8 | x as u64)
        } else {
            b.iter().rev().fold(0u64, |v, &x| v << 8 | x as u64)
        })
    };
    let segments = || -> Option<usize> {
        if elf.get(..4)? != b"\x7fELF" {
            return None;
        }
        let wide = *elf.get(4)? == 2;
        // e_phoff, e_phentsize, e_phnum; then p_flags and p_filesz in an entry.
        let (phoff, phentsize, phnum, flags, filesz, word) =
            if wide { (0x20, 0x36, 0x38, 4, 32, 8) } else { (0x1c, 0x2a, 0x2c, 24, 16, 4) };
        let (off, size, count) = (read(phoff, word)? as usize, read(phentsize, 2)? as usize, read(phnum, 2)?);
        let mut code = 0;
        for k in 0..count as usize {
            let e = off + k * size;
            // PT_LOAD, PF_X.
            if read(e, 4)? == 1 && read(e + flags, 4)? & 1 == 1 {
                code += read(e + filesz, word)? as usize;
            }
        }
        Some(code)
    };
    segments().filter(|&n| n > 0).unwrap_or(elf.len())
}

fn write_executable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

/// What the interpreter makes of `main`: its behaviour and the steps it took.
fn interpret(m: &Module, layout: ryvex_ir::DataLayout, fuel: u64) -> Result<(Behaviour, u64), String> {
    let out = ryvex_ir::interp::run_in(layout, m, "main", &[], fuel).map_err(|e| e.message)?;
    Ok((Behaviour { stdout: out.stdout, stderr: out.stderr, status: Ok(out.code as u8) }, out.steps))
}

/// The options of `ryvex ir tune`.
#[derive(Debug)]
struct Options {
    target: Option<Target>,
    budget: Option<usize>,
    time: Option<f64>,
    runs: usize,
    seed: u64,
    size: bool,
    out: Option<PathBuf>,
}

fn options(mut args: Vec<String>) -> Result<Options, String> {
    let mut o = Options { target: None, budget: None, time: None, runs: 5, seed: 1, size: false, out: None };
    while !args.is_empty() {
        let a = args.remove(0);
        let mut value =
            |what: &str| if args.is_empty() { Err(format!("{a} needs {what}")) } else { Ok(args.remove(0)) };
        match a.as_str() {
            "--target" => {
                let t = value("a target")?;
                o.target = Some(Target::parse(&t).ok_or(format!("unknown target {t}"))?);
            }
            "--budget" => {
                let n = value("a number")?;
                o.budget = Some(n.parse().ok().filter(|&n| n >= 1).ok_or(format!("--budget takes a number, not {n}"))?);
            }
            "--time" => {
                let s = value("seconds")?;
                o.time =
                    Some(s.parse().ok().filter(|&s: &f64| s > 0.0).ok_or(format!("--time takes seconds, not {s}"))?);
            }
            "--runs" => {
                let n = value("a number")?;
                o.runs = n.parse().ok().filter(|&n| n >= 1).ok_or(format!("--runs takes a number, not {n}"))?;
            }
            "--seed" => {
                let n = value("a number")?;
                o.seed = n.parse().map_err(|_| format!("--seed takes a number, not {n}"))?;
            }
            "--size" => o.size = true,
            "-o" => o.out = Some(PathBuf::from(value("a file")?)),
            _ => return Err(format!("unknown option {a} (ryvex ir tune --help)")),
        }
    }
    if o.budget.is_some() && o.time.is_some() {
        return Err("--budget and --time: choose one".into());
    }
    Ok(o)
}

/// `ryvex ir tune FILE`.
pub fn tune(file: &str, args: Vec<String>) -> Result<ExitCode, String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let started = Instant::now();
    let opts = options(args)?;
    let target = opts.target.unwrap_or_else(|| crate::ir::default_target(file));
    let runner = runner(target)?;
    let m = crate::ir::read_for(file, target)?;
    let main = m.function("main").ok_or("no function @main")?;
    if !main.params.is_empty() {
        return Err("ryvex ir tune runs a @main without parameters".into());
    }
    let stem = Path::new(file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("out".into());
    let out = opts.out.clone().unwrap_or_else(|| PathBuf::from(format!("{stem}.passes")));
    if std::fs::canonicalize(&out).ok() == std::fs::canonicalize(file).ok() {
        return Err(format!("{} would overwrite the input: choose another name with -o", out.display()));
    }
    let out_dir = out.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();

    let layout = target.arch.data_layout();
    let t = Instant::now();
    let (reference, steps) =
        interpret(&m, layout, FUEL).map_err(|e| format!("the interpreter, which gives the expected output: {e}"))?;
    let interp_ms = t.elapsed().as_secs_f64() * 1e3;
    let dir = ryvex_cache::Ephemeral::create(&ryvex_cache::Home::locate(), "tune", Duration::from_secs(4 * 3600))
        .map_err(|e| e.to_string())?;
    let mut tuner = Tuner {
        module: &m,
        target,
        runner: runner.clone(),
        reference,
        steps,
        runs: opts.runs,
        dir: dir.path().to_path_buf(),
        seen: HashMap::new(),
        limit: Duration::from_secs(600),
    };
    let how = match &runner {
        None => "natively".to_string(),
        Some(q) => format!("under {q}"),
    };
    let budget = match (opts.budget, opts.time) {
        (_, Some(s)) => format!("for {s} s"),
        (n, None) => format!("{} programs measured", n.unwrap_or(20)),
    };
    println!(
        "ryvex ir tune {file}: {}, run {how}; {budget}, seed {}, {} runs each, objective: {}",
        target.name(),
        opts.seed,
        opts.runs,
        if opts.size { "size" } else { "time" }
    );
    println!("  reference: the interpreter ({interp_ms:.0} ms, {steps} steps): {}", tuner.reference);
    if runner.is_some() {
        println!("  under an emulator the times are relative, indicative of {} only", target.arch.name());
    }

    let mut candidates: Vec<Candidate> = vec![];
    let mut tried: std::collections::HashSet<Pipeline> = std::collections::HashSet::new();
    let mut bugs: Vec<PathBuf> = vec![];
    let mut rng = Rng::new(opts.seed);
    let deadline = opts.time.map(|s| started + Duration::from_secs_f64(s));
    let budget = opts.budget.unwrap_or(if deadline.is_some() { usize::MAX } else { 20 });
    let o2_index = 1;
    let score = |c: &Candidate, all: &[Candidate]| -> Option<(f64, f64)> {
        let c = match c.outcome {
            Outcome::Measured { same_as: Some(k), .. } => &all[k],
            _ => c,
        };
        let (time, size) = (c.median()?, c.size()? as f64);
        Some(if opts.size { (size, time) } else { (time, size) })
    };
    let mut stalls = 0;
    // The budget counts the programs measured (or rejected); a pipeline that
    // gives a module already measured costs no run, and up to 20 of them per
    // program are tried.
    let mut spent = 0;
    while spent < budget.max(2) && candidates.len() < budget.max(2).saturating_mul(20) {
        if candidates.len() >= 2 && deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        let (pipeline, origin) = match candidates.len() {
            0 => (Pipeline::level(Level::O1), "-O1".to_string()),
            1 => (Pipeline::level(Level::O2), "-O2".to_string()),
            _ => {
                // The best so far most of the time, else one of the four best.
                let mut ranked: Vec<(usize, (f64, f64))> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| matches!(c.outcome, Outcome::Measured { same_as: None, .. }))
                    .filter_map(|(i, c)| Some((i, score(c, &candidates)?)))
                    .collect();
                ranked.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                if ranked.is_empty() {
                    break;
                }
                let pick = if rng.below(10) < 7 { 0 } else { rng.below(ranked.len().min(4)) };
                let parent = ranked[pick].0;
                let (p, what) = mutate(&candidates[parent].pipeline, &mut rng);
                if tried.contains(&p) {
                    stalls += 1;
                    if stalls > 200 {
                        break;
                    }
                    continue;
                }
                (p, format!("#{parent} {what}"))
            }
        };
        tried.insert(pipeline.clone());
        let index = candidates.len();
        let outcome = tuner.try_pipeline(index, &pipeline);
        if index == o2_index
            && let Some(t) = match &outcome {
                Outcome::Measured { times, .. } => Some(crate::ir::median(times.clone())),
                _ => None,
            }
        {
            // A pipeline 20 times slower than -O2 is taken as stuck.
            tuner.limit = Duration::from_secs_f64((t * 20.0 / 1e3).max(10.0));
        }
        if let Outcome::Wrong(why) = &outcome {
            eprintln!("     ryvex tune: #{index} ({}) is rejected: {why}", pipeline.summary());
            match tuner.reproduce(&pipeline, why, &out_dir, &stem, bugs.len() + 1) {
                Ok(path) => {
                    eprintln!("     ryvex tune: reproduction written to {}", path.display());
                    bugs.push(path);
                }
                Err(e) => eprintln!("     ryvex tune: no reproduction: {e}"),
            }
        }
        if !matches!(outcome, Outcome::Measured { same_as: Some(_), .. }) {
            spent += 1;
        }
        candidates.push(Candidate { pipeline, origin, outcome });
    }

    // The winner, timed again against -O2, the runs interleaved.
    let o2 = &candidates[o2_index];
    let Some(o2_score) = score(o2, &candidates) else {
        let why = match &o2.outcome {
            Outcome::Wrong(w) | Outcome::Refused(w) => w.clone(),
            Outcome::Measured { .. } => String::new(),
        };
        return Err(format!("{file} at -O2 cannot be measured: {why}"));
    };
    let mut best = o2_index;
    for (i, c) in candidates.iter().enumerate() {
        if let Some(s) = score(c, &candidates)
            && s < score(&candidates[best], &candidates).unwrap_or(o2_score)
        {
            best = i;
        }
    }
    // The candidate that measured the module of the winner.
    let measured = |i: usize| match candidates[i].outcome {
        Outcome::Measured { same_as: Some(k), .. } => k,
        _ => i,
    };
    let exe_of = |i: usize| match &candidates[measured(i)].outcome {
        Outcome::Measured { exe, .. } => exe.clone(),
        _ => PathBuf::new(),
    };
    let o2_time = candidates[o2_index].median().unwrap_or(0.0);
    let vs = |t: f64| if o2_time > 0.0 { 100.0 * (t - o2_time) / o2_time } else { 0.0 };

    let best_found = best;
    let mut confirm = None;
    if measured(best) != measured(o2_index) {
        let (a, b) = (exe_of(o2_index), exe_of(best));
        let (mut ta, mut tb) = (vec![], vec![]);
        for _ in 0..(2 * opts.runs).max(6) {
            ta.extend(crate::ir::time_runs(|| command(&runner, &a), 1)?.times);
            tb.extend(crate::ir::time_runs(|| command(&runner, &b), 1)?.times);
        }
        let (ma, mb) = (crate::ir::median(ta.clone()), crate::ir::median(tb.clone()));
        let gain = 100.0 * (ma - mb) / ma;
        let noisy = noise(&ta).max(noise(&tb)).max(1.0);
        let keep = if opts.size {
            candidates[best].size() < candidates[o2_index].size() || gain > noisy
        } else {
            gain > noisy
        };
        confirm = Some((ma, mb, gain, noisy, keep));
        if !keep {
            best = o2_index;
        }
    }

    // The table, best first.
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by(|&a, &b| {
        let key = |i: usize| score(&candidates[i], &candidates).unwrap_or((f64::INFINITY, f64::INFINITY));
        key(a).partial_cmp(&key(b)).unwrap_or(std::cmp::Ordering::Equal).then(a.cmp(&b))
    });
    println!();
    println!(
        "  {:>3}  {:<26} {:>9} {:>11} {:>7} {:>8}  pipeline (rounds x module-rounds: passes)",
        "#", "from", "code", "median ms", "noise", "vs -O2"
    );
    // One row for each program measured, and -O2 and the winner whatever
    // they are; with how many other pipelines gave the same module.
    let mut others = vec![0usize; candidates.len()];
    for c in &candidates {
        if let Outcome::Measured { same_as: Some(k), .. } = c.outcome {
            others[k] += 1;
        }
    }
    order.retain(|&i| {
        i == o2_index || i == best || !matches!(candidates[i].outcome, Outcome::Measured { same_as: Some(_), .. })
    });
    let shown = 16;
    for &i in order.iter().take(shown) {
        let c = &candidates[i];
        let mark = if i == best { "*" } else { " " };
        let origin: String = if c.origin.chars().count() > 26 {
            c.origin.chars().take(25).chain(std::iter::once('…')).collect()
        } else {
            c.origin.clone()
        };
        match &c.outcome {
            Outcome::Measured { same_as, .. } => {
                let k = same_as.unwrap_or(i);
                let m = &candidates[k];
                let t = m.median().unwrap_or(0.0);
                let n = match &m.outcome {
                    Outcome::Measured { times, .. } => noise(times),
                    _ => 0.0,
                };
                let size = m.size().unwrap_or(0);
                let same = match same_as {
                    Some(k) => format!(" (the code of #{k})"),
                    None if others[i] > 0 => format!(" (and {} other pipelines, same code)", others[i]),
                    None => String::new(),
                };
                println!(
                    "{mark} {i:>3}  {origin:<26} {size:>9} {t:>11.3} {:>6.1}% {:>+7.1}%  {}{same}",
                    n,
                    vs(t),
                    c.pipeline.summary()
                );
            }
            Outcome::Refused(why) => {
                println!(
                    "  {i:>3}  {origin:<26} {:>9} {:>11} {:>7} {:>8}  {}: {why}",
                    "-",
                    "refused",
                    "",
                    "",
                    c.pipeline.summary()
                )
            }
            Outcome::Wrong(_) => {
                println!(
                    "  {i:>3}  {origin:<26} {:>9} {:>11} {:>7} {:>8}  {}",
                    "-",
                    "WRONG",
                    "",
                    "",
                    c.pipeline.summary()
                )
            }
        }
    }
    if order.len() > shown {
        println!("  ... and {} more programs", order.len() - shown);
    }
    println!();
    if let Some((ma, mb, gain, noisy, keep)) = confirm {
        println!(
            "  #{} and -O2 timed again, runs interleaved: -O2 {ma:.3} ms, #{} {mb:.3} ms ({:+.1}% vs -O2), noise {noisy:.1}%{}",
            measured(best_found),
            measured(best_found),
            -gain,
            if keep {
                ""
            } else if opts.size {
                ": neither smaller nor faster beyond the noise, -O2 is kept"
            } else {
                ": not beyond the noise, -O2 is kept"
            }
        );
    } else {
        println!("  no pipeline tried gave better code than -O2: -O2 is kept");
    }
    if !bugs.is_empty() {
        println!("  {} pipeline(s) changed what the program does: a bug of RYVEX, reproduced in", bugs.len());
        for b in &bugs {
            println!("    {}", b.display());
        }
    }
    let winner = &candidates[best];
    let programs =
        candidates.iter().filter(|c| !matches!(c.outcome, Outcome::Measured { same_as: Some(_), .. })).count();
    let kept = if best == o2_index { "-O2 kept".to_string() } else { format!("#{best} ({})", winner.origin) };
    let header = format!(
        "# ryvex ir tune {file}: {}, run {how}, seed {}, objective {}\n\
         # pipelines tried: {}, distinct programs among them: {programs}\n\
         # {kept}: median {:.3} ms, {} bytes of code; -O2: {:.3} ms, {} bytes of code\n",
        target.name(),
        opts.seed,
        if opts.size { "size" } else { "time" },
        candidates.len(),
        candidates[measured(best)].median().unwrap_or(0.0),
        candidates[measured(best)].size().unwrap_or(0),
        o2_time,
        candidates[o2_index].size().unwrap_or(0),
    );
    std::fs::write(&out, format!("{header}{}", winner.pipeline))
        .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    drop(dir);
    println!(
        "  wrote {} ({}); build with: ryvex ir build {file}{} --passes {}",
        out.display(),
        winner.pipeline.summary(),
        if opts.target.is_some() { format!(" --target {}", target.name()) } else { String::new() },
        out.display()
    );
    Ok(if bugs.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(3) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(p: &Pipeline) -> bool {
        (1..=pipeline::MAX_ROUNDS).contains(&p.rounds)
            && (1..=pipeline::MAX_ROUNDS).contains(&p.module_rounds)
            && p.passes.iter().all(|n| pipeline::known(n).is_some())
            && Pipeline::parse(&p.to_string()).as_ref() == Ok(p)
    }

    #[test]
    fn mutations_are_valid_and_deterministic() {
        let start = Pipeline::level(Level::O2);
        let walk = |seed: u64| {
            let mut rng = Rng::new(seed);
            let mut p = start.clone();
            let mut seen = vec![];
            for _ in 0..300 {
                let (q, what) = mutate(&p, &mut rng);
                assert!(valid(&q), "{what}: {q}");
                assert!(!what.is_empty());
                seen.push(q.summary());
                p = q;
            }
            seen
        };
        assert_eq!(walk(5), walk(5));
        assert_ne!(walk(5), walk(6));
    }

    #[test]
    fn each_kind_of_change_does_what_it_says() {
        let p = Pipeline::new(&["fold", "dce", "gvn"]).unwrap();
        let mut kinds = std::collections::BTreeSet::new();
        let mut rng = Rng::new(1);
        for _ in 0..400 {
            let (q, what) = mutate_once(&p, &mut rng);
            let kind = if what.starts_with('-') {
                assert_eq!(q.passes.len(), 2, "{what}");
                "drop"
            } else if what.starts_with('+') {
                assert_eq!(q.passes.len(), 4, "{what}");
                "insert"
            } else if what.contains('>') {
                let mut a = q.passes.clone();
                let mut b = p.passes.clone();
                a.sort();
                b.sort();
                assert_eq!(a, b, "{what}: a move keeps the passes");
                assert_ne!(q.passes, p.passes, "{what}");
                "move"
            } else if what.ends_with("x2") {
                assert_eq!(q.passes.len(), 4, "{what}");
                "repeat"
            } else if what.contains('=') {
                assert_eq!(q.passes.len(), 3, "{what}");
                "replace"
            } else if what.starts_with("rounds") {
                assert_ne!(q.rounds, p.rounds);
                assert_eq!(q.passes, p.passes);
                "rounds"
            } else {
                assert!(what.starts_with("module-rounds"), "{what}");
                assert_ne!(q.module_rounds, p.module_rounds);
                "module-rounds"
            };
            kinds.insert(kind);
        }
        assert_eq!(kinds.len(), 7, "{kinds:?}");
    }

    #[test]
    fn an_empty_pipeline_grows() {
        let empty = Pipeline::new::<&str>(&[]).unwrap();
        let mut rng = Rng::new(3);
        let (q, what) = mutate_once(&empty, &mut rng);
        assert_eq!(q.passes.len(), 1, "{what}");
    }

    #[test]
    fn options_are_checked() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let o = options(args("--budget 7 --runs 3 --seed 9 --size -o x.passes --target aarch64")).unwrap();
        assert_eq!((o.budget, o.runs, o.seed, o.size), (Some(7), 3, 9, true));
        assert_eq!(o.target.map(|t| t.arch), Some(Arch::Aarch64));
        assert!(options(args("--budget 3 --time 2")).unwrap_err().contains("choose one"));
        assert!(options(args("--budget 0")).is_err());
        assert!(options(args("--runs")).unwrap_err().contains("needs"));
        assert!(options(args("--frobnicate")).is_err());
        assert_eq!(options(args("--time 1.5")).unwrap().time, Some(1.5));
    }

    const SMALL: &str = "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 40\n  v1:i64 = iconst 2\n  \
                         v2:i64 = add v0, v1\n  ret v2\n}\n";

    #[test]
    fn code_size_counts_the_executable_segments() {
        let m = ryvex_ir::parse::module(SMALL).unwrap();
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::S390x, Arch::I686, Arch::Riscv32, Arch::Armv7] {
            let exe = crate::targets::compile(&m, arch, false).unwrap();
            let code = code_size(&exe);
            assert!(code > 0 && code <= exe.len(), "{arch:?}: {code} of {}", exe.len());
        }
        assert_eq!(code_size(b"not an executable"), 17);
    }

    /// A reproduction is written, the pipeline reduced to what still shows
    /// the difference: here a wrong reference, which every pipeline shows.
    #[test]
    fn a_difference_is_reduced_and_written() {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return;
        }
        let m = ryvex_ir::parse::module(SMALL).unwrap();
        let dir = std::env::temp_dir().join(format!("ryvex-tune-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tuner = Tuner {
            module: &m,
            target: Target::new(Arch::X86_64, Os::Linux),
            runner: None,
            reference: Behaviour { stdout: vec![], stderr: vec![], status: Ok(7) },
            steps: 3,
            runs: 1,
            dir: dir.clone(),
            seen: HashMap::new(),
            limit: Duration::from_secs(10),
        };
        let written = tuner.reproduce(&Pipeline::level(Level::O2), "status 42", &dir, "small", 1);
        let module = std::fs::read_to_string(written.unwrap()).unwrap();
        let passes = std::fs::read_to_string(dir.join("small.tune-bug-1.passes")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ryvex_ir::parse::module(&module).is_ok(), "{module}");
        assert!(module.starts_with("; ryvex ir tune: this program"), "{module}");
        let p = Pipeline::parse(&passes).unwrap();
        assert_eq!((p.passes.len(), p.rounds, p.module_rounds), (0, 1, 1), "{passes}");
    }

    #[test]
    fn noise_is_relative() {
        assert_eq!(noise(&[10.0, 10.0, 10.0]), 0.0);
        let n = noise(&[9.0, 10.0, 11.0, 10.0, 10.0]);
        assert!(n.abs() < 1e-9, "{n}");
        let n = noise(&[8.0, 10.0, 12.0]);
        assert!((n - 20.0).abs() < 1e-9, "{n}");
    }
}
