//! Programs that start threads, against `java`: they run as executables
//! of x86-64 on this machine and of AArch64, RISC-V 64, LoongArch64,
//! PowerPC64 LE and s390x under their `qemu` (`qemu-aarch64`,
//! `qemu-riscv64`, `qemu-loongarch64`, `qemu-ppc64le`, `qemu-s390x`) where
//! it is installed, unoptimized and optimized, each several times, as the
//! order in which threads run changes from run to run. Their output does
//! not depend on that order. The user mode of qemu runs the threads of
//! the program as threads of this machine, so that they do run at the
//! same time. The interpreter has no threads: a module that starts some
//! does not run there.
//!
//! The JDK is the one of the `javac` of the `PATH` (see `jdk.rs`).

mod common;

use common::{TempDir, have_jdk, java, javac, parse, run_executable, runner, source};
use ryvex_codegen::Arch;
use ryvex_ir::ByteOrder;
use ryvex_jvm::{Jdk, Options, import_with};

/// The runs of each executable: 5, or `RYVEX_THREAD_RUNS`.
fn runs() -> usize {
    std::env::var("RYVEX_THREAD_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(5)
}

fn jdk(test: &str) -> Option<Jdk> {
    if !have_jdk(test) {
        return None;
    }
    let Some(jdk) = Jdk::find() else {
        eprintln!("{test}: skipped, no JDK is found from javac or from JAVA_HOME");
        return None;
    };
    match jdk.usable() {
        Ok(()) => Some(jdk),
        Err(e) => {
            eprintln!("{test}: skipped, {e}");
            None
        }
    }
}

/// Whether a module calls the functions of threads.
fn has_threads(m: &ryvex_ir::Module) -> bool {
    !ryvex_codegen::threads::needed(m).is_empty()
}

/// The targets whose executables run threads, or those of them that
/// `RYVEX_THREAD_TARGETS` names (`riscv64,s390x`), for a look at one.
fn targets() -> Vec<Arch> {
    let only = std::env::var("RYVEX_THREAD_TARGETS").ok();
    ryvex_codegen::threads::ARCHES
        .into_iter()
        .filter(|a| only.as_deref().is_none_or(|o| o.split(',').any(|n| n.trim() == a.name())))
        .collect()
}

/// The program `tests/java/<name>.java`, with a heap of `heap` bytes.
fn threaded(name: &str, heap: u64) {
    let Some(jdk) = jdk(name) else { return };
    let dir = TempDir::new(name);
    let classes = parse(&javac(&dir, &[(&format!("{name}.java"), &source(name))]));
    let want = java(&dir, name, &[]);
    // The module, unoptimized and optimized, for each byte order.
    let modules = |byte_order: ByteOrder| {
        let options = Options { heap_bytes: heap, byte_order, ..Options::default() };
        let m = import_with(&classes, name, &options, Some(&jdk)).unwrap_or_else(|e| panic!("{name}: {e}"));
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(has_threads(&m), "{name}: the module is not made for threads");
        let mut optimized = m.clone();
        ryvex_opt::optimize_for(&mut optimized, ryvex_opt::Level::O2, byte_order);
        ryvex_ir::verify::module(&optimized).unwrap_or_else(|e| panic!("{name}, optimized: {e}"));
        [("O0", m), ("O2", optimized)]
    };
    let mut made: Vec<(ByteOrder, [(&str, ryvex_ir::Module); 2])> = vec![];
    let mut ways = vec![];
    for level in 0..2 {
        for arch in targets() {
            let Some(qemu) = runner(arch) else {
                eprintln!("{name}: {} not run, no qemu for it", arch.name());
                continue;
            };
            let order = arch.byte_order();
            if !made.iter().any(|(o, _)| *o == order) {
                made.push((order, modules(order)));
            }
            let (level, module) = &made.iter().find(|(o, _)| *o == order).unwrap().1[level];
            let exe = common::executable(module, arch);
            let path = dir.path(&format!("{name}-{}-{level}", arch.name()));
            for run in 1..=runs() {
                let got = run_executable(&path, &exe, qemu);
                // For a look at a failure: where to keep the executables.
                if let Some(keep) = std::env::var_os("RYVEX_KEEP_THREADS") {
                    std::fs::copy(&path, std::path::Path::new(&keep).join(path.file_name().unwrap())).unwrap();
                }
                let how = format!("{} {level}, run {run}", arch.name());
                assert_eq!(
                    String::from_utf8_lossy(&got.stdout),
                    String::from_utf8_lossy(&want.stdout),
                    "{name}, {how}: stdout (status {:?})\n--- stderr\n{}",
                    got.code,
                    String::from_utf8_lossy(&got.stderr)
                );
                assert_eq!(
                    String::from_utf8_lossy(&got.stderr),
                    String::from_utf8_lossy(&want.stderr),
                    "{name}, {how}: stderr"
                );
                assert_eq!(got.code, want.code, "{name}, {how}: the exit status");
            }
            ways.push(format!("{} {level}", arch.name()));
        }
    }
    let lines = want.stdout.iter().chain(&want.stderr).filter(|&&b| b == b'\n').count();
    eprintln!(
        "{name}: {lines} lines and the status {:?} of java, {} runs each of {}",
        want.code,
        runs(),
        ways.join(", ")
    );
}

#[test]
fn start_and_join() {
    threaded("ThreadsJoin", 16 << 20);
}

#[test]
fn counters() {
    threaded("ThreadsCounters", 16 << 20);
}

#[test]
fn wait_and_notify() {
    threaded("ThreadsWaitNotify", 16 << 20);
}

#[test]
fn concurrent() {
    threaded("ThreadsConcurrent", 16 << 20);
}

#[test]
fn exceptions_and_thread_locals() {
    threaded("ThreadsExceptions", 16 << 20);
}

/// A heap small enough for many collections while the threads allocate.
#[test]
fn collections() {
    threaded("ThreadsGc", 12 << 20);
}

/// The executors of `java.util.concurrent`: futures, `invokeAll`,
/// `invokeAny`, a completion service, a semaphore, a barrier, a single
/// thread, a cached pool, a scheduled one.
#[test]
fn executors() {
    threaded("ThreadsExecutors", 16 << 20);
}

/// `CompletableFuture`, in the common pool and in an executor.
#[test]
fn completable_futures() {
    threaded("ThreadsCompletable", 16 << 20);
}

/// `ForkJoinPool`: `RecursiveTask`, `RecursiveAction`, `CountedCompleter`,
/// `fork` and `join`, in a pool of its own and in the common one.
#[test]
fn fork_join() {
    threaded("ThreadsForkJoin", 16 << 20);
}

/// Parallel streams, `Arrays.parallelSort`, `parallelPrefix`,
/// `BigInteger.parallelMultiply`: a program that starts no thread itself.
#[test]
fn parallel_streams() {
    threaded("ThreadsParallel", 32 << 20);
}

/// A module that starts threads is linked for x86-64, AArch64, RISC-V 64,
/// LoongArch64, PowerPC64 LE and s390x Linux only: the other targets
/// refuse it with a message, the executables of the other backends as the
/// objects of every target.
#[test]
fn other_targets_refuse_threads() {
    use ryvex_codegen::{Os, Target};
    let name = "ThreadsJoin";
    let Some(jdk) = jdk("refusals") else { return };
    let dir = TempDir::new("refusals");
    let classes = parse(&javac(&dir, &[(&format!("{name}.java"), &source(name))]));
    let m = import_with(&classes, name, &Options::default(), Some(&jdk)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let only =
        "which RYVEX supports on Linux only, for x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 LE and s390x";
    let results = [
        (Arch::Mips64el, ryvex_mips64::compile_executable_in(Arch::Mips64el.byte_order(), &m)),
        (Arch::Mips64, ryvex_mips64::compile_executable_in(Arch::Mips64.byte_order(), &m)),
        (Arch::Ppc64, ryvex_ppc64::compile_executable_in(Arch::Ppc64.byte_order(), &m)),
    ];
    for (arch, r) in results {
        let e = r.err().unwrap_or_else(|| panic!("{}: the module was linked", arch.name())).to_string();
        assert!(e.contains(only) && e.contains("__ryvex_"), "{}: {e}", arch.name());
    }
    let others = [
        (Arch::X86_64, Os::Macos),
        (Arch::Aarch64, Os::Windows),
        (Arch::Wasm32, Os::Linux),
        (Arch::Mips64el, Os::Linux),
        (Arch::Ppc64, Os::Linux),
        (Arch::Sparc64, Os::Linux),
        (Arch::Riscv32, Os::Linux),
    ];
    for (arch, os) in others {
        let e = ryvex_codegen::threads::check(&m, Target::new(arch, os), true).unwrap_err().to_string();
        assert!(e.contains(only), "{}: {e}", Target::new(arch, os).name());
    }
    let e = ryvex_codegen::threads::check(&m, Target::new(Arch::X86_64, Os::Linux), false).unwrap_err().to_string();
    assert!(e.contains("not an object file"), "{e}");
    for arch in ryvex_codegen::threads::ARCHES {
        assert!(ryvex_codegen::threads::check(&m, Target::new(arch, Os::Linux), true).is_ok(), "{}", arch.name());
    }
}
