//! The garbage collector: programs that allocate many times their heap,
//! and every program run with a collection at each allocation, against
//! `java`; and the same with a kind of root left out, which must show.

mod common;

use common::{TempDir, differential_options, executable, have_jdk, interpret, java, javac, parse, runner, source};
use ryvex_codegen::Arch;
use ryvex_jvm::{GcFault, Options};
use std::os::unix::fs::PermissionsExt;

/// The big-endian targets the programs of the collector also run for: in
/// an interpreter of that byte order, and under qemu where it is
/// installed.
const BIG: &[Arch] = common::BIG_ENDIAN;

/// Allocates 42 MiB with at most 150 KiB alive, in a heap of 512 KiB:
/// 564 collections, 36 of them with more objects reachable at once than
/// the collector can note.
#[test]
fn churn() {
    let text = source("GcChurn");
    let options = Options { heap_bytes: 512 << 10, ..Options::default() };
    differential_options("GcChurn", "GcChurn", &[("GcChurn.java", &text)], &options, BIG, &[], &[]);
}

/// `OutOfMemoryError` is thrown when a collection frees too little, can be
/// caught, and what the handler lets go is memory again.
#[test]
fn out_of_memory() {
    let text = source("GcOutOfMemory");
    let options = Options { heap_bytes: 4 << 20, ..Options::default() };
    let sources = [("GcOutOfMemory.java", &*text)];
    differential_options("GcOutOfMemory", "GcOutOfMemory", &sources, &options, BIG, &[], &["-Xmx16m"]);
}

/// The places a reference can live in, without and with a collection at
/// every allocation.
#[test]
fn roots() {
    let text = source("GcRoots");
    let options = Options { heap_bytes: 1 << 20, ..Options::default() };
    differential_options("GcRoots", "GcRoots", &[("GcRoots.java", &text)], &options, BIG, &[], &[]);
    stressed_on("GcRoots", BIG);
}

/// The test of the tests: with one kind of root left out, the program
/// that passes above must go wrong, whichever kind it is.
#[test]
fn a_missing_root_shows() {
    if !have_jdk("GcRoots") {
        return;
    }
    let dir = TempDir::new("GcRoots-faults");
    let classes = parse(&javac(&dir, &[("GcRoots.java", &source("GcRoots"))]));
    let want = java(&dir, "GcRoots", &[]);
    let faults = [
        (GcFault::Temporaries, "temporaries"),
        (GcFault::Locals, "locals"),
        (GcFault::Exception, "exception"),
        (GcFault::Statics, "statics"),
        (GcFault::ArrayElements, "elements"),
        (GcFault::Fields, "fields"),
    ];
    let host = Arch::host().filter(|a| runner(*a) == Some(None) && *a != Arch::Wasm32);
    for (fault, name) in faults {
        let options = Options { heap_bytes: 1 << 20, gc_stress: true, gc_fault: Some(fault), ..Options::default() };
        let m = ryvex_jvm::import(&classes, "GcRoots", &options).unwrap_or_else(|e| panic!("{name}: {e}"));
        // A program gone wrong may do anything but run for ever: the
        // interpreter has its fuel, the executable is given a minute.
        let same = match host {
            Some(arch) => {
                let path = dir.path(name);
                std::fs::write(&path, executable(&m, arch)).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                let mut child = loop {
                    let mut command = std::process::Command::new(&path);
                    command.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
                    match command.spawn() {
                        // Another test may fork while the file is still open for writing.
                        Err(e) if e.raw_os_error() == Some(26) => {
                            std::thread::sleep(std::time::Duration::from_millis(20))
                        }
                        child => break child.unwrap(),
                    }
                };
                let start = std::time::Instant::now();
                while child.try_wait().unwrap().is_none() && start.elapsed().as_secs() < 60 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let killed = child.try_wait().unwrap().is_none();
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                !killed && out.stdout == want.stdout && out.status.code() == want.code
            }
            None => {
                let ran = std::panic::catch_unwind(|| interpret(&m, common::FUEL));
                ran.is_ok_and(|ran| ran.stdout == want.stdout && ran.code == want.code)
            }
        };
        assert!(!same, "without the roots in {name}, the program ran as if nothing was missing");
        eprintln!("GcRoots without the roots in {name}: goes wrong, as it must");
    }
}

/// The differential test of `tests/java/<name>.java` with a collection at
/// every allocation, on this machine and the big-endian targets.
fn stressed(name: &str) {
    stressed_on(name, BIG);
}

fn stressed_on(name: &str, others: &[Arch]) {
    let text = source(name);
    let options = Options { heap_bytes: 4 << 20, gc_stress: true, ..Options::default() };
    let sources = [(&*format!("{name}.java"), &*text)];
    differential_options(&format!("{name}-stress"), name, &sources, &options, others, &[], &[]);
}

macro_rules! stress {
    ($($test:ident => $name:literal,)*) => {
        $(
            #[test]
            fn $test() {
                stressed($name);
            }
        )*
    };
}

stress! {
    hello => "Hello",
    arith => "Arith",
    operands => "Operands",
    bytecodes => "Bytecodes",
    floats => "Floats",
    math => "MathTest",
    arrays => "Arrays",
    objects => "Objects",
    class_init => "ClassInit",
    init_failure => "InitFailure",
    enums => "Enums",
    records => "Records",
    strings => "Strings",
    boxing => "Boxing",
    lambdas => "Lambdas",
    exceptions => "Exceptions",
    uncaught => "Uncaught",
    uncaught_suppressed => "UncaughtSuppressed",
    queens => "Queens",
    collections => "Collections",
    matrix => "Matrix",
    word_frequency => "WordFrequency",
    interpreter => "Interpreter",
    classes => "Classes",
}
