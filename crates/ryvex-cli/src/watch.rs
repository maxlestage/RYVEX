//! `ryvex ir jit --watch FILE`: runs `@main` in the JIT and, while it runs,
//! compiles again the functions of FILE that change and swaps them in (see
//! `ryvex_jit::hot`). The file is polled: its time of modification and its
//! size, then its bytes.

use ryvex_jit::hot::{HotBuilder, ReloadOptions, Report};
use ryvex_opt::Level;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

/// Reads FILE as the JIT of this host gets it (x86-64 or AArch64 Linux): C
/// through `ryvex-c` (unoptimized: the JIT optimizes each function alone),
/// anything else as `ryvex ir` reads it.
fn read(file: &str) -> Result<ryvex_ir::Module, String> {
    let arch = ryvex_codegen::Arch::host().unwrap_or(ryvex_codegen::Arch::X86_64);
    if file.ends_with(".c") {
        let options = ryvex_c::Options::new(arch, Level::O0);
        return ryvex_c::compile(std::path::Path::new(file), &options)
            .map_err(|d| d.to_string().trim_end().to_string());
    }
    crate::ir::read_for(file, ryvex_codegen::Target::new(arch, ryvex_codegen::Os::Linux))
}

fn stamp(file: &str) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(file).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// The report of a reload, and how long reading and reloading took.
fn print(report: &Report, took: Duration) {
    for (i, line) in report.to_string().lines().enumerate() {
        if i == 0 {
            eprintln!("     ryvex {line} in {:.1} ms", took.as_secs_f64() * 1e3);
        } else {
            eprintln!("     ryvex {line}");
        }
    }
    if report.compiled.iter().any(|r| r.name == "main") {
        eprintln!("     ryvex   (the @main running keeps its code: a function changes at its next call)");
    }
}

/// `ryvex ir jit --watch FILE [-O0|-O1|-O2] [--poll MS] [--reinit]`; the
/// level has been taken out of `args`.
pub fn command(file: &str, level: Level, mut args: Vec<String>) -> Result<ExitCode, String> {
    let mut poll = Duration::from_millis(100);
    let mut options = ReloadOptions::default();
    while !args.is_empty() {
        match args.remove(0).as_str() {
            "--watch" => {}
            "--reinit" => options.reinitialize = true,
            "--poll" if !args.is_empty() => {
                let ms = args.remove(0);
                let ms: u64 = ms.parse().map_err(|_| format!("--poll takes milliseconds, not {ms}"))?;
                poll = Duration::from_millis(ms.max(1));
            }
            a => return Err(format!("unknown option {a}")),
        }
    }
    // The file as it is before it is read: an edit made from now on, even
    // while the program starts, is one the loop below sees.
    let mut seen = stamp(file);
    let mut bytes = std::fs::read(file).ok();
    let module = read(file)?;
    let f = module.function("main").ok_or("no function @main")?;
    if !f.params.is_empty() || f.ret.is_some_and(|t| t.is_float()) {
        return Err("ryvex ir jit runs a @main without parameters that returns an integer or nothing".into());
    }
    let returns = f.ret.is_some();
    let (mut hot, report) = HotBuilder::new().level(level).process_symbols(true).load(&module).map_err(|e| e.0)?;
    eprintln!("     ryvex {file} {report}; watching it every {} ms", poll.as_millis());
    let main = hot.address("main").ok_or("no @main")?;
    let program = std::thread::Builder::new()
        .name("main".into())
        .stack_size(64 << 20)
        .spawn(move || {
            // SAFETY: @main takes nothing and returns an integer in rax or
            // x0 (or nothing); the HotJit outlives this thread, joined below.
            let main: extern "C" fn() -> i64 = unsafe { std::mem::transmute::<usize, extern "C" fn() -> i64>(main) };
            main()
        })
        .map_err(|e| format!("cannot start the program: {e}"))?;
    while !program.is_finished() {
        std::thread::sleep(poll);
        let now = stamp(file);
        if now == seen {
            continue;
        }
        seen = now;
        let Ok(new) = std::fs::read(file) else { continue };
        if bytes.as_ref() == Some(&new) {
            continue;
        }
        bytes = Some(new);
        let start = std::time::Instant::now();
        match read(file).and_then(|m| {
            hot.reload_with(&m, options).map_err(|e| {
                format!("reload refused: {}", e.0.replace("reload with reinitialization", "watch with --reinit"))
            })
        }) {
            Ok(report) => print(&report, start.elapsed()),
            Err(e) => {
                for line in e.lines() {
                    eprintln!("     ryvex {line}");
                }
                eprintln!("     ryvex the program goes on with version {}", hot.version());
            }
        }
    }
    let code = program.join().map_err(|_| "the program stopped on a panic".to_string())?;
    Ok(ExitCode::from(if returns { code as u8 } else { 0 }))
}
