//! Incremental builds: `ryvex ir build` with a cache that outlives the
//! command builds, one function is edited, it builds again. The predictor
//! names the functions to compile again, the build reuses the machine code
//! of the others, and the executable is the same, byte for byte, as a clean
//! build of the edited module, and gives the same result when it runs
//! (x86-64 and i686 natively; AArch64, RISC-V, ARMv7 under qemu, wasm32 in
//! Node.js, when they are installed).
//! And the caches destroy themselves: the default keeps nothing, a lifetime
//! ends, nothing lives more than 7 days.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("incr-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How many functions of their own the program has, beside the chain
/// `@main` → `@top` → `@middle` → `@leaf`.
const WORKERS: usize = 24;

/// A program: `@leaf` multiplies by `factor`; each worker loops over a
/// computation of its own. `@main` writes the 8 bytes of the sum.
fn program(factor: u64) -> String {
    let mut s = String::from(
        "; a program to build again and again\n\
         fn @leaf(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n",
    );
    s.push_str(&format!("  v1:i64 = iconst {factor}\n  v2:i64 = mul v0, v1\n  ret v2\n}}\n\n"));
    s.push_str(
        "fn @middle(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = call @leaf(v0)\n  v2:i64 = iconst 1\n  \
         v3:i64 = add v1, v2\n  ret v3\n}\n\n\
         fn @top(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = call @middle(v0)\n  ret v1\n}\n\n",
    );
    for k in 0..WORKERS {
        // sum of (i * (k + 2)) ^ (i >> k % 5) for i below 1000 + k
        s.push_str(&format!(
            "export fn @worker{k}(i64) -> i64 noinline {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 0\n  \
             v2:i64 = iconst {limit}\n  v3:i64 = iconst {mul}\n  v4:i64 = iconst {shift}\n  v5:i64 = iconst 1\n  \
             jump b1\nb1:\n  v6:i64 = phi [b0: v1], [b2: v12]\n  v7:i64 = phi [b0: v0], [b2: v11]\n  \
             v8:i8 = icmp slt v6, v2\n  br v8, b2, b3\nb2:\n  v9:i64 = mul v6, v3\n  v10:i64 = lshr v6, v4\n  \
             v13:i64 = xor v9, v10\n  v11:i64 = add v7, v13\n  v12:i64 = add v6, v5\n  jump b1\nb3:\n  ret v7\n}}\n\n",
            limit = 1000 + k,
            mul = k + 2,
            shift = k % 5,
        ));
    }
    s.push_str("export fn @main() -> i32 {\nb0:\n  v0:i64 = iconst 7\n  v1:i64 = call @top(v0)\n");
    let mut acc = 1;
    let mut next = 2;
    for k in 0..WORKERS {
        s.push_str(&format!("  v{next}:i64 = call @worker{k}(v{acc})\n"));
        acc = next;
        next += 1;
    }
    let slot = next;
    s.push_str(&format!(
        "  v{slot}:ptr = slot 8, 8\n  store v{acc}, v{slot}\n  v{a}:i32 = iconst 1\n  v{b}:i64 = iconst 8\n  \
         v{c}:i64 = sys write(v{a}, v{slot}, v{b})\n  v{d}:i32 = iconst 0\n  ret v{d}\n}}\n",
        a = slot + 1,
        b = slot + 2,
        c = slot + 3,
        d = slot + 4,
    ));
    s
}

/// `ryvex ARGS` in `dir` with its own `RYVEX_HOME`: (success, stderr).
fn ryvex(dir: &Path, home: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(args)
        .current_dir(dir)
        .env("RYVEX_HOME", home)
        .env_remove("RYVEX_CACHE")
        .env_remove("RYVEX_CACHE_MAX")
        .env_remove("RYVEX_CACHE_USES")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success() || !args.contains(&"build"), "ryvex {args:?}:\n{err}");
    (out.status.success(), err)
}

/// The emulator of `arch` in qemu-user.
fn qemu_of(arch: &str) -> String {
    match arch {
        "i686" => "qemu-i386".into(),
        "armv7" => "qemu-arm".into(),
        _ => format!("qemu-{arch}"),
    }
}

/// Runs an executable of `arch` (its standard input empty): natively on this
/// host (i686 on x86-64 too), else under qemu; a module of wasm32 in Node.js,
/// with the host functions of the harness of `ryvex-fuzz`. `None` when
/// nothing here runs it.
fn execute(exe: &Path, arch: &str) -> Option<Vec<u8>> {
    if arch == "wasm32" {
        let node = ryvex_fuzz::run::Target::by_name("wasm32").filter(|t| t.available())?;
        let (mut ran, status) = node.run(&std::fs::read(exe).unwrap(), std::time::Duration::from_secs(60));
        ran.extend_from_slice(format!("\nstatus {status:?}").as_bytes());
        return Some(ran);
    }
    let linux = cfg!(target_os = "linux");
    let here = std::env::consts::ARCH;
    let native = linux && (here == arch || (arch == "i686" && here == "x86_64"));
    let out = match native.then(|| Command::new(exe).stdin(std::process::Stdio::null()).output()) {
        // A kernel without the 32-bit system calls does not start it: qemu does.
        Some(Ok(out)) => out,
        _ => {
            let qemu = qemu_of(arch);
            if !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
                return None;
            }
            Command::new(&qemu).arg(exe).stdin(std::process::Stdio::null()).output().unwrap()
        }
    };
    assert!(out.status.code().is_some(), "{} was killed: {:?}", exe.display(), out.status);
    let mut ran = out.stdout;
    ran.extend_from_slice(format!("\nstatus {:?}", out.status.code()).as_bytes());
    Some(ran)
}

/// What an executable of the program of [`program`] writes, without its status.
fn written(mut ran: Vec<u8>) -> Vec<u8> {
    let at = ran.windows(8).rposition(|w| w == b"\nstatus ").unwrap();
    ran.truncate(at);
    ran
}

/// What the program writes, computed here.
fn expected(factor: u64) -> Vec<u8> {
    let mut acc = 7 * factor + 1;
    for k in 0..WORKERS as u64 {
        for i in 0..1000 + k {
            acc = acc.wrapping_add((i * (k + 2)) ^ (i >> (k % 5)));
        }
    }
    acc.to_le_bytes().to_vec()
}

/// The numbers of the last line of a build: (reused, compiled).
fn reuse_counts(stderr: &str) -> (usize, usize) {
    let line = stderr.lines().find(|l| l.contains("machine code:")).unwrap_or_else(|| panic!("{stderr}"));
    let numbers: Vec<usize> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|w| !w.is_empty())
        .take(2)
        .map(|w| w.parse().unwrap())
        .collect();
    (numbers[0], numbers[1])
}

fn incremental_build(arch: &str) {
    let dir = TempDir::new(arch);
    let home = dir.0.join("home");
    let d = &dir.0;
    std::fs::write(d.join("prog.ry-ir"), program(3)).unwrap();
    let cache = ["--cache", "ttl=10m"];
    let target = ["--target", arch];

    // The first build compiles everything.
    let mut args = vec!["ir", "build", "prog.ry-ir", "-o", "first", "--explain"];
    args.extend(cache.iter().chain(&target));
    let (_, err) = ryvex(d, &home, &args);
    assert!(err.contains("no earlier build of this file"), "{err}");
    let (reused, compiled) = reuse_counts(&err);
    assert_eq!(reused, 0, "{err}");
    assert!(compiled > WORKERS, "{err}");
    let total = compiled;

    // The same sources again: nothing is compiled.
    let mut args = vec!["ir", "build", "prog.ry-ir", "-o", "again"];
    args.extend(cache.iter().chain(&target));
    let (_, err) = ryvex(d, &home, &args);
    assert_eq!(reuse_counts(&err), (total, 0), "{err}");
    assert_eq!(std::fs::read(d.join("first")).unwrap(), std::fs::read(d.join("again")).unwrap());

    // One function edited: the predictor names it and the functions it can
    // be inlined into; the build compiles those and reuses the rest.
    std::fs::write(d.join("prog.ry-ir"), program(5)).unwrap();
    let mut args = vec!["ir", "predict", "prog.ry-ir"];
    args.extend(cache.iter().chain(&target));
    let (_, predicted) = ryvex(d, &home, &args);
    assert!(predicted.contains("compile again: 4 of 28 functions"), "{predicted}");
    for name in ["@leaf ", "@middle ", "@top ", "@main "] {
        assert!(predicted.contains(name), "{name} in\n{predicted}");
    }
    assert!(predicted.contains("its own code changed"), "{predicted}");
    assert!(predicted.contains("can be inlined here and changed, through @leaf"), "{predicted}");
    assert!(!predicted.contains("@worker"), "{predicted}");

    let mut args = vec!["ir", "build", "prog.ry-ir", "-o", "rebuilt", "--explain"];
    args.extend(cache.iter().chain(&target));
    let (_, err) = ryvex(d, &home, &args);
    let (reused, compiled) = reuse_counts(&err);
    assert!((1..=4).contains(&compiled), "only what the edit touched is compiled:\n{err}");
    assert_eq!(reused + compiled, total, "{err}");
    assert!(reused >= WORKERS, "{err}");
    assert!(!err.contains("compiled although predicted unchanged"), "{err}");

    // A clean build of the edited module, in a home of its own.
    let clean_home = dir.0.join("clean-home");
    let mut args = vec!["ir", "build", "prog.ry-ir", "-o", "clean"];
    args.extend(target.iter());
    let (_, err) = ryvex(d, &clean_home, &args);
    assert!(!err.contains("machine code:"), "the default keeps nothing, so it reports nothing: {err}");
    let rebuilt = std::fs::read(d.join("rebuilt")).unwrap();
    assert_eq!(rebuilt, std::fs::read(d.join("clean")).unwrap(), "the rebuilt executable is the clean one");
    assert_ne!(rebuilt, std::fs::read(d.join("first")).unwrap());

    match execute(&d.join("rebuilt"), arch) {
        Some(out) => {
            assert_eq!(written(out.clone()), expected(5), "{arch}: the rebuilt executable");
            assert_eq!(execute(&d.join("clean"), arch).unwrap(), out);
            let first = execute(&d.join("first"), arch).unwrap();
            assert_eq!(written(first), expected(3), "{arch}: the first executable");
        }
        None => eprintln!("{arch}: nothing here runs it, the executables are compared, not run"),
    }

    // The default policy, ephemeral, leaves nothing in the clean home.
    let store = ryvex_cache_entries(&clean_home);
    assert_eq!(store, 0, "an ephemeral build keeps nothing");
    // `ryvex clean` destroys what the lifetime kept.
    assert!(ryvex_cache_entries(&home) > 0);
    ryvex(d, &home, &["clean"]);
    assert_eq!(ryvex_cache_entries(&home), 0);
}

/// The entries of the store of a home.
fn ryvex_cache_entries(home: &Path) -> usize {
    let Ok(shards) = std::fs::read_dir(home.join("store")) else { return 0 };
    shards.flatten().map(|s| std::fs::read_dir(s.path()).map(|e| e.count()).unwrap_or(0)).sum()
}

#[test]
fn an_edit_recompiles_only_what_it_touches_x86_64() {
    incremental_build("x86_64");
}

#[test]
fn an_edit_recompiles_only_what_it_touches_aarch64() {
    incremental_build("aarch64");
}

#[test]
fn an_edit_recompiles_only_what_it_touches_riscv64() {
    incremental_build("riscv64");
}

#[test]
fn an_edit_recompiles_only_what_it_touches_i686() {
    incremental_build("i686");
}

#[test]
fn an_edit_recompiles_only_what_it_touches_riscv32() {
    incremental_build("riscv32");
}

#[test]
fn an_edit_recompiles_only_what_it_touches_armv7() {
    incremental_build("armv7");
}

/// WebAssembly keeps the body of each function, its indices and addresses
/// written when the module is put together.
#[test]
fn an_edit_recompiles_only_what_it_touches_wasm32() {
    incremental_build("wasm32");
}

/// macOS (linked by ld64.lld, when it is here) and Windows keep the code of
/// each function: compared, not run.
#[test]
fn an_edit_recompiles_only_what_it_touches_macos_and_windows() {
    for target in ["x86_64-macos", "aarch64-macos", "x86_64-windows", "aarch64-windows"] {
        if target.ends_with("macos") && ryvex_codegen::ld64::linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: {target} is not built");
            continue;
        }
        incremental_build(target);
    }
}

/// Functions that make the backends of 32 bits add to the module what is
/// not a function of the module: the division of `i64` and its conversions
/// to and from `f64` call functions of `ryvex_codegen::int64`, a `memcpy`
/// of an `i64` size is narrowed to 32 bits. `@divide` adds `bias`.
fn helpers(bias: u64) -> String {
    format!(
        "export fn @divide(i64, i64) -> i64 noinline {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
         v2:i64 = sdiv v0, v1\n  v3:i64 = udiv v0, v1\n  v4:i64 = srem v2, v1\n  v5:i64 = add v3, v4\n  \
         v6:i64 = iconst {bias}\n  v7:i64 = add v5, v6\n  ret v7\n}}\n\n\
         export fn @convert(i64) -> i64 noinline {{\nb0:\n  v0:i64 = param 0\n  v1:f64 = sitofp v0\n  \
         v2:f64 = fconst 0.5\n  v3:f64 = fmul v1, v2\n  v4:i64 = fptosi v3\n  ret v4\n}}\n\n\
         export fn @copy(ptr, ptr, i64) noinline {{\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  \
         v2:i64 = param 2\n  v3:ptr = call @memcpy(v0, v1, v2)\n  ret\n}}\n\n\
         export fn @check() -> i64 noinline {{\nb0:\n  v0:i64 = iconst 100000000007\n  v1:i64 = iconst 13\n  \
         v2:i64 = call @divide(v0, v1)\n  v3:i64 = call @convert(v2)\n  v4:ptr = slot 8, 8\n  \
         v5:ptr = slot 8, 8\n  store v3, v4\n  v6:i64 = iconst 8\n  call @copy(v5, v4, v6)\n  \
         v7:i64 = load v5\n  ret v7\n}}\n"
    )
}

/// The random programs of `ryvex-fuzz` (in one module, which runs them all)
/// and [`helpers`]. For wasm32, which has no `sys read`, the programs read
/// with the host function of the harness of `ryvex-fuzz`.
fn fuzzed(bias: u64, arch: &str) -> String {
    let programs: Vec<_> = (0..12u64).map(ryvex_fuzz::generate).collect();
    let m = ryvex_fuzz::combine(&programs.iter().collect::<Vec<_>>()).to_string();
    let m = if arch == "wasm32" { m.replace("sys read(", "call @fuzz_read(") } else { m };
    format!("{m}\n{}", helpers(bias))
}

/// i686, RISC-V 32 and ARMv7 keep the code of each function, the functions
/// the backend adds included, and wasm32 the body of each function: a clean
/// build, the first build with a cache, the next and the build after an
/// edit of one function give the same objects and executables (modules),
/// byte for byte, at -O0 and -O2, and the executables do the same.
#[test]
fn the_targets_of_32_bits_reuse_function_by_function() {
    for arch in ["i686", "riscv32", "armv7", "wasm32"] {
        let dir = TempDir::new(&format!("fuzz-{arch}"));
        let d = &dir.0;
        for level in ["-O0", "-O2"] {
            // A module of wasm32 is one, object or not.
            let objects: &[bool] = if arch == "wasm32" { &[false] } else { &[false, true] };
            for &object in objects {
                let home = d.join(format!("home{level}{object}"));
                let clean_home = d.join("clean-home");
                let build = |home: &Path, out: &str, cache: bool| {
                    let mut args = vec!["ir", "build", "prog.ry-ir", level, "--target", arch, "-o", out];
                    if object {
                        args.push("--object");
                    }
                    if cache {
                        args.extend(["--cache", "ttl=10m"]);
                    }
                    let (_, err) = ryvex(d, home, &args);
                    (std::fs::read(d.join(out)).unwrap(), err)
                };
                let what = format!("{arch} {level} object={object}");
                std::fs::write(d.join("prog.ry-ir"), fuzzed(1, arch)).unwrap();
                let (clean, _) = build(&clean_home, "clean", false);
                let (cold, err) = build(&home, "cold", true);
                let (reused, total) = reuse_counts(&err);
                assert_eq!(reused, 0, "{what}: {err}");
                assert!(total > 10, "{what}: {err}");
                assert!(cold == clean, "{what}: the first build with a cache is the clean one");
                let (warm, err) = build(&home, "warm", true);
                assert_eq!(reuse_counts(&err), (total, 0), "{what}: {err}");
                assert!(warm == clean, "{what}: the build that reuses everything is the clean one");

                std::fs::write(d.join("prog.ry-ir"), fuzzed(2, arch)).unwrap();
                let (edited_clean, _) = build(&clean_home, "edited-clean", false);
                let (edited, err) = build(&home, "edited", true);
                let (reused, compiled) = reuse_counts(&err);
                assert!((1..=2).contains(&compiled), "{what}: only the edited function is compiled\n{err}");
                assert_eq!(reused + compiled, total, "{what}: {err}");
                assert!(edited == edited_clean, "{what}: the edited build is the clean one");
                assert!(edited != clean, "{what}: the edit changed the code");

                if !object {
                    let runs: Vec<_> = ["clean", "warm", "edited", "edited-clean"]
                        .iter()
                        .map(|exe| execute(&d.join(exe), arch))
                        .collect();
                    match &runs[0] {
                        Some(_) => assert!(runs.iter().all(|r| r == &runs[0]), "{what}: {runs:?}"),
                        None => eprintln!("{arch}: nothing here runs it, the executables are compared, not run"),
                    }
                }
            }
        }
    }
}

#[test]
fn the_caches_destroy_themselves() {
    let dir = TempDir::new("lifetime");
    let home = dir.0.join("home");
    let d = &dir.0;
    std::fs::write(d.join("prog.ry-ir"), program(2)).unwrap();
    // A lifetime longer than a week is refused.
    let (ok, err) = ryvex(d, &home, &["ir", "predict", "prog.ry-ir", "--cache", "ttl=30d"]);
    assert!(!ok && err.contains("7d at most"), "{err}");
    // A lifetime of one second: the entries are swept once it is over.
    ryvex(d, &home, &["ir", "build", "prog.ry-ir", "-o", "p", "--cache", "ttl=1s"]);
    assert!(ryvex_cache_entries(&home) > 0);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let (_, out) = ryvex(d, &home, &["cache", "sweep"]);
    let _ = out;
    assert_eq!(ryvex_cache_entries(&home), 0, "every entry is past its time");
    // The default keeps nothing.
    ryvex(d, &home, &["ir", "build", "prog.ry-ir", "-o", "p"]);
    assert_eq!(ryvex_cache_entries(&home), 0);
}

/// `RYVEX_CACHE=session`: what one terminal session builds is reused by its
/// next commands, and destroyed once the session ends.
#[cfg(unix)]
#[test]
fn a_session_cache_ends_with_its_session() {
    let dir = TempDir::new("session");
    let d = &dir.0;
    std::fs::write(d.join("prog.ry-ir"), program(3)).unwrap();
    // In the session of this test, which outlives the commands.
    let home = d.join("home");
    ryvex(d, &home, &["ir", "build", "prog.ry-ir", "-o", "a", "--cache", "session"]);
    let (_, err) = ryvex(d, &home, &["ir", "build", "prog.ry-ir", "-o", "b", "--cache", "session"]);
    let (reused, compiled) = reuse_counts(&err);
    assert!(reused > WORKERS && compiled == 0, "{err}");
    ryvex(d, &home, &["cache", "sweep"]);
    assert!(ryvex_cache_entries(&home) > 0, "the session goes on");

    // A command in a session of its own, which ends with it: the next sweep
    // destroys what it kept.
    let alone = d.join("alone");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    cmd.args(["ir", "build", "prog.ry-ir", "-o", "c", "--cache", "session"])
        .current_dir(d)
        .env("RYVEX_HOME", &alone)
        .env_remove("RYVEX_CACHE");
    unsafe extern "C" {
        fn setsid() -> i32;
    }
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is safe to call between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            setsid();
            Ok(())
        });
    }
    assert!(cmd.output().unwrap().status.success());
    assert!(ryvex_cache_entries(&alone) > 0);
    ryvex(d, &alone, &["cache", "sweep"]);
    assert_eq!(ryvex_cache_entries(&alone), 0, "the session ended: its cache is gone");
}
