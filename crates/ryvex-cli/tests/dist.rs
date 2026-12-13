//! Distributed builds: `ryvex ir build --workers` with workers on
//! 127.0.0.1, processes of `ryvex worker` and threads of the build. The
//! output is the same, byte for byte, as a build without workers, for
//! x86-64, AArch64, RISC-V 64, i686, RISC-V 32, ARMv7 and wasm32, at -O0
//! and -O2, and the executables run (natively, or under qemu or in Node.js
//! when they are installed); for macOS and Windows too, compared, not run.
//! Workers that are gone, that die in the middle of an answer, that answer
//! garbage or do not answer in time change nothing but where the functions are compiled. A
//! function an earlier build kept in the cache is not sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("dist-{name}-{}", std::process::id()));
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

/// A process of `ryvex worker`, killed when dropped.
struct Worker {
    child: Child,
    address: String,
}

impl Worker {
    fn start() -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["worker", "--listen", "127.0.0.1:0", "--threads", "2"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let first = lines.next().unwrap().unwrap();
        let address = first
            .split_whitespace()
            .skip_while(|w| *w != "on")
            .nth(1)
            .unwrap_or_else(|| panic!("no address in {first:?}"))
            .to_string();
        // What it says next is not read: let it go nowhere.
        std::thread::spawn(move || for _ in lines {});
        Worker { child, address }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `ryvex ARGS` in `dir` with its own `RYVEX_HOME`: its stderr.
fn ryvex(dir: &Path, home: &Path, args: &[&str]) -> String {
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
    assert!(out.status.success(), "ryvex {args:?}:\n{err}");
    err
}

/// Runs an executable of `arch`: natively on this host, else under qemu; a
/// module of wasm32 in Node.js, with the host functions of the harness of
/// `ryvex-fuzz`. Its status and output; `None` when nothing here runs it.
/// i686 runs natively on x86-64 too, when the kernel has the 32-bit system
/// calls.
fn execute(exe: &Path, arch: &str) -> Option<(Option<i32>, Vec<u8>)> {
    if arch == "wasm32" {
        let node = ryvex_fuzz::run::Target::by_name("wasm32").filter(|t| t.available())?;
        let (out, status) = node.run(&std::fs::read(exe).unwrap(), std::time::Duration::from_secs(60));
        let status = status.unwrap_or_else(|e| panic!("{} did not end: {e}", exe.display()));
        return Some((Some(status as i32), out));
    }
    let here = std::env::consts::ARCH;
    let host = cfg!(target_os = "linux") && (here == arch || (arch == "i686" && here == "x86_64"));
    let out = match host.then(|| Command::new(exe).stdin(Stdio::null()).output()) {
        Some(Ok(out)) => out,
        _ => {
            let qemu = match arch {
                "i686" => "qemu-i386".to_string(),
                "armv7" => "qemu-arm".to_string(),
                _ => format!("qemu-{arch}"),
            };
            if !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
                return None;
            }
            Command::new(&qemu).arg(exe).stdin(Stdio::null()).output().unwrap()
        }
    };
    assert!(out.status.code().is_some(), "{} was killed: {:?}", exe.display(), out.status);
    Some((out.status.code(), out.stdout))
}

/// The number before `what` in the report of a distributed build.
fn count(stderr: &str, what: &str) -> usize {
    let line = stderr.lines().find(|l| l.contains("ryvex distributed:")).unwrap_or_else(|| panic!("{stderr}"));
    let at = line.find(what).unwrap_or_else(|| panic!("{what} in {line}"));
    let before = line[..at].trim_end();
    let digits: String = before.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    digits.chars().rev().collect::<String>().parse().unwrap_or_else(|_| panic!("{what} in {line}"))
}

/// Writes the modules the tests build: the benchmark of the repository,
/// and random programs of `ryvex-fuzz`, alone and combined. For wasm32,
/// which has no `sys read`, the programs read with the host function of the
/// harness of `ryvex-fuzz`.
fn modules(dir: &Path, arch: &str) -> Vec<String> {
    let text = |m: ryvex_ir::Module| {
        let m = m.to_string();
        if arch == "wasm32" { m.replace("sys read(", "call @fuzz_read(") } else { m }
    };
    let mut names = vec![];
    let bench = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/loop.ry-ir");
    std::fs::copy(bench, dir.join("loop.ry-ir")).unwrap();
    names.push("loop.ry-ir".to_string());
    std::fs::write(dir.join("one.ry-ir"), text(ryvex_fuzz::generate(7))).unwrap();
    names.push("one.ry-ir".to_string());
    for (name, seeds) in [("many.ry-ir", 0..10u64), ("more.ry-ir", 40..46)] {
        let programs: Vec<_> = seeds.map(ryvex_fuzz::generate).collect();
        let m = ryvex_fuzz::combine(&programs.iter().collect::<Vec<_>>());
        std::fs::write(dir.join(name), text(m)).unwrap();
        names.push(name.to_string());
    }
    names
}

fn same_as_local(arch: &str) {
    let dir = TempDir::new(arch);
    let d = &dir.0;
    let home = d.join("home");
    let workers = [Worker::start(), Worker::start()];
    let list = format!("{},{}", workers[0].address, workers[1].address);
    for file in modules(d, arch) {
        for level in ["-O0", "-O2"] {
            let local = format!("{file}{level}-local");
            let remote = format!("{file}{level}-remote");
            let err = ryvex(d, &home, &["ir", "build", &file, level, "--target", arch, "-o", &local]);
            assert!(!err.contains("distributed"), "{err}");
            let err = ryvex(
                d,
                &home,
                &["ir", "build", &file, level, "--target", arch, "-o", &remote, "--workers", &list, "--jobs", "1"],
            );
            assert_eq!(count(&err, "compiled here"), 0, "{file} {level} {arch}: every function from a worker\n{err}");
            assert!(count(&err, "functions sent") > 0, "{err}");
            assert_eq!(count(&err, "functions sent"), count(&err, "used"), "{err}");
            let (a, b) = (std::fs::read(d.join(&local)).unwrap(), std::fs::read(d.join(&remote)).unwrap());
            assert!(a == b, "{file} {level} {arch}: the distributed build differs from the local one");
            // The benchmark loops 50 million times: built, not run.
            if file != "loop.ry-ir" {
                match execute(&d.join(&remote), arch) {
                    Some(ran) => assert_eq!(Some(ran), execute(&d.join(&local), arch)),
                    None => eprintln!("{arch}: nothing here runs it, the executables are compared, not run"),
                }
            }
        }
    }
    // An object too.
    let err = ryvex(
        d,
        &home,
        &["ir", "build", "many.ry-ir", "--object", "--target", arch, "-o", "many-remote.o", "--workers", &list],
    );
    assert_eq!(count(&err, "compiled here"), 0, "{err}");
    ryvex(d, &home, &["ir", "build", "many.ry-ir", "--object", "--target", arch, "-o", "many-local.o"]);
    assert!(std::fs::read(d.join("many-remote.o")).unwrap() == std::fs::read(d.join("many-local.o")).unwrap());
}

#[test]
fn distributed_builds_are_local_builds_x86_64() {
    same_as_local("x86_64");
}

#[test]
fn distributed_builds_are_local_builds_aarch64() {
    same_as_local("aarch64");
}

#[test]
fn distributed_builds_are_local_builds_i686() {
    same_as_local("i686");
}

#[test]
fn distributed_builds_are_local_builds_riscv32() {
    same_as_local("riscv32");
}

#[test]
fn distributed_builds_are_local_builds_armv7() {
    same_as_local("armv7");
}

/// WebAssembly: the workers compile the bodies of the functions, the build
/// puts the module together.
#[test]
fn distributed_builds_are_local_builds_wasm32() {
    same_as_local("wasm32");
}

/// macOS (linked by ld64.lld, when it is here) and Windows: compared, not run.
#[test]
fn distributed_builds_are_local_builds_macos_and_windows() {
    for target in ["x86_64-windows", "aarch64-windows", "x86_64-macos", "aarch64-macos"] {
        if target.ends_with("macos") && ryvex_codegen::ld64::linker().is_none() {
            eprintln!("no ld64.lld that links for macOS: {target} is not built");
            continue;
        }
        same_as_local(target);
    }
}

#[test]
fn distributed_builds_are_local_builds_riscv64() {
    same_as_local("riscv64");
}

/// A worker that accepts a connection, then does `what` with it.
fn fake_worker(what: fn(TcpStream)) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            std::thread::spawn(move || what(s));
        }
    });
    address
}

/// Reads the request, a whole frame.
fn read_some(s: &mut TcpStream) {
    let mut header = [0u8; 16];
    if s.read_exact(&mut header).is_ok() {
        let len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let _ = std::io::copy(&mut s.take(len as u64), &mut std::io::sink());
    }
}

/// A real worker behind a door that closes halfway through its answer: a
/// worker that dies in the middle of the build.
fn dying_worker(real: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let real = real.clone();
            std::thread::spawn(move || {
                let mut upstream = TcpStream::connect(&real).unwrap();
                let mut down = client.try_clone().unwrap();
                let mut up = upstream.try_clone().unwrap();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut down, &mut up);
                });
                let mut answer = vec![];
                let _ = upstream.read_to_end(&mut answer);
                let mut client = client;
                let _ = client.write_all(&answer[..answer.len() / 2]);
                // Gone, without a word more.
                let _ = client.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    address
}

#[test]
fn failing_workers_leave_their_functions_to_the_build() {
    let dir = TempDir::new("failing");
    let d = &dir.0;
    let home = d.join("home");
    modules(d, "x86_64");
    let good = Worker::start();
    // A worker that was there and is gone: its port refuses connections.
    let gone = {
        let w = Worker::start();
        w.address.clone()
    };
    let silent = fake_worker(|mut s| {
        read_some(&mut s);
        std::thread::sleep(Duration::from_secs(30));
    });
    let hangs_up = fake_worker(|mut s| read_some(&mut s));
    let garbage = fake_worker(|mut s| {
        read_some(&mut s);
        let _ = s.write_all(b"RYVXDIST\x01\x00\x02\x00\x64\x00\x00\x00not what was asked");
    });
    let huge = fake_worker(|mut s| {
        read_some(&mut s);
        let _ = s.write_all(b"RYVXDIST\x01\x00\x02\x00\xff\xff\xff\xff");
    });
    let other_version = fake_worker(|mut s| {
        read_some(&mut s);
        let _ = s.write_all(b"RYVXDIST\x09\x00\x02\x00\x00\x00\x00\x00");
    });
    let dying = dying_worker(good.address.clone());
    for arch in ["x86_64", "aarch64"] {
        for level in ["-O0", "-O2"] {
            let local = format!("local-{arch}{level}");
            ryvex(d, &home, &["ir", "build", "many.ry-ir", level, "--target", arch, "-o", &local]);
            let list =
                [&good.address, &gone, &silent, &hangs_up, &garbage, &huge, &other_version, &dying].map(|s| s.as_str());
            let remote = format!("remote-{arch}{level}");
            let started = std::time::Instant::now();
            let err = ryvex(
                d,
                &home,
                &[
                    "ir",
                    "build",
                    "many.ry-ir",
                    level,
                    "--target",
                    arch,
                    "-o",
                    &remote,
                    "--workers",
                    &list.join(","),
                    "--worker-timeout",
                    "3",
                ],
            );
            assert!(started.elapsed() < Duration::from_secs(25), "the silent worker is not waited for:\n{err}");
            assert!(std::fs::read(d.join(&local)).unwrap() == std::fs::read(d.join(&remote)).unwrap(), "{err}");
            let here = count(&err, "compiled here");
            let used = count(&err, "used");
            assert_eq!(here + used, count(&err, "functions sent"), "{err}");
            assert!(used > 0 && here > 0, "{err}");
            for (who, why) in [
                (&gone, "cannot reach the worker"),
                (&silent, "in time"),
                (&hangs_up, "closed"),
                (&garbage, "cut short"),
                (&huge, "over the limit"),
                (&other_version, "protocol version 9"),
                (&dying, "cut short"),
            ] {
                let line =
                    err.lines().find(|l| l.contains(&format!("{who}:"))).unwrap_or_else(|| panic!("{who}: {err}"));
                assert!(line.contains(why), "{who}: {why} expected in\n{err}");
                assert!(line.contains(": 0 of "), "{line}");
            }
            if let Some(ran) = execute(&d.join(&remote), arch) {
                assert_eq!(Some(ran), execute(&d.join(&local), arch));
            }
        }
    }
}

#[test]
fn what_the_cache_holds_is_not_sent() {
    let dir = TempDir::new("cache");
    let d = &dir.0;
    let home = d.join("home");
    modules(d, "x86_64");
    let worker = Worker::start();
    let build = |out: &str, extra: &[&str]| {
        let mut args = vec!["ir", "build", "more.ry-ir", "-O2", "-o", out, "--cache", "ttl=10m"];
        args.extend(extra);
        ryvex(d, &home, &args)
    };
    let workers = ["--workers", worker.address.as_str()];
    let err = build("first", &workers);
    let sent = count(&err, "functions sent");
    assert!(sent > 3, "{err}");
    assert_eq!(count(&err, "from the cache"), 0, "{err}");
    // What came from the worker is in the cache: the same build sends nothing.
    let err = build("again", &workers);
    assert!(err.contains("nothing to send"), "{err}");
    assert!(err.contains("machine code: ") && err.contains(" reused, 0 compiled"), "{err}");
    // One function edited: only what changed is sent.
    let text = std::fs::read_to_string(d.join("more.ry-ir")).unwrap();
    let edited = text.replacen("iconst 1\n", "iconst 3\n", 1);
    assert_ne!(edited, text);
    std::fs::write(d.join("more.ry-ir"), &edited).unwrap();
    let err = build("edited", &workers);
    let again = count(&err, "functions sent");
    assert!((1..sent).contains(&again), "{err}");
    assert!(count(&err, "from the cache") > 0, "{err}");
    assert_eq!(count(&err, "compiled here"), 0, "{err}");
    // The same as a clean build of the edited module.
    let clean_home = d.join("clean");
    ryvex(d, &clean_home, &["ir", "build", "more.ry-ir", "-O2", "-o", "clean"]);
    assert!(std::fs::read(d.join("edited")).unwrap() == std::fs::read(d.join("clean")).unwrap());
    assert!(std::fs::read(d.join("first")).unwrap() == std::fs::read(d.join("again")).unwrap());
}
