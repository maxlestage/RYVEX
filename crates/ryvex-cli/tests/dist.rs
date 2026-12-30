//! Distributed builds: `ryvex ir build --workers` with workers on
//! 127.0.0.1, processes of `ryvex worker` and threads of the build. The
//! output is the same, byte for byte, as a build without workers and with
//! one thread (`RYVEX_JOBS=1`), and as a build whose optimizer runs in
//! threads, for x86-64, AArch64, RISC-V 64, i686, RISC-V 32, ARMv7 and
//! wasm32, at -O0, -O1 and -O2, and the executables run (natively, or under
//! qemu or in Node.js when they are installed); for macOS and Windows too,
//! compared, not run. Workers that are gone, that die in the middle of an
//! answer, that answer garbage or do not answer in time change nothing but
//! where the functions are compiled. A function an earlier build kept in
//! the cache is not sent. A worker keeps what it compiled, in memory and in
//! a directory, and answers a second build from it; a damaged entry of the
//! directory is compiled again; the directory keeps its budget and is
//! destroyed with an ephemeral worker. Workers with a key serve the builds
//! that have it, encrypted; a worker or a build without one stays on this
//! machine. A build finds what another one gave to the workers.
//! (`scripts/two_machines.py` builds between two network stacks.)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    /// What it said after its first line.
    said: Arc<Mutex<Vec<String>>>,
}

impl Worker {
    fn start() -> Worker {
        Worker::start_with(&[])
    }

    /// A worker with these options too, and none of the policy of the
    /// caches of the environment.
    fn start_with(options: &[&str]) -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["worker", "--listen", "127.0.0.1:0", "--threads", "2"])
            .args(options)
            .env_remove("RYVEX_CACHE")
            .env_remove("RYVEX_CACHE_MAX")
            .env_remove("RYVEX_CACHE_USES")
            .env_remove("RYVEX_WORKER_KEY")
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
        let said = Arc::new(Mutex::new(vec![]));
        let keep = said.clone();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                keep.lock().unwrap().push(line);
            }
        });
        Worker { child, address, said }
    }

    /// How many functions the worker answered its `n`th request with, and
    /// how many of them it had kept.
    fn answered(&self, n: usize) -> (usize, usize) {
        let started = Instant::now();
        loop {
            let said = self.said.lock().unwrap().clone();
            if let Some(line) = said.iter().filter(|l| l.contains(" functions for ")).nth(n) {
                let number = |before: &str| -> usize {
                    let at = line.find(before).unwrap_or_else(|| panic!("{before} in {line}"));
                    let digits: String =
                        line[..at].trim_end().chars().rev().take_while(|c| c.is_ascii_digit()).collect();
                    digits.chars().rev().collect::<String>().parse().unwrap()
                };
                return (number(" functions for "), number(" from its cache"));
            }
            assert!(started.elapsed() < Duration::from_secs(30), "no answer {n} in {said:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits for the worker to say a line with `what`.
    fn says(&self, what: &str) -> String {
        let started = Instant::now();
        loop {
            if let Some(line) = self.said.lock().unwrap().iter().find(|l| l.contains(what)) {
                return line.clone();
            }
            assert!(started.elapsed() < Duration::from_secs(30), "{what}: {:?}", self.said.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stops the worker as Ctrl-C does, and waits for it.
    fn stop(mut self) {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
        let started = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(30), "the worker does not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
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
    ryvex_jobs(dir, home, None, args)
}

/// [`ryvex`], with `RYVEX_JOBS` set when `jobs` is given (the threads that
/// read, verify and optimize).
fn ryvex_jobs(dir: &Path, home: &Path, jobs: Option<usize>, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    command
        .args(args)
        .current_dir(dir)
        .env("RYVEX_HOME", home)
        .env_remove("RYVEX_CACHE")
        .env_remove("RYVEX_CACHE_MAX")
        .env_remove("RYVEX_CACHE_USES")
        .env_remove("RYVEX_WORKER_KEY")
        .env_remove("RYVEX_JOBS");
    if let Some(jobs) = jobs {
        command.env("RYVEX_JOBS", jobs.to_string());
    }
    let out = command.output().unwrap();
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

/// Makes a key in `dir`: the name of its file.
fn new_key(dir: &Path, name: &str) -> String {
    let file = dir.join(name).to_str().unwrap().to_string();
    ryvex(dir, dir, &["worker", "--new-key", &file]);
    file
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
    // With a key: encrypted (the other tests build in clear).
    let key = new_key(d, "key");
    let workers = [Worker::start_with(&["--key", &key]), Worker::start_with(&["--key", &key])];
    let list = format!("{},{}", workers[0].address, workers[1].address);
    for file in modules(d, arch) {
        for level in ["-O0", "-O1", "-O2"] {
            let local = format!("{file}{level}-local");
            let remote = format!("{file}{level}-remote");
            // One thread reads, verifies and optimizes.
            let err = ryvex_jobs(d, &home, Some(1), &["ir", "build", &file, level, "--target", arch, "-o", &local]);
            assert!(!err.contains("distributed"), "{err}");
            if level != "-O0" {
                // The optimizer in threads, the code compiled here.
                let threads = format!("{file}{level}-threads");
                let args = ["ir", "build", &file, level, "--target", arch, "-o", &threads];
                ryvex_jobs(d, &home, Some(4), &args);
                let (a, b) = (std::fs::read(d.join(&local)).unwrap(), std::fs::read(d.join(&threads)).unwrap());
                assert!(a == b, "{file} {level} {arch}: the optimizer in threads differs from one thread");
            }
            // The optimizer in 2 threads, and 2 workers in threads of the
            // build besides those of `ryvex worker`.
            let err = ryvex(
                d,
                &home,
                &[
                    "ir",
                    "build",
                    &file,
                    level,
                    "--target",
                    arch,
                    "-o",
                    &remote,
                    "--workers",
                    &list,
                    "--key",
                    &key,
                    "--jobs",
                    "2",
                ],
            );
            assert_eq!(count(&err, "compiled here"), 0, "{file} {level} {arch}: every function from a worker\n{err}");
            assert!(count(&err, "functions sent") > 0, "{err}");
            assert_eq!(count(&err, "functions sent") + count(&err, "they held"), count(&err, "used"), "{err}");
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
    let object = ["ir", "build", "many.ry-ir", "--object", "--target", arch, "-o", "many-remote.o"];
    let err = ryvex(d, &home, &[&object[..], &["--workers", &list, "--key", &key]].concat());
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

/// The kinds of the frames of a worker, as `crate::dist` numbers them.
const REQUEST: u8 = 1;
const ASK: u8 = 4;

/// Reads a whole frame: its kind.
fn read_some(s: &mut TcpStream) -> u8 {
    let mut header = [0u8; 16];
    if s.read_exact(&mut header).is_ok() {
        let len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let _ = std::io::copy(&mut s.take(len as u64), &mut std::io::sink());
    }
    header[10]
}

/// Reads a frame. A question about what the worker holds is answered as a
/// worker that holds nothing does (`false`: there is nothing more to do);
/// `true` for a request, for the test to fail.
fn read_request(s: &mut TcpStream) -> bool {
    match read_some(s) {
        ASK => {
            let _ = s.write_all(b"RYVXDIST\x19\x00\x05\x00\x02\x00\x00\x00\x00\x00");
            false
        }
        kind => {
            assert_eq!(kind, REQUEST);
            true
        }
    }
}

/// A real worker behind a door that closes halfway through the code of a
/// request: a worker that dies in the middle of the build.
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
                // Its answer to a question is whole.
                let whole = answer.get(10) != Some(&2);
                let _ = client.write_all(&answer[..if whole { answer.len() } else { answer.len() / 2 }]);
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
    // These answer that they hold nothing, then fail on the request.
    let silent = fake_worker(|mut s| {
        if read_request(&mut s) {
            std::thread::sleep(Duration::from_secs(30));
        }
    });
    let hangs_up = fake_worker(|mut s| {
        read_request(&mut s);
    });
    let garbage = fake_worker(|mut s| {
        if read_request(&mut s) {
            let _ = s.write_all(b"RYVXDIST\x19\x00\x02\x00\x64\x00\x00\x00not what was asked");
        }
    });
    let huge = fake_worker(|mut s| {
        if read_request(&mut s) {
            let _ = s.write_all(b"RYVXDIST\x19\x00\x02\x00\xff\xff\xff\xff");
        }
    });
    // This one fails at the question: it gets no function to compile.
    let other_version = fake_worker(|mut s| {
        read_some(&mut s);
        let _ = s.write_all(b"RYVXDIST\x1a\x00\x02\x00\x00\x00\x00\x00");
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
                (&gone, "0 of 0 "),
                (&gone, "cannot reach the worker"),
                (&silent, "in time"),
                (&hangs_up, "closed"),
                (&garbage, "cut short"),
                (&huge, "over the limit"),
                (&other_version, "protocol version 26"),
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

/// The data files of the entries a worker kept in `dir`, in order.
fn kept_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().is_some_and(|n| n == "data") {
                found.push(p);
            }
        }
    }
    found.sort();
    found
}

/// Waits for the worker to have written `n` entries to `dir` (it writes
/// them once it has answered).
fn wait_for_entries(dir: &Path, n: usize) {
    let started = Instant::now();
    while kept_files(dir).len() != n {
        assert!(started.elapsed() < Duration::from_secs(30), "{} entries, not {n}", kept_files(dir).len());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_worker_keeps_what_it_compiled() {
    let dir = TempDir::new("worker-cache");
    let d = &dir.0;
    let home = d.join("home");
    modules(d, "x86_64");
    let kept = d.join("kept");
    let kept_arg = kept.to_str().unwrap();
    let options = ["--cache", kept_arg, "--cache-life", "ttl=1h"];
    ryvex_jobs(d, &home, Some(1), &["ir", "build", "many.ry-ir", "-O2", "-o", "local"]);
    let same = |out: &str| std::fs::read(d.join(out)).unwrap() == std::fs::read(d.join("local")).unwrap();
    let first = Worker::start_with(&options);
    let build = |out: &str, worker: &Worker| {
        ryvex(d, &home, &["ir", "build", "many.ry-ir", "-O2", "-o", out, "--workers", &worker.address])
    };
    let err = build("first", &first);
    let sent = count(&err, "functions sent");
    assert!(sent >= 6, "{err}");
    assert_eq!(count(&err, "used"), sent, "{err}");
    assert_eq!(first.answered(0), (sent, 0));
    wait_for_entries(&kept, sent);
    // The same functions again: answered from what the worker kept.
    let err = build("second", &first);
    assert_eq!(count(&err, "used"), sent, "{err}");
    assert_eq!((count(&err, "functions sent"), count(&err, "they held")), (0, sent), "{err}");
    first.says(&format!("held {sent} of the {sent} functions"));
    assert!(same("first") && same("second"));
    // Killed: what it kept in the directory outlives it (ttl=1h).
    drop(first);
    let files = kept_files(&kept);
    assert_eq!(files.len(), sent, "{files:?}");
    // Damaged: a byte changed in a third of the entries, a third cut short.
    let mut whole = 0;
    for (i, f) in files.iter().enumerate() {
        let mut bytes = std::fs::read(f).unwrap();
        match i % 3 {
            0 => {
                let at = bytes.len() / 2;
                bytes[at] ^= 0x40;
            }
            1 => bytes.truncate(bytes.len() / 3),
            _ => whole += 1,
        }
        std::fs::write(f, bytes).unwrap();
    }
    let second = Worker::start_with(&options);
    let err = build("third", &second);
    assert_eq!(count(&err, "used"), sent, "{err}");
    assert_eq!(count(&err, "they held"), whole, "{err}");
    assert_eq!(second.answered(0), (sent - whole, 0), "the damaged entries are compiled again");
    assert!(same("third"));
    wait_for_entries(&kept, sent);
    if let Some(ran) = execute(&d.join("third"), "x86_64") {
        assert_eq!(Some(ran), execute(&d.join("local"), "x86_64"));
    }
    // Stopped: the directory is swept, and kept with what it holds, which
    // a later worker takes up whole.
    second.stop();
    assert_eq!(kept_files(&kept).len(), sent);
    let third = Worker::start_with(&options);
    let err = build("fourth", &third);
    assert_eq!((count(&err, "functions sent"), count(&err, "they held")), (0, sent), "{err}");
    assert!(same("fourth"));
    third.stop();
    // A smaller budget: the directory holds no more once swept. The sweep
    // goes from the least recently used, and entries used in the same
    // second go in the order of the directory: a budget below the largest
    // entry may keep nothing, when that entry comes last. One that holds
    // the largest keeps at least one entry, whatever the order.
    let sizes: Vec<u64> = kept_files(&kept).iter().map(|f| f.metadata().unwrap().len()).collect();
    let total: u64 = sizes.iter().sum();
    let budget = (total / 3).max(sizes.iter().copied().max().unwrap_or(0));
    assert!(budget < total, "{sizes:?}");
    let budget_arg = budget.to_string();
    let small = Worker::start_with(&["--cache", kept_arg, "--cache-life", "ttl=1h", "--cache-max", &budget_arg]);
    small.stop();
    let left: u64 = kept_files(&kept).iter().map(|f| f.metadata().unwrap().len()).sum();
    assert!(left <= budget && left > 0, "{left} bytes kept, budget {budget}, entries {sizes:?}");
}

#[test]
fn an_ephemeral_worker_cache_goes_with_its_worker() {
    let dir = TempDir::new("worker-ephemeral");
    let d = &dir.0;
    let home = d.join("home");
    modules(d, "x86_64");
    let kept = d.join("kept");
    let kept_arg = kept.to_str().unwrap();
    let build = |out: &str, worker: &Worker| {
        ryvex(d, &home, &["ir", "build", "more.ry-ir", "-O0", "-o", out, "--workers", &worker.address])
    };
    // A directory that holds something else is refused, and left as it is.
    std::fs::create_dir_all(d.join("mine")).unwrap();
    std::fs::write(d.join("mine/notes"), "mine").unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_ryvex"))
        .args(["worker", "--listen", "127.0.0.1:0", "--cache", d.join("mine").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not a cache"));
    assert!(d.join("mine/notes").is_file());
    // Stopped: the directory is destroyed.
    let worker = Worker::start_with(&["--cache", kept_arg]);
    let err = build("first", &worker);
    let sent = count(&err, "functions sent");
    wait_for_entries(&kept, sent);
    worker.stop();
    assert!(!kept.exists(), "the directory of an ephemeral worker outlives it");
    // Killed: the next worker on the directory finds nothing of it, and
    // destroys it in its turn.
    let killed = Worker::start_with(&["--cache", kept_arg]);
    build("second", &killed);
    wait_for_entries(&kept, sent);
    drop(killed);
    let next = Worker::start_with(&["--cache", kept_arg]);
    let err = build("third", &next);
    assert_eq!(count(&err, "they held"), 0, "{err}");
    assert_eq!(next.answered(0), (sent, 0));
    next.stop();
    assert!(!kept.exists());
    let first = std::fs::read(d.join("first")).unwrap();
    assert!(first == std::fs::read(d.join("second")).unwrap() && first == std::fs::read(d.join("third")).unwrap());
}

/// `ryvex ARGS`, which must refuse: its stderr.
fn refused(args: &[&str], key_variable: Option<&str>) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    command.args(args).env_remove("RYVEX_WORKER_KEY").stdin(Stdio::null()).stdout(Stdio::null());
    if let Some(key) = key_variable {
        command.env("RYVEX_WORKER_KEY", key);
    }
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("ryvex {args:?} does not refuse");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "ryvex {args:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_worker_without_a_key_stays_on_this_machine() {
    let dir = TempDir::new("no-key");
    let d = &dir.0;
    for address in ["0.0.0.0:0", "[::]:0"] {
        let err = refused(&["worker", "--listen", address], None);
        assert!(err.contains("there is no key") && err.contains("--new-key"), "{err}");
    }
    let key = new_key(d, "key");
    // The key has no way around it: a file that is not there or that others
    // read, a variable that names nothing, a key and --trusted-network.
    let missing = d.join("missing").to_str().unwrap().to_string();
    let listen = ["worker", "--listen", "127.0.0.1:0"];
    assert!(refused(&[&listen[..], &["--key", &missing]].concat(), None).contains("missing"));
    assert!(refused(&listen, Some(&missing)).contains("missing"));
    assert!(refused(&listen, Some("")).contains("names no file"));
    let err = refused(&[&listen[..], &["--key", &key, "--trusted-network"]].concat(), None);
    assert!(err.contains("one or the other"), "{err}");
    assert!(refused(&["worker", "--new-key", &key], None).contains("exists"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        let open = new_key(d, "open");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(refused(&[&listen[..], &["--key", &open]].concat(), None).contains("chmod 600"));
    }
    // A build with a key that cannot be read does not build in clear.
    modules(d, "x86_64");
    let module = d.join("one.ry-ir").to_str().unwrap().to_string();
    let out = d.join("out").to_str().unwrap().to_string();
    let build = ["ir", "build", &module, "-o", &out, "--workers", "127.0.0.1:1"];
    assert!(refused(&build, Some(&missing)).contains("missing"));
    assert!(refused(&[&build[..5], &["--key", &key]].concat(), None).contains("with --workers"));
    assert!(!Path::new(&out).exists());
    // On every address with a key, or when the network is said to be
    // trusted.
    let with_key = Worker::start_with(&["--listen", "0.0.0.0:0", "--key", &key]);
    assert!(with_key.address.starts_with("0.0.0.0:"));
    with_key.says("encrypted");
    let trusted = Worker::start_with(&["--listen", "0.0.0.0:0", "--trusted-network"]);
    trusted.says("in clear, for whoever reaches it");
}

/// A build and a worker of which one has no key, or another one: nothing
/// goes in clear, and the build compiles everything itself.
#[test]
fn a_build_and_a_worker_without_the_same_key_refuse_each_other() {
    let dir = TempDir::new("keys");
    let d = &dir.0;
    let home = d.join("home");
    modules(d, "x86_64");
    let (key, other) = (new_key(d, "key"), new_key(d, "other"));
    ryvex(d, &home, &["ir", "build", "more.ry-ir", "-O2", "-o", "local"]);
    let (secure, clear) = (Worker::start_with(&["--key", &key]), Worker::start());
    let build = |worker: &Worker, keys: &[&str]| {
        let args = ["ir", "build", "more.ry-ir", "-O2", "-o", "remote", "--workers", &worker.address];
        let err = ryvex(d, &home, &[&args[..], keys].concat());
        assert!(std::fs::read(d.join("remote")).unwrap() == std::fs::read(d.join("local")).unwrap(), "{err}");
        err
    };
    let err = build(&secure, &["--key", &key]);
    let sent = count(&err, "functions sent");
    assert!(sent > 0 && count(&err, "used") == sent, "{err}");
    for (worker, keys, why) in [
        (&secure, &["--key", &other][..], "its key is not the one here"),
        (&secure, &[], "this worker has a key"),
        (&clear, &["--key", &key], "this worker has no key"),
    ] {
        let err = build(worker, keys);
        assert!(err.contains(why), "{why}: {err}");
        assert_eq!((count(&err, "used"), count(&err, "compiled here")), (0, sent), "{err}");
        worker.says(why);
    }
    assert!(!clear.said.lock().unwrap().iter().any(|l| l.contains(" functions for ")), "a request in clear");
}

/// A key for each machine: the worker serves the builds that have one of its
/// keys, says which, and no longer serves those of a key it is not given.
#[test]
fn a_worker_has_a_key_for_each_machine() {
    let dir = TempDir::new("each-key");
    let d = &dir.0;
    std::fs::write(d.join("f.c"), "int f(int x) { return x * 5; }\n").unwrap();
    let keys = ["one", "two", "three"].map(|name| new_key(d, name));
    let build = |worker: &Worker, key: &str| {
        let options = ["-O2", "-c", "f.c", "-o", "f.o", "--workers", &worker.address, "--key", key];
        let (ok, said) = cc(d, None, true, &options);
        assert!(ok, "{said}");
        said
    };
    let worker = Worker::start_with(&["--key", &keys[0], "--key", &keys[1]]);
    worker.says("one of its 2 keys");
    assert!(build(&worker, &keys[0]).contains("compiled by"));
    assert!(worker.says("a unit for").contains(&format!("(the key {})", keys[0])));
    // What it made for one is there for the other.
    assert!(build(&worker, &keys[1]).contains("held its object"));
    assert!(worker.says("held the unit").contains(&format!("(the key {})", keys[1])));
    assert!(build(&worker, &keys[2]).contains("its key is not the one here"));
    let worker = Worker::start_with(&["--key", &keys[1]]);
    assert!(build(&worker, &keys[0]).contains("its key is not the one here"));
    assert!(build(&worker, &keys[1]).contains("compiled by"));
}

/// What a build compiles itself is found by another one, which has nothing
/// but the workers in common with it.
#[test]
fn a_second_machine_finds_what_the_first_compiled() {
    let dir = TempDir::new("shared");
    let d = &dir.0;
    modules(d, "x86_64");
    let key = new_key(d, "key");
    ryvex(d, &d.join("home"), &["ir", "build", "many.ry-ir", "-O2", "-o", "local"]);
    let build = |home: &str, worker: &Worker, extra: &[&str]| {
        let args = ["ir", "build", "many.ry-ir", "-O2", "-o", home, "--workers", &worker.address, "--key", &key];
        let err = ryvex(d, &d.join(format!("home-{home}")), &[&args[..], extra].concat());
        assert!(std::fs::read(d.join(home)).unwrap() == std::fs::read(d.join("local")).unwrap(), "{err}");
        err
    };
    let kept = d.join("kept");
    let options = ["--key", &key, "--cache", kept.to_str().unwrap(), "--cache-life", "ttl=1h"];
    let worker = Worker::start_with(&options);
    // The first compiles half of it in its own threads.
    let err = build("first", &worker, &["--jobs", "3"]);
    let (sent, used) = (count(&err, "functions sent"), count(&err, "used"));
    let (_, from_worker) = (count(&err, "they held"), worker.answered(0).0);
    let given = sent - from_worker;
    assert!(sent == used && from_worker > 0 && given > 0, "{err}");
    assert!(err.contains(&format!(", {given} given to it")), "{err}");
    worker.says(&format!("keeps {given} of the {given} functions"));
    wait_for_entries(&kept, sent);
    // The second finds all of it, also from another worker on the same
    // directory.
    let err = build("second", &worker, &[]);
    assert_eq!((count(&err, "functions sent"), count(&err, "they held")), (0, sent), "{err}");
    worker.stop();
    let worker = Worker::start_with(&options);
    let err = build("third", &worker, &["--jobs", "1"]);
    assert_eq!((count(&err, "functions sent"), count(&err, "they held")), (0, sent), "{err}");
    // A worker that keeps its own code only is given nothing.
    let own = Worker::start_with(&["--key", &key, "--own-code-only"]);
    let err = build("fourth", &own, &["--jobs", "3"]);
    assert!(!err.contains("given to it"), "{err}");
    let compiled = own.answered(0).0;
    let err = build("fifth", &own, &[]);
    assert_eq!((count(&err, "functions sent"), count(&err, "they held")), (sent - compiled, compiled), "{err}");
}

/// `scripts/two_machines.py`: a worker and two builds in network stacks of
/// their own, joined by virtual cards, where Linux lets this test make them
/// (as root).
#[test]
fn builds_between_separate_network_stacks() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/two_machines.py");
    let out = match Command::new("python3").arg(script).arg(env!("CARGO_BIN_EXE_ryvex")).output() {
        Ok(out) => out,
        Err(e) => return eprintln!("no python3 ({e}): not tried"),
    };
    let said = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(77) => eprintln!("{said}"),
        code => assert_eq!(code, Some(0), "{said}"),
    }
}

/// `ryvex cc ARGS` in `dir`, the workers and the explanations of the
/// environment being those given: its status and its stderr.
fn cc(dir: &Path, workers: Option<&str>, explain: bool, args: &[&str]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    command.arg("cc").args(args).current_dir(dir).env("RYVEX_HOME", dir.join("home"));
    for name in ["RYVEX_CACHE", "RYVEX_WORKER_KEY", "RYVEX_WORKERS", "RYVEX_EXPLAIN"] {
        command.env_remove(name);
    }
    if let Some(workers) = workers {
        command.env("RYVEX_WORKERS", workers);
    }
    if explain {
        command.env("RYVEX_EXPLAIN", "1");
    }
    let out = command.output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

const UNIT: &str = "#include \"unit.h\"\n\
    struct point { int x; double y; };\n\
    static const char *names[] = {\"zero\", \"one\", __FILE__};\n\
    _Thread_local int seen;\n\
    /* a comment */\n\
    static double norm(struct point p) { return p.x * p.x + p.y * p.y; }\n\
    int choose(int n) {\n\
        switch (n) { case 0: return 7; case 1: return 9; case 2: return 1; case 3: return 4; case 4: return 8; }\n\
        return TWICE(n);\n\
    }\n\
    double sum(struct point *p, int n) {\n\
        double s = 0;\n\
        for (int i = 0; i < n; i++) { seen++; s += norm(p[i]); }\n\
        return s;\n\
    }\n\
    const char *name(int n) { return names[n % 3]; }\n";

/// The units of `ryvex cc` that workers compile: the same objects as here,
/// with every kind of option, for every system. The worker reads none of
/// the files; the second time it holds them; an edit of a comment changes
/// nothing for it, but the lines with `-g`.
#[test]
fn units_of_c_are_those_of_a_local_build() {
    let dir = TempDir::new("units");
    let d = &dir.0;
    std::fs::write(d.join("unit.h"), "#define TWICE(x) ((x) + (x))\n").unwrap();
    std::fs::write(d.join("unit.c"), UNIT).unwrap();
    let key = new_key(d, "key");
    let worker = Worker::start_with(&["--key", &key]);
    let mut object = 0;
    let mut same = |options: &[&str], edited: bool| {
        object += 1;
        let (here, there) = (format!("here-{object}.o"), format!("there-{object}.o"));
        let args = |out| [options, &["-c", "unit.c", "-MD", "-MF", "deps", "-o", out]].concat();
        let (ok, said) = cc(d, None, false, &args(&here));
        assert!(ok && said.is_empty(), "{options:?}: {said}");
        let rule = std::fs::read_to_string(d.join("deps")).unwrap();
        let workers = [&args(&there)[..], &["--workers", &worker.address, "--key", &key]].concat();
        for how in if edited { ["held its object"; 2] } else { ["compiled by", "held its object"] } {
            let (ok, said) = cc(d, None, true, &workers);
            assert!(ok && said.contains(how) && said.lines().count() == 1, "{options:?}: {how}: {said}");
            let (a, b) = (std::fs::read(d.join(&here)).unwrap(), std::fs::read(d.join(&there)).unwrap());
            assert!(a == b, "{options:?}: another object");
            assert_eq!(std::fs::read_to_string(d.join("deps")).unwrap().replace("there", "here"), rule);
        }
    };
    let mut all: Vec<Vec<&str>> = vec![
        vec![],
        vec!["-O1", "-g"],
        vec!["-O2", "-fPIC", "-fvisibility=hidden"],
        vec!["-O2", "-fPIC", "-ftls-model=initial-exec", "-g"],
        vec!["-Os", "-fstack-protector-all", "-fcf-protection=full"],
        vec!["-O2", "-mavx2", "-ffp-contract=fast", "-fno-strict-aliasing"],
        vec!["-O2", "-fno-omit-frame-pointer", "-mno-red-zone", "-fno-jump-tables", "-fwrapv"],
        vec!["-O2", "-fsanitize=undefined", "-ffunction-sections"],
    ];
    let targets = [
        "aarch64-linux-gnu",
        "i686-linux-gnu",
        "riscv64-linux-gnu",
        "s390x-linux-gnu",
        "mips64-linux-gnuabi64",
        "arm64-apple-macosx11.0.0",
        "x86_64-pc-windows-msvc",
    ];
    let named: Vec<String> = targets.iter().map(|t| format!("--target={t}")).collect();
    all.extend(named.iter().map(|t| vec!["-O2", t]));
    for options in &all {
        same(options, false);
    }
    std::fs::write(d.join("unit.c"), UNIT.replace("a comment", "another")).unwrap();
    same(&["-O2", "-fPIC", "-fvisibility=hidden"], true);
    std::fs::write(d.join("unit.c"), UNIT.replace("a comment", "two\nlines")).unwrap();
    same(&["-O2", "-fPIC", "-fvisibility=hidden"], true);
    same(&["-O1", "-g"], false);
    // What it says is of this machine alone: no path of a file is read.
    std::fs::remove_file(d.join("unit.h")).unwrap();
    let (ok, said) = cc(d, Some(&worker.address), true, &["-c", "unit.c"]);
    assert!(!ok && said.contains("unit.h"), "{said}");
}

/// What is wrong is said here, as without workers; so are the warnings.
/// The assembly out of the functions and the programs of several files are
/// put together here.
#[test]
fn units_of_c_keep_what_is_said_and_linked_here() {
    let dir = TempDir::new("units-said");
    let d = &dir.0;
    let worker = Worker::start();
    for (name, text, ok) in [
        ("wrong.c", "int f(void) {\n  return missing;\n}\n", false),
        ("warned.c", "int *f(long *p) {\n  return p;\n}\n", true),
    ] {
        std::fs::write(d.join(name), text).unwrap();
        let (status, here) = cc(d, None, false, &["-O2", "-c", name, "-o", "here.o"]);
        assert_eq!(status, ok, "{here}");
        assert!(!here.is_empty(), "{name}: nothing said");
        let (status, there) = cc(d, Some(&worker.address), false, &["-O2", "-c", name, "-o", "there.o"]);
        assert_eq!((status, &there), (ok, &here));
        if ok {
            assert!(std::fs::read(d.join("here.o")).unwrap() == std::fs::read(d.join("there.o")).unwrap());
        }
        worker.says("left to the build");
    }
    std::fs::write(
        d.join("one.c"),
        "asm(\".globl two\\ntwo: .long 40\");\nextern int two; int g(void) { return two; }\n",
    )
    .unwrap();
    std::fs::write(d.join("main.c"), "int g(void); int main(void) { return g() + 2; }\n").unwrap();
    for workers in [None, Some(&*worker.address)] {
        let program = d.join(if workers.is_some() { "there" } else { "here" });
        let (ok, said) = cc(d, workers, true, &["-O2", "one.c", "main.c", "-o", program.to_str().unwrap()]);
        assert!(ok, "{said}");
        assert_eq!(said.matches("compiled by").count(), if workers.is_some() { 2 } else { 0 }, "{said}");
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(Command::new(&program).status().unwrap().code(), Some(42));
        }
    }
    assert!(std::fs::read(d.join("here")).unwrap() == std::fs::read(d.join("there")).unwrap());
}

/// Workers that are gone, that answer garbage or that die leave the unit to
/// the build. Those of `RYVEX_WORKERS` do it without a word: a script that
/// tries a compiler reads what it says.
#[test]
fn units_of_c_do_without_workers_that_fail() {
    let dir = TempDir::new("units-fail");
    let d = &dir.0;
    std::fs::write(d.join("f.c"), "int f(int x) { return x * 3; }\n").unwrap();
    cc(d, None, false, &["-O2", "-c", "f.c", "-o", "here.o"]);
    let gone = "127.0.0.1:1".to_string();
    let garbage = fake_worker(|mut s| {
        read_some(&mut s);
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    });
    let closes = fake_worker(|mut s| {
        read_some(&mut s);
    });
    // Free, and then nothing; an object that is not that of the unit.
    let promises = fake_worker(|mut s| {
        if read_some(&mut s) == 10 {
            let _ = s.write_all(b"RYVXDIST\x19\x00\x0b\x00\x01\x00\x00\x00\x01");
        }
    });
    let lies = fake_worker(|mut s| {
        let _ = if read_some(&mut s) == 10 {
            s.write_all(b"RYVXDIST\x19\x00\x0b\x00\x01\x00\x00\x00\x01")
        } else {
            let answer = [&[1u8][..], &[b'0'; 64], &[1, 7, 0]].concat();
            s.write_all(&[&b"RYVXDIST\x19\x00\x0d\x00\x44\x00\x00\x00"[..], &answer].concat())
        };
    });
    for (what, address) in
        [("gone", gone), ("garbage", garbage), ("closes", closes), ("promises", promises), ("lies", lies)]
    {
        for named in [true, false] {
            let args = ["-O2", "-c", "f.c", "-o", "there.o"];
            let (ok, said) = if named {
                cc(d, None, false, &[&args[..], &["--workers", &address]].concat())
            } else {
                cc(d, Some(&address), false, &args)
            };
            assert!(ok && said.contains(&address) == named && (named || said.is_empty()), "{what}: {said}");
            assert!(std::fs::read(d.join("here.o")).unwrap() == std::fs::read(d.join("there.o")).unwrap(), "{what}");
            std::fs::remove_file(d.join("there.o")).unwrap();
        }
    }
    // One that compiles already as much as it can.
    let busy = fake_worker(|mut s| {
        assert_eq!(read_some(&mut s), 10, "a unit for a worker that is busy");
        let _ = s.write_all(b"RYVXDIST\x19\x00\x0b\x00\x01\x00\x00\x00\x00");
    });
    let (ok, said) = cc(d, Some(&busy), true, &["-O2", "-c", "f.c", "-o", "there.o"]);
    assert!(ok && said.contains("no worker is free"), "{said}");
    // Two workers, of which one is gone.
    let worker = Worker::start();
    let two = format!("127.0.0.1:1,{}", worker.address);
    let (ok, said) = cc(d, Some(&two), true, &["-O2", "-c", "f.c", "-o", "there.o"]);
    assert!(ok && said.contains("compiled by"), "{said}");
    let (ok, said) = cc(d, None, false, &["-c", "f.c", "--jobs", "2"]);
    assert!(!ok && said.contains("make -jN"), "{said}");
}

/// The C++ is read here, by clang++, and its LLVM IR compiled by a worker:
/// the object is the one made here, with `-g` too. What has assembly out of
/// its functions is made here: it may read files.
#[test]
fn units_of_cpp_are_those_of_a_local_build() {
    let tool = |name: &str| Command::new(name).arg("--version").output().is_ok_and(|o| o.status.success());
    if !cfg!(target_os = "linux") || !tool("clang++") {
        eprintln!("clang++ is missing, or the host is not Linux: skipped");
        return;
    }
    let dir = TempDir::new("units-cpp");
    let d = &dir.0;
    let source = "struct Counter { int n; ~Counter() { ++left; } static int left; };\n\
        int Counter::left = 0;\n\
        template <class T> T twice(T x) { return x + x; }\n\
        int guarded(int n) {\n\
          Counter c{n};\n\
          try { if (n > 2) throw n; } catch (int e) { return twice(e) + Counter::left; }\n\
          return c.n;\n\
        }\n";
    std::fs::write(d.join("a.cpp"), source).unwrap();
    std::fs::write(d.join("b.cpp"), "asm(\".globl b\\nb: .long 7\");\nextern \"C\" int b; int g() { return b; }\n")
        .unwrap();
    let worker = Worker::start();
    let cxx = |workers: Option<&str>, args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        command.args(["c++", "--compiler", "ryvex", "--explain"]).args(args);
        command.current_dir(d).env("RYVEX_HOME", d.join("home"));
        for name in ["RYVEX_CACHE", "RYVEX_WORKER_KEY", "RYVEX_WORKERS"] {
            command.env_remove(name);
        }
        if let Some(workers) = workers {
            command.env("RYVEX_WORKERS", workers);
        }
        let out = command.output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {said}");
        said
    };
    for options in [&["-O0"][..], &["-O2"], &["-O2", "-fPIC", "-g"], &["-O1", "-fno-omit-frame-pointer"]] {
        cxx(None, &[options, &["-c", "a.cpp", "-o", "here.o"]].concat());
        for how in ["compiled by", "held its object"] {
            let said = cxx(Some(&worker.address), &[options, &["-c", "a.cpp", "-o", "there.o"]].concat());
            assert!(said.contains(how), "{options:?}: {how}: {said}");
            let same = std::fs::read(d.join("here.o")).unwrap() == std::fs::read(d.join("there.o")).unwrap();
            assert!(same, "{options:?}: another object");
        }
    }
    cxx(None, &["-O2", "-c", "b.cpp", "-o", "here.o"]);
    let said = cxx(Some(&worker.address), &["-O2", "-c", "b.cpp", "-o", "there.o"]);
    assert!(said.contains("compiled here"), "{said}");
    assert!(std::fs::read(d.join("here.o")).unwrap() == std::fs::read(d.join("there.o")).unwrap());
}

/// A module that a worker optimizes and compiles for the backend of rustc
/// ([`ryvex_remote::module`]), an executable of its own that has only the
/// sources in common with the worker: the module and the code of each
/// function are those made here. A worker that is another, or that is gone,
/// leaves them to the build.
#[test]
fn modules_are_compiled_for_another_executable() {
    use ryvex_codegen::{Backend, Target, layout, pic};
    let text = r#"export data mut @kept align 8 = "\x05\x00\x00\x00\x00\x00\x00\x00"

fn @sq(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  store v0, v1
  jump b1
b1:
  v3:i64 = load v1 typed i64
  v4:i64 = load v1 typed i64
  v5:i64 = mul nsw v3, v4
  ret v5
b2:
  v6:i64 = iconst 0
  ret v6
b3:
  trap
}

export fn @sum(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:ptr = slot 8, 8
  v3:ptr = slot 8, 8
  v4:ptr = slot 8, 8
  v5:ptr = slot 8, 8
  store v0, v2
  store v1, v3
  jump b1
b1:
  v8:i64 = iconst 0
  store v8, v4
  v10:i64 = iconst 0
  store v10, v5
  jump b2
b2:
  v12:i64 = load v5 typed i64
  v13:i64 = load v3 typed i64
  v14:i8 = icmp slt v12, v13
  br v14, b3, b5
b3:
  v15:ptr = load v2 typed ptr
  v16:i64 = load v5 typed i64
  v17:i64 = iconst 8
  v18:i64 = mul v16, v17
  v19:i64 = bitcast v15
  v20:i64 = add v19, v18
  v21:ptr = bitcast v20
  v22:i64 = load v21 typed i64
  v23:i64 = call @sq(v22)
  v24:i64 = load v4 typed i64
  v25:i64 = add nsw v24, v23
  store v25, v4 typed i64
  jump b4
b4:
  v27:i64 = load v5 typed i64
  v28:i64 = iconst 1
  v29:i64 = add nsw v27, v28
  store v29, v5 typed i64
  jump b2
b5:
  v31:i64 = load v4 typed i64
  v32:ptr = addr @kept
  v33:i64 = load v32 typed i64
  v34:i64 = add nsw v31, v33
  ret v34
b6:
  trap
b7:
  trap
b8:
  trap
b9:
  trap
b10:
  v35:i64 = iconst 0
  ret v35
b11:
  trap
}
"#;
    let bare = ryvex_ir::parse::module(text).unwrap();
    // The same with what a debugger is told of it: the lines, and the marks.
    let mut marked = bare.clone();
    for f in &mut marked.functions {
        for (i, d) in f.insts.iter_mut().enumerate() {
            d.site = ryvex_ir::Site { line: i as u32 + 10, scope: 0 };
        }
        for b in f.block_ids().collect::<Vec<_>>() {
            f.block_mut(b).site = ryvex_ir::Site { line: b.0 + 500, scope: 0 };
        }
        let first = f.block(f.entry()).insts.iter().position(|&v| !matches!(f.inst(v), ryvex_ir::Inst::Param(_)));
        let mark = f.add_inst(ryvex_ir::Inst::Debug(1, ryvex_ir::DebugValue::Declared), None);
        f.block_mut(ryvex_ir::Block(0)).insts.insert(first.unwrap(), mark);
    }
    let lines = |m: &ryvex_ir::Module| -> Vec<u32> {
        let of = |f: &ryvex_ir::Function| -> Vec<u32> {
            f.insts.iter().map(|d| d.site.line).chain(f.blocks.iter().map(|b| b.site.line)).collect()
        };
        m.functions.iter().flat_map(of).collect()
    };
    let worker = Worker::start();
    let workers = |address: &str| {
        let options = ryvex_remote::frame::take_options(&mut vec!["--workers".into(), address.into()]).unwrap();
        ryvex_remote::units::Workers::new(options.unwrap(), false, false)
    };
    let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    for (name, backend) in [("x86_64-linux", &ryvex_x64::X64 as &dyn Backend), ("aarch64-linux", &ryvex_a64::A64)] {
        let target = Target::parse(name).unwrap();
        let levels = [(0, ryvex_opt::Level::O0), (2, ryvex_opt::Level::O2)];
        for ((level, of), mapped) in levels.into_iter().flat_map(|l| [(l, false), (l, true)]) {
            let _layout = layout::scoped(layout::for_build(level).unwrap());
            let module = if mapped { &marked } else { &bare };
            for model in [pic::Model::Static, pic::Model::Pic] {
                pic::with(pic::Position::new(model, ["kept".to_string()]), || {
                    // The object, and what is told of its code.
                    let compiled = |m: &ryvex_ir::Module| {
                        if mapped {
                            let mut maps = vec![];
                            let compile = |m: &ryvex_ir::Module| backend.compile(m);
                            let write = |_: &ryvex_codegen::Object, all: &[ryvex_codegen::srcmap::FunctionMap]| {
                                maps = all.to_vec();
                                vec![]
                            };
                            let object = ryvex_debug::marks::object_with(m, target, &compile, write).unwrap();
                            assert_eq!(maps.len(), m.functions.len());
                            return (object, maps);
                        }
                        let object = backend.compile(m).unwrap();
                        (ryvex_codegen::elf::write_object(&object).unwrap(), vec![])
                    };
                    let mut here = module.clone();
                    ryvex_opt::optimize_for(&mut here, of, target.arch.data_layout());
                    let local = compiled(&here);
                    let by = |address: &str| {
                        ryvex_remote::module::compile(&workers(address), module, target, level, true, mapped, "a crate")
                    };
                    // Made, then held.
                    for _ in 0..2 {
                        let (there, code) = by(&worker.address).expect("the worker compiles it");
                        assert_eq!(there.to_string(), here.to_string(), "{name} -O{level}");
                        assert_eq!(lines(&there), lines(&here), "{name} -O{level}");
                        assert_eq!(lines(&there).iter().any(|&l| l > 0), mapped, "{name} -O{level}");
                        let code = std::rc::Rc::new(code);
                        let object = ryvex_ir::reuse::with(code.clone(), || compiled(&there));
                        assert_eq!(code.missed(), 0, "{name} -O{level}");
                        assert!(object == local, "{name} -O{level}: another object");
                    }
                    assert!(by(&gone).is_none());
                });
            }
        }
    }
    // Another build of RYVEX, and a request that is not whole.
    let target = Target::parse("x86_64-linux").unwrap();
    let mut unit = ryvex_remote::module::ModuleUnit::new(&marked, target, 2, true, true);
    assert!(unit.origin.check().is_ok());
    let bytes = unit.to_bytes();
    assert_eq!(ryvex_remote::module::ModuleUnit::from_bytes(&bytes), Ok(unit.clone()));
    for end in 0..bytes.len() {
        assert!(ryvex_remote::module::ModuleUnit::from_bytes(&bytes[..end]).is_err(), "{end}");
    }
    unit.origin.fingerprint = unit.origin.fingerprint.chars().rev().collect();
    assert!(unit.origin.check().unwrap_err().contains("another version or another build"));
}
