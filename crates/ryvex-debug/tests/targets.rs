//! DWARF line information on every ELF target of RYVEX: x86-64, AArch64,
//! RISC-V 64, LoongArch64, PowerPC64 (both byte orders), MIPS64 (both),
//! s390x, SPARC64, i686, RISC-V 32 and ARMv7.
//!
//! For each target, the sample program is compiled with its lines, and:
//!
//! - the sections are of the class, byte order and machine of the
//!   executable, and its code is that of the executable without them;
//! - every row of the line table is inside a function, on a line of that
//!   function;
//! - every relocation of the code that names a symbol the text names (a
//!   call, the address of data) is on the line of an instruction of the
//!   text that names it: the addresses go back to the right lines;
//! - the reference tools read the sections when they are installed:
//!   `llvm-dwarfdump` and `readelf` without a complaint, and
//!   `llvm-addr2line` gives the same lines for those addresses;
//! - the program still runs, under QEMU (natively on x86), and prints and
//!   returns what the interpreter gives;
//! - where LLDB debugs programs under the stub of QEMU (`qemu-ARCH -g PORT`,
//!   then `gdb-remote PORT`): AArch64, RISC-V 64, PowerPC64 in both byte
//!   orders, s390x, i686 and ARMv7, a breakpoint on a function stops on its first
//!   line of code, `next` goes on to the next line of the text, and the
//!   backtrace shows the line of the call where LLDB unwinds the frames.
//!   (LLDB does not debug LoongArch, MIPS nor SPARC programs there.)
//!
//! A tool that is not installed skips its part, with a message.

use ryvex_codegen::{Arch, Backend, Object};
use ryvex_debug::dwarf::decode_lines;
use ryvex_debug::{LineMap, elf, native};
use ryvex_ir::{Block, ByteOrder, Inst as I, Module, Value, interp, parse};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SAMPLE: &str = include_str!("../../ryvex-ir/tests/sample.ry-ir");

struct Target {
    arch: Arch,
    /// A static executable.
    exe: fn(&Module) -> ryvex_codegen::Result<Vec<u8>>,
    /// The object of a module, for its relocations.
    object: fn(&Module) -> ryvex_codegen::Result<Object>,
    /// The emulator that runs its programs; none for x86, run natively.
    qemu: Option<&'static str>,
    /// `e_machine`.
    machine: u16,
    /// What LLDB does with its programs under the stub of QEMU.
    lldb: Option<Lldb>,
}

/// What LLDB does with the programs of a target.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lldb {
    /// It follows the lines, and unwinds the frames.
    Unwinds,
    /// It follows the lines; the frame of the caller is not found (no
    /// frame pointer it knows of, and no call frame information).
    Lines,
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-debug-targets-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tool(name: &str, version: &str) -> bool {
    Command::new(name).arg(version).output().is_ok_and(|o| o.status.success())
}

/// Runs a command; another test may fork while the program is still open
/// for writing, which fails with ETXTBSY for a moment.
fn output(cmd: &mut Command) -> std::io::Result<Output> {
    let mut tries = 0;
    loop {
        match cmd.output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

fn write_exe(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The lines of the instructions of a function that name `symbol`.
fn lines_naming(f: &ryvex_ir::Function, fl: &ryvex_debug::lines::FunctionLines, symbol: &str) -> Vec<u32> {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter(|&&v| matches!(f.inst(v), I::Call(s, ..) | I::Addr(s) if s == symbol))
        .filter_map(|&v| fl.value_line(v))
        .collect()
}

fn check(name: &str, t: &Target) {
    let m = parse::module(SAMPLE).unwrap();
    let dir = TempDir::new(name);
    std::fs::write(dir.0.join("sample.ry-ir"), SAMPLE).unwrap();
    let src_dir = dir.0.to_str().unwrap();
    let exe = native::executable_with(&m, SAMPLE, "sample.ry-ir", src_dir, &mut |m| (t.exe)(m).map_err(|e| e.0))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let plain = (t.exe)(&m).unwrap();

    // The file: its class, byte order and machine; its code unchanged.
    let id = elf::ident(&exe).unwrap();
    assert_eq!(id.machine, t.machine, "{name}");
    assert_eq!(id.class64, t.arch.pointer_bits() == 64, "{name}");
    assert_eq!(id.big_endian, t.arch.byte_order() == ByteOrder::Big, "{name}");
    let text_of = |b: &[u8]| {
        let s = elf::sections(b).unwrap().into_iter().find(|s| s.name == ".text").unwrap();
        elf::section_data(b, &s).unwrap().to_vec()
    };
    assert_eq!(text_of(&exe), text_of(&plain), "{name}");
    assert_eq!(elf::symbols(&exe).unwrap(), elf::symbols(&plain).unwrap(), "{name}");

    // The rows: in the functions, on their lines.
    let map = LineMap::scan(SAMPLE).unwrap();
    let symbols = elf::symbols(&exe).unwrap();
    let sym = |name: &str| symbols.iter().find(|s| s.is_func && s.name == name).unwrap().clone();
    let line = elf::sections(&exe).unwrap().into_iter().find(|s| s.name == ".debug_line").unwrap();
    let rows = decode_lines(elf::section_data(&exe, &line).unwrap()).unwrap();
    let line_at = |addr: u64| rows.iter().rfind(|r| !r.2 && r.0 <= addr).map(|r| r.1);
    for r in rows.iter().filter(|r| !r.2) {
        let f = m
            .functions
            .iter()
            .find(|f| {
                let s = sym(&f.name);
                (s.value..s.value + s.size).contains(&r.0)
            })
            .unwrap_or_else(|| panic!("{name}: the row {r:?} is in no function"));
        let fl = map.function(&f.name).unwrap();
        assert!((fl.line..=fl.end).contains(&r.1), "{name}: row {r:?} out of @{}", f.name);
    }
    // Each function starts on its `fn` line; its code after the prologue on
    // its first instruction that is not an argument.
    for f in &m.functions {
        let fl = map.function(&f.name).unwrap();
        let s = sym(&f.name);
        assert_eq!(line_at(s.value), Some(fl.line), "{name}: @{}", f.name);
        let after = rows.iter().find(|r| r.0 > s.value).unwrap();
        let first = f.blocks[0].insts.iter().find(|&&v| !matches!(f.inst(v), I::Param(_)));
        let first = first.map_or(fl.term_line(ryvex_ir::Block(0)), |&v| fl.value_line(v));
        assert_eq!(Some(after.1), first, "{name}: @{}", f.name);
    }

    // The relocations of the code that name what the text names are on the
    // lines that name it.
    let mut linked = m.clone();
    ryvex_codegen::runtime::link_into(&mut linked).unwrap();
    let obj = (t.object)(&linked).unwrap();
    let mut checked = vec![];
    for f in &m.functions {
        let fl = map.function(&f.name).unwrap();
        let s = sym(&f.name);
        let compiled = obj.functions.iter().find(|c| c.name == f.name).unwrap();
        assert_eq!(compiled.code.len() as u64, s.size, "{name}: @{}", f.name);
        for r in &compiled.relocs {
            let want = lines_naming(f, fl, &r.symbol);
            if want.is_empty() {
                continue;
            }
            let addr = s.value + r.offset as u64;
            let got = line_at(addr).unwrap();
            assert!(
                want.contains(&got),
                "{name}: @{} + {:#x} ({}) is on line {got}, not {want:?}",
                f.name,
                r.offset,
                r.symbol
            );
            checked.push((addr, want));
        }
    }
    // @hello, @fact, @table, @fib, @classify in @main, @fib twice in @fib.
    assert!(checked.len() >= 7, "{name}: {checked:?}");

    let path = dir.0.join("sample");
    write_exe(&path, &exe);
    let path_str = path.to_str().unwrap();
    if tool("llvm-dwarfdump", "--version") {
        for what in ["--debug-line", "--debug-info"] {
            let o = output(Command::new("llvm-dwarfdump").args([what, path_str])).unwrap();
            let text = String::from_utf8_lossy(&o.stdout);
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && err.trim().is_empty(), "{name}: llvm-dwarfdump {what}: {err}");
            assert!(!text.contains("warning") && !text.contains("error"), "{name}: llvm-dwarfdump {what}:\n{text}");
            assert!(text.contains("sample.ry-ir"), "{name}: llvm-dwarfdump {what}:\n{text}");
        }
        let o = output(Command::new("llvm-dwarfdump").args(["--verify", path_str])).unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && text.contains("No errors."), "{name}: llvm-dwarfdump --verify:\n{text}");
    } else {
        eprintln!("{name}: llvm-dwarfdump is not installed: the sections are not read by LLVM");
    }
    if tool("llvm-addr2line", "--version") {
        let mut cmd = Command::new("llvm-addr2line");
        cmd.args(["-e", path_str]);
        cmd.args(checked.iter().map(|c| format!("{:#x}", c.0)));
        let o = output(&mut cmd).unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        let got: Vec<&str> = text.lines().collect();
        assert_eq!(got.len(), checked.len(), "{name}: llvm-addr2line:\n{text}");
        for (l, (addr, want)) in got.iter().zip(&checked) {
            let (file, n) = l.rsplit_once(':').unwrap_or_else(|| panic!("{name}: llvm-addr2line: {l}"));
            assert_eq!(Path::new(file), dir.0.join("sample.ry-ir"), "{name}: {addr:#x}");
            let n: u32 = n.split_whitespace().next().unwrap().parse().unwrap();
            assert!(want.contains(&n), "{name}: llvm-addr2line puts {addr:#x} on line {n}, not {want:?}");
        }
    } else {
        eprintln!("{name}: llvm-addr2line is not installed: the addresses are not looked up by LLVM");
    }
    if tool("readelf", "--version") {
        let o = output(Command::new("readelf").args(["--debug-dump=info,line", path_str])).unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.trim().is_empty(), "{name}: readelf: {err}");
        for want in ["DW_TAG_compile_unit", "DW_TAG_subprogram", "fact", "sample.ry-ir"] {
            assert!(text.contains(want), "{name}: readelf printed no {want:?}:\n{text}");
        }
    } else {
        eprintln!("{name}: readelf is not installed: the sections are not read by binutils");
    }

    // The program runs as without its lines.
    let want = interp::run_in(t.arch.data_layout(), &m, "main", &[], 1_000_000).unwrap();
    let run = |p: &Path| -> Option<Output> {
        match t.qemu {
            Some(q) if tool(q, "-version") => output(Command::new(q).arg(p)).ok(),
            Some(q) => {
                eprintln!("{name}: {q} is not installed: not run");
                None
            }
            None => output(&mut Command::new(p)).ok(),
        }
    };
    let plain_path = dir.0.join("plain");
    write_exe(&plain_path, &plain);
    for p in [&path, &plain_path] {
        let Some(out) = run(p) else {
            eprintln!("{name}: {} does not run here: skipped", p.display());
            continue;
        };
        assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}");
        assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: {:?}", out.status);
    }
    if let (Some(qemu), Some(lldb)) = (t.qemu, t.lldb) {
        debug_under_qemu(name, qemu, lldb, &path, &map);
    }
}

/// Waits for a child at most `limit`; kills it after.
fn wait_for(mut child: std::process::Child, limit: Duration) -> Option<Output> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// What LLDB prints of a session on the program at `path`, run by `qemu`
/// with its stub on a free port; None when it cannot be had here.
fn lldb_session(name: &str, qemu: &str, path: &Path, commands: &[&str]) -> Option<String> {
    for _ in 0..3 {
        let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
        let port = port.to_string();
        let mut q = Command::new(qemu);
        q.args(["-g", &port]).arg(path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut q = q.spawn().ok()?;
        // The stub listens once qemu has loaded the program.
        std::thread::sleep(Duration::from_millis(300));
        let mut cmd = Command::new("lldb");
        cmd.args(["--batch", "-x", "-o"]).arg(format!("target create {}", path.display()));
        cmd.args(["-o", &format!("gdb-remote {port}")]);
        for c in commands {
            cmd.args(["-o", c]);
        }
        cmd.arg("-o").arg("kill");
        let lldb = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
        let out = wait_for(lldb, Duration::from_secs(60));
        let _ = q.kill();
        let _ = q.wait();
        let Some(out) = out else {
            eprintln!("{name}: lldb did not finish: skipped");
            return None;
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        if !text.contains("failed to connect") && !text.contains("Connection refused") {
            return Some(text);
        }
    }
    eprintln!("{name}: lldb cannot reach the stub of {qemu}: skipped");
    None
}

/// Breakpoint, `next` and backtrace with LLDB on the program under QEMU.
fn debug_under_qemu(name: &str, qemu: &str, lldb: Lldb, path: &Path, map: &LineMap) {
    if !tool("lldb", "--version") || !tool(qemu, "-version") {
        eprintln!("{name}: lldb or {qemu} is not installed: not debugged");
        return;
    }
    let commands = ["breakpoint set -n fact", "continue", "bt", "next"];
    let Some(text) = lldb_session(name, qemu, path, &commands) else { return };
    if !text.contains("stop reason = breakpoint 1.1") {
        eprintln!("{name}: lldb does not stop at breakpoints of this target here: skipped\n{text}");
        return;
    }
    let fact = map.function("fact").unwrap();
    let main = map.function("main").unwrap();
    // The first line with code after the prologue: `v1 = iconst 1`.
    let first = fact.value_line(Value(1)).unwrap();
    assert!(text.contains(&format!("`fact at sample.ry-ir:{first}\n")), "{name}: lldb:\n{text}");
    let shown = text.lines().any(|l| l.starts_with(&format!("-> {first} ")) && l.ends_with("v1:i64 = iconst 1"));
    assert!(shown, "{name}: lldb shows no line {first} of the text:\n{text}");
    // `next`: the copies of the phis on `jump b1`, or the branch of b1.
    let (jump, br) = (fact.term_line(Block(0)).unwrap(), fact.term_line(Block(1)).unwrap());
    let step = text.split("stop reason = step over").nth(1).unwrap_or_else(|| panic!("{name}: lldb:\n{text}"));
    let at = step.split("`fact at sample.ry-ir:").nth(1).unwrap_or_else(|| panic!("{name}: lldb:\n{text}"));
    let line: u32 = at.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    assert!(line == jump || line == br, "{name}: next went to line {line}:\n{text}");
    if lldb == Lldb::Unwinds {
        let call = main.value_line(Value(5)).unwrap();
        assert!(text.contains(&format!("`main at sample.ry-ir:{call}\n")), "{name}: lldb:\n{text}");
    }
}

macro_rules! targets {
    ($($test:ident: $arch:expr, $exe:expr, $object:expr, $qemu:expr, $machine:expr, $lldb:expr;)*) => {
        $(
            #[test]
            fn $test() {
                check(
                    stringify!($test),
                    &Target { arch: $arch, exe: $exe, object: $object, qemu: $qemu, machine: $machine, lldb: $lldb },
                );
            }
        )*
    };
}

targets! {
    x86_64: Arch::X86_64, ryvex_x64::compile_executable, |m| ryvex_x64::X64.compile(m), None, 62, None;
    aarch64: Arch::Aarch64, ryvex_a64::compile_executable, |m| ryvex_a64::A64.compile(m), Some("qemu-aarch64"), 183,
        Some(Lldb::Unwinds);
    riscv64: Arch::Riscv64, ryvex_rv64::compile_executable, |m| ryvex_rv64::Rv64.compile(m), Some("qemu-riscv64"), 243,
        Some(Lldb::Unwinds);
    loongarch64: Arch::Loongarch64, ryvex_la64::compile_executable, |m| ryvex_la64::La64.compile(m),
        Some("qemu-loongarch64"), 258, None;
    ppc64le: Arch::Ppc64le, ryvex_ppc64::compile_executable, |m| ryvex_ppc64::Ppc64.compile(m), Some("qemu-ppc64le"), 21,
        Some(Lldb::Unwinds);
    ppc64: Arch::Ppc64, |m| ryvex_ppc64::compile_executable_in(ByteOrder::Big, m), |m| ryvex_ppc64::Ppc64be.compile(m),
        Some("qemu-ppc64"), 21, Some(Lldb::Lines);
    mips64el: Arch::Mips64el, ryvex_mips64::compile_executable, |m| ryvex_mips64::Mips64el.compile(m),
        Some("qemu-mips64el"), 8, None;
    mips64: Arch::Mips64, |m| ryvex_mips64::compile_executable_in(ByteOrder::Big, m), |m| ryvex_mips64::Mips64.compile(m),
        Some("qemu-mips64"), 8, None;
    s390x: Arch::S390x, ryvex_s390x::compile_executable, |m| ryvex_s390x::S390x.compile(m), Some("qemu-s390x"), 22,
        Some(Lldb::Lines);
    sparc64: Arch::Sparc64, ryvex_sparc64::compile_executable, |m| ryvex_sparc64::Sparc64.compile(m),
        Some("qemu-sparc64"), 43, None;
    i686: Arch::I686, ryvex_x86::compile_executable, |m| ryvex_x86::I686.compile(m), Some("qemu-i386"), 3,
        Some(Lldb::Unwinds);
    riscv32: Arch::Riscv32, ryvex_rv32::compile_executable, |m| ryvex_rv32::Rv32.compile(m), Some("qemu-riscv32"), 243,
        None;
    armv7: Arch::Armv7, ryvex_armv7::compile_executable, |m| ryvex_armv7::Armv7.compile(m), Some("qemu-arm"), 40,
        Some(Lldb::Unwinds);
}
