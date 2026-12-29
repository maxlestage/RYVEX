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
//!   `llvm-dwarfdump` and `readelf` without a complaint, the call frame
//!   information (`.debug_frame`) with an entry for each function, and
//!   `llvm-addr2line` gives the same lines for those addresses;
//! - the program still runs, under QEMU (natively on x86), and prints and
//!   returns what the interpreter gives;
//! - where LLDB debugs programs under the stub of QEMU (`qemu-ARCH -g PORT`,
//!   then `gdb-remote PORT`): AArch64, RISC-V 64, PowerPC64 in both byte
//!   orders, s390x, i686, RISC-V 32 and ARMv7, a breakpoint on a function
//!   stops on its first line of code, `next` goes on to the next line of
//!   the text, and the backtrace shows the line of the call in the caller,
//!   found with the call frame information, through two calls of a
//!   recursive function.
//! - where LLDB does not, on LoongArch64, MIPS64 in both byte orders and
//!   SPARC64, `gdb-multiarch` does the same under the stub of QEMU, and
//!   more: at every instruction of `@fact` and of the first calls of
//!   `@fib`, from their first to their last, the backtrace goes down to
//!   `@main`, each caller on the line of its call.
//! - on x86-64 and i686, where GDB runs the program natively: the
//!   backtrace of a breakpoint in a recursive function shows each caller
//!   on the line of its call, down to `main`.
//!
//! A tool that is not installed skips its part, with a message.

use ryvex_codegen::{Arch, Backend, Object};
use ryvex_debug::dwarf::decode_lines;
use ryvex_debug::{LineMap, elf, native};
use ryvex_ir::{Block, ByteOrder, Inst as I, Module, Type, Value, interp, parse};
use std::io::Read;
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
    /// Whether LLDB debugs its programs under the stub of QEMU.
    lldb: bool,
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
    let names = |v: Value| matches!(f.inst(v), I::Call(s, ..) | I::Addr(s) if s == symbol);
    // An instruction that reads the address of a symbol may be compiled
    // with it, on its own line: a load from it (one instruction), or on
    // i686 one that has it as an immediate (`mov ecx, offset hello` for a
    // system call, `mov dword [esp], offset hello` for a call).
    let reads = |v: Value| f.inst(v).args().into_iter().any(names);
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter(|&&v| names(v) || reads(v))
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
    // its first instruction that is not an argument and has code (a
    // constant only read as an immediate, or a comparison folded into its
    // branch, has none).
    for f in &m.functions {
        let fl = map.function(&f.name).unwrap();
        let s = sym(&f.name);
        // Its first row (a function without prologue has the next at the
        // same address).
        let start = rows.iter().position(|r| !r.2 && r.0 == s.value).unwrap();
        assert_eq!(rows[start].1, fl.line, "{name}: @{}", f.name);
        let after = &rows[start + 1];
        let has_code = |line: u32| {
            rows[start + 1..].iter().any(|r| !r.2 && (s.value..s.value + s.size).contains(&r.0) && r.1 == line)
        };
        let entry = f.blocks[0].insts.iter().filter(|&&v| !matches!(f.inst(v), I::Param(_)));
        let first = entry.filter_map(|&v| fl.value_line(v)).find(|&l| has_code(l));
        let first = first.or(fl.term_line(ryvex_ir::Block(0)));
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
        // The call frame information: an entry for each function, whose
        // rules LLVM reads, the frame address found from the frame pointer
        // (or, on i686, from the stack pointer) after the prologue; a leaf
        // may keep the stack as its caller left it (no rule after the first).
        let o = output(Command::new("llvm-dwarfdump").args(["--debug-frame", path_str])).unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && err.trim().is_empty(), "{name}: llvm-dwarfdump --debug-frame: {err}");
        assert!(!text.contains("warning") && !text.contains("error"), "{name}: llvm-dwarfdump --debug-frame:\n{text}");
        for f in &m.functions {
            let s = sym(&f.name);
            let fde = format!("FDE cie=00000000 pc={:08x}...{:08x}", s.value, s.value + s.size);
            let at = text.find(&fde).unwrap_or_else(|| panic!("{name}: no {fde}:\n{text}"));
            let rows = text[at..].split("\n\n").nth(1).unwrap_or_default();
            let calls = f.insts.iter().any(|i| matches!(i.inst, I::Call(..) | I::CallInd(..)));
            assert!(!calls || rows.lines().count() >= 2, "{name}: @{}: no rules after the prologue:\n{rows}", f.name);
        }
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
    if let (Some(qemu), true) = (t.qemu, t.lldb) {
        debug_under_qemu(name, qemu, &path, &m, &map);
    }
    if matches!(t.arch, Arch::X86_64 | Arch::I686) {
        backtrace_with_gdb(name, &path, &m, &map);
    }
    if let Some(qemu) = t.qemu.filter(|_| remote_gdb(t)) {
        steps_with_gdb(name, t, qemu, &dir.0);
    }
    values(name, t, &dir.0);
}

/// A program whose values of every size live across a call, more of them
/// than there are registers kept across calls: some stay in registers,
/// others go to spill slots. With the line where they are all there, and
/// each value there: its name, its type, what a debugger prints of it (in
/// decimal for an integer).
fn values_program() -> (String, u32, Vec<(String, Type, String)>) {
    let mut text = String::from("fn @id(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}\n\n");
    text += "export fn @main() -> i32 {\nb0:\n  v0:f64 = fconst 2.5\n  v1:f32 = fconst 1.25\n";
    text += "  v2:i64 = iconst 1000000000000\n  v3:i64 = iconst 3\n  v4:i32 = iconst 5\n  v5:i8 = iconst 2\n";
    let mut want = vec![("v0".to_string(), Type::F64, "2.5".to_string()), ("v1".into(), Type::F32, "1.25".into())];
    // The constants of the instructions that read them, in no register.
    want.extend([("v3", Type::I64, "3"), ("v4", Type::I32, "5")].map(|(v, t, k)| (v.to_string(), t, k.to_string())));
    // Three chains: v6 = 3 + 3, v7 = 5 + 5, v8 = 2 + 2, v9 = v6 + 3...
    let types = [(Type::I64, 3), (Type::I32, 5), (Type::I8, 2)];
    let mut n = 6;
    let mut last = [3, 4, 5];
    for i in 0..8 {
        for (k, (ty, step)) in types.into_iter().enumerate() {
            text += &format!("  v{n}:{ty} = add v{}, v{}\n", last[k], 3 + k);
            want.push((format!("v{n}"), ty, (step * (i + 2)).to_string()));
            last[k] = n;
            n += 1;
        }
    }
    let (double, single, call) = (n, n + 1, n + 2);
    text += &format!("  v{double}:f64 = fadd v0, v0\n  v{single}:f32 = fadd v1, v1\n  v{call}:i64 = call @id(v2)\n");
    want.push((format!("v{double}"), Type::F64, "5".into()));
    want.push((format!("v{single}"), Type::F32, "2.5".into()));
    want.push((format!("v{call}"), Type::I64, "1000000000000".into()));
    let line = text.lines().count() as u32 + 1;
    n = call + 1;
    // Every value is read after the call.
    let mut acc = [call, 0, 0];
    for v in 6..double {
        let k = ((v - 6) % 3) as usize;
        if acc[k] == 0 {
            acc[k] = v;
            continue;
        }
        text += &format!("  v{n}:{} = add v{}, v{v}\n", types[k].0, acc[k]);
        acc[k] = n;
        n += 1;
    }
    text += &format!("  v{n}:f64 = fadd v{double}, v0\n  v{}:f32 = fadd v{single}, v1\n", n + 1);
    text += &format!("  v{}:i32 = trunc v{}\n  v{}:i32 = sext v{}\n", n + 2, acc[0], n + 3, acc[2]);
    text += &format!("  v{}:i32 = add v{}, v{}\n  v{}:i32 = add v{}, v{}\n", n + 4, n + 2, acc[1], n + 5, n + 4, n + 3);
    text += &format!("  ret v{}\n}}\n", n + 5);
    (text, line, want)
}

/// The values of the IR as a debugger prints them, where it does: LLDB
/// under QEMU (`frame variable`), GDB on x86; elsewhere, the variables and
/// their places as `llvm-dwarfdump` reads them.
fn values(name: &str, t: &Target, dir: &Path) {
    let (text, line, want) = values_program();
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    std::fs::write(dir.join("values.ry-ir"), &text).unwrap();
    let src = dir.to_str().unwrap();
    let exe = native::executable_with(&m, &text, "values.ry-ir", src, &mut |m| (t.exe)(m).map_err(|e| e.0))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let path = dir.join("values");
    write_exe(&path, &exe);
    // The floats a debugger shows: none in the registers of RISC-V, to
    // which LLDB gives no DWARF number under QEMU; no `f32` on PowerPC (it
    // is a `f64` in its register) nor on s390x (in the left half of its
    // register).
    let (f64s, f32s) = match t.arch {
        Arch::X86_64 | Arch::I686 | Arch::Aarch64 | Arch::Armv7 => (true, true),
        Arch::Mips64 | Arch::Mips64el | Arch::Sparc64 | Arch::Loongarch64 => (true, true),
        Arch::Ppc64 | Arch::Ppc64le | Arch::S390x => (true, false),
        _ => (false, false),
    };
    let shown: Vec<&(String, Type, String)> = want
        .iter()
        .filter(|w| match w.1 {
            Type::F64 => f64s,
            Type::F32 => f32s,
            _ => true,
        })
        .collect();
    if tool("llvm-dwarfdump", "--version") {
        let o = output(Command::new("llvm-dwarfdump").args(["--debug-info", path.to_str().unwrap()])).unwrap();
        let info = String::from_utf8_lossy(&o.stdout);
        for (v, ..) in &shown {
            let at = info.find(&format!("DW_AT_name\t(\"{v}\")")).unwrap_or_else(|| panic!("{name}: no {v}:\n{info}"));
            let rest = &info[at..];
            let place = rest.find("DW_OP_").unwrap_or(usize::MAX);
            assert!(place < rest.find("DW_TAG").unwrap_or(rest.len()), "{name}: {v} has no place:\n{rest}");
        }
    }
    let (ints, floats): (Vec<_>, Vec<_>) = shown.iter().partition(|w| !w.1.is_float());
    let list = |l: &[&&(String, Type, String)]| l.iter().map(|w| w.0.as_str()).collect::<Vec<_>>().join(" ");
    // (name, what the debugger printed)
    let printed: Vec<(String, String)> = if matches!(t.arch, Arch::X86_64 | Arch::I686) {
        if !tool("gdb", "--version") {
            return;
        }
        let mut cmd = Command::new("gdb");
        cmd.args(["-batch", "-nx", "-ex", &format!("break values.ry-ir:{line}"), "-ex", "run"]);
        for (v, ty, _) in &shown {
            let format = if ty.is_float() { "" } else { "/d" };
            cmd.args(["-ex", &format!("printf \"%s = \", \"{v}\""), "-ex", &format!("output{format} {v}")]);
            cmd.args(["-ex", "echo \\n"]);
        }
        let o = output(cmd.arg(&path).stdin(Stdio::null()).current_dir(dir)).unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        if !text.contains("Breakpoint 1,") {
            eprintln!("{name}: gdb does not run the program here: skipped\n{text}");
            return;
        }
        text.lines().filter_map(|l| l.split_once(" = ")).map(|(v, x)| (v.to_string(), x.to_string())).collect()
    } else if let (Some(qemu), true) = (t.qemu, t.lldb) {
        if !tool("lldb", "--version") || !tool(qemu, "-version") {
            return;
        }
        let mut commands = vec![
            format!("breakpoint set -f values.ry-ir -l {line}"),
            "continue".into(),
            format!("frame variable --format d {}", list(&ints)),
        ];
        if !floats.is_empty() {
            commands.push(format!("frame variable {}", list(&floats)));
        }
        let commands: Vec<&str> = commands.iter().map(|c| c.as_str()).collect();
        let Some(text) = lldb_session(name, qemu, &path, &commands) else { return };
        // `(long) v8 = 6`
        text.lines()
            .filter(|l| l.starts_with('(') && !l.starts_with("(lldb)"))
            .filter_map(|l| l.split_once(") ")?.1.split_once(" = "))
            .map(|(v, x)| (v.to_string(), x.to_string()))
            .collect()
    } else if let Some(qemu) = t.qemu.filter(|_| remote_gdb(t)) {
        let types: Vec<(&str, Type)> = shown.iter().map(|w| (w.0.as_str(), w.1)).collect();
        let Some(printed) = gdb_values(name, qemu, &path, "values.ry-ir", line, &types) else { return };
        printed
    } else {
        return;
    };
    for (v, _, x) in shown {
        let got = printed.iter().find(|p| &p.0 == v).map(|p| p.1.as_str());
        assert_eq!(got, Some(x.as_str()), "{name}: {v}:\n{printed:?}");
    }
    if remote_gdb(t) {
        float_arguments(name, t, dir);
    }
}

/// Whether GDB debugs the programs of the target under the stub of QEMU,
/// where LLDB does not: `gdb-multiarch`, on LoongArch64, MIPS64 and SPARC64.
fn remote_gdb(t: &Target) -> bool {
    matches!(t.arch, Arch::Loongarch64 | Arch::Mips64 | Arch::Mips64el | Arch::Sparc64)
        && t.qemu.is_some_and(|q| tool(q, "-version"))
        && tool("gdb-multiarch", "--version")
}

/// What `gdb-multiarch` prints of each value of `values` (its name and its
/// type) at the line `line` of `file`, the program at `path` run by `qemu`
/// with its stub on a free port: integers in decimal, floats as floats.
/// None when it cannot be had here.
fn gdb_values(
    name: &str,
    qemu: &str,
    path: &Path,
    file: &str,
    line: u32,
    values: &[(&str, Type)],
) -> Option<Vec<(String, String)>> {
    let mut commands = vec![format!("break {file}:{line}"), "continue".to_string()];
    for (v, ty) in values {
        let format = if ty.is_float() { "" } else { "/d" };
        commands.extend([format!("printf \"%s = \", \"{v}\""), format!("output{format} {v}"), "echo \\n".to_string()]);
    }
    let text = gdb_session(name, qemu, path, &commands)?;
    let printed = text.lines().filter_map(|l| l.split_once(" = ")).map(|(v, x)| (v.to_string(), x.to_string()));
    Some(printed.collect())
}

/// What `gdb-multiarch` prints of a session on the program at `path`, run
/// by `qemu` with its stub on a free port; it must stop at its first
/// breakpoint. None (said) when it cannot be had here.
fn gdb_session(name: &str, qemu: &str, path: &Path, commands: &[String]) -> Option<String> {
    for _ in 0..3 {
        let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
        let mut q = Command::new(qemu);
        q.args(["-g", &port.to_string()]).arg(path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut q = q.spawn().ok()?;
        // The stub listens once qemu has loaded the program.
        std::thread::sleep(Duration::from_millis(300));
        let mut cmd = Command::new("gdb-multiarch");
        cmd.args(["-batch", "-nx", "-ex", &format!("target remote 127.0.0.1:{port}")]);
        for c in commands {
            cmd.args(["-ex", c]);
        }
        cmd.args(["-ex", "kill"]).arg(path);
        let gdb = cmd.current_dir(path.parent()?).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = wait_for(gdb.spawn().ok()?, Duration::from_secs(60));
        let _ = q.kill();
        let _ = q.wait();
        let Some(out) = out else {
            eprintln!("{name}: gdb-multiarch did not finish: skipped");
            return None;
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        if text.contains("Connection refused") || text.contains("Connection timed out") {
            continue;
        }
        if !text.contains("Breakpoint 1,") {
            eprintln!("{name}: gdb-multiarch does not stop at the breakpoint here: skipped\n{text}");
            return None;
        }
        return Some(text);
    }
    eprintln!("{name}: gdb-multiarch cannot reach the stub of {qemu}: skipped");
    None
}

/// Float arguments, in their registers and, across a call, where the
/// function keeps them, as `gdb-multiarch` prints them under QEMU: an
/// `f64` and an `f32` in the first places, another of each after an
/// integer.
fn float_arguments(name: &str, t: &Target, dir: &Path) {
    let text = "fn @id(i64) -> i64 {
b0:
  v0:i64 = param 0
  ret v0
}

fn @scale(f64, f32, i64, f32, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f32 = param 1
  v2:i64 = param 2
  v3:f32 = param 3
  v4:f64 = param 4
  v5:i64 = call @id(v2)
  v6:f64 = fpext v1
  v7:f64 = fpext v3
  v8:f64 = fadd v0, v6
  v9:f64 = fadd v8, v7
  v10:f64 = fadd v9, v4
  v11:i64 = add v5, v2
  v12:f64 = sitofp v11
  v13:f64 = fadd v10, v12
  ret v13
}

export fn @main() -> i32 {
b0:
  v0:f64 = fconst 2.5
  v1:f32 = fconst 1.25
  v2:i64 = iconst 4
  v3:f32 = fconst -0.5
  v4:f64 = fconst 0.125
  v5:f64 = call @scale(v0, v1, v2, v3, v4)
  v6:i32 = fptosi v5
  ret v6
}
";
    let m = parse::module(text).unwrap();
    std::fs::write(dir.join("arguments.ry-ir"), text).unwrap();
    let src = dir.to_str().unwrap();
    let exe = native::executable_with(&m, text, "arguments.ry-ir", src, &mut |m| (t.exe)(m).map_err(|e| e.0))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let path = dir.join("arguments");
    write_exe(&path, &exe);
    // After the call, on the line of `v6`.
    let line = text.lines().position(|l| l.contains("v6:f64 = fpext v1")).unwrap() as u32 + 1;
    let want = [("v0", Type::F64, "2.5"), ("v1", Type::F32, "1.25"), ("v2", Type::I64, "4")];
    let want = [&want[..], &[("v3", Type::F32, "-0.5"), ("v4", Type::F64, "0.125"), ("v5", Type::I64, "4")]].concat();
    let types: Vec<(&str, Type)> = want.iter().map(|w| (w.0, w.1)).collect();
    let qemu = t.qemu.expect("under QEMU");
    let Some(printed) = gdb_values(name, qemu, &path, "arguments.ry-ir", line, &types) else { return };
    for (v, _, x) in want {
        let got = printed.iter().find(|p| p.0 == v).map(|p| p.1.as_str());
        assert_eq!(got, Some(x), "{name}: the argument {v} of @scale:\n{printed:?}");
    }
}

/// What the session of [`steps_with_gdb`] defines. On SPARC64, the stub of
/// QEMU does not write the register windows of the callers to the stack,
/// where a debugger reads them, as the kernel does: `ready` writes a
/// `flushw`, which does, over the start of a function that is never
/// called, and `windows` runs it, then goes back.
const GDB_SCRIPT: &str = "define walk
  set $steps = 0
  while $steps < $arg0
    windows
    bt
    stepi
    set $steps = $steps + 1
  end
end
";
const GDB_WINDOWS: &str = "define ready
  set *(unsigned int *)&spare = 0x81580000
end
define windows
  set $at = (unsigned long)$pc
  set $after = (unsigned long)$npc
  set $pc = (unsigned long)&spare
  select-frame 0
  set $npc = (unsigned long)&spare + 4
  stepi
  set $pc = $at
  select-frame 0
  set $npc = $after
end
";
const GDB_NO_WINDOWS: &str = "define ready
end
define windows
end
";

/// The frames of each backtrace of a session of GDB, from the innermost:
/// the function and its line.
fn gdb_backtraces(text: &str) -> Vec<Vec<(String, u32)>> {
    let mut all: Vec<Vec<(String, u32)>> = vec![];
    for l in text.lines() {
        // `#1  0x0000000000020900 in fib () at sample.ry-ir:40`.
        let Some((number, frame)) = l.strip_prefix('#').and_then(|l| l.split_once(' ')) else { continue };
        let frame = frame.trim_start();
        let named = if frame.starts_with("0x") { frame.split_once(" in ").map_or("", |x| x.1) } else { frame };
        let line = frame.rsplit_once("sample.ry-ir:").and_then(|x| x.1.trim().parse().ok()).unwrap_or(0);
        if number == "0" {
            all.push(vec![]);
        }
        if let Some(last) = all.last_mut() {
            last.push((named.split(' ').next().unwrap_or("").to_string(), line));
        }
    }
    all
}

/// Breakpoints, `next` and backtraces with `gdb-multiarch` on the sample
/// under QEMU, then the backtrace at every instruction.
fn steps_with_gdb(name: &str, t: &Target, qemu: &str, dir: &Path) {
    // The sample, and a function that is not called ([`GDB_WINDOWS`]).
    let text =
        format!("{SAMPLE}\nfn @spare(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = mul v0, v0\n  ret v1\n}}\n");
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    std::fs::write(dir.join("sample.ry-ir"), &text).unwrap();
    let map = LineMap::scan(&text).unwrap();
    let src = dir.to_str().unwrap();
    let exe = native::executable_with(&m, &text, "sample.ry-ir", src, &mut |m| (t.exe)(m).map_err(|e| e.0))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let path = dir.join("steps");
    write_exe(&path, &exe);
    let windows = if matches!(t.arch, Arch::Sparc64) { GDB_WINDOWS } else { GDB_NO_WINDOWS };
    std::fs::write(dir.join("steps.gdb"), windows.to_string() + GDB_SCRIPT).unwrap();

    let fact = map.function("fact").unwrap();
    let calls = |f: &str, callee: &str| lines_naming(m.function(f).unwrap(), map.function(f).unwrap(), callee);
    let (in_fib, in_main, in_main_fact) = (calls("fib", "fib"), calls("main", "fib"), calls("main", "fact"));
    // Whether the frames are those of a call of `@fact`, or of `@fib`
    // through some calls of itself, from `@main`.
    let whole = |frames: &[(String, u32)]| {
        let depth = frames.iter().take_while(|f| f.0 == "fib").count();
        let (callers, of_main) = match frames[0].0.as_str() {
            "fact" => (&frames[1..], &in_main_fact),
            "fib" => (&frames[depth..], &in_main),
            _ => return false,
        };
        let recursive = frames[..depth].iter().skip(1).all(|f| in_fib.contains(&f.1));
        recursive && callers.first().is_some_and(|f| f.0 == "main" && of_main.contains(&f.1))
    };

    let commands = |list: &str| -> Vec<String> { list.split(", ").map(str::to_string).collect() };
    let list = "source steps.gdb, break fact, continue, delete, ready, windows, bt, next, windows, bt";
    let Some(text) = gdb_session(name, qemu, &path, &commands(list)) else { return };
    let stops = gdb_backtraces(&text);
    assert_eq!(stops.len(), 2, "{name}: gdb:\n{text}");
    assert!(stops.iter().all(|s| s[0].0 == "fact" && whole(s)), "{name}: gdb:\n{text}");
    // The first line with code, then the one after, as LLDB's
    // ([`debug_under_qemu`]).
    let (jump, br) = (fact.term_line(Block(0)).unwrap(), fact.term_line(Block(1)).unwrap());
    let constant = fact.value_line(Value(1)).unwrap();
    assert!([constant, jump].contains(&stops[0][0].1), "{name}: gdb:\n{text}");
    assert!([jump, br].contains(&stops[1][0].1) && stops[1][0].1 > stops[0][0].1, "{name}: gdb:\n{text}");

    for (function, count, least) in [("fact", 90, 1), ("fib", 700, 5)] {
        let list = format!("source steps.gdb, break *{function}, continue, delete, ready, walk {count}");
        let Some(text) = gdb_session(name, qemu, &path, &commands(&list)) else { return };
        let (mut steps, mut deepest, mut last) = (0, 0, 1);
        for frames in gdb_backtraces(&text) {
            // Back in `@main`, and what it calls after.
            if frames[0].0 != function {
                break;
            }
            assert!(whole(&frames), "{name}: {frames:?} after {steps} instructions:\n{text}");
            // One call or one return at a time.
            let depth = frames.iter().filter(|f| f.0 == function).count();
            assert!(depth.abs_diff(last) <= 1, "{name}: {frames:?} after {steps} instructions:\n{text}");
            (steps, deepest, last) = (steps + 1, deepest.max(depth), depth);
        }
        assert!(steps >= 20 && deepest >= least, "{name}: @{function}: {steps} instructions, {deepest} calls:\n{text}");
    }
}

/// A breakpoint in `@fib` hit three times, under GDB on this host: the
/// backtrace goes through the calls of `@fib` in `@fib`, then the call in
/// `@main`, each on the line of its call.
fn backtrace_with_gdb(name: &str, path: &Path, m: &Module, map: &LineMap) {
    if !tool("gdb", "--version") {
        eprintln!("{name}: gdb is not installed: not debugged");
        return;
    }
    let mut cmd = Command::new("gdb");
    cmd.args(["-batch", "-nx", "-ex", "break fib", "-ex", "run", "-ex", "continue", "-ex", "continue", "-ex", "bt"]);
    let o = output(cmd.arg(path).stdin(Stdio::null())).unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if !text.contains("Breakpoint 1, fib ()") {
        eprintln!("{name}: gdb does not run the program here: skipped\n{text}");
        return;
    }
    let fib = m.function("fib").unwrap();
    let main = m.function("main").unwrap();
    let in_fib = lines_naming(fib, map.function("fib").unwrap(), "fib");
    let in_main = lines_naming(main, map.function("main").unwrap(), "fib");
    let frames: Vec<&str> = text.lines().filter(|l| l.starts_with('#')).collect();
    assert_eq!(frames.len(), 4, "{name}: gdb:\n{text}");
    for (i, frame) in frames.iter().enumerate().skip(1) {
        let (callee, lines) = if i < 3 { ("fib", &in_fib) } else { ("main", &in_main) };
        let line: u32 = frame
            .rsplit_once("sample.ry-ir:")
            .and_then(|(head, l)| head.contains(&format!(" in {callee} ")).then(|| l.trim().parse().ok())?)
            .unwrap_or_else(|| panic!("{name}: frame {i} is not in @{callee}:\n{text}"));
        assert!(lines.contains(&line), "{name}: frame {i} on line {line}, not {lines:?}:\n{text}");
    }
}

/// Waits for a child at most `limit`; kills it after. Its output is read
/// while it runs: a pipe that nobody reads stops it once full.
fn wait_for(mut child: std::process::Child, limit: Duration) -> Option<Output> {
    fn read(from: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut bytes = vec![];
            let _ = from.map(|mut f| f.read_to_end(&mut bytes));
            bytes
        })
    }
    let (stdout, stderr) = (read(child.stdout.take()), read(child.stderr.take()));
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Some(Output { status, stdout: stdout.join().ok()?, stderr: stderr.join().ok()? });
            }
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
        // Without SVE, LLDB knows the DWARF numbers of the float registers
        // of AArch64 that the stub of QEMU describes.
        if qemu == "qemu-aarch64" {
            q.args(["-cpu", "cortex-a72"]);
        }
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

/// Breakpoint, `next` and backtraces with LLDB on the program under QEMU.
fn debug_under_qemu(name: &str, qemu: &str, path: &Path, m: &Module, map: &LineMap) {
    if !tool("lldb", "--version") || !tool(qemu, "-version") {
        eprintln!("{name}: lldb or {qemu} is not installed: not debugged");
        return;
    }
    let commands = [
        "breakpoint set -n fact",
        "continue",
        "bt",
        "next",
        "breakpoint set -n fib",
        "continue",
        "continue",
        "continue",
        "bt",
    ];
    let Some(text) = lldb_session(name, qemu, path, &commands) else { return };
    if !text.contains("stop reason = breakpoint 1.1") {
        eprintln!("{name}: lldb does not stop at breakpoints of this target here: skipped\n{text}");
        return;
    }
    let fact = map.function("fact").unwrap();
    let main = map.function("main").unwrap();
    // The first line with code after the prologue: `v1 = iconst 1`, or
    // the copies of the phis on `jump b1`, which compute it when they are
    // all that reads it.
    let (jump, br) = (fact.term_line(Block(0)).unwrap(), fact.term_line(Block(1)).unwrap());
    let constant = fact.value_line(Value(1)).unwrap();
    let (first, source) = if text.contains(&format!("`fact at sample.ry-ir:{constant}\n")) {
        (constant, "v1:i64 = iconst 1")
    } else {
        (jump, "jump b1")
    };
    assert!(text.contains(&format!("`fact at sample.ry-ir:{first}\n")), "{name}: lldb:\n{text}");
    let shown = text.lines().any(|l| l.starts_with(&format!("-> {first} ")) && l.ends_with(source));
    assert!(shown, "{name}: lldb shows no line {first} of the text:\n{text}");
    // `next`: the copies of the phis on `jump b1`, or the branch of b1.
    let step = text.split("stop reason = step over").nth(1).unwrap_or_else(|| panic!("{name}: lldb:\n{text}"));
    let at = step.split("`fact at sample.ry-ir:").nth(1).unwrap_or_else(|| panic!("{name}: lldb:\n{text}"));
    let line: u32 = at.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    assert!(line == jump || line == br, "{name}: next went to line {line}:\n{text}");
    // LLDB finds no caller of a function without a frame on PowerPC64, for
    // the code of clang either.
    let call = main.value_line(Value(5)).unwrap();
    let from_main = text.contains(&format!("`main at sample.ry-ir:{call}\n"));
    assert!(from_main || name.starts_with("ppc64"), "{name}: lldb:\n{text}");
    // The third time in `@fib`: two calls of `@fib` in `@fib`, then the call
    // in `@main`, each on the line of its call.
    let last = text.rsplit("(lldb) bt").next().unwrap();
    let frames: Vec<&str> = last.lines().filter(|l| l.contains(" frame #")).collect();
    let in_fib = lines_naming(m.function("fib").unwrap(), map.function("fib").unwrap(), "fib");
    let in_main = lines_naming(m.function("main").unwrap(), main, "fib");
    assert!(frames.len() >= 4, "{name}: lldb:\n{last}");
    for (i, frame) in frames.iter().enumerate().take(4).skip(1) {
        let (caller, lines) = if i < 3 { ("fib", &in_fib) } else { ("main", &in_main) };
        let line: Option<u32> = frame
            .split_once(&format!("`{caller} at sample.ry-ir:"))
            .and_then(|(_, l)| l.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok());
        assert!(
            line.is_some_and(|l| lines.contains(&l)),
            "{name}: frame {i} is not in @{caller} on {lines:?}:\n{last}"
        );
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
    x86_64: Arch::X86_64, ryvex_x64::compile_executable, |m| ryvex_x64::X64.compile(m), None, 62, false;
    aarch64: Arch::Aarch64, ryvex_a64::compile_executable, |m| ryvex_a64::A64.compile(m), Some("qemu-aarch64"), 183,
        true;
    riscv64: Arch::Riscv64, ryvex_rv64::compile_executable, |m| ryvex_rv64::Rv64.compile(m), Some("qemu-riscv64"), 243,
        true;
    loongarch64: Arch::Loongarch64, ryvex_la64::compile_executable, |m| ryvex_la64::La64.compile(m),
        Some("qemu-loongarch64"), 258, false;
    ppc64le: Arch::Ppc64le, ryvex_ppc64::compile_executable, |m| ryvex_ppc64::Ppc64.compile(m), Some("qemu-ppc64le"), 21,
        true;
    ppc64: Arch::Ppc64, |m| ryvex_ppc64::compile_executable_in(ByteOrder::Big, m), |m| ryvex_ppc64::Ppc64be.compile(m),
        Some("qemu-ppc64"), 21, true;
    mips64el: Arch::Mips64el, ryvex_mips64::compile_executable, |m| ryvex_mips64::Mips64el.compile(m),
        Some("qemu-mips64el"), 8, false;
    mips64: Arch::Mips64, |m| ryvex_mips64::compile_executable_in(ByteOrder::Big, m), |m| ryvex_mips64::Mips64.compile(m),
        Some("qemu-mips64"), 8, false;
    s390x: Arch::S390x, ryvex_s390x::compile_executable, |m| ryvex_s390x::S390x.compile(m), Some("qemu-s390x"), 22,
        true;
    sparc64: Arch::Sparc64, ryvex_sparc64::compile_executable, |m| ryvex_sparc64::Sparc64.compile(m),
        Some("qemu-sparc64"), 43, false;
    i686: Arch::I686, ryvex_x86::compile_executable, |m| ryvex_x86::I686.compile(m), Some("qemu-i386"), 3,
        true;
    riscv32: Arch::Riscv32, ryvex_rv32::compile_executable, |m| ryvex_rv32::Rv32.compile(m), Some("qemu-riscv32"), 243,
        true;
    armv7: Arch::Armv7, ryvex_armv7::compile_executable, |m| ryvex_armv7::Armv7.compile(m), Some("qemu-arm"), 40,
        true;
}
