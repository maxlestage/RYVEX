//! Code for Windows: the calling convention, PE/COFF objects, executables.
//!
//! There is no Windows here. The calling convention is checked by running
//! code all the same: on x86-64 Linux, C compilers give a function the
//! Windows convention when it is marked `ms_abi`. RYVEX code compiled for
//! Windows, written in an ELF object (the ELF writer does not look at the
//! system of an object), is linked with C that calls it and that it calls
//! (`win64_harness.c`, completed by this file). Where wine is installed, the
//! same C compiled by clang for Windows is linked by `lld-link` with RYVEX
//! code in a PE/COFF object and run as a Windows program, and so are the
//! executables RYVEX links itself. There, programs also walk their own stack
//! with the tables RYVEX writes for the system (`.pdata`, `.xdata`), through
//! the functions of the system that do it for exceptions.
//!
//! Each test names the tools it needs and is skipped, with a message, when
//! one is missing. Wine runs in its usual prefix (`WINEPREFIX`, or `~/.wine`,
//! which it creates the first time).

use ryvex_codegen::{Backend, Object, Os, pe};
use ryvex_ir::{BinOp, Builder, CastOp, Data, Function, Inst, Linkage, Module, Reloc, SysOp, Type, Value};
use ryvex_ir::{interp, parse, verify};
use ryvex_x64::{X64, win64};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-win64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

/// Whether the tools are there; says which one is not.
fn need(test: &str, tools: &[&str]) -> bool {
    match tools.iter().find(|t| !have(t)) {
        Some(missing) => {
            eprintln!("{test}: no {missing}: skipped");
            false
        }
        None => true,
    }
}

/// Runs a command that must succeed; gives what it printed.
fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Runs a program just written. Another test may fork while the file is
/// still open for writing: running it then fails with ETXTBSY for a moment.
fn run_program(path: &Path) -> Output {
    let mut tries = 0;
    loop {
        match Command::new(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// Wine, where it is installed: in the path, or where Debian puts it.
fn wine() -> Option<PathBuf> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| have(w)).map(PathBuf::from)
}

/// Runs a Windows program. One at a time: the first run sets wine up. A run
/// that wine itself fails (`wine client error`, when the machine is loaded)
/// is run again, up to two times.
fn run_wine(wine: &Path, exe: &Path) -> Output {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    // Wine 9 stops at once when TMPDIR is set.
    let run = || Command::new(wine).arg(exe).env("WINEDEBUG", "-all").env_remove("TMPDIR").output().unwrap();
    let mut out = run();
    for _ in 0..2 {
        if !String::from_utf8_lossy(&out.stderr).contains("wine client error") {
            break;
        }
        out = run();
    }
    // What wine says of its own set-up on the first run is not the program's.
    let own = |line: &&[u8]| !line.starts_with(b"wine: ");
    out.stderr = out.stderr.split_inclusive(|&b| b == b'\n').filter(own).collect::<Vec<_>>().concat();
    out
}

/// The functions of `kernel32.dll` that walk a stack as the system does when
/// an exception crosses it.
const WALKING: [&str; 3] = ["RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind"];

/// The size of the slot of the function of the tests with the largest
/// frame: the registers it saves are more than a megabyte above rsp.
const HUGE_FRAME: u32 = 1_200_000;

/// An import library for the functions of `kernel32.dll` RYVEX code calls,
/// and those that walk a stack.
fn kernel32_lib(dir: &TempDir) -> PathBuf {
    let functions = [&ryvex_codegen::windows::KERNEL32_FUNCTIONS[..], &WALKING[..]].concat().join("\n");
    let def = dir.write("kernel32.def", format!("LIBRARY kernel32.dll\nEXPORTS\n{functions}\n"));
    let lib = dir.path("kernel32.lib");
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&lib));
    lib
}

fn windows_object(m: &Module) -> Object {
    verify::module(m).unwrap_or_else(|e| panic!("{e}"));
    let obj = X64.compile_for(m, Os::Windows).unwrap();
    assert_eq!(obj.os, Os::Windows);
    obj
}

// ---------------------------------------------------------------------------
// The module of the tests of the convention, and the C that goes with it.
// ---------------------------------------------------------------------------

/// Numbers that are the same at every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A value an argument of a type takes: a small integer, or for a float
    /// a small multiple of 1/4. Sums of a few of them are exact.
    fn value(&mut self, t: Type) -> f64 {
        let n = self.below(201) as f64 - 100.0;
        if t.is_float() { n / 4.0 } else { n }
    }
}

fn to_f64(b: &mut Builder, v: Value) -> Value {
    match b.ty(v) {
        Type::F64 => v,
        Type::F32 => b.cast(CastOp::FExt, v, Type::F64),
        Type::I64 => b.cast(CastOp::SIToF, v, Type::F64),
        Type::Ptr => {
            let i = b.cast(CastOp::Bitcast, v, Type::I64);
            b.cast(CastOp::SIToF, i, Type::F64)
        }
        _ => {
            let i = b.cast(CastOp::Sext, v, Type::I64);
            b.cast(CastOp::SIToF, i, Type::F64)
        }
    }
}

/// The sum of the values, each multiplied by its position from 1.
fn weighted(b: &mut Builder, values: &[Value]) -> Value {
    let mut sum = b.fconst(Type::F64, 0.0);
    for (i, &v) in values.iter().enumerate() {
        let x = to_f64(b, v);
        let w = b.fconst(Type::F64, (i + 1) as f64);
        let p = b.bin(BinOp::FMul, x, w);
        sum = b.bin(BinOp::FAdd, sum, p);
    }
    sum
}

fn weighted_value(values: &[f64]) -> f64 {
    values.iter().enumerate().map(|(i, v)| (i + 1) as f64 * v).sum()
}

fn float_literal(t: Type, v: f64) -> String {
    if t == Type::F32 { format!("{v:?}f") } else { format!("{v:?}") }
}

/// A C argument for a function of RYVEX: every integer travels in 64 bits,
/// with bits set above its type, which the function must not read.
fn garbled_literal(rng: &mut Rng, t: Type, v: f64) -> String {
    if t.is_float() {
        return float_literal(t, v);
    }
    let bits = v as i64 as u64 & t.mask();
    let noise = if t.bits() == 64 { 0 } else { (rng.next() | 1) << t.bits() };
    format!("0x{:x}ull", bits | noise)
}

/// A C argument of its own type.
fn typed_literal(t: Type, v: f64) -> String {
    match t {
        Type::Ptr => format!("(void *)(i64){}", v as i64),
        Type::I64 => format!("{}ll", v as i64),
        t if t.is_float() => float_literal(t, v),
        _ => format!("{}", v as i64),
    }
}

fn c_type(t: Type) -> &'static str {
    match t {
        Type::I8 => "signed char",
        Type::I16 => "short",
        Type::I32 => "int",
        Type::I64 => "i64",
        Type::F32 => "float",
        Type::F64 => "double",
        Type::Ptr => "void *",
        Type::Vector(_) | Type::Wide(_) => unreachable!("no vector in these tests"),
    }
}

/// How C declares a parameter of a function of RYVEX it passes noise to.
fn c_wide_type(t: Type) -> &'static str {
    if t.is_float() { c_type(t) } else { "u64" }
}

fn function(name: &str, params: &[Type], ret: Option<Type>, build: impl FnOnce(&mut Builder, &[Value])) -> Function {
    let mut f = Function::new(name, params.to_vec(), ret);
    let mut b = Builder::new(&mut f);
    let params = b.params();
    build(&mut b, &params);
    f
}

/// The assembly routines of the harness (see their declarations there).
fn assembly() -> String {
    let saved = ["rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"];
    let mut lines: Vec<String> = vec![];
    let mut l = |s: String| lines.push(s);
    let int_pattern = |i: usize| format!("0x{}", format!("{:x}", i + 1).repeat(16));
    let xmm_pattern = |n: usize| format!("0x{}", format!("{n:02x}").repeat(8));
    l(".text".into());
    l(".globl check_saved".into());
    l("check_saved:".into());
    l("pushq %rbp".into());
    l("movq %rsp, %rbp".into());
    for r in saved {
        l(format!("pushq %{r}"));
    }
    // 56 bytes pushed, 216 more: rsp is a multiple of 16. From rsp: 32 bytes
    // for the callee, xmm6 to xmm15, then rsp itself (-80 from rbp).
    l("subq $216, %rsp".into());
    for n in 6..16 {
        l(format!("movups %xmm{n}, {}(%rsp)", 32 + 16 * (n - 6)));
    }
    l("movq %rsp, -80(%rbp)".into());
    l("movq %rcx, %r10".into());
    l("movq %rdx, %rcx".into());
    l("movq %r8, %rdx".into());
    l("movaps %xmm3, %xmm2".into());
    for (i, r) in saved.iter().enumerate() {
        l(format!("movabsq ${}, %{r}", int_pattern(i)));
    }
    for n in 6..16 {
        l(format!("movabsq ${}, %r11", xmm_pattern(n)));
        l(format!("movq %r11, %xmm{n}"));
        l(format!("punpcklqdq %xmm{n}, %xmm{n}"));
    }
    l("callq *%r10".into());
    l("movq 48(%rbp), %r11".into());
    l("movsd %xmm0, (%r11)".into());
    l("xorl %eax, %eax".into());
    l("cmpq -80(%rbp), %rsp".into());
    l("je 1f".into());
    l("orl $0x20000, %eax".into());
    l("1:".into());
    for (i, r) in saved.iter().enumerate() {
        l(format!("movabsq ${}, %r11", int_pattern(i)));
        l(format!("cmpq %r11, %{r}"));
        l("je 1f".into());
        l(format!("orl ${}, %eax", 1 << i));
        l("1:".into());
    }
    for n in 6..16 {
        l(format!("movabsq ${}, %r11", xmm_pattern(n)));
        l("movq %r11, %xmm0".into());
        l("punpcklqdq %xmm0, %xmm0".into());
        l(format!("pcmpeqb %xmm{n}, %xmm0"));
        l("pmovmskb %xmm0, %r11d".into());
        l("cmpl $0xffff, %r11d".into());
        l("je 1f".into());
        l(format!("orl ${}, %eax", 1 << (n + 1)));
        l("1:".into());
    }
    l("leaq -272(%rbp), %rsp".into());
    for n in 6..16 {
        l(format!("movups {}(%rsp), %xmm{n}", 32 + 16 * (n - 6)));
    }
    l("addq $216, %rsp".into());
    for r in saved.iter().rev() {
        l(format!("popq %{r}"));
    }
    l("popq %rbp".into());
    l("retq".into());

    l(".globl scramble".into());
    l("scramble:".into());
    l("leaq 1(%rcx,%rcx), %rax".into());
    l("movabsq $0xbad0bad0bad0bad0, %rcx".into());
    for r in ["rdx", "r8", "r9", "r10", "r11"] {
        l(format!("movq %rcx, %{r}"));
    }
    for at in [8, 16, 24, 32] {
        l(format!("movq %rcx, {at}(%rsp)"));
    }
    for n in 0..6 {
        l(format!("pcmpeqd %xmm{n}, %xmm{n}"));
    }
    l("retq".into());

    l(".globl c_ret8".into());
    l("c_ret8:".into());
    l("movabsq $0x5a5a5a5a5a5a5a00, %rax".into());
    l("movb %cl, %al".into());
    l("retq".into());
    l(".globl c_ret32".into());
    l("c_ret32:".into());
    l("movabsq $0xa5a5a5a500000000, %rax".into());
    l("movl %ecx, %ecx".into());
    l("orq %rcx, %rax".into());
    l("retq".into());

    l(".globl breaks_saved".into());
    l("breaks_saved:".into());
    l("movabsq $0x1234, %rdi".into());
    l("pcmpeqd %xmm7, %xmm7".into());
    l("xorps %xmm0, %xmm0".into());
    l("retq".into());

    let mut c = String::from("__asm__(\n");
    for line in lines {
        writeln!(c, "    \"{line}\\n\"").unwrap();
    }
    c.push_str(");\n");
    c
}

/// The functions written by hand: results through an address, registers to
/// keep, big frames, variable arguments, small results, requests to the
/// system, data.
fn fixed_functions(m: &mut Module) {
    use Type::*;
    let mut make_big = function("make_big", &[Ptr, I64, F64, I64, I64, I64], None, |b, p| {
        b.store(p[1], p[0], 0);
        b.store(p[2], p[0], 8);
        b.store(p[3], p[0], 16);
        let ten = b.iconst(I64, 10);
        let d = b.bin(BinOp::Mul, p[4], ten);
        let d = b.bin(BinOp::Add, d, p[5]);
        b.store(d, p[0], 24);
        b.store(p[5], p[0], 32);
        b.ret(None);
    });
    make_big.sret = true;
    m.functions.push(make_big);

    let sum_big = |b: &mut Builder, s: Value| {
        let mut sum = b.fconst(F64, 0.0);
        for (at, t) in [(0, I64), (8, F64), (16, I64), (24, I64), (32, I64)] {
            let x = b.load(t, s, at);
            let x = to_f64(b, x);
            sum = b.bin(BinOp::FAdd, sum, x);
        }
        b.ret(Some(sum));
    };
    m.functions.push(function("use_big", &[I64, F64], Some(F64), |b, p| {
        let s = b.slot(40, 8);
        b.push(Inst::Call("c_big".into(), vec![s, p[0], p[1]], true), None);
        sum_big(b, s);
    }));
    m.functions.push(function("use_big_ind", &[Ptr, I64, F64], Some(F64), |b, p| {
        let s = b.slot(40, 8);
        b.push(Inst::CallInd(p[0], vec![s, p[1], p[2]], true), None);
        sum_big(b, s);
    }));

    // Nine integers and twelve floats computed before a call and read after
    // it: more than the registers a call keeps. `huge_frame` does the same
    // above more than a megabyte: the registers it saves are far from rsp.
    // `moving_frame` does it below two pieces of memory taken while it runs.
    let keep = |b: &mut Builder, p: &[Value], frame: Option<u32>, moving: bool| {
        let pieces = moving.then(|| {
            let more = b.iconst(I64, 9000);
            let size = b.bin(BinOp::Add, p[1], more);
            [16, 64].map(|align| {
                let low = b.push(Inst::Alloca(size, align), Some(Ptr));
                let end = b.push(Inst::Cast(CastOp::Bitcast, low), Some(I64));
                let end = b.bin(BinOp::Add, end, size);
                let end = b.push(Inst::Cast(CastOp::Bitcast, end), Some(Ptr));
                b.store(p[1], low, 0);
                b.store(p[1], end, -8);
                (low, end)
            })
        });
        let slot = frame.map(|size| {
            let s = b.slot(size, 16);
            b.store(p[1], s, 0);
            b.store(p[1], s, size as i32 - 8);
            (s, size)
        });
        let ints: Vec<Value> = (1..=9)
            .map(|k| {
                let k = b.iconst(I64, k);
                b.bin(BinOp::Add, p[1], k)
            })
            .collect();
        let floats: Vec<Value> = (1..=12)
            .map(|k| {
                let k = b.fconst(F64, k as f64);
                b.bin(BinOp::FAdd, p[2], k)
            })
            .collect();
        let mut r = b.call_ind(p[0], vec![p[1]], Some(I64));
        if let Some((s, size)) = slot {
            // Both ends of the frame hold the same value still.
            let low = b.load(I64, s, 0);
            let high = b.load(I64, s, size as i32 - 8);
            let none = b.bin(BinOp::Sub, low, high);
            r = b.bin(BinOp::Add, r, none);
        }
        for (low, end) in pieces.into_iter().flatten() {
            let (low, high) = (b.load(I64, low, 0), b.load(I64, end, -8));
            let none = b.bin(BinOp::Sub, low, high);
            r = b.bin(BinOp::Add, r, none);
        }
        let mut int_sum = b.iconst(I64, 0);
        for (k, &x) in ints.iter().enumerate() {
            let k = b.iconst(I64, k as i64 + 1);
            let x = b.bin(BinOp::Mul, x, k);
            int_sum = b.bin(BinOp::Add, int_sum, x);
        }
        let mut sum = to_f64(b, r);
        for (k, &x) in floats.iter().enumerate() {
            let k = b.fconst(F64, (k + 1) as f64);
            let x = b.bin(BinOp::FMul, x, k);
            sum = b.bin(BinOp::FAdd, sum, x);
        }
        let int_sum = to_f64(b, int_sum);
        let sum = b.bin(BinOp::FAdd, sum, int_sum);
        b.ret(Some(sum));
    };
    m.functions.push(function("keep", &[Ptr, I64, F64], Some(F64), |b, p| keep(b, p, None, false)));
    m.functions.push(function("huge_frame", &[Ptr, I64, F64], Some(F64), |b, p| keep(b, p, Some(HUGE_FRAME), false)));
    m.functions.push(function("moving_frame", &[Ptr, I64, F64], Some(F64), |b, p| keep(b, p, Some(40), true)));

    m.functions.push(function("big_frame", &[Ptr, I64, F64], Some(F64), |b, p| {
        let s = b.slot(70000, 16);
        b.store(p[1], s, 0);
        b.store(p[2], s, 69992);
        let r = b.call_ind(p[0], vec![p[1]], Some(I64));
        let x = b.load(I64, s, 0);
        let y = b.load(F64, s, 69992);
        let x = to_f64(b, x);
        let r = to_f64(b, r);
        let sum = b.bin(BinOp::FAdd, x, y);
        let sum = b.bin(BinOp::FAdd, sum, r);
        b.ret(Some(sum));
    }));

    // c_vsum("didiidd", y, x, y + 1, x + 1, x + 2, y + 2, y + 3)
    let variadic_args = |b: &mut Builder, x: Value, y: Value| {
        let int = |b: &mut Builder, k: i64| {
            let k = b.iconst(I64, k);
            b.bin(BinOp::Add, x, k)
        };
        let float = |b: &mut Builder, k: f64| {
            let k = b.fconst(F64, k);
            b.bin(BinOp::FAdd, y, k)
        };
        let format = b.addr("vfmt");
        vec![format, y, x, float(b, 1.0), int(b, 1), int(b, 2), float(b, 2.0), float(b, 3.0)]
    };
    m.functions.push(function("call_variadic", &[I64, F64], Some(F64), |b, p| {
        let args = variadic_args(b, p[0], p[1]);
        let r = b.call("c_vsum", args, Some(F64));
        b.ret(Some(r));
    }));
    m.functions.push(function("call_variadic_ind", &[Ptr, I64, F64], Some(F64), |b, p| {
        let args = variadic_args(b, p[1], p[2]);
        let r = b.call_ind(p[0], args, Some(F64));
        b.ret(Some(r));
    }));
    m.functions.push(function("call_vfirst", &[F64], Some(F64), |b, p| {
        let mut args = vec![p[0]];
        for k in 1..=5 {
            let k = b.fconst(F64, k as f64);
            args.push(b.bin(BinOp::FAdd, p[0], k));
        }
        let r = b.call("c_vfirst", args, Some(F64));
        b.ret(Some(r));
    }));

    m.functions.push(function("narrow_results", &[Ptr, Ptr, I64], Some(I64), |b, p| {
        let small = b.call_ind(p[0], vec![p[2]], Some(I8));
        let word = b.call_ind(p[1], vec![p[2]], Some(I32));
        let small = b.cast(CastOp::Sext, small, I64);
        let word = b.cast(CastOp::Sext, word, I64);
        let sum = b.bin(BinOp::Add, small, word);
        b.ret(Some(sum));
    }));

    m.functions.push(function("say", &[Ptr, I64, I32], Some(I64), |b, p| {
        let n = b.sys(SysOp::Write, vec![p[2], p[0], p[1]]);
        b.ret(Some(n));
    }));
    m.functions.push(function("quit", &[I32], None, |b, p| {
        b.sys(SysOp::Exit, vec![p[0]]);
        b.ret(None);
    }));
    let fact = parse::function(
        "export fn @fact(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i8 = icmp sle v0, v1
  br v2, b1, b2
b1:
  ret v1
b2:
  v3:i64 = sub v0, v1
  v4:i64 = call @fact(v3)
  v5:i64 = mul v0, v4
  ret v5
}",
    )
    .unwrap();
    m.functions.push(fact);

    m.data.push(Data {
        name: "vfmt".into(),
        linkage: Linkage::Local,
        writable: false,
        align: 1,
        bytes: b"didiidd\0".to_vec(),
        zeros: 0,
        section: None,
        relocs: vec![],
    });
    m.data.push(Data {
        name: "fn_table".into(),
        linkage: Linkage::Export,
        writable: true,
        align: 8,
        bytes: vec![0; 16],
        zeros: 0,
        section: None,
        relocs: vec![
            Reloc { offset: 0, symbol: "fact".into(), addend: 0, form: ryvex_ir::RelocForm::Abs64 },
            Reloc { offset: 8, symbol: "vfmt".into(), addend: 1, form: ryvex_ir::RelocForm::Abs64 },
        ],
    });
}

/// The functions with generated signatures, and the C that declares, defines
/// and calls what goes with them.
fn generated_functions(m: &mut Module) -> String {
    use Type::*;
    let mut rng = Rng(0x5eed);
    let mut decls = String::new();
    let mut calls = String::new();

    // C calls RYVEX: `w<k>` gives the sum of its arguments, each multiplied
    // by its position. Seven arguments, one float among integers and one
    // integer among floats at each position; then any types, up to twelve.
    let mut signatures: Vec<Vec<Type>> = vec![];
    for at in 0..7 {
        signatures.push((0..7).map(|i| if i == at { F64 } else { I64 }).collect());
        signatures.push((0..7).map(|i| if i == at { I32 } else { F32 }).collect());
    }
    for _ in 0..26 {
        let n = 1 + rng.below(12) as usize;
        signatures.push((0..n).map(|_| Type::ALL[rng.below(7) as usize]).collect());
    }
    for (k, types) in signatures.iter().enumerate() {
        let name = format!("w{k}");
        m.functions.push(function(&name, types, Some(F64), |b, p| {
            let sum = weighted(b, p);
            b.ret(Some(sum));
        }));
        let values: Vec<f64> = types.iter().map(|&t| rng.value(t)).collect();
        let params: Vec<&str> = types.iter().map(|&t| c_wide_type(t)).collect();
        let args: Vec<String> = types.iter().zip(&values).map(|(&t, &v)| garbled_literal(&mut rng, t, v)).collect();
        writeln!(decls, "MS double {name}({});", params.join(", ")).unwrap();
        writeln!(calls, "  check_d(\"{name}\", {name}({}), {:?});", args.join(", "), weighted_value(&values)).unwrap();
    }

    // RYVEX calls C: `fwd<k>` passes its arguments, last first, to the C
    // function `c<k>`, by name; `ind<k>` through its address.
    let c_types = [I32, I64, Ptr, F32, F64];
    for k in 0..24 {
        let n = if k < 2 { k } else { rng.below(11) as usize };
        let types: Vec<Type> = (0..n).map(|_| c_types[rng.below(5) as usize]).collect();
        let reversed: Vec<Type> = types.iter().rev().copied().collect();
        let values: Vec<f64> = types.iter().map(|&t| rng.value(t)).collect();
        let want = weighted_value(&values.iter().rev().copied().collect::<Vec<f64>>());
        let callee = format!("c{k}");
        // The C function.
        let params: Vec<String> = reversed.iter().enumerate().map(|(i, &t)| format!("{} a{i}", c_type(t))).collect();
        let terms: Vec<String> = reversed
            .iter()
            .enumerate()
            .map(|(i, &t)| format!("{} * (double){}a{i}", i + 1, if t == Ptr { "(i64)" } else { "" }))
            .collect();
        let params = if params.is_empty() { "void".to_string() } else { params.join(", ") };
        let terms = if terms.is_empty() { "0".to_string() } else { terms.join(" + ") };
        writeln!(decls, "MS double {callee}({params}) {{ return {terms}; }}").unwrap();
        let c_params: Vec<&str> = types.iter().map(|&t| c_type(t)).collect();
        let c_args: Vec<String> = types.iter().zip(&values).map(|(&t, &v)| typed_literal(t, v)).collect();

        let name = format!("fwd{k}");
        m.functions.push(function(&name, &types, Some(F64), |b, p| {
            let args: Vec<Value> = p.iter().rev().copied().collect();
            let r = b.call(callee.clone(), args, Some(F64));
            b.ret(Some(r));
        }));
        let list = if c_params.is_empty() { "void".to_string() } else { c_params.join(", ") };
        writeln!(decls, "MS double {name}({list});").unwrap();
        writeln!(calls, "  check_d(\"{name}\", {name}({}), {want:?});", c_args.join(", ")).unwrap();

        let name = format!("ind{k}");
        let mut with_address = vec![Ptr];
        with_address.extend(&types);
        m.functions.push(function(&name, &with_address, Some(F64), |b, p| {
            let args: Vec<Value> = p[1..].iter().rev().copied().collect();
            let r = b.call_ind(p[0], args, Some(F64));
            b.ret(Some(r));
        }));
        let mut list = vec!["void *"];
        list.extend(&c_params);
        let mut args = vec![format!("(void *){callee}")];
        args.extend(c_args);
        writeln!(decls, "MS double {name}({});", list.join(", ")).unwrap();
        writeln!(calls, "  check_d(\"{name}\", {name}({}), {want:?});", args.join(", ")).unwrap();
    }

    // Results of every type: 3x + 1 cut to an integer type, y for floats.
    for t in Type::ALL {
        let name = format!("ret_{}", t.name());
        m.functions.push(function(&name, &[I64, F64], Some(t), |b, p| {
            let r = match t {
                F64 => {
                    let half = b.fconst(F64, 0.5);
                    b.bin(BinOp::FAdd, p[1], half)
                }
                F32 => b.cast(CastOp::FTrunc, p[1], F32),
                _ => {
                    let (three, one) = (b.iconst(I64, 3), b.iconst(I64, 1));
                    let x = b.bin(BinOp::Mul, p[0], three);
                    let x = b.bin(BinOp::Add, x, one);
                    match t {
                        I64 => x,
                        Ptr => b.cast(CastOp::Bitcast, x, Ptr),
                        _ => b.cast(CastOp::Trunc, x, t),
                    }
                }
            };
            b.ret(Some(r));
        }));
        writeln!(decls, "MS {} {name}(i64, double);", c_type(t)).unwrap();
        for x in [1000i64, -77_000_000_000, 43] {
            let check = match t {
                F64 => format!("check_d(\"{name}\", {name}({x}ll, 2.25), 2.75)"),
                F32 => format!("check_d(\"{name}\", {name}({x}ll, -6.5), -6.5)"),
                Ptr => format!("check_i(\"{name}\", (i64){name}({x}ll, 0), {x}ll * 3 + 1)"),
                _ => format!("check_i(\"{name}\", {name}({x}ll, 0), ({})({x}ll * 3 + 1))", c_type(t)),
            };
            writeln!(calls, "  {check};").unwrap();
        }
    }
    format!("{decls}\nstatic void generated_tests(void) {{\n{calls}}}\n")
}

/// The module, and the whole C source.
fn abi_test() -> (Module, String) {
    let mut m = Module::default();
    fixed_functions(&mut m);
    let generated = generated_functions(&mut m);
    verify::module(&m).unwrap_or_else(|e| panic!("{e}"));
    let c = format!("{}\n{}\n{generated}", include_str!("win64_harness.c"), assembly());
    (m, c)
}

/// What the harness prints when every check passes.
fn assert_harness_passed(what: &str, out: &Output, checks: u32) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("FAIL"), "{what}:\n{stdout}{stderr}");
    assert!(stdout.starts_with("sys write from RYVEX\n"), "{what}:\n{stdout}{stderr}");
    let last = stdout.lines().last().unwrap_or_default();
    let checked: u32 = last
        .strip_prefix("checked ")
        .and_then(|l| l.strip_suffix(", failed 0"))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{what}:\n{stdout}{stderr}"));
    assert!(checked >= checks, "{what}: {checked} checks only");
    assert_eq!(out.status.code(), Some(0), "{what}: {:?}\n{stdout}{stderr}", out.status);
}

/// The convention, run on Linux: C compiled by the system's compilers, whose
/// `ms_abi` functions follow the Windows convention, calls RYVEX code and is
/// called by it.
#[test]
fn c_and_ryvex_call_each_other_with_the_windows_convention() {
    let (m, c) = abi_test();
    let obj = windows_object(&m);
    let dir = TempDir::new("abi");
    // The ELF writer writes the code of an object whatever its system.
    let object = dir.write("ryvex.o", ryvex_codegen::elf::write_object(&obj).unwrap());
    let source = dir.write("harness.c", &c);
    let mut ran = 0;
    for cc in ["cc", "clang"] {
        if !have(cc) {
            eprintln!("no {cc}: skipped");
            continue;
        }
        for opt in ["-O0", "-O2"] {
            let exe = dir.path(&format!("abi-{cc}{opt}"));
            run(Command::new(cc).args([opt, "-pthread", "-o"]).arg(&exe).arg(&source).arg(&object));
            assert_harness_passed(&format!("{cc} {opt}"), &run_program(&exe), 137);
            ran += 1;
        }
    }
    if ran == 0 {
        eprintln!("no C compiler: nothing was run");
    }
}

/// The same checks as a Windows program: the C compiled by clang for
/// Windows, RYVEX code in a PE/COFF object, linked by `lld-link` against
/// `kernel32.dll` alone, run by wine. There, the C also walks the stack out
/// of RYVEX functions as the system does for an exception
/// (`RtlVirtualUnwind`, with the tables of the object), and finds every
/// register their caller had.
#[test]
fn c_and_ryvex_call_each_other_in_a_windows_program() {
    let test = "the harness as a Windows program";
    if !need(test, &["clang", "lld-link", "llvm-dlltool"]) {
        return;
    }
    let Some(wine) = wine() else {
        eprintln!("{test}: no wine: skipped");
        return;
    };
    let (m, c) = abi_test();
    let obj = windows_object(&m);
    let dir = TempDir::new("abi-pe");
    let object = dir.write("ryvex.obj", ryvex_codegen::write_object(&obj).unwrap());
    let source = dir.write("harness.c", &c);
    let lib = kernel32_lib(&dir);
    for opt in ["-O0", "-O2"] {
        let harness = dir.path(&format!("harness{opt}.obj"));
        run(Command::new("clang")
            .args(["--target=x86_64-pc-windows-msvc", opt, "-ffreestanding", "-fno-builtin", "-fno-stack-protector"])
            // The C functions too must be ones a stack is walked through.
            .arg("-funwind-tables")
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&harness));
        let exe = dir.path(&format!("abi{opt}.exe"));
        run(Command::new("lld-link")
            .args(["/nodefaultlib", "/subsystem:console", "/stack:8388608", "/entry:start"])
            .arg(format!("/out:{}", exe.display()))
            .arg(&harness)
            .arg(&object)
            .arg(&lib));
        // 30 of them walk the stack through RYVEX functions.
        assert_harness_passed(&format!("wine, clang {opt}"), &run_wine(&wine, &exe), 163);
    }
}

/// Whether the instructions of a function end with `last`: the floats it
/// reads are after them, at a multiple of 8.
fn ends_with(code: &[u8], last: [u8; 2]) -> bool {
    let Some(at) = code.windows(2).rposition(|w| w == last) else { return false };
    let floats = (at + 2).next_multiple_of(8);
    code[at + 2..].iter().take(floats - at - 2).all(|&b| b == 0xcc) && code.len().saturating_sub(floats) % 8 == 0
}

/// The registers a call keeps are used, and saved: the test above would
/// prove nothing of a function that never wrote them.
#[test]
fn registers_kept_by_calls_are_used_and_saved() {
    let (m, _) = abi_test();
    // First with the frame pointer (-fno-omit-frame-pointer).
    let obj = ryvex_codegen::frame_pointer::with(true, || windows_object(&m));
    let code = |name: &str| &obj.functions.iter().find(|f| f.name == name).unwrap().code;
    let keep = code("keep");
    assert_eq!(&keep[..4], [0x55, 0x48, 0x89, 0xe5], "push rbp; mov rbp, rsp");
    // After `sub rsp`: mov [rbp - n], r for rbx, rsi, rdi, r12 to r15...
    let mut at = keep.iter().position(|&b| b == 0xec).unwrap() + 1;
    at += if keep[at - 2] == 0x81 { 4 } else { 1 };
    let mut general = vec![];
    while matches!(keep[at], 0x48 | 0x4c) && keep[at + 1] == 0x89 && keep[at + 2] & 0xc7 == 0x45 {
        general.push(((keep[at] & 4) << 1) | ((keep[at + 2] >> 3) & 7));
        at += 4;
    }
    assert_eq!(general, [3, 6, 7, 12, 13, 14, 15], "rbx, rsi, rdi, r12 to r15");
    // ... then movaps [rbp - n], xmm for xmm6 to xmm15, at multiples of 16.
    let mut vector = vec![];
    loop {
        let rex = usize::from(keep[at] == 0x44);
        if keep[at + rex..at + rex + 2] != [0x0f, 0x29] {
            break;
        }
        let modrm = keep[at + rex + 2];
        let (short, long) = (modrm & 0xc7 == 0x45, modrm & 0xc7 == 0x85);
        assert!(short || long, "relative to rbp");
        let off = if short {
            keep[at + rex + 3] as i8 as i32
        } else {
            i32::from_le_bytes(keep[at + rex + 3..at + rex + 7].try_into().unwrap())
        };
        assert_eq!(off % 16, 0, "movaps wants an address that is a multiple of 16");
        vector.push(8 * rex as u8 + ((modrm >> 3) & 7));
        at += rex + if short { 4 } else { 7 };
    }
    assert_eq!(vector, (6..16).collect::<Vec<u8>>(), "xmm6 to xmm15");
    // What the object tells Windows of these instructions: where they end,
    // and one code for the push, one or two for the frame, two per register.
    let info = &obj.data.iter().find(|d| d.name == ".xdata$keep").expect("unwinding information").bytes;
    assert_eq!((info[0], info[1] as usize, info[3]), (1, at, 0), "version 1, the prologue, no frame register");
    let frame_codes = if keep[..at].windows(3).any(|w| w == [0x48, 0x83, 0xec]) { 1 } else { 2 };
    assert_eq!(info[2], 1 + frame_codes + 2 * 17);
    assert_eq!(info.len(), 4 + 2 * (info[2] as usize).next_multiple_of(2));
    let codes = &info[4..4 + 2 * info[2] as usize];
    assert_eq!(codes[codes.len() - 2..], [0x01, 0x50], "the first code: at 1, push (0) of rbp (5)");
    assert!(ends_with(keep, [0x5d, 0xc3]), "pop rbp; ret: an end Windows recognizes");

    // The big frame is read page by page before it is taken, rsp still:
    // sub r11, 4096; test [r11], eax.
    let probe = [0x49, 0x81, 0xeb, 0x00, 0x10, 0x00, 0x00, 0x41, 0x85, 0x03];
    assert!(code("big_frame").windows(probe.len()).any(|w| w == probe));
    assert!(!keep.windows(probe.len()).any(|w| w == probe));
    // The same functions for Linux save neither rsi, rdi nor XMM registers.
    let linux = X64.compile(&m).unwrap();
    let keep = &linux.functions.iter().find(|f| f.name == "keep").unwrap().code;
    assert!(!keep.windows(2).any(|w| w == [0x0f, 0x29]));

    // Without it, as clang: push r (50+r, 41 50+r) for the general ones,
    // rbp one of them, then `sub rsp`, then movaps [rsp + n], xmm.
    let obj = windows_object(&m);
    let keep = &obj.functions.iter().find(|f| f.name == "keep").unwrap().code;
    let (mut at, mut general) = (0, vec![]);
    loop {
        let rex = usize::from(keep[at] == 0x41);
        if keep[at + rex] & 0xf8 != 0x50 {
            break;
        }
        general.push(8 * rex as u8 + (keep[at + rex] & 7));
        at += rex + 1;
    }
    assert_eq!(general, [3, 6, 7, 12, 13, 14, 15, 5], "rbx, rsi, rdi, r12 to r15, rbp");
    assert!(matches!(keep[at..at + 3], [0x48, 0x83 | 0x81, 0xec]), "sub rsp, imm");
    // UWOP_ALLOC_SMALL, or UWOP_ALLOC_LARGE and its size.
    let frame_codes = if keep[at + 1] == 0x83 { 1 } else { 2 };
    at += if keep[at + 1] == 0x81 { 7 } else { 4 };
    let mut vector = vec![];
    loop {
        let rex = usize::from(keep[at] == 0x44);
        if keep[at + rex..at + rex + 2] != [0x0f, 0x29] {
            break;
        }
        let (modrm, sib) = (keep[at + rex + 2], keep[at + rex + 3]);
        let (short, long) = (modrm & 0xc7 == 0x44, modrm & 0xc7 == 0x84);
        assert!((short || long) && sib == 0x24, "relative to rsp");
        let off = if short {
            keep[at + rex + 4] as i8 as i32
        } else {
            i32::from_le_bytes(keep[at + rex + 4..at + rex + 8].try_into().unwrap())
        };
        assert_eq!(off % 16, 0, "movaps wants an address that is a multiple of 16");
        vector.push(8 * rex as u8 + ((modrm >> 3) & 7));
        at += rex + if short { 5 } else { 8 };
    }
    assert_eq!(vector, (6..16).collect::<Vec<u8>>(), "xmm6 to xmm15");
    let info = &obj.data.iter().find(|d| d.name == ".xdata$keep").expect("unwinding information").bytes;
    assert_eq!((info[0], info[1] as usize, info[3]), (1, at, 0), "version 1, the prologue, no frame register");
    assert_eq!(info[2] as usize, general.len() + frame_codes + 2 * 10);
    let codes = &info[4..4 + 2 * info[2] as usize];
    assert_eq!(codes[codes.len() - 2..], [0x01, 0x30], "the first code: at 1, push (0) of rbx (3)");
    assert!(ends_with(keep, [0x5b, 0xc3]), "pop rbx; ret: an end Windows recognizes");
}

// ---------------------------------------------------------------------------
// Whole programs.
// ---------------------------------------------------------------------------

/// A program with the function of `arith.ry-ir` that prints a signed
/// integer and a new line.
fn with_print(text: &str) -> String {
    let arith = include_str!("arith.ry-ir");
    let start = arith.find("data @nl").expect("print in arith");
    let end = arith.find("fn @many").expect("print in arith");
    format!("{}\n{text}", &arith[start..end])
}

/// Programs of the IR: each prints through `sys write` and returns a status.
fn programs() -> Vec<(&'static str, Module)> {
    let hello = r#"
data @msg align 1 = "Hello from RYVEX on Windows\n"
data @err align 1 = "and on the standard error\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 28
  v3:i64 = sys write(v1, v0, v2)
  v4:ptr = addr @err
  v5:i32 = iconst 2
  v6:i64 = iconst 26
  v7:i64 = sys write(v5, v4, v6)
  v8:i64 = add v3, v7
  v9:i32 = trunc v8
  ret v9
}
"#;
    let exit = r#"
data @msg align 1 = "leaving\n"
fn @leave(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  ret
}
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 8
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = iconst 77
  call @leave(v4)
  v5:i32 = iconst 1
  ret v5
}
"#;
    [
        ("hello", hello.to_string()),
        ("exit", exit.to_string()),
        ("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir").to_string()),
        ("arith", include_str!("arith.ry-ir").to_string()),
        ("floats", with_print(include_str!("../../ryvex-a64/tests/floats.ry-ir"))),
        ("frames", with_print(include_str!("../../ryvex-a64/tests/frames.ry-ir"))),
        ("recursion", with_print(include_str!("../../ryvex-a64/tests/recursion.ry-ir"))),
        ("narrow", with_print(include_str!("../../ryvex-a64/tests/narrow.ry-ir"))),
        ("convs", include_str!("../../ryvex-ir/tests/convs.ry-ir").to_string()),
        ("stackargs", with_print(include_str!("../../ryvex-a64/tests/stackargs.ry-ir"))),
    ]
    .into_iter()
    .map(|(name, text)| {
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
        (name, m)
    })
    .collect()
}

fn assert_like_the_interpreter(what: &str, m: &Module, out: &Output) {
    // The interpreter recurses as the program does: it needs a deep stack.
    let want = std::thread::scope(|s| {
        let run = || interp::run(m, "main", &[], 50_000_000);
        std::thread::Builder::new().stack_size(1 << 30).spawn_scoped(s, run).unwrap().join().unwrap()
    });
    let want = want.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{what}: stdout");
    assert_eq!(String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&want.stderr), "{what}: stderr");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{what}: status ({:?})", out.status);
}

/// `kernel32.dll` on Linux, and a `main` that calls the entry of a Windows
/// program as Windows does: as a function.
const PROGRAM_HOST: &str = r#"
#include <unistd.h>
#define MS __attribute__((ms_abi))
MS void *GetStdHandle(unsigned which) {
  unsigned fd = (unsigned)-10 - which;
  return (void *)(unsigned long)(fd < 3 ? 100 + fd : (unsigned)-1);
}
MS int WriteFile(void *handle, const void *bytes, unsigned n, unsigned *written, void *overlapped) {
  unsigned long fd = (unsigned long)handle - 100;
  long r;
  if (fd > 2 || overlapped) return 0;
  r = write((int)fd, bytes, n);
  if (r < 0) return 0;
  *written = (unsigned)r;
  return 1;
}
MS void ExitProcess(unsigned code) { _exit((int)code); }
MS void __ryvex_start(void);
void host(void) {
  __ryvex_start();
  _exit(99);
}
/* The program has its own `main`: the host starts before the C library
   would call one. */
__asm__(".globl _start\n_start:\n andq $-16, %rsp\n call host\n hlt\n");
"#;

/// Whole programs compiled for Windows, run on Linux with a `kernel32.dll`
/// written in C, and compared with the interpreter.
#[test]
fn programs_for_windows_run_on_linux_with_a_kernel32_in_c() {
    if !need("programs with a kernel32 in C", &["cc"]) {
        return;
    }
    let dir = TempDir::new("programs");
    let host = dir.write("host.c", PROGRAM_HOST);
    for (name, m) in programs() {
        let obj = win64::compile_program(&m).unwrap();
        assert_eq!(obj.functions[0].name, win64::START);
        let object = dir.write(&format!("{name}.o"), ryvex_codegen::elf::write_object(&obj).unwrap());
        let exe = dir.path(name);
        run(Command::new("cc").args(["-nostartfiles", "-o"]).arg(&exe).arg(&host).arg(&object));
        assert_like_the_interpreter(name, &m, &run_program(&exe));
    }
}

fn readobj(args: &[&str], file: &Path) -> String {
    run(Command::new("llvm-readobj").args(args).arg(file))
}

/// The value of a field of the output of `llvm-readobj`: `Name: value`.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}: ");
    text.lines().find_map(|l| l.trim().strip_prefix(&key))
}

/// PE/COFF objects linked by `lld-link` with an import library for
/// `kernel32.dll`: every symbol is resolved, the image is one `llvm-readobj`
/// reads, and where wine is installed the program runs as the interpreter
/// says.
#[test]
fn objects_link_with_lld_link() {
    let test = "objects linked by lld-link";
    if !need(test, &["lld-link", "llvm-dlltool", "llvm-readobj"]) {
        return;
    }
    let wine = wine();
    if wine.is_none() {
        eprintln!("{test}: no wine: linked, not run");
    }
    let dir = TempDir::new("lld");
    let lib = kernel32_lib(&dir);
    for (name, m) in programs() {
        let obj = win64::compile_program(&m).unwrap();
        let object = dir.write(&format!("{name}.obj"), ryvex_codegen::write_object(&obj).unwrap());
        let exe = dir.path(&format!("{name}.exe"));
        // Warnings are errors: an object lld-link has doubts about fails.
        run(Command::new("lld-link")
            .args(["/nodefaultlib", "/subsystem:console", "/WX", "/stack:8388608"])
            .arg(format!("/entry:{}", win64::START))
            .arg(format!("/out:{}", exe.display()))
            .arg(&object)
            .arg(&lib));
        let image = readobj(&["--file-headers", "--sections", "--coff-imports"], &exe);
        assert_eq!(field(&image, "Format"), Some("COFF-x86-64"), "{name}");
        assert_eq!(field(&image, "Magic"), Some("0x20B"), "{name}");
        assert_eq!(field(&image, "Subsystem"), Some("IMAGE_SUBSYSTEM_WINDOWS_CUI (0x3)"), "{name}");
        assert!(image.contains("Name: KERNEL32.dll") || image.contains("Name: kernel32.dll"), "{name}:\n{image}");
        assert!(image.contains("Symbol: ExitProcess"), "{name}:\n{image}");
        if let Some(wine) = &wine {
            assert_like_the_interpreter(&format!("{name}, lld-link, wine"), &m, &run_wine(wine, &exe));
        }
    }
}

/// Executables linked by RYVEX itself: read by `llvm-readobj` as `lld-link`'s
/// are, and run by wine.
#[test]
fn executables_linked_by_ryvex() {
    let test = "executables linked by RYVEX";
    let wine = wine();
    if wine.is_none() {
        eprintln!("{test}: no wine: not run");
    }
    let reads = have("llvm-readobj");
    if !reads {
        eprintln!("{test}: no llvm-readobj: not read");
    }
    let dir = TempDir::new("pe");
    for (name, m) in programs() {
        let exe = dir.write(&format!("{name}.exe"), win64::compile_executable(&m).unwrap());
        if reads {
            let image = readobj(&["--file-headers", "--sections", "--coff-imports", "--coff-basereloc"], &exe);
            assert_eq!(field(&image, "Format"), Some("COFF-x86-64"), "{name}");
            assert_eq!(field(&image, "Magic"), Some("0x20B"), "{name}");
            assert_eq!(field(&image, "ImageBase"), Some("0x140000000"), "{name}");
            assert_eq!(field(&image, "Subsystem"), Some("IMAGE_SUBSYSTEM_WINDOWS_CUI (0x3)"), "{name}");
            assert!(image.contains("Name: kernel32.dll"), "{name}:\n{image}");
            assert!(image.contains("Symbol: ExitProcess"), "{name}:\n{image}");
            let writes = ryvex_codegen::windows::has_sys(&m);
            assert_eq!(image.contains("Symbol: WriteFile"), writes, "{name}:\n{image}");
            // An absolute address in the data is one the loader must know.
            let absolute = m.data.iter().any(|d| !d.relocs.is_empty());
            assert_eq!(image.contains("Type: DIR64"), absolute, "{name}:\n{image}");
        }
        if let Some(wine) = &wine {
            assert_like_the_interpreter(&format!("{name}, linked by RYVEX, wine"), &m, &run_wine(wine, &exe));
        }
    }
}

/// An import library for a library of Windows and some of its functions.
fn import_lib(dir: &TempDir, dll: &str, functions: &[&str]) -> PathBuf {
    let stem = dll.trim_end_matches(".dll");
    let def = dir.write(&format!("{stem}.def"), format!("LIBRARY {dll}\nEXPORTS\n{}\n", functions.join("\n")));
    let lib = dir.path(&format!("{stem}.lib"));
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&lib));
    lib
}

/// The requests to the system besides `write` and `exit`, the zeros no file
/// holds and the relative addresses in data, on Windows: in the executable
/// RYVEX links, and in the object, which `lld-link` links. Where wine is
/// installed both run as the interpreter says, and a second program checks
/// the answers of the system themselves.
#[test]
fn the_other_requests_reserved_zeros_and_relative_addresses() {
    let test = "the other requests on Windows";
    let system = parse::module(include_str!("../../ryvex-ir/tests/system.ry-ir")).unwrap();
    let checks = parse::module(include_str!("../../ryvex-codegen/tests/common/system_checks.ry-ir")).unwrap();
    verify::module(&system).unwrap();
    verify::module(&checks).unwrap();
    let wine = wine();
    if wine.is_none() {
        eprintln!("{test}: no wine: not run");
    }
    let reads = have("llvm-readobj");
    let dir = TempDir::new("system");
    // Linked by RYVEX: 65 MiB of zeros are in memory only.
    let image = win64::compile_executable(&system).unwrap();
    assert!(image.len() < 64 << 10, "an executable of {} bytes", image.len());
    let exe = dir.write("system.exe", image);
    let checks_exe = dir.write("checks.exe", win64::compile_executable(&checks).unwrap());
    if reads {
        let image = readobj(&["--sections", "--coff-imports"], &exe);
        assert!(image.contains("Name: kernel32.dll") && image.contains("Name: bcrypt.dll"), "{image}");
        for function in ["ReadFile", "GetSystemTimeAsFileTime", "QueryPerformanceCounter", "Sleep", "BCryptGenRandom"] {
            assert!(image.contains(&format!("Symbol: {function}")), "{function}:\n{image}");
        }
        // The section of the writable data is larger in memory than in the file.
        let data = image.split("Section {").find(|s| field(s, "Name").is_some_and(|n| n.starts_with(".data")));
        let data = data.unwrap_or_else(|| panic!("no .data:\n{image}"));
        let in_memory =
            field(data, "VirtualSize").and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok());
        let in_file = field(data, "RawDataSize").and_then(|v| v.parse::<u64>().ok());
        assert!(in_memory.unwrap() > 65 << 20 && in_file.unwrap() < 8192, "{data}");
    }
    if let Some(wine) = &wine {
        assert_like_the_interpreter("system, linked by RYVEX, wine", &system, &run_wine(wine, &exe));
        let out = run_wine(wine, &checks_exe);
        assert_eq!(out.status.code(), Some(0), "the check that fails, linked by RYVEX: {:?}", out.status);
    }
    // The object: `.bss`, the section the program names, whose name is in
    // the string table, and relative addresses in it.
    if !need(test, &["lld-link", "llvm-dlltool", "llvm-readobj"]) {
        return;
    }
    let libs = [
        kernel32_lib(&dir),
        import_lib(&dir, ryvex_codegen::windows::BCRYPT, &ryvex_codegen::windows::BCRYPT_FUNCTIONS),
    ];
    for (name, m) in [("system", &system), ("checks", &checks)] {
        let obj = win64::compile_program(m).unwrap();
        let object = dir.write(&format!("{name}.obj"), ryvex_codegen::write_object(&obj).unwrap());
        if name == "system" {
            let listing = readobj(&["--sections", "--relocations"], &object);
            let section = |name: &str| {
                let found = listing.split("Section {").find(|s| field(s, "Name").is_some_and(|n| n.starts_with(name)));
                found.unwrap_or_else(|| panic!("no {name}:\n{listing}")).to_string()
            };
            let bss = section(".bss");
            assert!(bss.contains("IMAGE_SCN_CNT_UNINITIALIZED_DATA"), "{bss}");
            assert_eq!(field(&bss, "RawDataSize"), Some("1048576"), "{bss}");
            assert_eq!(field(&bss, "PointerToRawData"), Some("0x0"), "{bss}");
            assert_eq!(field(&section("relative_pointers"), "RawDataSize"), Some("8"));
            let relocations = listing.split(") relative_pointers {").nth(1).unwrap_or_else(|| panic!("{listing}"));
            let relocations: Vec<&str> = relocations.lines().skip(1).take(2).map(str::trim).collect();
            let kind = |l: &str| l.split_whitespace().skip(1).take(2).collect::<Vec<_>>().join(" ");
            assert_eq!(kind(relocations[0]), "IMAGE_REL_AMD64_REL32 digits", "{listing}");
            assert_eq!(kind(relocations[1]), "IMAGE_REL_AMD64_REL32 near", "{listing}");
        }
        let exe = dir.path(&format!("{name}-lld.exe"));
        run(Command::new("lld-link")
            .args(["/nodefaultlib", "/subsystem:console", "/WX", "/stack:8388608"])
            .arg(format!("/entry:{}", win64::START))
            .arg(format!("/out:{}", exe.display()))
            .arg(&object)
            .args(&libs));
        let Some(wine) = &wine else { continue };
        let out = run_wine(wine, &exe);
        if name == "system" {
            assert_like_the_interpreter("system, lld-link, wine", m, &out);
        } else {
            assert_eq!(out.status.code(), Some(0), "the check that fails, lld-link: {:?}", out.status);
        }
    }
}

/// The Swift convention is compiled for x86-64 Linux only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = X64.compile_for(&m, Os::Windows).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 Linux only, not for Windows"), "{}", e.0);
    assert!(win64::compile_executable(&m).is_err());
}

/// A program of the C library: the entry RYVEX gives it takes the arguments
/// of the program from `msvcrt.dll`, calls `main(argc, argv)` and leaves
/// through `exit`, which writes what `printf` kept. The float among the
/// variable arguments of `printf` is read by it as an integer. The imports
/// are those the module names, each from the library that has it.
#[test]
fn c_programs_linked_with_msvcrt() {
    let m = parse::module(
        r#"
data @format align 1 = "%s has %d arguments and %.2f\n\x00"

export fn @main(i32, ptr) -> i32 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:ptr = load v1
  v3:ptr = addr @format
  v4:f64 = fconst 2.5
  v5:i32 = call @printf(v3, v2, v0, v4)
  v6:f64 = call @round(v4)
  v7:i32 = fptosi v6
  v8:i32 = add v7, v0
  ret v8
}
"#,
    )
    .unwrap();
    verify::module(&m).unwrap();
    // `round` is not in msvcrt.dll: the program is refused without a
    // library that has it.
    let refused = win64::compile_c_executable(&m, &[]).unwrap_err().0;
    assert_eq!(refused, "undefined symbol round: msvcrt.dll does not have it");
    let ucrt = [pe::Dll { name: "ucrtbase.dll", functions: &["round"] }];
    let dir = TempDir::new("c-program");
    let exe = dir.write("program.exe", win64::compile_c_executable(&m, &ucrt).unwrap());
    if have("llvm-readobj") {
        let image = readobj(&["--coff-imports"], &exe);
        let symbols: Vec<&str> = image.lines().filter_map(|l| l.trim().strip_prefix("Symbol: ")).collect();
        let mut names: Vec<&str> = symbols.iter().map(|s| s.split(' ').next().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["__getmainargs", "_set_output_format", "exit", "printf", "round"], "{image}");
        assert!(image.contains("Name: ucrtbase.dll") && image.contains("Name: msvcrt.dll"), "{image}");
        assert!(!image.contains("kernel32.dll"), "{image}");
    } else {
        eprintln!("C programs: no llvm-readobj: not read");
    }
    let Some(wine) = wine() else {
        eprintln!("C programs: no wine: not run");
        return;
    };
    let out = run_wine(&wine, &exe);
    let printed = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(printed.ends_with("program.exe has 1 arguments and 2.50\n"), "{printed:?}");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
}

/// A program that walks its own stack as Windows does for an exception:
/// from the deepest of six calls of `deep`, whose frames are larger than a
/// page, out of each function with the tables of the image, up to the entry.
/// It leaves with the number of functions walked out of: `walk`, `deep` six
/// times, `main`. A function without tables adds 100, a walk that does not
/// end 200.
const WALK: &str = r#"
fn @walk() -> i64 {
b0:
  v0:ptr = slot 1232, 16
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:ptr = slot 8, 8
  v4:ptr = slot 8, 8
  v5:i64 = iconst 0
  store v5, v4
  call @RtlCaptureContext(v0)
  jump b1
b1:
  v6:i64 = load v0+248
  v7:ptr = addr @__ryvex_start
  v8:i64 = bitcast v7
  v9:i64 = sub v6, v8
  v10:i64 = iconst 32
  v11:i8 = icmp ult v9, v10
  br v11, b4, b2
b2:
  v12:ptr = bitcast v5
  v13:ptr = call @RtlLookupFunctionEntry(v6, v1, v12)
  v14:i64 = bitcast v13
  v15:i8 = icmp eq v14, v5
  br v15, b5, b3
b3:
  v16:i32 = iconst 0
  v17:i64 = load v1
  v18:ptr = call @RtlVirtualUnwind(v16, v17, v6, v13, v0, v2, v3, v12)
  v19:i64 = load v4
  v20:i64 = iconst 1
  v21:i64 = add v19, v20
  store v21, v4
  v22:i64 = iconst 50
  v23:i8 = icmp ult v21, v22
  br v23, b1, b6
b4:
  v24:i64 = load v4
  ret v24
b5:
  v25:i64 = load v4
  v26:i64 = iconst 100
  v27:i64 = add v25, v26
  ret v27
b6:
  v28:i64 = iconst 200
  ret v28
}

fn @deep(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 5000, 16
  store v0, v1+4992
  v2:i64 = iconst 0
  v3:i8 = icmp eq v0, v2
  br v3, b1, b2
b1:
  v4:i64 = call @walk()
  ret v4
b2:
  v5:i64 = iconst 1
  v6:i64 = sub v0, v5
  v7:i64 = call @deep(v6)
  v8:i64 = load v1+4992
  v9:i64 = sub v8, v0
  v10:i64 = add v7, v9
  ret v10
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 5
  v1:i64 = call @deep(v0)
  v2:i32 = trunc v1
  ret v2
}
"#;

/// What `llvm-readobj --unwind` tells of an image, but where the linker put
/// the information of each function.
fn unwind_tables(image: &Path) -> String {
    let text = readobj(&["--unwind"], image);
    let kept = text.lines().filter(|l| !l.starts_with("File:") && !l.contains("UnwindInfoAddress"));
    kept.collect::<Vec<_>>().join("\n")
}

/// The tables for who walks the stack (`.pdata`, and what it points to), in
/// executables: those RYVEX links are the ones `lld-link` makes of the same
/// object, with one entry per function, and where wine is installed a
/// program walks its own stack with them, linked either way.
#[test]
fn stacks_are_walked_through_ryvex_functions() {
    let test = "walking the stack";
    let reads = have("llvm-readobj");
    let links = have("lld-link") && have("llvm-dlltool");
    let wine = wine();
    if !reads || !links {
        eprintln!("{test}: no llvm-readobj, lld-link or llvm-dlltool: the tables are not compared");
    }
    if wine.is_none() {
        eprintln!("{test}: no wine: no program walks its stack");
    }
    let dir = TempDir::new("walk");
    let lib = links.then(|| kernel32_lib(&dir));
    let functions = [&ryvex_codegen::windows::KERNEL32_FUNCTIONS[..], &WALKING[..]].concat();
    let kernel32 = pe::Dll { name: ryvex_codegen::windows::KERNEL32, functions: &functions };
    let walk = parse::module(WALK).unwrap();
    verify::module(&walk).unwrap();
    let mut all = programs();
    all.push(("walk", walk));
    for (name, m) in all {
        let obj = win64::compile_program(&m).unwrap();
        let ours = pe::link_executable_with(std::slice::from_ref(&obj), win64::START, &[kernel32]).unwrap();
        let ours = dir.write(&format!("{name}.exe"), ours);
        let theirs = lib.as_ref().map(|lib| {
            let object = dir.write(&format!("{name}.obj"), ryvex_codegen::write_object(&obj).unwrap());
            let exe = dir.path(&format!("{name}-lld.exe"));
            run(Command::new("lld-link")
                .args(["/nodefaultlib", "/subsystem:console", "/WX", "/stack:8388608"])
                .arg(format!("/entry:{}", win64::START))
                .arg(format!("/out:{}", exe.display()))
                .arg(&object)
                .arg(lib));
            exe
        });
        if reads {
            let tables = unwind_tables(&ours);
            assert_eq!(tables.matches("RuntimeFunction {").count(), obj.functions.len(), "{name}:\n{tables}");
            let headers = readobj(&["--file-headers"], &ours);
            let size = format!("0x{:X}", 12 * obj.functions.len());
            assert_eq!(field(&headers, "ExceptionTableSize"), Some(size.as_str()), "{name}");
            if let Some(theirs) = &theirs {
                assert_eq!(tables, unwind_tables(theirs), "{name}");
            }
        }
        if name != "walk" {
            continue;
        }
        if let Some(wine) = &wine {
            for (linker, exe) in [("RYVEX", Some(&ours)), ("lld-link", theirs.as_ref())] {
                let Some(exe) = exe else { continue };
                let out = run_wine(wine, exe);
                assert_eq!(out.status.code(), Some(8), "walk, linked by {linker}: {:?}", out.status);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PE/COFF objects, beside those of clang.
// ---------------------------------------------------------------------------

/// What `llvm-readobj --sections --symbols --relocations` tells of an object.
#[derive(Debug, Default, PartialEq)]
struct ObjectFacts {
    machine: String,
    /// Name and flags of `.text`, `.data`, `.rdata`, `.xdata` and `.pdata`.
    sections: Vec<(String, String)>,
    /// Name, section, storage class and kind (function or not) of symbols.
    symbols: Vec<(String, String, String, String)>,
    /// Section, kind and symbol of relocations. In `.pdata`, the symbol is
    /// `.xdata` or code, which clang names by its section, RYVEX by its
    /// function.
    relocations: Vec<(String, String, String)>,
}

fn object_facts(file: &Path, symbols: &[&str]) -> ObjectFacts {
    let text = readobj(&["--file-headers", "--sections", "--symbols", "--relocations"], file);
    let mut facts = ObjectFacts { machine: field(&text, "Machine").unwrap().to_string(), ..Default::default() };
    let kept = [".text", ".data", ".rdata", ".xdata", ".pdata"];
    let word = |s: &str| s.split(' ').next().unwrap_or_default().to_string();
    // Blocks `Section {` ... `}` and `Symbol {` ... `}`, two spaces in.
    let mut block: Option<(&str, String)> = None;
    let mut reloc_section = String::new();
    for line in text.lines() {
        match line {
            "  Section {" | "  Symbol {" => block = Some((line.trim(), String::new())),
            "  }" => {
                let Some((kind, body)) = block.take() else { continue };
                let name = word(field(&body, "Name").unwrap());
                if kind == "Section {" && kept.contains(&name.as_str()) {
                    let flags = body.lines().find_map(|l| l.trim().strip_prefix("Characteristics [")).unwrap();
                    facts.sections.push((name, flags.trim().to_string()));
                } else if kind == "Symbol {" && symbols.contains(&name.as_str()) {
                    let section = word(field(&body, "Section").unwrap());
                    let class = word(field(&body, "StorageClass").unwrap());
                    let complex = word(field(&body, "ComplexType").unwrap());
                    facts.symbols.push((name, section, class, complex));
                }
            }
            _ => {
                if let Some((_, body)) = &mut block {
                    body.push_str(line);
                    body.push('\n');
                } else if let Some(rest) = line.trim().strip_prefix("Section (") {
                    // `Section (1) .text {`
                    reloc_section = rest.split(' ').nth(1).unwrap_or_default().to_string();
                } else if line.trim().starts_with("0x") && kept.contains(&reloc_section.as_str()) {
                    // `0xD IMAGE_REL_AMD64_REL32 ext (14)`
                    let mut parts = line.split_whitespace().skip(1);
                    let (kind, mut symbol) = (parts.next().unwrap(), parts.next().unwrap());
                    if reloc_section == ".pdata" && symbol != ".xdata" {
                        symbol = "(code)";
                    }
                    facts.relocations.push((reloc_section.clone(), kind.to_string(), symbol.to_string()));
                }
            }
        }
    }
    facts.sections.sort();
    facts.symbols.sort();
    facts.relocations.sort();
    facts.relocations.dedup();
    facts
}

/// An object of RYVEX and the object clang writes for the same program in
/// C: the same machine, the same sections with the same flags, the same
/// symbols in the same sections with the same classes, the same kinds of
/// relocations to the same symbols, the same tables for who walks the
/// stack.
#[test]
fn objects_are_what_clang_writes_for_the_same_program() {
    if !need("objects beside those of clang", &["clang", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let m = parse::module(
        r#"
data @message align 16 = "a message\x00"
data mut @counter align 16 = "\x07\x00\x00\x00"
data mut @table align 16 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @helper, 8: @counter, 16: @message+2 }

fn @helper(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = call @external(v0)
  v2:i32 = iconst 1
  v3:i32 = add v1, v2
  ret v3
}

export fn @entry(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = call @external(v0)
  v2:ptr = addr @counter
  v3:i32 = load v2
  v4:i32 = call @helper(v3)
  v5:i32 = add v1, v4
  ret v5
}
"#,
    )
    .unwrap();
    let c = r#"
extern int external(int);
const char message[16] __attribute__((aligned(16))) = "a message";
int counter __attribute__((aligned(16))) = 7;
static __attribute__((noinline)) int helper(int a) { return external(a) + 1; }
void *table[3] __attribute__((aligned(16))) = {(void *)helper, &counter, (void *)(message + 2)};
int entry(int a) { return external(a) + helper(counter); }
"#;
    let mut obj = windows_object(&m);
    // As in the C: `message` and the data are seen by other objects.
    for d in &mut obj.data {
        d.linkage = Linkage::Export;
    }
    let dir = TempDir::new("coff");
    let ours = dir.write("ours.obj", ryvex_codegen::write_object(&obj).unwrap());
    let source = dir.write("theirs.c", c);
    let theirs = dir.path("theirs.obj");
    run(Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-ffreestanding", "-funwind-tables", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&theirs));
    let symbols = ["entry", "helper", "external", "counter", "table", "message"];
    let (ours_facts, theirs_facts) = (object_facts(&ours, &symbols), object_facts(&theirs, &symbols));
    assert_eq!(ours_facts.machine, "IMAGE_FILE_MACHINE_AMD64 (0x8664)");
    assert_eq!(ours_facts.sections.len(), 5);
    assert_eq!(ours_facts.symbols.len(), symbols.len());
    assert_eq!(ours_facts.relocations.len(), 8);
    assert_eq!(ours_facts, theirs_facts);
    // Both say how to walk out of the two functions; `entry` takes a frame.
    let (ours_unwind, theirs_unwind) = (readobj(&["--unwind"], &ours), readobj(&["--unwind"], &theirs));
    for unwind in [&ours_unwind, &theirs_unwind] {
        assert_eq!(unwind.matches("RuntimeFunction {").count(), 2, "{unwind}");
        for wanted in
            ["StartAddress: entry", "StartAddress: helper", "EndAddress: entry +0x", "Version: 1", "ALLOC_SMALL"]
        {
            assert!(unwind.contains(wanted), "no {wanted:?} in:\n{unwind}");
        }
    }
    // Neither keeps a frame pointer.
    assert!(!ours_unwind.contains("reg=RBP") && !theirs_unwind.contains("reg=RBP"), "{ours_unwind}");

    // A disassembler finds the functions and their relocations.
    let listing = run(Command::new("llvm-objdump").args(["-d", "-r"]).arg(&ours));
    for wanted in ["<entry>:", "<helper>:", "IMAGE_REL_AMD64_REL32\texternal", "IMAGE_REL_AMD64_REL32\tcounter", "retq"]
    {
        assert!(listing.contains(wanted), "no {wanted:?} in:\n{listing}");
    }
}

/// Functions of the IR that take and return vectors, compiled for Windows:
/// each vector argument, named or variable, is the address of a copy
/// aligned to 16 that the caller makes, in the position of the vector (a
/// register up to the fourth, a word of the stack after), and a vector
/// result is whole in xmm0, as the Microsoft convention passes `__m128`
/// (not `__vectorcall`).
const VECTOR_FUNCTIONS: &str = r#"
export fn @r_mix(i32x4, i64, i32x4, f32x4, i64, i32x4) -> i32x4 {
b0:
  v0:i32x4 = param 0
  v1:i64 = param 1
  v2:i32x4 = param 2
  v3:f32x4 = param 3
  v4:i64 = param 4
  v5:i32x4 = param 5
  v6:i32 = trunc v1
  v7:i32x4 = vsplat v6
  v8:i32x4 = vmul v0, v7
  v9:i32x4 = vadd v8, v2
  v10:i32x4 = fptosi v3
  v11:i32x4 = vsub v9, v10
  v12:i32 = trunc v4
  v13:i32x4 = vsplat v12
  v14:i32x4 = vxor v11, v13
  v15:i32x4 = vadd v14, v5
  ret v15
}

export fn @r_floats(f32x4, f32x4, f64) -> f32x4 {
b0:
  v0:f32x4 = param 0
  v1:f32x4 = param 1
  v2:f64 = param 2
  v3:f32x4 = vfmul v0, v1
  v4:f32 = fptrunc v2
  v5:f32x4 = vsplat v4
  v6:f32x4 = vfadd v3, v5
  ret v6
}

export fn @r_pair(i64x2, i64x2, i64x2, i64x2, i64x2) -> i64x2 {
b0:
  v0:i64x2 = param 0
  v1:i64x2 = param 1
  v2:i64x2 = param 2
  v3:i64x2 = param 3
  v4:i64x2 = param 4
  v5:i64x2 = vadd v1, v1
  v6:i64x2 = vadd v0, v5
  v7:i64x2 = vconst [3, 3]
  v8:i64x2 = vmul v2, v7
  v9:i64x2 = vadd v6, v8
  v10:i64x2 = vconst [5, 5]
  v11:i64x2 = vmul v3, v10
  v12:i64x2 = vadd v9, v11
  v13:i64x2 = vconst [7, 7]
  v14:i64x2 = vmul v4, v13
  v15:i64x2 = vadd v12, v14
  ret v15
}

export fn @r_calls(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = trunc v0
  v2:i32x4 = vconst [1, -2, 3, 4]
  v3:i32x4 = vinsert v2, v1, 3
  v4:i32x4 = vsplat v1
  v5:f32x4 = vconst [2.5, -7.75, 100.0, 0.5]
  v6:i64 = iconst 5
  v7:i32x4 = call @c_mix(v3, v0, v4, v5, v6, v2)
  v8:ptr = addr @c_floats
  v9:f32x4 = sitofp v3
  v10:f64 = fconst 0.25
  v11:f32x4 = call_ind v8(v9, v5, v10)
  v12:i64x2 = bitcast v7
  v13:i64x2 = bitcast v11
  v14:i64x2 = call @c_pair(v12, v13, v12, v13, v12)
  v15:i32x4 = call @r_mix(v3, v0, v4, v11, v6, v7)
  v16:i64x2 = bitcast v15
  v17:i64x2 = vadd v14, v16
  v18:i64 = vextract v17, 0
  v19:i64 = vextract v17, 1
  v20:i64 = iconst 31
  v21:i64 = mul v18, v20
  v22:i64 = add v21, v19
  v23:i64 = iconst 2
  v24:f64 = call @c_total(v23, v9, v10, v5, v10, v0)
  v25:i64 = fptosi v24
  v26:i64 = add v22, v25
  ret v26
}
"#;

/// The C around [`VECTOR_FUNCTIONS`]: the same functions in C, which those
/// of RYVEX call, and the calls of both, whose results must be the same. It
/// returns the number of those that are not.
const VECTOR_HARNESS: &str = r#"
typedef float v4f __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));
typedef long long v2l __attribute__((vector_size(16)));
typedef unsigned long long u64;

#ifdef _WIN32
#define MS
typedef __builtin_va_list ms_va_list;
#define ms_va_start(ap, last) __builtin_va_start(ap, last)
#define ms_va_arg(ap, t) __builtin_va_arg(ap, t)
#define ms_va_end(ap) __builtin_va_end(ap)
void ExitProcess(unsigned);
int _fltused = 1;
#else
#define MS __attribute__((ms_abi))
typedef __builtin_ms_va_list ms_va_list;
#define ms_va_start(ap, last) __builtin_ms_va_start(ap, last)
#define ms_va_arg(ap, t) __builtin_va_arg(ap, t)
#define ms_va_end(ap) __builtin_ms_va_end(ap)
#endif

MS v4i r_mix(v4i a, long long k, v4i b, v4f f, long long j, v4i c);
MS v4f r_floats(v4f a, v4f b, double d);
MS v2l r_pair(v2l a, v2l b, v2l c, v2l d, v2l e);
MS long long r_calls(long long k);

MS v4i c_mix(v4i a, long long k, v4i b, v4f f, long long j, v4i c) {
    return ((a * (int)k + b - __builtin_convertvector(f, v4i)) ^ (int)j) + c;
}
MS v4f c_floats(v4f a, v4f b, double d) { return a * b + (float)d; }
MS v2l c_pair(v2l a, v2l b, v2l c, v2l d, v2l e) { return a + b * 2 + c * 3 + d * 5 + e * 7; }
MS double c_total(long long n, ...) {
    ms_va_list ap;
    ms_va_start(ap, n);
    double t = 0;
    for (long long i = 0; i < n; i++) {
        v4f v = ms_va_arg(ap, v4f);
        double d = ms_va_arg(ap, double);
        t = t * 3 + v[0] + v[1] * 2 + v[2] * 4 + v[3] * 8 + d;
    }
    t += (double)ms_va_arg(ap, long long);
    ms_va_end(ap);
    return t;
}

/* What r_calls computes, in C. */
static long long calls(long long k) {
    v4i a = {1, -2, 3, (int)k}, b = {(int)k, (int)k, (int)k, (int)k}, c = {1, -2, 3, 4};
    v4f f = {2.5f, -7.75f, 100.0f, 0.5f};
    v4i m = c_mix(a, k, b, f, 5, c);
    v4f g = c_floats(__builtin_convertvector(a, v4f), f, 0.25);
    v2l p = c_pair((v2l)m, (v2l)g, (v2l)m, (v2l)g, (v2l)m);
    v2l s = p + (v2l)c_mix(a, k, b, g, 5, m);
    return s[0] * 31 + s[1] + (long long)c_total(2, __builtin_convertvector(a, v4f), 0.25, f, 0.25, k);
}

static int same(v2l a, v2l b) { return a[0] == b[0] && a[1] == b[1]; }

static int run(void) {
    int wrong = 0;
    for (long long k = -3; k <= 3; k++) {
        v4i a = {(int)k, 7, -9, (int)k * 1000}, b = {3, (int)k, 5, -1}, c = {(int)k * k, 0, 1, 2};
        v4f f = {(float)k * 1.5f, 2.25f, -100.0f, 0.5f};
        wrong += !same((v2l)r_mix(a, k, b, f, k * 3, c), (v2l)c_mix(a, k, b, f, k * 3, c));
        v4f g = {(float)k, 0.125f, 3.0f, -2.5f};
        wrong += !same((v2l)r_floats(f, g, (double)k / 4), (v2l)c_floats(f, g, (double)k / 4));
        v2l x = {k, 1}, y = {-k, k * k}, z = {1LL << 40, 3};
        wrong += !same(r_pair(x, y, z, x, y), c_pair(x, y, z, x, y));
        MS v2l (*pair)(v2l, v2l, v2l, v2l, v2l) = k > 0 ? r_pair : c_pair;
        wrong += !same(pair(z, x, y, z, x), c_pair(z, x, y, z, x));
        wrong += r_calls(k) != calls(k);
    }
    return wrong;
}

#ifdef _WIN32
void start(void) { ExitProcess((unsigned)run()); }
#else
int main(void) { return run(); }
#endif
"#;

/// [`VECTOR_FUNCTIONS`] and the C of [`VECTOR_HARNESS`] call each other,
/// directly, through addresses and with variable arguments: on Linux, the
/// C compiled by clang with `ms_abi` (GCC there reads a vector among
/// variable arguments in place, not through its address); where wine is
/// installed, as a Windows program, the C compiled by clang for the
/// triples of Microsoft and of MinGW and linked by `lld-link` with the
/// PE/COFF object of RYVEX.
#[test]
fn vectors_cross_calls_by_address_and_return_in_xmm0() {
    let m = parse::module(VECTOR_FUNCTIONS).unwrap();
    let obj = windows_object(&m);
    let dir = TempDir::new("vectors");
    let source = dir.write("harness.c", VECTOR_HARNESS);
    let elf = dir.write("ryvex.o", ryvex_codegen::elf::write_object(&obj).unwrap());
    let test = "vectors between RYVEX and C";
    if !need(test, &["clang"]) {
        return;
    }
    for opt in ["-O0", "-O2"] {
        let exe = dir.path(&format!("vectors{opt}"));
        run(Command::new("clang").args([opt, "-w", "-o"]).arg(&exe).arg(&source).arg(&elf));
        let out = run_program(&exe);
        assert_eq!(out.status.code(), Some(0), "clang {opt}: checks that failed");
    }
    if !need(test, &["lld-link", "llvm-dlltool"]) {
        return;
    }
    let Some(wine) = wine() else {
        eprintln!("{test}: no wine: skipped");
        return;
    };
    let coff = dir.write("ryvex.obj", ryvex_codegen::write_object(&obj).unwrap());
    let lib = kernel32_lib(&dir);
    for triple in ["x86_64-pc-windows-msvc", "x86_64-w64-mingw32"] {
        for opt in ["-O0", "-O2"] {
            let harness = dir.path(&format!("harness-{triple}{opt}.obj"));
            run(Command::new("clang")
                .arg(format!("--target={triple}"))
                .args([opt, "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w", "-c"])
                .arg(&source)
                .arg("-o")
                .arg(&harness));
            let exe = dir.path(&format!("vectors-{triple}{opt}.exe"));
            run(Command::new("lld-link")
                .args(["/nodefaultlib", "/subsystem:console", "/entry:start"])
                .arg(format!("/out:{}", exe.display()))
                .arg(&harness)
                .arg(&coff)
                .arg(&lib));
            let out = run_wine(&wine, &exe);
            assert_eq!(out.status.code(), Some(0), "wine, {triple} {opt}: checks that failed");
        }
    }
}

/// A function with a catch and a cleanup of the exceptions of Microsoft, and
/// one after it.
const FUNCLETS: &str = "fn @f(i32) -> i32 personality @__CxxFrameHandler3 funclets [state none, state 0 cleanup @f.cleanup, state none, try 0 to 1 until 2, catch 64 null funclet @f.catch] {
b0:
  v0:i32 = param 0
  v1:ptr = slot 32, 16
  call @__ryvex_funclet_frame(v1)
  store v0, v1+16
  call @may_throw(v0)
  invoke b1, b2
b1:
  v5:i32 = load v1+16
  ret v5
b2:
  v7:ptr = landingpad state 1
  jump b1
}
fn @f.cleanup(ptr) personality @__CxxFrameHandler3 funclet cleanup of @f noinline {
b0:
  v0:ptr = param 0
  v1:i32 = iconst 5
  store v1, v0+16
  ret
}
fn @f.catch(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f noinline {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 0
  store v1, v0
  ret
}
fn @after() {
b0:
  ret
}
";

/// A function and its funclets are one piece of code with one data object of
/// tables, and an entry of `.pdata` each; the code kept between two builds
/// is not that of a function whose funclet changed.
#[test]
fn a_function_is_compiled_with_its_funclets() {
    use ryvex_ir::reuse::{self, Cache, Stage};
    use std::{cell::RefCell, collections::HashMap, rc::Rc};
    #[derive(Default)]
    struct Memory(RefCell<HashMap<String, Vec<u8>>>);
    impl Cache for Memory {
        fn get(&self, _: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
            self.0.borrow().get(key).cloned()
        }
        fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
            self.0.borrow_mut().insert(key.into(), value.to_vec());
        }
    }
    let object = |text: &str| {
        let m = parse::module(text).unwrap();
        verify::module(&m).unwrap();
        ryvex_codegen::write_object(&win64::compile(&m).unwrap()).unwrap()
    };
    let m = parse::module(FUNCLETS).unwrap();
    let compiled = win64::compile(&m).unwrap();
    let names: Vec<&str> = compiled.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["f", "after"]);
    // The records of `.pdata`: three for the first, one for the second.
    let bytes = object(FUNCLETS);
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let sections = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let of = (0..sections).map(|i| 20 + 40 * i).filter(|&h| bytes[h..].starts_with(b".pdata"));
    assert_eq!(of.map(|h| u32_at(h + 16)).sum::<u32>(), 4 * 12);

    let edited = FUNCLETS.replacen("iconst 5", "iconst 6", 1);
    let (first, second) = (object(FUNCLETS), object(&edited));
    assert_ne!(first, second);
    let cache = Rc::new(Memory::default());
    let kept = |text: &str| reuse::with(cache.clone(), || object(text));
    assert_eq!((kept(FUNCLETS), kept(FUNCLETS)), (first.clone(), first));
    let before = cache.0.borrow().len();
    assert_eq!(kept(&edited), second);
    assert_eq!(cache.0.borrow().len(), before + 1, "`after` is not compiled again");
}
