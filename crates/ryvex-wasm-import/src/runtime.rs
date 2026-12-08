//! What the translated code calls besides its own functions: the helpers of
//! the translation (copies, fills, the square root) and the imports RYVEX
//! implements, all written in the IR.
//!
//! # WASI preview 1
//!
//! The functions of `wasi_snapshot_preview1` (or `wasi_unstable`) RYVEX
//! provides, on top of `sys write` and `sys exit`:
//!
//! - `fd_write`: to stdout (1) and stderr (2); other descriptors give
//!   `EBADF`. A short write stops the gathering and reports what was written.
//! - `fd_read`: stdin is at its end (0 bytes); others give `EBADF`.
//! - `fd_fdstat_get`: 0, 1 and 2 are character devices with every right;
//!   `fd_close` succeeds on them; `fd_seek` gives `ESPIPE`;
//!   `fd_prestat_get` and `fd_prestat_dir_name` give `EBADF` (no
//!   preopened directory).
//! - `proc_exit`: exits with the code.
//! - `args_sizes_get`, `args_get`, `environ_sizes_get`, `environ_get`: no
//!   arguments, no environment.
//! - `clock_time_get` gives 0 (the epoch) for every clock; `clock_res_get`
//!   gives 1 ns.
//! - `random_get` fills the buffer with a deterministic sequence
//!   (xorshift64* from [`crate::Options::random_seed`]): reproducible, not
//!   random.
//! - `sched_yield` does nothing.
//!
//! Errors on the arguments (a pointer out of memory) give `EFAULT`.

use crate::decode::{FuncType, Import, ValType};
use crate::translate::{Ctx, MEMORY, MEMORY_BYTES, Needs, PAGE, ir_type};
use crate::{Error, ImportPolicy, Options};
use ryvex_ir::{
    BinOp, Block, Builder, CastOp, Data, FCond, Function, ICond, Inst, Linkage, Module, SysOp, Term, Type, Value,
};

/// The functions the translation calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Helper {
    /// `(dst: ptr, src: ptr, n: i64)`: copies, the areas may overlap.
    MemMove,
    /// `(dst: ptr, byte: i32, n: i64)`.
    MemSet,
    /// `(dst: ptr, value: ptr, n: i64)`: `n` 8-byte values.
    Fill8,
    /// `(f64) -> f64`, correctly rounded.
    Sqrt,
}

impl Helper {
    pub fn symbol(self) -> String {
        match self {
            Helper::MemMove => "__wasm_memmove",
            Helper::MemSet => "__wasm_memset",
            Helper::Fill8 => "__wasm_fill8",
            Helper::Sqrt => "__wasm_sqrt",
        }
        .into()
    }
}

/// The WASI functions RYVEX implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wasi {
    FdWrite,
    FdRead,
    FdClose,
    FdSeek,
    FdFdstatGet,
    FdPrestatGet,
    FdPrestatDirName,
    ProcExit,
    ArgsSizesGet,
    ArgsGet,
    EnvironSizesGet,
    EnvironGet,
    ClockTimeGet,
    ClockResGet,
    RandomGet,
    SchedYield,
}

const WASI: &[(&str, Wasi)] = &[
    ("fd_write", Wasi::FdWrite),
    ("fd_read", Wasi::FdRead),
    ("fd_close", Wasi::FdClose),
    ("fd_seek", Wasi::FdSeek),
    ("fd_fdstat_get", Wasi::FdFdstatGet),
    ("fd_prestat_get", Wasi::FdPrestatGet),
    ("fd_prestat_dir_name", Wasi::FdPrestatDirName),
    ("proc_exit", Wasi::ProcExit),
    ("args_sizes_get", Wasi::ArgsSizesGet),
    ("args_get", Wasi::ArgsGet),
    ("environ_sizes_get", Wasi::EnvironSizesGet),
    ("environ_get", Wasi::EnvironGet),
    ("clock_time_get", Wasi::ClockTimeGet),
    ("clock_res_get", Wasi::ClockResGet),
    ("random_get", Wasi::RandomGet),
    ("sched_yield", Wasi::SchedYield),
];

const EBADF: i64 = 8;
const EFAULT: i64 = 21;
const EIO: i64 = 29;
const ESPIPE: i64 = 70;

impl Wasi {
    fn name(self) -> &'static str {
        WASI.iter().find(|w| w.1 == self).expect("listed").0
    }

    fn signature(self) -> FuncType {
        use ValType::*;
        let (params, results): (&[ValType], &[ValType]) = match self {
            Wasi::FdWrite | Wasi::FdRead => (&[I32, I32, I32, I32], &[I32]),
            Wasi::FdClose => (&[I32], &[I32]),
            Wasi::FdSeek => (&[I32, I64, I32, I32], &[I32]),
            Wasi::FdFdstatGet | Wasi::FdPrestatGet => (&[I32, I32], &[I32]),
            Wasi::FdPrestatDirName => (&[I32, I32, I32], &[I32]),
            Wasi::ProcExit => (&[I32], &[]),
            Wasi::ArgsSizesGet | Wasi::ArgsGet | Wasi::EnvironSizesGet | Wasi::EnvironGet => (&[I32, I32], &[I32]),
            Wasi::ClockTimeGet => (&[I32, I64, I32], &[I32]),
            Wasi::ClockResGet | Wasi::RandomGet => (&[I32, I32], &[I32]),
            Wasi::SchedYield => (&[], &[I32]),
        };
        FuncType { params: params.to_vec(), results: results.to_vec() }
    }
}

/// What implements an imported function.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Host {
    /// `env.write(fd: i32, ptr: i32, len: i64) -> i64`: `sys write`.
    EnvWrite,
    /// `env.exit(code: i32)`: `sys exit`.
    EnvExit,
    Wasi(Wasi),
    /// A call to an external symbol.
    External(String),
}

impl Host {
    pub fn symbol(&self) -> String {
        match self {
            Host::EnvWrite => "__wasm_env_write".into(),
            Host::EnvExit => "__wasm_env_exit".into(),
            Host::Wasi(w) => format!("__wasi_{}", w.name()),
            Host::External(s) => s.clone(),
        }
    }
}

/// Finds what implements an import.
pub(crate) fn host_for(imp: &Import, ty: &FuncType, opts: &Options) -> Result<Host, Error> {
    let what = format!("{}.{}", imp.module, imp.name);
    let check = |want: FuncType, h: Host| {
        if *ty == want {
            Ok(h)
        } else {
            Err(Error::new(format!("the import {what} has the signature {ty}; RYVEX implements it as {want}")))
        }
    };
    if matches!(imp.module.as_str(), "wasi_snapshot_preview1" | "wasi_unstable")
        && let Some(&(_, w)) = WASI.iter().find(|x| x.0 == imp.name)
    {
        return check(w.signature(), Host::Wasi(w));
    }
    // RYVEX's own host functions, when the signature is theirs.
    use ValType::*;
    if opts.host_env && imp.module == "env" {
        match (imp.name.as_str(), ty.params.as_slice(), ty.results.as_slice()) {
            ("write", [I32, I32, I64], [I64]) => return Ok(Host::EnvWrite),
            ("exit", [I32], []) => return Ok(Host::EnvExit),
            _ => {}
        }
    }
    match opts.imports {
        ImportPolicy::External => Ok(Host::External(imp.name.clone())),
        ImportPolicy::Error if imp.module.starts_with("wasi") => {
            Err(Error::new(format!("unsupported: the WASI function {what} (RYVEX implements a subset of WASI)")))
        }
        ImportPolicy::Error => Err(Error::new(format!(
            "unsupported: the imported function {what} (RYVEX provides WASI and env.write/env.exit; \
             with external imports, it becomes a call to the symbol {})",
            imp.name
        ))),
    }
}

/// Builds the functions of the runtime, with their own blocks.
struct Fb<'f> {
    f: &'f mut Function,
    cur: Block,
}

impl Fb<'_> {
    fn b(&mut self) -> Builder<'_> {
        Builder { func: self.f, block: self.cur }
    }

    fn iconst(&mut self, t: Type, x: i64) -> Value {
        self.b().iconst(t, x)
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.b().bin(op, a, b)
    }

    fn cast(&mut self, op: CastOp, a: Value, t: Type) -> Value {
        self.b().cast(op, a, t)
    }

    fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.b().icmp(c, a, b)
    }

    fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        self.b().select(c, a, b)
    }

    fn block(&mut self) -> Block {
        self.f.add_block()
    }

    fn goto(&mut self, b: Block) {
        self.cur = b;
    }

    fn ptr_add(&mut self, p: Value, off: Value) -> Value {
        let base = if self.f.value_type(p) == Type::Ptr { self.cast(CastOp::Bitcast, p, Type::I64) } else { p };
        let s = self.bin(BinOp::Add, base, off);
        self.cast(CastOp::Bitcast, s, Type::Ptr)
    }

    /// Sets the incoming values of phis made before their predecessors.
    fn add_incoming(&mut self, phi: Value, from: Block, v: Value) {
        if let Inst::Phi(list) = self.f.inst_mut(phi) {
            list.push((from, v));
        }
    }
}

/// The memory as seen by a host function: its base (`i64`) and its size.
struct Mem {
    base: Value,
    size: Value,
}

fn memory(cx: &Ctx, fb: &mut Fb) -> Result<Mem, Error> {
    let Some(m) = &cx.memory else { return Err(Error::new("this function needs a memory, the module has none")) };
    let a = fb.b().addr(MEMORY);
    let base = fb.cast(CastOp::Bitcast, a, Type::I64);
    let size = if m.growable {
        let s = fb.b().addr(MEMORY_BYTES);
        fb.b().load(Type::I64, s, 0)
    } else {
        fb.iconst(Type::I64, m.initial as i64 * PAGE as i64)
    };
    Ok(Mem { base, size })
}

/// The address of `len` bytes at `addr` (an `i32`); when they are out of
/// memory, the function returns `errno` (an `i32`).
fn guard(fb: &mut Fb, mem: &Mem, addr: Value, len: Value, errno: i64) -> Value {
    let a = fb.cast(CastOp::Zext, addr, Type::I64);
    let len = if fb.f.value_type(len) == Type::I32 { fb.cast(CastOp::Zext, len, Type::I64) } else { len };
    let end = fb.bin(BinOp::Add, a, len);
    let bad = fb.icmp(ICond::Ugt, end, mem.size);
    let fail = fb.block();
    let ok = fb.block();
    fb.b().br(bad, fail, ok);
    fb.goto(fail);
    let e = fb.iconst(Type::I32, errno);
    fb.b().ret(Some(e));
    fb.goto(ok);
    fb.ptr_add(mem.base, a)
}

fn ret_i32(fb: &mut Fb, x: i64) {
    let v = fb.iconst(Type::I32, x);
    fb.b().ret(Some(v));
}

/// The function implementing an import.
pub(crate) fn host_function(cx: &Ctx, needs: &mut Needs, h: &Host, ty: &FuncType) -> Result<Function, Error> {
    let params: Vec<Type> = ty.params.iter().map(|&t| ir_type(t)).collect();
    let mut f = Function::new(h.symbol(), params, ty.results.first().map(|&t| ir_type(t)));
    f.linkage = Linkage::Local;
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let fd_ok = |fb: &mut Fb, fd: Value| {
        // 0, 1 or 2.
        let two = fb.iconst(Type::I32, 2);
        fb.icmp(ICond::Ule, fd, two)
    };
    match h {
        Host::External(_) => unreachable!("external functions are not defined"),
        Host::EnvWrite => {
            let mem = memory(cx, &mut fb)?;
            let a = fb.cast(CastOp::Zext, p[1], Type::I64);
            let end = fb.bin(BinOp::Add, a, p[2]);
            let bad = fb.icmp(ICond::Ugt, end, mem.size);
            let fail = fb.block();
            let ok = fb.block();
            fb.b().br(bad, fail, ok);
            fb.f.block_mut(fail).term = Term::Trap;
            fb.goto(ok);
            let ptr = fb.ptr_add(mem.base, a);
            let r = fb.b().sys(SysOp::Write, vec![p[0], ptr, p[2]]);
            fb.b().ret(Some(r));
        }
        Host::EnvExit => {
            fb.b().sys(SysOp::Exit, vec![p[0]]);
            fb.b().term(Term::Trap);
        }
        Host::Wasi(w) => match w {
            Wasi::ProcExit => {
                fb.b().sys(SysOp::Exit, vec![p[0]]);
                fb.b().term(Term::Trap);
            }
            Wasi::SchedYield => ret_i32(&mut fb, 0),
            Wasi::FdWrite => fd_write(cx, &mut fb, &p)?,
            Wasi::FdRead => {
                // stdin is empty; other descriptors cannot be read.
                let mem = memory(cx, &mut fb)?;
                let zero = fb.iconst(Type::I32, 0);
                let is_stdin = fb.icmp(ICond::Eq, p[0], zero);
                let (yes, no) = (fb.block(), fb.block());
                fb.b().br(is_stdin, yes, no);
                fb.goto(no);
                ret_i32(&mut fb, EBADF);
                fb.goto(yes);
                let four = fb.iconst(Type::I64, 4);
                let at = guard(&mut fb, &mem, p[3], four, EFAULT);
                fb.b().store(zero, at, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::FdClose | Wasi::FdSeek => {
                let ok = fd_ok(&mut fb, p[0]);
                let (yes, no) = (fb.block(), fb.block());
                fb.b().br(ok, yes, no);
                fb.goto(no);
                ret_i32(&mut fb, EBADF);
                fb.goto(yes);
                ret_i32(&mut fb, if *w == Wasi::FdClose { 0 } else { ESPIPE });
            }
            Wasi::FdFdstatGet => {
                let mem = memory(cx, &mut fb)?;
                let ok = fd_ok(&mut fb, p[0]);
                let (yes, no) = (fb.block(), fb.block());
                fb.b().br(ok, yes, no);
                fb.goto(no);
                ret_i32(&mut fb, EBADF);
                fb.goto(yes);
                let size = fb.iconst(Type::I64, 24);
                let at = guard(&mut fb, &mem, p[1], size, EFAULT);
                // A character device, no flags, every right.
                let kind = fb.iconst(Type::I64, 2);
                let all = fb.iconst(Type::I64, -1);
                let zero = fb.iconst(Type::I64, 0);
                fb.b().store(kind, at, 0);
                fb.b().store(all, at, 8);
                fb.b().store(zero, at, 16);
                ret_i32(&mut fb, 0);
            }
            Wasi::FdPrestatGet | Wasi::FdPrestatDirName => ret_i32(&mut fb, EBADF),
            Wasi::ArgsSizesGet | Wasi::EnvironSizesGet => {
                let mem = memory(cx, &mut fb)?;
                let four = fb.iconst(Type::I64, 4);
                let zero = fb.iconst(Type::I32, 0);
                let a = guard(&mut fb, &mem, p[0], four, EFAULT);
                fb.b().store(zero, a, 0);
                let b = guard(&mut fb, &mem, p[1], four, EFAULT);
                fb.b().store(zero, b, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::ArgsGet | Wasi::EnvironGet => ret_i32(&mut fb, 0),
            Wasi::ClockTimeGet | Wasi::ClockResGet => {
                let mem = memory(cx, &mut fb)?;
                let eight = fb.iconst(Type::I64, 8);
                let out = if *w == Wasi::ClockTimeGet { p[2] } else { p[1] };
                let at = guard(&mut fb, &mem, out, eight, EFAULT);
                let v = fb.iconst(Type::I64, if *w == Wasi::ClockTimeGet { 0 } else { 1 });
                fb.b().store(v, at, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::RandomGet => random_get(cx, needs, &mut fb, &p)?,
        },
    }
    Ok(f)
}

/// `fd_write(fd, iovs, iovs_len, nwritten) -> errno`.
fn fd_write(cx: &Ctx, fb: &mut Fb, p: &[Value]) -> Result<(), Error> {
    let mem = memory(cx, fb)?;
    let (fd, iovs, count, nwritten) = (p[0], p[1], p[2], p[3]);
    let one = fb.iconst(Type::I32, 1);
    let two = fb.iconst(Type::I32, 2);
    let c1 = fb.icmp(ICond::Eq, fd, one);
    let c2 = fb.icmp(ICond::Eq, fd, two);
    let out = fb.bin(BinOp::Or, c1, c2);
    let (start, bad_fd) = (fb.block(), fb.block());
    fb.b().br(out, start, bad_fd);
    fb.goto(bad_fd);
    ret_i32(fb, EBADF);

    // The vector of (buf: i32, len: i32) pairs must be in memory.
    fb.goto(start);
    let n64 = fb.cast(CastOp::Zext, count, Type::I64);
    let eight = fb.iconst(Type::I64, 8);
    let bytes = fb.bin(BinOp::Mul, n64, eight);
    let vec = guard(fb, &mem, iovs, bytes, EFAULT);
    let zero = fb.iconst(Type::I64, 0);
    let entry = fb.cur;
    let (head, body, done) = (fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let total = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let more = fb.icmp(ICond::Ult, i, n64);
    fb.b().br(more, body, done);

    fb.goto(body);
    let off = fb.bin(BinOp::Mul, i, eight);
    let at = fb.ptr_add(vec, off);
    let buf = fb.b().load(Type::I32, at, 0);
    let len = fb.b().load(Type::I32, at, 4);
    let len64 = fb.cast(CastOp::Zext, len, Type::I64);
    let ptr = guard(fb, &mem, buf, len64, EFAULT);
    let r = fb.b().sys(SysOp::Write, vec![fd, ptr, len64]);
    let failed = fb.icmp(ICond::Slt, r, zero);
    let (io_error, written) = (fb.block(), fb.block());
    fb.b().br(failed, io_error, written);
    fb.goto(io_error);
    ret_i32(fb, EIO);
    fb.goto(written);
    let new_total = fb.bin(BinOp::Add, total, r);
    let one64 = fb.iconst(Type::I64, 1);
    let next = fb.bin(BinOp::Add, i, one64);
    // A short write ends the gathering.
    let short = fb.icmp(ICond::Ult, r, len64);
    let back = fb.cur;
    fb.b().br(short, done, head);
    fb.add_incoming(i, back, next);
    fb.add_incoming(total, back, new_total);

    fb.goto(done);
    let sum = fb.b().phi(Type::I64, vec![(head, total), (back, new_total)]);
    let four = fb.iconst(Type::I64, 4);
    let at = guard(fb, &mem, nwritten, four, EFAULT);
    let sum32 = fb.cast(CastOp::Trunc, sum, Type::I32);
    fb.b().store(sum32, at, 0);
    ret_i32(fb, 0);
    Ok(())
}

const RANDOM_STATE: &str = "__wasi_random_state";

/// `random_get(buf, len) -> errno`: xorshift64* bytes.
fn random_get(cx: &Ctx, needs: &mut Needs, fb: &mut Fb, p: &[Value]) -> Result<(), Error> {
    let _ = needs;
    let mem = memory(cx, fb)?;
    let len = fb.cast(CastOp::Zext, p[1], Type::I64);
    let buf = guard(fb, &mem, p[0], len, EFAULT);
    let state_addr = fb.b().addr(RANDOM_STATE);
    let s0 = fb.b().load(Type::I64, state_addr, 0);
    let zero = fb.iconst(Type::I64, 0);
    let entry = fb.cur;
    let (head, body, done) = (fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let s = fb.b().phi(Type::I64, vec![(entry, s0)]);
    let more = fb.icmp(ICond::Ult, i, len);
    fb.b().br(more, body, done);
    fb.goto(body);
    let mut x = s;
    for (op, k) in [(BinOp::LShr, 12), (BinOp::Shl, 25), (BinOp::LShr, 27)] {
        let c = fb.iconst(Type::I64, k);
        let y = fb.bin(op, x, c);
        x = fb.bin(BinOp::Xor, x, y);
    }
    let m = fb.iconst(Type::I64, 0x2545_f491_4f6c_dd1d);
    let r = fb.bin(BinOp::Mul, x, m);
    let c56 = fb.iconst(Type::I64, 56);
    let top = fb.bin(BinOp::LShr, r, c56);
    let byte = fb.cast(CastOp::Trunc, top, Type::I8);
    let at = fb.ptr_add(buf, i);
    fb.b().store(byte, at, 0);
    let one = fb.iconst(Type::I64, 1);
    let next = fb.bin(BinOp::Add, i, one);
    let back = fb.cur;
    fb.b().jump(head);
    fb.add_incoming(i, back, next);
    fb.add_incoming(s, back, x);
    fb.goto(done);
    fb.b().store(s, state_addr, 0);
    ret_i32(fb, 0);
    Ok(())
}

/// Adds the helpers the code calls, and the data of the host functions.
pub(crate) fn add_helpers(cx: &Ctx, needs: &mut Needs, out: &mut Module) -> Result<(), Error> {
    for h in needs.helpers.clone() {
        out.functions.push(match h {
            Helper::MemMove => memmove(),
            Helper::MemSet => memset(),
            Helper::Fill8 => fill8(),
            Helper::Sqrt => sqrt(),
        });
    }
    if out.function("__wasi_random_get").is_some() {
        let seed = cx.opts.random_seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        out.data.push(Data {
            name: RANDOM_STATE.into(),
            linkage: Linkage::Local,
            writable: true,
            align: 8,
            bytes: seed.to_le_bytes().to_vec(),
            relocs: vec![],
        });
    }
    Ok(())
}

fn helper_function(h: Helper, params: Vec<Type>, ret: Option<Type>) -> Function {
    let mut f = Function::new(h.symbol(), params, ret);
    f.linkage = Linkage::Local;
    f
}

/// A loop on an `i64` counter from `start`, while `cond(i)`; `body` gets
/// the counter and the next one (from `step`) and fills the block. Returns
/// the counter, which holds its last value after the loop.
fn counted_loop(
    fb: &mut Fb,
    start: Value,
    cond: impl Fn(&mut Fb, Value) -> Value,
    step: impl Fn(&mut Fb, Value) -> Value,
    body: impl Fn(&mut Fb, Value, Value),
) -> Value {
    let entry = fb.cur;
    let (head, inner, done) = (fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, start)]);
    let c = cond(fb, i);
    fb.b().br(c, inner, done);
    fb.goto(inner);
    let next = step(fb, i);
    body(fb, i, next);
    let back = fb.cur;
    fb.b().jump(head);
    fb.add_incoming(i, back, next);
    fb.goto(done);
    i
}

/// `memmove`: 8 bytes at a time, then bytes; forwards when the destination
/// is below the source, backwards otherwise.
fn memmove() -> Function {
    let mut f = helper_function(Helper::MemMove, vec![Type::Ptr, Type::Ptr, Type::I64], None);
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let dst = fb.cast(CastOp::Bitcast, p[0], Type::I64);
    let src = fb.cast(CastOp::Bitcast, p[1], Type::I64);
    let n = p[2];
    let zero = fb.iconst(Type::I64, 0);
    let one = fb.iconst(Type::I64, 1);
    let seven = fb.iconst(Type::I64, 7);
    let eight = fb.iconst(Type::I64, 8);
    let (fwd, bwd) = (fb.block(), fb.block());
    let below = fb.icmp(ICond::Ule, dst, src);
    fb.b().br(below, fwd, bwd);

    let copy = |fb: &mut Fb, at: Value, t: Type| {
        let s = fb.bin(BinOp::Add, src, at);
        let s = fb.cast(CastOp::Bitcast, s, Type::Ptr);
        let d = fb.bin(BinOp::Add, dst, at);
        let d = fb.cast(CastOp::Bitcast, d, Type::Ptr);
        let x = fb.b().load(t, s, 0);
        fb.b().store(x, d, 0);
    };

    // Forwards: words while 8 bytes remain, then bytes.
    fb.goto(fwd);
    let i = counted_loop(
        &mut fb,
        zero,
        |fb, i| {
            let end = fb.bin(BinOp::Add, i, eight);
            fb.icmp(ICond::Ule, end, n)
        },
        |fb, i| fb.bin(BinOp::Add, i, eight),
        |fb, i, _| copy(fb, i, Type::I64),
    );
    counted_loop(
        &mut fb,
        i,
        |fb, i| fb.icmp(ICond::Ult, i, n),
        |fb, i| fb.bin(BinOp::Add, i, one),
        |fb, i, _| copy(fb, i, Type::I8),
    );
    fb.b().ret(None);

    // Backwards: words from the end, then the bytes left at the start.
    fb.goto(bwd);
    let i = counted_loop(
        &mut fb,
        n,
        |fb, i| fb.icmp(ICond::Ugt, i, seven),
        |fb, i| fb.bin(BinOp::Sub, i, eight),
        |fb, _, next| copy(fb, next, Type::I64),
    );
    counted_loop(
        &mut fb,
        i,
        |fb, i| fb.icmp(ICond::Ugt, i, zero),
        |fb, i| fb.bin(BinOp::Sub, i, one),
        |fb, _, next| copy(fb, next, Type::I8),
    );
    fb.b().ret(None);
    f
}

/// `memset`: 8 bytes at a time, then bytes.
fn memset() -> Function {
    let mut f = helper_function(Helper::MemSet, vec![Type::Ptr, Type::I32, Type::I64], None);
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let dst = fb.cast(CastOp::Bitcast, p[0], Type::I64);
    let n = p[2];
    let byte = fb.cast(CastOp::Trunc, p[1], Type::I8);
    let wide = fb.cast(CastOp::Zext, byte, Type::I64);
    let ones = fb.iconst(Type::I64, 0x0101_0101_0101_0101);
    let word = fb.bin(BinOp::Mul, wide, ones);
    let zero = fb.iconst(Type::I64, 0);
    let eight = fb.iconst(Type::I64, 8);
    let one = fb.iconst(Type::I64, 1);
    let put = |fb: &mut Fb, at: Value, v: Value| {
        let d = fb.bin(BinOp::Add, dst, at);
        let d = fb.cast(CastOp::Bitcast, d, Type::Ptr);
        fb.b().store(v, d, 0);
    };
    let i = counted_loop(
        &mut fb,
        zero,
        |fb, i| {
            let end = fb.bin(BinOp::Add, i, eight);
            fb.icmp(ICond::Ule, end, n)
        },
        |fb, i| fb.bin(BinOp::Add, i, eight),
        |fb, i, _| put(fb, i, word),
    );
    counted_loop(
        &mut fb,
        i,
        |fb, i| fb.icmp(ICond::Ult, i, n),
        |fb, i| fb.bin(BinOp::Add, i, one),
        |fb, i, _| put(fb, i, byte),
    );
    fb.b().ret(None);
    f
}

/// `fill8(dst, value, n)`: `n` copies of an 8-byte value.
fn fill8() -> Function {
    let mut f = helper_function(Helper::Fill8, vec![Type::Ptr, Type::Ptr, Type::I64], None);
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let dst = fb.cast(CastOp::Bitcast, p[0], Type::I64);
    let zero = fb.iconst(Type::I64, 0);
    let one = fb.iconst(Type::I64, 1);
    let eight = fb.iconst(Type::I64, 8);
    counted_loop(
        &mut fb,
        zero,
        |fb, i| fb.icmp(ICond::Ult, i, p[2]),
        |fb, i| fb.bin(BinOp::Add, i, one),
        |fb, i, _| {
            let off = fb.bin(BinOp::Mul, i, eight);
            let at = fb.bin(BinOp::Add, dst, off);
            let at = fb.cast(CastOp::Bitcast, at, Type::Ptr);
            fb.b().store(p[1], at, 0);
        },
    );
    fb.b().ret(None);
    f
}

/// The correctly rounded square root of an `f64`, digit by digit on the
/// integer mantissa.
///
/// A positive finite `x` is `m * 2^e`, `m` an integer of 53 bits (subnormals
/// normalized), `e` made even by doubling `m`. The integer root `q` of
/// `m * 2^54` has 54 bits: the 53 of the result and one to round with; the
/// remainder tells whether bits below are not all zero. The root is
/// `(q / 2) * 2^(e / 2 - 26)`.
fn sqrt() -> Function {
    let mut f = helper_function(Helper::Sqrt, vec![Type::F64], Some(Type::F64));
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let x = p[0];
    let k = |fb: &mut Fb, v: i64| fb.iconst(Type::I64, v);
    let bits = fb.cast(CastOp::Bitcast, x, Type::I64);
    let c52 = k(&mut fb, 52);
    let e_mask = k(&mut fb, 0x7ff);
    let e_shifted = fb.bin(BinOp::LShr, bits, c52);
    let exp = fb.bin(BinOp::And, e_shifted, e_mask);
    // NaN, infinities, zeros and negative numbers.
    let fzero = fb.b().fconst(Type::F64, 0.0);
    let not_finite = fb.icmp(ICond::Eq, exp, e_mask);
    let is_zero = fb.b().fcmp(FCond::Eq, x, fzero);
    let negative = fb.b().fcmp(FCond::Lt, x, fzero);
    let s1 = fb.bin(BinOp::Or, not_finite, is_zero);
    let special = fb.bin(BinOp::Or, s1, negative);
    let (sp, normal) = (fb.block(), fb.block());
    fb.b().br(special, sp, normal);
    fb.goto(sp);
    let nan_bits = k(&mut fb, 0x7ff8_0000_0000_0000);
    let nan = fb.cast(CastOp::Bitcast, nan_bits, Type::F64);
    // x + x: a quiet NaN for a NaN, x itself for infinities and zeros.
    let same = fb.bin(BinOp::FAdd, x, x);
    let r = fb.select(negative, nan, same);
    fb.b().ret(Some(r));

    // The mantissa and exponent; subnormals shifted until bit 52 is set.
    fb.goto(normal);
    let frac_mask = k(&mut fb, (1 << 52) - 1);
    let frac = fb.bin(BinOp::And, bits, frac_mask);
    let hidden = k(&mut fb, 1 << 52);
    let zero = k(&mut fb, 0);
    let one = k(&mut fb, 1);
    let is_sub = fb.icmp(ICond::Eq, exp, zero);
    let start = fb.cur;
    let (norm_head, norm_body, join) = (fb.block(), fb.block(), fb.block());
    let m0 = fb.bin(BinOp::Or, frac, hidden);
    fb.b().br(is_sub, norm_head, join);
    fb.goto(norm_head);
    let m = fb.b().phi(Type::I64, vec![(start, frac)]);
    let e = fb.b().phi(Type::I64, vec![(start, one)]);
    let top = fb.bin(BinOp::And, m, hidden);
    let not_yet = fb.icmp(ICond::Eq, top, zero);
    fb.b().br(not_yet, norm_body, join);
    fb.goto(norm_body);
    let m2 = fb.bin(BinOp::Shl, m, one);
    let e2 = fb.bin(BinOp::Sub, e, one);
    fb.b().jump(norm_head);
    fb.add_incoming(m, norm_body, m2);
    fb.add_incoming(e, norm_body, e2);

    fb.goto(join);
    let m = fb.b().phi(Type::I64, vec![(start, m0), (norm_head, m)]);
    let e = fb.b().phi(Type::I64, vec![(start, exp), (norm_head, e)]);
    // x = m * 2^(e - 1075); the exponent made even.
    let bias = k(&mut fb, 1075);
    let ex = fb.bin(BinOp::Sub, e, bias);
    let odd = fb.bin(BinOp::And, ex, one);
    let m = fb.bin(BinOp::Shl, m, odd);
    let ex = fb.bin(BinOp::Sub, ex, odd);
    let c10 = k(&mut fb, 10);
    let rad0 = fb.bin(BinOp::Shl, m, c10);
    // 54 steps, two bits of the radicand each.
    let entry = fb.cur;
    let (head, body, done) = (fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let q = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let r = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let rad = fb.b().phi(Type::I64, vec![(entry, rad0)]);
    let steps = k(&mut fb, 54);
    let more = fb.icmp(ICond::Ult, i, steps);
    fb.b().br(more, body, done);
    fb.goto(body);
    let two = k(&mut fb, 2);
    let c62 = k(&mut fb, 62);
    let r4 = fb.bin(BinOp::Shl, r, two);
    let pair = fb.bin(BinOp::LShr, rad, c62);
    let r1 = fb.bin(BinOp::Or, r4, pair);
    let rad1 = fb.bin(BinOp::Shl, rad, two);
    let q4 = fb.bin(BinOp::Shl, q, two);
    let t = fb.bin(BinOp::Or, q4, one);
    let q2 = fb.bin(BinOp::Shl, q, one);
    let fits = fb.icmp(ICond::Uge, r1, t);
    let r_sub = fb.bin(BinOp::Sub, r1, t);
    let r_next = fb.select(fits, r_sub, r1);
    let q_set = fb.bin(BinOp::Or, q2, one);
    let q_next = fb.select(fits, q_set, q2);
    let i_next = fb.bin(BinOp::Add, i, one);
    fb.b().jump(head);
    fb.add_incoming(i, body, i_next);
    fb.add_incoming(q, body, q_next);
    fb.add_incoming(r, body, r_next);
    fb.add_incoming(rad, body, rad1);

    // Rounding to nearest, ties to even.
    fb.goto(done);
    let round = fb.bin(BinOp::And, q, one);
    let mant = fb.bin(BinOp::LShr, q, one);
    let sticky = fb.icmp(ICond::Ne, r, zero);
    let sticky = fb.cast(CastOp::Zext, sticky, Type::I64);
    let low = fb.bin(BinOp::And, mant, one);
    let either = fb.bin(BinOp::Or, sticky, low);
    let inc = fb.bin(BinOp::And, round, either);
    let half = fb.bin(BinOp::AShr, ex, one);
    let bias = k(&mut fb, 26 + 1022);
    let biased = fb.bin(BinOp::Add, half, bias);
    let high = fb.bin(BinOp::Shl, biased, c52);
    let sum = fb.bin(BinOp::Add, high, mant);
    let sum = fb.bin(BinOp::Add, sum, inc);
    let r = fb.cast(CastOp::Bitcast, sum, Type::F64);
    fb.b().ret(Some(r));
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The roots the helper gives for `values`, in one run of the
    /// interpreter.
    fn roots(values: &[f64]) -> Vec<f64> {
        let mut m = Module::default();
        m.functions.push(sqrt());
        let mut main = Function::new("main", vec![], Some(Type::I64));
        let mut b = Builder::new(&mut main);
        let buf = b.slot(8, 8);
        let fd = b.iconst(Type::I32, 1);
        let len = b.iconst(Type::I64, 8);
        for x in values {
            let c = b.iconst(Type::I64, x.to_bits() as i64);
            let v = b.cast(CastOp::Bitcast, c, Type::F64);
            let r = b.call("__wasm_sqrt", vec![v], Some(Type::F64));
            b.store(r, buf, 0);
            b.sys(SysOp::Write, vec![fd, buf, len]);
        }
        let zero = b.iconst(Type::I64, 0);
        b.ret(Some(zero));
        m.functions.push(main);
        ryvex_ir::verify::module(&m).unwrap();
        let out = ryvex_ir::interp::run(&m, "main", &[], 100_000_000).unwrap();
        out.stdout.chunks(8).map(|c| f64::from_le_bytes(c.try_into().unwrap())).collect()
    }

    #[test]
    fn sqrt_is_correctly_rounded() {
        let mut values = vec![
            0.0,
            -0.0,
            1.0,
            2.0,
            3.0,
            4.0,
            0.25,
            1e-310,
            5e-324,
            f64::MIN_POSITIVE,
            f64::MAX,
            f64::INFINITY,
            1.0 + f64::EPSILON,
            2.0 - f64::EPSILON,
            123456789.123,
        ];
        let mut s: u64 = 0x1234_5678;
        for _ in 0..3000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let x = f64::from_bits(s >> 1);
            if x.is_finite() {
                values.push(x);
            }
            // Squares and their neighbours: the hard cases of rounding.
            let y = (s % 100_000_000) as f64;
            values.push(f64::from_bits((y * y).to_bits() + 1));
            values.push(f64::from_bits((y * y).to_bits().saturating_sub(1)));
        }
        for (x, r) in values.iter().zip(roots(&values)) {
            assert_eq!(r.to_bits(), x.sqrt().to_bits(), "sqrt({x:e})");
        }
        for r in roots(&[-1.0, f64::NAN, f64::NEG_INFINITY]) {
            assert!(r.is_nan());
        }
    }
}
