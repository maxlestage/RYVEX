//! What the translated code calls besides its own functions: the helpers of
//! the translation (copies, fills, the lists of the process) and the imports RYVEX
//! implements, all written in the IR.
//!
//! # WASI preview 1
//!
//! Every function of `wasi_snapshot_preview1` (or `wasi_unstable`) may be
//! imported. What they do depends on [`crate::Options::system`]: without it
//! a program sees the same world at every run (no arguments, no input,
//! clocks at 0, a fixed sequence of random bytes); with it, the process it
//! runs in.
//!
//! - `fd_write`: to stdout (1) and stderr (2); other descriptors give
//!   `EBADF`. A short write stops the gathering and reports what was written.
//! - `fd_read`: from stdin (0), which without the system is at its end;
//!   other descriptors give `EBADF`. A short read stops the scattering.
//! - `fd_fdstat_get`, `fd_filestat_get`: 0, 1 and 2 are character devices
//!   with every right; `fd_fdstat_set_flags`, `fd_sync`, `fd_datasync` and
//!   `fd_close` succeed on them; `fd_seek` and `fd_tell` give `ESPIPE`.
//! - `proc_exit`: exits with the code.
//! - `args_sizes_get`, `args_get`, `environ_sizes_get`, `environ_get`: the
//!   arguments and the environment of the process (the native `main` is then
//!   `main(argc, argv)`, and the environment follows `argv` as on Linux);
//!   without the system, none.
//! - `clock_time_get`: the clocks of the system (0 the real time, 1
//!   monotonic, 2 and 3 the processor time of the process and of the
//!   thread), or 0; `clock_res_get` gives 1 ns.
//! - `random_get`: random bytes from the system, or a deterministic
//!   sequence (xorshift64* from [`crate::Options::random_seed`]).
//! - `poll_oneoff`: with subscriptions to clocks only, sleeps until the
//!   first one and reports the clocks that fired; a subscription to a
//!   descriptor is reported ready at once (reads and writes block).
//! - `sched_yield` does nothing.
//! - No file system and no sockets: there is no preopened directory
//!   (`fd_prestat_get` and `fd_prestat_dir_name` give `EBADF`), and the
//!   other functions on descriptors and paths give `EBADF`, `sock_*` give
//!   `ENOTSOCK`, `proc_raise` gives `ENOSYS`.
//!
//! Errors on the arguments (a pointer out of memory) give `EFAULT`.

use crate::decode::{FuncType, Import, ValType};
use crate::translate::{Ctx, MEMORY, MEMORY_BYTES, Needs, PAGE, Place, ir_type, load_le, store_le, word_bytes};
use crate::{Error, ImportPolicy, Options};
use ryvex_ir::{BinOp, Block, Builder, CastOp, Data, Function, ICond, Inst, Linkage, Module, SysOp, Term, Type, Value};

/// The functions the translation calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Helper {
    /// `(dst: ptr, src: ptr, n: i64)`: copies, the areas may overlap.
    MemMove,
    /// `(dst: ptr, byte: i32, n: i64)`.
    MemSet,
    /// `(dst: ptr, value: ptr, n: i64)`: `n` 8-byte values.
    Fill8,
    /// `(list: ptr, count: i32, size: i32) -> i32`: the sizes of the
    /// arguments or of the environment of the process.
    StringsSizes,
    /// `(list: ptr, pointers: i32, buffer: i32) -> i32`: their copy.
    StringsGet,
}

impl Helper {
    pub fn symbol(self) -> String {
        match self {
            Helper::MemMove => "__wasm_memmove",
            Helper::MemSet => "__wasm_memset",
            Helper::Fill8 => "__wasm_fill8",
            Helper::StringsSizes => "__wasi_strings_sizes",
            Helper::StringsGet => "__wasi_strings_get",
        }
        .into()
    }
}

/// The WASI functions: what RYVEX does for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wasi {
    FdWrite,
    FdRead,
    /// Succeeds on 0, 1 and 2.
    FdOk,
    /// `ESPIPE` on 0, 1 and 2.
    FdNoSeek,
    FdFdstatGet,
    FdFilestatGet,
    ProcExit,
    ArgsSizesGet,
    ArgsGet,
    EnvironSizesGet,
    EnvironGet,
    ClockTimeGet,
    ClockResGet,
    RandomGet,
    PollOneoff,
    SchedYield,
    /// Not provided: this error.
    Refused(i64),
}

/// Every function of WASI preview 1: its name, its parameters (`i` an
/// `i32`, `I` an `i64`; all return an `i32` but `proc_exit`), what it does.
const WASI: &[(&str, &str, Wasi)] = &[
    ("args_get", "ii", Wasi::ArgsGet),
    ("args_sizes_get", "ii", Wasi::ArgsSizesGet),
    ("environ_get", "ii", Wasi::EnvironGet),
    ("environ_sizes_get", "ii", Wasi::EnvironSizesGet),
    ("clock_res_get", "ii", Wasi::ClockResGet),
    ("clock_time_get", "iIi", Wasi::ClockTimeGet),
    ("fd_advise", "iIIi", Wasi::Refused(EBADF)),
    ("fd_allocate", "iII", Wasi::Refused(EBADF)),
    ("fd_close", "i", Wasi::FdOk),
    ("fd_datasync", "i", Wasi::FdOk),
    ("fd_fdstat_get", "ii", Wasi::FdFdstatGet),
    ("fd_fdstat_set_flags", "ii", Wasi::FdOk),
    ("fd_fdstat_set_rights", "iII", Wasi::Refused(EBADF)),
    ("fd_filestat_get", "ii", Wasi::FdFilestatGet),
    ("fd_filestat_set_size", "iI", Wasi::Refused(EBADF)),
    ("fd_filestat_set_times", "iIIi", Wasi::Refused(EBADF)),
    ("fd_pread", "iiiIi", Wasi::Refused(EBADF)),
    ("fd_prestat_get", "ii", Wasi::Refused(EBADF)),
    ("fd_prestat_dir_name", "iii", Wasi::Refused(EBADF)),
    ("fd_pwrite", "iiiIi", Wasi::Refused(EBADF)),
    ("fd_read", "iiii", Wasi::FdRead),
    ("fd_readdir", "iiiIi", Wasi::Refused(EBADF)),
    ("fd_renumber", "ii", Wasi::Refused(EBADF)),
    ("fd_seek", "iIii", Wasi::FdNoSeek),
    ("fd_sync", "i", Wasi::FdOk),
    ("fd_tell", "ii", Wasi::FdNoSeek),
    ("fd_write", "iiii", Wasi::FdWrite),
    ("path_create_directory", "iii", Wasi::Refused(EBADF)),
    ("path_filestat_get", "iiiii", Wasi::Refused(EBADF)),
    ("path_filestat_set_times", "iiiiIIi", Wasi::Refused(EBADF)),
    ("path_link", "iiiiiii", Wasi::Refused(EBADF)),
    ("path_open", "iiiiiIIii", Wasi::Refused(EBADF)),
    ("path_readlink", "iiiiii", Wasi::Refused(EBADF)),
    ("path_remove_directory", "iii", Wasi::Refused(EBADF)),
    ("path_rename", "iiiiii", Wasi::Refused(EBADF)),
    ("path_symlink", "iiiii", Wasi::Refused(EBADF)),
    ("path_unlink_file", "iii", Wasi::Refused(EBADF)),
    ("poll_oneoff", "iiii", Wasi::PollOneoff),
    ("proc_exit", "i", Wasi::ProcExit),
    ("proc_raise", "i", Wasi::Refused(ENOSYS)),
    ("sched_yield", "", Wasi::SchedYield),
    ("random_get", "ii", Wasi::RandomGet),
    ("sock_accept", "iii", Wasi::Refused(ENOTSOCK)),
    ("sock_recv", "iiiiii", Wasi::Refused(ENOTSOCK)),
    ("sock_send", "iiiii", Wasi::Refused(ENOTSOCK)),
    ("sock_shutdown", "ii", Wasi::Refused(ENOTSOCK)),
];

const EBADF: i64 = 8;
const EFAULT: i64 = 21;
const EINVAL: i64 = 28;
const EIO: i64 = 29;
const ENOSYS: i64 = 52;
const ENOTSOCK: i64 = 57;
const ESPIPE: i64 = 70;

/// The signature of the WASI function `name`.
fn wasi_signature(name: &str, params: &str) -> FuncType {
    let params = params.chars().map(|c| if c == 'I' { ValType::I64 } else { ValType::I32 }).collect();
    FuncType { params, results: if name == "proc_exit" { vec![] } else { vec![ValType::I32] } }
}

/// What implements an imported function.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Host {
    /// `env.write(fd: i32, ptr: i32, len: i64) -> i64`: `sys write`.
    EnvWrite,
    /// `env.exit(code: i32)`: `sys exit`.
    EnvExit,
    /// A function of WASI, with its name.
    Wasi(Wasi, &'static str),
    /// A call to an external symbol.
    External(String),
}

impl Host {
    pub fn symbol(&self) -> String {
        match self {
            Host::EnvWrite => "__wasm_env_write".into(),
            Host::EnvExit => "__wasm_env_exit".into(),
            Host::Wasi(_, name) => format!("__wasi_{name}"),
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
        && let Some(&(name, params, w)) = WASI.iter().find(|x| x.0 == imp.name)
    {
        return check(wasi_signature(name, params), Host::Wasi(w, name));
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
            Err(Error::new(format!("unsupported: the WASI function {what} (RYVEX implements WASI preview 1)")))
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

    /// A load from the memory of the program, where values are
    /// little-endian whatever the target. The structures of WASI are
    /// aligned as their members, which its ABI asks of the program: their
    /// accesses hint it ([`Place::Hinted`]); a program that breaks the rule
    /// still runs.
    fn load_le(&mut self, cx: &Ctx, t: Type, p: Value, off: i32) -> Value {
        load_le(&mut self.b(), cx.opts.byte_order, t, p, off, Place::Hinted(t.bytes()))
    }

    /// A store in the memory of the program, as [`Fb::load_le`].
    fn store_le(&mut self, cx: &Ctx, v: Value, p: Value, off: i32) {
        let t = self.f.value_type(v);
        store_le(&mut self.b(), cx.opts.byte_order, v, p, off, Place::Hinted(t.bytes()))
    }

    /// Returns `errno` (an `i32`) from the function if `bad` is not zero;
    /// the code goes on in a new block.
    fn fail_if(&mut self, bad: Value, errno: i64) {
        let (fail, ok) = (self.block(), self.block());
        self.b().br(bad, fail, ok);
        self.goto(fail);
        let e = self.iconst(Type::I32, errno);
        self.b().ret(Some(e));
        self.goto(ok);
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

/// The address of `len` bytes at `addr` (an `i32`, or an `i64` below 2^33);
/// when they are out of memory, the function returns `errno` (an `i32`).
fn guard(fb: &mut Fb, mem: &Mem, addr: Value, len: Value, errno: i64) -> Value {
    let a = if fb.f.value_type(addr) == Type::I32 { fb.cast(CastOp::Zext, addr, Type::I64) } else { addr };
    let len = if fb.f.value_type(len) == Type::I32 { fb.cast(CastOp::Zext, len, Type::I64) } else { len };
    let end = fb.bin(BinOp::Add, a, len);
    let bad = fb.icmp(ICond::Ugt, end, mem.size);
    fb.fail_if(bad, errno);
    fb.ptr_add(mem.base, a)
}

/// As [`guard`], for a length known here.
fn guard_n(fb: &mut Fb, mem: &Mem, addr: Value, len: i64, errno: i64) -> Value {
    let len = fb.iconst(Type::I64, len);
    guard(fb, mem, addr, len, errno)
}

fn ret_i32(fb: &mut Fb, x: i64) {
    let v = fb.iconst(Type::I32, x);
    fb.b().ret(Some(v));
}

/// Goes on only for the descriptors 0, 1 and 2; the others return `EBADF`.
fn standard_fd(fb: &mut Fb, fd: Value) {
    let two = fb.iconst(Type::I32, 2);
    let bad = fb.icmp(ICond::Ugt, fd, two);
    fb.fail_if(bad, EBADF);
}

/// The function implementing an import.
pub(crate) fn host_function(cx: &Ctx, needs: &mut Needs, h: &Host, ty: &FuncType) -> Result<Function, Error> {
    let params: Vec<Type> = ty.params.iter().map(|&t| ir_type(t)).collect();
    let mut f = Function::new(h.symbol(), params, ty.results.first().map(|&t| ir_type(t)));
    f.linkage = Linkage::Local;
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let system = cx.opts.system;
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
        Host::Wasi(w, _) => match w {
            Wasi::ProcExit => {
                fb.b().sys(SysOp::Exit, vec![p[0]]);
                fb.b().term(Term::Trap);
            }
            Wasi::SchedYield => ret_i32(&mut fb, 0),
            Wasi::Refused(errno) => ret_i32(&mut fb, *errno),
            Wasi::FdWrite => fd_io(cx, &mut fb, &p, SysOp::Write)?,
            Wasi::FdRead if system => fd_io(cx, &mut fb, &p, SysOp::Read)?,
            Wasi::FdRead => {
                // stdin is empty; other descriptors cannot be read.
                let mem = memory(cx, &mut fb)?;
                let zero = fb.iconst(Type::I32, 0);
                let other = fb.icmp(ICond::Ne, p[0], zero);
                fb.fail_if(other, EBADF);
                let at = guard_n(&mut fb, &mem, p[3], 4, EFAULT);
                fb.store_le(cx, zero, at, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::FdOk | Wasi::FdNoSeek => {
                standard_fd(&mut fb, p[0]);
                ret_i32(&mut fb, if *w == Wasi::FdOk { 0 } else { ESPIPE });
            }
            Wasi::FdFdstatGet => {
                let mem = memory(cx, &mut fb)?;
                standard_fd(&mut fb, p[0]);
                let at = guard_n(&mut fb, &mem, p[1], 24, EFAULT);
                // A character device, no flags, every right.
                let kind = fb.iconst(Type::I64, 2);
                let all = fb.iconst(Type::I64, -1);
                fb.store_le(cx, kind, at, 0);
                fb.store_le(cx, all, at, 8);
                fb.store_le(cx, all, at, 16);
                ret_i32(&mut fb, 0);
            }
            Wasi::FdFilestatGet => {
                let mem = memory(cx, &mut fb)?;
                standard_fd(&mut fb, p[0]);
                let at = guard_n(&mut fb, &mem, p[1], 64, EFAULT);
                // device, inode, type (a character device), links, size,
                // three times.
                for (i, x) in [0, 0, 2, 1, 0, 0, 0, 0].into_iter().enumerate() {
                    let v = fb.iconst(Type::I64, x);
                    fb.store_le(cx, v, at, 8 * i as i32);
                }
                ret_i32(&mut fb, 0);
            }
            Wasi::ArgsSizesGet | Wasi::EnvironSizesGet | Wasi::ArgsGet | Wasi::EnvironGet if system => {
                // The lists of the process, kept by the native `main`.
                let args = matches!(w, Wasi::ArgsSizesGet | Wasi::ArgsGet);
                let helper = if matches!(w, Wasi::ArgsSizesGet | Wasi::EnvironSizesGet) {
                    Helper::StringsSizes
                } else {
                    Helper::StringsGet
                };
                needs.helpers.insert(helper);
                let at = fb.b().addr(if args { ARGV } else { ENVP });
                let list = fb.b().load(Type::Ptr, at, 0);
                let r = fb.b().call(helper.symbol(), vec![list, p[0], p[1]], Some(Type::I32));
                fb.b().ret(Some(r));
            }
            Wasi::ArgsSizesGet | Wasi::EnvironSizesGet => {
                let mem = memory(cx, &mut fb)?;
                let zero = fb.iconst(Type::I32, 0);
                let a = guard_n(&mut fb, &mem, p[0], 4, EFAULT);
                fb.store_le(cx, zero, a, 0);
                let b = guard_n(&mut fb, &mem, p[1], 4, EFAULT);
                fb.store_le(cx, zero, b, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::ArgsGet | Wasi::EnvironGet => ret_i32(&mut fb, 0),
            Wasi::ClockTimeGet if system => {
                let mem = memory(cx, &mut fb)?;
                let at = guard_n(&mut fb, &mem, p[2], 8, EFAULT);
                let t = now(&mut fb, p[0], EINVAL);
                fb.store_le(cx, t, at, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::ClockTimeGet | Wasi::ClockResGet => {
                let mem = memory(cx, &mut fb)?;
                let out = if *w == Wasi::ClockTimeGet { p[2] } else { p[1] };
                let at = guard_n(&mut fb, &mem, out, 8, EFAULT);
                let v = fb.iconst(Type::I64, if *w == Wasi::ClockTimeGet { 0 } else { 1 });
                fb.store_le(cx, v, at, 0);
                ret_i32(&mut fb, 0);
            }
            Wasi::RandomGet if system => system_random(cx, &mut fb, &p)?,
            Wasi::RandomGet => random_get(cx, needs, &mut fb, &p)?,
            Wasi::PollOneoff => poll_oneoff(cx, &mut fb, &p)?,
        },
    }
    Ok(f)
}

/// The time of clock `id` in nanoseconds (an `i64`) from `sys clock`; the
/// function returns `errno` for a clock the system does not have.
fn now(fb: &mut Fb, id: Value, errno: i64) -> Value {
    let slot = fb.b().slot(16, 8);
    let r = fb.b().sys(SysOp::Clock, vec![id, slot]);
    let zero = fb.iconst(Type::I64, 0);
    let failed = fb.icmp(ICond::Slt, r, zero);
    fb.fail_if(failed, errno);
    let sec = fb.b().load(Type::I64, slot, 0);
    let nsec = fb.b().load(Type::I64, slot, 8);
    let billion = fb.iconst(Type::I64, 1_000_000_000);
    let ns = fb.bin(BinOp::Mul, sec, billion);
    fb.bin(BinOp::Add, ns, nsec)
}

/// `fd_write(fd, iovs, iovs_len, nwritten) -> errno` with `sys write`, to
/// stdout and stderr; `fd_read`, of the same shape, with `sys read`, from
/// stdin.
fn fd_io(cx: &Ctx, fb: &mut Fb, p: &[Value], op: SysOp) -> Result<(), Error> {
    let mem = memory(cx, fb)?;
    let (fd, iovs, count, ndone) = (p[0], p[1], p[2], p[3]);
    let bad_fd = if op == SysOp::Read {
        let zero = fb.iconst(Type::I32, 0);
        fb.icmp(ICond::Ne, fd, zero)
    } else {
        let one = fb.iconst(Type::I32, 1);
        let two = fb.iconst(Type::I32, 2);
        let c1 = fb.icmp(ICond::Ne, fd, one);
        let c2 = fb.icmp(ICond::Ne, fd, two);
        fb.bin(BinOp::And, c1, c2)
    };
    fb.fail_if(bad_fd, EBADF);

    // The vector of (buf: i32, len: i32) pairs must be in memory.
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
    let buf = fb.load_le(cx, Type::I32, at, 0);
    let len = fb.load_le(cx, Type::I32, at, 4);
    let len64 = fb.cast(CastOp::Zext, len, Type::I64);
    let ptr = guard(fb, &mem, buf, len64, EFAULT);
    let r = fb.b().sys(op, vec![fd, ptr, len64]);
    let failed = fb.icmp(ICond::Slt, r, zero);
    fb.fail_if(failed, EIO);
    let new_total = fb.bin(BinOp::Add, total, r);
    let one64 = fb.iconst(Type::I64, 1);
    let next = fb.bin(BinOp::Add, i, one64);
    // A short read or write ends the loop.
    let short = fb.icmp(ICond::Ult, r, len64);
    let back = fb.cur;
    fb.b().br(short, done, head);
    fb.add_incoming(i, back, next);
    fb.add_incoming(total, back, new_total);

    fb.goto(done);
    let sum = fb.b().phi(Type::I64, vec![(head, total), (back, new_total)]);
    let at = guard_n(fb, &mem, ndone, 4, EFAULT);
    let sum32 = fb.cast(CastOp::Trunc, sum, Type::I32);
    fb.store_le(cx, sum32, at, 0);
    ret_i32(fb, 0);
    Ok(())
}

/// `random_get(buf, len) -> errno` with `sys random`, called until the
/// buffer is full.
fn system_random(cx: &Ctx, fb: &mut Fb, p: &[Value]) -> Result<(), Error> {
    let mem = memory(cx, fb)?;
    let len = fb.cast(CastOp::Zext, p[1], Type::I64);
    let buf = guard(fb, &mem, p[0], len, EFAULT);
    let zero = fb.iconst(Type::I64, 0);
    let entry = fb.cur;
    let (head, body, done) = (fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let filled = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let more = fb.icmp(ICond::Ult, filled, len);
    fb.b().br(more, body, done);
    fb.goto(body);
    let at = fb.ptr_add(buf, filled);
    let left = fb.bin(BinOp::Sub, len, filled);
    let r = fb.b().sys(SysOp::Random, vec![at, left]);
    let failed = fb.icmp(ICond::Sle, r, zero);
    fb.fail_if(failed, EIO);
    let next = fb.bin(BinOp::Add, filled, r);
    let back = fb.cur;
    fb.b().jump(head);
    fb.add_incoming(filled, back, next);
    fb.goto(done);
    ret_i32(fb, 0);
    Ok(())
}

/// `poll_oneoff(subscriptions, events, count, nevents) -> errno`.
///
/// A subscription is 48 bytes: the user's data (8 bytes), then its kind at
/// 8 (0 a clock, 1 and 2 a descriptor to read or write); for a clock, its
/// number at 16, the time at 24 and at 40 flags whose bit 0 says the time is
/// absolute rather than a delay. An event is 32 bytes: the user's data, an
/// error at 8 (16 bits), the kind at 10.
///
/// With a descriptor among the subscriptions nothing waits, and the
/// descriptors are reported ready: reading and writing block. With clocks
/// only, the function sleeps for the shortest delay, then reports the
/// clocks that have fired.
fn poll_oneoff(cx: &Ctx, fb: &mut Fb, p: &[Value]) -> Result<(), Error> {
    let system = cx.opts.system;
    let mem = memory(cx, fb)?;
    let n = fb.cast(CastOp::Zext, p[2], Type::I64);
    let zero = fb.iconst(Type::I64, 0);
    let one = fb.iconst(Type::I64, 1);
    let zero8 = fb.iconst(Type::I8, 0);
    let none = fb.icmp(ICond::Eq, n, zero);
    fb.fail_if(none, EINVAL);
    let c48 = fb.iconst(Type::I64, 48);
    let c32 = fb.iconst(Type::I64, 32);
    let sub_bytes = fb.bin(BinOp::Mul, n, c48);
    let subs = guard(fb, &mem, p[0], sub_bytes, EFAULT);
    let event_bytes = fb.bin(BinOp::Mul, n, c32);
    let events = guard(fb, &mem, p[1], event_bytes, EFAULT);
    let nevents = guard_n(fb, &mem, p[3], 4, EFAULT);

    // The delay of the clock subscription at `sub`, from now.
    let delay = |fb: &mut Fb, sub: Value| -> Value {
        let t = fb.load_le(cx, Type::I64, sub, 24);
        let flags = fb.load_le(cx, Type::I16, sub, 40);
        let one16 = fb.iconst(Type::I16, 1);
        let abs = fb.bin(BinOp::And, flags, one16);
        let (absolute, join) = (fb.block(), fb.block());
        let from = fb.cur;
        fb.b().br(abs, absolute, join);
        fb.goto(absolute);
        let left = if system {
            let id = fb.load_le(cx, Type::I32, sub, 16);
            let t0 = now(fb, id, EINVAL);
            let past = fb.icmp(ICond::Uge, t0, t);
            let d = fb.bin(BinOp::Sub, t, t0);
            let zero = fb.iconst(Type::I64, 0);
            fb.select(past, zero, d)
        } else {
            // The clocks are at 0.
            t
        };
        let from_abs = fb.cur;
        fb.b().jump(join);
        fb.goto(join);
        fb.b().phi(Type::I64, vec![(from, t), (from_abs, left)])
    };

    // First the shortest delay, and whether a descriptor is waited for.
    let entry = fb.cur;
    let (head, body, is_clock, next, scanned) = (fb.block(), fb.block(), fb.block(), fb.block(), fb.block());
    let forever = fb.iconst(Type::I64, -1);
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let shortest = fb.b().phi(Type::I64, vec![(entry, forever)]);
    let fds = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let more = fb.icmp(ICond::Ult, i, n);
    fb.b().br(more, body, scanned);
    fb.goto(body);
    let off = fb.bin(BinOp::Mul, i, c48);
    let sub = fb.ptr_add(subs, off);
    let kind = fb.b().load(Type::I8, sub, 8);
    let clock = fb.icmp(ICond::Eq, kind, zero8);
    fb.b().br(clock, is_clock, next);
    fb.goto(is_clock);
    let d = delay(fb, sub);
    let less = fb.icmp(ICond::Ult, d, shortest);
    let min = fb.select(less, d, shortest);
    let from_clock = fb.cur;
    fb.b().jump(next);
    fb.goto(next);
    let shortest2 = fb.b().phi(Type::I64, vec![(body, shortest), (from_clock, min)]);
    let fds2 = fb.b().phi(Type::I64, vec![(body, one), (from_clock, fds)]);
    let i2 = fb.bin(BinOp::Add, i, one);
    fb.b().jump(head);
    fb.add_incoming(i, next, i2);
    fb.add_incoming(shortest, next, shortest2);
    fb.add_incoming(fds, next, fds2);

    // Then the wait.
    fb.goto(scanned);
    if system {
        let (sleep, after) = (fb.block(), fb.block());
        let no_fd = fb.icmp(ICond::Eq, fds, zero);
        fb.b().br(no_fd, sleep, after);
        fb.goto(sleep);
        let slot = fb.b().slot(16, 8);
        let billion = fb.iconst(Type::I64, 1_000_000_000);
        let sec = fb.bin(BinOp::UDiv, shortest, billion);
        let nsec = fb.bin(BinOp::URem, shortest, billion);
        fb.b().store(sec, slot, 0);
        fb.b().store(nsec, slot, 8);
        fb.b().sys(SysOp::Sleep, vec![slot]);
        fb.b().jump(after);
        fb.goto(after);
    }

    // Then the events: the descriptors if there are some, else the clocks
    // whose delay is over.
    let entry = fb.cur;
    let (head, body, is_clock, is_fd, fire, next, done) =
        (fb.block(), fb.block(), fb.block(), fb.block(), fb.block(), fb.block(), fb.block());
    fb.b().jump(head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let count = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let more = fb.icmp(ICond::Ult, i, n);
    fb.b().br(more, body, done);
    fb.goto(body);
    let off = fb.bin(BinOp::Mul, i, c48);
    let sub = fb.ptr_add(subs, off);
    let kind = fb.b().load(Type::I8, sub, 8);
    let clock = fb.icmp(ICond::Eq, kind, zero8);
    fb.b().br(clock, is_clock, is_fd);
    fb.goto(is_fd);
    fb.b().jump(fire);
    fb.goto(is_clock);
    let d = delay(fb, sub);
    // After the sleep an absolute time is reached; a delay is compared with
    // the one slept.
    let due = fb.icmp(ICond::Ule, d, shortest);
    let no_fd = fb.icmp(ICond::Eq, fds, zero);
    let fires = fb.bin(BinOp::And, due, no_fd);
    let from_clock = fb.cur;
    fb.b().br(fires, fire, next);
    fb.goto(fire);
    let eoff = fb.bin(BinOp::Mul, count, c32);
    let event = fb.ptr_add(events, eoff);
    // The user's data is copied as it lies, at the start of a structure
    // aligned to 8, as the values of `load_le`.
    let user = fb.b().load(Type::I64, sub, 0);
    let s = fb.b().push(Inst::Store(user, event, 0), None);
    fb.f.set_hint(user, 8);
    fb.f.set_hint(s, 8);
    // No error, the kind, nothing known of the descriptor.
    let kind64 = fb.cast(CastOp::Zext, kind, Type::I64);
    let c16 = fb.iconst(Type::I64, 16);
    let word = fb.bin(BinOp::Shl, kind64, c16);
    fb.store_le(cx, word, event, 8);
    fb.store_le(cx, zero, event, 16);
    fb.store_le(cx, zero, event, 24);
    let count1 = fb.bin(BinOp::Add, count, one);
    fb.b().jump(next);
    fb.goto(next);
    let count2 = fb.b().phi(Type::I64, vec![(from_clock, count), (fire, count1)]);
    let i2 = fb.bin(BinOp::Add, i, one);
    fb.b().jump(head);
    fb.add_incoming(i, next, i2);
    fb.add_incoming(count, next, count2);
    fb.goto(done);
    let count32 = fb.cast(CastOp::Trunc, count, Type::I32);
    fb.store_le(cx, count32, nevents, 0);
    ret_i32(fb, 0);
    Ok(())
}

/// Where the native `main` keeps its `argv`, and the environment after it.
pub(crate) const ARGV: &str = "__wasi_argv";
pub(crate) const ENVP: &str = "__wasi_envp";

/// `strings_sizes(list: ptr, count: i32, size: i32) -> errno`: writes at
/// `count` and `size`, in memory, how many strings a list of the process
/// holds (C strings, the list ended by a null pointer, or null itself for an
/// empty list) and how many bytes they take with their final zeros.
fn strings_sizes(cx: &Ctx) -> Result<Function, Error> {
    let mut f = helper_function(Helper::StringsSizes, vec![Type::Ptr, Type::I32, Type::I32], Some(Type::I32));
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let mem = memory(cx, &mut fb)?;
    let count_at = guard_n(&mut fb, &mem, p[1], 4, EFAULT);
    let size_at = guard_n(&mut fb, &mem, p[2], 4, EFAULT);
    let zero = fb.iconst(Type::I64, 0);
    let one = fb.iconst(Type::I64, 1);
    let eight = fb.iconst(Type::I64, 8);
    let list = fb.cast(CastOp::Bitcast, p[0], Type::I64);
    let entry = fb.cur;
    let (head, string, chars, counted, done) = (fb.block(), fb.block(), fb.block(), fb.block(), fb.block());
    let empty = fb.icmp(ICond::Eq, list, zero);
    fb.b().br(empty, done, head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let size = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let off = fb.bin(BinOp::Mul, i, eight);
    let at = fb.ptr_add(list, off);
    let s = fb.b().load(Type::I64, at, 0);
    let end = fb.icmp(ICond::Eq, s, zero);
    fb.b().br(end, done, string);
    // The length of the string, with its zero.
    fb.goto(string);
    fb.b().jump(chars);
    fb.goto(chars);
    let j = fb.b().phi(Type::I64, vec![(string, zero)]);
    let cp = fb.ptr_add(s, j);
    let c = fb.b().load(Type::I8, cp, 0);
    let j1 = fb.bin(BinOp::Add, j, one);
    fb.add_incoming(j, chars, j1);
    fb.b().br(c, chars, counted);
    fb.goto(counted);
    let size1 = fb.bin(BinOp::Add, size, j1);
    let i1 = fb.bin(BinOp::Add, i, one);
    fb.b().jump(head);
    fb.add_incoming(i, counted, i1);
    fb.add_incoming(size, counted, size1);
    fb.goto(done);
    let n = fb.b().phi(Type::I64, vec![(entry, zero), (head, i)]);
    let total = fb.b().phi(Type::I64, vec![(entry, zero), (head, size)]);
    let n32 = fb.cast(CastOp::Trunc, n, Type::I32);
    let total32 = fb.cast(CastOp::Trunc, total, Type::I32);
    fb.store_le(cx, n32, count_at, 0);
    fb.store_le(cx, total32, size_at, 0);
    ret_i32(&mut fb, 0);
    Ok(f)
}

/// `strings_get(list: ptr, pointers: i32, buffer: i32) -> errno`: copies
/// the strings of a list of the process into memory at `buffer`, one after
/// the other, and writes the address of each at `pointers`.
fn strings_get(cx: &Ctx) -> Result<Function, Error> {
    let mut f = helper_function(Helper::StringsGet, vec![Type::Ptr, Type::I32, Type::I32], Some(Type::I32));
    let p = Builder::new(&mut f).params();
    let mut fb = Fb { f: &mut f, cur: Block(0) };
    let mem = memory(cx, &mut fb)?;
    let zero = fb.iconst(Type::I64, 0);
    let one = fb.iconst(Type::I64, 1);
    let four = fb.iconst(Type::I64, 4);
    let eight = fb.iconst(Type::I64, 8);
    let list = fb.cast(CastOp::Bitcast, p[0], Type::I64);
    let pointers = fb.cast(CastOp::Zext, p[1], Type::I64);
    let buffer = fb.cast(CastOp::Zext, p[2], Type::I64);
    let entry = fb.cur;
    let (head, string, chars, copied, done) = (fb.block(), fb.block(), fb.block(), fb.block(), fb.block());
    let empty = fb.icmp(ICond::Eq, list, zero);
    fb.b().br(empty, done, head);
    fb.goto(head);
    let i = fb.b().phi(Type::I64, vec![(entry, zero)]);
    let to = fb.b().phi(Type::I64, vec![(entry, buffer)]);
    let off = fb.bin(BinOp::Mul, i, eight);
    let at = fb.ptr_add(list, off);
    let s = fb.b().load(Type::I64, at, 0);
    let end = fb.icmp(ICond::Eq, s, zero);
    fb.b().br(end, done, string);
    fb.goto(string);
    let slot = fb.bin(BinOp::Mul, i, four);
    let slot = fb.bin(BinOp::Add, pointers, slot);
    let slot = guard_n(&mut fb, &mem, slot, 4, EFAULT);
    let to32 = fb.cast(CastOp::Trunc, to, Type::I32);
    fb.store_le(cx, to32, slot, 0);
    let before = fb.cur;
    fb.b().jump(chars);
    fb.goto(chars);
    let j = fb.b().phi(Type::I64, vec![(before, zero)]);
    let cp = fb.ptr_add(s, j);
    let c = fb.b().load(Type::I8, cp, 0);
    let dst = fb.bin(BinOp::Add, to, j);
    let dst = guard_n(&mut fb, &mem, dst, 1, EFAULT);
    fb.b().store(c, dst, 0);
    let j1 = fb.bin(BinOp::Add, j, one);
    let back = fb.cur;
    fb.add_incoming(j, back, j1);
    fb.b().br(c, chars, copied);
    fb.goto(copied);
    let to1 = fb.bin(BinOp::Add, to, j1);
    let i1 = fb.bin(BinOp::Add, i, one);
    fb.b().jump(head);
    fb.add_incoming(i, copied, i1);
    fb.add_incoming(to, copied, to1);
    fb.goto(done);
    ret_i32(&mut fb, 0);
    Ok(f)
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
            Helper::StringsSizes => strings_sizes(cx)?,
            Helper::StringsGet => strings_get(cx)?,
        });
    }
    if cx.opts.system {
        // Null until the native `main` runs: no arguments, no environment.
        for name in [ARGV, ENVP] {
            out.data.push(Data {
                name: name.into(),
                linkage: Linkage::Local,
                writable: true,
                align: 8,
                bytes: vec![0; 8],
                zeros: 0,
                section: None,
                relocs: vec![],
            });
        }
    }
    if out.function("__wasi_random_get").is_some() {
        let seed = cx.opts.random_seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        out.data.push(Data {
            name: RANDOM_STATE.into(),
            linkage: Linkage::Local,
            writable: true,
            align: 8,
            bytes: word_bytes(seed, cx.opts.byte_order),
            zeros: 0,
            section: None,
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
/// is below the source, backwards otherwise. The words are at any address
/// (`memory.copy` says nothing of its addresses): their accesses say an
/// alignment of 1.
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
        let y = fb.b().push(Inst::Store(x, d, 0), None);
        if t != Type::I8 {
            fb.f.set_align(x, 1);
            fb.f.set_align(y, 1);
        }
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

/// `memset`: 8 bytes at a time, then bytes, at any address as `memmove`.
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
        let s = fb.b().push(Inst::Store(v, d, 0), None);
        if v == word {
            fb.f.set_align(s, 1);
        }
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
