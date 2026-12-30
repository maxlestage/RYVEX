//! The reference interpreter: runs a module as the IR defines it. The
//! optimizer and every backend are checked against what it gives.
//!
//! Memory is one byte array: data objects first, then the frames of the
//! functions, then the blocks `malloc` gives. Address 0 and the first page are
//! never valid. Functions have addresses outside the array, so that `call_ind`
//! can find them; reading them is an error. A program may take pages of
//! memory away and give them back, by calls of `mprotect`: an access to one
//! taken away is an error too.
//!
//! Values wider than a byte lie in memory in a [`ByteOrder`]: little-endian
//! unless the interpreter is made with [`Interpreter::with_byte_order`] (or
//! run by [`run_in`]), which is how a program is checked against a big-endian
//! target. Nothing else depends on the order.
//!
//! The width of a `ptr` is that of a [`DataLayout`] as well, 64 bits unless
//! the interpreter is made with [`Interpreter::with_layout`]: with 32-bit
//! pointers a `ptr` takes 4 bytes in memory and its values are kept modulo
//! 2^32, and every address (those of functions included) is below 2^32.

use crate::analysis::Cfg;
use crate::vector::Bits;
use crate::*;
use std::collections::HashMap;

const DATA_BASE: u64 = 0x1000;
const FUNC_BASE: u64 = 0x7f00_0000_0000;
/// Where the functions are with 32-bit pointers.
const FUNC_BASE_32: u64 = 0xf000_0000;
const STACK_SIZE: u64 = 8 << 20;
const MAX_DEPTH: usize = 10_000;
/// What `mprotect` counts memory by.
const PAGE: u64 = 4096;

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The status: what `main` returned, or what `sys exit` was given.
    pub code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Instructions executed.
    pub steps: u64,
}

/// A function called after every instruction: the function, the block, the
/// instruction and its result, and the depth of calls.
pub type Trace<'m> = Box<dyn FnMut(&Function, Block, Value, u64, usize) + 'm>;

pub struct Interpreter<'m> {
    module: &'m Module,
    mem: Vec<u8>,
    order: ByteOrder,
    layout: DataLayout,
    symbols: HashMap<&'m str, u64>,
    funcs_by_addr: HashMap<u64, usize>,
    cfgs: Vec<Option<Cfg>>,
    stack_base: u64,
    sp: u64,
    heap_top: u64,
    /// For each page, whether `mprotect` took it away; those past the end
    /// are as they were.
    closed: Vec<bool>,
    out: Outcome,
    /// Instructions left before the run is stopped.
    pub fuel: u64,
    depth: usize,
    /// Called after every instruction with a value: the function, the block,
    /// the instruction and its result, and the depth of calls.
    pub trace: Option<Trace<'m>>,
}

enum Stop {
    Error(Error),
    Exit(i64),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        Stop::Error(e)
    }
}

type Run<T> = std::result::Result<T, Stop>;

/// What a statement of one known instruction gives ([`Asm::computed`]).
fn computed(f: &Function, asm: &Asm, vals: &[Bits]) -> Option<Bits> {
    let args: Vec<(Type, Bits)> = asm.args().map(|x| (f.value_type(x), vals[x.index()])).collect();
    asm.computed(&args)
}

fn fail<T>(msg: impl Into<String>) -> Run<T> {
    Err(Stop::Error(Error::new(msg)))
}

/// The square root of a float of type `ty`, as `fsqrt` gives it: correctly
/// rounded at the precision of the type.
pub fn sqrt(ty: Type, x: f64) -> f64 {
    if ty == Type::F32 { (x as f32).sqrt() as f64 } else { x.sqrt() }
}

/// Runs `entry` with integer arguments, with a budget of `fuel` instructions.
pub fn run(module: &Module, entry: &str, args: &[u64], fuel: u64) -> Result<Outcome> {
    run_in(ByteOrder::Little, module, entry, args, fuel)
}

/// [`run`], with memory in the byte order given, or as a [`DataLayout`]
/// has it (32-bit pointers).
pub fn run_in(layout: impl Into<DataLayout>, module: &Module, entry: &str, args: &[u64], fuel: u64) -> Result<Outcome> {
    let mut it = Interpreter::with_layout(module, layout.into())?;
    it.fuel = fuel;
    it.run(entry, args)
}

impl<'m> Interpreter<'m> {
    /// An interpreter with little-endian memory.
    pub fn new(module: &'m Module) -> Result<Interpreter<'m>> {
        Interpreter::with_byte_order(module, ByteOrder::Little)
    }

    /// An interpreter whose memory holds values in `order`.
    pub fn with_byte_order(module: &'m Module, order: ByteOrder) -> Result<Interpreter<'m>> {
        Interpreter::with_layout(module, order.into())
    }

    /// An interpreter whose memory is as `layout` says: its byte order, and
    /// the width of a `ptr`.
    pub fn with_layout(module: &'m Module, layout: DataLayout) -> Result<Interpreter<'m>> {
        let order = layout.order;
        // The addresses first, then one allocation of zeros: the pages of a
        // large reservation ([`Data::zeros`]) are not touched until used.
        let mut at = DATA_BASE;
        let mut symbols = HashMap::new();
        for d in &module.data {
            at = at.next_multiple_of(d.align.max(1) as u64);
            symbols.insert(d.name.as_str(), at);
            at += d.size() + 1; // one byte keeps two objects apart
        }
        let stack_base = at.next_multiple_of(4096) + 4096;
        let mut mem = vec![0u8; (stack_base + STACK_SIZE) as usize];
        for d in &module.data {
            let base = symbols[d.name.as_str()] as usize;
            mem[base..base + d.bytes.len()].copy_from_slice(&d.bytes);
        }
        let mut funcs_by_addr = HashMap::new();
        // Each function has an address, aligned as it asks.
        let (mut addr, end) = if layout.wide_pointers() { (FUNC_BASE, u64::MAX) } else { (FUNC_BASE_32, 1 << 32) };
        for (i, f) in module.functions.iter().enumerate() {
            addr = addr.next_multiple_of(u64::from(f.code_align.max(16)));
            if addr >= end {
                return Err(Error::new(format!("@{}: no address left for the function", f.name)));
            }
            symbols.insert(f.name.as_str(), addr);
            funcs_by_addr.insert(addr, i);
            addr += 16;
        }
        if let Some(i) = module.ifuncs.first() {
            return Err(Error::new(format!("@{}: a function the loader chooses (`ifunc`) is not interpreted", i.name)));
        }
        // The other names, and the symbols nothing defines, whose address
        // is 0.
        for a in &module.aliases {
            let Some(&target) = symbols.get(a.target.as_str()) else {
                return Err(Error::new(format!("@{}: @{} is not defined", a.name, a.target)));
            };
            symbols.insert(a.name.as_str(), target + a.offset);
        }
        for w in &module.weak_refs {
            symbols.entry(w.as_str()).or_insert(0);
        }
        for d in &module.data {
            let base = symbols[d.name.as_str()];
            for r in &d.relocs {
                let Some(&target) = symbols.get(r.symbol.as_str()) else {
                    return Err(Error::new(format!("@{}: @{} is not defined", d.name, r.symbol)));
                };
                let place = base + r.offset as u64;
                let value = target.wrapping_add(r.addend as u64);
                let at = place as usize;
                match r.form {
                    RelocForm::Abs64 => order.write(value, &mut mem[at..at + 8]),
                    RelocForm::Rel32 | RelocForm::GotRel32 => {
                        order.write(value.wrapping_sub(place), &mut mem[at..at + 4])
                    }
                    RelocForm::Abs32 | RelocForm::ImageRel32 => order.write(value, &mut mem[at..at + 4]),
                    RelocForm::Prel31 => {
                        let high = order.read(&mem[at..at + 4]) & 0x8000_0000;
                        order.write(high | (value.wrapping_sub(place) & 0x7fff_ffff), &mut mem[at..at + 4])
                    }
                    RelocForm::Needs => {}
                }
            }
        }
        let heap_top = stack_base + STACK_SIZE + 4096;
        Ok(Interpreter {
            module,
            mem,
            order,
            layout,
            symbols,
            funcs_by_addr,
            cfgs: vec![None; module.functions.len()],
            stack_base,
            sp: stack_base,
            heap_top,
            closed: vec![],
            out: Outcome { code: 0, stdout: vec![], stderr: vec![], steps: 0 },
            fuel: 100_000_000,
            depth: 0,
            trace: None,
        })
    }

    pub fn run(mut self, entry: &str, args: &[u64]) -> Result<Outcome> {
        let Some(idx) = self.module.functions.iter().position(|f| f.name == entry) else {
            return Err(Error::new(format!("@{entry} is not defined")));
        };
        let f = &self.module.functions[idx];
        let args: Vec<Bits> =
            args.iter().zip(&f.params).map(|(a, t)| [(a & self.layout.mask(*t)) as u128, 0]).collect();
        match self.call(idx, &args, &[]).map(|r| r.0) {
            Ok(ret) => {
                let ty = f.ret.unwrap_or(Type::I64);
                self.out.code = ret.map_or(0, |r| if ty.is_int() { ty.sext(r[0] as u64) } else { r[0] as i64 });
            }
            Err(Stop::Exit(code)) => self.out.code = code,
            Err(Stop::Error(e)) => return Err(e),
        }
        Ok(self.out)
    }

    fn mem_range(&self, addr: u64, len: u64) -> Run<std::ops::Range<usize>> {
        let end = addr.checked_add(len).filter(|&e| e <= self.mem.len() as u64);
        match end {
            Some(end) if addr >= DATA_BASE => {
                if !self.closed.is_empty() && self.is_closed(addr, end) {
                    return fail(format!("access to {len} bytes at {addr:#x}, in a page taken away by mprotect"));
                }
                Ok(addr as usize..end as usize)
            }
            _ => fail(format!("access to {len} bytes at {addr:#x}, outside memory")),
        }
    }

    /// Whether a page of the bytes `addr..end` was taken away.
    fn is_closed(&self, addr: u64, end: u64) -> bool {
        (addr / PAGE..end.div_ceil(PAGE)).any(|p| self.closed.get(p as usize) == Some(&true))
    }

    /// `mprotect`: the pages of `len` bytes from `addr` may be accessed when
    /// `prot` has a right, and not without any (`PROT_NONE`). Which right is
    /// not looked at: a page only to read may be written.
    fn mprotect(&mut self, addr: u64, len: u64, prot: u32) -> u64 {
        let end = addr.checked_add(len).filter(|&e| e <= self.mem.len() as u64);
        let Some(end) = end.filter(|_| addr >= DATA_BASE && addr.is_multiple_of(PAGE)) else {
            return u32::MAX as u64; // -1
        };
        let (first, last) = ((addr / PAGE) as usize, end.div_ceil(PAGE) as usize);
        if self.closed.len() < last {
            self.closed.resize(last, false);
        }
        self.closed[first..last].fill(prot == 0);
        0
    }

    /// An address plus an offset, at the width of a `ptr`.
    fn address(&self, base: u64, off: i32) -> u64 {
        base.wrapping_add(off as i64 as u64) & self.layout.mask(Type::Ptr)
    }

    /// The address of the load or the store `v`, a multiple of the
    /// alignment its producer says it has ([`Function::align`]): what the
    /// backends of the processors that refuse a misaligned access trust. A
    /// hint ([`Function::hint`]) is no promise: any address goes.
    fn access(&self, f: &Function, v: Value, base: u64, off: i32) -> Run<u64> {
        let at = self.address(base, off);
        match f.align(v) {
            Some(a) if !at.is_multiple_of(a as u64) => {
                fail(format!("@{}: {v} at {at:#x}, said to be aligned to {a}", f.name))
            }
            _ => Ok(at),
        }
    }

    fn read(&self, addr: u64, ty: Type) -> Run<u64> {
        let r = self.mem_range(addr, self.layout.size(ty) as u64)?;
        Ok(self.order.read(&self.mem[r]))
    }

    fn write(&mut self, addr: u64, ty: Type, x: u64) -> Run<()> {
        let r = self.mem_range(addr, self.layout.size(ty) as u64)?;
        self.order.write(x, &mut self.mem[r]);
        Ok(())
    }

    /// A value of any type: a vector reads its lanes.
    fn read_wide(&self, addr: u64, ty: Type) -> Run<Bits> {
        if ty.is_vector() {
            let r = self.mem_range(addr, ty.bytes() as u64)?;
            return Ok(vector::from_memory(&self.mem[r], ty, self.order));
        }
        self.read(addr, ty).map(|x| [x as u128, 0])
    }

    fn write_wide(&mut self, addr: u64, ty: Type, x: Bits) -> Run<()> {
        if ty.is_vector() {
            let r = self.mem_range(addr, ty.bytes() as u64)?;
            self.mem[r].copy_from_slice(&vector::to_memory(x, ty, self.order));
            return Ok(());
        }
        self.write(addr, ty, x[0] as u64)
    }

    fn bytes(&self, addr: u64, len: u64) -> Run<&[u8]> {
        if len == 0 {
            return Ok(&[]);
        }
        let r = self.mem_range(addr, len)?;
        Ok(&self.mem[r])
    }

    /// A call of the function `idx`; `more`, the types of the arguments
    /// past its parameters a call through an address may give
    /// ([`Inst::StackArgs`] reads them).
    fn call(&mut self, idx: usize, args: &[Bits], more: &[Type]) -> Run<(Option<Bits>, Vec<Bits>)> {
        let f = &self.module.functions[idx];
        let n = f.params.len();
        if args.len() != n && (args.len() < n || args.len() - n != more.len()) {
            return fail(format!("@{} takes {} arguments, given {}", f.name, n, args.len()));
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return fail("too many nested calls");
        }
        if self.cfgs[idx].is_none() {
            self.cfgs[idx] = Some(Cfg::new(f));
        }
        let saved_sp = self.sp;
        let stack: Vec<(Type, Bits)> =
            if args.len() > n { more.iter().copied().zip(args[n..].iter().copied()).collect() } else { vec![] };
        let result = self.exec(f, &args[..n], &stack);
        self.sp = saved_sp;
        self.depth -= 1;
        result
    }

    fn exec(&mut self, f: &'m Function, args: &[Bits], stack: &[(Type, Bits)]) -> Run<(Option<Bits>, Vec<Bits>)> {
        // The bits of each value: those of a vector all of them (see
        // [`vector`]), those of a scalar in the low 64.
        let mut vals: Vec<Bits> = vec![[0; 2]; f.insts.len()];
        let mut extras: Vec<Bits> = vec![[0; 2]; f.extra_rets.len()];
        // The further results of the calls made, by call.
        let mut results: HashMap<Value, Vec<Bits>> = HashMap::new();
        let mut block = f.entry();
        let mut from: Option<Block> = None;
        let float = |ty: Type, bits: u64| {
            if ty == Type::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) }
        };
        let unfloat = |ty: Type, x: f64| if ty == Type::F32 { (x as f32).to_bits() as u64 } else { x.to_bits() };
        loop {
            let data = f.block(block);
            // The phis of the block all read the values of the edge taken.
            let phis = data.insts.iter().take_while(|&&v| matches!(f.inst(v), Inst::Phi(_))).count();
            if phis > 0 {
                let Some(pred) = from else { return fail(format!("@{}: a phi in the entry", f.name)) };
                let mut new = Vec::with_capacity(phis);
                for &v in &data.insts[..phis] {
                    let Inst::Phi(incoming) = f.inst(v) else { unreachable!() };
                    match incoming.iter().find(|(b, _)| *b == pred) {
                        Some(&(_, x)) => new.push(vals[x.index()]),
                        None => return fail(format!("@{}: {v} has no value from {pred}", f.name)),
                    }
                }
                for (&v, x) in data.insts[..phis].iter().zip(new) {
                    vals[v.index()] = x;
                }
            }
            for &v in &data.insts[phis..] {
                if self.fuel == 0 {
                    return fail("out of fuel: the program runs too long");
                }
                self.fuel -= 1;
                self.out.steps += 1;
                let ty = f.ty(v);
                let t = ty.unwrap_or(Type::I64);
                if let Some(r) = self.vector_inst(f, v, &vals)? {
                    vals[v.index()] = r;
                    continue;
                }
                let g = |x: Value| vals[x.index()][0] as u64;
                // A vector a call gives back, whole.
                let mut wide = None;
                let r: u64 = match f.inst(v) {
                    Inst::Param(i) => {
                        wide = Some(args[*i as usize]);
                        args[*i as usize][0] as u64
                    }
                    Inst::Iconst(x) => *x,
                    Inst::Fconst(x) => unfloat(t, *x),
                    Inst::Bin(op, a, b, _) if op.is_float() => {
                        unfloat(t, op.eval_float(float(t, g(*a)), float(t, g(*b))))
                    }
                    Inst::Bin(op, a, b, _) => match op.eval_int(t, g(*a), g(*b)) {
                        Some(r) => r,
                        None => return fail(format!("@{}: {v}: {op} by zero, or overflow", f.name)),
                    },
                    Inst::Unary(op, a) if !op.is_float() => op.eval_int(t, g(*a)).expect("of integers"),
                    Inst::Unary(UnOp::FNeg, a) => unfloat(t, -float(t, g(*a))),
                    Inst::Unary(UnOp::FSqrt, a) => unfloat(t, sqrt(t, float(t, g(*a)))),
                    Inst::Unary(op, a) => unfloat(t, op.round(t, float(t, g(*a)))),
                    Inst::Fma(op, a, b, c) => unfloat(t, op.eval(t, float(t, g(*a)), float(t, g(*b)), float(t, g(*c)))),
                    Inst::Icmp(c, a, b) => c.eval(f.value_type(*a), g(*a), g(*b)) as u64,
                    Inst::Fcmp(c, a, b) => {
                        let at = f.value_type(*a);
                        c.eval(float(at, g(*a)), float(at, g(*b))) as u64
                    }
                    Inst::Cast(op, a) => cast(*op, f.value_type(*a), t, g(*a)),
                    Inst::Select(c, a, b) => {
                        if g(*c) != 0 {
                            g(*a)
                        } else {
                            g(*b)
                        }
                    }
                    Inst::Load(a, o) => self.read(self.access(f, v, g(*a), *o)?, t)?,
                    Inst::Store(x, a, o) => {
                        self.write_wide(self.access(f, v, g(*a), *o)?, f.value_type(*x), vals[x.index()])?;
                        0
                    }
                    Inst::Slot { size, align } => {
                        let at = self.sp.next_multiple_of(*align as u64);
                        if at + *size as u64 > self.stack_base + STACK_SIZE {
                            return fail("stack overflow");
                        }
                        self.sp = at + *size as u64;
                        self.mem[at as usize..self.sp as usize].fill(0);
                        at
                    }
                    // The stack of the interpreter grows up: an `alloca`
                    // takes what follows, a `stackrestore` comes back.
                    Inst::Alloca(size, align) => {
                        let at = self.sp.next_multiple_of(*align as u64);
                        let size = g(*size);
                        if size > STACK_SIZE || at + size > self.stack_base + STACK_SIZE {
                            return fail("stack overflow");
                        }
                        self.sp = at + size;
                        self.mem[at as usize..self.sp as usize].fill(0);
                        at
                    }
                    Inst::StackSave => self.sp,
                    // `n` bytes of the stack, then the arguments given past
                    // the parameters: the address of their end, where those
                    // begin.
                    Inst::StackArgs(n) => {
                        let at = self.sp.next_multiple_of(16);
                        let end = at + u64::from(*n);
                        let mut top = end;
                        for &(ty, _) in stack {
                            let size = self.layout.size(ty) as u64;
                            top = top.next_multiple_of(size) + size;
                        }
                        if top > self.stack_base + STACK_SIZE {
                            return fail("stack overflow");
                        }
                        self.sp = top;
                        self.mem[at as usize..top as usize].fill(0);
                        let mut p = end;
                        for &(ty, x) in stack {
                            let size = self.layout.size(ty) as u64;
                            p = p.next_multiple_of(size);
                            self.write_wide(p, ty, x)?;
                            p += size;
                        }
                        end
                    }
                    Inst::StackRestore(level) => {
                        let level = g(*level);
                        if level < self.stack_base || level > self.sp {
                            return fail(format!("@{}: {v}: stackrestore to a level not saved", f.name));
                        }
                        self.sp = level;
                        0
                    }
                    Inst::Addr(s) => match self.symbols.get(s.as_str()) {
                        Some(&a) => a,
                        None => return fail(format!("@{}: @{s} is not defined", f.name)),
                    },
                    Inst::Call(callee, call_args, _) | Inst::CallAs(_, Callee::Symbol(callee), call_args, _) => {
                        let a: Vec<Bits> = call_args.iter().map(|&x| vals[x.index()]).collect();
                        let found = match self.module.alias(callee) {
                            Some(alias) => &alias.target,
                            None => callee,
                        };
                        match self.module.functions.iter().position(|g| g.name == *found) {
                            Some(i) => {
                                let (r, more) = self.call(i, &a, &[])?;
                                results.insert(v, more);
                                wide = r;
                                r.map_or(0, |r| r[0] as u64)
                            }
                            None => {
                                let a: Vec<u64> = a.iter().map(|&x| x[0] as u64).collect();
                                self.builtin(callee, &a)?
                            }
                        }
                    }
                    Inst::CallInd(p, call_args, _) | Inst::CallAs(_, Callee::Value(p), call_args, _) => {
                        let a: Vec<Bits> = call_args.iter().map(|&x| vals[x.index()]).collect();
                        match self.funcs_by_addr.get(&g(*p)) {
                            Some(&i) => {
                                let types: Vec<Type> = call_args.iter().map(|&x| f.value_type(x)).collect();
                                let (a, more) = by_registers(&self.module.functions[i], &types, a);
                                let (r, more) = self.call(i, &a, &more)?;
                                results.insert(v, more);
                                wide = r;
                                r.map_or(0, |r| r[0] as u64)
                            }
                            None => return fail(format!("@{}: {v}: call to {:#x}, not a function", f.name, g(*p))),
                        }
                    }
                    Inst::Phi(_) => return fail(format!("@{}: {v}: a phi after other instructions", f.name)),
                    Inst::Sys(SysOp::Write, a) => self.sys_write(g(a[0]), g(a[1]), g(a[2]))?,
                    Inst::Sys(SysOp::Exit, a) => return Err(Stop::Exit(Type::I32.sext(g(a[0])))),
                    Inst::Sys(op, a) => {
                        let a: Vec<u64> = a.iter().map(|&x| g(x)).collect();
                        self.sys_other(*op, &a)?
                    }
                    Inst::Copy(a) => g(*a),
                    // The interpreter has no machine: only an empty
                    // statement, whose outputs are the values tied to them.
                    Inst::Asm(asm) if asm.is_empty() => {
                        let mut outs = vec![];
                        for (i, o) in asm.operands.iter().enumerate() {
                            let AsmOperand::Out { ty, .. } = o else { continue };
                            let x = asm.tied_to(i as u32).map_or([0, 0], |x| vals[x.index()]);
                            outs.push(if ty.is_vector() { x } else { [x[0] & self.layout.mask(*ty) as u128, 0] });
                        }
                        let first = if outs.is_empty() { None } else { Some(outs.remove(0)) };
                        results.insert(v, outs);
                        wide = first;
                        first.map_or(0, |x| x[0] as u64)
                    }
                    Inst::Asm(asm) if asm.is_hint() => 0,
                    // One that a front end writes for an operation the IR
                    // does not have.
                    Inst::Asm(asm) if let Some(x) = computed(f, asm, &vals) => {
                        wide = Some(x);
                        x[0] as u64
                    }
                    Inst::Asm(asm)
                        if let Some((l, stored, mask, addr)) = asm.masked_lanes()
                            && stored.is_none_or(|x| f.value_type(x).is_vector())
                            && f.value_type(mask).is_vector() =>
                    {
                        let n = f.value_type(mask).bytes() / l.bytes();
                        let mut loaded = [0; 2];
                        for i in (0..n).filter(|&i| l.ty().sext(vector::lane(vals[mask.index()], l, i)) < 0) {
                            let at = g(addr).wrapping_add(u64::from(i * l.bytes()));
                            match stored {
                                Some(x) => self.write(at, l.ty(), vector::lane(vals[x.index()], l, i))?,
                                None => loaded = vector::with_lane(loaded, l, i, self.read(at, l.ty())?),
                            }
                        }
                        wide = Some(loaded);
                        0
                    }
                    Inst::Asm(asm) => {
                        return fail(format!(
                            "@{}: {v}: inline assembly is not interpreted: {:?}",
                            f.name, asm.template
                        ));
                    }
                    Inst::Result(c, n) => match results.get(c).and_then(|r| r.get(*n as usize - 1)) {
                        Some(&x) => {
                            wide = Some(x);
                            x[0] as u64
                        }
                        None => return fail(format!("@{}: {v}: the call gave no result {n}", f.name)),
                    },
                    Inst::RetExtra(n, x) => {
                        extras[*n as usize - 1] = vals[x.index()];
                        0
                    }
                    // Nothing here throws: an exception comes from a
                    // function of the system, which the interpreter lacks.
                    Inst::LandingPad { .. } => {
                        return fail(format!("@{}: {v}: unwinding is not interpreted", f.name));
                    }
                    Inst::TypeId(t) => {
                        let types = f.catch_types();
                        types.iter().position(|x| x.as_ref() == Some(t)).map_or(0, |i| i as u64 + 1)
                    }
                    Inst::VExtract(a, n) => {
                        let l = f.value_type(*a).lane().expect("a vector");
                        vector::lane(vals[a.index()], l, *n as u32)
                    }
                    Inst::Nop | Inst::Debug(..) => 0,
                    Inst::VConst(_)
                    | Inst::VBin(..)
                    | Inst::VIcmp(..)
                    | Inst::VFcmp(..)
                    | Inst::VSplat(_)
                    | Inst::VInsert(..)
                    | Inst::VShuffle(..)
                    | Inst::VHalf(..)
                    | Inst::VConcat(..) => unreachable!("computed by vector_inst"),
                };
                vals[v.index()] = match wide {
                    Some(x) if t.is_vector() => x,
                    _ => [(r & self.layout.mask(t)) as u128, 0],
                };
                if ty.is_some()
                    && let Some(trace) = self.trace.as_mut()
                {
                    trace(f, block, v, vals[v.index()][0] as u64, self.depth);
                }
            }
            from = Some(block);
            block = match &data.term {
                Term::Ret(v) => return Ok((v.map(|v| vals[v.index()]), extras)),
                Term::Jump(b) => *b,
                Term::Br(c, t, e) => {
                    if vals[c.index()][0] as u64 != 0 {
                        *t
                    } else {
                        *e
                    }
                }
                Term::Switch(x, cases, default) => {
                    let x = vals[x.index()][0] as u64;
                    cases.iter().find(|c| c.0 == x).map_or(*default, |c| c.1)
                }
                Term::Trap => return fail(format!("@{}: trap in {block}", f.name)),
                Term::Unreachable => return fail(format!("@{}: trap in {block}, which nothing reaches", f.name)),
                // The call returned: no call of the interpreter unwinds.
                Term::Invoke(next, _) => *next,
                Term::Resume(_) => {
                    return fail(format!("@{}: resume in {block}: unwinding is not interpreted", f.name));
                }
            };
        }
    }

    /// The value of an instruction that gives a vector, or copies or
    /// selects one; `None` for the others.
    fn vector_inst(&mut self, f: &Function, v: Value, vals: &[Bits]) -> Run<Option<Bits>> {
        let Some(ty) = f.ty(v) else { return Ok(None) };
        let Some(l) = ty.lane() else { return Ok(None) };
        let w = |x: &Value| vals[x.index()];
        let scalar = |x: &Value| vals[x.index()][0] as u64;
        Ok(Some(match f.inst(v) {
            Inst::VConst(bytes) => vector::from_bytes(bytes),
            Inst::VBin(op, a, b) => vector::bin(*op, ty, w(a), w(b)),
            Inst::Unary(op, a) => vector::unary(*op, ty, w(a)),
            Inst::Fma(op, a, b, c) => vector::fma(*op, ty, w(a), w(b), w(c)),
            Inst::VIcmp(c, a, b) => vector::icmp(*c, ty, w(a), w(b)),
            Inst::VFcmp(c, a, b) => vector::fcmp(*c, f.value_type(*a), w(a), w(b)),
            Inst::VSplat(x) => vector::from_lanes(l, (0..ty.lanes()).map(|_| scalar(x))),
            Inst::VInsert(a, x, n) => vector::with_lane(w(a), l, *n as u32, scalar(x)),
            Inst::VShuffle(a, b, picks) => vector::shuffle(ty, w(a), w(b), picks),
            Inst::VHalf(a, n) => vector::half(w(a), *n),
            Inst::VConcat(a, b) => vector::concat(w(a), w(b)),
            Inst::Cast(op, a) => vector::cast(*op, f.value_type(*a), ty, w(a), self.order),
            Inst::Copy(a) => w(a),
            Inst::Select(c, a, b) => {
                if scalar(c) != 0 {
                    w(a)
                } else {
                    w(b)
                }
            }
            Inst::Load(a, o) => self.read_wide(self.access(f, v, scalar(a), *o)?, ty)?,
            _ => return Ok(None),
        }))
    }

    fn sys_write(&mut self, fd: u64, ptr: u64, len: u64) -> Run<u64> {
        let bytes = self.bytes(ptr, len)?.to_vec();
        match fd as u32 {
            1 => self.out.stdout.extend_from_slice(&bytes),
            2 => self.out.stderr.extend_from_slice(&bytes),
            _ => return Ok((-9i64) as u64), // EBADF
        }
        Ok(len)
    }

    /// The requests that depend on the world outside: the interpreter
    /// answers them the same way at every run. Nothing can be read (the
    /// input is at its end), every clock shows 0, sleeping takes no time,
    /// and the random bytes are a fixed sequence.
    fn sys_other(&mut self, op: SysOp, a: &[u64]) -> Run<u64> {
        match op {
            SysOp::Write | SysOp::Exit => unreachable!("handled by the caller"),
            SysOp::Read => {
                self.bytes(a[1], a[2])?;
                Ok(if a[0] as u32 == 0 { 0 } else { (-9i64) as u64 })
            }
            SysOp::Clock => {
                let r = self.mem_range(a[1], 16)?;
                self.mem[r].fill(0);
                Ok(0)
            }
            SysOp::Sleep => {
                self.bytes(a[0], 16)?;
                Ok(0)
            }
            SysOp::Random => {
                let r = self.mem_range(a[0], a[1])?;
                for (i, b) in self.mem[r].iter_mut().enumerate() {
                    *b = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes()[7];
                }
                Ok(a[1])
            }
        }
    }

    fn malloc(&mut self, size: u64) -> u64 {
        let at = self.heap_top.next_multiple_of(16);
        // The size is kept before the block, for realloc.
        let end = at + 16 + size;
        self.mem.resize(end as usize, 0);
        self.order.write(size, &mut self.mem[at as usize..at as usize + 8]);
        self.heap_top = end;
        at + 16
    }

    /// `__ryvex_sysv_call(function, image)` (`ryvex_codegen::sysv`): the
    /// call of System V on x86-64 through an image of its registers, which
    /// the frontend makes for a vector of 16 bytes among the arguments. The
    /// parameters of the function take the registers of the image in the
    /// order of the convention (a pair of `quads` a whole register of SSE),
    /// the words of the stack past them are the arguments that
    /// [`Inst::StackArgs`] reads, and the results are written back where
    /// the registers of the results are in the image.
    fn sysv_call(&mut self, function: u64, image: u64) -> Run<u64> {
        const INT: u64 = 0;
        const STACK_BYTES: u64 = 48;
        const XMM: u64 = 64;
        const STACK: u64 = XMM + 8 * 16;
        let Some(&idx) = self.funcs_by_addr.get(&function) else {
            return fail(format!("__ryvex_sysv_call: call to {function:#x}, not a function"));
        };
        let f = &self.module.functions[idx];
        let (params, quads, quad_ret) = (f.params.clone(), f.quads.clone(), f.quad_ret);
        let rets: Vec<Type> = f.ret.into_iter().chain(f.extra_rets.iter().copied()).collect();
        let bytes = self.read(image + STACK_BYTES, Type::I64)?;
        let (mut ni, mut nf, mut stack) = (0u64, 0u64, 0u64);
        let mut args = Vec::with_capacity(params.len());
        let mut k = 0;
        while k < params.len() {
            if quads.contains(&(k as u32)) && k + 1 < params.len() {
                let place = if nf < 8 {
                    nf += 1;
                    XMM + 16 * (nf - 1)
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                    STACK + stack - 16
                };
                args.push([u128::from(self.read(image + place, Type::F64)?), 0]);
                args.push([u128::from(self.read(image + place + 8, Type::F64)?), 0]);
                k += 2;
                continue;
            }
            let ty = params[k];
            if ty.is_wide() {
                return fail("__ryvex_sysv_call: a vector of 32 bytes among the arguments");
            }
            if ty.lane().is_some() {
                // A vector of the IR takes a whole register of SSE.
                let place = if nf < 8 {
                    nf += 1;
                    XMM + 16 * (nf - 1)
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                    STACK + stack - 16
                };
                args.push(self.read_wide(image + place, ty)?);
                k += 1;
                continue;
            }
            let place = if ty.is_float() && nf < 8 {
                nf += 1;
                XMM + 16 * (nf - 1)
            } else if !ty.is_float() && ni < 6 {
                ni += 1;
                INT + 8 * (ni - 1)
            } else {
                stack += 8;
                STACK + stack - 8
            };
            args.push([u128::from(self.read(image + place, Type::I64)? & self.layout.mask(ty)), 0]);
            k += 1;
        }
        // The words of the stack the parameters left are the arguments past
        // them.
        let mut more = vec![];
        while stack < bytes {
            args.push([u128::from(self.read(image + STACK + stack, Type::I64)?), 0]);
            more.push(Type::I64);
            stack += 8;
        }
        let (r, extras) = self.call(idx, &args, &more)?;
        let (mut ni, mut nf) = (0u64, 0u64);
        for (i, (&ty, x)) in rets.iter().zip(r.into_iter().chain(extras)).enumerate() {
            let place = if quad_ret {
                XMM + 8 * i as u64
            } else if ty.is_float() || ty.lane().is_some() {
                nf += 1;
                XMM + 16 * (nf - 1)
            } else {
                ni += 1;
                INT + 8 * (ni - 1)
            };
            if ty.is_wide() {
                return fail("__ryvex_sysv_call: a vector of 32 bytes among the results");
            }
            if ty.lane().is_some() {
                self.write_wide(image + place, ty, x)?;
            } else {
                self.write(image + place, Type::I64, x[0] as u64)?;
            }
        }
        Ok(0)
    }

    /// The functions of the C library the interpreter provides.
    fn builtin(&mut self, name: &str, a: &[u64]) -> Run<u64> {
        let arg = |i: usize| a.get(i).copied().unwrap_or(0);
        Ok(match name {
            "memcpy" | "memmove" => {
                let src = self.bytes(arg(1), arg(2))?.to_vec();
                if !src.is_empty() {
                    let r = self.mem_range(arg(0), arg(2))?;
                    self.mem[r].copy_from_slice(&src);
                }
                arg(0)
            }
            "memset" => {
                if arg(2) > 0 {
                    let r = self.mem_range(arg(0), arg(2))?;
                    self.mem[r].fill(arg(1) as u8);
                }
                arg(0)
            }
            "memcmp" | "bcmp" => {
                let x = self.bytes(arg(0), arg(2))?;
                let y = self.bytes(arg(1), arg(2))?;
                match x.iter().zip(y).find(|(p, q)| p != q) {
                    Some((p, q)) => (*p as i32 - *q as i32) as u32 as u64,
                    None => 0,
                }
            }
            "malloc" => self.malloc(arg(0)),
            "calloc" => self.malloc(arg(0).wrapping_mul(arg(1))),
            "realloc" => {
                let new = self.malloc(arg(1));
                if arg(0) != 0 {
                    let old = self.read(arg(0) - 16, Type::I64)?;
                    let data = self.bytes(arg(0), old.min(arg(1)))?.to_vec();
                    let n = data.len();
                    self.mem[new as usize..new as usize + n].copy_from_slice(&data);
                }
                new
            }
            "free" => 0,
            "mprotect" => self.mprotect(arg(0), arg(1), arg(2) as u32),
            "write" => self.sys_write(arg(0), arg(1), arg(2))?,
            "putchar" => {
                self.out.stdout.push(arg(0) as u8);
                arg(0)
            }
            "exit" | "_exit" => return Err(Stop::Exit(Type::I32.sext(arg(0)))),
            "abort" => return fail("abort"),
            "__ryvex_sysv_call" => self.sysv_call(arg(0), arg(1))?,
            _ => return fail(format!("call to @{name}, which is not defined")),
        })
    }
}

/// A conversion, on canonical bits.
pub fn cast(op: CastOp, from: Type, to: Type, x: u64) -> u64 {
    let float =
        |ty: Type, bits: u64| if ty == Type::F32 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) };
    let r = match op {
        CastOp::Zext | CastOp::Bitcast => x,
        CastOp::Sext => from.sext(x) as u64,
        CastOp::Trunc => x,
        // Saturating, as Rust's `as`: NaN gives 0.
        CastOp::FToSI => {
            let v = float(from, x);
            let r = match to {
                Type::I8 => v as i8 as i64,
                Type::I16 => v as i16 as i64,
                Type::I32 => v as i32 as i64,
                _ => v as i64,
            };
            r as u64
        }
        CastOp::FToUI => {
            let v = float(from, x);
            match to {
                Type::I8 => v as u8 as u64,
                Type::I16 => v as u16 as u64,
                Type::I32 => v as u32 as u64,
                _ => v as u64,
            }
        }
        CastOp::SIToF => {
            let v = from.sext(x);
            if to == Type::F32 { (v as f32).to_bits() as u64 } else { (v as f64).to_bits() }
        }
        CastOp::UIToF => {
            if to == Type::F32 {
                (x as f32).to_bits() as u64
            } else {
                (x as f64).to_bits()
            }
        }
        CastOp::FExt => (f32::from_bits(x as u32) as f64).to_bits(),
        CastOp::FTrunc => (f64::from_bits(x) as f32).to_bits() as u64,
    };
    r & to.mask()
}

/// The arguments of a call through an address as the function takes them,
/// and the types of those past its parameters. One with variable arguments
/// ([`Inst::StackArgs`]) has a parameter for each register an argument may
/// come in, whole vector registers among them ([`Function::quads`]), where a
/// call may give them all, or only what it has: then each value is in the next register of its
/// class, the others on the stack, and what was not given is 0.
fn by_registers(f: &Function, types: &[Type], args: Vec<Bits>) -> (Vec<Bits>, Vec<Type>) {
    let n = f.params.len();
    let variable = || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::StackArgs(_)));
    if types.get(..n).is_some_and(|t| t == f.params) || !variable() {
        let more = types.get(n..).unwrap_or_default().to_vec();
        return (args, more);
    }
    let mut own = vec![[0, 0]; n];
    let (mut past, mut more) = (vec![], vec![]);
    let (mut integer, mut float) = (0, 0);
    for (&ty, x) in types.iter().zip(args) {
        let next = if ty.is_float() { &mut float } else { &mut integer };
        while f.params.get(*next).is_some_and(|p| p.is_float() != ty.is_float()) {
            *next += 1;
        }
        if *next < n {
            own[*next] = x;
            *next += if f.quads.contains(&(*next as u32)) { 2 } else { 1 };
        } else {
            past.push(x);
            more.push(ty);
        }
    }
    own.extend(past);
    (own, more)
}
