//! Follows a run of the reference interpreter from its trace.
//!
//! The interpreter calls its trace after every instruction that gives a value,
//! and tells only the function, the block, the value and the depth of calls.
//! The engine keeps beside it a copy of what the interpreter does not show:
//! the frames and where each one is, the values of the phis, the instructions
//! without a value (stores, void calls) and the terminators that ran between
//! two traced instructions, and a copy of the memory, kept by replaying every
//! store and every function of the C library the interpreter provides.
//!
//! Between two traced instructions, the engine walks the code of the frame:
//! the values it needs to choose a branch are known, since every value is
//! either traced or a phi computed here. A walk that cannot go on (a value it
//! does not know, an instruction with a value that ran without being traced)
//! means the copy no longer follows the run: the engine then only records
//! what the trace says.
//!
//! The layout of the memory mirrors `ryvex_ir::interp`; every `load` checks
//! the copy against the value the interpreter read.

use ryvex_ir::{Block, Function, Inst, Module, SysOp, Term, Value};
use std::collections::HashMap;
use std::sync::Arc;

// The layout of the memory of `ryvex_ir::interp`.
pub const DATA_BASE: u64 = 0x1000;
pub const FUNC_BASE: u64 = 0x7f00_0000_0000;
pub const STACK_SIZE: u64 = 8 << 20;
const PAGE: u64 = 4096;

/// A module and the index of its functions by name.
pub struct Prog {
    pub module: Module,
    pub names: HashMap<String, usize>,
}

impl Prog {
    pub fn new(module: &Module) -> Prog {
        let names = module.functions.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
        Prog { module: module.clone(), names }
    }

    pub fn func(&self, i: usize) -> &Function {
        &self.module.functions[i]
    }
}

/// A call of a function, as far as the engine knows it.
#[derive(Clone, Debug)]
pub struct Frame {
    pub func: usize,
    pub block: Block,
    /// The instructions of the block before this index have run.
    pub pos: usize,
    /// The block the frame came from into `block`.
    pub from: Option<Block>,
    /// The values known, by number.
    pub vals: Vec<Option<u64>>,
    /// The instruction at `pos` is a call that has not returned.
    pub in_call: bool,
    /// The last instruction with a value that ran in the frame.
    pub last: Option<Value>,
    /// No instruction with a value has run in `block` since the frame entered it.
    pub entered: bool,
    /// Instructions with a value that ran in the frame.
    pub events: u64,
}

impl Frame {
    fn new(prog: &Prog, func: usize) -> Frame {
        let f = prog.func(func);
        Frame {
            func,
            block: f.entry(),
            pos: 0,
            from: None,
            vals: vec![None; f.insts.len()],
            in_call: false,
            last: None,
            entered: true,
            events: 0,
        }
    }

    pub fn get(&self, v: Value) -> Option<u64> {
        self.vals.get(v.index()).copied().flatten()
    }
}

/// A copy of the memory of the interpreter, by pages; unknown bytes are 0, as
/// the interpreter's memory starts.
#[derive(Clone, Default)]
pub struct Memory {
    pages: HashMap<u64, Box<[u8; PAGE as usize]>>,
    /// The address of every data object and function.
    pub symbols: HashMap<String, u64>,
    /// The end of the memory: addresses from [`DATA_BASE`] to here are valid.
    pub end: u64,
}

impl Memory {
    fn new(m: &Module) -> Memory {
        let mut mem = Memory::default();
        let mut at = DATA_BASE;
        for d in &m.data {
            at = at.next_multiple_of(d.align.max(1) as u64);
            mem.symbols.insert(d.name.clone(), at);
            mem.write(at, &d.bytes);
            at += d.size() + 1;
        }
        for (i, f) in m.functions.iter().enumerate() {
            mem.symbols.insert(f.name.clone(), FUNC_BASE + 16 * i as u64);
        }
        for d in &m.data {
            let base = mem.symbols[&d.name];
            for r in &d.relocs {
                let target = mem.symbols.get(&r.symbol).copied().unwrap_or(0);
                let place = base + r.offset as u64;
                let value = target.wrapping_add(r.addend as u64);
                match r.form {
                    ryvex_ir::RelocForm::Abs64 => mem.write(place, &value.to_le_bytes()),
                    ryvex_ir::RelocForm::Rel32 | ryvex_ir::RelocForm::GotRel32 => {
                        mem.write(place, &(value.wrapping_sub(place) as u32).to_le_bytes())
                    }
                    ryvex_ir::RelocForm::Abs32 | ryvex_ir::RelocForm::ImageRel32 => {
                        mem.write(place, &(value as u32).to_le_bytes())
                    }
                    ryvex_ir::RelocForm::Prel31 => {
                        mem.write(place, &((value.wrapping_sub(place) as u32) & 0x7fff_ffff).to_le_bytes())
                    }
                    ryvex_ir::RelocForm::Needs => {}
                }
            }
        }
        let stack_base = at.next_multiple_of(PAGE) + PAGE;
        mem.end = stack_base + STACK_SIZE;
        mem
    }

    pub fn valid(&self, addr: u64, len: u64) -> bool {
        addr >= DATA_BASE && addr.checked_add(len).is_some_and(|e| e <= self.end)
    }

    pub fn read(&self, addr: u64, len: u64) -> Vec<u8> {
        (0..len)
            .map(|i| {
                let a = addr.wrapping_add(i);
                self.pages.get(&(a / PAGE)).map_or(0, |p| p[(a % PAGE) as usize])
            })
            .collect()
    }

    fn write(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let a = addr.wrapping_add(i as u64);
            let page = self.pages.entry(a / PAGE).or_insert_with(|| Box::new([0; PAGE as usize]));
            page[(a % PAGE) as usize] = b;
        }
    }

    fn fill(&mut self, addr: u64, len: u64, byte: u8) {
        for i in 0..len {
            self.write(addr.wrapping_add(i), &[byte]);
        }
    }

    fn read_u64(&self, addr: u64, len: u64) -> u64 {
        let mut buf = [0u8; 8];
        buf[..len as usize].copy_from_slice(&self.read(addr, len));
        u64::from_le_bytes(buf)
    }

    /// A block `malloc` gave at `p`: its size is kept 16 bytes before it.
    fn malloc(&mut self, p: u64, size: u64) {
        self.write(p.wrapping_sub(16), &size.to_le_bytes());
        self.end = self.end.max(p.wrapping_add(size));
    }
}

/// Where the program stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Break {
    /// The first instruction with a value of each call of a function.
    Func(usize),
    /// The first instruction with a value each time a block is entered.
    Block(usize, Block),
    /// After an instruction with a value.
    Value(usize, Value),
}

/// How to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Continue,
    /// Stops at the next instruction with a value.
    Step,
    /// Stops at the next instruction with a value at this depth or above.
    Next(usize),
    /// Stops once the frame at this depth has returned.
    Finish(usize),
    /// Stops when the frame at this depth enters the block, or returns.
    Until(usize, Block),
}

/// What the controller sends to go on.
#[derive(Clone, Debug)]
pub struct Resume {
    pub mode: Mode,
    /// How many times the mode stops before the program is stopped.
    pub count: u64,
    pub breaks: Vec<(u32, Break)>,
    /// (number, function, value)
    pub watches: Vec<(u32, usize, Value)>,
}

/// Why the program stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Breakpoint(u32),
    /// (watchpoint, function, value, old value, new value)
    Watch(Vec<(u32, usize, Value, Option<u64>, u64)>),
    Step,
    /// The function returned, with this value.
    Finish(usize, Option<u64>),
    Until,
}

/// What the controller sees of a stopped program.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub reason: Reason,
    /// The frames, the outermost first.
    pub frames: Vec<Frame>,
    /// The output of the program since the last stop.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Why the frames may be wrong, if they may.
    pub lost: Option<String>,
    /// Why the copy of the memory may be wrong, if it may.
    pub memory_lost: Option<String>,
    /// Instructions with a value that ran.
    pub steps: u64,
}

/// The state shared by the walks of every frame.
struct State {
    mem: Memory,
    memory_lost: Option<String>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    watches: Vec<(u32, usize, Value)>,
    hits: Vec<(u32, usize, Value, Option<u64>, u64)>,
}

impl State {
    fn lose_memory(&mut self, why: String) {
        if self.memory_lost.is_none() {
            self.memory_lost = Some(why);
        }
    }

    fn output(&mut self, fd: u64, bytes: &[u8]) {
        // Output read from a copy of the memory that may be wrong is not shown
        // before the end, where the interpreter gives it.
        if self.memory_lost.is_some() {
            return;
        }
        match fd as u32 {
            1 => self.stdout.extend_from_slice(bytes),
            2 => self.stderr.extend_from_slice(bytes),
            _ => {}
        }
    }
}

enum Target {
    /// Up to this instruction, which gave this value.
    Value(Value, u64),
    /// Up to the next call of a function of the module.
    Call,
    /// Up to the return.
    Return,
}

enum End {
    Reached,
    Call(usize),
    Returned(Option<u64>),
}

pub struct Engine {
    pub prog: Arc<Prog>,
    entry: usize,
    pub frames: Vec<Frame>,
    st: State,
    pub lost: Option<String>,
    /// The frames that returned while the last instruction was taken in:
    /// (depth, function, value).
    pub returned: Vec<(usize, usize, Option<u64>)>,
    pub steps: u64,
    resume: Resume,
}

const MAX_WALK: u64 = 1 << 32;

impl Engine {
    pub fn new(prog: Arc<Prog>, entry: usize, resume: Resume) -> Engine {
        let mem = Memory::new(&prog.module);
        let st = State {
            mem,
            memory_lost: None,
            stdout: vec![],
            stderr: vec![],
            watches: resume.watches.clone(),
            hits: vec![],
        };
        Engine { prog, entry, frames: vec![], st, lost: None, returned: vec![], steps: 0, resume }
    }

    pub fn memory(&self) -> &Memory {
        &self.st.mem
    }

    pub fn memory_lost(&self) -> Option<&str> {
        self.st.memory_lost.as_deref()
    }

    pub fn set_resume(&mut self, r: Resume) {
        self.st.watches = r.watches.clone();
        self.resume = r;
    }

    fn func_index(&self, f: &Function) -> usize {
        let base = self.prog.module.functions.as_ptr() as usize;
        let at = f as *const Function as usize;
        let i = at.wrapping_sub(base) / size_of::<Function>().max(1);
        if self.prog.module.functions.get(i).is_some_and(|g| std::ptr::eq(f, g)) {
            return i;
        }
        self.prog.names.get(&f.name).copied().unwrap_or(0)
    }

    /// Takes in an instruction the interpreter traced.
    pub fn event(&mut self, f: &Function, block: Block, v: Value, bits: u64, depth: usize) {
        let fi = self.func_index(f);
        self.steps += 1;
        self.returned.clear();
        if self.lost.is_none()
            && let Err(e) = self.follow(fi, block, v, bits, depth)
        {
            self.lost = Some(e);
        }
        if self.lost.is_some() {
            self.record(fi, block, v, bits, depth);
        }
        if let Some(top) = self.frames.last_mut() {
            top.events += 1;
        }
    }

    /// Records the trace alone, once the frames no longer follow the run.
    fn record(&mut self, fi: usize, block: Block, v: Value, bits: u64, depth: usize) {
        self.frames.truncate(depth);
        while self.frames.len() < depth {
            self.frames.push(Frame::new(&self.prog, fi));
        }
        let top = self.frames.last_mut().expect("depth is at least 1");
        if top.func != fi {
            *top = Frame::new(&self.prog, fi);
        }
        if top.block != block {
            top.entered = true;
            top.from = Some(top.block);
            top.block = block;
        }
        let f = self.prog.func(fi);
        top.pos = f.block(block).insts.iter().position(|&w| w == v).map_or(0, |p| p + 1);
        top.in_call = false;
        top.last = Some(v);
        set(&mut self.st, top, v, bits);
    }

    fn follow(&mut self, fi: usize, block: Block, v: Value, bits: u64, depth: usize) -> Result<(), String> {
        let mut guard = 0u64;
        loop {
            guard += 1;
            if guard > 1_000_000 {
                return Err("the frames could not be followed".into());
            }
            let n = self.frames.len();
            if n == 0 {
                let entry = Frame::new(&self.prog, self.entry);
                self.frames.push(entry);
                continue;
            }
            if n > depth {
                // The deeper frames returned: their last instructions ran.
                match self.walk(Target::Return)? {
                    End::Returned(r) => self.pop(r)?,
                    _ => return Err("a frame that returned was not followed to its return".into()),
                }
                continue;
            }
            if n == depth {
                let target = if self.frames[n - 1].func == fi { Target::Value(v, bits) } else { Target::Return };
                match self.walk(target)? {
                    End::Reached => {
                        let top = self.frames.last().expect("a frame");
                        if top.block != block {
                            return Err(format!("{v} was found in {}, the interpreter ran it in {block}", top.block));
                        }
                        return Ok(());
                    }
                    End::Returned(r) => self.pop(r)?,
                    End::Call(_) => return Err("an unexpected call".into()),
                }
                continue;
            }
            match self.walk(Target::Call)? {
                End::Call(callee) => {
                    let frame = Frame::new(&self.prog, callee);
                    self.frames.push(frame);
                }
                End::Returned(r) => self.pop(r)?,
                End::Reached => return Err("an unexpected stop".into()),
            }
        }
    }

    fn pop(&mut self, r: Option<u64>) -> Result<(), String> {
        if self.frames.len() <= 1 {
            return Err("the first function returned before the end".into());
        }
        let depth = self.frames.len();
        let f = self.frames.pop().expect("a frame");
        self.returned.push((depth, f.func, r));
        Ok(())
    }

    fn walk(&mut self, target: Target) -> Result<End, String> {
        let prog = self.prog.clone();
        let frame = self.frames.last_mut().expect("a frame");
        walk(&prog, frame, &mut self.st, target)
    }

    /// Whether the program stops after the instruction just taken in.
    pub fn should_stop(&mut self) -> Option<Reason> {
        let depth = self.frames.len();
        let top = self.frames.last_mut()?;
        let entered = std::mem::replace(&mut top.entered, false);
        let top = self.frames.last()?;
        if !self.st.hits.is_empty() {
            return Some(Reason::Watch(std::mem::take(&mut self.st.hits)));
        }
        for (id, b) in &self.resume.breaks {
            let hit = match *b {
                Break::Func(f) => top.func == f && top.events == 1,
                Break::Block(f, b) => top.func == f && top.block == b && entered,
                Break::Value(f, v) => top.func == f && top.last == Some(v),
            };
            if hit {
                return Some(Reason::Breakpoint(*id));
            }
        }
        let (stop, reason) = match self.resume.mode {
            Mode::Continue => (false, Reason::Step),
            Mode::Step => (true, Reason::Step),
            Mode::Next(d) => (depth <= d, Reason::Step),
            Mode::Finish(d) => {
                let done = self.returned.iter().find(|r| r.0 == d);
                (done.is_some() || depth < d, done.map_or(Reason::Step, |&(_, f, r)| Reason::Finish(f, r)))
            }
            Mode::Until(d, b) => {
                let returned = self.returned.iter().any(|r| r.0 == d);
                (returned || depth < d || (depth == d && top.block == b && entered), Reason::Until)
            }
        };
        if !stop {
            return None;
        }
        if self.resume.count > 1 {
            self.resume.count -= 1;
            if let Mode::Next(_) = self.resume.mode {
                self.resume.mode = Mode::Next(depth);
            }
            return None;
        }
        Some(reason)
    }

    /// What the controller sees; the output is given once.
    pub fn snapshot(&mut self, reason: Reason) -> Snapshot {
        Snapshot {
            reason,
            frames: self.frames.clone(),
            stdout: std::mem::take(&mut self.st.stdout),
            stderr: std::mem::take(&mut self.st.stderr),
            lost: self.lost.clone(),
            memory_lost: self.st.memory_lost.clone(),
            steps: self.steps,
        }
    }
}

/// Sets a value, and notes the watchpoints it changes.
fn set(st: &mut State, frame: &mut Frame, v: Value, bits: u64) {
    let old = frame.get(v);
    if old != Some(bits) {
        for &(id, f, w) in &st.watches {
            if f == frame.func && w == v {
                st.hits.push((id, f, v, old, bits));
            }
        }
    }
    if let Some(slot) = frame.vals.get_mut(v.index()) {
        *slot = Some(bits);
    }
}

/// The function of the module a call instruction calls, if it calls one.
fn callee(prog: &Prog, frame: &Frame, inst: &Inst) -> Result<Option<usize>, String> {
    match inst {
        Inst::Call(name, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(name), ..) => Ok(prog.names.get(name).copied()),
        Inst::CallInd(p, ..) | Inst::CallAs(_, ryvex_ir::Callee::Value(p), ..) => {
            let Some(p) = frame.get(*p) else { return Err("an indirect call through an unknown address".into()) };
            let i = p.wrapping_sub(FUNC_BASE) / 16;
            if p >= FUNC_BASE && p % 16 == 0 && (i as usize) < prog.module.functions.len() {
                Ok(Some(i as usize))
            } else {
                Err(format!("an indirect call to {p:#x}"))
            }
        }
        _ => Ok(None),
    }
}

fn walk(prog: &Prog, frame: &mut Frame, st: &mut State, target: Target) -> Result<End, String> {
    let f = prog.func(frame.func);
    let mut budget = MAX_WALK;
    loop {
        let data = f.block(frame.block);
        if frame.pos < data.insts.len() {
            let w = data.insts[frame.pos];
            if let Target::Value(t, bits) = target
                && t == w
            {
                frame.in_call = false;
                set(st, frame, w, bits);
                effect(prog, frame, st, w, Some(bits));
                frame.pos += 1;
                frame.last = Some(w);
                return Ok(End::Reached);
            }
            if frame.in_call {
                // The call returned without a trace: it gives no value.
                frame.in_call = false;
                if f.ty(w).is_some() {
                    return Err(format!("@{}: the result of {w} was not traced", f.name));
                }
                frame.pos += 1;
                continue;
            }
            let inst = f.inst(w);
            if let Some(c) = callee(prog, frame, inst)? {
                if let Target::Call = target {
                    frame.in_call = true;
                    return Ok(End::Call(c));
                }
                // A call that ran no instruction with a value.
                if f.ty(w).is_some() {
                    return Err(format!("@{}: {w} ran without a trace", f.name));
                }
                frame.pos += 1;
                continue;
            }
            if f.ty(w).is_some() {
                return Err(format!("@{}: {w} ran without a trace", f.name));
            }
            effect(prog, frame, st, w, None);
            frame.pos += 1;
            continue;
        }
        let known = |x: Value| frame.get(x).ok_or_else(|| format!("@{}: {x} is not known", f.name));
        let next = match &data.term {
            Term::Ret(v) => return Ok(End::Returned(v.and_then(|v| frame.get(v)))),
            Term::Jump(b) => *b,
            Term::Br(c, t, e) => {
                if known(*c)? != 0 {
                    *t
                } else {
                    *e
                }
            }
            Term::Switch(x, cases, default) => {
                let x = known(*x)?;
                cases.iter().find(|c| c.0 == x).map_or(*default, |c| c.1)
            }
            Term::Trap | Term::Unreachable => return Err(format!("@{}: trap in {}", f.name, frame.block)),
            // As the interpreter: a call that returns goes on, nothing unwinds.
            Term::Invoke(next, _) => *next,
            Term::Resume(_) => return Err(format!("@{}: resume in {}: unwinding is not traced", f.name, frame.block)),
        };
        enter(f, frame, st, next);
        budget -= 1;
        if budget == 0 {
            return Err("a walk did not end".into());
        }
    }
}

/// Enters a block: its phis take the values of the edge.
fn enter(f: &Function, frame: &mut Frame, st: &mut State, to: Block) {
    let from = frame.block;
    let mut phis = vec![];
    for &v in &f.block(to).insts {
        let Inst::Phi(incoming) = f.inst(v) else { break };
        let x = incoming.iter().find(|(b, _)| *b == from).and_then(|&(_, x)| frame.get(x));
        phis.push((v, x));
    }
    let n = phis.len();
    for (v, x) in phis {
        match x {
            Some(x) => set(st, frame, v, x),
            None => frame.vals[v.index()] = None,
        }
    }
    frame.from = Some(from);
    frame.block = to;
    frame.pos = n;
    frame.entered = true;
}

/// Replays what an instruction does to the memory and the output.
fn effect(prog: &Prog, frame: &Frame, st: &mut State, v: Value, result: Option<u64>) {
    let f = prog.func(frame.func);
    let args = |list: &[Value]| -> Option<Vec<u64>> { list.iter().map(|&x| frame.get(x)).collect() };
    match f.inst(v) {
        Inst::Store(x, a, o) => match (frame.get(*x), frame.get(*a)) {
            (Some(x_bits), Some(addr)) => {
                let n = f.value_type(*x).bytes() as usize;
                st.mem.write(addr.wrapping_add(*o as i64 as u64), &x_bits.to_le_bytes()[..n]);
            }
            _ => st.lose_memory(format!("@{}: {v} stores an unknown value", f.name)),
        },
        Inst::Load(a, o) => {
            let (Some(addr), Some(r)) = (frame.get(*a), result) else { return };
            let addr = addr.wrapping_add(*o as i64 as u64);
            let n = f.value_type(v).bytes() as u64;
            if st.mem.read_u64(addr, n) != r {
                st.lose_memory(format!("@{}: {v} read at {addr:#x} what the copy does not hold", f.name));
                st.mem.write(addr, &r.to_le_bytes()[..n as usize]);
            }
        }
        Inst::Slot { size, .. } => {
            if let Some(at) = result {
                st.mem.fill(at, *size as u64, 0);
            }
        }
        Inst::Addr(s) => {
            if let Some(r) = result
                && st.mem.symbols.get(s).is_some_and(|&a| a != r)
            {
                st.lose_memory(format!("@{s} is at {r:#x}, not where the copy has it"));
            }
        }
        Inst::Sys(SysOp::Write, a) => match args(a) {
            Some(a) => {
                let bytes = st.mem.read(a[1], a[2]);
                st.output(a[0], &bytes);
            }
            None => st.lose_memory(format!("@{}: {v} writes from unknown values", f.name)),
        },
        Inst::Call(name, a, _) if !prog.names.contains_key(name) => match args(a) {
            Some(a) => builtin(st, name, &a, result),
            None => st.lose_memory(format!("@{}: {v} calls @{name} with unknown values", f.name)),
        },
        _ => {}
    }
}

/// The functions of the C library the interpreter provides, on the copy.
fn builtin(st: &mut State, name: &str, a: &[u64], result: Option<u64>) {
    let arg = |i: usize| a.get(i).copied().unwrap_or(0);
    match name {
        "memcpy" | "memmove" => {
            let bytes = st.mem.read(arg(1), arg(2));
            st.mem.write(arg(0), &bytes);
        }
        "memset" => st.mem.fill(arg(0), arg(2), arg(1) as u8),
        "malloc" | "calloc" | "realloc" => {
            let Some(p) = result else {
                st.lose_memory(format!("the block @{name} gave is not known"));
                return;
            };
            let size = match name {
                "malloc" => arg(0),
                "calloc" => arg(0).wrapping_mul(arg(1)),
                _ => arg(1),
            };
            if name == "realloc" && arg(0) != 0 {
                let old = st.mem.read_u64(arg(0).wrapping_sub(16), 8);
                let bytes = st.mem.read(arg(0), old.min(size));
                st.mem.malloc(p, size);
                st.mem.write(p, &bytes);
            } else {
                st.mem.malloc(p, size);
            }
        }
        "write" => {
            let bytes = st.mem.read(arg(1), arg(2));
            st.output(arg(0), &bytes);
        }
        "putchar" => st.output(1, &[arg(0) as u8]),
        _ => {}
    }
}
