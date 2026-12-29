//! Shared test tools: a small deterministic random generator, a generator of
//! valid random programs, and the comparison of runs.

#![allow(dead_code)]

use ryvex_ir::*;

/// xorshift64*: small, fast, deterministic.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// True `percent` times out of a hundred.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// The fuel given to the interpreter.
pub const FUEL: u64 = 2_000_000;

/// Runs `main` of a module.
pub fn run(m: &Module) -> Result<interp::Outcome> {
    interp::run(m, "main", &[], FUEL)
}

/// Checks that two runs did the same (the steps aside).
pub fn assert_same(before: &interp::Outcome, after: &Result<interp::Outcome>, what: &str, m: &Module) {
    let after = match after {
        Ok(o) => o,
        Err(e) => panic!("{what}: the optimized program fails: {e}\n{m}"),
    };
    assert_eq!(
        (before.code, &before.stdout, &before.stderr),
        (after.code, &after.stdout, &after.stderr),
        "{what}: the optimized program behaves differently\n{m}"
    );
}

/// A copy of a module whose symbols all start with `prefix`.
pub fn rename(m: &Module, prefix: &str) -> Module {
    let mut m = m.clone();
    let defined: Vec<String> =
        m.functions.iter().map(|f| f.name.clone()).chain(m.data.iter().map(|d| d.name.clone())).collect();
    let new = |s: &mut String| {
        if defined.contains(s) {
            *s = format!("{prefix}{s}");
        }
    };
    for f in &mut m.functions {
        new(&mut f.name);
        for d in &mut f.insts {
            if let Inst::Call(s, ..) | Inst::Addr(s) = &mut d.inst {
                new(s);
            }
        }
    }
    for d in &mut m.data {
        new(&mut d.name);
        for r in &mut d.relocs {
            new(&mut r.symbol);
        }
    }
    m
}

/// One module running several programs in turn: its `main` calls the `main`
/// of each, and writes the 8 bytes of what each returned to stdout.
pub fn combine(programs: &[&Module]) -> Module {
    let mut all = Module::default();
    let mut main = Function::new("main", vec![], Some(Type::I64));
    let mut b = Builder::new(&mut main);
    let buf = b.slot(8, 8);
    let fd = b.iconst(Type::I32, 1);
    let len = b.iconst(Type::I64, 8);
    for (i, p) in programs.iter().enumerate() {
        let prefix = format!("p{i}_");
        let r = b.call(format!("{prefix}main"), vec![], Some(Type::I64));
        b.store(r, buf, 0);
        b.sys(SysOp::Write, vec![fd, buf, len]);
        let renamed = rename(p, &prefix);
        all.functions.extend(renamed.functions);
        all.data.extend(renamed.data);
    }
    let zero = b.iconst(Type::I64, 0);
    b.ret(Some(zero));
    all.functions.push(main);
    all
}

/// Checks that optimized programs behave as their originals, with one run of
/// the interpreter for all (making an interpreter costs much more than
/// running these small programs). On a difference, the programs are run one
/// by one to find the culprit.
pub fn assert_all_same(originals: &[(u64, Module)], optimized: &[Module], what: &str) {
    let before = run(&combine(&originals.iter().map(|p| &p.1).collect::<Vec<_>>()));
    let after = run(&combine(&optimized.iter().collect::<Vec<_>>()));
    if let (Ok(b), Ok(a)) = (&before, &after)
        && (b.code, &b.stdout, &b.stderr) == (a.code, &a.stdout, &a.stderr)
    {
        return;
    }
    for ((seed, m), o) in originals.iter().zip(optimized) {
        let before = run(m).unwrap_or_else(|e| panic!("seed {seed}: the original fails: {e}"));
        assert_same(&before, &run(o), &format!("seed {seed}: {what}"), o);
    }
    panic!("{what}: the programs differ together but not alone: {before:?} {after:?}");
}

/// A function the generated code can call.
#[derive(Clone)]
struct Callee {
    name: String,
    params: Vec<Type>,
    /// Further results, beyond the first `i64`.
    extra: Vec<Type>,
}

/// The state of the generation of one function.
struct Gen<'r, 'f> {
    rng: &'r mut Rng,
    b: Builder<'f>,
    /// The values usable at the current point, with their types.
    vals: Vec<(Value, Type)>,
    /// Slots read and written whole, with one type: candidates for mem2reg.
    slots: Vec<(Value, Type)>,
    /// A 16-byte slot accessed at several offsets, and whose address is
    /// given to `sys write`.
    buf: Value,
    callees: Vec<Callee>,
    /// Statements left to generate.
    budget: u32,
    /// Nesting of loops.
    loops: u32,
    /// Calls left to place inside loops (to bound the run time).
    loop_calls: u32,
}

const INT_TYPES: [Type; 2] = [Type::I64, Type::I32];

impl Gen<'_, '_> {
    fn value(&mut self, ty: Type) -> Value {
        let candidates: Vec<Value> = self.vals.iter().filter(|v| v.1 == ty).map(|v| v.0).collect();
        if candidates.is_empty() || self.rng.chance(10) {
            let c = self.constant(ty);
            self.vals.push((c, ty));
            return c;
        }
        // Recent values more often.
        let n = candidates.len() as u64;
        let i = if self.rng.chance(50) { n - 1 - self.rng.below(n.min(4)) } else { self.rng.below(n) };
        candidates[i as usize]
    }

    fn constant(&mut self, ty: Type) -> Value {
        let x: i64 = match self.rng.below(8) {
            0 => 0,
            1 => 1,
            2 => -1,
            3 => 1 << self.rng.below(ty.bits() as u64),
            4 => i64::MIN >> (64 - ty.bits()),
            _ => self.rng.below(200) as i64 - 100,
        };
        self.b.iconst(ty, x)
    }

    fn int_type(&mut self) -> Type {
        self.rng.pick(&INT_TYPES)
    }

    fn push(&mut self, v: Value) {
        let ty = self.b.ty(v);
        self.vals.push((v, ty));
    }

    /// A divisor that cannot be zero nor -1: `(d & 127) | 1`.
    fn safe_divisor(&mut self, ty: Type) -> Value {
        let d = self.value(ty);
        let m = self.b.iconst(ty, 127);
        let one = self.b.iconst(ty, 1);
        let d = self.b.bin(BinOp::And, d, m);
        self.b.bin(BinOp::Or, d, one)
    }

    fn arith(&mut self) {
        use BinOp::*;
        let ty = self.int_type();
        let op = self.rng.pick(&[Add, Sub, Mul, And, Or, Xor, Shl, LShr, AShr, SDiv, UDiv, SRem, URem, Add, Mul]);
        let op = if ty == Type::I64 && self.rng.below(8) == 0 { self.rng.pick(&[UMulH, SMulH]) } else { op };
        let a = self.value(ty);
        let b = if matches!(op, SDiv | UDiv | SRem | URem) {
            if self.rng.chance(30) {
                // A constant divisor, as optimizers like them.
                let c = self.rng.pick(&[1i64, 2, 3, 4, 7, 8, 16, 100]);
                self.b.iconst(ty, c)
            } else {
                self.safe_divisor(ty)
            }
        } else if self.rng.chance(30) {
            self.constant(ty)
        } else {
            self.value(ty)
        };
        let v = self.b.bin(op, a, b);
        self.push(v);
    }

    fn compare(&mut self) -> Value {
        let ty = self.int_type();
        let c = self.rng.pick(ICond::ALL);
        let a = self.value(ty);
        let b = if self.rng.chance(30) { self.constant(ty) } else { self.value(ty) };
        self.b.icmp(c, a, b)
    }

    fn stmt(&mut self) {
        self.budget = self.budget.saturating_sub(1);
        match self.rng.below(24) {
            0..=4 => self.arith(),
            5 => {
                let ty = self.int_type();
                let a = self.value(ty);
                let op = self.rng.pick(&[UnOp::Neg, UnOp::Not]);
                let v = self.b.unary(op, a);
                self.push(v);
            }
            6 => {
                let c = self.compare();
                let ty = self.int_type();
                let (x, y) = (self.value(ty), self.value(ty));
                let v = self.b.select(c, x, y);
                self.push(v);
            }
            7 => {
                let c = self.compare();
                let ty = self.int_type();
                let op = self.rng.pick(&[CastOp::Zext, CastOp::Sext]);
                let v = self.b.cast(op, c, ty);
                self.push(v);
            }
            8 => {
                let x = self.value(Type::I64);
                let v = self.b.cast(CastOp::Trunc, x, Type::I32);
                self.push(v);
                let op = self.rng.pick(&[CastOp::Zext, CastOp::Sext]);
                let w = self.b.cast(op, v, Type::I64);
                self.push(w);
            }
            9 | 10 => {
                if self.slots.is_empty() {
                    return self.arith();
                }
                let (s, ty) = self.rng.pick(&self.slots.clone());
                if self.rng.chance(50) {
                    let x = self.value(ty);
                    self.b.store(x, s, 0);
                } else {
                    let v = self.b.load(ty, s, 0);
                    self.push(v);
                }
            }
            11 => {
                let off = self.rng.pick(&[0, 8]);
                if self.rng.chance(50) {
                    let x = self.value(Type::I64);
                    self.b.store(x, self.buf, off);
                } else {
                    let v = self.b.load(Type::I64, self.buf, off);
                    self.push(v);
                }
            }
            12 => self.output(),
            13 => self.float(),
            14 | 15 if self.budget > 3 => self.diamond(),
            16 if self.budget > 3 && self.loops < 2 => self.counted_loop(),
            17 if self.budget > 3 => self.switch(),
            18 if self.budget > 2 => self.early_return(),
            19 | 20 if !self.callees.is_empty() && (self.loops == 0 || self.loop_calls > 0) => self.call(),
            21 => self.fresh_slot(),
            22 => self.cast_chain(),
            _ => self.arith(),
        }
    }

    /// Casts through narrow types, and a copy.
    fn cast_chain(&mut self) {
        let mut x = self.value(Type::I64);
        let mut ty = Type::I64;
        for _ in 0..1 + self.rng.below(4) {
            let to = self.rng.pick(&[Type::I8, Type::I16, Type::I32, Type::I64]);
            let op = if to.bits() < ty.bits() {
                CastOp::Trunc
            } else if to.bits() > ty.bits() {
                self.rng.pick(&[CastOp::Zext, CastOp::Sext])
            } else {
                continue;
            };
            x = self.b.cast(op, x, to);
            ty = to;
        }
        let x = self.b.push(Inst::Copy(x), Some(ty));
        let x = match ty {
            Type::I64 => x,
            _ => self.b.cast(self.rng.pick(&[CastOp::Zext, CastOp::Sext]), x, Type::I64),
        };
        self.push(x);
    }

    /// A slot made here (in a loop, made again at each iteration, zero
    /// each time): read before and after a store.
    fn fresh_slot(&mut self) {
        let ty = self.int_type();
        let s = zeroed(&mut self.b, ty, 1);
        let before = self.b.load(ty, s, 0);
        self.push(before);
        if self.rng.chance(70) {
            let x = self.value(ty);
            self.b.store(x, s, 0);
        }
        if self.rng.chance(50) {
            let after = self.b.load(ty, s, 0);
            self.push(after);
        }
    }

    /// Writes one printable byte computed from a value.
    fn output(&mut self) {
        let x = self.value(Type::I64);
        let m = self.b.iconst(Type::I64, 63);
        let base = self.b.iconst(Type::I64, 48);
        let x = self.b.bin(BinOp::And, x, m);
        let x = self.b.bin(BinOp::Add, x, base);
        let byte = self.b.cast(CastOp::Trunc, x, Type::I8);
        self.b.store(byte, self.buf, 0);
        let fd = self.b.iconst(Type::I32, 1);
        let len = self.b.iconst(Type::I64, 1);
        let r = self.b.sys(SysOp::Write, vec![fd, self.buf, len]);
        self.push(r);
    }

    fn float(&mut self) {
        let fty = self.rng.pick(&[Type::F64, Type::F32]);
        let x = self.value(Type::I64);
        let f = self.b.cast(CastOp::SIToF, x, fty);
        let k = self.b.fconst(fty, self.rng.pick(&[0.5, 1.0, -2.0, 3.25, 0.0]));
        let op = self.rng.pick(&[BinOp::FAdd, BinOp::FSub, BinOp::FMul, BinOp::FDiv]);
        let y = self.b.bin(op, f, k);
        let z = self.b.bin(BinOp::FAdd, y, f);
        let c = self.b.fcmp(self.rng.pick(FCond::ALL), z, k);
        self.push(c);
        let back = self.b.cast(self.rng.pick(&[CastOp::FToSI, CastOp::FToUI]), z, Type::I64);
        self.push(back);
    }

    fn call(&mut self) {
        let callee = self.rng.pick(&(0..self.callees.len()).collect::<Vec<_>>());
        let callee = self.callees[callee].clone();
        let args: Vec<Value> = callee.params.iter().map(|&t| self.value(t)).collect();
        let v = self.b.call(callee.name, args, Some(Type::I64));
        self.push(v);
        for (n, &ty) in callee.extra.iter().enumerate() {
            let r = self.b.push(Inst::Result(v, n as u32 + 1), Some(ty));
            self.push(r);
        }
        if self.loops > 0 {
            self.loop_calls -= 1;
        }
    }

    fn block_of_stmts(&mut self, n: u32) {
        for _ in 0..n {
            if self.budget == 0 {
                break;
            }
            self.stmt();
        }
    }

    /// The condition of a branch: sometimes a constant one.
    fn condition(&mut self) -> Value {
        if self.rng.chance(15) {
            let a = self.constant(Type::I32);
            let b = self.constant(Type::I32);
            self.b.icmp(ICond::Slt, a, b)
        } else {
            self.compare()
        }
    }

    fn diamond(&mut self) {
        let c = self.condition();
        let then = self.b.new_block();
        let other = self.b.new_block();
        let join = self.b.new_block();
        self.b.br(c, then, other);
        let scope = self.vals.len();
        let ty = self.int_type();
        let mut ends = vec![];
        for side in [then, other] {
            self.b.switch_to(side);
            let n = 1 + self.rng.below(3) as u32;
            if side == other && self.rng.chance(30) {
                // An empty side.
            } else {
                self.block_of_stmts(n);
            }
            let x = self.value(ty);
            ends.push((self.b.block, x));
            self.b.jump(join);
            self.vals.truncate(scope);
        }
        self.b.switch_to(join);
        let phi = self.b.phi(ty, ends);
        self.push(phi);
    }

    fn switch(&mut self) {
        let x = self.value(Type::I64);
        let three = self.b.iconst(Type::I64, 3);
        let k = self.b.bin(BinOp::And, x, three);
        let join = self.b.new_block();
        let targets: Vec<Block> = (0..3).map(|_| self.b.new_block()).collect();
        let cases = vec![(0, targets[0]), (1, targets[1]), (3, targets[2])];
        self.b.term(Term::Switch(k, cases, targets[2]));
        let scope = self.vals.len();
        let mut ends = vec![];
        for t in targets {
            self.b.switch_to(t);
            self.block_of_stmts(1);
            let x = self.value(Type::I64);
            ends.push((self.b.block, x));
            self.b.jump(join);
            self.vals.truncate(scope);
        }
        self.b.switch_to(join);
        let phi = self.b.phi(Type::I64, ends);
        self.push(phi);
    }

    /// Sets each further result of the function, before a `ret`.
    fn set_extra_results(&mut self) {
        for (n, ty) in self.b.func.extra_rets.clone().into_iter().enumerate() {
            let x = self.value(ty);
            self.b.push(Inst::RetExtra(n as u32 + 1, x), None);
        }
    }

    fn early_return(&mut self) {
        let c = self.compare();
        let out = self.b.new_block();
        let rest = self.b.new_block();
        self.b.br(c, out, rest);
        self.b.switch_to(out);
        let scope = self.vals.len();
        let x = self.value(Type::I64);
        self.set_extra_results();
        self.vals.truncate(scope);
        self.b.ret(Some(x));
        self.b.switch_to(rest);
    }

    fn counted_loop(&mut self) {
        let n = if self.rng.chance(50) {
            self.b.iconst(Type::I64, self.rng.below(5) as i64)
        } else {
            let x = self.value(Type::I64);
            let m = self.b.iconst(Type::I64, 3);
            self.b.bin(BinOp::And, x, m)
        };
        let zero = self.b.iconst(Type::I64, 0);
        let one = self.b.iconst(Type::I64, 1);
        let init = self.value(Type::I64);
        let pre = self.b.block;
        let head = self.b.new_block();
        let body = self.b.new_block();
        let exit = self.b.new_block();
        self.b.jump(head);
        self.b.switch_to(head);
        let i = self.b.phi(Type::I64, vec![(pre, zero)]);
        let acc = self.b.phi(Type::I64, vec![(pre, init)]);
        let more = self.b.icmp(ICond::Slt, i, n);
        self.b.br(more, body, exit);
        self.b.switch_to(body);
        let scope = self.vals.len();
        self.vals.push((i, Type::I64));
        self.vals.push((acc, Type::I64));
        self.loops += 1;
        let count = 1 + self.rng.below(4) as u32;
        self.block_of_stmts(count);
        self.loops -= 1;
        let x = self.value(Type::I64);
        let op = self.rng.pick(&[BinOp::Add, BinOp::Xor, BinOp::Sub, BinOp::Mul]);
        let acc2 = self.b.bin(op, acc, x);
        let i2 = self.b.bin(BinOp::Add, i, one);
        let latch = self.b.block;
        self.b.jump(head);
        for (phi, v) in [(i, i2), (acc, acc2)] {
            if let Inst::Phi(incoming) = self.b.func.inst_mut(phi) {
                incoming.push((latch, v));
            }
        }
        self.vals.truncate(scope);
        self.b.switch_to(exit);
        self.vals.push((acc, Type::I64));
    }
}

/// A slot of `n` values of a type, with zeros in it: what a slot holds
/// before a store is not known.
fn zeroed(b: &mut Builder, ty: Type, n: u32) -> Value {
    let s = b.slot(n * ty.bytes(), ty.bytes());
    let zero = b.iconst(ty, 0);
    for i in 0..n {
        b.store(zero, s, (i * ty.bytes()) as i32);
    }
    s
}

/// Generates one function.
fn function(rng: &mut Rng, sig: &Callee, callees: Vec<Callee>, budget: u32) -> Function {
    let mut f = Function::new(sig.name.clone(), sig.params.clone(), Some(Type::I64));
    f.extra_rets = sig.extra.clone();
    let mut b = Builder::new(&mut f);
    let params = b.params();
    let mut vals: Vec<(Value, Type)> = params.iter().map(|&p| (p, b.ty(p))).collect();
    let buf = zeroed(&mut b, Type::I64, 2);
    let mut slots = vec![];
    for _ in 0..rng.below(4) {
        let ty = rng.pick(&INT_TYPES);
        let s = zeroed(&mut b, ty, 1);
        slots.push((s, ty));
    }
    for ty in INT_TYPES {
        let c = b.iconst(ty, rng.below(50) as i64 + 1);
        vals.push((c, ty));
    }
    // Values the optimizer cannot know: read from a data object.
    let input = b.addr("input");
    for _ in 0..1 + rng.below(3) {
        let ty = rng.pick(&INT_TYPES);
        let v = b.load(ty, input, 8 * rng.below(8) as i32);
        vals.push((v, ty));
    }
    let mut g = Gen { rng, b, vals, slots, buf, callees, budget, loops: 0, loop_calls: 3 };
    while g.budget > 0 {
        g.stmt();
    }
    // Mix the values in scope into the result, so that they matter.
    let mut r = g.value(Type::I64);
    let k = g.b.iconst(Type::I64, 31);
    for (x, ty) in g.vals.clone() {
        let x = match ty {
            Type::I64 => x,
            Type::I32 | Type::I8 => g.b.cast(CastOp::Zext, x, Type::I64),
            _ => continue,
        };
        let scaled = g.b.bin(BinOp::Mul, r, k);
        r = g.b.bin(BinOp::Add, scaled, x);
    }
    for &(s, ty) in &g.slots.clone() {
        let v = g.b.load(ty, s, 0);
        let v = if ty == Type::I64 { v } else { g.b.cast(CastOp::Sext, v, Type::I64) };
        r = g.b.bin(BinOp::Xor, r, v);
    }
    g.set_extra_results();
    g.b.ret(Some(r));
    f
}

/// Generates a module: a few local functions, each calling only those after
/// it (so no recursion), and an exported `main`.
pub fn module(seed: u64) -> Module {
    let mut rng = Rng::new(seed);
    let count = 1 + rng.below(4) as usize;
    let mut sigs: Vec<Callee> = vec![];
    for i in 0..count {
        let params = (0..rng.below(4)).map(|_| rng.pick(&INT_TYPES)).collect();
        let extra = match rng.below(6) {
            0 => vec![Type::I64],
            1 => vec![Type::I32, Type::I64],
            _ => vec![],
        };
        sigs.push(Callee { name: format!("f{i}"), params, extra });
    }
    let mut m = Module::default();
    let bytes: Vec<u8> = (0..64).map(|_| rng.next() as u8).collect();
    m.data.push(Data {
        name: "input".into(),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes,
        zeros: 0,
        section: None,
        relocs: vec![],
    });
    let main_budget = 8 + rng.below(20) as u32;
    let main = Callee { name: "main".into(), params: vec![], extra: vec![] };
    m.functions.push(function(&mut rng, &main, sigs.clone(), main_budget));
    for i in 0..count {
        let budget = 4 + rng.below(25) as u32;
        let mut f = function(&mut rng, &sigs[i], sigs[i + 1..].to_vec(), budget);
        f.linkage = if rng.chance(25) { Linkage::Export } else { Linkage::Local };
        m.functions.push(f);
    }
    m
}
