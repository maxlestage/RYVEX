//! Shapes of code that miscompilations were found in, added to the programs
//! between their other statements:
//!
//! - loops that walk memory by a pointer or an index and test the value
//!   just loaded, what they carry advanced before the test or after, its
//!   old value read by the test or after the loop ([`Gen::walk`]);
//! - conditions of two to five comparisons, computed whole or by branches
//!   ([`Gen::branch`]);
//! - small branches that only choose values, among them bytes the block
//!   already read, with a call since ([`Gen::choice`]);
//! - memory that goes away ([`Gen::vanishing`], [`crate::pages`]), the
//!   condition of the second load saying whether it did.
//!
//! Their random numbers are their own ([`Gen::more`]): the statements
//! around are drawn as if they were not there.

use super::*;
use crate::pages::{PAGE, PROTECT};

/// Where the table of the addresses the linker writes (`ptrs`) has that of
/// the memory the loops walk, the last [`REGION`] bytes of a page, and that
/// of the page after it, which `main` takes away: a walk that goes too far
/// stops the program.
pub const WALK: i32 = 32;
pub const FENCE: i32 = 40;

/// The types of what is walked, with the numbers of their tags.
const WALKED: [Type; 8] = [Type::I8, Type::I16, Type::I32, Type::I32, Type::I64, Type::I64, Type::F32, Type::F64];

/// A condition of several terms, numbered from the left.
enum Tree {
    Term,
    And(Box<Tree>, Box<Tree>),
    Or(Box<Tree>, Box<Tree>),
}

impl Tree {
    fn of(rng: &mut Rng, terms: u64) -> Tree {
        if terms <= 1 {
            return Tree::Term;
        }
        let left = 1 + rng.below(terms - 1);
        let (a, b) = (Box::new(Tree::of(rng, left)), Box::new(Tree::of(rng, terms - left)));
        if rng.chance(60) { Tree::And(a, b) } else { Tree::Or(a, b) }
    }
}

/// What the test of a walk compares: the operands of a comparison.
#[derive(Clone, Copy)]
enum Test {
    Int(ICond, Value, Value),
    Float(FCond, Value, Value),
}

impl Gen<'_, '_> {
    /// Now and then one of these shapes, after a statement.
    pub(super) fn more(&mut self) {
        self.apart(|g| {
            if !g.rng.chance(10) {
                return;
            }
            match g.rng.below(10) {
                0..=3 if g.mult <= 4 * TRIPS => g.walk(),
                4..=6 => g.choice(),
                _ => g.vanishing(),
            }
        });
    }

    /// Runs `f` with the random numbers of the shapes.
    fn apart<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        std::mem::swap(self.rng, &mut self.apart);
        let r = f(self);
        std::mem::swap(self.rng, &mut self.apart);
        r
    }

    /// A comparison, 0 or 1: of integers, of floats, or of memory.
    fn term(&mut self) -> Value {
        self.spend(2);
        let ty = match self.rng.below(10) {
            0..=5 => self.int_ty(),
            6 | 7 => self.float_ty(),
            _ => {
                let c = self.condition();
                return self.flag(c);
            }
        };
        let a = match self.region(false) {
            Some(r) if self.rng.chance(35) => {
                let n = ty.bytes();
                let off = self.rng.below((r.size / n) as u64) as u32 * n;
                self.b.load(ty, r.ptr, off as i32)
            }
            _ => self.value(ty),
        };
        let b = if self.rng.chance(50) { self.constant(ty) } else { self.value(ty) };
        if ty.is_float() {
            let c = self.rng.pick(FCond::ALL);
            self.b.fcmp(c, a, b)
        } else {
            let c = self.rng.pick(ICond::ALL);
            self.b.icmp(c, a, b)
        }
    }

    /// 1 where a condition holds, 0 elsewhere.
    fn flag(&mut self, c: Value) -> Value {
        let ty = self.b.ty(c);
        if matches!(self.b.func.inst(c), Inst::Icmp(..) | Inst::Fcmp(..)) {
            return c;
        }
        let zero = self.iconst(ty, 0);
        self.b.icmp(ICond::Ne, c, zero)
    }

    /// The conditions of a tree computed here, all of them, and joined.
    fn joined(&mut self, tree: &Tree, term: &mut dyn FnMut(&mut Self) -> Value) -> Value {
        match tree {
            Tree::Term => term(self),
            Tree::And(a, b) | Tree::Or(a, b) => {
                let op = if matches!(tree, Tree::And(..)) { BinOp::And } else { BinOp::Or };
                let (a, b) = (self.joined(a, term), self.joined(b, term));
                self.b.bin(op, a, b)
            }
        }
    }

    /// The branches of a tree, each term computed only where it decides, as
    /// `&&` and `||` do: to `then` where the condition holds, to `other`
    /// elsewhere. The values of a term serve that term alone; the blocks
    /// that branch to each of the two are added to `ends`.
    fn branches(
        &mut self,
        tree: &Tree,
        [then, other]: [Block; 2],
        term: &mut dyn FnMut(&mut Self) -> Value,
        ends: &mut Vec<(Block, Block)>,
    ) {
        match tree {
            Tree::Term => {
                let scope = self.vals.len();
                let c = term(self);
                self.vals.truncate(scope);
                ends.extend([(self.b.block, then), (self.b.block, other)]);
                self.b.br(c, then, other);
            }
            Tree::And(a, b) | Tree::Or(a, b) => {
                let second = self.b.new_block();
                let ways = if matches!(tree, Tree::And(..)) { [second, other] } else { [then, second] };
                let mut first = vec![];
                self.branches(a, ways, term, &mut first);
                ends.extend(first.into_iter().filter(|e| e.1 != second));
                self.b.switch_to(second);
                self.branches(b, [then, other], term, ends);
            }
        }
    }

    /// The branch of a condition `c` just computed, sometimes joined to one
    /// to four other comparisons.
    pub(super) fn branch(&mut self, c: Value, then: Block, other: Block) {
        self.apart(|g| {
            if !g.rng.chance(35) {
                return g.b.br(c, then, other);
            }
            let terms = 2 + g.rng.below(4);
            let tree = Tree::of(g.rng, terms);
            let mut c = Some(c);
            let mut term = move |g: &mut Self| match c.take() {
                Some(c) => g.flag(c),
                None => g.term(),
            };
            if g.rng.chance(30) {
                let c = g.joined(&tree, &mut term);
                g.b.br(c, then, other);
            } else {
                g.branches(&tree, [then, other], &mut term, &mut vec![]);
            }
        });
    }

    /// A condition `c` just computed, sometimes joined to one to four other
    /// comparisons.
    pub(super) fn wider(&mut self, c: Value) -> Value {
        self.apart(|g| {
            if !g.rng.chance(20) {
                return c;
            }
            let terms = 2 + g.rng.below(4);
            let tree = Tree::of(g.rng, terms);
            let mut c = Some(c);
            g.joined(&tree, &mut |g| match c.take() {
                Some(c) => g.flag(c),
                None => g.term(),
            })
        })
    }

    /// `p` plus a number of bytes.
    fn advanced(&mut self, p: Value, by: Value) -> Value {
        let a = self.b.cast(CastOp::Bitcast, p, Type::I64);
        let a = self.b.bin(BinOp::Add, a, by);
        self.b.cast(CastOp::Bitcast, a, Type::Ptr)
    }

    /// A comparison that fails when `x` is `stop`, for what a walk goes on.
    fn differs(&mut self, x: Value, stop: Value) -> Test {
        if self.b.ty(x).is_float() {
            let c = self.rng.pick(&[FCond::Ne, FCond::Ne, FCond::Lt, FCond::Gt]);
            return Test::Float(c, x, stop);
        }
        let c = self.rng.pick(&[ICond::Ne, ICond::Ne, ICond::Ne, ICond::Slt, ICond::Sgt, ICond::Ult, ICond::Ugt]);
        let to = self.rng.pick(&[Type::I32, Type::I64]);
        if self.b.ty(x).bits() < to.bits() && self.rng.chance(40) {
            // Both widened, as the promotions of C do.
            let op = match c {
                ICond::Slt | ICond::Sgt => CastOp::Sext,
                ICond::Ult | ICond::Ugt => CastOp::Zext,
                _ => self.rng.pick(&[CastOp::Zext, CastOp::Sext]),
            };
            let (x, stop) = (self.b.cast(op, x, to), self.b.cast(op, stop, to));
            return Test::Int(c, x, stop);
        }
        Test::Int(c, x, stop)
    }

    fn compared(&mut self, t: Test) -> Value {
        match t {
            Test::Int(c, a, b) => self.b.icmp(c, a, b),
            Test::Float(c, a, b) => self.b.fcmp(c, a, b),
        }
    }

    /// A loop that walks the last elements of a page, up or down, until it
    /// loads the value written at the end of its way. A page nothing may
    /// read follows.
    fn walk(&mut self) {
        let ty = self.rng.pick(&WALKED);
        let n = ty.bytes();
        let all = (REGION / n) as u64;
        let len = 1 + self.rng.below(all.min(if self.mult == 1 { 16 } else { TRIPS - 1 }));
        let down = self.rng.chance(25);
        let table = self.b.addr("ptrs");
        let w = self.b.load(Type::Ptr, table, WALK);
        // What is there, then what stops the loop.
        if self.rng.chance(50) {
            let from = self.whole_region();
            let size = self.iconst(Type::I64, REGION as i64);
            self.b.call("memcpy", vec![w, from, size], Some(Type::Ptr));
        } else {
            for i in all - len..all {
                let x = if self.rng.chance(30) { self.value(ty) } else { self.constant(ty) };
                let x = if ty.is_float() { self.canonical(x) } else { x };
                self.b.store(x, w, i as i32 * n as i32);
            }
        }
        let (first, last) = if down { (all - 1, all - len) } else { (all - len, all - 1) };
        let bit = ty.is_int() && self.rng.chance(15);
        let stop = if bit {
            self.iconst(ty, -1)
        } else if ty.is_float() {
            if self.rng.chance(60) {
                let k = self.rng.pick(&[0.0, 7.0, -1.5, 1e10]);
                self.b.fconst(ty, k)
            } else {
                let x = self.value(ty);
                self.canonical(x)
            }
        } else if self.rng.chance(60) {
            self.constant(ty)
        } else {
            self.value(ty)
        };
        self.b.store(stop, w, last as i32 * n as i32);

        // By a pointer, an index, or both.
        let by_pointer = self.rng.chance(60);
        let ity = self.rng.pick(&[Type::I32, Type::I64, Type::I64]);
        let counts = !by_pointer || self.rng.chance(50);
        let first = (first as u32 * n) as i64;
        // The first element: in the offset of the load, or in the pointer.
        let (w, offset) = if self.rng.chance(50) {
            (w, first as i32)
        } else {
            let k = self.iconst(Type::I64, first);
            (self.advanced(w, k), 0)
        };
        let step = self.iconst(Type::I64, if down { -(n as i64) } else { n as i64 });
        let one = self.iconst(ity, if down { -1 } else { 1 });
        let zero = self.iconst(ity, 0);
        // What it accumulates, and the value of the turn before.
        let types: Vec<Type> = (0..self.rng.below(3)).map(|_| self.any_ty()).collect();
        let inits: Vec<Value> = types.iter().map(|&t| self.value(t)).collect();
        let before = self.rng.chance(20).then(|| self.value(ty));
        // Whether anything but the test reads what is loaded: when nothing
        // does, the comparison may read memory itself.
        let kept = self.rng.chance(45);
        let bits = bit.then(|| {
            let k = 1u64 << self.rng.below(ty.bits() as u64);
            self.iconst(ty, k as i64)
        });

        let pre = self.b.block;
        let head = self.b.new_block();
        let exit = self.b.new_block();
        self.b.jump(head);
        self.b.switch_to(head);
        let scope = (self.vals.len(), self.regions.len());
        let p = by_pointer.then(|| self.b.phi(Type::Ptr, vec![(pre, w)]));
        let i = counts.then(|| self.b.phi(ity, vec![(pre, zero)]));
        let accs: Vec<Value> = types.iter().zip(&inits).map(|(&t, &x)| self.b.phi(t, vec![(pre, x)])).collect();
        let prev = before.map(|x| self.b.phi(ty, vec![(pre, x)]));
        self.mult *= len;
        self.spend(12);
        let at = match (p, i) {
            (Some(p), _) => p,
            (None, i) => {
                let mut i = i.expect("an index without a pointer");
                if ity != Type::I64 {
                    i = self.b.cast(CastOp::Sext, i, Type::I64);
                }
                if n > 1 {
                    let k = self.iconst(Type::I64, n.trailing_zeros() as i64);
                    i = self.b.bin(BinOp::Shl, i, k);
                }
                self.advanced(w, i)
            }
        };
        let x = self.b.load(ty, at, offset);

        // The loop that tests at its end, or right after its load.
        let at_end = self.rng.chance(75);
        let early = self.rng.chance(80);
        let mut next: Vec<(Value, Value)> = vec![];
        let mut advance = |g: &mut Self| {
            for (&a, &t) in accs.iter().zip(&types) {
                let y = match i {
                    _ if kept && t == ty => x,
                    Some(i) if t == ity && g.rng.chance(50) => i,
                    _ if g.rng.chance(50) => g.constant(t),
                    _ => g.value(t),
                };
                let ops: &[BinOp] = if t.is_float() {
                    &[BinOp::FAdd, BinOp::FSub, BinOp::FMul]
                } else {
                    &[BinOp::Add, BinOp::Sub, BinOp::Xor, BinOp::Mul]
                };
                let op = g.rng.pick(ops);
                next.push((a, g.b.bin(op, a, y)));
            }
            if let Some(p) = p {
                next.push((p, g.advanced(p, step)));
            }
            if let Some(i) = i {
                next.push((i, g.b.bin(BinOp::Add, i, one)));
            }
            if let Some(prev) = prev {
                next.push((prev, x));
            }
            next.clone()
        };
        if !at_end {
            let test = self.differs(x, stop);
            let c = self.compared(test);
            let body = self.b.new_block();
            self.b.br(c, body, exit);
            self.b.switch_to(body);
            let next = advance(self);
            self.carry(&next, &[self.b.block]);
            self.b.jump(head);
            self.after(scope, exit, len);
            for v in accs.into_iter().chain(i).chain([x]) {
                self.push(v);
            }
            return;
        }
        let mut news = if early { advance(self) } else { vec![] };
        // The tests: that of the value that stops the loop, and others that
        // may end it before, of what the loop carries as it was, as it is,
        // or of anything.
        let mut tests = vec![match bits {
            Some(k) => {
                let y = self.b.bin(BinOp::And, x, k);
                let none = self.iconst(ty, 0);
                Test::Int(ICond::Eq, y, none)
            }
            None => self.differs(x, stop),
        }];
        let others = if self.rng.chance(50) { 0 } else { 1 + self.rng.below(4) };
        let carried: Vec<Value> = accs
            .iter()
            .copied()
            .chain(i)
            .chain(prev)
            .chain(news.iter().map(|&(_, v)| v).filter(|&v| self.b.ty(v) != Type::Ptr))
            .collect();
        for _ in 0..others {
            let a = if carried.is_empty() || self.rng.chance(20) {
                let t = self.any_ty();
                self.value(t)
            } else {
                self.rng.pick(&carried)
            };
            let t = self.b.ty(a);
            let b = if t == ty && kept && self.rng.chance(40) {
                x
            } else if t.is_int() && self.rng.chance(50) {
                let k = self.rng.below(24) as i64 - 4;
                self.iconst(t, k)
            } else {
                self.value(t)
            };
            tests.push(if t.is_float() {
                Test::Float(self.rng.pick(FCond::ALL), a, b)
            } else {
                Test::Int(self.rng.pick(ICond::ALL), a, b)
            });
        }
        if !early {
            news = advance(self);
        }
        // `stops && (others)`, on either side.
        let rest = Box::new(Tree::of(self.rng, others));
        let first = self.rng.chance(60);
        let tree = match others {
            0 => Tree::Term,
            _ if first => Tree::And(Box::new(Tree::Term), rest),
            _ => {
                let main = tests.remove(0);
                tests.push(main);
                Tree::And(rest, Box::new(Tree::Term))
            }
        };
        let mut tests = tests.into_iter();
        let mut term = |g: &mut Self| {
            let t = tests.next().expect("a test for each term");
            g.compared(t)
        };
        let mut ends = vec![];
        if self.rng.chance(30) {
            let c = self.joined(&tree, &mut term);
            ends.push((self.b.block, head));
            self.b.br(c, head, exit);
        } else {
            self.branches(&tree, [head, exit], &mut term, &mut ends);
        }
        let latches: Vec<Block> = ends.into_iter().filter(|e| e.1 == head).map(|e| e.0).collect();
        self.carry(&news, &latches);
        self.after(scope, exit, len);
        // After it: the values of the last turn, or those before it.
        let old = self.rng.chance(25);
        let mut left: Vec<Value> = if old { accs.into_iter().chain(i).chain(prev).collect() } else { vec![] };
        left.extend(news.iter().filter(|&&(phi, _)| Some(phi) != prev).map(|&(_, v)| v));
        if kept {
            left.push(x);
        }
        for v in left {
            if self.b.ty(v) == Type::Ptr {
                // How far it went.
                let (to, from) =
                    (self.b.cast(CastOp::Bitcast, v, Type::I64), self.b.cast(CastOp::Bitcast, w, Type::I64));
                let d = self.b.bin(BinOp::Sub, to, from);
                self.push(d);
            } else if self.rng.chance(80) {
                self.push(v);
            }
        }
    }

    /// Gives the phis of a loop their next values, from the blocks that go
    /// back to its head.
    fn carry(&mut self, next: &[(Value, Value)], latches: &[Block]) {
        for &(phi, v) in next {
            if let Inst::Phi(incoming) = self.b.func.inst_mut(phi) {
                incoming.extend(latches.iter().map(|&b| (b, v)));
            }
        }
    }

    /// After a loop of `len` turns, in `exit`.
    fn after(&mut self, scope: (usize, usize), exit: Block, len: u64) {
        self.mult /= len;
        self.vals.truncate(scope.0);
        self.regions.truncate(scope.1);
        self.b.switch_to(exit);
    }

    /// One or two cheap operations on `x` (or none), or another value of its
    /// type.
    fn cheap(&mut self, x: Value) -> Value {
        let ty = self.b.ty(x);
        if self.rng.chance(35) {
            return if self.rng.chance(50) { self.constant(ty) } else { self.value(ty) };
        }
        let mut x = x;
        for _ in 0..self.rng.below(3) {
            x = if ty.is_float() {
                self.b.unary(UnOp::FNeg, x)
            } else {
                match self.rng.below(5) {
                    0 => self.b.unary(UnOp::Neg, x),
                    1 => self.b.unary(UnOp::Not, x),
                    _ => {
                        let op = self.rng.pick(&[BinOp::Add, BinOp::Sub, BinOp::Xor, BinOp::And, BinOp::Or]);
                        let y = if self.rng.chance(50) { self.iconst(ty, 1) } else { self.value(ty) };
                        self.b.bin(op, x, y)
                    }
                }
            };
        }
        x
    }

    /// Small branches that only choose a value: `x = *p; f(); y = c ? *p :
    /// x + 1`.
    fn choice(&mut self) {
        let write = self.rng.chance(30);
        let Some(r) = self.region(write) else { return };
        let ty = self.any_ty();
        let n = ty.bytes();
        let off = (self.rng.below((r.size / n) as u64) as u32 * n) as i32;
        let x = if write {
            let x = self.value(ty);
            let x = if ty.is_float() { self.canonical(x) } else { x };
            self.b.store(x, r.ptr, off);
            x
        } else {
            let x = self.b.load(ty, r.ptr, off);
            self.push(x);
            x
        };
        match self.rng.below(3) {
            0 if !self.callees.is_empty() => self.call(),
            1 => self.memory_call(),
            _ => {}
        }
        let c = self.term();
        let c = self.wider(c);
        self.choose(c, |g| if g.rng.chance(60) { g.b.load(ty, r.ptr, off) } else { x }, Some(x));
        self.spend(8);
    }

    /// `c` then chooses between something made of what `loaded` gives and
    /// something else, of `x` maybe: a triangle or a diamond, whose value is
    /// one more.
    fn choose(&mut self, c: Value, loaded: impl FnOnce(&mut Self) -> Value, x: Option<Value>) {
        let scope = self.vals.len();
        let first = self.b.new_block();
        let join = self.b.new_block();
        let diamond = self.rng.chance(50);
        let second = if diamond { self.b.new_block() } else { join };
        // The value of the way without an arm, computed before.
        let pre = self.b.block;
        self.b.switch_to(first);
        let y = loaded(self);
        let ty = self.b.ty(y);
        let y = if self.rng.chance(40) { self.cheap(y) } else { y };
        self.b.jump(join);
        self.vals.truncate(scope);
        self.b.switch_to(if diamond { second } else { pre });
        let other = match x {
            Some(x) if self.b.ty(x) == ty => {
                if diamond {
                    self.cheap(x)
                } else {
                    x
                }
            }
            _ => self.value(ty),
        };
        if diamond {
            self.b.jump(join);
            self.vals.truncate(scope);
            self.b.switch_to(pre);
        }
        if self.rng.chance(50) {
            self.b.br(c, first, second);
        } else {
            let one = self.iconst(Type::I8, 1);
            let not = self.b.bin(BinOp::Xor, c, one);
            self.b.br(not, second, first);
        }
        self.b.switch_to(join);
        let phi = self.b.phi(ty, vec![(first, y), (if diamond { second } else { pre }, other)]);
        self.push(phi);
    }

    /// Reads a page, takes it away or not, then reads the same bytes only
    /// where it is still there: `x = *p; protect(p, gone ? 0 : 3); y = gone ?
    /// 0 : *p`.
    fn vanishing(&mut self) {
        // The bytes of each type are its own: they may be tagged with it.
        let (ty, tag, place) = match self.rng.below(12) {
            0 => (Type::I8, None, 0),
            1 => (Type::I16, Some(Scalar::I16), 1),
            2..=5 => (Type::I32, Some(Scalar::I32), 2),
            6..=8 => (Type::I64, Some(Scalar::I64), 3),
            9 => (Type::F32, Some(Scalar::F32), 4),
            _ => (Type::F64, Some(Scalar::F64), 5),
        };
        let n = ty.bytes();
        let off = (place * REGION + self.rng.below((REGION / n) as u64) as u32 * n) as i32;
        let load = move |g: &mut Self, q: Value| {
            let v = g.b.load(ty, q, off);
            if let Some(tag) = tag {
                g.b.func.set_tag(v, TypeTag::scalar(tag));
            }
            v
        };
        let page = self.b.addr("page");
        let open = self.iconst(Type::I32, 3);
        let q = self.b.call(PROTECT, vec![page, open], Some(Type::Ptr));
        let stored = self.rng.chance(60);
        if stored {
            let x = self.value(ty);
            let x = if ty.is_float() { self.canonical(x) } else { x };
            self.b.store(x, q, off);
            if let Some(tag) = tag {
                let store = *self.b.func.block(self.b.block).insts.last().expect("the store");
                self.b.func.set_tag(store, TypeTag::scalar(tag));
            }
        }
        let x = (!stored || self.rng.chance(70)).then(|| load(self, q));
        if let Some(x) = x {
            self.push(x);
        }
        let gone = self.term();
        let gone = self.wider(gone);
        match self.rng.below(3) {
            0 => {
                let none = self.iconst(Type::I32, 0);
                let how = self.b.select(gone, none, open);
                self.b.call(PROTECT, vec![q, how], Some(Type::Ptr));
            }
            1 => {
                // 1 - 1 and 0 - 1, the low bits.
                let g = self.b.cast(CastOp::Zext, gone, Type::I32);
                let one = self.iconst(Type::I32, 1);
                let g = self.b.bin(BinOp::Sub, g, one);
                let how = self.b.bin(BinOp::And, g, open);
                self.b.call(PROTECT, vec![q, how], Some(Type::Ptr));
            }
            _ => {
                let (take, next) = (self.b.new_block(), self.b.new_block());
                self.b.br(gone, take, next);
                self.b.switch_to(take);
                let none = self.iconst(Type::I32, 0);
                self.b.call(PROTECT, vec![q, none], Some(Type::Ptr));
                self.b.jump(next);
                self.b.switch_to(next);
            }
        }
        let one = self.iconst(Type::I8, 1);
        let there = self.b.bin(BinOp::Xor, gone, one);
        if self.rng.chance(70) {
            self.choose(there, |g| load(g, q), x);
        } else {
            // `if (there && *p < k)`, or `if (gone || *p < k)`.
            let (yes, no, join) = (self.b.new_block(), self.b.new_block(), self.b.new_block());
            let second = self.b.new_block();
            if self.rng.chance(50) {
                self.b.br(there, second, no)
            } else {
                self.b.br(gone, yes, second)
            }
            let scope = self.vals.len();
            self.b.switch_to(second);
            let y = load(self, q);
            let k = self.value(ty);
            let c = if ty.is_float() {
                let c = self.rng.pick(FCond::ALL);
                self.b.fcmp(c, y, k)
            } else {
                let c = self.rng.pick(ICond::ALL);
                self.b.icmp(c, y, k)
            };
            self.b.br(c, yes, no);
            self.vals.truncate(scope);
            let types = self.phi_types();
            let mut ends = vec![];
            for side in [yes, no] {
                self.b.switch_to(side);
                let vs = self.phi_values(&types);
                ends.push((self.b.block, vs));
                self.b.jump(join);
                self.vals.truncate(scope);
            }
            self.b.switch_to(join);
            self.join_phis(&types, ends);
        }
        self.spend(20);
    }
}

/// The data objects the shapes use: the page the loops walk with the one
/// after it, and the page that goes away. What takes pages away aligns them
/// to as many bytes ([`crate::pages::opened`]), which not every format of
/// objects can say.
pub fn data() -> [Data; 2] {
    [("walk", 2 * PAGE), ("page", PAGE)].map(|(name, size)| Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: vec![],
        zeros: size as u64,
        section: None,
        relocs: vec![],
    })
}

/// Takes the page after the one the loops walk away, for good.
pub fn raise_fence(b: &mut Builder) {
    let table = b.addr("ptrs");
    let fence = b.load(Type::Ptr, table, FENCE);
    let none = b.iconst(Type::I32, 0);
    b.call(PROTECT, vec![fence, none], Some(Type::Ptr));
}
