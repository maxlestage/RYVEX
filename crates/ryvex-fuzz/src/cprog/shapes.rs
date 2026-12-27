//! Shapes of code that miscompilations were found in, added to the C
//! programs between their other statements:
//!
//! - loops that walk memory by a pointer or an index and test the value
//!   just loaded ([`Walk`]), what they carry advanced before the test or
//!   after, its old value read by the test or after the loop. The value that
//!   ends the loop is written at the end of its way, so that it always
//!   ends; when the memory is that of a page, the next one may not be read;
//! - conditions of two to five comparisons joined by `&&` and `||`
//!   ([`Gen::terms`]), in `if`, in loops and in `?:`;
//! - `if`s that only choose a value, among them one read before, with a
//!   call since ([`Gen::choice`]);
//! - memory that goes away ([`Vanish`], [`crate::pages`]), the condition of
//!   the second load saying whether it did.
//!
//! Their random numbers are their own ([`Gen::apart`]): the statements
//! around are drawn as if they were not there. A walk and a vanishing page
//! are statements of their own, whose text is defined whatever their
//! expressions are, as every other: the reducer may cut any part.

use super::*;
use crate::pages::{DEFINE, PAGE, PROTECT};

/// A loop over the `len` elements 1 to `len` of `w`, in a block of its own
/// with its variables: `w`, `k` (what ends it), `x` (what it loads), `i`
/// (the index, or a count beside the pointer `p`), `was` (`i` before it
/// advanced), `before` (`x` on the turn before), `s0`... (its sums).
#[derive(Clone, Debug, PartialEq)]
pub struct Walk {
    pub ty: CType,
    pub kind: LoopKind,
    pub pointer: bool,
    /// The test reads memory itself (`while (*p++ != k)`), not `x`.
    pub direct: bool,
    pub down: bool,
    pub len: u32,
    pub home: Home,
    /// The elements are `j * fill.0 + fill.1`, but `other`, at its index.
    pub fill: (u32, u32),
    pub other: (u32, Expr),
    /// The value that ends the loop.
    pub stop: Expr,
    /// The type of `x`, and that of `i`.
    pub wide: CType,
    pub index: CType,
    pub test: Going,
    /// Other conditions to go on, joined to the test by `&&`, and whether
    /// they come first.
    pub more: Option<(Cond, bool)>,
    pub sums: Vec<Sum>,
    /// What is read after the loop: the bits of [`Walk::AFTER`].
    pub after: u32,
}

/// The memory of a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// The end of a page: the next one may not be read.
    Page,
    Local,
    Static,
}

/// How a walk goes on: `x op k`, or while a bit of `x` is not set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Going {
    Compare(BinOp),
    Bit(u32),
}

/// A variable of a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Local {
    Value,
    Index,
    Was,
    Before,
    Sum(usize),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    /// A variable of the walk compared with an expression, or with another.
    Term(BinOp, Local, Side),
    Join(BinOp, Box<Cond>, Box<Cond>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Side {
    Local(Local),
    Expr(Expr),
}

/// What a walk accumulates: from `init`, `s = s * 3 + y` or `s = s + y`,
/// `y` being a variable of the walk. Its type is unsigned, or a float.
#[derive(Clone, Debug, PartialEq)]
pub struct Sum {
    pub ty: CType,
    pub init: Expr,
    pub of: Local,
    pub times: bool,
}

impl Walk {
    /// What can be read after the loop.
    pub const AFTER: [Local; 4] = [Local::Value, Local::Index, Local::Was, Local::Before];
    /// The bit of `after` for how far the pointer went.
    pub const FAR: u32 = 16;

    /// Whether something but the test of the loop reads a variable.
    fn reads(&self, l: Local) -> bool {
        fn cond(c: &Cond, l: Local) -> bool {
            match c {
                Cond::Term(_, a, b) => *a == l || *b == Side::Local(l),
                Cond::Join(_, a, b) => cond(a, l) || cond(b, l),
            }
        }
        Walk::AFTER.iter().position(|&a| a == l).is_some_and(|i| self.after >> i & 1 != 0)
            || self.sums.iter().any(|s| s.of == l)
            || self.more.as_ref().is_some_and(|(c, _)| cond(c, l))
    }

    /// The simpler forms of a walk.
    pub(super) fn simpler(&self) -> Vec<Walk> {
        let mut forms = vec![];
        let mut form = |change: &dyn Fn(&mut Walk)| {
            let mut w = self.clone();
            change(&mut w);
            if w != *self {
                forms.push(w);
            }
        };
        form(&|w| w.more = None);
        form(&|w| {
            w.sums.clear();
            w.more = None;
        });
        form(&|w| w.after = 0);
        form(&|w| w.after &= Walk::FAR | 2);
        form(&|w| w.len = 1);
        form(&|w| w.len -= (w.len > 1) as u32);
        form(&|w| w.down = false);
        form(&|w| w.home = Home::Local);
        forms
    }

    /// Its parts, for the size of a program.
    pub(super) fn size(&self) -> usize {
        fn cond(c: &Cond) -> usize {
            match c {
                Cond::Term(..) => 1,
                Cond::Join(_, a, b) => 1 + cond(a) + cond(b),
            }
        }
        self.len as usize
            + self.after.count_ones() as usize
            + self.sums.len()
            + self.more.as_ref().map_or(0, |(c, _)| cond(c))
    }

    pub(super) fn exprs(&mut self, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        fn cond(c: &mut Cond, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
            match c {
                Cond::Term(_, _, Side::Expr(e)) => f(e),
                Cond::Term(..) => false,
                Cond::Join(_, a, b) => cond(a, f) || cond(b, f),
            }
        }
        f(&mut self.other.1)
            || f(&mut self.stop)
            || self.more.as_mut().is_some_and(|(c, _)| cond(c, f))
            || self.sums.iter_mut().any(|s| f(&mut s.init))
    }
}

/// A page read, taken away or not, and read again only where it is still
/// there, in a block of its own: `q` points into the page, `x` is what was
/// read first, `g` whether it goes away, `r` the result.
#[derive(Clone, Debug, PartialEq)]
pub struct Vanish {
    pub ty: CType,
    pub at: u32,
    /// What is written there first, if anything.
    pub store: Option<Expr>,
    pub gone: Expr,
    /// Whether `g` is computed before `x`.
    pub early: bool,
    /// How the page is taken away.
    pub how: u32,
    /// How it is read again.
    pub form: u32,
    pub other: Expr,
    /// What the bytes are compared with, for the forms that test them.
    pub test: (BinOp, Expr),
    /// Whether `x` is read after.
    pub kept: bool,
}

/// The ways to take a page away, and to read it again.
const HOWS: u64 = 4;
const FORMS: u64 = 6;

impl Vanish {
    pub(super) fn exprs(&mut self, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        self.store.as_mut().is_some_and(&mut *f) || f(&mut self.gone) || f(&mut self.other) || f(&mut self.test.1)
    }

    /// The simpler forms of the statement.
    pub(super) fn simpler(&self) -> Vec<Vanish> {
        let mut forms = vec![];
        if self.store.is_some() {
            forms.push(Vanish { store: None, ..self.clone() });
        }
        if self.kept {
            forms.push(Vanish { kept: false, ..self.clone() });
        }
        forms
    }

    /// Its parts, for the size of a program.
    pub(super) fn size(&self) -> usize {
        1 + self.kept as usize
    }
}

const COMPARE: [BinOp; 6] = [BinOp::Lt, BinOp::Le, BinOp::Gt, BinOp::Ge, BinOp::Eq, BinOp::Ne];

impl Gen {
    /// Runs `f` with the random numbers of the shapes.
    pub(super) fn apart<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        std::mem::swap(&mut self.rng, &mut self.apart);
        let r = f(self);
        std::mem::swap(&mut self.rng, &mut self.apart);
        r
    }

    /// Now and then one of the shapes, after a statement.
    pub(super) fn more(&mut self, out: &mut Vec<Stmt>) {
        self.apart(|g| {
            // Fewer inside of another: the program doubles each time.
            let percent = [8, 2, 1][g.switches.min(2) as usize];
            if g.depth < 3 && g.rng.chance(percent) {
                let s = g.table();
                out.push(s);
                return;
            }
            if g.total + 100 * g.mult < MAX_COST / 2 && g.rng.chance(6) {
                g.total += 100 * g.mult;
                let s = g.sweep();
                out.push(Stmt::Sweep(Box::new(s)));
                return;
            }
            if !g.rng.chance(10) {
                return;
            }
            match g.rng.below(10) {
                0..=3 if g.total + 24 * g.mult < MAX_COST / 2 => {
                    g.total += 24 * g.mult;
                    let w = g.walk();
                    out.push(Stmt::Walk(Box::new(w)));
                }
                4..=6 => g.choice(out),
                _ => {
                    g.total += 4 * g.mult;
                    let v = g.vanish();
                    out.push(Stmt::Vanish(Box::new(v)));
                }
            }
        });
    }

    /// `n` comparisons joined by `&&` and `||`: of integers and of floats,
    /// of variables, of memory, of anything.
    pub(super) fn terms(&mut self, n: u64) -> Expr {
        if n > 1 {
            let left = 1 + self.rng.below(n - 1);
            let op = if self.rng.chance(60) { BinOp::LAnd } else { BinOp::LOr };
            let (a, b) = (self.terms(left), self.terms(n - left));
            return Expr::Bin(op, Box::new(a), Box::new(b));
        }
        let load = |g: &mut Gen| g.place(false, 1);
        let a = match load(self) {
            Some(p) => p,
            None => return Expr::Int(I32, self.rng.below(2)),
        };
        let ty = self.place_type(&a);
        let a = if self.rng.chance(20) { self.expr(ty, 1) } else { Expr::Load(a) };
        if self.rng.chance(10) {
            // The value itself, or its negation.
            return if self.rng.chance(50) { a } else { Expr::Un(UnOp::LNot, Box::new(a)) };
        }
        let b = if self.rng.chance(60) {
            self.constant(ty)
        } else {
            match load(self) {
                Some(p) => Expr::Load(p),
                None => self.constant(ty),
            }
        };
        Expr::Bin(self.rng.pick(&COMPARE), Box::new(a), Box::new(b))
    }

    /// A condition, `percent` times out of a hundred replaced by one of two
    /// to five terms.
    pub(super) fn wider(&mut self, c: Expr, percent: u64) -> Expr {
        self.apart(|g| {
            if !g.rng.chance(percent) {
                return c;
            }
            let n = 2 + g.rng.below(4);
            g.terms(n)
        })
    }

    fn walk(&mut self) -> Walk {
        let ty = match self.rng.below(10) {
            0 => F32,
            1 | 2 => F64,
            _ => self.int_type(),
        };
        let kind = self.rng.pick(&[LoopKind::DoWhile, LoopKind::DoWhile, LoopKind::While, LoopKind::For]);
        let (len, at) = (1 + self.rng.below(12) as u32, 1 + self.rng.below(12) as u32);
        let direct = self.rng.chance(35);
        let sums = (0..self.rng.below(3))
            .map(|_| {
                let ty = if self.rng.chance(25) { self.rng.pick(&[F32, F64]) } else { self.rng.pick(&[U32, U64]) };
                let init = if self.rng.chance(50) { self.constant(ty) } else { self.expr(ty, 1) };
                // Now and then what is loaded: when nothing but the test
                // reads it, the comparison may read memory itself.
                let of = if self.rng.chance(40) { Local::Value } else { Local::Index };
                Sum { ty, init, of, times: self.rng.chance(50) }
            })
            .collect::<Vec<Sum>>();
        let more = self.rng.chance(45).then(|| {
            let n = 1 + self.rng.below(4);
            (self.cond(n, sums.len()), self.rng.chance(30))
        });
        let stop = match self.rng.below(5) {
            0..=2 => {
                if ty.is_float() {
                    Expr::Float(ty, self.rng.pick(&[0.0, 7.0, -1.5, 1e10]))
                } else {
                    let k = self.rng.pick(&[0, 7, 1, 100, u64::MAX]);
                    Expr::Int(ty, if ty.bits() == 64 { k } else { k & ((1 << ty.bits()) - 1) })
                }
            }
            3 => self.constant(ty),
            _ => self.expr(ty, 1),
        };
        Walk {
            ty,
            kind,
            pointer: self.rng.chance(60),
            direct,
            down: self.rng.chance(25),
            len,
            home: self.rng.pick(&[Home::Page, Home::Page, Home::Local, Home::Static]),
            fill: (self.rng.below(40) as u32, self.rng.below(300) as u32),
            other: (at, self.expr(ty, 1)),
            stop,
            wide: if ty.is_float() || self.rng.chance(50) { ty } else { self.rng.pick(&[ty.promote(), I64]) },
            index: self.rng.pick(&[I32, I32, U32, I64, U64, I16]),
            test: if !ty.is_float() && self.rng.chance(15) {
                Going::Bit(self.rng.below(ty.bits() as u64) as u32)
            } else {
                Going::Compare(self.rng.pick(&[BinOp::Ne, BinOp::Ne, BinOp::Ne, BinOp::Lt, BinOp::Gt]))
            },
            more,
            sums,
            after: match self.rng.below(4) {
                0 => Walk::FAR,
                1 => 2,
                2 => 2 | Walk::FAR,
                _ => self.rng.below(32) as u32,
            },
        }
    }

    /// Conditions of the variables of a walk.
    fn cond(&mut self, n: u64, sums: usize) -> Cond {
        if n > 1 {
            let left = 1 + self.rng.below(n - 1);
            let op = if self.rng.chance(50) { BinOp::LAnd } else { BinOp::LOr };
            let (a, b) = (self.cond(left, sums), self.cond(n - left, sums));
            return Cond::Join(op, Box::new(a), Box::new(b));
        }
        let mut locals = vec![Local::Index, Local::Index, Local::Was, Local::Was, Local::Before, Local::Value];
        locals.extend((0..sums).map(Local::Sum));
        let a = self.rng.pick(&locals);
        let b = match self.rng.below(5) {
            0 => Side::Local(self.rng.pick(&locals)),
            1 => {
                let t = self.scalar_type();
                Side::Expr(self.expr(t, 1))
            }
            _ => Side::Expr(Expr::Int(I32, self.rng.below(14))),
        };
        Cond::Term(self.rng.pick(&COMPARE), a, b)
    }

    fn vanish(&mut self) -> Vanish {
        let ty = if self.rng.chance(25) { self.rng.pick(&[F32, F64]) } else { self.int_type() };
        let n = 1 + self.rng.below(3);
        let gone = self.terms(n);
        Vanish {
            ty,
            at: self.rng.below(LEN as u64) as u32,
            store: self.rng.chance(60).then(|| self.expr(ty, 1)),
            gone,
            early: self.rng.chance(50),
            how: self.rng.below(HOWS) as u32,
            form: self.rng.below(FORMS) as u32,
            other: if self.rng.chance(50) { self.constant(ty) } else { self.expr(ty, 1) },
            test: (self.rng.pick(&COMPARE), if self.rng.chance(50) { self.constant(ty) } else { self.expr(ty, 1) }),
            kept: self.rng.chance(60),
        }
    }

    /// `a = *p; f(); if (c) b = *p; else b = a + 1;`: an `if` that only
    /// chooses a value.
    fn choice(&mut self, out: &mut Vec<Stmt>) {
        let vars = self.visible(|v| v.shape == Shape::Scalar && !v.constant);
        let Some(p) = self.place(false, 1) else { return };
        if vars.is_empty() {
            return;
        }
        let (a, b) = (self.rng.pick(&vars), self.rng.pick(&vars));
        let ty = self.place_type(&p);
        out.push(Stmt::Assign(Place::Var(a), None, Expr::Load(p.clone())));
        if self.rng.chance(50)
            && let Some(call) = self.call()
        {
            out.push(call);
        }
        let value = |g: &mut Gen| {
            let read = Expr::Load(if g.rng.chance(60) { p.clone() } else { Place::Var(a) });
            match g.rng.below(6) {
                0 => g.constant(ty),
                1 | 2 => {
                    let op = g.rng.pick(&[BinOp::Add, BinOp::Sub, BinOp::Xor, BinOp::And, BinOp::Or, BinOp::Shl]);
                    Expr::Bin(op, Box::new(read), Box::new(Expr::Int(I32, 1 + g.rng.below(3))))
                }
                3 => Expr::Un(g.rng.pick(&[UnOp::Neg, UnOp::Not]), Box::new(read)),
                _ => read,
            }
        };
        let (x, y) = (value(self), value(self));
        let n = 1 + self.rng.below(4);
        let c = self.terms(n);
        let to = Place::Var(b);
        if self.rng.chance(25) {
            let e = Expr::Cond(Box::new(c), Box::new(x), Box::new(y));
            out.push(Stmt::Assign(to, None, e));
            return;
        }
        let other = if self.rng.chance(50) { vec![Stmt::Assign(to.clone(), None, y)] } else { vec![] };
        out.push(Stmt::If(c, vec![Stmt::Assign(to, None, x)], other));
    }
}

/// The function that takes pages away, and the pages: one that goes away,
/// one never read (what lies between keeps them apart), one the loops walk,
/// and the one after it, taken away by `main`.
pub(super) fn prelude() -> String {
    format!(
        "/* {PROTECT}(p, 0) takes the {PAGE} bytes at p away, {PROTECT}(p, 3) gives them back: ryvex fuzz\n\
         \x20  defines {DEFINE} and links the system call. */\n\
         #ifdef {DEFINE}\n\
         void *{PROTECT}(void *p, int how);\n\
         #else\n\
         static __attribute__((noinline)) void *{PROTECT}(void *p, int how) {{ return how >= 0 ? p : 0; }}\n\
         #endif\n\
         static unsigned char pages[{size}] __attribute__((aligned({PAGE})));\n\
         static __attribute__((noinline)) void take(void *p, int gone) {{ if (gone) {PROTECT}(p, 0); }}\n",
        size = 4 * PAGE,
    )
}

/// The statement of `main` that takes away the page after the one the loops
/// walk.
pub(super) fn fence() -> String {
    format!("{PROTECT}(pages + {}, 0);", 3 * PAGE)
}

impl Writer<'_> {
    fn local(&self, w: &Walk, l: Local) -> Written {
        let (text, ty) = match l {
            Local::Value => ("x".to_string(), w.wide),
            Local::Index => ("i".into(), w.index),
            Local::Was => ("was".into(), w.index),
            Local::Before => ("before".into(), w.wide),
            Local::Sum(n) => match w.sums.get(n) {
                Some(s) => (format!("s{n}"), s.ty),
                // Cut by the reducer.
                None => return Written { text: "0".into(), ty: I32, mag: 1 },
            },
        };
        Written { text, ty, mag: ty.mag() }
    }

    fn cond(&self, w: &Walk, c: &Cond) -> String {
        match c {
            Cond::Term(op, a, b) => {
                let b = match b {
                    Side::Local(l) => self.local(w, *l),
                    Side::Expr(e) => self.expr(e),
                };
                format!("({} {} {})", self.local(w, *a).text, op.sign(), b.text)
            }
            Cond::Join(op, a, b) => format!("({} {} {})", self.cond(w, a), op.sign(), self.cond(w, b)),
        }
    }

    /// A walk; its variables are those of a block of its own.
    pub(super) fn walk(&self, w: &Walk, out: &mut String, pad: &str) {
        let t = w.ty.name();
        let (len, end) = (w.len, w.len + 1);
        let mut line = |text: String| {
            let _ = writeln!(out, "{pad}{text}");
        };
        line("{".into());
        match w.home {
            Home::Page => line(format!(
                "  {t} *w = ({t} *)((unsigned char *){PROTECT}(pages + {}, 3) + {PAGE}) - {end};",
                2 * PAGE
            )),
            Home::Local => line(format!("  {t} w[{}];", len + 2)),
            Home::Static => line(format!("  static {t} w[{}];", len + 2)),
        }
        let (a, b) = w.fill;
        line(format!("  for (int j = 1; j <= {len}; j++) w[j] = ({t})(j * {a} + {b});"));
        if w.other.0 <= len {
            line(format!("  w[{}] = {};", w.other.0, self.convert(self.expr(&w.other.1), w.ty)));
        }
        // What ends the loop: a constant of the type, or a variable.
        let k = match (&w.stop, w.test) {
            (_, Going::Bit(_)) => self.expr(&Expr::Int(w.ty, u64::MAX >> (64 - w.ty.bits()))).text,
            (Expr::Int(ty, _), _) if *ty == w.ty => self.expr(&w.stop).text,
            (Expr::Float(ty, v), _) if *ty == w.ty && !v.is_nan() => self.expr(&w.stop).text,
            (e, _) => {
                line(format!("  {t} k = {};", self.convert(self.expr(e), w.ty)));
                if w.ty.is_float() {
                    // Not a NaN, which nothing is equal to.
                    line("  if (k != k) k = 1;".into());
                }
                "k".into()
            }
        };
        let (first, last) = if w.down { (len, 1) } else { (1, len) };
        line(format!("  w[{last}] = {k};"));
        let start = if w.pointer { 0 } else { first };
        let index = w.index.name();
        if w.pointer {
            line(format!("  {t} *p = w + {first};"));
        }
        line(format!("  {index} i = {start};"));
        let was = w.reads(Local::Was);
        if was {
            line(format!("  {index} was = {start};"));
        }
        for (n, s) in w.sums.iter().enumerate() {
            line(format!("  {} s{n} = {};", s.ty.name(), self.convert(self.expr(&s.init), s.ty)));
        }
        let before = w.reads(Local::Before);
        let step = if w.down { "--" } else { "++" };
        // The test may read memory itself when nothing else reads the value.
        let direct = w.direct && !w.reads(Local::Value) && !before;
        if !direct {
            line(format!("  {} x = 0;", w.wide.name()));
        }
        if before {
            line(format!("  {} before = 0;", w.wide.name()));
        }
        let load = if w.pointer { "*p" } else { "w[i]" };
        // What a turn advances, after its load, but the pointer or the index
        // when the test does it (`stepped`).
        let advance = |stepped: bool| {
            let mut text = String::new();
            for (n, s) in w.sums.iter().enumerate() {
                let y = self.convert(self.local(w, s.of), s.ty);
                let y = if s.ty.is_float() { y } else { format!("({}){y}", s.ty.name()) };
                let _ = match (s.times, s.ty) {
                    (true, F32) => write!(text, "s{n} = s{n} * 0.5f + {y}; "),
                    (true, F64) => write!(text, "s{n} = s{n} * 0.5 + {y}; "),
                    (true, _) => write!(text, "s{n} = s{n} * 3u + {y}; "),
                    (false, _) => write!(text, "s{n} += {y}; "),
                };
            }
            if was {
                text.push_str("was = i; ");
            }
            if w.pointer {
                if !stepped {
                    let _ = write!(text, "p{step}; ");
                }
                text.push_str("i++; ");
            } else if !stepped {
                let _ = write!(text, "i{step}; ");
            }
            text
        };
        // A turn that only reads the index before the test steps it there.
        let stepped = direct && w.kind == LoopKind::DoWhile && (w.pointer || w.more.is_none());
        let x = match (direct, stepped) {
            (false, _) => "x".to_string(),
            (true, false) => load.to_string(),
            (true, true) if w.pointer => format!("*p{step}"),
            (true, true) => format!("w[i{step}]"),
        };
        let test = match w.test {
            Going::Compare(op) => format!("{x} {} {k}", op.sign()),
            Going::Bit(n) => format!("(({x} >> {n}) & 1) == 0"),
        };
        let test = match &w.more {
            None => test,
            // What steps the pointer comes first.
            Some((c, true)) if !stepped => format!("{} && {test}", self.cond(w, c)),
            Some((c, _)) => format!("{test} && {}", self.cond(w, c)),
        };
        let fetch = if before { format!("before = x, x = {load}") } else { format!("x = {load}") };
        match w.kind {
            // A direct load after the advance would read the next element.
            LoopKind::DoWhile if !direct || stepped => {
                line("  do {".into());
                if !direct {
                    line(format!("    {fetch};"));
                }
                line(format!("    {}", advance(stepped)));
                line(format!("  }} while ({test});"));
            }
            LoopKind::For if !direct => {
                line(format!("  for ({fetch}; {test}; {fetch}) {{"));
                line(format!("    {}", advance(false)));
                line("  }".into());
            }
            _ => {
                let head = if direct { test } else { format!("{fetch}, {test}") };
                line(format!("  while ({head}) {{"));
                line(format!("    {}", advance(false)));
                line("  }".into());
            }
        }
        let fold = |v: Written| {
            if v.ty.is_float() {
                format!("  mixf({});", v.text)
            } else {
                format!("  mix((unsigned long long){});", v.text)
            }
        };
        for (n, &l) in Walk::AFTER.iter().enumerate() {
            if w.after >> n & 1 != 0 {
                line(fold(self.local(w, l)));
            }
        }
        if w.pointer && w.after & Walk::FAR != 0 {
            line("  mix((unsigned long long)(long long)(p - w));".into());
        }
        for n in 0..w.sums.len() {
            line(fold(self.local(w, Local::Sum(n))));
        }
        line("}".into());
    }

    /// A page that goes away.
    pub(super) fn vanish(&self, v: &Vanish, out: &mut String, pad: &str) {
        let t = v.ty.name();
        let mut line = |text: String| {
            let _ = writeln!(out, "{pad}{text}");
        };
        // The bytes of each type are its own.
        let place = v.ty as u32 * 64 / (v.ty.bits() / 8) + v.at;
        line("{".into());
        line(format!("  unsigned char *page = {PROTECT}(pages, 3);"));
        line(format!("  {t} *q = ({t} *)page + {place};"));
        let g = format!("  int g = {} != 0;", self.expr(&v.gone).text);
        if let Some(e) = &v.store {
            line(format!("  *q = {};", self.convert(self.expr(e), v.ty)));
        }
        if v.early {
            line(g.clone());
        }
        line(format!("  {t} x = *q;"));
        if !v.early {
            line(g);
        }
        line(match v.how {
            0 => format!("  {PROTECT}(page, g ? 0 : 3);"),
            1 => format!("  {PROTECT}(page, (g - 1) & 3);"),
            2 => format!("  if (g) {PROTECT}(page, 0);"),
            _ => "  take(page, g);".into(),
        });
        let other = self.convert(self.expr(&v.other), v.ty);
        let (op, k) = (v.test.0.sign(), self.expr(&v.test.1).text);
        line(match v.form {
            0 => format!("  {t} r = {other}; if (!g) r = *q;"),
            1 => format!("  {t} r; if (g) r = {other}; else r = *q;"),
            2 => format!("  {t} r = g ? ({t})({other}) : *q;"),
            3 => format!("  {t} r = {other}; if (!g && *q {op} {k}) r = 1;"),
            4 => format!("  {t} r = {other}; if (g || *q {op} {k}) r = 1;"),
            _ if v.ty.is_float() => format!("  {t} r = x; if (!g) r += *q;"),
            _ => {
                let u = v.ty.promote().unsigned().name();
                format!("  {t} r = x; if (!g) r = ({t})(({u})r + ({u})*q);")
            }
        });
        let fold = |x: &str| {
            if v.ty.is_float() { format!("  mixf({x});") } else { format!("  mix((unsigned long long){x});") }
        };
        if v.kept {
            line(fold("x"));
        }
        line(fold("r"));
        line("}".into());
    }
}
