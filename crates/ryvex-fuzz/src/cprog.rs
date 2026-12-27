//! Random C programs, for the comparison with clang ([`crate::llvm`]): from a
//! seed, always the same program, whose behavior the C standard defines
//! whatever the values it computes, so that clang at every level and RYVEX
//! must print the same.
//!
//! A program is a tree ([`Program`]) that [`render`] writes as C. Every
//! guard against undefined behavior is put in by the writer, from the types
//! of the tree, and not by the generator: whatever the reducer ([`reduce`])
//! cuts out or replaces, the program it writes stays defined.
//!
//! What the programs have: integers of 8 to 64 bits, signed and unsigned,
//! `float` and `double`; the integer promotions and the usual arithmetic
//! conversions (`-1 < 0u`...), every operator of C on them, conversions
//! explicit and implicit; global and local scalars, arrays and structures
//! with bit-fields, initialized in part (the rest is zero), `const` and
//! `volatile` globals; pointers to scalars that move between variables (the
//! same memory reached by two names); arrays passed to functions that also
//! reach them by their name; `if`, `for`, `while`, `do`, `switch` with cases
//! that fall through, `break`, `continue`, early `return`; switches with
//! enough cases for a table of jumps ([`tables`]); calls with arguments of
//! every type; loops that compute arrays element by element, which the
//! optimizer computes on vectors ([`sweeps`]); and the shapes of code that
//! miscompilations were found in (see [`shapes`]): loops that test what they just loaded,
//! conditions of several comparisons, `if`s that only choose a value,
//! pages that go away.
//!
//! What they avoid:
//!
//! - Signed overflow: the operations whose result may not fit are done in
//!   the unsigned type of the same width and converted back (a conversion
//!   C leaves to the implementation, which clang and RYVEX do modulo 2^n).
//!   The writer knows a bound of each value (from its type, a bit-field's
//!   width, a constant, a loop counter) and keeps the plain operator where
//!   the result fits.
//! - Division by zero and `MIN / -1`: through functions that return the
//!   dividend then. Shifts by the width or more: the amount is masked, and
//!   a signed value is shifted left in its unsigned type.
//! - Floats converted to integers out of range (and NaN): through functions
//!   that give 0 then; `double` to `float` likewise.
//! - Memory nothing wrote: every variable is initialized where it is
//!   declared; indexes are masked to the length of their array.
//! - Unsequenced side effects: expressions have none; a call is a statement
//!   of its own, its result assigned to a place without an index.
//! - Runs too long: loops run a constant number of times with a counter the
//!   body does not write, nothing recursive, and the steps of a run are
//!   bounded by an estimate.
//! - What depends on the target: plain `char` (only `signed char` and
//!   `unsigned char`), `long` (the 64-bit types are `long long`, as on the
//!   targets of 32 bits), `long double`. Byte order and bit-field layout do
//!   matter (a structure is never read as bytes), but the reference is
//!   clang for the same target anyway.
//!
//! Floats are folded into the checksum by their bits (NaN by a constant),
//! so that a sign of zero or a last bit that differs is seen.

use crate::program::Rng;
use std::fmt::Write;

mod shapes;
mod sweeps;
mod tables;
pub use shapes::{Cond, Going, Home, Local, Side, Sum, Vanish, Walk};
pub use sweeps::{Act, Src, Sweep, Total};
pub use tables::Table;

/// The scalar types of C the programs use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

use CType::*;

const INTS: [CType; 8] = [I8, U8, I16, U16, I32, U32, I64, U64];

impl CType {
    pub fn name(self) -> &'static str {
        match self {
            I8 => "signed char",
            U8 => "unsigned char",
            I16 => "short",
            U16 => "unsigned short",
            I32 => "int",
            U32 => "unsigned int",
            I64 => "long long",
            U64 => "unsigned long long",
            F32 => "float",
            F64 => "double",
        }
    }

    /// The short name of the helpers for this type.
    fn tag(self) -> &'static str {
        match self {
            I8 => "i8",
            U8 => "u8",
            I16 => "i16",
            U16 => "u16",
            I32 => "i32",
            U32 => "u32",
            I64 => "i64",
            U64 => "u64",
            F32 => "f32",
            F64 => "f64",
        }
    }

    pub fn bits(self) -> u32 {
        match self {
            I8 | U8 => 8,
            I16 | U16 => 16,
            I32 | U32 | F32 => 32,
            I64 | U64 | F64 => 64,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, F32 | F64)
    }

    pub fn signed(self) -> bool {
        matches!(self, I8 | I16 | I32 | I64 | F32 | F64)
    }

    /// The type after the integer promotions.
    fn promote(self) -> CType {
        match self {
            I8 | U8 | I16 | U16 => I32,
            t => t,
        }
    }

    fn unsigned(self) -> CType {
        match self {
            I8 => U8,
            I16 => U16,
            I32 => U32,
            I64 => U64,
            t => t,
        }
    }

    /// The bound of the magnitude of its values: |v| <= 2^mag.
    fn mag(self) -> u32 {
        if self.signed() { self.bits() - 1 } else { self.bits() }
    }
}

/// The type of an arithmetic operation on two operands: the usual
/// arithmetic conversions (LP64, two's complement).
pub fn common(a: CType, b: CType) -> CType {
    if a == F64 || b == F64 {
        return F64;
    }
    if a == F32 || b == F32 {
        return F32;
    }
    let (a, b) = (a.promote(), b.promote());
    if a == b {
        a
    } else if a.signed() == b.signed() {
        if a.bits() >= b.bits() { a } else { b }
    } else {
        let (s, u) = if a.signed() { (a, b) } else { (b, a) };
        if u.bits() >= s.bits() { u } else { s }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    LNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Shl,
    Shr,
    And,
    Or,
    Xor,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    LAnd,
    LOr,
}

impl BinOp {
    fn sign(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Rem => "%",
            BinOp::Shl => "<<",
            BinOp::Shr => ">>",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::LAnd => "&&",
            BinOp::LOr => "||",
        }
    }

    fn compare(self) -> bool {
        matches!(self, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne)
    }

    /// Whether it takes integers only.
    fn integer(self) -> bool {
        matches!(self, BinOp::Rem | BinOp::Shl | BinOp::Shr | BinOp::And | BinOp::Or | BinOp::Xor)
    }
}

const ARITH: [BinOp; 10] = [
    BinOp::Add,
    BinOp::Sub,
    BinOp::Mul,
    BinOp::Div,
    BinOp::Rem,
    BinOp::Shl,
    BinOp::Shr,
    BinOp::And,
    BinOp::Or,
    BinOp::Xor,
];
const LOGIC: [BinOp; 8] = [BinOp::Lt, BinOp::Le, BinOp::Gt, BinOp::Ge, BinOp::Eq, BinOp::Ne, BinOp::LAnd, BinOp::LOr];

/// An expression: no side effect, so that it may be written twice.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// An integer of a type, its bits.
    Int(CType, u64),
    Float(CType, f64),
    Load(Place),
    Un(UnOp, Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Cast(CType, Box<Expr>),
}

/// What can be read and written.
#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    /// A scalar variable.
    Var(usize),
    /// An element of an array, or of the array a pointer parameter points
    /// to; the index is masked.
    Elem(usize, Box<Expr>),
    /// A field of a structure variable.
    Field(usize, usize),
    /// A field of an element of an array of structures.
    ElemField(usize, Box<Expr>, usize),
    /// What a pointer variable points to.
    Deref(usize),
}

/// A structure variable, or an element of an array of them.
#[derive(Clone, Debug, PartialEq)]
pub enum Whole {
    Var(usize),
    Elem(usize, Expr),
}

/// What a pointer points to: a scalar, or an element of an array at a
/// constant index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Var(usize),
    Elem(usize, u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Value(Expr),
    /// An array, for a pointer parameter.
    Array(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopKind {
    For,
    While,
    DoWhile,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    /// `place = e`, or `place op= e`.
    Assign(Place, Option<BinOp>, Expr),
    /// `place++` (true) or `place--`.
    Step(Place, bool),
    /// `place = f(args)`, or `f(args)`.
    Call(Option<Place>, usize, Vec<Arg>),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    /// A loop, its counter (a variable of the function), its trips, and
    /// maybe another condition to go on, first or not.
    Loop(LoopKind, usize, u32, Option<(Expr, bool)>, Vec<Stmt>),
    /// `switch`: the cases, each with its body and whether it ends with
    /// `break`, then `default`.
    Switch(Expr, Vec<(u32, Vec<Stmt>, bool)>, Vec<Stmt>),
    Break,
    Continue,
    Return(Expr),
    /// A structure copied whole.
    Copy(Whole, Whole),
    /// A pointer pointed elsewhere.
    Point(usize, Target),
    /// A loop that tests what it loads.
    Walk(Box<Walk>),
    /// A page that goes away.
    Vanish(Box<Vanish>),
    /// A `switch` of many cases.
    Table(Box<Table>),
    /// A loop over arrays, element by element.
    Sweep(Box<Sweep>),
}

/// The shape of a variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Scalar,
    Array(u32),
    /// A structure of [`Program::structs`].
    Struct(usize),
    StructArray(usize, u32),
    /// A pointer to a scalar of its type.
    Pointer,
    /// A parameter pointing to an array of 8.
    ArrayParam,
    /// The counter of a loop: written by its loop only.
    Counter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Global,
    /// A local variable of a function.
    Local(usize),
    /// A parameter of a function.
    Param(usize),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Init {
    None,
    Value(Expr),
    /// The first elements of an array; the rest is zero.
    List(Vec<Expr>),
    /// The first fields of each structure.
    Structs(Vec<Vec<Expr>>),
    Pointer(Target),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Var {
    pub ty: CType,
    pub shape: Shape,
    pub scope: Scope,
    pub init: Init,
    pub constant: bool,
    pub volatile: bool,
    pub is_static: bool,
}

/// A field of a structure: its type, and its width when it is a bit-field
/// (of `int` or `unsigned int`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub ty: CType,
    pub bits: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Func {
    pub ret: CType,
    pub params: Vec<usize>,
    pub locals: Vec<usize>,
    pub body: Vec<Stmt>,
    pub is_static: bool,
}

/// A program: its `main` calls a few of its functions, and after each
/// writes the checksum of what they returned and of every global.
#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub seed: u64,
    pub structs: Vec<Vec<Field>>,
    pub vars: Vec<Var>,
    pub funcs: Vec<Func>,
    /// The calls of `main`.
    pub main: Vec<(usize, Vec<Arg>)>,
    /// The variables the reducer took away: nothing names them any more.
    pub removed: Vec<usize>,
}

/// The bound on the estimated steps of a program.
const MAX_COST: u64 = 40_000;
/// The length of arrays, and of arrays of structures.
const LEN: u32 = 8;
const SLEN: u32 = 4;

struct Gen {
    rng: Rng,
    /// The random numbers of the shapes ([`shapes`]).
    apart: Rng,
    p: Program,
    /// The function being generated, its costs by function.
    func: usize,
    costs: Vec<u64>,
    /// The estimated steps of the function so far, and how many times the
    /// statement being generated runs for one call (the trips of the loops
    /// around it).
    total: u64,
    mult: u64,
    /// Loops and switches around the statement being generated.
    loops: u32,
    switches: u32,
    depth: u32,
    float_percent: u64,
}

/// The program of a seed.
pub fn generate(seed: u64) -> Program {
    let mut g = Gen {
        rng: Rng::new(seed ^ 0xc0de_c0de),
        apart: Rng::new(seed ^ 0x5ba9_e5ba),
        p: Program { seed, structs: vec![], vars: vec![], funcs: vec![], main: vec![], removed: vec![] },
        func: 0,
        costs: vec![],
        total: 0,
        mult: 1,
        loops: 0,
        switches: 0,
        depth: 0,
        float_percent: 0,
    };
    g.float_percent = g.rng.pick(&[0, 5, 10, 25]);
    g.program();
    g.p
}

impl Gen {
    fn int_type(&mut self) -> CType {
        self.rng.pick(&INTS)
    }

    fn scalar_type(&mut self) -> CType {
        if self.rng.chance(self.float_percent) { self.rng.pick(&[F32, F64, F64]) } else { self.int_type() }
    }

    fn add_var(&mut self, var: Var) -> usize {
        self.p.vars.push(var);
        self.p.vars.len() - 1
    }

    fn int_const(&mut self, ty: CType) -> Expr {
        let bits = match self.rng.below(6) {
            0 => 0,
            1 => 1,
            2 => self.rng.below(16),
            3 => u64::MAX - self.rng.below(4),
            4 => 1u64 << self.rng.below(64),
            _ => self.rng.bits(),
        };
        let mask = if ty.bits() == 64 { u64::MAX } else { (1u64 << ty.bits()) - 1 };
        Expr::Int(ty, bits & mask)
    }

    fn float_const(&mut self, ty: CType) -> Expr {
        let v = match self.rng.below(8) {
            0 => 0.0,
            1 => -0.0,
            2 => (self.rng.below(200) as f64 - 100.0) / 4.0,
            3 => 1e10,
            4 => -3.0e9,
            5 => 0.1,
            6 => 1.0 / 3.0,
            _ => (self.rng.bits() >> 11) as f64 / (1u64 << 40) as f64 - 2048.0,
        };
        let v = if ty == F32 { v as f32 as f64 } else { v };
        Expr::Float(ty, v)
    }

    fn constant(&mut self, ty: CType) -> Expr {
        if ty.is_float() { self.float_const(ty) } else { self.int_const(ty) }
    }

    fn struct_type(&mut self) -> Vec<Field> {
        let n = 2 + self.rng.below(5);
        (0..n)
            .map(|_| {
                if self.rng.chance(35) {
                    let ty = self.rng.pick(&[I32, U32]);
                    Field { ty, bits: Some(1 + self.rng.below(31) as u32) }
                } else {
                    Field { ty: self.scalar_type(), bits: None }
                }
            })
            .collect()
    }

    fn struct_init(&mut self, s: usize) -> Vec<Expr> {
        let fields = self.p.structs[s].clone();
        let n = self.rng.below(fields.len() as u64 + 1) as usize;
        fields[..n]
            .iter()
            .map(|f| match f.bits {
                Some(w) => {
                    let v = self.rng.bits() & ((1u64 << (w - 1).max(1)) - 1);
                    Expr::Int(f.ty, v)
                }
                None => self.constant(f.ty),
            })
            .collect()
    }

    fn program(&mut self) {
        for _ in 0..1 + self.rng.below(2) {
            let s = self.struct_type();
            self.p.structs.push(s);
        }
        // Globals.
        for _ in 0..3 + self.rng.below(6) {
            let ty = self.scalar_type();
            let shape = match self.rng.below(10) {
                0..=4 => Shape::Scalar,
                5..=7 => Shape::Array(LEN),
                _ => {
                    let s = self.rng.below(self.p.structs.len() as u64) as usize;
                    if self.rng.chance(50) { Shape::Struct(s) } else { Shape::StructArray(s, SLEN) }
                }
            };
            let init = match shape {
                Shape::Scalar => Init::Value(self.constant(ty)),
                Shape::Array(_) => {
                    let n = self.rng.below(LEN as u64 + 1);
                    Init::List((0..n).map(|_| self.constant(ty)).collect())
                }
                Shape::Struct(s) => Init::Structs(vec![self.struct_init(s)]),
                Shape::StructArray(s, _) => {
                    let n = self.rng.below(SLEN as u64 + 1);
                    Init::Structs((0..n).map(|_| self.struct_init(s)).collect())
                }
                _ => Init::None,
            };
            let constant = matches!(shape, Shape::Scalar | Shape::Array(_)) && self.rng.chance(12);
            let volatile = !constant && self.rng.chance(8);
            let is_static = self.rng.chance(60);
            self.add_var(Var { ty, shape, scope: Scope::Global, init, constant, volatile, is_static });
        }
        // The functions, the last first: each calls only those after it.
        let n = 2 + self.rng.below(5) as usize;
        self.costs = vec![0; n];
        let mut funcs = vec![];
        for _ in 0..n {
            funcs.push(Func { ret: I32, params: vec![], locals: vec![], body: vec![], is_static: true });
        }
        self.p.funcs = funcs;
        for f in (0..n).rev() {
            self.function(f);
        }
        // main: calls of the first functions, as many as the budget allows.
        let mut cost = 0;
        for _ in 0..1 + self.rng.below(4) {
            let f = self.rng.below(n.min(3) as u64) as usize;
            if cost + self.costs[f] > MAX_COST {
                break;
            }
            cost += self.costs[f];
            self.func = usize::MAX;
            let args = self.args(f, true);
            self.p.main.push((f, args));
        }
    }

    fn function(&mut self, f: usize) {
        self.func = f;
        let ret = self.scalar_type();
        let mut params = vec![];
        for _ in 0..self.rng.below(5) {
            let array = self.rng.chance(25);
            let ty = if array { self.int_type() } else { self.scalar_type() };
            let shape = if array { Shape::ArrayParam } else { Shape::Scalar };
            params.push(self.add_var(Var {
                ty,
                shape,
                scope: Scope::Param(f),
                init: Init::None,
                constant: false,
                volatile: false,
                is_static: false,
            }));
        }
        self.p.funcs[f].ret = ret;
        self.p.funcs[f].params = params;
        self.p.funcs[f].is_static = self.rng.chance(70);
        // Locals, each initialized from what is declared before it.
        for _ in 0..1 + self.rng.below(6) {
            let ty = self.scalar_type();
            let shape = match self.rng.below(10) {
                0..=6 => Shape::Scalar,
                7 | 8 => Shape::Array(LEN),
                _ => Shape::Struct(self.rng.below(self.p.structs.len() as u64) as usize),
            };
            let init = match shape {
                Shape::Scalar => Init::Value(self.expr(ty, 2)),
                Shape::Array(_) => {
                    let n = self.rng.below(LEN as u64 + 1);
                    Init::List((0..n).map(|_| self.constant(ty)).collect())
                }
                Shape::Struct(s) => Init::Structs(vec![self.struct_init(s)]),
                _ => Init::None,
            };
            let volatile = self.rng.chance(4);
            let v = self.add_var(Var {
                ty,
                shape,
                scope: Scope::Local(f),
                init,
                constant: false,
                volatile,
                is_static: false,
            });
            self.p.funcs[f].locals.push(v);
        }
        // Pointers to scalars of the same type.
        for _ in 0..self.rng.below(3) {
            let ty = self.scalar_type();
            if let Some(t) = self.pointee(ty) {
                let v = self.add_var(Var {
                    ty,
                    shape: Shape::Pointer,
                    scope: Scope::Local(f),
                    init: Init::Pointer(t),
                    constant: false,
                    volatile: false,
                    is_static: false,
                });
                self.p.funcs[f].locals.push(v);
            }
        }
        self.loops = 0;
        self.switches = 0;
        self.depth = 0;
        self.total = 1;
        self.mult = 1;
        let mut body = {
            let n = 4 + self.rng.below(8) as usize;
            self.block(n)
        };
        let e = self.expr(ret, 3);
        body.push(Stmt::Return(e));
        self.p.funcs[f].body = body;
        self.costs[f] = self.total;
    }

    /// Variables visible in the current function, with a filter.
    fn visible(&self, keep: impl Fn(&Var) -> bool) -> Vec<usize> {
        let f = self.func;
        (0..self.p.vars.len())
            .filter(|&i| {
                let v = &self.p.vars[i];
                let here = match v.scope {
                    Scope::Global => true,
                    Scope::Local(g) | Scope::Param(g) => g == f,
                };
                here && keep(v)
            })
            .collect()
    }

    /// Something a pointer to `ty` may point to.
    fn pointee(&mut self, ty: CType) -> Option<Target> {
        let vars = self.visible(|v| v.ty == ty && !v.constant && !v.volatile);
        let vars: Vec<usize> =
            vars.into_iter().filter(|&i| matches!(self.p.vars[i].shape, Shape::Scalar | Shape::Array(_))).collect();
        if vars.is_empty() {
            return None;
        }
        let v = self.rng.pick(&vars);
        Some(match self.p.vars[v].shape {
            Shape::Array(n) => Target::Elem(v, self.rng.below(n as u64) as u32),
            _ => Target::Var(v),
        })
    }

    /// A place to read (`write` false) or to write.
    fn place(&mut self, write: bool, depth: u32) -> Option<Place> {
        let vars = self.visible(|v| !write || !(v.constant || v.shape == Shape::Counter));
        if vars.is_empty() {
            return None;
        }
        let v = self.rng.pick(&vars);
        let var = &self.p.vars[v];
        Some(match var.shape {
            Shape::Scalar | Shape::Counter => Place::Var(v),
            Shape::Array(_) | Shape::ArrayParam => Place::Elem(v, Box::new(self.index(depth))),
            Shape::Struct(s) => Place::Field(v, self.rng.below(self.p.structs[s].len() as u64) as usize),
            Shape::StructArray(s, _) => {
                let fld = self.rng.below(self.p.structs[s].len() as u64) as usize;
                Place::ElemField(v, Box::new(self.index(depth)), fld)
            }
            Shape::Pointer => Place::Deref(v),
        })
    }

    fn index(&mut self, depth: u32) -> Expr {
        let counters = self.visible(|v| v.shape == Shape::Counter);
        if !counters.is_empty() && self.rng.chance(50) {
            let c = self.rng.pick(&counters);
            Expr::Load(Place::Var(c))
        } else if self.rng.chance(40) {
            Expr::Int(I32, self.rng.below(8))
        } else {
            let t = self.int_type();
            self.expr(t, depth.saturating_sub(1))
        }
    }

    /// An expression, of type `ty` most of the time.
    fn expr(&mut self, ty: CType, depth: u32) -> Expr {
        if depth == 0 || self.rng.chance(20) {
            if self.rng.chance(40) {
                return self.constant(ty);
            }
            return match self.place(false, 0) {
                Some(p) => Expr::Load(p),
                None => self.constant(ty),
            };
        }
        let d = depth - 1;
        match self.rng.below(20) {
            0..=9 => {
                let op = self.rng.pick(&ARITH);
                let (a, b) = if op.integer() || ty.is_float() && self.rng.chance(50) {
                    let (x, y) = (self.operand_type(ty), self.operand_type(ty));
                    (self.expr(x, d), self.expr(y, d))
                } else {
                    let x = self.operand_type(ty);
                    (self.expr(ty, d), self.expr(x, d))
                };
                Expr::Bin(op, Box::new(a), Box::new(b))
            }
            10..=12 => {
                let op = self.rng.pick(&LOGIC);
                let (x, y) = (self.operand_type(ty), self.operand_type(ty));
                Expr::Bin(op, Box::new(self.expr(x, d)), Box::new(self.expr(y, d)))
            }
            13 | 14 => {
                let op = self.rng.pick(&[UnOp::Neg, UnOp::Not, UnOp::LNot]);
                Expr::Un(op, Box::new(self.expr(ty, d)))
            }
            15 | 16 => {
                let from = self.operand_type(ty);
                Expr::Cast(ty, Box::new(self.expr(from, d)))
            }
            _ => {
                let c = self.int_type();
                let other = self.operand_type(ty);
                let c = self.expr(c, d);
                let c = self.wider(c, 15);
                Expr::Cond(Box::new(c), Box::new(self.expr(ty, d)), Box::new(self.expr(other, d)))
            }
        }
    }

    /// The type of an operand of an expression of `ty`: often the same.
    fn operand_type(&mut self, ty: CType) -> CType {
        if self.rng.chance(50) { ty } else { self.scalar_type() }
    }

    fn block(&mut self, n: usize) -> Vec<Stmt> {
        let mut out = vec![];
        for _ in 0..n {
            if let Some(s) = self.stmt() {
                out.push(s);
            }
            self.more(&mut out);
        }
        out
    }

    /// A call of a function after this one, when the budget allows one.
    fn call(&mut self) -> Option<Stmt> {
        let f = self.func;
        let callees: Vec<usize> = (f + 1..self.p.funcs.len()).collect();
        if callees.is_empty() {
            return None;
        }
        let g = self.rng.pick(&callees);
        let cost = self.costs[g] * self.mult;
        if self.total + cost > MAX_COST / 2 {
            return None;
        }
        self.total += cost;
        let args = self.args(g, false);
        // A place without an index: the call may write what an index reads.
        let place = if self.rng.chance(80) {
            let p = self.place(true, 0)?;
            match p {
                Place::Elem(..) | Place::ElemField(..) => None,
                p => Some(p),
            }
        } else {
            None
        };
        Some(Stmt::Call(place, g, args))
    }

    /// A statement; what running it costs is added to `total`.
    fn stmt(&mut self) -> Option<Stmt> {
        self.total += self.mult;
        let nested = self.depth < 3;
        let s = match self.rng.below(24) {
            0..=7 => {
                let p = self.place(true, 2)?;
                let ty = self.place_type(&p);
                let e = self.expr(ty, 3);
                let op = if self.rng.chance(35) { Some(self.rng.pick(&ARITH)) } else { None };
                Stmt::Assign(p, op, e)
            }
            8 => Stmt::Step(self.place(true, 1)?, self.rng.chance(50)),
            9 | 10 => self.call()?,
            11..=13 if nested => {
                let c = self.int_type();
                let c = self.expr(c, 3);
                let c = self.wider(c, 35);
                self.depth += 1;
                let then = {
                    let n = 1 + self.rng.below(4) as usize;
                    self.block(n)
                };
                let other = if self.rng.chance(50) {
                    {
                        let n = 1 + self.rng.below(3) as usize;
                        self.block(n)
                    }
                } else {
                    vec![]
                };
                self.depth -= 1;
                Stmt::If(c, then, other)
            }
            14..=16 if nested => {
                let trips = 1 + self.rng.below(8) as u32;
                let kind = self.rng.pick(&[LoopKind::For, LoopKind::For, LoopKind::While, LoopKind::DoWhile]);
                let counter = self.add_var(Var {
                    ty: I32,
                    shape: Shape::Counter,
                    scope: Scope::Local(self.func),
                    init: Init::Value(Expr::Int(I32, 0)),
                    constant: false,
                    volatile: false,
                    is_static: false,
                });
                self.p.funcs[self.func].locals.push(counter);
                self.depth += 1;
                self.loops += 1;
                self.mult *= trips as u64;
                let body = {
                    let n = 1 + self.rng.below(5) as usize;
                    self.block(n)
                };
                self.mult /= trips as u64;
                self.loops -= 1;
                self.depth -= 1;
                let more = self.apart(|g| {
                    g.rng.chance(25).then(|| {
                        let n = 1 + g.rng.below(4);
                        (g.terms(n), g.rng.chance(40))
                    })
                });
                Stmt::Loop(kind, counter, trips, more, body)
            }
            17 | 18 if nested => {
                let t = self.int_type();
                let e = self.expr(t, 2);
                self.depth += 1;
                self.switches += 1;
                let mut cases = vec![];
                let mut values: Vec<u32> = (0..8).collect();
                for _ in 0..1 + self.rng.below(4) {
                    let i = self.rng.below(values.len() as u64) as usize;
                    let v = values.remove(i);
                    let body = {
                        let n = self.rng.below(3) as usize;
                        self.block(n)
                    };
                    cases.push((v, body, self.rng.chance(70)));
                }
                let default = {
                    let n = self.rng.below(2) as usize;
                    self.block(n)
                };
                self.switches -= 1;
                self.depth -= 1;
                Stmt::Switch(e, cases, default)
            }
            19 if self.loops > 0 => {
                // break or continue, behind a condition.
                let t = self.int_type();
                let c = self.expr(t, 2);
                let s = if self.rng.chance(50) && self.switches == 0 { Stmt::Break } else { Stmt::Continue };
                Stmt::If(c, vec![s], vec![])
            }
            20 if self.depth > 0 => {
                let ty = self.p.funcs[self.func].ret;
                let c = self.int_type();
                let c = self.expr(c, 2);
                Stmt::If(c, vec![Stmt::Return(self.expr(ty, 2))], vec![])
            }
            21 => {
                let structs = self.visible(|v| matches!(v.shape, Shape::Struct(_) | Shape::StructArray(..)));
                if structs.is_empty() {
                    return None;
                }
                let a = self.rng.pick(&structs);
                let s = match self.p.vars[a].shape {
                    Shape::Struct(s) | Shape::StructArray(s, _) => s,
                    _ => unreachable!(),
                };
                let same: Vec<usize> = structs
                    .into_iter()
                    .filter(|&v| matches!(self.p.vars[v].shape, Shape::Struct(t) | Shape::StructArray(t, _) if t == s))
                    .collect();
                let b = self.rng.pick(&same);
                let whole = |g: &mut Gen, v: usize| match g.p.vars[v].shape {
                    Shape::StructArray(..) => Whole::Elem(v, g.index(1)),
                    _ => Whole::Var(v),
                };
                Stmt::Copy(whole(self, a), whole(self, b))
            }
            22 => {
                let ptrs = self.visible(|v| v.shape == Shape::Pointer);
                if ptrs.is_empty() {
                    return None;
                }
                let p = self.rng.pick(&ptrs);
                let t = self.pointee(self.p.vars[p].ty)?;
                Stmt::Point(p, t)
            }
            _ => {
                let p = self.place(true, 2)?;
                let ty = self.place_type(&p);
                let e = self.expr(ty, 2);
                Stmt::Assign(p, None, e)
            }
        };
        Some(s)
    }

    fn args(&mut self, g: usize, from_main: bool) -> Vec<Arg> {
        let params = self.p.funcs[g].params.clone();
        params
            .iter()
            .map(|&p| {
                let v = &self.p.vars[p];
                let ty = v.ty;
                if v.shape == Shape::ArrayParam {
                    // An array of that type (or of the caller's pointer parameters).
                    let f = self.func;
                    let arrays: Vec<usize> = (0..self.p.vars.len())
                        .filter(|&i| {
                            let w = &self.p.vars[i];
                            w.ty == ty
                                && !w.constant
                                && !w.volatile
                                && match (w.shape, w.scope) {
                                    (Shape::Array(LEN), Scope::Global) => true,
                                    (Shape::Array(LEN), Scope::Local(h)) | (Shape::ArrayParam, Scope::Param(h)) => {
                                        h == f && !from_main
                                    }
                                    _ => false,
                                }
                        })
                        .collect();
                    if arrays.is_empty() {
                        // A new global array.
                        let n = self.rng.below(LEN as u64 + 1);
                        let init = Init::List((0..n).map(|_| self.constant(ty)).collect());
                        let a = self.add_var(Var {
                            ty,
                            shape: Shape::Array(LEN),
                            scope: Scope::Global,
                            init,
                            constant: false,
                            volatile: false,
                            is_static: true,
                        });
                        Arg::Array(a)
                    } else {
                        Arg::Array(self.rng.pick(&arrays))
                    }
                } else if from_main {
                    Arg::Value(self.constant(ty))
                } else {
                    let t = self.operand_type(ty);
                    Arg::Value(self.expr(t, 2))
                }
            })
            .collect()
    }

    fn place_type(&self, p: &Place) -> CType {
        place_type(&self.p, p)
    }
}

/// The type of what a place holds (a bit-field: the type of the field).
pub fn place_type(p: &Program, place: &Place) -> CType {
    match place {
        Place::Var(v) | Place::Elem(v, _) | Place::Deref(v) => p.vars[*v].ty,
        Place::Field(v, f) | Place::ElemField(v, _, f) => match p.vars[*v].shape {
            Shape::Struct(s) | Shape::StructArray(s, _) => p.structs[s][*f].ty,
            _ => p.vars[*v].ty,
        },
    }
}

/// The width of the bit-field a place is, if it is one.
fn place_bits(p: &Program, place: &Place) -> Option<u32> {
    match place {
        Place::Field(v, f) | Place::ElemField(v, _, f) => match p.vars[*v].shape {
            Shape::Struct(s) | Shape::StructArray(s, _) => p.structs[s].get(*f).and_then(|f| f.bits),
            _ => None,
        },
        _ => None,
    }
}

/// The helpers every program uses: the checksum, its output, and the
/// guarded operations.
fn prelude() -> String {
    let mut s = String::from(
        "/* Generated by ryvex fuzz --against llvm. */\n\
         #ifdef __ryvex_c__\n\
         #define WRITE(p, n) __ryvex_write(1, p, n)\n\
         #else\n\
         long write(int, const void *, unsigned long);\n\
         #define WRITE(p, n) write(1, p, n)\n\
         #endif\n\
         static unsigned long long crc;\n\
         static void mix(unsigned long long v) { crc = (crc ^ v) * 1099511628211ull; crc ^= crc >> 29; }\n\
         static void mixf(double x) {\n\
         \x20 union { double d; unsigned long long u; } c;\n\
         \x20 c.d = x;\n\
         \x20 mix(x != x ? 7ull : c.u);\n\
         }\n\
         static void out(int p, int k) {\n\
         \x20 char b[24];\n\
         \x20 b[0] = (char)('a' + p / 26 % 26); b[1] = (char)('a' + p % 26); b[2] = ' ';\n\
         \x20 b[3] = (char)('0' + k / 10 % 10); b[4] = (char)('0' + k % 10); b[5] = ' ';\n\
         \x20 for (int i = 0; i < 16; i++) b[6 + i] = \"0123456789abcdef\"[(crc >> (60 - 4 * i)) & 15];\n\
         \x20 b[22] = '\\n';\n\
         \x20 WRITE(b, 23);\n\
         }\n\
         static float d2f(double x) { return x > -3.0e38 && x < 3.0e38 ? (float)x : 0.0f; }\n\
         static double fdiv(double a, double b) { return b == 0 ? a : a / b; }\n\
         static float fdivf(float a, float b) { return b == 0 ? a : a / b; }\n",
    );
    let bounds = [
        (I8, "-129.0", "128.0"),
        (U8, "-1.0", "256.0"),
        (I16, "-32769.0", "32768.0"),
        (U16, "-1.0", "65536.0"),
        (I32, "-2147483649.0", "2147483648.0"),
        (U32, "-1.0", "4294967296.0"),
        (I64, "-9223372036854775809.0", "9223372036854775808.0"),
        (U64, "-1.0", "18446744073709551616.0"),
    ];
    for (t, lo, hi) in bounds {
        // -2^63 - 1 is -2^63 as a double: the bound is then inclusive.
        let lower = if t == I64 { format!("x >= {lo}") } else { format!("x > {lo}") };
        let _ = writeln!(
            s,
            "static {n} f2i_{g}(double x) {{ return {lower} && x < {hi} ? ({n})x : 0; }}",
            n = t.name(),
            g = t.tag()
        );
    }
    for t in [I32, I64] {
        let min = if t == I32 { "(-2147483647 - 1)" } else { "(-9223372036854775807LL - 1)" };
        let _ = writeln!(
            s,
            "static {n} div_{g}({n} a, {n} b) {{ return b == 0 || (a == {min} && b == -1) ? a : a / b; }}\n\
             static {n} rem_{g}({n} a, {n} b) {{ return b == 0 || (a == {min} && b == -1) ? a : a % b; }}",
            n = t.name(),
            g = t.tag()
        );
    }
    for t in [U32, U64] {
        let _ = writeln!(
            s,
            "static {n} div_{g}({n} a, {n} b) {{ return b == 0 ? a : a / b; }}\n\
             static {n} rem_{g}({n} a, {n} b) {{ return b == 0 ? a : a % b; }}",
            n = t.name(),
            g = t.tag()
        );
    }
    s.push_str(&shapes::prelude());
    s
}

/// An expression written: its text, its type, and a bound of the
/// magnitude of its values (|v| <= 2^mag).
struct Written {
    text: String,
    ty: CType,
    mag: u32,
}

struct Writer<'a> {
    p: &'a Program,
    prefix: String,
    /// The return type of the function being written.
    ret: std::cell::Cell<CType>,
}

fn int_text(ty: CType, bits: u64) -> String {
    let v = if ty.signed() {
        let shift = 64 - ty.bits();
        ((bits << shift) as i64) >> shift
    } else {
        bits as i64
    };
    let t = match ty {
        I32 if v == i32::MIN as i64 => "(-2147483647 - 1)".into(),
        I64 if v == i64::MIN => "(-9223372036854775807LL - 1)".into(),
        I32 => format!("{v}"),
        I64 => format!("{v}LL"),
        U32 => format!("{}u", bits as u32),
        U64 => format!("{bits:#x}ull"),
        _ => format!("(({}){v})", ty.name()),
    };
    if t.starts_with('-') { format!("({t})") } else { t }
}

fn float_text(ty: CType, v: f64) -> String {
    let mut t = if ty == F32 { format!("{:?}", v as f32) } else { format!("{v:?}") };
    if !t.contains(['.', 'e']) {
        t.push_str(".0");
    }
    if ty == F32 {
        t.push('f');
    }
    if t.starts_with('-') { format!("({t})") } else { t }
}

/// The magnitude of a constant.
fn const_mag(ty: CType, bits: u64) -> u32 {
    let v = if ty.signed() {
        let shift = 64 - ty.bits();
        (((bits << shift) as i64) >> shift).unsigned_abs()
    } else {
        bits
    };
    64 - v.leading_zeros()
}

impl Writer<'_> {
    fn var(&self, v: usize) -> String {
        let var = &self.p.vars[v];
        let kind = match (var.scope, var.shape) {
            (Scope::Global, _) => "g",
            (Scope::Param(_), _) => "a",
            (_, Shape::Counter) => "i",
            (_, Shape::Pointer) => "p",
            _ => "l",
        };
        format!("{}{kind}{v}", self.prefix)
    }

    fn func(&self, f: usize) -> String {
        format!("{}f{f}", self.prefix)
    }

    fn strukt(&self, s: usize) -> String {
        format!("struct {}S{s}", self.prefix)
    }

    /// An expression as an integer: a float converted with the guard.
    fn int(&self, e: &Expr) -> Written {
        let w = self.expr(e);
        if w.ty.is_float() { Written { text: format!("f2i_i64({})", w.text), ty: I64, mag: 63 } } else { w }
    }

    fn place(&self, p: &Place) -> String {
        match p {
            Place::Var(v) => self.var(*v),
            Place::Elem(v, i) => format!("{}[{} & 7]", self.var(*v), self.int(i).text),
            Place::Field(v, f) => format!("{}.f{f}", self.var(*v)),
            Place::ElemField(v, i, f) => format!("{}[{} & 3].f{f}", self.var(*v), self.int(i).text),
            Place::Deref(v) => format!("(*{})", self.var(*v)),
        }
    }

    fn load(&self, p: &Place) -> Written {
        let ty = place_type(self.p, p);
        let (ty, mag) = match place_bits(self.p, p) {
            // A bit-field narrower than int is promoted to int.
            Some(w) if ty == U32 => (I32, w),
            Some(w) => (I32, w - 1),
            None => match p {
                Place::Var(v) if self.p.vars[*v].shape == Shape::Counter => (I32, 4),
                _ => (ty, ty.mag()),
            },
        };
        Written { text: self.place(p), ty, mag }
    }

    /// `e` converted to `ty` as an assignment converts it, with the guards
    /// of floats.
    fn convert(&self, w: Written, ty: CType) -> String {
        if w.ty.is_float() && !ty.is_float() {
            format!("f2i_{}({})", ty.tag(), w.text)
        } else if w.ty == F64 && ty == F32 {
            format!("d2f({})", w.text)
        } else {
            w.text
        }
    }

    fn expr(&self, e: &Expr) -> Written {
        match e {
            Expr::Int(ty, bits) => Written { text: int_text(*ty, *bits), ty: *ty, mag: const_mag(*ty, *bits) },
            Expr::Float(ty, v) => Written { text: float_text(*ty, *v), ty: *ty, mag: 0 },
            Expr::Load(p) => self.load(p),
            Expr::Un(op, a) => {
                let a = if *op == UnOp::Not { self.int(a) } else { self.expr(a) };
                let ty = if a.ty.is_float() { a.ty } else { a.ty.promote() };
                match op {
                    UnOp::LNot => Written { text: format!("(!{})", a.text), ty: I32, mag: 1 },
                    // ~v is -v - 1 in a signed type, but 2^n - 1 - v in an
                    // unsigned one: ~0u is as large as the type allows.
                    UnOp::Not => {
                        let mag = if ty.signed() { (a.mag + 1).min(ty.mag()) } else { ty.mag() };
                        Written { text: format!("(~{})", a.text), ty, mag }
                    }
                    UnOp::Neg if ty.is_float() || !ty.signed() || a.mag < ty.bits() - 1 => {
                        Written { text: format!("(-{})", a.text), ty, mag: if ty.signed() { a.mag } else { ty.mag() } }
                    }
                    UnOp::Neg => Written {
                        text: format!("(({})(0 - ({}){}))", ty.name(), ty.unsigned().name(), a.text),
                        ty,
                        mag: ty.mag(),
                    },
                }
            }
            Expr::Cast(ty, a) => {
                let a = self.expr(a);
                let mag = if ty.is_float() {
                    0
                } else if a.ty.is_float() {
                    ty.mag()
                } else if ty.signed() {
                    a.mag.min(ty.mag())
                } else if a.ty.signed() {
                    ty.mag()
                } else {
                    a.mag.min(ty.mag())
                };
                let text = if a.ty.is_float() && !ty.is_float() || a.ty == F64 && *ty == F32 {
                    self.convert(a, *ty)
                } else {
                    format!("(({}){})", ty.name(), a.text)
                };
                Written { text, ty: *ty, mag }
            }
            Expr::Cond(c, a, b) => {
                let c = self.expr(c);
                let (a, b) = (self.expr(a), self.expr(b));
                let ty = common(a.ty, b.ty);
                let mag = if ty.is_float() {
                    0
                } else if !ty.signed() && (a.ty.signed() || b.ty.signed()) {
                    ty.mag()
                } else {
                    a.mag.max(b.mag).min(ty.mag())
                };
                Written { text: format!("({} ? {} : {})", c.text, a.text, b.text), ty, mag }
            }
            Expr::Bin(op, a, b) => self.binary(*op, a, b),
        }
    }

    fn binary(&self, op: BinOp, a: &Expr, b: &Expr) -> Written {
        let (a, b) = if op.integer() { (self.int(a), self.int(b)) } else { (self.expr(a), self.expr(b)) };
        if op.compare() || matches!(op, BinOp::LAnd | BinOp::LOr) {
            return Written { text: format!("({} {} {})", a.text, op.sign(), b.text), ty: I32, mag: 1 };
        }
        if matches!(op, BinOp::Shl | BinOp::Shr) {
            let ty = a.ty.promote();
            let amount = format!("({} & {})", b.text, ty.bits() - 1);
            if op == BinOp::Shr {
                let mag = if ty.signed() { a.mag } else { ty.mag() };
                return Written { text: format!("({} >> {amount})", a.text), ty, mag };
            }
            if !ty.signed() {
                return Written { text: format!("({} << {amount})", a.text), ty, mag: ty.mag() };
            }
            return Written {
                text: format!("(({})(({}){} << {amount}))", ty.name(), ty.unsigned().name(), a.text),
                ty,
                mag: ty.mag(),
            };
        }
        let ty = common(a.ty, b.ty);
        if ty.is_float() {
            let text = if op == BinOp::Div {
                if ty == F32 {
                    format!("fdivf({}, {})", a.text, b.text)
                } else {
                    format!("fdiv({}, {})", a.text, b.text)
                }
            } else {
                format!("({} {} {})", a.text, op.sign(), b.text)
            };
            return Written { text, ty, mag: 0 };
        }
        // The magnitudes of the operands converted to the common type.
        let conv = |w: &Written| if !ty.signed() && w.ty.signed() { ty.mag() } else { w.mag.min(ty.mag()) };
        let (ma, mb) = (conv(&a), conv(&b));
        match op {
            BinOp::Div | BinOp::Rem => {
                // |a / b| and |a % b| are at most |a|, which is also what a
                // division by zero gives.
                let mag = if ty.signed() { ma } else { ty.mag() };
                let name = if op == BinOp::Div { "div" } else { "rem" };
                Written { text: format!("{name}_{}({}, {})", ty.tag(), a.text, b.text), ty, mag }
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let mag = if ty.signed() { (ma.max(mb) + 1).min(ty.mag()) } else { ty.mag() };
                Written { text: format!("({} {} {})", a.text, op.sign(), b.text), ty, mag }
            }
            _ => {
                let mag = match op {
                    BinOp::Mul => ma + mb,
                    _ => ma.max(mb) + 1,
                };
                if !ty.signed() {
                    Written { text: format!("({} {} {})", a.text, op.sign(), b.text), ty, mag: ty.mag() }
                } else if mag < ty.bits() - 1 {
                    Written { text: format!("({} {} {})", a.text, op.sign(), b.text), ty, mag }
                } else {
                    let u = ty.unsigned().name();
                    Written {
                        text: format!("(({})(({u}){} {} ({u}){}))", ty.name(), a.text, op.sign(), b.text),
                        ty,
                        mag: ty.mag(),
                    }
                }
            }
        }
    }

    /// A statement, with the indentation given.
    fn stmt(&self, s: &Stmt, out: &mut String, ind: usize) {
        let pad = "  ".repeat(ind);
        match s {
            Stmt::Assign(place, op, e) => {
                let ty = place_type(self.p, place);
                let target = self.place(place);
                let w = self.expr(e);
                let bits = place_bits(self.p, place);
                // The compound operator where it is defined whatever the
                // values; else the operation written out.
                let plain = op.is_some_and(|op| {
                    let lt = if bits.is_some() { I32 } else { ty };
                    let ct = common(lt, w.ty);
                    match op {
                        BinOp::Add | BinOp::Sub | BinOp::Mul => {
                            (ty.is_float() || !w.ty.is_float())
                                && (ct.is_float() || !ct.signed() || {
                                    let ml = bits.unwrap_or(lt.mag());
                                    let m = if op == BinOp::Mul { ml + w.mag } else { ml.max(w.mag) + 1 };
                                    m < ct.bits() - 1
                                })
                        }
                        BinOp::And | BinOp::Or | BinOp::Xor => !ty.is_float() && !w.ty.is_float(),
                        _ => false,
                    }
                });
                match op {
                    Some(o) if plain => {
                        let _ = writeln!(out, "{pad}{target} {}= {};", o.sign(), w.text);
                    }
                    Some(o) => {
                        let e = Expr::Bin(*o, Box::new(Expr::Load(place.clone())), Box::new(e.clone()));
                        let w = self.expr(&e);
                        let _ = writeln!(out, "{pad}{target} = {};", self.convert(w, ty));
                    }
                    None => {
                        let _ = writeln!(out, "{pad}{target} = {};", self.convert(w, ty));
                    }
                }
            }
            Stmt::Step(place, up) => {
                let ty = place_type(self.p, place);
                let target = self.place(place);
                let sign = if *up { "++" } else { "--" };
                let narrow = ty.bits() < 32 || ty.is_float() || !ty.signed() || place_bits(self.p, place).is_some();
                if narrow {
                    let _ = writeln!(out, "{pad}{target}{sign};");
                } else {
                    let u = ty.unsigned().name();
                    let _ = writeln!(out, "{pad}{target} = ({})(({u}){target} {} 1);", ty.name(), &sign[..1]);
                }
            }
            Stmt::Call(place, f, args) => {
                let call = self.call(*f, args);
                match place {
                    Some(p) => {
                        let ret = self.p.funcs.get(*f).map_or(I32, |f| f.ret);
                        let ty = place_type(self.p, p);
                        let w = Written { text: call, ty: ret, mag: ret.mag() };
                        let _ = writeln!(out, "{pad}{} = {};", self.place(p), self.convert(w, ty));
                    }
                    None => {
                        let _ = writeln!(out, "{pad}{call};");
                    }
                }
            }
            Stmt::If(c, then, other) => {
                let _ = writeln!(out, "{pad}if ({}) {{", self.expr(c).text);
                self.block(then, out, ind + 1);
                if other.is_empty() {
                    let _ = writeln!(out, "{pad}}}");
                } else {
                    let _ = writeln!(out, "{pad}}} else {{");
                    self.block(other, out, ind + 1);
                    let _ = writeln!(out, "{pad}}}");
                }
            }
            Stmt::Loop(kind, c, trips, more, body) => {
                let i = self.var(*c);
                let test = match more {
                    None => format!("{i} < {trips}"),
                    Some((e, true)) => format!("{} && {i} < {trips}", self.expr(e).text),
                    Some((e, false)) => format!("{i} < {trips} && {}", self.expr(e).text),
                };
                match kind {
                    LoopKind::For => {
                        let _ = writeln!(out, "{pad}for ({i} = 0; {test}; {i}++) {{");
                        self.block(body, out, ind + 1);
                        let _ = writeln!(out, "{pad}}}");
                    }
                    LoopKind::While => {
                        let _ = writeln!(out, "{pad}{i} = 0;\n{pad}while ({test}) {{\n{pad}  {i}++;");
                        self.block(body, out, ind + 1);
                        let _ = writeln!(out, "{pad}}}");
                    }
                    LoopKind::DoWhile => {
                        let _ = writeln!(out, "{pad}{i} = 0;\n{pad}do {{\n{pad}  {i}++;");
                        self.block(body, out, ind + 1);
                        let _ = writeln!(out, "{pad}}} while ({test});");
                    }
                }
            }
            Stmt::Switch(e, cases, default) => {
                let w = self.int(e);
                let _ = writeln!(out, "{pad}switch ({} & 7) {{", w.text);
                for (v, body, brk) in cases {
                    let _ = writeln!(out, "{pad}case {v}: {{");
                    self.block(body, out, ind + 1);
                    if *brk {
                        let _ = writeln!(out, "{pad}  break;");
                    }
                    let _ = writeln!(out, "{pad}}}");
                }
                let _ = writeln!(out, "{pad}default: {{");
                self.block(default, out, ind + 1);
                let _ = writeln!(out, "{pad}}}\n{pad}}}");
            }
            Stmt::Break => {
                let _ = writeln!(out, "{pad}break;");
            }
            Stmt::Continue => {
                let _ = writeln!(out, "{pad}continue;");
            }
            Stmt::Return(e) => {
                let w = self.expr(e);
                let _ = writeln!(out, "{pad}return {};", self.convert(w, self.ret.get()));
            }
            Stmt::Copy(a, b) => {
                let _ = writeln!(out, "{pad}{} = {};", self.whole(a), self.whole(b));
            }
            Stmt::Point(p, t) => {
                let _ = writeln!(out, "{pad}{} = {};", self.var(*p), self.target(t));
            }
            Stmt::Walk(w) => self.walk(w, out, &pad),
            Stmt::Vanish(v) => self.vanish(v, out, &pad),
            Stmt::Sweep(s) => self.sweep(s, out, &pad),
            Stmt::Table(t) => self.table(t, out, ind),
        }
    }

    fn whole(&self, w: &Whole) -> String {
        match w {
            Whole::Var(v) => self.var(*v),
            Whole::Elem(v, i) => format!("{}[{} & 3]", self.var(*v), self.int(i).text),
        }
    }

    fn target(&self, t: &Target) -> String {
        match t {
            Target::Var(v) => format!("&{}", self.var(*v)),
            Target::Elem(v, i) => format!("&{}[{i}]", self.var(*v)),
        }
    }

    fn call(&self, f: usize, args: &[Arg]) -> String {
        let params = self.p.funcs.get(f).map(|f| f.params.as_slice()).unwrap_or(&[]);
        let list: Vec<String> = args
            .iter()
            .zip(params)
            .map(|(a, &p)| match a {
                Arg::Array(v) => self.var(*v),
                Arg::Value(e) => self.convert(self.expr(e), self.p.vars[p].ty),
            })
            .collect();
        format!("{}({})", self.func(f), list.join(", "))
    }

    fn block(&self, body: &[Stmt], out: &mut String, ind: usize) {
        for s in body {
            self.stmt(s, out, ind);
        }
    }

    /// The declaration of a variable, with its initializer.
    fn decl(&self, v: usize) -> String {
        let var = &self.p.vars[v];
        let mut d = String::new();
        if var.is_static && var.scope == Scope::Global {
            d.push_str("static ");
        }
        if var.constant {
            d.push_str("const ");
        }
        if var.volatile {
            d.push_str("volatile ");
        }
        let name = self.var(v);
        let list = |items: &[Expr], ty: CType| {
            let items: Vec<String> = items.iter().map(|e| self.convert(self.expr(e), ty)).collect();
            if items.is_empty() { "{0}".to_string() } else { format!("{{{}}}", items.join(", ")) }
        };
        let fields = |s: usize, items: &[Expr]| {
            let items: Vec<String> =
                items.iter().zip(&self.p.structs[s]).map(|(e, f)| self.convert(self.expr(e), f.ty)).collect();
            if items.is_empty() { "{0}".to_string() } else { format!("{{{}}}", items.join(", ")) }
        };
        match (var.shape, &var.init) {
            (Shape::Scalar | Shape::Counter, Init::Value(e)) => {
                let _ = write!(d, "{} {name} = {}", var.ty.name(), self.convert(self.expr(e), var.ty));
            }
            (Shape::Array(n), Init::List(items)) => {
                let _ = write!(d, "{} {name}[{n}] = {}", var.ty.name(), list(items, var.ty));
            }
            (Shape::Struct(s), Init::Structs(items)) => {
                let first = items.first().map_or("{0}".to_string(), |i| fields(s, i));
                let _ = write!(d, "{} {name} = {first}", self.strukt(s));
            }
            (Shape::StructArray(s, n), Init::Structs(items)) => {
                let items: Vec<String> = items.iter().map(|i| fields(s, i)).collect();
                let items = if items.is_empty() { "{0}".to_string() } else { items.join(", ") };
                let _ = write!(d, "{} {name}[{n}] = {{{items}}}", self.strukt(s));
            }
            (Shape::Pointer, Init::Pointer(t)) => {
                let _ = write!(d, "{} *{name} = {}", var.ty.name(), self.target(t));
            }
            (Shape::Scalar | Shape::Counter, _) => {
                let _ = write!(d, "{} {name} = 0", var.ty.name());
            }
            (Shape::Array(n), _) => {
                let _ = write!(d, "{} {name}[{n}] = {{0}}", var.ty.name());
            }
            (Shape::Struct(s), _) => {
                let _ = write!(d, "{} {name} = {{0}}", self.strukt(s));
            }
            (Shape::StructArray(s, n), _) => {
                let _ = write!(d, "{} {name}[{n}] = {{{{0}}}}", self.strukt(s));
            }
            (Shape::Pointer, _) | (Shape::ArrayParam, _) => {
                let _ = write!(d, "{} *{name} = 0", var.ty.name());
            }
        }
        d.push(';');
        d
    }

    /// Folds a variable into the checksum.
    fn fold(&self, v: usize, out: &mut String, pad: &str) {
        let var = &self.p.vars[v];
        let name = self.var(v);
        let one = |out: &mut String, text: String, ty: CType| {
            let _ = if ty.is_float() {
                writeln!(out, "{pad}mixf({text});")
            } else {
                writeln!(out, "{pad}mix((unsigned long long){text});")
            };
        };
        match var.shape {
            Shape::Scalar | Shape::Counter => one(out, name, var.ty),
            Shape::Array(n) => {
                for i in 0..n {
                    one(out, format!("{name}[{i}]"), var.ty);
                }
            }
            Shape::Struct(s) => {
                for (f, field) in self.p.structs[s].iter().enumerate() {
                    one(out, format!("{name}.f{f}"), field.ty);
                }
            }
            Shape::StructArray(s, n) => {
                for i in 0..n {
                    for (f, field) in self.p.structs[s].iter().enumerate() {
                        one(out, format!("{name}[{i}].f{f}"), field.ty);
                    }
                }
            }
            Shape::Pointer => one(out, format!("(*{name})"), var.ty),
            Shape::ArrayParam => {}
        }
    }

    fn program(&self, index: usize, out: &mut String) {
        let p = self.p;
        for (s, fields) in p.structs.iter().enumerate() {
            let _ = writeln!(out, "{} {{", self.strukt(s));
            for (i, f) in fields.iter().enumerate() {
                match f.bits {
                    Some(w) => {
                        let _ = writeln!(out, "  {} f{i} : {w};", f.ty.name());
                    }
                    None => {
                        let _ = writeln!(out, "  {} f{i};", f.ty.name());
                    }
                }
            }
            let _ = writeln!(out, "}};");
        }
        for v in 0..p.vars.len() {
            if p.vars[v].scope == Scope::Global && !p.removed.contains(&v) {
                let _ = writeln!(out, "{}", self.decl(v));
            }
        }
        let signature = |f: usize| {
            let func = &p.funcs[f];
            let params: Vec<String> = func
                .params
                .iter()
                .map(|&v| {
                    let var = &p.vars[v];
                    if var.shape == Shape::ArrayParam {
                        format!("{} *{}", var.ty.name(), self.var(v))
                    } else {
                        format!("{} {}", var.ty.name(), self.var(v))
                    }
                })
                .collect();
            let params = if params.is_empty() { "void".to_string() } else { params.join(", ") };
            format!("{}{} {}({params})", if func.is_static { "static " } else { "" }, func.ret.name(), self.func(f))
        };
        for f in 0..p.funcs.len() {
            let _ = writeln!(out, "{};", signature(f));
        }
        for (f, func) in p.funcs.iter().enumerate() {
            self.ret.set(func.ret);
            let _ = writeln!(out, "{} {{", signature(f));
            for &v in func.locals.iter().filter(|v| !p.removed.contains(v)) {
                let _ = writeln!(out, "  {}", self.decl(v));
            }
            // The locals are folded into the checksum before the last
            // return (the early ones skip it).
            let (last, body) = match func.body.split_last() {
                Some((last @ Stmt::Return(_), body)) => (Some(last), body),
                _ => (None, func.body.as_slice()),
            };
            self.block(body, out, 1);
            for &v in func.locals.iter().filter(|v| !p.removed.contains(v)) {
                self.fold(v, out, "  ");
            }
            match last {
                Some(last) => self.stmt(last, out, 1),
                None => {
                    let _ = writeln!(out, "  return 0;");
                }
            }
            let _ = writeln!(out, "}}");
        }
        let _ = writeln!(out, "static int {}main(void) {{\n  crc = {:#x}ull;", self.prefix, p.seed);
        let _ = writeln!(out, "  {}", shapes::fence());
        for (k, (f, args)) in p.main.iter().enumerate() {
            let ret = p.funcs.get(*f).map_or(I32, |f| f.ret);
            let call = self.call(*f, args);
            if ret.is_float() {
                let _ = writeln!(out, "  mixf({call});");
            } else {
                let _ = writeln!(out, "  mix((unsigned long long){call});");
            }
            for v in 0..p.vars.len() {
                if p.vars[v].scope == Scope::Global && !p.vars[v].constant && !p.removed.contains(&v) {
                    self.fold(v, out, "  ");
                }
            }
            let _ = writeln!(out, "  out({index}, {k});");
        }
        let _ = writeln!(out, "  out({index}, 99);\n  return (int)(crc & 0x7f);\n}}");
    }
}

/// The C text of programs run one after the other: each has its own names
/// (`p0_`, `p1_`...); `main` runs them in turn and returns what they
/// returned, combined. A program writes a line after each call of its
/// `main`: its letters, the call, the checksum.
pub fn render(programs: &[&Program]) -> String {
    let mut out = prelude();
    for (i, p) in programs.iter().enumerate() {
        let w = Writer { p, prefix: format!("p{i}_"), ret: std::cell::Cell::new(I32) };
        let _ = writeln!(out, "\n/* seed {} */", p.seed);
        w.program(i, &mut out);
    }
    out.push_str("\nint main(void) {\n  int r = 0;\n");
    for i in 0..programs.len() {
        let _ = writeln!(out, "  r ^= p{i}_main();");
    }
    out.push_str("  return r;\n}\n");
    out
}

impl Program {
    /// The C text of the program alone.
    pub fn text(&self) -> String {
        render(&[self])
    }

    /// The number of statements and expressions: what the reducer shrinks.
    pub fn size(&self) -> usize {
        let mut n = 0;
        let mut p = self.clone();
        visit_exprs(&mut p, &mut |_| {
            n += 1;
            false
        });
        let mut s = 0;
        visit_blocks(&mut p, &mut |b| {
            s += b.len();
            for x in b.iter() {
                s += match x {
                    Stmt::Walk(w) => w.size(),
                    Stmt::Vanish(v) => v.size(),
                    Stmt::Sweep(s) => s.size(),
                    Stmt::Table(t) => t.cases.len() + t.default.is_some() as usize,
                    Stmt::Loop(_, _, _, Some(_), _) => 1,
                    _ => 0,
                };
            }
            false
        });
        n + s + self.funcs.len()
    }
}

/// Calls `f` on every expression, outer before inner, until it returns true.
fn visit_exprs(p: &mut Program, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
    fn expr(e: &mut Expr, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        if f(e) {
            return true;
        }
        match e {
            Expr::Int(..) | Expr::Float(..) => false,
            Expr::Load(p) => place(p, f),
            Expr::Un(_, a) | Expr::Cast(_, a) => expr(a, f),
            Expr::Bin(_, a, b) => expr(a, f) || expr(b, f),
            Expr::Cond(c, a, b) => expr(c, f) || expr(a, f) || expr(b, f),
        }
    }
    fn place(p: &mut Place, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        match p {
            Place::Elem(_, i) | Place::ElemField(_, i, _) => expr(i, f),
            _ => false,
        }
    }
    fn stmts(b: &mut [Stmt], f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        for s in b {
            let done = match s {
                Stmt::Assign(p, _, e) => place(p, f) || expr(e, f),
                Stmt::Step(p, _) => place(p, f),
                Stmt::Call(p, _, args) => {
                    p.as_mut().is_some_and(|p| place(p, f))
                        || args.iter_mut().any(|a| if let Arg::Value(e) = a { expr(e, f) } else { false })
                }
                Stmt::If(c, a, b) => expr(c, f) || stmts(a, f) || stmts(b, f),
                Stmt::Loop(_, _, _, more, b) => more.as_mut().is_some_and(|m| expr(&mut m.0, f)) || stmts(b, f),
                Stmt::Walk(w) => w.exprs(&mut |e| expr(e, f)),
                Stmt::Vanish(v) => v.exprs(&mut |e| expr(e, f)),
                Stmt::Sweep(s) => s.exprs(&mut |e| expr(e, f)),
                Stmt::Table(t) => {
                    expr(&mut t.of, f)
                        || t.cases.iter_mut().any(|c| stmts(&mut c.1, f))
                        || t.default.as_mut().is_some_and(|d| stmts(&mut d.0, f))
                }
                Stmt::Switch(e, cases, d) => expr(e, f) || cases.iter_mut().any(|c| stmts(&mut c.1, f)) || stmts(d, f),
                Stmt::Return(e) => expr(e, f),
                Stmt::Copy(a, b) => {
                    let mut one = |w: &mut Whole| if let Whole::Elem(_, i) = w { expr(i, f) } else { false };
                    one(a) || one(b)
                }
                Stmt::Break | Stmt::Continue | Stmt::Point(..) => false,
            };
            if done {
                return true;
            }
        }
        false
    }
    for v in &mut p.vars {
        let done = match &mut v.init {
            Init::Value(e) => expr(e, f),
            Init::List(items) => items.iter_mut().any(|e| expr(e, f)),
            Init::Structs(items) => items.iter_mut().flatten().any(|e| expr(e, f)),
            _ => false,
        };
        if done {
            return true;
        }
    }
    for func in &mut p.funcs {
        if stmts(&mut func.body, f) {
            return true;
        }
    }
    p.main.iter_mut().any(|(_, args)| args.iter_mut().any(|a| if let Arg::Value(e) = a { expr(e, f) } else { false }))
}

/// Calls `f` on every list of statements, until it returns true.
fn visit_blocks(p: &mut Program, f: &mut dyn FnMut(&mut Vec<Stmt>) -> bool) -> bool {
    fn block(b: &mut Vec<Stmt>, f: &mut dyn FnMut(&mut Vec<Stmt>) -> bool) -> bool {
        if f(b) {
            return true;
        }
        for s in b.iter_mut() {
            let done = match s {
                Stmt::If(_, a, c) => block(a, f) || block(c, f),
                Stmt::Loop(_, _, _, _, b) => block(b, f),
                Stmt::Switch(_, cases, d) => cases.iter_mut().any(|c| block(&mut c.1, f)) || block(d, f),
                Stmt::Table(t) => {
                    t.cases.iter_mut().any(|c| block(&mut c.1, f))
                        || t.default.as_mut().is_some_and(|d| block(&mut d.0, f))
                }
                _ => false,
            };
            if done {
                return true;
            }
        }
        false
    }
    p.funcs.iter_mut().any(|func| block(&mut func.body, f))
}

/// The `n`-th expression replaced by its `k`-th simpler form: 0, 1, then
/// each of its operands. `None` when there is no such form.
fn simplify_expr(p: &Program, n: usize, k: usize) -> Option<Program> {
    let mut q = p.clone();
    let mut i = 0;
    let mut changed = false;
    visit_exprs(&mut q, &mut |e| {
        if i != n {
            i += 1;
            return false;
        }
        let ty = match e {
            Expr::Int(t, _) | Expr::Float(t, _) | Expr::Cast(t, _) => *t,
            _ => I32,
        };
        let mut forms: Vec<Expr> = vec![];
        if !matches!(e, Expr::Int(_, 0)) && !matches!(e, Expr::Float(_, 0.0)) {
            forms.push(if ty.is_float() { Expr::Float(ty, 0.0) } else { Expr::Int(ty, 0) });
        }
        if !matches!(e, Expr::Int(_, 0 | 1)) && !matches!(e, Expr::Float(..)) {
            forms.push(Expr::Int(if ty.is_float() { I32 } else { ty }, 1));
        }
        match e {
            Expr::Un(_, a) | Expr::Cast(_, a) => forms.push((**a).clone()),
            Expr::Bin(_, a, b) => forms.extend([(**a).clone(), (**b).clone()]),
            Expr::Cond(c, a, b) => forms.extend([(**a).clone(), (**b).clone(), (**c).clone()]),
            Expr::Load(Place::Elem(_, i) | Place::ElemField(_, i, _)) if !matches!(**i, Expr::Int(..)) => {
                let mut simpler = e.clone();
                if let Expr::Load(Place::Elem(_, i) | Place::ElemField(_, i, _)) = &mut simpler {
                    **i = Expr::Int(I32, 0);
                }
                forms.push(simpler);
            }
            _ => {}
        }
        if let Some(form) = forms.into_iter().nth(k) {
            *e = form;
            changed = true;
        }
        i += 1;
        true
    });
    changed.then_some(q)
}

/// The `n`-th statement (counted over every list) removed (`k` = 0) or
/// replaced by a simpler form: what an `if` runs, the body of a loop run
/// once, a `switch` without its cases, a call without its result, a walk
/// that carries less.
fn simplify_stmt(p: &Program, n: usize, k: usize) -> Option<Program> {
    let mut q = p.clone();
    let mut i = 0;
    let mut changed = false;
    visit_blocks(&mut q, &mut |b| {
        if n >= i + b.len() {
            i += b.len();
            return false;
        }
        let at = n - i;
        let forms: Vec<Vec<Stmt>> = match &b[at] {
            Stmt::If(_, a, c) => vec![vec![], a.clone(), c.clone()],
            Stmt::Loop(kind, c, trips, more, body) => {
                let mut forms = vec![vec![], body.clone()];
                if more.is_some() {
                    forms.push(vec![Stmt::Loop(*kind, *c, *trips, None, body.clone())]);
                }
                if *trips > 1 {
                    forms.push(vec![Stmt::Loop(*kind, *c, 1, more.clone(), body.clone())]);
                }
                forms
            }
            Stmt::Walk(w) => {
                let forms = w.simpler().into_iter().map(|w| vec![Stmt::Walk(Box::new(w))]);
                std::iter::once(vec![]).chain(forms).collect()
            }
            Stmt::Vanish(v) => {
                let forms = v.simpler().into_iter().map(|v| vec![Stmt::Vanish(Box::new(v))]);
                std::iter::once(vec![]).chain(forms).collect()
            }
            Stmt::Sweep(s) => {
                let forms = s.simpler().into_iter().map(|s| vec![Stmt::Sweep(Box::new(s))]);
                std::iter::once(vec![]).chain(forms).collect()
            }
            Stmt::Table(t) => t.simpler(),
            Stmt::Switch(e, cases, d) => {
                let mut forms = vec![vec![], d.clone()];
                for c in cases {
                    forms.push(c.1.clone());
                }
                if !cases.is_empty() {
                    forms.push(vec![Stmt::Switch(e.clone(), vec![], d.clone())]);
                }
                forms
            }
            Stmt::Call(Some(_), f, args) => vec![vec![], vec![Stmt::Call(None, *f, args.clone())]],
            Stmt::Assign(place, Some(_), e) => vec![vec![], vec![Stmt::Assign(place.clone(), None, e.clone())]],
            Stmt::Return(_) => vec![],
            _ => vec![vec![]],
        };
        if let Some(form) = forms.into_iter().nth(k) {
            b.splice(at..at + 1, form);
            changed = true;
        }
        true
    });
    changed.then_some(q)
}

/// The functions no call reaches, removed (their bodies emptied to a
/// return), and the calls of `main` one by one.
fn simplify_program(p: &Program, k: usize) -> Option<Program> {
    let mut q = p.clone();
    if k < q.main.len() {
        if q.main.len() == 1 {
            return None;
        }
        q.main.remove(k);
        return Some(q);
    }
    let k = k - q.main.len();
    // A function's body reduced to its return.
    let f = k;
    let func = q.funcs.get_mut(f)?;
    if func.body.len() <= 1 {
        return None;
    }
    let ret = func.body.pop().filter(|s| matches!(s, Stmt::Return(_)));
    func.body = ret.into_iter().collect();
    Some(q)
}

/// The initializers of the variables, replaced by fewer or by zeros.
fn simplify_init(p: &Program, n: usize) -> Option<Program> {
    let mut q = p.clone();
    let v = q.vars.get_mut(n)?;
    match &mut v.init {
        Init::List(items) if !items.is_empty() => items.clear(),
        Init::Structs(items) if !items.is_empty() && !matches!(v.shape, Shape::Struct(_)) => items.clear(),
        Init::Structs(items) if items.first().is_some_and(|i| !i.is_empty()) => items[0].clear(),
        _ => return None,
    }
    Some(q)
}

/// A variable taken away, when nothing names it but its declaration and
/// its folding into the checksum.
fn remove_var(p: &Program, v: usize) -> Option<Program> {
    if p.removed.contains(&v) || matches!(p.vars[v].scope, Scope::Param(_)) {
        return None;
    }
    let mut q = p.clone();
    q.removed.push(v);
    let w = Writer { p: &q, prefix: String::new(), ret: std::cell::Cell::new(I32) };
    let name = w.var(v);
    let text = q.text();
    let named = text.match_indices(&name).any(|(i, _)| {
        let after = text[i + name.len()..].chars().next();
        let before = text[..i].chars().last();
        !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && before == Some('_')
    });
    if named { None } else { Some(q) }
}

/// Reduces a program for as long as `fails` says it still fails, within
/// `budget` tries.
pub fn reduce(p: &Program, mut fails: impl FnMut(&Program) -> bool, budget: usize) -> Program {
    let mut best = p.clone();
    let mut tries = 0;
    loop {
        let before = best.size();
        let removed = best.removed.len();
        // Statements, from the last: removing one makes the others' numbers stay.
        let mut count = 0;
        visit_blocks(&mut best.clone(), &mut |b| {
            count += b.len();
            false
        });
        for n in (0..count).rev() {
            for k in 0..9 {
                if tries >= budget {
                    return best;
                }
                let Some(cand) = simplify_stmt(&best, n, k) else { break };
                tries += 1;
                if fails(&cand) {
                    best = cand;
                    break;
                }
            }
        }
        for k in 0..best.main.len() + best.funcs.len() {
            if tries >= budget {
                return best;
            }
            if let Some(cand) = simplify_program(&best, k) {
                tries += 1;
                if fails(&cand) {
                    best = cand;
                }
            }
        }
        let exprs = |p: &Program| {
            let mut total = 0;
            visit_exprs(&mut p.clone(), &mut |_| {
                total += 1;
                false
            });
            total
        };
        let mut n = 0;
        while n < exprs(&best) {
            let mut progressed = false;
            for k in 0..6 {
                if tries >= budget {
                    return best;
                }
                let Some(cand) = simplify_expr(&best, n, k) else { break };
                tries += 1;
                if fails(&cand) {
                    best = cand;
                    progressed = true;
                    break;
                }
            }
            if !progressed {
                n += 1;
            }
        }
        for v in 0..best.vars.len() {
            if tries >= budget {
                return best;
            }
            if let Some(cand) = remove_var(&best, v) {
                tries += 1;
                if fails(&cand) {
                    best = cand;
                    continue;
                }
            }
            if let Some(cand) = simplify_init(&best, v) {
                tries += 1;
                if fails(&cand) {
                    best = cand;
                }
            }
        }
        if best.size() >= before && best.removed.len() == removed {
            return best;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_arithmetic_conversions() {
        assert_eq!(common(I8, U8), I32);
        assert_eq!(common(I32, U32), U32);
        assert_eq!(common(I64, U32), I64);
        assert_eq!(common(U64, I64), U64);
        assert_eq!(common(U16, U16), I32);
        assert_eq!(common(I32, F32), F32);
        assert_eq!(common(F32, F64), F64);
    }

    #[test]
    fn constants_are_written_with_their_type() {
        assert_eq!(int_text(I32, 0x8000_0000), "(-2147483647 - 1)");
        assert_eq!(int_text(I8, 0xff), "((signed char)-1)");
        assert_eq!(int_text(I32, 0xffff_fffe), "(-2)");
        assert_eq!(int_text(U64, 5), "0x5ull");
        assert_eq!(float_text(F32, 1.0), "1.0f");
        assert_eq!(float_text(F64, -0.0), "(-0.0)");
        assert_eq!(const_mag(I8, 0x80), 8);
        assert_eq!(const_mag(U8, 0x80), 8);
        assert_eq!(const_mag(I32, 3), 2);
    }

    #[test]
    fn the_complement_of_an_unsigned_value_is_large() {
        // ~0u converted to long long, times 2^52 (a program of seed 1010666):
        // ~0u is 2^32 - 1, so the product overflows and must be computed in
        // the unsigned type.
        let p = Program { seed: 0, structs: vec![], vars: vec![], funcs: vec![], main: vec![], removed: vec![] };
        let w = Writer { p: &p, prefix: String::new(), ret: std::cell::Cell::new(I32) };
        let not = w.expr(&Expr::Un(UnOp::Not, Box::new(Expr::Int(U32, 0))));
        assert_eq!(not.mag, 32);
        let product = Expr::Bin(
            BinOp::Mul,
            Box::new(Expr::Un(UnOp::Not, Box::new(Expr::Int(U32, 0)))),
            Box::new(Expr::Int(I64, 1 << 52)),
        );
        let text = w.expr(&product).text;
        assert!(text.contains("(unsigned long long)"), "{text}");
        // In a signed type, ~v is -v - 1: as small as v.
        assert_eq!(w.expr(&Expr::Un(UnOp::Not, Box::new(Expr::Int(I32, 3)))).mag, 3);
    }

    #[test]
    fn generation_is_deterministic() {
        for seed in 0..50 {
            assert_eq!(generate(seed).text(), generate(seed).text(), "seed {seed}");
        }
    }

    /// The shapes miscompilations were found in are in the first programs,
    /// each many times: loops whose test alone reads what they load, memory
    /// that goes away, conditions of several comparisons.
    #[test]
    fn the_shapes_are_often_there() {
        let (mut bare, mut pages, mut vanishing, mut joined, mut sweeps) = (0, 0, 0, 0, 0);
        for seed in 0..100 {
            let mut p = generate(seed);
            visit_blocks(&mut p, &mut |b| {
                for s in b.iter() {
                    match s {
                        Stmt::Walk(w) => {
                            bare += (w.more.is_none() && w.sums.is_empty()) as u32;
                            pages += (w.home == Home::Page) as u32;
                        }
                        Stmt::Vanish(_) => vanishing += 1,
                        Stmt::Sweep(_) => sweeps += 1,
                        Stmt::If(Expr::Bin(BinOp::LAnd | BinOp::LOr, ..), ..) => joined += 1,
                        _ => {}
                    }
                }
                false
            });
        }
        assert!(bare >= 20 && pages >= 40 && vanishing >= 80 && joined >= 100, "{bare} {pages} {vanishing} {joined}");
        assert!(sweeps >= 100, "{sweeps}");
    }

    /// Switches large enough for a table of jumps are in most programs, of
    /// every integer type, in loops and in other switches.
    #[test]
    fn large_switches_are_often_there() {
        let (mut large, mut types, mut nested, mut programs) = (0, vec![], 0, 0);
        for seed in 0..100 {
            let before = large;
            let mut p = generate(seed);
            assert!(!p.main.is_empty(), "seed {seed}: its functions cost too much to be called");
            visit_blocks(&mut p, &mut |b| {
                for s in b.iter() {
                    if let Stmt::Table(t) = s {
                        large += (t.cases.len() >= 5) as u32;
                        types.push(t.ty);
                        nested += t.cases.iter().any(|c| c.1.iter().any(|s| matches!(s, Stmt::Table(_)))) as u32;
                    }
                }
                false
            });
            programs += (large > before) as u32;
        }
        assert!(INTS.iter().all(|t| types.contains(t)));
        assert!(large >= 200 && programs >= 60 && nested >= 3, "{large} {programs} {nested}");
    }

    /// Whatever the reducer cuts, a walk ends and a page taken away is not
    /// read: every form it tries runs to its end.
    #[test]
    fn the_reducer_keeps_the_shapes_defined() {
        for seed in 0..8 {
            let p = generate(seed);
            let has = |p: &Program| {
                let mut n = 0;
                visit_blocks(&mut p.clone(), &mut |b| {
                    n += b.iter().filter(|s| matches!(s, Stmt::Walk(_) | Stmt::Vanish(_) | Stmt::Sweep(_))).count();
                    false
                });
                n > 0
            };
            if !has(&p) {
                continue;
            }
            let target = ryvex_c::Target::new(ryvex_c::Arch::X86_64, ryvex_c::Os::Linux);
            let options = ryvex_c::Options::for_target(target, ryvex_c::Level::O0);
            reduce(
                &p,
                |q| {
                    let text = format!("#define {} 1\n{}", crate::pages::DEFINE, q.text());
                    let c = ryvex_c::compile_str_unit("fuzz.c", &text, &options)
                        .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
                    crate::interpret(&c.module, ryvex_ir::DataLayout::LP64, crate::FUEL)
                        .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
                    has(q)
                },
                30,
            );
        }
    }

    #[test]
    fn the_reducer_keeps_what_fails() {
        // "Fails" while some division is left: the reducer keeps one and
        // takes most of the rest away.
        let p = (0..100).map(generate).find(|p| p.text().contains("div_i32(")).expect("a division");
        let small = reduce(&p, |q| q.text().contains("div_i32(a") || q.text().contains("div_i32("), 3000);
        assert!(small.text().contains("div_i32("));
        assert!(small.size() < p.size() / 2, "{} of {}", small.size(), p.size());
    }
}
