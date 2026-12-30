//! The typed tree the parser builds: every expression has its C type, and
//! the conversions C implies are explicit casts.

use crate::FpContract;
use crate::diag::Loc;
use crate::types::{BitUnit, Cv, Field, FuncType, NamedAlign, Qualifiers, Type, Types};
use ryvex_codegen::Os;
pub use ryvex_codegen::quad::FloatClass;
use ryvex_ir::{Inline, Linkage};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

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
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinOp {
    pub fn is_comparison(self) -> bool {
        matches!(self, BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    BitNot,
    LogNot,
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub kind: ExprKind,
    pub ty: Type,
    pub loc: Loc,
    /// An lvalue of a `volatile` object: every read and every write of it
    /// in the source is one in the program.
    pub volatile: bool,
    /// An lvalue of a `const` object, which `&`, the elements of an array
    /// and `typeof` tell in the types they give.
    pub constant: bool,
    /// How many expressions there are from this one to the furthest it
    /// holds, those of the statements in it included.
    pub height: u32,
}

#[derive(Clone, Debug)]
pub enum ExprKind {
    /// An integer constant: the bits of its type, sign-extended to 128
    /// bits for a signed type ([`crate::consteval::normalize`]).
    Int(u128),
    /// A floating constant; of a `long double` of 128 bits too, which then
    /// has this value exactly.
    Float(f64),
    /// A `long double` of 128 bits: its bits ([`crate::quad`]).
    Quad(u128),
    /// A string literal, by index in [`Unit::strings`]; an array.
    Str(u32),
    /// A local variable, by index in [`FuncDef::locals`].
    Local(u32),
    /// A variable or a function of the module or of another, by its symbol.
    Global(Rc<str>),
    Unary(UnOp, Box<Expr>),
    /// A `_Complex` number, of its real and its imaginary part, of the type
    /// of its parts.
    Complex(Box<Expr>, Box<Expr>),
    /// Arithmetic on operands already converted to the type of the
    /// operation, but that an operand of a `_Complex` operation may be a
    /// real number, of the type of the parts; comparisons give an `int`, the type of the operands being
    /// that of the left one. On vectors, element by element: a comparison
    /// gives a vector of signed integers of the size of the elements, -1
    /// where it holds and 0 elsewhere.
    Binary(BinOp, Box<Expr>, Box<Expr>),
    /// A pointer plus a `long` times the size of what it points to (given).
    PtrAdd(Box<Expr>, Box<Expr>, u64),
    /// The difference of two pointers, divided by the size given.
    PtrDiff(Box<Expr>, Box<Expr>, u64),
    LogAnd(Box<Expr>, Box<Expr>),
    LogOr(Box<Expr>, Box<Expr>),
    /// Assignment; the right side converted to the type of the left.
    Assign(Box<Expr>, Box<Expr>),
    /// `lhs op= rhs`: the operation in the type given, with the right side
    /// converted to it (or a `long` for pointers, scaled by the size).
    CompoundAssign(BinOp, Box<Expr>, Box<Expr>, Type, u64),
    /// `++` and `--`: (prefix, increment, operand, step for pointers).
    IncDec(bool, bool, Box<Expr>, u64),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Comma(Box<Expr>, Box<Expr>),
    /// A call: the callee (a function, or a pointer to one), its type and
    /// the arguments, converted to the types of the parameters (or
    /// promoted, for variable arguments).
    Call(Box<Expr>, Rc<FuncType>, Vec<Expr>),
    /// A member of a structure or union lvalue.
    Member(Box<Expr>, Field),
    Deref(Box<Expr>),
    Addr(Box<Expr>),
    /// A conversion to the type of the expression. Between a vector and a
    /// vector or an integer of the same size, the same bytes.
    Cast(Box<Expr>),
    /// An array as a pointer to its first element; a function as a pointer
    /// to it.
    Decay(Box<Expr>),
    /// A compound literal of a function: the local it lives in, initialized
    /// where it appears.
    CompoundLocal(u32, Box<Init>),
    /// What a register of the target holds where it is read, by its name: a
    /// variable of file scope that is one (`register void *sp asm("rsp")`).
    Register(Rc<str>),
    /// A value of the union the expression has the type of, made of that of
    /// one of its members: the cast to a union of GNU C, and the argument
    /// of a parameter whose type is a transparent union
    /// ([`crate::types::Types::transparent`]). Or a `float` made of its
    /// bits: a signaling NaN, which a constant of the tree cannot be.
    Union(Box<Init>),
    /// `__builtin_va_start(ap)`: the `va_list` lvalue.
    VaStart(Box<Expr>),
    /// `__builtin_va_arg(ap, type)`, the type being that of the expression.
    VaArg(Box<Expr>),
    VaCopy(Box<Expr>, Box<Expr>),
    /// `__builtin_va_arg_pack()`, an argument of a call: the variable
    /// arguments of the call of the function it is in ([`FuncDef::pack`]).
    VaArgPack,
    /// `__builtin_va_arg_pack_len()`: how many they are, an `int`.
    VaArgPackLen,
    /// A GNU statement expression: the statements, the last one an
    /// expression statement giving the value.
    StmtExpr(Vec<Stmt>),
    /// `sys write(fd, buf, len)` of the IR.
    SysWrite(Vec<Expr>),
    /// `sys exit(status)` of the IR.
    SysExit(Box<Expr>),
    /// The program never comes there (`__builtin_unreachable`): it stops if
    /// it does.
    Unreachable,
    /// Stops the program (`__builtin_trap`).
    Trap,
    /// `alloca(size)`, `__builtin_alloca` and
    /// `__builtin_alloca_with_align`: memory of the stack, of the size given
    /// (an `unsigned long`), aligned to the bytes given (16 at least), until
    /// the function returns. Made zero, or left as it is.
    Alloca(Box<Expr>, u64, Option<u8>),
    /// A builtin function computed in place, its operands converted to the
    /// types it wants.
    Builtin(Builtin, Vec<Expr>),
    /// A scalar, already of the type of the elements, in every element of
    /// the vector of the expression: the scalar operand of an operation
    /// on vectors.
    Splat(Box<Expr>),
    /// An atomic operation, on the object the lvalue designates (none for a
    /// fence), with its operands: see [`AtomicOp`].
    Atomic(AtomicOp, Option<Box<Expr>>, Vec<Expr>),
    /// `__builtin_shufflevector(a, b, i...)`: the elements of two vectors
    /// of one type, those of `a` then those of `b`, picked by index; -1 for
    /// an element left undefined (zero).
    Shuffle(Box<Expr>, Box<Expr>, Vec<i64>),
    /// `__builtin_convertvector(v, type)`: each element converted to the
    /// type of the elements of the vector of the expression, as a cast does.
    ConvertVector(Box<Expr>),
    /// A call of a function of the headers of the vectors of x86
    /// ([`crate::simd`]), its arguments of the types of its parameters.
    Intrinsic(&'static crate::simd::Row, Vec<Expr>),
    /// The same for those of `<arm_neon.h>` ([`crate::simd::neon`]).
    Neon(&'static crate::simd::neon::Row, Vec<Expr>),
}

/// An atomic operation: on an `_Atomic` object, or on any object with the
/// builtins `__atomic_...` and `__sync_...`; sequentially consistent,
/// whatever order the program asks for. The object has 1, 2, 4 or 8 bytes:
/// a scalar, or with the generic forms of the builtins a structure or a
/// union, whose bytes are read and written as an integer; or it is a
/// `_Complex` number, of any size.
#[derive(Clone, Debug, PartialEq)]
pub enum AtomicOp {
    /// The value of the object.
    Load,
    /// Writes the operand, of the type of the object, which is the value.
    Store,
    /// The same, of an order that is not the whole program's (`release` or
    /// `relaxed`), where the target has a cheaper way for it.
    Put,
    /// Writes the operand and gives the value from before it.
    Swap,
    /// Writes what the operation gives of the value of the object and the
    /// operand; the value is that from before with `old`, else the one
    /// written. The operation is done in the type `comp`, which the operand
    /// has; for an object that is a pointer it adds (or takes off) the
    /// operand, an integer, times `scale`.
    Update { op: UpdateOp, comp: Type, scale: u64, old: bool },
    /// Writes the second operand if the object holds the first, a value;
    /// gives what it held, or with `wrote` whether it did, a `_Bool`.
    CompareSwap { wrote: bool },
    /// Writes the second operand if the object holds the value of the
    /// first, an lvalue, which gets what the object held if it does not;
    /// whether it wrote, a `_Bool`.
    CompareExchange,
    /// A full barrier: no object, no value.
    Fence,
    /// One that is less, as [`AtomicOp::Put`].
    Order,
    /// One for this thread alone (`atomic_signal_fence`): nothing but the
    /// order of the accesses as they are written.
    Signal,
}

/// What an [`AtomicOp::Update`] computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateOp {
    Arith(BinOp),
    /// `~(a & b)`.
    Nand,
    Min,
    Max,
}

/// The builtin functions computed without a call.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Builtin {
    /// The number of elements of an array of variable length, which is not
    /// 0 nor below ([`crate::sanitize`]).
    VlaLength,
    /// The memory at an address is wanted soon, to be written or only read,
    /// and kept close from 0 (not) to 3 (the most).
    Prefetch {
        write: bool,
        level: u8,
    },
    /// Number of bits set, of an `unsigned` or `unsigned long`.
    Popcount,
    /// Leading zero bits (the result is unspecified for 0, or the second
    /// operand, an `int`, when there is one).
    Clz,
    /// Trailing zero bits (for 0, as [`Builtin::Clz`]).
    Ctz,
    /// The bits after the sign bit of an integer that are the same as it.
    Clrsb,
    /// One plus the index of the lowest set bit, or 0.
    Ffs,
    Parity,
    /// The bytes of a 16, 32 or 64-bit integer in the other order.
    Bswap,
    /// The bits of an integer in the other order.
    Bitreverse,
    /// The bits of the first integer turned to the left or to the right by
    /// the second, of the same type, modulo their number.
    Rotate {
        left: bool,
    },
    /// The absolute value of an integer (`abs`): of the lowest one, itself.
    Abs,
    Fabs,
    /// A `_Float16` with the sign of another.
    HalfCopysign,
    /// The `float` an operation on `_Float16` was done in, rounded to one.
    HalfOf,
    /// A `_Float16` as the `float` it is in an operation: where the
    /// operations of an expression keep what they compute beyond 16 bits
    /// ([`crate::types::Types::half_excess`]), the operand of a
    /// [`Builtin::HalfOf`] itself.
    HalfIn,
    /// True when one of two floats is a NaN.
    Unordered,
    /// True when one of two floats is below the other (`islessgreater`).
    LessGreater,
    /// A comparison of two floats as `isless` and its siblings make it,
    /// which raises no exception for a NaN, where the operator does: only
    /// where the environment of floats is accessed, else the operator.
    Quiet(BinOp),
    /// Whether a float is of a class, 1 or 0.
    Is(FloatClass),
    /// `__builtin_isinf_sign`: 1 for the positive infinity, -1 for the
    /// negative one, else 0.
    IsInfSign,
    /// `__builtin_fpclassify`: the float, then the values to give for a NaN,
    /// an infinity, a normal number, a subnormal one and a zero (`int`).
    FpClassify,
    /// `__builtin_add_overflow(a, b, &r)` and its siblings: the operation
    /// (add, sub or mul), the operands, and the pointer to the result.
    Overflow(BinOp),
    /// `__builtin_addc(a, b, carry, &r)` and `__builtin_subc`: the sum or
    /// the difference of the three, and in `r` the carry or the borrow, 1 or
    /// 0, all of one type without a sign.
    Carry(BinOp),
    /// The address the function returns to, and that of its frame, without
    /// operands. The inliner leaves such a function a function of its own.
    ReturnAddress,
    FrameAddress,
}

impl ExprKind {
    /// The greatest height of the expressions this one holds
    /// ([`Expr::height`]), 0 for none.
    fn height_within(&self) -> u32 {
        use ExprKind::*;
        let of = |all: &[&Expr]| all.iter().map(|e| e.height).max().unwrap_or(0);
        let all = |list: &[Expr]| list.iter().map(|e| e.height).max().unwrap_or(0);
        match self {
            Int(_) | Float(_) | Quad(_) | Str(_) | Local(_) | Global(_) | Register(_) | Unreachable | Trap => 0,
            VaArgPack | VaArgPackLen => 0,
            Unary(_, a) | IncDec(_, _, a, _) | Member(a, _) | Deref(a) | Addr(a) | Cast(a) | Decay(a) => a.height,
            VaStart(a) | VaArg(a) | SysExit(a) | Alloca(a, ..) | Splat(a) | ConvertVector(a) => a.height,
            Complex(a, b) | Binary(_, a, b) | PtrAdd(a, b, _) | PtrDiff(a, b, _) => of(&[a, b]),
            LogAnd(a, b) | LogOr(a, b) | Assign(a, b) | CompoundAssign(_, a, b, ..) => of(&[a, b]),
            Comma(a, b) | VaCopy(a, b) | Shuffle(a, b, _) => of(&[a, b]),
            Cond(c, a, b) => of(&[c, a, b]),
            Call(f, _, args) => all(args).max(f.height),
            SysWrite(args) | Builtin(_, args) | Intrinsic(_, args) | Neon(_, args) => all(args),
            Atomic(_, object, args) => all(args).max(object.as_ref().map_or(0, |e| e.height)),
            CompoundLocal(_, init) | Union(init) => init.height(),
            StmtExpr(stmts) => Stmt::height_of(stmts),
        }
    }
}

impl Expr {
    pub fn new(kind: ExprKind, ty: Type, loc: Loc) -> Expr {
        let height = 1 + kind.height_within();
        Expr { kind, ty, loc, volatile: false, constant: false, height }
    }

    /// The qualifiers of an lvalue.
    pub fn cv(&self) -> Cv {
        Cv { constant: self.constant, volatile: self.volatile }
    }

    /// The expression as an lvalue with the qualifiers `cv`.
    pub fn qualified(self, cv: Cv) -> Expr {
        Expr { constant: cv.constant, volatile: cv.volatile, ..self }
    }

    pub fn int(v: u128, ty: Type, loc: Loc) -> Expr {
        Expr::new(ExprKind::Int(v), ty, loc)
    }
}

/// An object initialized by parts.
#[derive(Clone, Debug)]
pub struct Init {
    pub items: Vec<InitItem>,
}

impl Init {
    /// The greatest height of its expressions ([`Expr::height`]).
    fn height(&self) -> u32 {
        let of = |item: &InitItem| match &item.kind {
            InitKind::Scalar(e, _) | InitKind::Copy(e) => e.height,
            InitKind::Bytes(_) => 0,
        };
        self.items.iter().map(of).max().unwrap_or(0)
    }

    /// The size of an object of `size` bytes with this initializer: that of
    /// its type, and of the elements given to a flexible array member, which
    /// are after it (GNU C, for objects with static storage).
    pub fn extent(&self, size: u64, types: &Types) -> u64 {
        self.items.iter().fold(size, |size, item| size.max(item.offset + item.bytes(types)))
    }
}

#[derive(Clone, Debug)]
pub struct InitItem {
    /// The byte offset in the object.
    pub offset: u64,
    pub kind: InitKind,
}

impl InitItem {
    /// The number of its bytes; of a bit-field, those of its unit up to the
    /// last one that holds it.
    pub fn bytes(&self, types: &Types) -> u64 {
        match &self.kind {
            InitKind::Bytes(b) => b.len() as u64,
            InitKind::Scalar(_, Some(unit)) if types.big_endian => u64::from(unit.bytes - unit.low / 8),
            InitKind::Scalar(_, Some(unit)) => u64::from((unit.low + unit.width).div_ceil(8)),
            InitKind::Scalar(e, _) | InitKind::Copy(e) => types.size(&e.ty),
        }
    }
}

#[derive(Clone, Debug)]
pub enum InitKind {
    /// A scalar, converted to its type; for a bit-field, its place in the
    /// unit at `offset`.
    Scalar(Expr, Option<BitUnit>),
    /// Bytes (a string in a character array), of elements of the size given.
    Bytes(Vec<u8>),
    /// A whole structure, copied from an expression of its type.
    Copy(Expr),
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Empty,
    Expr(Expr),
    /// Initializations of locals, in order: the local, and its initializer
    /// (the object is zeroed first when it has one).
    /// A local of an array type of variable length ([`Type::Vla`])
    /// declared there takes its memory from the stack, of the size its
    /// hidden local holds by then: until the end of the block that declares
    /// it, or the next turn of a loop around it.
    ///
    /// [`Type::Vla`]: crate::types::Type::Vla
    Decl(Vec<(u32, Option<Init>)>),
    Block(Vec<Stmt>),
    /// Statements in order, in the scope of the statement around: a
    /// declaration whose types have sizes computed when the program runs
    /// (those computations, then the locals).
    /// So is a statement after its labels.
    Seq(Vec<Stmt>),
    /// The conditions of an `if` and of the `else if` after it, each with
    /// its statement, then that of the `else`.
    If(Vec<(Expr, Stmt)>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    DoWhile(Box<Stmt>, Expr),
    For(Option<Box<Stmt>>, Option<Expr>, Option<Expr>, Box<Stmt>),
    /// The controlling expression (promoted), the body, the values of its
    /// cases (by case number: low and high of a GNU range) and whether it
    /// has a `default`.
    Switch(Expr, Box<Stmt>, Vec<(u64, u64)>, bool),
    /// A case label of the innermost switch, by case number: the statement
    /// it marks comes next, as after the others.
    Case(usize),
    Default,
    Label(Rc<str>, Loc),
    Goto(Rc<str>, Loc),
    /// `goto *e;`: goes to the label whose number the expression gives, a
    /// `size_t` ([`Label::number`]), from the scopes given.
    GotoValue(Expr, Vec<Within>, Loc),
    Break,
    Continue,
    Return(Option<Expr>, Loc),
    Asm(Box<AsmStmt>),
    /// `#pragma STDC FP_CONTRACT` at the start of a compound statement:
    /// the contraction of products for the rest of it (`None`: that of the
    /// command line, `DEFAULT`).
    Contract(Option<FpContract>),
    /// The call of the function of the attribute `cleanup` of the variable
    /// just declared: made when its scope is left, by its end or by a jump,
    /// after those of the variables declared after it.
    Cleanup(Rc<Expr>),
    /// The calls of every [`Stmt::Cleanup`] whose scope the statement is in,
    /// innermost first: comes before the `return`, whose value is computed.
    Leave,
}

impl Stmt {
    /// The greatest height of the expressions of statements
    /// ([`Expr::height`]).
    fn height_of(stmts: &[Stmt]) -> u32 {
        let of = |s: &Stmt| match s {
            Stmt::Expr(e) | Stmt::GotoValue(e, ..) | Stmt::Return(Some(e), _) => e.height,
            Stmt::Decl(items) => items.iter().filter_map(|i| i.1.as_ref()).map(Init::height).max().unwrap_or(0),
            Stmt::Block(v) | Stmt::Seq(v) => Stmt::height_of(v),
            Stmt::If(arms, other) => {
                let arms = arms.iter().map(|(c, s)| c.height.max(Stmt::height_of(std::slice::from_ref(s))));
                arms.chain(other.as_deref().map(|s| Stmt::height_of(std::slice::from_ref(s)))).max().unwrap_or(0)
            }
            Stmt::While(e, s) | Stmt::DoWhile(s, e) | Stmt::Switch(e, s, ..) => {
                e.height.max(Stmt::height_of(std::slice::from_ref(s)))
            }
            Stmt::For(first, cond, step, body) => {
                let e = cond.iter().chain(step).map(|e| e.height).max().unwrap_or(0);
                let first = first.as_deref().map_or(0, |s| Stmt::height_of(std::slice::from_ref(s)));
                e.max(first).max(Stmt::height_of(std::slice::from_ref(body)))
            }
            Stmt::Cleanup(e) => e.height,
            Stmt::Asm(a) => a.outputs.iter().chain(&a.inputs).map(|a| a.value.height).max().unwrap_or(0),
            _ => 0,
        };
        stmts.iter().map(of).max().unwrap_or(0)
    }
}

/// A local variable or parameter of a function.
#[derive(Clone, Debug)]
pub struct Local {
    pub name: Rc<str>,
    pub ty: Type,
    pub align: u64,
    pub volatile: bool,
    /// Where it is declared.
    pub loc: Loc,
    /// Its qualifiers, for a debugger.
    pub quals: Qualifiers,
    /// The alignment the name of its type gives it in place of that of its
    /// type, or the attribute `aligned` of its declaration, which replaces
    /// both, below or above them
    /// ([`crate::types::Types::named_align`]); none for a parameter, which
    /// the function stores to a slot of its own aligned as its type.
    pub named_align: NamedAlign,
    /// The register it is in where it is an operand of inline assembly
    /// (`register long r8 asm("r8")`).
    pub register: Option<Rc<str>>,
}

/// A statement of inline assembly of GNU C.
#[derive(Clone, Debug)]
pub struct AsmStmt {
    pub template: Rc<str>,
    /// It has a colon: `%` begins an operand in its text.
    pub extended: bool,
    pub volatile: bool,
    pub outputs: Vec<AsmArg>,
    pub inputs: Vec<AsmArg>,
    pub clobbers: Vec<Rc<str>>,
    /// The labels it may go to (`asm goto`): the name in the source, and the
    /// one in the function.
    pub labels: Vec<(Rc<str>, Rc<str>)>,
    pub loc: Loc,
}

/// An operand of inline assembly.
#[derive(Clone, Debug)]
pub struct AsmArg {
    pub name: Option<Rc<str>>,
    pub constraint: Rc<str>,
    /// An lvalue for an output and for an input that is only in memory, else
    /// a value.
    pub value: Expr,
}

#[derive(Clone, Debug)]
pub struct FuncDef {
    pub name: Rc<str>,
    pub ty: Rc<FuncType>,
    pub linkage: Linkage,
    /// `noinline` or `always_inline` among its attributes.
    pub inline: Inline,
    /// The locals of the parameters, in order.
    pub params: Vec<u32>,
    pub locals: Vec<Local>,
    pub body: Stmt,
    /// Its labels, by the name each has in the function.
    pub labels: HashMap<Rc<str>, Label>,
    pub loc: Loc,
    /// The brace that ends it.
    pub end: Loc,
    /// The qualifiers of what it returns, for a debugger.
    pub ret_quals: Qualifiers,
    /// The contraction of products a pragma at file scope set before it
    /// (`None`: that of the command line).
    pub contract: Option<FpContract>,
    /// `#pragma STDC FENV_ACCESS ON` is in force in some of its body: its
    /// floats are computed as written ([`ryvex_ir::Function::strict_float`]).
    pub strict_float: bool,
    /// What its code starts with, for a tracer.
    pub entry: ryvex_ir::Entry,
    /// Where it uses the variable arguments of its calls as a whole
    /// (`__builtin_va_arg_pack`, `__builtin_va_arg_pack_len`). It has no
    /// code of its own: each call of it is one of a copy for the types of
    /// these arguments, which are parameters of the copy.
    pub packs: Option<Loc>,
    /// Of such a copy: the function it is of, and how many of its last
    /// parameters are those arguments.
    pub pack: Option<(Rc<str>, usize)>,
    /// `naked`: its statements are assembly alone, and all of its code.
    pub naked: bool,
    /// `interrupt`: the processor calls it, and it goes back as `Kind` says.
    pub interrupt: Option<ryvex_asm::interrupt::Kind>,
}

impl Stmt {
    /// Whether there is nothing but assembly in it.
    pub fn is_assembly(&self) -> bool {
        match self {
            Stmt::Empty | Stmt::Asm(_) => true,
            Stmt::Block(list) | Stmt::Seq(list) => list.iter().all(Stmt::is_assembly),
            _ => false,
        }
    }
}

impl FuncDef {
    /// The function the source has: itself, or the one a copy is of.
    pub fn origin(&self) -> &Rc<str> {
        self.pack.as_ref().map_or(&self.name, |(of, _)| of)
    }

    /// The copy `n` of a function that uses its variable arguments as a
    /// whole, for arguments of the types `more`.
    pub fn with_pack(&self, n: usize, more: Vec<Type>) -> FuncDef {
        let mut copy = self.clone();
        copy.name = format!("{}.pack{n}", self.name).into();
        copy.linkage = Linkage::Local;
        copy.pack = Some((self.name.clone(), more.len()));
        for ty in &more {
            copy.params.push(copy.locals.len() as u32);
            copy.locals.push(Local {
                name: ".pack".into(),
                ty: ty.clone(),
                align: 0,
                volatile: false,
                loc: self.loc,
                quals: Qualifiers::default(),
                named_align: NamedAlign::NONE,
                register: None,
            });
        }
        let mut ty = (*self.ty).clone();
        ty.params.extend(more);
        ty.variadic = false;
        copy.ty = Rc::new(ty);
        copy
    }
}

/// A label of a function.
#[derive(Clone, Debug)]
pub struct Label {
    /// The scopes it is in, outermost first.
    pub within: Vec<Within>,
    /// The value of `&&label`, for one whose address is taken. It is no
    /// address in the code but a number, from 1 on, that no other label of
    /// the unit has: an integer constant, so that a table of labels, or of
    /// the differences of two labels, is plain data without a relocation, and
    /// a function with labels can be inlined and copied as any other.
    /// `goto *e` is a switch on these numbers.
    pub number: Option<u32>,
}

/// A scope that a jump may leave but not enter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Within {
    /// That of an array of variable length, a local: it begins at the
    /// declaration (C17 6.8.6.1p1).
    Array(u32),
    /// That of a variable with the attribute `cleanup`, a local: it begins
    /// once it is initialized.
    Cleanup(u32),
    /// A statement expression, by a number of its own in the function: what
    /// is around it is half computed.
    Statements(u32),
}

impl Within {
    /// What it is, for a message.
    pub fn name(&self) -> &'static str {
        match self {
            Within::Array(_) => "the scope of an array of variable length",
            Within::Cleanup(_) => "the scope of a variable with the attribute 'cleanup'",
            Within::Statements(_) => "a statement expression",
        }
    }
}

impl Label {
    /// Whether a jump from the scopes `from` may go to the label: it enters
    /// none.
    pub fn reached_from(&self, from: &[Within]) -> bool {
        from.starts_with(&self.within)
    }

    /// How many scopes to do something for when they are left it is in: those
    /// of arrays of variable length and of variables with `cleanup`.
    pub fn left(&self) -> usize {
        self.within.iter().filter(|w| !matches!(w, Within::Statements(_))).count()
    }
}

/// A variable with static storage defined in the unit.
#[derive(Clone, Debug)]
pub struct GlobalVar {
    pub name: Rc<str>,
    pub ty: Type,
    pub linkage: Linkage,
    /// The alignment its declarations ask with an attribute `aligned` or
    /// `_Alignas`, the largest; 0 for none (1 for a compound literal and
    /// the like, which ask nothing either).
    pub align: u64,
    pub init: Option<Init>,
    pub loc: Loc,
    /// Defined `const` (`volatile` or not): goes to read-only data, as with
    /// GCC and clang.
    pub readonly: bool,
    pub volatile: bool,
    /// Its qualifiers, for a debugger.
    pub quals: Qualifiers,
}

/// A string literal: its bytes, terminator included, and the size of its
/// elements (1, 2 or 4).
#[derive(Clone, Debug)]
pub struct StrLit {
    pub bytes: Vec<u8>,
    pub elem: u32,
}

/// A translation unit, checked.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    pub types: Types,
    pub functions: Vec<FuncDef>,
    pub globals: Vec<GlobalVar>,
    pub strings: Vec<StrLit>,
    /// The type of every function declared, by symbol: what calls to it
    /// pass.
    pub func_types: HashMap<Rc<str>, Rc<FuncType>>,
    /// The variables declared `__declspec(dllimport)` and not defined: those
    /// of a library of Windows, reached through the address the loader
    /// writes for each (`__imp_name`).
    pub dllimports: HashSet<Rc<str>>,
    /// The functions and variables of file scope whose declarations say
    /// their visibility, by symbol: `true` for `hidden` (and `internal`),
    /// `false` for `default` (and `protected`). The others have the
    /// visibility of the command line (`-fvisibility=`).
    pub visibility: HashMap<Rc<str>, bool>,
    /// The calls of functions with the attribute `error`, which are refused
    /// if the optimizer leaves them: where each is and the message, the call
    /// `n` being one of the symbol [`crate::fortify::refused`]`(n)`.
    pub refused: Vec<(Loc, String)>,
    /// The warnings, and where each is.
    pub warnings: Vec<(Loc, String)>,
    /// Whether there was something to say of a header of the system.
    pub unsaid: bool,
    /// The section `__attribute__((section(...)))` names for a function or a
    /// variable, by symbol (those only declared too).
    pub sections: HashMap<Rc<str>, Rc<str>>,
    /// The definitions with `__attribute__((used))` or `retain`, kept when
    /// nothing of the unit names them: `true` for those the linker keeps too
    /// (`retain`).
    pub used: HashMap<Rc<str>, bool>,
    /// Those of them that are variables of a block, with the function they
    /// are in: they go with it.
    pub used_in: HashMap<Rc<str>, Rc<str>>,
    /// The other names of its definitions (`__attribute__((alias(...)))`,
    /// `#pragma weak name = target`), in the order of their declarations.
    /// Those that are weak are in [`Types::weak`], as the other symbols.
    pub aliases: Vec<AliasDef>,
    /// The functions the loader chooses (`__attribute__((ifunc(...)))`): the
    /// target is the resolver.
    pub ifuncs: Vec<AliasDef>,
    /// The versions that `.symver` gives to symbols of other modules
    /// (`name@VERSION`), by symbol: what the object names in place of it.
    pub versions: HashMap<Rc<str>, Rc<str>>,
    /// The `asm("...")` out of the functions that the assembler is to read,
    /// and where each is.
    pub assembly: Vec<(Rc<str>, Loc)>,
    /// The functions declared `__attribute__((constructor))` or
    /// `destructor`, in the order of their declarations.
    pub inits: Vec<Structor>,
    /// The system of the target, whose C library runs the constructors and
    /// destructors from its own sections.
    pub os: Os,
    /// Which products of floats are computed with the sum or the
    /// difference they are an operand of as one multiplication-addition,
    /// fused where the target has the instruction (`-ffp-contract=`; see
    /// [`crate::Options::fp_contract`]), where no pragma says otherwise.
    pub fp_contract: FpContract,
    /// The tests its functions get ([`crate::Options::sanitize`]), but
    /// those a function does without (`no_sanitize`), and the names of its
    /// places.
    pub sanitize: crate::sanitize::Sanitize,
    pub unsanitized: HashMap<Rc<str>, crate::sanitize::Checks>,
    pub places: crate::sanitize::Places,
    /// The variables declared `_Thread_local`, by symbol.
    pub thread_locals: HashSet<Rc<str>>,
    /// The variables declared with the name of a type that gives them an
    /// alignment in place of that of their types, or with an attribute
    /// `aligned` that replaces it, below or above it (defined in the unit
    /// or not), by symbol: that alignment
    /// ([`crate::types::Types::named_align`]).
    pub named_aligns: HashMap<Rc<str>, NamedAlign>,
    /// The alignment an attribute `aligned` asks for the code of a function,
    /// by its symbol: the largest of its declarations, one after its
    /// definition too (as GCC does; clang leaves that one out and warns).
    pub code_aligns: HashMap<Rc<str>, u32>,
    /// The extensions of x86 that the functions declared with the attribute
    /// `target` may use, by symbol, in place of those of the command line
    /// ([`ryvex_ir::Function::cpu`]).
    pub targets: HashMap<Rc<str>, ryvex_codegen::cpu::Features>,
    /// The functions that a declaration says not to return (`noreturn`), by
    /// symbol: nothing is after a call of one.
    pub noreturns: HashSet<Rc<str>>,
    /// The target emulates thread-local variables (Android below API level
    /// 29, see [`ryvex_codegen::Target::emulated_tls`]): each is reached
    /// through `__emutls_get_address`, given its control variable
    /// `__emutls_v.NAME`, which a unit that defines the variable defines
    /// with its initial bytes in `__emutls_t.NAME`, as clang does.
    pub emulated_tls: bool,
    /// The target has thread-local variables of its own
    /// ([`ryvex_codegen::Target::native_tls`]: those of ELF, from API level
    /// 29 on for Android, of Windows and of macOS): each is defined in
    /// `.tdata` or `.tbss`, which the object writers of the two others put
    /// where their systems want it, and reached through the function that
    /// gives its address ([`ryvex_codegen::tls`]), for ELF in the model clang
    /// chooses. On the targets that have neither, `_Thread_local` is refused.
    pub elf_tls: bool,
    /// An exception may go through the functions of the unit
    /// ([`crate::Options::exceptions`]), and cleans the variables with the
    /// attribute `cleanup` on its way.
    pub exceptions: bool,
    /// The unit names `_Atomic`: its loads and stores carry no type tag
    /// ([`ryvex_ir::TypeTag`]), so that the optimizer keeps in their loops
    /// the plain accesses of a program that shares memory between threads.
    pub atomics: bool,
    /// The unit has a type of the attribute `may_alias`, whose accesses reach
    /// objects of any type: its loads and stores carry no type tag either,
    /// those of its other types included.
    pub may_alias: bool,
    /// The widest atomic operation of the target, in bytes: 0 where there is
    /// none ([`ryvex_codegen::threads::atomic_bytes`]).
    pub atomic_bytes: u32,
    /// Whether it has [`AtomicOp::Put`] and [`AtomicOp::Order`]
    /// ([`ryvex_codegen::atomics::in_place`]).
    pub atomic_orders: bool,
    /// The operations on 16 bytes are made of the instruction of the target
    /// ([`ryvex_codegen::threads::CAS_16`]), as clang has it: on AArch64, on
    /// x86-64 for macOS, and for Windows too, where clang calls libatomic,
    /// which has the same instruction.
    pub atomic_pair: bool,
    /// The inline definitions that a later declaration made the external
    /// ones: the symbol the calls before it have, and that of the function.
    pub external_inlines: HashMap<Rc<str>, Rc<str>>,
    /// The products and the quotients of `_Complex` numbers are the plain
    /// formulas ([`crate::Options::limited_range`]).
    pub limited_range: bool,
    /// The variables without a value are common symbols
    /// ([`crate::Options::common`]).
    pub common: bool,
}

/// Another name of a function or a variable of the unit.
#[derive(Clone, Debug)]
pub struct AliasDef {
    pub name: Rc<str>,
    /// The function or the variable, never another alias.
    pub target: Rc<str>,
    /// Declared `static`.
    pub local: bool,
    pub loc: Loc,
}

/// A function declared `__attribute__((constructor))` or `destructor`, with
/// its priority (65535 when it says none). Its address goes where the C
/// library of the system finds it: `.init_array` or `.fini_array` on Linux,
/// with the priority after a dot ([`ryvex_codegen::elf::structor_section`]);
/// a section of `.CRT` that tells the priority on Windows
/// ([`ryvex_codegen::coff::structor_section`]);
/// `__DATA,__mod_init_func` on macOS, sorted by priority, where a
/// destructor is given to `__cxa_atexit` by a constructor of its priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Structor {
    pub symbol: Rc<str>,
    /// A destructor.
    pub fini: bool,
    pub priority: u16,
}
