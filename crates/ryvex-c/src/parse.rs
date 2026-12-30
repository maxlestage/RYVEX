//! The parser of C17 and C23, which also checks types: declarations,
//! statements and (in [`expr`]) expressions become the typed tree of
//! [`crate::ast`]. C23 ([`parse_packed`] with a [`Dialect`]) has its words, its
//! prototypes and its `auto`; its other forms are read in every edition.
//!
//! The parser stops at the first error. GNU extensions the headers of the C
//! library use are accepted: `__attribute__((...))` (`aligned`, `packed`,
//! `noinline` and `always_inline` are followed, those of a symbol, as
//! `weak` and `section`, see [`symbols`], those of the fortified
//! headers too, see [`fortify`]; the others read and left),
//! `__asm__("name")` after a declarator (the name becomes the symbol),
//! or of a local variable (its register), the statements of inline assembly
//! (`asm`, in `asm.rs`), `__extension__`, `typeof`, statement expressions,
//! `case a ... b:`, and some builtins. `#pragma pack` reaches the parser as a list of the places
//! where the packing changes ([`parse_packed`]).
//!
//! Of the type qualifiers, `volatile` and `const` are followed everywhere
//! (see [`crate::types::Type::Volatile`], [`crate::types::Type::Const`],
//! [`Expr::volatile`] and [`Expr::constant`]): `const` tells `_Generic` the
//! types apart, and sends the objects with static storage to read-only
//! data. All three are kept for a debugger on the variables, the members and what
//! the functions return ([`Qualifiers`]).

mod asm;
mod atomic;
mod complex;
mod expr;
mod fortify;
mod gnu;
mod library;
mod neon;
mod simd;
mod symbols;
mod windows;

use crate::Dialect;
use crate::FpContract;
use crate::ast::*;
use crate::consteval;
use crate::conversions::{self, Conversions, Say};
use crate::diag::{Error, Loc, Result};
use crate::lex::{Kind, Token};
use crate::quad;
use crate::sanitize::Checks;
use crate::types::*;
use fortify::{FnExtra, Overload};
pub(crate) use gnu::is_gnu_builtin;
pub(crate) use library::{HALF_NAMES, is_quad_function, library_name};
use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::{Arch, Os, Target, half};
use ryvex_ir::{Inline, Linkage};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::rc::Rc;
pub use symbols::WeakPragma;
use symbols::{SymbolAttrs, Symbols};

/// How many statements, expressions, declarators and initializers may be
/// one in the other: a pair of parentheses is two, so that there may be 2048
/// of them, as many as clang takes.
pub const MAX_NESTING: u32 = 4096;

/// The greatest height of an expression ([`Expr::height`]): the operators
/// of a chain (`a + b + c`, `a && b && c`), one on the other.
pub const MAX_HEIGHT: u32 = 50_000;

const KEYWORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_Bool",
    "_Complex",
    "_Generic",
    "_Imaginary",
    "_Noreturn",
    "_Static_assert",
    "_Thread_local",
    "__thread",
    "typeof",
    "asm",
    "__asm__",
    "__asm",
    "__attribute__",
    "__attribute",
    "__builtin_va_list",
    "__builtin_ms_va_list",
    "__builtin_sysv_va_list",
    "__int128",
    "__typeof_unqual__",
    "__auto_type",
    "_BitInt",
    "_Float16",
    "__float128",
    "__float80",
    "__fp16",
    "__real__",
    "__imag__",
];

/// The words C23 adds that are not those of C17 under another name:
/// `bool`, `alignas`, `alignof`, `static_assert`, `thread_local` and
/// `typeof_unqual` are read as `_Bool`, `_Alignas`, `_Alignof`,
/// `_Static_assert`, `_Thread_local` and `__typeof_unqual__`
/// ([`Parser::c23_words`]).
const C23_KEYWORDS: &[&str] = &["true", "false", "nullptr", "constexpr"];

/// Words that start a type name or the specifiers of a declaration.
const DECL_START: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "unsigned",
    "_Bool",
    "_Complex",
    "struct",
    "union",
    "enum",
    "const",
    "volatile",
    "restrict",
    "_Atomic",
    "typedef",
    "extern",
    "static",
    "auto",
    "register",
    "inline",
    "_Noreturn",
    "_Thread_local",
    "__thread",
    "_Alignas",
    "typeof",
    "__attribute__",
    "__attribute",
    "__builtin_va_list",
    "__builtin_ms_va_list",
    "__builtin_sysv_va_list",
    "__int128",
    "__typeof_unqual__",
    "__auto_type",
    "_BitInt",
    "_Float16",
    "__float128",
    "__float80",
    "__fp16",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Storage {
    None,
    Typedef,
    Extern,
    Static,
}

/// The qualifiers of an object, and of what it points to (for a debugger).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Quals {
    constant: bool,
    volatile: bool,
    restrict: bool,
    /// Where `_Atomic` is among those of a pointer, until its type is made
    /// atomic ([`Parser::atomic_type`]).
    atomic: Option<Loc>,
    /// Those of what the object points to, as [`Qualifiers`] of an object.
    below: Qualifiers,
    /// The name of a type the declaration was written with.
    name: Option<TypeName>,
    /// The alignment a name of a type gives the object in place of that of
    /// its type (`typedef int u32a __attribute__((aligned(1)))`), below or
    /// above it: the object or the member is so aligned
    /// ([`Types::named_align`]), and a pointer to it says it when it is
    /// below ([`Type::Aligned`]).
    align: NamedAlign,
    /// `ms_abi` or `sysv_abi` among those of the level of the type being
    /// declared, until it is applied ([`Parser::convention`]).
    convention: Option<Convention>,
    /// The same among the specifiers: of the type declared in the end.
    of_all: Option<Convention>,
}

/// The attribute `ms_abi` (`Win64`) or `sysv_abi` (`SysV`) on x86-64, and
/// where it was.
type Convention = (ryvex_ir::Conv, Loc);

impl Quals {
    /// All of them, by level ([`Qualifiers`]).
    fn chain(self) -> Qualifiers {
        let top = Qualifiers {
            constant: self.constant as u32,
            volatile: self.volatile as u32,
            restrict: self.restrict as u32,
            name: self.name,
        };
        top.or(self.below.above())
    }

    /// `const` and `volatile` of the object itself.
    fn cv(self) -> Cv {
        Cv { constant: self.constant, volatile: self.volatile }
    }

    fn or(self, o: Quals) -> Quals {
        Quals {
            constant: self.constant || o.constant,
            volatile: self.volatile || o.volatile,
            restrict: self.restrict || o.restrict,
            atomic: self.atomic.or(o.atomic),
            below: self.below.or(o.below),
            name: self.name.or(o.name),
            convention: self.convention.or(o.convention),
            of_all: self.of_all.or(o.of_all),
            align: match (self.align, o.align) {
                (NamedAlign::NONE, a) | (a, NamedAlign::NONE) => a,
                (a, b) if a.align <= b.align => a,
                (_, b) => b,
            },
        }
    }
}

#[derive(Clone, Debug)]
enum Sym {
    /// A type name, with the qualifiers the typedef gave it, and its index
    /// in [`Types::typedefs`] (none for those of the compiler).
    Typedef(Type, Quals, Option<u32>),
    Local(u32, Type),
    /// A variable or function with static storage, by symbol.
    Global(Rc<str>, Type),
    Enum(i64, Type),
    /// A variable of file scope that is a register of the target.
    Register(Rc<str>, Type),
    /// A parameter of a function in the condition of its `enable_if` or
    /// `diagnose_if`, read again at a call: the argument of the call.
    Arg(Expr),
    /// An object declared `constexpr` (C23) of a scalar type: the object
    /// (a [`Sym::Local`] or a [`Sym::Global`]), and its value, which its
    /// name gives in expressions, constant ones too; `&` gives the address
    /// of the object.
    Constexpr(Box<Sym>, Expr),
}

#[derive(Clone, Debug)]
enum Tag {
    Record(u32),
    Enum(Type),
}

#[derive(Default)]
struct Scope {
    syms: HashMap<Rc<str>, Sym>,
    tags: HashMap<Rc<str>, Tag>,
    /// The labels the block declares of its own (`__label__ out;`), with
    /// the name each has in the function.
    labels: HashMap<Rc<str>, Rc<str>>,
}

struct SwitchCtx {
    /// How many scopes that no jump may enter are around it.
    within: usize,
    cases: Vec<(u64, u64)>,
    /// The same in the order of the type, by the lowest value of each.
    taken: BTreeMap<u64, u64>,
    default: bool,
    ty: Type,
}

/// The function being parsed.
struct FnCtx {
    name: Rc<str>,
    /// Its symbol.
    sym: Rc<str>,
    ret: Type,
    locals: Vec<Local>,
    variadic: bool,
    /// Where it first has `__builtin_va_arg_pack` or `_len`
    /// ([`FuncDef::packs`]).
    packs: Option<Loc>,
    /// The brace that ends the last compound statement read.
    end: Loc,
    /// The convention its type says ([`FuncType::conv`]).
    conv: ryvex_ir::Conv,
    switches: Vec<SwitchCtx>,
    breakable: u32,
    loops: u32,
    labels: HashMap<Rc<str>, Label>,
    /// The scopes around the statement being parsed that no jump may enter.
    within: Vec<Within>,
    /// The number of statement expressions met.
    statements: u32,
    /// Each `goto`, with the scopes it is in.
    gotos: Vec<(Rc<str>, Vec<Within>, Loc)>,
    /// The labels whose address is taken, with the number it is
    /// ([`Label::number`]) and where it is first taken.
    addressed: HashMap<Rc<str>, (u32, Loc)>,
    /// Each `goto *e`, with the scopes it is in.
    computed_gotos: Vec<(Vec<Within>, Loc)>,
    /// The same for the labels of `asm goto`, which are in `gotos` too.
    asm_gotos: Vec<(Rc<str>, Vec<Within>, Loc)>,
    /// The number of labels its blocks declared of their own.
    local_labels: u32,
    /// The values of its `const` variables of integers that constants
    /// initialize.
    constants: HashMap<u32, Expr>,
    /// The parameters with `pass_object_size(N)`: the local of the
    /// parameter, that of the size its caller passes after it, and `N`.
    sizes: Vec<(u32, u32, u8)>,
    /// The alignment the names of their types give the locals declared
    /// with them, by local, as `typeof` keeps it ([`Parser::type_aligns`]).
    type_aligns: HashMap<u32, NamedAlign>,
}

/// What the specifiers of a declaration say, besides the type.
#[derive(Clone, Copy, Debug, Default)]
struct Attrs {
    align: u64,
    /// `_Alignas` among the specifiers, asking for some alignment: it may
    /// not lower that of the type ([`Parser::check_alignas`]).
    alignas: bool,
    packed: bool,
    /// `inline` among the specifiers.
    inline: bool,
    /// `register` among the specifiers.
    register: bool,
    /// `_Thread_local` among the specifiers.
    thread_local: bool,
    /// `constexpr` among the specifiers (C23).
    constexpr: bool,
    /// No type among the specifiers but `auto` (C23) or `__auto_type`: the
    /// type is that of the initializer.
    infer: bool,
    /// `overloadable` (clang's overloading of C functions, which the
    /// headers of bionic use): see [`fortify`].
    overloadable: bool,
    /// `__declspec(dllimport)`: defined in a library of Windows.
    dllimport: bool,
    /// `noinline` or `always_inline` among the attributes.
    hint: Inline,
    /// Where `_Atomic` is among the specifiers as a qualifier.
    atomic: Option<Loc>,
    /// `gnu_inline`: an `extern inline` definition is only there to be
    /// inlined, never an external definition.
    gnu_inline: bool,
    /// `uninitialized`: a local left as it is by
    /// `-ftrivial-auto-var-init=zero`.
    uninitialized: bool,
    /// `visibility("hidden")` (or `"internal"`): `Some(true)`;
    /// `visibility("default")` (or `"protected"`): `Some(false)`.
    hidden: Option<bool>,
    /// `constructor`: `Some((false, priority))`; `destructor`:
    /// `Some((true, priority))`.
    init: Option<(bool, u16)>,
    /// The qualifiers among the specifiers: those of the base type.
    quals: Quals,
    /// `vector_size(n)` (`n` bytes), `ext_vector_type(n)` (`n` elements)
    /// or a vector mode of GCC (`mode(V4SF)`, `n` bytes of elements of a
    /// size): the base type is a vector ([`Parser::vector_type`]), and
    /// where the attribute was.
    vector: Option<(u64, VectorAttr, Loc)>,
    /// `target("...")` on x86 and AArch64: the extensions of the processor
    /// the function may use ([`Unit::targets`]).
    target: Option<Features>,
    /// `transparent_union`, on a union or on a name of its type: where it
    /// was ([`Parser::transparent_union`]).
    transparent: Option<Loc>,
    /// `cleanup(f)`: the token of the name of the function
    /// ([`Parser::cleanup`]).
    cleanup: Option<usize>,
    /// `ms_abi` or `sysv_abi`, on x86-64.
    convention: Option<Convention>,
}

/// The attribute that makes a vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VectorAttr {
    Size,
    Ext,
    /// `mode(V<n><m>)`: the elements of the mode `m`, of this many bytes,
    /// floats or integers.
    Mode(u64, bool),
    /// `mode(DI)`, `mode(SF)`... of a scalar: not a vector, but an integer or
    /// a float of that many bytes, in place of the type.
    Scalar(bool),
    /// `mode(DC)`...: the `_Complex` type whose parts have that many bytes.
    Complex,
}

impl Attrs {
    /// With what follows the declarator.
    fn with(self, more: Attrs) -> Attrs {
        Attrs {
            align: self.align.max(more.align),
            alignas: self.alignas,
            packed: self.packed || more.packed,
            inline: self.inline,
            register: self.register,
            thread_local: self.thread_local,
            constexpr: self.constexpr,
            infer: self.infer,
            overloadable: self.overloadable || more.overloadable,
            dllimport: self.dllimport || more.dllimport,
            hint: if more.hint == Inline::Auto { self.hint } else { more.hint },
            atomic: None,
            gnu_inline: self.gnu_inline || more.gnu_inline,
            uninitialized: self.uninitialized || more.uninitialized,
            hidden: more.hidden.or(self.hidden),
            init: more.init.or(self.init),
            quals: self.quals,
            vector: None,
            target: more.target.or(self.target),
            transparent: more.transparent.or(self.transparent),
            cleanup: more.cleanup.or(self.cleanup),
            convention: None,
        }
    }
}

/// `ms_abi`, `sysv_abi` or `regparm` where the type it is written after is neither a
/// function nor a pointer to one, nor made one next.
fn misplaced_convention<T>((conv, loc): Convention) -> Result<T> {
    let name = match conv {
        ryvex_ir::Conv::Win64 => "ms_abi",
        ryvex_ir::Conv::SysV => "sysv_abi",
        _ => "regparm",
    };
    err(loc, format!("the attribute '{name}' only applies to a function or a pointer to one, which this is not"))
}

/// A parameter of a function declarator.
#[derive(Clone, Debug)]
struct Param {
    name: Option<Rc<str>>,
    ty: Type,
    loc: Loc,
    volatile: bool,
    quals: Qualifiers,
    /// `pass_object_size(N)` (or `pass_dynamic_object_size(N)`, with
    /// `true`): the caller passes `__builtin_object_size(arg, N)` after it.
    pos: Option<(u8, bool)>,
    /// The token its declaration starts at.
    start: usize,
    /// When its type has an array of variable length, what a definition
    /// reads again to compute the length ([`Parser::sized_param`]).
    sized: Option<Sized>,
}

/// Where the declaration of a parameter is read again: its declarators,
/// with the type before them and its qualifiers.
#[derive(Clone, Debug)]
struct Sized {
    at: usize,
    base: Type,
    quals: Quals,
}

/// A declarator: the name, its place, the type, the qualifiers of the object
/// declared, and the parameters when it declares a function.
struct Declarator {
    name: Option<(Rc<str>, Loc)>,
    ty: Type,
    quals: Quals,
    params: Vec<Param>,
}

/// A global variable as it is being declared.
struct GlobalState {
    index: usize,
    defined: bool,
}

pub struct Parser {
    toks: Vec<Token>,
    pos: usize,
    arch: Arch,
    os: Os,
    pub types: Types,
    scopes: Vec<Scope>,
    unit: Unit,
    globals: HashMap<Rc<str>, GlobalState>,
    fctx: Option<FnCtx>,
    counter: u32,
    /// How many labels had their address taken ([`Label::number`]).
    addressed: u32,
    /// How many enumerations have been numbered ([`Type::Int`]).
    enums: u32,
    /// Those declared before their definition.
    early_enums: HashSet<u32>,
    /// The parameters of the last function declarator parsed.
    last_params: Vec<Param>,
    /// The scope of these parameters, with the tags and the enumerators
    /// they declare: that of the function when this is its definition.
    last_scope: Scope,
    /// The last structure or union defined without a tag.
    untagged: Option<u32>,
    char_signed: bool,
    /// [`Pragmas::diagnostics`], and those of the options before them.
    diagnostics: Vec<(usize, Conversions, String)>,
    /// [`Pragmas::system_files`].
    system_files: Vec<bool>,
    /// [`Pragmas::lines`].
    said_lines: crate::diag::Lines,
    /// [`Unit::warnings`]: a piece of the program read twice says a thing
    /// once.
    warnings: RefCell<Vec<(Loc, String)>>,
    /// [`Unit::unsaid`].
    unsaid: Cell<bool>,
    /// The symbols of functions declared `static`.
    static_funcs: HashSet<Rc<str>>,
    /// The functions with a declaration that makes their definition an
    /// external one: not `inline`, or `extern`.
    external_decls: HashSet<Rc<str>>,
    /// What the declarations of a function tell the inliner, by symbol.
    hints: HashMap<Rc<str>, Inline>,
    /// The alignment the names of their types give the variables with
    /// static storage declared with them, by symbol: what `typeof` of
    /// such a variable keeps, without what an attribute of the variable
    /// asks ([`crate::ast::Unit::named_aligns`] has both).
    type_aligns: HashMap<Rc<str>, NamedAlign>,
    /// Where `#pragma pack` changes the packing: the index of the first
    /// token it applies to, and the new value (0 for none), in order.
    packs: Vec<(usize, u64)>,
    /// [`Pragmas::visibilities`].
    visibilities: Vec<(usize, Option<bool>, String)>,
    /// Where `#pragma STDC FP_CONTRACT` is: the index of the first token
    /// after it, what it says (`None` for `DEFAULT`) and its place, in
    /// order; and the first not yet met.
    contracts: Vec<(usize, Option<FpContract>, Loc)>,
    next_contract: usize,
    /// What the last of them at file scope said (`None`: the command line).
    contract: Option<FpContract>,
    /// Where `#pragma STDC FENV_ACCESS` is: the index of the first token
    /// after it, whether it says `ON` and its place, in order; and the
    /// first not yet met.
    fenvs: Vec<(usize, bool, Loc)>,
    next_fenv: usize,
    /// The pragmas of the extensions of the processor to come, and what the
    /// last one read says of the functions declared from here on.
    target_pragmas: VecDeque<TargetPragma>,
    target_said: Option<Features>,
    /// Whether it is `ON` here: for the rest of the compound statement it
    /// began, or of the unit at file scope.
    fenv: bool,
    /// Whether it was `ON` somewhere in the body of the function being
    /// parsed ([`FuncDef::strict_float`]).
    strict: bool,
    /// The extensions of the processor the function being parsed may use.
    cpu: Features,
    /// What `peek` gives at the end.
    eof: Token,
    /// How many statements, expressions, declarators and initializers the
    /// one being parsed is in ([`Parser::nested`]).
    nesting: u32,
    /// The sizes of the arrays of variable length of the types parsed and
    /// not yet computed: assignments of their hidden locals
    /// ([`Type::Vla`]), which the statement or the expression that holds
    /// the type evaluates first.
    pending_sizes: Vec<Expr>,
    /// The depth of the lists of parameters being parsed: an array of
    /// variable length there is a pointer, its length not evaluated.
    in_params: u32,
    /// What is read is to be a constant: `__builtin_constant_p` says what
    /// is known here, without waiting for the optimizer.
    wants_constant: bool,
    /// An array of variable length was read among parameters
    /// ([`Param::sized`]).
    sized: bool,
    /// The next specifiers may have no type at all, at the start of a
    /// declaration of the file (`main() {}`, where C89 has an `int`).
    type_may_miss: bool,
    /// The qualifiers in the brackets of the array read last, those of the
    /// pointer when it is a parameter (`int a[const 3]`).
    bracket_quals: Quals,
    /// The `pass_object_size` of the parameter being declared.
    pos_attr: Option<(u8, bool)>,
    /// What the attributes of the declaration being parsed say of a
    /// function beyond [`Attrs`]: conditions, `unavailable`, `error`.
    decl_extra: FnExtra,
    /// The attribute RYVEX does not have ([`Parser::missing_attribute`]) of
    /// the declaration being read, and its place; and those of the symbols
    /// only declared so far, which are refused when they are used or defined:
    /// `<pthread.h>` has some that few programs use.
    missing: Option<(Rc<str>, Loc)>,
    missing_of: HashMap<Rc<str>, Rc<str>>,
    /// What the attributes of the declaration being read say of its symbol,
    /// and what those of the unit said of theirs.
    symbol_attrs: SymbolAttrs,
    symbols: Symbols,
    /// The functions of a name that has overloads (`overloadable`, or
    /// parameters with `pass_object_size`, or `enable_if`), by name.
    overloads: HashMap<Rc<str>, Vec<Overload>>,
    /// What the attributes say of the functions without overloads, by
    /// symbol.
    fn_extra: HashMap<Rc<str>, FnExtra>,
    /// The local copies of the `extern inline` definitions with
    /// `gnu_inline`, by the name of the function: what calls by that name
    /// call (another name may have the same symbol: the one of the
    /// library, as glibc's `__realpath_alias`).
    gnu_copies: HashMap<Rc<str>, Rc<str>>,
    /// The functions with an inline definition of C99, which is not the
    /// external one: the symbol of each, and that of the local copy its
    /// calls by name call ([`Parser::gnu_copies`] too). The definition is
    /// the external one after all if a later declaration says so.
    inline_copies: Vec<(Rc<str>, Rc<str>)>,
    /// Whether the unit needs the functions of [`crate::complex`] for the
    /// numbers of `double`, and for those of `float`.
    complex_functions: Cell<(bool, bool)>,
    /// Whether it asks the processor what it has, by the functions of
    /// [`crate::cpuid`].
    cpu_functions: bool,
    /// The functions of the compiler of Windows that the program declared,
    /// called as such.
    known_calls: HashSet<Rc<str>>,
    /// The symbols of the functions declared `inline` with `gnu_inline`.
    gnu_inline: HashSet<Rc<str>>,
    /// The unit is read as C23 ([`crate::Standard::C23`]).
    c23: bool,
    /// The places of the words `_Float32`, `_Float64`..., read as `float`,
    /// `double`... ([`Parser::float_words`]).
    float_names: HashSet<usize>,
    dialect: Dialect,
    /// The initializer of the object being declared, read already to give
    /// it its type (`auto x = 1.5;`): what its declaration initializes it
    /// with in place of the tokens after a `=`.
    inferred: Option<Expr>,
    /// The attributes of C23 after the name of the last declarator
    /// (`int x [[gnu::aligned(8)]]`), which the attributes after the
    /// declarator join ([`Parser::decl_suffix`]).
    name_attrs: Attrs,
}

/// A vector mode of GCC (`V4SF`, `__V16QI__`): the number of elements,
/// the bytes of one, and whether they are floats.
fn vector_mode(name: &str) -> Option<(u64, u64, bool)> {
    let mode = name.trim_matches('_').strip_prefix('V')?;
    let digits = mode.find(|c: char| !c.is_ascii_digit())?;
    let count: u64 = mode[..digits].parse().ok()?;
    let (bytes, float) = match &mode[digits..] {
        "QI" => (1, false),
        "HI" => (2, false),
        "SI" => (4, false),
        "DI" => (8, false),
        "SF" => (4, true),
        "DF" => (8, true),
        _ => return None,
    };
    (count > 0).then_some((count, bytes, float))
}

/// A mode of GCC for a scalar (`DI`, `__QI__`, `word`, `SF`): its bytes, and
/// whether it is of floats.
fn scalar_mode(name: &str, types: &Types) -> Option<(u64, bool)> {
    Some(match name.trim_matches('_') {
        "QI" | "byte" => (1, false),
        "HI" => (2, false),
        "SI" => (4, false),
        "DI" => (8, false),
        "TI" => (16, false),
        "word" | "pointer" | "unwind_word" => (types.pointer_size(), false),
        "HF" if types.half => (2, true),
        "SF" => (4, true),
        "DF" => (8, true),
        "XF" if types.x87 => (10, true),
        "TF" if types.float128 => (16, true),
        // Those of a `_Complex` type, by the bytes of a part.
        "SC" => (4, true),
        "DC" => (8, true),
        "XC" if types.x87 => (10, true),
        "TC" if types.float128 => (16, true),
        _ => return None,
    })
}

/// The array a pointer points into, when it is written as one of its
/// elements: `a`, `a + i`.
fn array_of(p: &Expr) -> Option<&Expr> {
    match &p.kind {
        ExprKind::Decay(a) if a.ty.is_array() => Some(a),
        ExprKind::PtrAdd(a, _, _) => match &a.kind {
            ExprKind::Decay(a) if a.ty.is_array() => Some(a),
            _ => None,
        },
        _ => None,
    }
}

pub fn err<T>(loc: Loc, msg: impl Into<String>) -> Result<T> {
    Err(Error::new(loc, msg))
}

/// Whether plain `char` is signed: on macOS and Windows, and on Linux for
/// x86-64, i686, LoongArch, MIPS and SPARC. AArch64, ARMv7, RISC-V, PowerPC
/// and s390x have it unsigned there, and on FreeBSD.
pub fn char_is_signed(target: Target) -> bool {
    !target.os.elf()
        || matches!(
            target.arch,
            Arch::X86_64 | Arch::I686 | Arch::Loongarch64 | Arch::Mips64el | Arch::Mips64 | Arch::Sparc64
        )
}

/// Parses and checks the tokens of a translation unit, for Linux on `arch`.
pub fn parse(tokens: Vec<Token>, arch: Arch) -> std::result::Result<Unit, Vec<Error>> {
    parse_for(tokens, Target::new(arch, Os::Linux))
}

/// Parses and checks the tokens of a translation unit, with the types of a
/// target.
pub fn parse_for(tokens: Vec<Token>, target: Target) -> std::result::Result<Unit, Vec<Error>> {
    parse_packed(tokens, target, Pragmas::default(), Dialect::default())
}

/// A pragma that says which extensions of the processor the functions after
/// it may use (`#pragma GCC target`, `pop_options`...).
#[derive(Clone, Debug)]
pub struct TargetPragma {
    /// The index of the first token after it.
    pub at: usize,
    pub cpu: Features,
    /// `#pragma clang attribute`.
    pub clang: bool,
    /// Its text, after `#pragma`.
    pub text: String,
    pub loc: Loc,
}

/// What the pragmas of a unit say, each by the index of the first token it
/// applies to, in their order.
#[derive(Default)]
pub struct Pragmas {
    /// `#pragma pack`: the packing it sets (0 for none).
    pub packs: Vec<(usize, u64)>,
    /// `#pragma GCC visibility`: whether the symbols are hidden from a
    /// token on (`None`: what the command line says), and its text.
    pub visibilities: Vec<(usize, Option<bool>, String)>,
    /// The contraction of products.
    pub contracts: Vec<(usize, Option<FpContract>, Loc)>,
    /// The access to the environment of floats.
    pub fenvs: Vec<(usize, bool, Loc)>,
    /// Whether it is `ON` before the first of them
    /// ([`crate::Options::rounding_math`]).
    pub fenv: bool,
    /// Those that make symbols weak, of the whole unit.
    pub weaks: Vec<WeakPragma>,
    /// Those of the extensions of the processor.
    pub targets: Vec<TargetPragma>,
    /// What is said of the conversions of pointers from a token on, and the
    /// text of the pragma.
    pub diagnostics: Vec<(usize, Conversions, String)>,
    /// The files that are headers of the system, by index
    /// ([`crate::diag::SourceFile::system`]).
    pub system_files: Vec<bool>,
    /// What `#line` says of the lines.
    pub lines: crate::diag::Lines,
}

impl Pragmas {
    /// Takes `__extension__`, which says nothing here, out of the tokens
    /// whose places these are.
    fn without_extension(&mut self, tokens: &mut Vec<Token>) {
        let says_nothing = |t: &Token| t.kind == Kind::Ident && &*t.text == "__extension__";
        let gone: Vec<usize> = (0..tokens.len()).filter(|&i| says_nothing(&tokens[i])).collect();
        if gone.is_empty() {
            return;
        }
        tokens.retain(|t| !says_nothing(t));
        let places = self.packs.iter_mut().map(|p| &mut p.0);
        let places = places.chain(self.visibilities.iter_mut().map(|p| &mut p.0));
        let places = places.chain(self.contracts.iter_mut().map(|p| &mut p.0));
        let places = places.chain(self.fenvs.iter_mut().map(|p| &mut p.0));
        let places = places.chain(self.targets.iter_mut().map(|p| &mut p.at));
        for at in places.chain(self.diagnostics.iter_mut().map(|p| &mut p.0)) {
            *at -= gone.partition_point(|g| g < at);
        }
    }
}

/// Parses as [`parse_for`] does, with what the pragmas said, and in the
/// dialect given.
pub fn parse_packed(
    mut tokens: Vec<Token>,
    target: Target,
    mut pragmas: Pragmas,
    dialect: Dialect,
) -> std::result::Result<Unit, Vec<Error>> {
    pragmas.without_extension(&mut tokens);
    let plain: Vec<&str> = dialect.plain_words().collect();
    if !plain.is_empty() {
        for t in tokens.iter_mut().filter(|t| t.kind == Kind::Ident && plain.contains(&&*t.text)) {
            t.kind = Kind::Name;
        }
    }
    let mut p = Parser::new(tokens, target);
    p.packs = pragmas.packs;
    p.visibilities = pragmas.visibilities;
    p.contracts = pragmas.contracts;
    p.fenvs = pragmas.fenvs;
    p.fenv = pragmas.fenv;
    p.symbols.pragmas = pragmas.weaks;
    p.target_pragmas = pragmas.targets.into();
    p.diagnostics = pragmas.diagnostics;
    p.system_files = pragmas.system_files;
    p.said_lines = pragmas.lines;
    p.dialect = dialect;
    p.char_signed = dialect.char_signed.unwrap_or(p.char_signed);
    if dialect.float_words {
        p.float_words();
    }
    if dialect.c23 {
        p.c23_words();
    }
    match p.unit() {
        Ok(()) => {
            let mut unit = std::mem::take(&mut p.unit);
            unit.warnings = p.warnings.take();
            unit.unsaid = p.unsaid.get();
            unit.types = std::mem::take(&mut p.types);
            unit.common = dialect.common;
            unit.exceptions = dialect.exceptions;
            unit.limited_range = dialect.limited_range;
            Ok(unit)
        }
        Err(e) => Err(vec![e]),
    }
}

/// The word that a GNU spelling of one stands for: a keyword too, which the
/// preprocessor leaves as it is, as those of GCC and clang do. A program may
/// define either as the other (`#define restrict __restrict`, that
/// `configure` writes), or `inline` as more, as Linux does.
fn gnu_word(text: &str) -> Option<&'static str> {
    let word = text.strip_prefix("__")?;
    Some(match word.strip_suffix("__").unwrap_or(word) {
        "alignof" => "_Alignof",
        "complex" => "_Complex",
        "const" => "const",
        "imag" => "__imag__",
        "inline" => "inline",
        "real" => "__real__",
        "restrict" => "restrict",
        "signed" => "signed",
        "typeof" => "typeof",
        "typeof_unqual" => "__typeof_unqual__",
        "volatile" => "volatile",
        _ => return None,
    })
}

impl Parser {
    pub fn new(mut toks: Vec<Token>, target: Target) -> Parser {
        for t in toks.iter_mut().filter(|t| t.kind == Kind::Ident) {
            if let Some(word) = gnu_word(&t.text) {
                t.text = word.into();
            }
        }
        let end = toks.last().map_or(Loc::default(), |t| t.loc);
        let (arch, os) = (target.arch, target.os);
        let mut p = Parser {
            toks,
            pos: 0,
            arch,
            os,
            types: Types {
                ms_layout: os == Os::Windows,
                big_endian: arch.byte_order() == ryvex_ir::ByteOrder::Big,
                ilp32: matches!(arch, Arch::I686 | Arch::Riscv32 | Arch::Armv7),
                align_cap: match arch {
                    Arch::I686 => 4,
                    // s390x aligns `__int128` to 8 bytes.
                    Arch::S390x => 8,
                    _ => 0,
                },
                vector_align_cap: match (arch, os) {
                    (Arch::Aarch64, _) | (Arch::X86_64, Os::Macos) => 16,
                    (Arch::Armv7, _) => 8,
                    _ => 0,
                },
                large_array_align: if arch == Arch::X86_64 && os != Os::Windows { 16 } else { 0 },
                bitint_align16: matches!(arch, Arch::Aarch64 | Arch::Loongarch64),
                atomic_align8: matches!(
                    arch,
                    Arch::Loongarch64 | Arch::Mips64 | Arch::Mips64el | Arch::Sparc64 | Arch::Armv7 | Arch::I686
                ),
                quad: crate::abi::binary128_long_double(target) || crate::abi::x87_long_double(target),
                x87: crate::abi::x87_long_double(target),
                mmx_integer: arch == Arch::X86_64 && matches!(os, Os::Macos | Os::Freebsd(_)),
                unnamed_bits_align: matches!(arch, Arch::Aarch64 | Arch::Armv7) && !matches!(target.os, Os::Macos),
                unnamed_bits_pad: arch == Arch::X86_64
                    && (matches!(os, Os::Macos | Os::Freebsd(_)) || target.is_android()),
                long_double_refused: crate::abi::long_double_refused(target),
                soft_float: target.softfp(),
                float128: crate::abi::has_float128(target),
                half: crate::types::has_half(arch),
                fp16: matches!(arch, Arch::Aarch64 | Arch::Armv7),
                half_excess: arch != Arch::Aarch64,
                half_varargs_double: arch == Arch::Aarch64 && os == Os::Macos,
                ..Types::default()
            }
            .with_complex(),
            scopes: vec![Scope::default()],
            unit: Unit {
                os,
                emulated_tls: target.emulated_tls(),
                elf_tls: target.native_tls(),
                atomic_bytes: ryvex_codegen::threads::atomic_bytes(target),
                atomic_orders: ryvex_codegen::atomics::in_place(target.arch),
                atomic_pair: arch == Arch::Aarch64 || arch == Arch::X86_64 && !os.elf(),
                ..Unit::default()
            },
            globals: HashMap::new(),
            fctx: None,
            counter: 0,
            addressed: 0,
            enums: 0,
            early_enums: HashSet::new(),
            last_params: vec![],
            last_scope: Scope::default(),
            untagged: None,
            char_signed: char_is_signed(target),
            static_funcs: HashSet::new(),
            external_decls: HashSet::new(),
            hints: HashMap::new(),
            type_aligns: HashMap::new(),
            packs: vec![],
            visibilities: vec![],
            contracts: vec![],
            fenvs: vec![],
            next_fenv: 0,
            target_pragmas: VecDeque::new(),
            target_said: None,
            fenv: false,
            strict: false,
            cpu: cpu::current(),
            next_contract: 0,
            contract: None,
            nesting: 0,
            eof: Token::eof(Loc::default()),
            pending_sizes: vec![],
            in_params: 0,
            wants_constant: false,
            sized: false,
            type_may_miss: false,
            bracket_quals: Quals::default(),
            pos_attr: None,
            decl_extra: FnExtra::default(),
            missing: None,
            missing_of: HashMap::new(),
            symbol_attrs: SymbolAttrs::default(),
            symbols: Symbols::default(),
            overloads: HashMap::new(),
            fn_extra: HashMap::new(),
            gnu_copies: HashMap::new(),
            inline_copies: vec![],
            complex_functions: Cell::default(),
            cpu_functions: false,
            known_calls: HashSet::new(),
            gnu_inline: HashSet::new(),
            c23: false,
            float_names: HashSet::new(),
            dialect: Dialect::default(),
            diagnostics: vec![],
            system_files: vec![],
            said_lines: crate::diag::Lines::default(),
            warnings: RefCell::default(),
            unsaid: Cell::default(),
            inferred: None,
            name_attrs: Attrs::default(),
        };
        p.eof.loc = end;
        // The names GCC and clang give the 128-bit integers.
        if !p.types.ilp32 {
            for (name, signed) in [("__int128_t", true), ("__uint128_t", false)] {
                p.declare(name.into(), Sym::Typedef(Type::int(IntKind::Int128, signed), Quals::default(), None));
            }
        }
        if arch == Arch::Aarch64 && !matches!(os, Os::Windows | Os::Macos) {
            p.declare_vectors();
        }
        p
    }

    /// The names GCC gives the types of the vectors of AArch64, which
    /// `<math.h>` of the GNU C library reads: those of NEON, and those of SVE,
    /// whose size the processor alone knows, as the types of functions that
    /// are elsewhere.
    fn declare_vectors(&mut self) {
        let int = Type::int;
        let elements = [
            ("Int8", int(IntKind::Char, true), 1),
            ("Int16", int(IntKind::Short, true), 2),
            ("Int32", int(IntKind::Int, true), 4),
            ("Int64", int(IntKind::Long, true), 8),
            ("Uint8", int(IntKind::Char, false), 1),
            ("Uint16", int(IntKind::Short, false), 2),
            ("Uint32", int(IntKind::Int, false), 4),
            ("Uint64", int(IntKind::Long, false), 8),
            ("Poly8", int(IntKind::Char, false), 1),
            ("Poly16", int(IntKind::Short, false), 2),
            ("Poly64", int(IntKind::Long, false), 8),
            ("Float16", Type::Half(true), 2),
            ("Float32", Type::Float, 4),
            ("Float64", Type::Double(false), 8),
        ];
        for (name, of, size) in elements {
            for bytes in [8, 16] {
                let n = bytes / size;
                let vector = Type::Vector(Rc::new(of.clone()), n, bytes);
                // Of one element, the names GCC has.
                if n > 1 || matches!(name, "Int64" | "Uint64" | "Float64" | "Poly64") {
                    self.declare(format!("__{name}x{n}_t").into(), Sym::Typedef(vector, Quals::default(), None));
                }
            }
            if !name.starts_with("Poly") {
                self.declare_unsized(&format!("__SV{name}_t"));
            }
        }
        self.declare_unsized("__SVBool_t");
    }

    /// The name of a type of the compiler that no object has.
    fn declare_unsized(&mut self, name: &str) {
        let name: Rc<str> = name.into();
        let id = self.new_record(Some(name.clone()), false);
        self.declare(name, Sym::Typedef(Type::Record(id), Quals::default(), None));
    }

    // --- Tokens ---

    fn peek(&self) -> &Token {
        self.toks.get(self.pos).unwrap_or(&self.eof)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn loc(&self) -> Loc {
        match self.toks.get(self.pos) {
            Some(t) => t.loc,
            None => self.toks.last().map_or(Loc::default(), |t| t.loc),
        }
    }

    fn peek_at(&self, k: usize) -> Option<&Token> {
        self.toks.get(self.pos + k)
    }

    fn is(&self, s: &str) -> bool {
        !self.at_end() && self.peek().is(s)
    }

    fn is_at(&self, k: usize, s: &str) -> bool {
        self.peek_at(k).is_some_and(|t| t.is(s))
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.is(s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, s: &str) -> Result<Loc> {
        if self.is(s) {
            self.pos += 1;
            return Ok(self.toks[self.pos - 1].loc);
        }
        if self.at_end() {
            return err(self.loc(), format!("expected '{s}' at the end of the file"));
        }
        err(self.loc(), format!("expected '{s}' before '{}'", self.peek().text))
    }

    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        self.pos += 1;
        t
    }

    /// Parses a piece of the program that may hold others of its kind, by
    /// `piece`, unless it is in too many of them: the parser and what reads
    /// its trees go down as deep as the program does.
    fn nested<T>(&mut self, piece: impl FnOnce(&mut Parser) -> Result<T>) -> Result<T> {
        if self.nesting >= MAX_NESTING {
            return err(self.loc(), "the program is nested too deeply here");
        }
        self.nesting += 1;
        let r = piece(self);
        self.nesting -= 1;
        r
    }

    /// An identifier (not a keyword).
    fn is_ident(&self) -> bool {
        !self.at_end() && self.is_name(self.peek())
    }

    /// Whether a token is an identifier (not a keyword).
    fn is_name(&self, t: &Token) -> bool {
        t.kind == Kind::Name || t.kind == Kind::Ident && !self.is_keyword(&t.text)
    }

    fn is_keyword(&self, word: &str) -> bool {
        KEYWORDS.contains(&word) || self.c23 && C23_KEYWORDS.contains(&word)
    }

    /// The names of floating types that GCC has as words since its version 7
    /// (TS 18661-3), for a unit told of one ([`Options::gnuc_version`]):
    /// those of the types they are the formats of. (glibc declares them
    /// itself for an older one.)
    fn float_words(&mut self) {
        for (i, t) in self.toks.iter_mut().enumerate() {
            if t.kind != Kind::Ident {
                continue;
            }
            // `__builtin_sqrtf64` is `__builtin_sqrt`, and so on.
            if let Some(name) = t.text.strip_prefix("__builtin_") {
                let named = [("f32", "f"), ("f64", ""), ("f32x", ""), ("f64x", "l")]
                    .iter()
                    .find_map(|(end, own)| Some((name.strip_suffix(end)?, own)))
                    .filter(|(n, _)| {
                        library::is_quad_function(n) || matches!(*n, "fabs" | "huge_val" | "inf" | "nan" | "nans")
                    });
                if let Some((name, own)) = named {
                    t.text = format!("__builtin_{name}{own}").into();
                }
                continue;
            }
            let word = match &*t.text {
                "_Float32" => "float",
                "_Float64" | "_Float32x" => "double",
                "_Float64x" if self.types.size(&Type::Double(true)) > 8 => "__float80",
                "_Float128" if self.types.float128 => "__float128",
                _ => continue,
            };
            self.float_names.insert(i);
            t.text = word.into();
        }
    }

    /// Reads the unit as C23: its new words, the type of `nullptr`.
    fn c23_words(&mut self) {
        self.c23 = true;
        for t in &mut self.toks {
            if t.kind != Kind::Ident {
                continue;
            }
            let word = match &*t.text {
                "bool" => "_Bool",
                "alignas" => "_Alignas",
                "alignof" => "_Alignof",
                "static_assert" => "_Static_assert",
                "thread_local" => "_Thread_local",
                "typeof_unqual" => "__typeof_unqual__",
                _ => continue,
            };
            t.text = word.into();
        }
        let id = self.new_record(Some("nullptr_t".into()), false);
        self.types.nullptr_record = Some(id);
    }

    /// `nullptr_t`, the type of `nullptr` (C23): a pointer to a structure
    /// that is never complete, which no name reaches, so that `_Generic`
    /// tells it from the other pointers; passed, compared and converted as
    /// a pointer, converted to any pointer and to `bool`.
    pub(super) fn nullptr_type(&self) -> Option<Type> {
        Some(Type::ptr(Type::Record(self.types.nullptr_record?)))
    }

    /// Whether a type is `nullptr_t`.
    pub(super) fn is_nullptr_type(&self, t: &Type) -> bool {
        self.types.is_nullptr(t)
    }

    fn ident(&mut self) -> Result<(Rc<str>, Loc)> {
        if self.is_ident() {
            let t = self.next();
            return Ok((t.text, t.loc));
        }
        if self.at_end() {
            return err(self.loc(), "expected an identifier at the end of the file");
        }
        err(self.loc(), format!("expected an identifier before '{}'", self.peek().text))
    }

    fn fresh(&mut self, base: &str) -> Rc<str> {
        self.counter += 1;
        format!("{base}.{}", self.counter).into()
    }

    // --- Scopes ---

    fn lookup(&self, name: &str) -> Option<&Sym> {
        self.scopes.iter().rev().find_map(|s| s.syms.get(name))
    }

    fn lookup_tag(&self, name: &str) -> Option<&Tag> {
        self.scopes.iter().rev().find_map(|s| s.tags.get(name))
    }

    fn declare(&mut self, name: Rc<str>, sym: Sym) {
        self.scopes.last_mut().expect("a scope").syms.insert(name, sym);
    }

    /// The qualifiers of a name of a type: those of its declaration, with
    /// the alignment its attribute `aligned` gives a scalar type, a
    /// structure, a union or an array in place of that of the type, below or
    /// above it (see [`Quals::align`]), as GCC and clang take it: it replaces
    /// what the name it is written with gave (`typedef u32a u32b
    /// __attribute__((aligned(2)))` is aligned to 2). The size stays that
    /// of the type. The names of other types keep the layout of their
    /// types. A structure not yet complete keeps the alignment asked, which
    /// its own may turn out to be.
    fn typedef_quals(&self, ty: &Type, quals: Quals, align: u64) -> Quals {
        if !ty.takes_named_align() || align == 0 {
            return quals;
        }
        let same = self.types.is_complete(ty) && align == self.types.align(ty);
        Quals { align: if same { NamedAlign::NONE } else { NamedAlign::of(ty, align) }, ..quals }
    }

    /// The alignment a variable of type `ty` declared with the qualifiers
    /// `quals` and an attribute `aligned` (or `_Alignas`) of `attr` bytes (0
    /// for none) has in place of that of its type: that of the attribute,
    /// below the alignment of its type or of the name of its type too,
    /// whatever the type (a structure, an array), as GCC and clang take it
    /// on a variable (not on a member, which it only raises), else that of
    /// the name of its type ([`Quals::align`]).
    fn variable_named_align(&self, ty: &Type, quals: Quals, attr: u64) -> NamedAlign {
        if attr == 0 { quals.align } else { NamedAlign::of(ty, attr) }
    }

    /// The alignment the name of the type of the object `e` designates
    /// gives it, as `typeof` keeps it: that of a variable, a member or what
    /// a pointer points to declared with such a name, but not what an
    /// attribute of a variable asks ([`Parser::type_aligns`]). It may be
    /// that of an array `e` is an element of, which says nothing of `e`
    /// ([`NamedAlign::on`]).
    fn typeof_align(&self, e: &Expr) -> NamedAlign {
        match &e.kind {
            ExprKind::Local(id) | ExprKind::CompoundLocal(id, _) => {
                self.fctx.as_ref().and_then(|c| c.type_aligns.get(id)).copied().unwrap_or_default()
            }
            ExprKind::Global(sym) => self.type_aligns.get(sym).copied().unwrap_or_default(),
            // An element of an array: as the array was declared.
            ExprKind::Deref(p) if let Some(array) = array_of(p) => self.typeof_align(array),
            _ => self.named_align_of(e),
        }
    }

    /// The alignment the name of a type gives the object `e` designates in
    /// place of that of its type ([`Types::named_align`]): a variable, a
    /// compound literal or a member declared with such a name, or what a
    /// pointer to one points to ([`Type::Aligned`]).
    pub(super) fn named_align_of(&self, e: &Expr) -> NamedAlign {
        match &e.kind {
            ExprKind::Local(id) | ExprKind::CompoundLocal(id, _) => {
                self.fctx.as_ref().map_or(NamedAlign::NONE, |c| c.locals[*id as usize].named_align)
            }
            ExprKind::Global(sym) => self.unit.named_aligns.get(sym).copied().unwrap_or_default(),
            ExprKind::Member(_, f) => f.named_align,
            // An element of an array: as the array was declared, an
            // attribute of the variable aside, which is not of its elements.
            ExprKind::Deref(p) if let Some(array) = array_of(p) => self.typeof_align(array),
            ExprKind::Deref(p) => NamedAlign::of(&e.ty, p.ty.pointee_align().map_or(0, u64::from)),
            _ => NamedAlign::NONE,
        }
    }

    /// The alignment `_Alignof` gives an expression: that of the object it
    /// designates, as the name of its type may say, or that its declarations
    /// ask for the code of a function, else that of its type.
    pub(super) fn align_of_expr(&self, e: &Expr) -> u64 {
        if let ExprKind::Global(sym) = &e.kind
            && e.ty.is_func()
            && let Some(&align) = self.unit.code_aligns.get(sym)
        {
            return align.into();
        }
        self.types.named_align(&e.ty, self.named_align_of(e))
    }

    /// Declares the name of a type, kept for a debugger.
    fn declare_typedef(&mut self, name: Rc<str>, (ty, quals): (Type, Quals), loc: Loc) {
        let id = self.types.typedefs.len() as u32;
        self.types.typedefs.push(Typedef {
            name: name.clone(),
            ty: ty.clone(),
            quals: quals.chain(),
            file: loc.file,
            line: loc.line,
        });
        self.declare(name, Sym::Typedef(ty, quals, Some(id)));
    }

    fn is_typedef_name(&self, t: &Token) -> bool {
        matches!(t.kind, Kind::Ident | Kind::Name) && matches!(self.lookup(&t.text), Some(Sym::Typedef(..)))
    }

    /// Whether the next token starts a declaration or a type name.
    fn is_type_start(&self) -> bool {
        if self.at_end() {
            return false;
        }
        let t = self.peek();
        let word = t.kind == Kind::Ident;
        word && (DECL_START.contains(&&*t.text) || self.c23 && &*t.text == "constexpr") || self.is_typedef_name(t)
    }

    fn char_type(&self) -> Type {
        Type::plain_char(self.char_signed)
    }

    /// Whether `long` has 32 bits and pointers 64 (LLP64): Windows.
    fn llp64(&self) -> bool {
        self.os == Os::Windows
    }

    /// Whether `long` has 32 bits: LLP64, and ILP32 (i686, RISC-V 32, ARMv7), where
    /// pointers have 32 bits too.
    fn long32(&self) -> bool {
        self.llp64() || self.types.ilp32
    }

    /// `long` on the target.
    fn long_kind(&self) -> IntKind {
        if self.long32() { IntKind::Long32 } else { IntKind::Long }
    }

    /// The alignment `aligned` without a number asks: the largest that is of
    /// use for a scalar on the target, as GCC and clang have it.
    fn largest_align(&self) -> u64 {
        if matches!(self.arch, Arch::Armv7 | Arch::S390x) { 8 } else { 16 }
    }

    /// `int64_t` on the target.
    fn int64_kind(&self) -> IntKind {
        if self.long32() || self.os == Os::Macos { IntKind::LongLong } else { IntKind::Long }
    }

    /// `size_t`: the type of `sizeof`.
    fn size_type(&self) -> Type {
        if self.types.ilp32 {
            UINT
        } else if self.llp64() {
            Type::int(IntKind::LongLong, false)
        } else {
            ULONG
        }
    }

    /// `ptrdiff_t`: the type of the difference of two pointers.
    fn ptrdiff_type(&self) -> Type {
        if self.types.ilp32 {
            INT
        } else if self.llp64() {
            Type::int(IntKind::LongLong, true)
        } else {
            LONG
        }
    }

    /// Whether `va_list` is a pointer to the variable arguments, 8 bytes
    /// each (Windows, macOS on Apple Silicon), not a structure.
    fn va_list_is_pointer(&self) -> bool {
        crate::abi::Conv::of(Target::new(self.arch, self.os)).is_some_and(|c| c.va_list_is_pointer())
    }

    /// Whether `t` is the type of a list of variable arguments of the
    /// convention of Windows (`__builtin_ms_va_list`, a `char *`) on the
    /// systems of x86-64 that have another.
    fn is_ms_list(&self, t: &Type) -> bool {
        self.arch == Arch::X86_64 && !self.va_list_is_pointer() && crate::abi::is_ms_list(t)
    }

    fn size_of(&self, t: &Type) -> u64 {
        self.types.size(t)
    }

    // --- Translation unit ---

    fn unit(&mut self) -> Result<()> {
        loop {
            if let Some(mode) = self.contract_pragmas()? {
                self.contract = mode;
            }
            self.fenv_pragmas()?;
            self.target_pragmas()?;
            if self.at_end() {
                break;
            }
            if self.eat(";") {
                continue;
            }
            if self.is("_Static_assert") {
                self.static_assert()?;
                continue;
            }
            // A declaration of attributes alone (C23): `[[...]];`.
            let k = self.after_std_attributes(0);
            if k > 0 && self.is_at(k, ";") {
                self.pos += k + 1;
                continue;
            }
            if self.is_asm() {
                self.top_asm()?;
                continue;
            }
            self.external_decl()?;
        }
        // RYVEX's own functions are of the build.
        self.target_said = None;
        self.define_windows_functions()?;
        self.define_complex_functions()?;
        if self.cpu_functions {
            self.define(&crate::cpuid::own_functions())?;
        }
        // Tentative definitions of arrays of unknown size have one element.
        for g in &mut self.unit.globals {
            if let Type::Array(e, None) = &g.ty {
                g.ty = Type::Array(e.clone(), Some(1));
            }
        }
        let globals: Vec<(Rc<str>, bool)> = self.globals.iter().map(|(k, g)| (k.clone(), g.defined)).collect();
        let mut keep = vec![true; self.unit.globals.len()];
        for (name, defined) in globals {
            let gi = self.globals[&name].index;
            // Declared `extern` only: defined elsewhere.
            if !defined {
                keep[gi] = false;
            }
        }
        let mut i = 0;
        self.unit.globals.retain(|_| {
            i += 1;
            keep[i - 1]
        });
        self.finish_inline();
        self.finish_symbols()?;
        self.finish_versions()
    }

    /// The inline definitions that a declaration after them, without
    /// `inline` or with `extern`, makes the external ones (C17 6.7.4p7), as
    /// the file of a program that gives the functions of a header their
    /// external definitions does.
    fn finish_inline(&mut self) {
        for (sym, copy) in std::mem::take(&mut self.inline_copies) {
            if !self.external_decls.contains(&sym) && !self.is_weak(&sym) {
                continue;
            }
            let Some(def) = self.unit.functions.iter_mut().find(|f| f.name == copy) else { continue };
            (def.name, def.linkage) = (sym.clone(), Linkage::Export);
            self.unit.func_types.insert(sym.clone(), def.ty.clone());
            if copy != sym {
                self.unit.external_inlines.insert(copy, sym);
            }
        }
    }

    /// The pragmas of contraction just before the token at `self.pos`: what
    /// the last one says (`Some(None)` for `DEFAULT`), `None` without one.
    /// One left behind, neither at file scope nor at the start of a
    /// compound statement, is an error, as with clang.
    fn contract_pragmas(&mut self) -> Result<Option<Option<FpContract>>> {
        let mut said = None;
        while let Some(&(at, mode, loc)) = self.contracts.get(self.next_contract) {
            if at > self.pos {
                break;
            }
            if at < self.pos {
                return err(
                    loc,
                    "'#pragma STDC FP_CONTRACT' can only appear at file scope or at the start of a compound statement",
                );
            }
            said = Some(mode);
            self.next_contract += 1;
        }
        Ok(said)
    }

    /// The pragmas of the access to the environment of floats just before
    /// the token at `self.pos`: the last one says whether it is accessed
    /// from here on. One left behind is an error, as with
    /// [`Parser::contract_pragmas`].
    fn fenv_pragmas(&mut self) -> Result<()> {
        while let Some(&(at, on, loc)) = self.fenvs.get(self.next_fenv) {
            if at > self.pos {
                break;
            }
            if at < self.pos {
                return err(
                    loc,
                    "'#pragma STDC FENV_ACCESS' can only appear at file scope or at the start of a compound statement",
                );
            }
            self.fenv = on;
            self.strict |= on;
            self.next_fenv += 1;
        }
        Ok(())
    }

    /// The pragmas of the extensions of the processor just before the
    /// declaration at `self.pos`. One left behind that changes them is an
    /// error, as with GCC, which has none in a function.
    fn target_pragmas(&mut self) -> Result<()> {
        while let Some(p) = self.target_pragmas.pop_front_if(|p| p.at <= self.pos) {
            let now = self.target_said.unwrap_or_else(cpu::current);
            if p.at < self.pos && p.cpu != now {
                return err(
                    p.loc,
                    format!("'#pragma {}' can only appear between the declarations of the file", p.text),
                );
            }
            self.target_said = (p.cpu != cpu::current()).then_some(p.cpu);
        }
        Ok(())
    }

    fn static_assert(&mut self) -> Result<()> {
        let loc = self.expect("_Static_assert")?;
        self.expect("(")?;
        let e = self.constant_expr()?;
        let msg = if self.eat(",") {
            let (bytes, _) = self.string_literal()?;
            String::from_utf8_lossy(&bytes[..bytes.len().saturating_sub(1)]).into_owned()
        } else {
            String::new()
        };
        self.expect(")")?;
        self.expect(";")?;
        match consteval::int(&e, &self.types) {
            Some(0) => err(loc, format!("static assertion failed: {msg}")),
            Some(_) => Ok(()),
            None => err(e.loc, "the static assertion is not an integer constant expression"),
        }
    }

    fn external_decl(&mut self) -> Result<()> {
        self.decl_extra = FnExtra::default();
        self.missing = None;
        self.symbol_attrs = SymbolAttrs::default();
        self.type_may_miss = true;
        let (base, storage, attrs) = self.declspec()?;
        let spec_extra = std::mem::take(&mut self.decl_extra);
        let spec_missing = self.missing.take();
        let spec_symbol = std::mem::take(&mut self.symbol_attrs);
        if self.eat(";") {
            self.no_symbol(&spec_symbol)?;
            return match spec_missing {
                Some((name, loc)) => err(loc, format!("the attribute '{name}' is not supported")),
                None => Ok(()),
            };
        }
        let mut first = true;
        loop {
            self.symbol_attrs = SymbolAttrs::default();
            let mut d = self.declarator(base.clone(), attrs.quals)?;
            let (asm_name, more) = self.decl_suffix()?;
            let symbol_attrs = spec_symbol.with(std::mem::take(&mut self.symbol_attrs));
            let mut extra = spec_extra.clone();
            extra.merge(std::mem::take(&mut self.decl_extra));
            let mut attrs = attrs.with(more);
            let typedef_align = (storage == Storage::Typedef).then_some(attrs.align);
            d.ty = self.declared_type(d.ty, &more, typedef_align)?;
            let Some((name, loc)) = d.name.clone() else {
                return err(self.loc(), "expected the name of a declaration");
            };
            if let Some(register) = asm_name.as_ref().filter(|_| attrs.register) {
                self.global_register(name, d.ty, register, loc)?;
                if self.eat(",") {
                    continue;
                }
                self.expect(";")?;
                return Ok(());
            }
            let missing = self.missing.take().or_else(|| spec_missing.clone());
            let sym = self.symbol_of(&name, asm_name.clone());
            self.check_missing(sym.clone(), &d.ty, storage, missing, loc)?;
            if attrs.infer {
                self.infer(&mut d, storage, loc)?;
            }
            let overload = matches!(&d.ty, Type::Func(_)) && self.is_overload(&attrs, &d.params, &extra);
            let (mut asm_name, mut storage) = (asm_name, storage);
            if storage == Storage::Typedef {
                self.no_symbol(&symbol_attrs)?;
                if let Some(at) = attrs.transparent {
                    self.transparent_union(&d.ty, at)?;
                }
            } else if overload {
                // The symbols of these functions are those of C++.
                if let Some((attribute, at)) = symbol_attrs.of_symbol() {
                    return err(at, format!("the attribute '{attribute}' of an overloaded function is not supported"));
                }
            } else if self.is_weakref(&name) && !symbol_attrs.names_another() {
                return err(loc, format!("'{name}' was declared with the attribute 'weakref' already"));
            } else {
                self.declare_symbol(&name, &sym, storage, &symbol_attrs)?;
                if symbol_attrs.names_another() {
                    // A symbol another definition gives: of this unit for an
                    // alias, of another module for a `weakref`.
                    asm_name = Some(self.other_name(&name, &sym, &d.ty, storage, &symbol_attrs)?);
                    if !d.ty.is_func() || self.is_weakref(&name) {
                        storage = Storage::Extern;
                    }
                }
            }
            self.check_alignas(&d, storage, &attrs, attrs.align, loc)?;
            if d.ty.is_func() && attrs.target.is_none() {
                attrs.target = self.target_said;
            }
            if attrs.constexpr {
                let sym = self.symbol_of(&name, asm_name);
                self.constexpr_global(name, sym, d, storage, attrs, loc)?;
            } else if storage == Storage::Typedef {
                let quals = self.typedef_quals(&d.ty, d.quals, attrs.align);
                self.declare_typedef(name, (d.ty, quals), loc);
            } else if let Type::Func(f) = &d.ty
                && overload
            {
                let define = first && self.is("{");
                let quals = d.quals.chain();
                if self.overload_decl(&name, asm_name, (f, quals), d.params, storage, attrs, extra, define, loc)? {
                    return Ok(());
                }
            } else if let Type::Func(f) = &d.ty {
                let sym = self.symbol_of(&name, asm_name);
                self.declare_function(&name, &sym, f.clone(), loc)?;
                if symbol_attrs.noreturn {
                    self.unit.noreturns.insert(sym.clone());
                }
                // `inline` as GNU C89 has it: every such function of the
                // unit with `-fgnu89-inline`, or one that a declaration
                // gave the attribute.
                attrs.gnu_inline |= self.dialect.gnu_inline || self.gnu_inline.contains(&sym);
                if attrs.gnu_inline && attrs.inline {
                    self.gnu_inline.insert(sym.clone());
                }
                self.say_visibility(&sym, attrs.hidden);
                self.align_code(&sym, attrs.align, loc)?;
                if let Some(cpu) = attrs.target {
                    self.unit.targets.insert(sym.clone(), cpu);
                }
                if attrs.hint != Inline::Auto {
                    self.hints.insert(sym.clone(), attrs.hint);
                } else if attrs.inline {
                    self.hints.entry(sym.clone()).or_insert(Inline::Hint);
                }
                if let Some((fini, priority)) = attrs.init
                    && !self.unit.inits.iter().any(|i| i.symbol == sym && i.fini == fini)
                {
                    self.unit.inits.push(Structor { symbol: sym.clone(), fini, priority });
                }
                if !extra.is_empty() {
                    extra.names = d.params.iter().map(|p| p.name.clone()).collect();
                    self.fn_extra.entry(sym.clone()).or_default().merge(extra);
                }
                // `extern inline` with `gnu_inline` is never the external
                // definition; `inline` alone with it always is (GNU C89).
                let gnu_copy = attrs.gnu_inline && attrs.inline && storage == Storage::Extern;
                if (!attrs.inline || storage == Storage::Extern || attrs.gnu_inline) && !gnu_copy {
                    self.external_decls.insert(sym.clone());
                }
                let knr = !f.prototyped && !d.params.is_empty() && d.params.iter().all(|p| p.ty.is_void());
                if first && gnu_copy && self.is("{") {
                    // Called by its name, the local copy, which is only
                    // there to be inlined; elsewhere the external one.
                    let copy = self.inline_copy(&name, &sym);
                    if self.symbols.naked.contains(&sym) {
                        self.symbols.naked.insert(copy.clone());
                    }
                    if self.symbols.uninstrumented.contains(&sym) {
                        self.symbols.uninstrumented.insert(copy.clone());
                    }
                    if let Some(&said) = self.symbols.patchable.get(&sym) {
                        self.symbols.patchable.insert(copy.clone(), said);
                    }
                    self.hints.insert(copy.clone(), attrs.hint);
                    if let Some(&cpu) = self.unit.targets.get(&sym) {
                        self.unit.targets.insert(copy.clone(), cpu);
                    }
                    self.align_code(&copy, attrs.align, loc)?;
                    self.gnu_copies.insert(name.clone(), copy.clone());
                    return self.function_def(
                        name,
                        copy,
                        (f.clone(), d.quals.chain()),
                        d.params,
                        Storage::Static,
                        loc,
                        false,
                    );
                }
                if first && (self.is("{") || knr) {
                    let (f, params) = if knr { self.knr_params(f, d.params)? } else { (f.clone(), d.params) };
                    // An inline definition with no declaration that is not
                    // inline, or extern, is not an external definition (C17
                    // 6.7.4): the module keeps its own copy.
                    // One that is weak is a definition all the same.
                    let own = storage == Storage::None && !self.external_decls.contains(&sym) && !self.is_weak(&sym);
                    // On Windows, as with the compilers of Microsoft and
                    // clang there, no other module need define it, and its
                    // address is that of the copy.
                    if own && self.os != Os::Windows && !self.is_static_function(&sym) {
                        let copy = self.inline_copy(&name, &sym);
                        if self.symbols.naked.contains(&sym) {
                            self.symbols.naked.insert(copy.clone());
                        }
                        if self.symbols.uninstrumented.contains(&sym) {
                            self.symbols.uninstrumented.insert(copy.clone());
                        }
                        if let Some(&said) = self.symbols.patchable.get(&sym) {
                            self.symbols.patchable.insert(copy.clone(), said);
                        }
                        self.hints.insert(copy.clone(), self.hints.get(&sym).copied().unwrap_or_default());
                        self.gnu_copies.insert(name.clone(), copy.clone());
                        self.inline_copies.push((sym, copy.clone()));
                        let quals = d.quals.chain();
                        return self.function_def(name, copy, (f, quals), params, Storage::Static, loc, false);
                    }
                    let storage = if own { Storage::Static } else { storage };
                    if own {
                        self.inline_copies.push((sym.clone(), sym.clone()));
                    }
                    return self.function_def(name, sym, (f, d.quals.chain()), params, storage, loc, true);
                }
                if storage == Storage::Static {
                    self.static_functions_insert(&sym);
                }
            } else {
                let sym = self.symbol_of(&name, asm_name);
                self.say_visibility(&sym, attrs.hidden);
                self.global_var(name, sym, d.ty, d.quals, storage, attrs, loc)?;
            }
            first = false;
            if !self.eat(",") {
                break;
            }
        }
        self.expect(";")?;
        Ok(())
    }

    /// The type of an object declared with `auto` (C23) or `__auto_type`:
    /// that of its initializer, an expression read here, after its lvalue
    /// conversion (an array or a function, a pointer), kept for the
    /// declaration ([`Parser::inferred`]).
    fn infer(&mut self, d: &mut Declarator, storage: Storage, loc: Loc) -> Result<()> {
        if d.ty != Type::Void || !d.params.is_empty() {
            return err(loc, "the declarator of an object whose type is inferred is its name alone");
        }
        if storage == Storage::Typedef {
            return err(loc, "a type cannot be inferred for a typedef");
        }
        if !self.is("=") {
            return err(self.loc(), "an object whose type is inferred needs an initializer");
        }
        self.pos += 1;
        if self.is("{") {
            return err(self.loc(), "the type of a braced initializer is not inferred");
        }
        let e = self.assign_expr()?;
        let e = self.rvalue(e);
        if e.ty.is_void() {
            return err(e.loc, "an object cannot have the type void");
        }
        d.ty = e.ty.clone();
        self.inferred = Some(e);
        Ok(())
    }

    /// The initializer of an object of type `ty`: the one [`Parser::infer`]
    /// read, or the one after the `=` here.
    fn read_initializer(&mut self, ty: Type) -> Result<(Init, Type)> {
        let Some(e) = self.inferred.take() else {
            self.expect("=")?;
            return self.initializer(ty);
        };
        let kind = if ty.is_record() || ty.is_vector() {
            InitKind::Copy(self.assign_conv(e, &ty, "initialization")?)
        } else {
            InitKind::Scalar(self.assign_conv(e, &ty, "initialization")?, None)
        };
        Ok((Init { items: vec![InitItem { offset: 0, kind }] }, ty))
    }

    /// Refuses elements for a flexible array member in an object of the
    /// stack, which has no room for them (as clang and GCC do).
    fn check_extent(&self, init: &Init, ty: &Type, loc: Loc) -> Result<()> {
        if self.types.is_complete(ty) && init.extent(self.size_of(ty), &self.types) > self.size_of(ty) {
            return err(loc, "a flexible array member is only initialized in an object with static storage");
        }
        Ok(())
    }

    /// Whether an initializer follows: a `=`, or one inferred.
    fn has_initializer(&self) -> bool {
        self.inferred.is_some() || self.is("=")
    }

    /// A `constexpr` object (C23) at file scope: a constant of internal
    /// linkage, which C's names of it give as a value ([`Sym::Constexpr`]).
    fn constexpr_global(
        &mut self,
        name: Rc<str>,
        sym: Rc<str>,
        d: Declarator,
        storage: Storage,
        attrs: Attrs,
        loc: Loc,
    ) -> Result<()> {
        if !matches!(storage, Storage::None | Storage::Static) || attrs.thread_local {
            return err(loc, "constexpr goes with no storage class but static");
        }
        if d.ty.is_func() {
            return err(loc, "a function cannot be constexpr");
        }
        if !self.has_initializer() {
            return err(loc, format!("the constexpr object '{name}' needs an initializer"));
        }
        let quals = Quals { constant: true, ..d.quals };
        self.global_var(name.clone(), sym.clone(), d.ty, quals, Storage::Static, attrs, loc)?;
        let g = &self.unit.globals[self.globals[&sym].index];
        let (ty, init) = (g.ty.clone(), g.init.clone());
        if let Some(value) = self.constexpr_value(init.as_ref(), &ty, loc)? {
            let entry = Sym::Constexpr(Box::new(Sym::Global(sym, ty)), value);
            if self.scopes.len() > 1 {
                self.declare(name.clone(), entry.clone());
            }
            self.scopes[0].syms.insert(name, entry);
        }
        Ok(())
    }

    /// The value of a `constexpr` object of type `ty` initialized with
    /// `init`: a constant, which its name stands for, for a scalar; none for
    /// an aggregate, which stays an object (constant too).
    fn constexpr_value(&self, init: Option<&Init>, ty: &Type, loc: Loc) -> Result<Option<Expr>> {
        let Some(init) = init else { return err(loc, "a constexpr object needs an initializer") };
        for item in &init.items {
            let e = match &item.kind {
                InitKind::Scalar(e, _) | InitKind::Copy(e) => e,
                InitKind::Bytes(_) => continue,
            };
            if e.ty.is_complex() {
                if crate::complex::parts(e, &self.types).is_none() {
                    return err(e.loc, "the initializer of a constexpr object is not a constant");
                }
                // The name of a `_Complex` one stands for its value too.
                if ty.is_complex() {
                    return Ok(Some(Expr { loc, ..e.clone() }));
                }
                continue;
            }
            if consteval::eval(e, &self.types).is_none() {
                return err(e.loc, "the initializer of a constexpr object is not a constant");
            }
        }
        if !ty.is_scalar() {
            return Ok(None);
        }
        let Some(InitItem { kind: InitKind::Scalar(e, None), .. }) = init.items.first() else { return Ok(None) };
        Ok(match consteval::eval(e, &self.types) {
            Some(consteval::Const::Int(v)) => Some(Expr::int(v, ty.clone(), loc)),
            Some(consteval::Const::Float(f)) => Some(Expr::new(ExprKind::Float(f), ty.clone(), loc)),
            Some(consteval::Const::Quad(q, _)) => Some(Expr::new(ExprKind::Quad(q), ty.clone(), loc)),
            _ => None,
        })
    }

    /// The symbol of a function or a variable declared at file scope: its
    /// label of asm, the one an earlier declaration gave it, or its name.
    fn symbol_of(&self, name: &Rc<str>, asm_name: Option<Rc<str>>) -> Rc<str> {
        match (asm_name, self.scopes[0].syms.get(name)) {
            (Some(s), _) => s,
            (None, Some(Sym::Global(sym, _))) => sym.clone(),
            (None, _) => name.clone(),
        }
    }

    /// Remembers that a function has internal linkage.
    fn static_functions_insert(&mut self, sym: &Rc<str>) {
        self.static_funcs.insert(sym.clone());
    }

    fn is_static_function(&self, sym: &str) -> bool {
        self.static_funcs.contains(sym)
    }

    /// Declares a function at file scope (or with `extern` in a block).
    /// Declares a function: its name, and the symbol a label of asm may give
    /// it. The declarations of one name have compatible types; two names
    /// can share a symbol with types that are not (the GNU C library names
    /// `stat64` for `stat` and for `stat64` itself, with two structures).
    fn declare_function(&mut self, name: &Rc<str>, sym: &Rc<str>, f: Rc<FuncType>, loc: Loc) -> Result<()> {
        let merge = |old: &Rc<FuncType>, f: Rc<FuncType>| if old.prototyped || !f.prototyped { old.clone() } else { f };
        let ty = match self.scopes[0].syms.get(name) {
            Some(Sym::Global(_, Type::Func(old))) => {
                if !self.types.compatible_loosely(&Type::Func(old.clone()), &Type::Func(f.clone())) {
                    return err(loc, format!("conflicting types for '{name}'"));
                }
                merge(old, f)
            }
            _ => f,
        };
        let of_symbol = match self.unit.func_types.get(sym) {
            Some(old) if self.types.compatible_loosely(&Type::Func(old.clone()), &Type::Func(ty.clone())) => {
                Some(merge(old, ty.clone()))
            }
            // The type another name gave the symbol stays.
            Some(_) => None,
            None => Some(ty.clone()),
        };
        if let Some(t) = of_symbol {
            self.unit.func_types.insert(sym.clone(), t);
        }
        let sym_entry = Sym::Global(sym.clone(), Type::Func(ty));
        if self.scopes.len() > 1 {
            self.declare(name.clone(), sym_entry.clone());
        }
        self.scopes[0].syms.insert(name.clone(), sym_entry);
        Ok(())
    }

    /// Keeps the alignment an attribute `aligned` of a function asks for its
    /// code, 0 for none ([`Unit::code_aligns`]).
    pub(super) fn align_code(&mut self, sym: &Rc<str>, align: u64, loc: Loc) -> Result<()> {
        if align == 0 {
            return Ok(());
        }
        let Ok(align) = u32::try_from(align) else {
            return err(loc, format!("an alignment of {align} bytes is not supported for a function"));
        };
        let kept = self.unit.code_aligns.entry(sym.clone()).or_default();
        *kept = align.max(*kept);
        Ok(())
    }

    /// What follows a declarator: `__asm__("name")` and attributes.
    fn decl_suffix(&mut self) -> Result<(Option<Rc<str>>, Attrs)> {
        let mut name = None;
        let mut attrs = std::mem::take(&mut self.name_attrs);
        loop {
            if self.is_asm() {
                self.pos += 1;
                self.expect("(")?;
                let (bytes, _) = self.string_literal()?;
                self.expect(")")?;
                let s = String::from_utf8_lossy(&bytes[..bytes.len() - 1]).into_owned();
                name = Some(self.symbol_of_label(&s, self.loc())?.into());
            } else if self.is_attr_start() {
                self.any_attribute(&mut attrs)?;
            } else {
                return Ok((name, attrs));
            }
        }
    }

    /// `__attribute__((...))`: keeps `aligned`, `packed`, `dllimport`,
    /// `visibility`, `constructor` and `destructor` (with their priority,
    /// 0 to 65535), what is said to the inliner and to the linker
    /// ([`symbols`]), and what makes a vector (`vector_size`,
    /// `ext_vector_type`, a vector mode).
    fn attribute(&mut self, attrs: &mut Attrs) -> Result<()> {
        self.pos += 1;
        self.expect("(")?;
        self.expect("(")?;
        while !self.at_end() && !self.is(")") {
            if self.eat(",") {
                continue;
            }
            let t = self.next();
            self.attribute_item(attrs, &t)?;
        }
        self.expect(")")?;
        self.expect(")")?;
        Ok(())
    }

    /// Whether attributes start here: `__attribute__((...))`, or those of
    /// C23, `[[...]]`.
    fn is_attr_start(&self) -> bool {
        self.is("__attribute__") || self.is("__attribute") || self.is("[") && self.is_at(1, "[")
    }

    /// The attributes that start here ([`Parser::is_attr_start`]).
    fn any_attribute(&mut self, attrs: &mut Attrs) -> Result<()> {
        if self.is("[") { self.std_attributes(attrs) } else { self.attribute(attrs) }
    }

    /// The index of the token after the attributes of C23 that start at
    /// `k` tokens from here, `k` itself without them.
    fn after_std_attributes(&self, mut k: usize) -> usize {
        while self.is_at(k, "[") && self.is_at(k + 1, "[") {
            let mut depth = 0usize;
            let mut i = k;
            loop {
                let Some(t) = self.peek_at(i) else { return i };
                if t.is("[") || t.is("(") {
                    depth += 1;
                } else if t.is("]") || t.is(")") {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            k = i + 1;
        }
        k
    }

    /// The attributes of C23, `[[...]]` (in every edition, as clang reads
    /// them): those of GNU (`gnu::aligned`, `__gnu__::packed`...) and of
    /// clang as `__attribute__` has them; `deprecated`, `fallthrough`,
    /// `maybe_unused`, `nodiscard`, `noreturn`, `unsequenced`,
    /// `reproducible` and those of other vendors read and left, RYVEX
    /// giving no warnings of them.
    fn std_attributes(&mut self, attrs: &mut Attrs) -> Result<()> {
        self.expect("[")?;
        self.expect("[")?;
        while !self.at_end() && !self.is("]") {
            if self.eat(",") {
                continue;
            }
            let t = self.next();
            if t.kind != Kind::Ident {
                return err(t.loc, format!("expected the name of an attribute before '{}'", t.text));
            }
            let (vendor, t) = if self.is(":") && self.is_at(1, ":") {
                self.pos += 2;
                let name = self.next();
                if name.kind != Kind::Ident {
                    return err(name.loc, format!("expected the name of an attribute before '{}'", name.text));
                }
                (Some(t.text.trim_matches('_').to_string()), name)
            } else {
                (None, t)
            };
            match vendor.as_deref() {
                None | Some("gnu" | "clang") => self.attribute_item(attrs, &t)?,
                Some(_) => {
                    if self.is("(") {
                        self.skip_parens()?;
                    }
                }
            }
        }
        self.expect("]")?;
        self.expect("]")?;
        Ok(())
    }

    /// One attribute of a list, its name `t` read.
    fn attribute_item(&mut self, attrs: &mut Attrs, t: &Token) -> Result<()> {
        let name = t.text.trim_matches('_').to_string();
        if self.symbol_attribute(&name, t.loc)? {
            return Ok(());
        }
        if self.convention_attribute(&name, attrs, t.loc)? {
            return Ok(());
        }
        self.unit.may_alias |= name == "may_alias";
        if self.is("(") {
            // `__declspec(align(n))` is read as an attribute.
            if name == "aligned" || name == "align" {
                self.pos += 1;
                let e = self.constant_expr()?;
                match consteval::int(&e, &self.types) {
                    Some(a) if a > 0 && (a as u64).is_power_of_two() => attrs.align = attrs.align.max(a as u64),
                    _ => return err(e.loc, "the alignment must be a power of two"),
                }
                self.expect(")")?;
            } else if name == "vector_size" || name == "ext_vector_type" {
                let loc = t.loc;
                self.pos += 1;
                let e = self.constant_expr()?;
                match consteval::int(&e, &self.types) {
                    Some(n) if n > 0 => {
                        let kind = if name == "ext_vector_type" { VectorAttr::Ext } else { VectorAttr::Size };
                        attrs.vector = Some((n as u64, kind, loc));
                    }
                    _ => return err(e.loc, format!("the argument of {name} must be a positive integer constant")),
                }
                self.expect(")")?;
            } else if name == "mode"
                && let Some(mode) = self.toks.get(self.pos + 1).and_then(|m| vector_mode(&m.text))
            {
                // A vector mode of GCC: `V`, the number of elements,
                // and the mode of one.
                let loc = t.loc;
                self.pos += 2;
                attrs.vector = Some((mode.0 * mode.1, VectorAttr::Mode(mode.1, mode.2), loc));
                self.expect(")")?;
            } else if name == "mode" {
                self.pos += 1;
                let mode = self.next();
                let Some((bytes, float)) = scalar_mode(&mode.text, &self.types) else {
                    return err(mode.loc, format!("the mode '{}' is not supported", mode.text));
                };
                let parts = mode.text.trim_matches('_').len() == 2 && mode.text.trim_matches('_').ends_with('C');
                let kind = if parts { VectorAttr::Complex } else { VectorAttr::Scalar(float) };
                attrs.vector = Some((bytes, kind, mode.loc));
                self.expect(")")?;
            } else if name == "target" && matches!(self.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64) {
                self.pos += 1;
                loop {
                    let loc = self.loc();
                    let (text, _) = self.string_literal()?;
                    let text = String::from_utf8_lossy(&text[..text.len() - 1]).into_owned();
                    let base = attrs.target.or(self.target_said).unwrap_or_else(cpu::current);
                    let own = match self.arch {
                        Arch::Aarch64 => base.attribute_aarch64(&text, self.os),
                        _ => base.attribute(&text),
                    };
                    attrs.target = Some(own.or_else(|e| err(loc, format!("the attribute 'target': {e}")))?);
                    if !self.eat(",") {
                        break;
                    }
                }
                self.expect(")")?;
            } else if self.missing_attribute(&name, t.loc)? {
                self.skip_parens()?;
            } else if name == "interrupt" && self.symbol_attrs.interrupt.is_some() {
                self.pos += 1;
                let loc = self.loc();
                if !self.is(")") {
                    let (mode, _) = self.string_literal()?;
                    let supervisor = match &mode[..mode.len() - 1] {
                        b"machine" if self.arch != Arch::X86_64 => false,
                        b"supervisor" if self.arch != Arch::X86_64 => true,
                        _ => {
                            return err(
                                loc,
                                "the attribute 'interrupt' has another argument than \"machine\" and \"supervisor\", those of RISC-V",
                            );
                        }
                    };
                    self.symbol_attrs.interrupt = Some(symbols::Interrupt { supervisor });
                }
                self.expect(")")?;
            } else if name == "scalar_storage_order" {
                self.pos += 1;
                let loc = self.loc();
                let (order, _) = self.string_literal()?;
                if order.starts_with(b"big") != self.types.big_endian {
                    return err(loc, "a structure in the other byte order than the target's is not supported");
                }
                self.expect(")")?;
            } else if name == "visibility" {
                self.pos += 1;
                let loc = self.loc();
                let (bytes, _) = self.string_literal()?;
                attrs.hidden = Some(match &bytes[..bytes.len() - 1] {
                    b"hidden" | b"internal" => true,
                    b"default" | b"protected" => false,
                    _ => return err(loc, "the visibility is default, hidden, internal or protected"),
                });
                self.expect(")")?;
            } else if name == "cleanup" {
                self.pos += 1;
                attrs.cleanup = Some(self.pos);
                self.ident()?;
                self.expect(")")?;
            } else if name == "constructor" || name == "destructor" {
                self.pos += 1;
                let e = self.constant_expr()?;
                match consteval::int(&e, &self.types).and_then(|p| u16::try_from(p).ok()) {
                    Some(priority) => attrs.init = Some((name == "destructor", priority)),
                    None => return err(e.loc, format!("the priority of {name} is an integer from 0 to 65535")),
                }
                self.expect(")")?;
            } else if !self.fortify_attribute(&name)? {
                self.skip_parens()?;
            }
        } else if name == "constructor" || name == "destructor" {
            attrs.init = Some((name == "destructor", ryvex_codegen::coff::DEFAULT_PRIORITY));
        } else if name == "aligned" {
            attrs.align = attrs.align.max(self.largest_align());
        } else if self.missing_attribute(&name, t.loc)? {
        } else if name == "ms_struct" && !self.types.ms_layout {
            return err(t.loc, "the attribute 'ms_struct' is not supported on this target");
        } else if name == "dllimport" {
            attrs.dllimport = true;
        } else if name == "overloadable" {
            attrs.overloadable = true;
        } else if name == "packed" {
            attrs.packed = true;
        } else if name == "noinline" {
            attrs.hint = Inline::Never;
        } else if name == "always_inline" && attrs.hint == Inline::Auto {
            attrs.hint = Inline::Always;
        } else if name == "gnu_inline" {
            attrs.gnu_inline = true;
        } else if name == "uninitialized" {
            attrs.uninitialized = true;
        } else if name == "transparent_union" {
            attrs.transparent = Some(t.loc);
        } else if name == "unavailable" {
            self.decl_extra.unavailable = Some(String::new());
        }
        Ok(())
    }

    /// The convention of a function whose type says none: that of the
    /// platform, but for `-mregparm=` on i686, which does not change the
    /// functions with variable arguments.
    fn own_convention(&self, variadic: bool) -> ryvex_ir::Conv {
        match self.dialect.regparm {
            n @ 1..=3 if self.arch == Arch::I686 && !variadic => ryvex_ir::Conv::Regparm(n),
            _ => ryvex_ir::Conv::C,
        }
    }

    /// Reads `ms_abi` and `sysv_abi` where a function may have either
    /// convention: on x86-64, but macOS; and `regparm(n)`, on i686.
    fn convention_attribute(&mut self, name: &str, attrs: &mut Attrs, loc: Loc) -> Result<bool> {
        let conv = match name {
            "ms_abi" => ryvex_ir::Conv::Win64,
            "sysv_abi" => ryvex_ir::Conv::SysV,
            "regparm" if self.arch == Arch::I686 => {
                self.expect("(")?;
                let n = self.constant_expr()?;
                let conv = match consteval::int(&n, &self.types) {
                    Some(0) => ryvex_ir::Conv::C,
                    Some(n @ 1..=3) => ryvex_ir::Conv::Regparm(n as u8),
                    _ => return err(n.loc, "the attribute 'regparm' takes a number of registers, 0 to 3"),
                };
                self.expect(")")?;
                attrs.convention = Some((conv, loc));
                return Ok(true);
            }
            _ => return Ok(false),
        };
        if self.arch != Arch::X86_64 || self.os == Os::Macos {
            return Ok(false);
        }
        if attrs.convention.is_some_and(|(c, _)| c != conv) {
            return err(loc, "the attributes 'ms_abi' and 'sysv_abi' are not compatible");
        }
        attrs.convention = Some((conv, loc));
        Ok(true)
    }

    /// The type `ty`, a function or a pointer to one, of the convention an
    /// attribute says; none for another type.
    fn convention(&self, ty: &Type, (conv, loc): Convention) -> Result<Option<Type>> {
        let of = |f: &Rc<FuncType>| -> Result<Type> {
            if self.arch == Arch::I686 {
                // Those of a function with variable arguments are on the
                // stack all the same.
                let conv = if f.variadic { ryvex_ir::Conv::C } else { conv };
                return Ok(Type::Func(Rc::new(FuncType { conv, ..(**f).clone() })));
            }
            let native = if self.os == Os::Windows { ryvex_ir::Conv::Win64 } else { ryvex_ir::Conv::SysV };
            let conv = if conv == native { ryvex_ir::Conv::C } else { conv };
            if conv == ryvex_ir::Conv::C && f.conv != conv {
                return err(loc, "the attributes 'ms_abi' and 'sysv_abi' are not compatible");
            }
            Ok(Type::Func(Rc::new(FuncType { conv, ..(**f).clone() })))
        };
        Ok(Some(match ty {
            Type::Func(f) => of(f)?,
            Type::Ptr(t) => match &**t {
                Type::Func(f) => Type::ptr(of(f)?),
                _ => return Ok(None),
            },
            Type::Const(t) => match self.convention(t, (conv, loc))? {
                Some(t) => Type::Const(Rc::new(t)),
                None => return Ok(None),
            },
            Type::Volatile(t) => match self.convention(t, (conv, loc))? {
                Some(t) => Type::Volatile(Rc::new(t)),
                None => return Ok(None),
            },
            _ => return Ok(None),
        }))
    }

    /// The type a declaration gives in the end, with the convention an
    /// attribute among its specifiers or after its declarator says. GCC and
    /// clang warn of one on a type that is neither a function nor a
    /// pointer to one, and leave it aside; but where the type has a function
    /// deeper (`int ms_abi (*table[4])(int)`), GCC leaves its convention as
    /// it is and clang changes it: an error.
    fn declared_convention(&self, ty: Type, said: Option<Convention>) -> Result<Type> {
        fn has_function(t: &Type) -> bool {
            match t {
                Type::Func(_) => true,
                Type::Ptr(t) | Type::Const(t) | Type::Volatile(t) | Type::Atomic(t) => has_function(t),
                Type::Array(t, _) | Type::Vla(t, _) | Type::Aligned(t, _) => has_function(t),
                _ => false,
            }
        }
        let Some(said) = said else { return Ok(ty) };
        match self.convention(&ty, said)? {
            Some(ty) => Ok(ty),
            None if has_function(&ty) => misplaced_convention(said),
            None => Ok(ty),
        }
    }

    /// Refuses a thread-local variable where each thread would not have its
    /// own: on the systems and the architectures RYVEX does not reach them on.
    fn has_thread_locals(&self, loc: Loc) -> Result<()> {
        if self.unit.emulated_tls || self.unit.elf_tls {
            return Ok(());
        }
        err(loc, "thread-local variables are not supported on this target")
    }

    /// What `patchable_function_entry(n)`, or `(n, m)`, leaves before the
    /// first instruction, `m`, and from it on: `n` with those before.
    fn patchable_entry(&self, loc: Loc) -> Result<(u16, u16)> {
        let number = |k| self.peek_at(k).and_then(|t| t.text.parse::<u16>().ok());
        let said: Option<(u16, u16)> = match (self.is("("), number(1)) {
            (true, Some(all)) if self.is_at(2, ")") => Some((all, 0)),
            (true, Some(all)) if self.is_at(2, ",") && self.is_at(4, ")") => number(3).map(|before| (all, before)),
            _ => None,
        };
        match said {
            Some((all, before)) if before <= all => Ok((before, all - before)),
            _ => err(
                loc,
                "'patchable_function_entry' has how many instructions, up to 65535, and how many of them \
                 are before the function",
            ),
        }
    }

    /// Whether a program would not do what it says without an attribute that
    /// RYVEX does not have: the convention of a call where it is not the one
    /// of the target (GCC and clang leave those of i686 on the others). An
    /// error, but on a symbol declared at file scope, where it is one of its
    /// uses ([`Parser::missing`]).
    fn missing_attribute(&mut self, name: &str, loc: Loc) -> Result<bool> {
        let missing = match name {
            // Its body is all of its code.
            "naked" => !self.dialect.file_assembly,
            // (Elsewhere on x86-64: [`Parser::convention_attribute`].)
            "ms_abi" => self.arch == Arch::X86_64 && self.os == Os::Macos,
            // (`regparm`: [`Parser::convention_attribute`].)
            "fastcall" | "stdcall" | "thiscall" => self.arch == Arch::I686,
            "vectorcall" => matches!(self.arch, Arch::I686 | Arch::X86_64),
            "pcs" => self.arch == Arch::Armv7,
            // On a function that is elsewhere, nothing is to do.
            "aarch64_vector_pcs" => self.arch == Arch::Aarch64,
            // The compilers have it for these architectures.
            "interrupt" | "interrupt_handler" => {
                let has = matches!(self.arch, Arch::X86_64 | Arch::Riscv64 | Arch::Riscv32);
                let known = has || matches!(self.arch, Arch::I686 | Arch::Armv7 | Arch::Mips64 | Arch::Mips64el);
                known && !(has && self.dialect.file_assembly)
            }
            "no_caller_saved_registers" => matches!(self.arch, Arch::X86_64 | Arch::I686),
            // Where it asks for nothing, it says that the option leaves
            // nothing there, as the kernel of Linux has it.
            "patchable_function_entry" => {
                let said = self.patchable_entry(loc)?;
                self.symbol_attrs.patchable = Some(said);
                said != (0, 0) && !crate::has::has_entries(ryvex_codegen::Target::new(self.arch, self.os))
            }
            // But where it asks for nothing.
            "zero_call_used_regs" => {
                !(self.is("(") && self.peek_at(1).is_some_and(|t| &*t.text == "\"skip\"") && self.is_at(2, ")"))
            }
            _ => false,
        };
        if missing && self.fctx.is_some() {
            return err(loc, format!("the attribute '{name}' is not supported"));
        }
        if missing {
            self.missing.get_or_insert((name.into(), loc));
        }
        self.symbol_attrs.naked |= name == "naked" && !missing;
        self.symbol_attrs.uninstrumented |= name == "no_instrument_function";
        if name == "no_sanitize_undefined" {
            self.symbol_attrs.unsanitized = Checks::ALL;
        }
        if name == "no_sanitize" && self.is("(") {
            // `"undefined"`, `"signed-integer-overflow", "null"`...
            for k in 1.. {
                match self.peek_at(k) {
                    Some(t) if t.kind == crate::lex::Kind::Str => {
                        let less = Checks::parse(t.text.trim_matches('"'), true).unwrap_or_default();
                        self.symbol_attrs.unsanitized = self.symbol_attrs.unsanitized.with(less);
                    }
                    Some(t) if &*t.text == "," => {}
                    _ => break,
                }
            }
        }
        self.symbol_attrs.noreturn |= matches!(name, "noreturn" | "Noreturn");
        if matches!(name, "interrupt" | "interrupt_handler") && !missing && self.arch != Arch::Aarch64 {
            self.symbol_attrs.interrupt = Some(symbols::Interrupt { supervisor: false });
        }
        Ok(missing)
    }

    /// For a declaration at file scope of `sym`, after its declarator, with
    /// `missing` one of its attributes: an error if it defines the symbol, or
    /// declares something else than a function defined elsewhere.
    fn check_missing(
        &mut self,
        sym: Rc<str>,
        ty: &Type,
        storage: Storage,
        missing: Option<(Rc<str>, Loc)>,
        loc: Loc,
    ) -> Result<()> {
        let missing = missing.or_else(|| self.missing_of.get(&sym).map(|name| (name.clone(), loc)));
        let Some((name, at)) = missing else { return Ok(()) };
        let elsewhere = (self.is(";") || self.is(",")) && storage != Storage::Typedef && ty.is_func();
        if !elsewhere {
            return err(at, format!("the attribute '{name}' is not supported"));
        }
        self.missing_of.insert(sym, name);
        Ok(())
    }

    /// Skips balanced parentheses, the next token being `(`.
    fn skip_parens(&mut self) -> Result<()> {
        let loc = self.expect("(")?;
        let mut depth = 1;
        while depth > 0 {
            if self.at_end() {
                return err(loc, "unbalanced parentheses");
            }
            let t = self.next();
            if t.is("(") {
                depth += 1;
            } else if t.is(")") {
                depth -= 1;
            }
        }
        Ok(())
    }

    // --- Specifiers ---

    /// The specifiers of a declaration: the type, atomic with the
    /// qualifier `_Atomic` among them, the storage class and the rest.
    fn declspec(&mut self) -> Result<(Type, Storage, Attrs)> {
        let (ty, storage, mut attrs) = self.specifiers()?;
        attrs.quals.of_all = attrs.convention.take().or(attrs.quals.of_all);
        let Some(loc) = attrs.atomic.take() else { return Ok((ty, storage, attrs)) };
        if attrs.infer {
            return err(loc, "'_Atomic' on an object whose type is inferred is not supported");
        }
        Ok((self.atomic_type(ty, loc)?, storage, attrs))
    }

    fn specifiers(&mut self) -> Result<(Type, Storage, Attrs)> {
        self.nested(|p| p.specifiers_within())
    }

    fn specifiers_within(&mut self) -> Result<(Type, Storage, Attrs)> {
        let mut storage = Storage::None;
        let mut attrs = Attrs::default();
        let (start, loc) = (self.pos, self.loc());
        let may_miss = std::mem::take(&mut self.type_may_miss);
        // Counts of the type specifiers.
        let (mut void, mut bool_, mut char_, mut short, mut int, mut long, mut float, mut double) =
            (0, 0, 0, 0, 0, 0, 0, 0);
        let (mut int128, mut complex) = (0, 0);
        let (mut signed, mut unsigned) = (0, 0);
        let mut other: Option<Type> = None;
        // The name of a type among the specifiers, and the qualifiers
        // written (for a debugger).
        let mut name: Option<u32> = None;
        let mut spelled = 0u8;
        // `auto` among the specifiers, `__auto_type`.
        let (mut auto, mut auto_type) = (false, false);
        // `_BitInt(N)`: its width, and where it was.
        let mut bitint: Option<(u32, Loc)> = None;
        // A float of 16 bits, whether it is `__fp16`.
        let mut half: Option<bool> = None;
        // `__float128`, or `__float80`.
        let mut quad: Option<Type> = None;
        loop {
            if self.at_end() {
                break;
            }
            if self.is("[") && self.is_at(1, "[") {
                self.std_attributes(&mut attrs)?;
                continue;
            }
            let t = self.peek().clone();
            if !matches!(t.kind, Kind::Ident | Kind::Name) {
                break;
            }
            // An identifier that is a keyword in other dialects is no word
            // of these.
            let word = if t.kind == Kind::Name { "" } else { &*t.text };
            let set_storage = |s: Storage, storage: &mut Storage| -> Result<()> {
                if *storage != Storage::None {
                    return err(t.loc, "more than one storage class");
                }
                *storage = s;
                Ok(())
            };
            match word {
                "typedef" => set_storage(Storage::Typedef, &mut storage)?,
                "extern" => set_storage(Storage::Extern, &mut storage)?,
                "static" => set_storage(Storage::Static, &mut storage)?,
                // The word of GNU C, older than that of C11.
                "_Thread_local" | "__thread" => attrs.thread_local = true,
                "auto" => auto = true,
                "__auto_type" => auto_type = true,
                "constexpr" if self.c23 => {
                    attrs.constexpr = true;
                    attrs.quals.constant = true;
                }
                "register" => attrs.register = true,
                "inline" => attrs.inline = true,
                "const" => {
                    attrs.quals.constant = true;
                    spelled |= 1;
                }
                "volatile" => {
                    attrs.quals.volatile = true;
                    spelled |= 2;
                }
                "restrict" => {
                    attrs.quals.restrict = true;
                    spelled |= 4;
                }
                "_Noreturn" => self.symbol_attrs.noreturn = true,
                "_Atomic" => {
                    self.unit.atomics = true;
                    if self.is_at(1, "(") {
                        if other.is_some() {
                            return err(t.loc, "two types in one declaration");
                        }
                        self.pos += 2;
                        let (ty, align) = self.atomic_specifier(t.loc)?;
                        self.expect(")")?;
                        other = Some(ty);
                        attrs.quals = attrs.quals.or(Quals { align, ..Quals::default() });
                        continue;
                    }
                    attrs.atomic = Some(t.loc);
                }
                "__attribute__" | "__attribute" => {
                    self.attribute(&mut attrs)?;
                    continue;
                }
                "_Alignas" => {
                    self.pos += 1;
                    self.expect("(")?;
                    let place = self.loc();
                    let a = if self.is_type_start() {
                        let (ty, quals) = self.qualified_type_name()?;
                        self.types.named_align(&ty, quals.align)
                    } else {
                        let e = self.constant_expr()?;
                        match consteval::int(&e, &self.types) {
                            Some(a) if a >= 0 => a as u64,
                            _ => return err(e.loc, "_Alignas needs a constant"),
                        }
                    };
                    self.expect(")")?;
                    if a != 0 && !a.is_power_of_two() {
                        return err(place, "requested alignment is not a power of 2");
                    }
                    // `_Alignas(0)` asks for nothing.
                    attrs.alignas |= a != 0;
                    attrs.align = attrs.align.max(a);
                    continue;
                }
                "void" => void += 1,
                "_Bool" => bool_ += 1,
                "char" => char_ += 1,
                "short" => short += 1,
                "int" => int += 1,
                "long" => long += 1,
                "float" => float += 1,
                "double" => double += 1,
                "_Float16" | "__fp16" => {
                    let there = if &*t.text == "__fp16" { self.types.fp16 } else { self.types.half };
                    if !there {
                        return err(t.loc, format!("{} is not supported on this target", t.text));
                    }
                    if half.replace(&*t.text == "__fp16").is_some() {
                        return err(t.loc, "invalid combination of type specifiers");
                    }
                }
                "__float128" | "__float80" => {
                    let float128 = &*t.text == "__float128";
                    let there = if float128 { self.types.float128 } else { self.types.size(&Type::Double(true)) > 8 };
                    if !there {
                        return err(t.loc, format!("{} is not supported on this target", t.text));
                    }
                    if quad.replace(if float128 { Type::Float128 } else { Type::Double(true) }).is_some() {
                        return err(t.loc, "invalid combination of type specifiers");
                    }
                }
                "signed" => signed += 1,
                "unsigned" => unsigned += 1,
                "_Complex" => complex += 1,
                "_Imaginary" => return err(t.loc, "imaginary types are not supported"),
                "__int128" if self.types.ilp32 => return err(t.loc, "__int128 is not supported on this target"),
                "__int128" => int128 += 1,
                "_BitInt" => {
                    self.pos += 1;
                    self.expect("(")?;
                    let e = self.constant_expr()?;
                    self.expect(")")?;
                    let Some(n) = consteval::int(&e, &self.types).filter(|n| *n > 0) else {
                        return err(e.loc, "the width of a _BitInt is a positive integer constant");
                    };
                    if bitint.is_some() {
                        return err(t.loc, "invalid combination of type specifiers");
                    }
                    bitint = Some((n.min(u32::MAX as i64) as u32, e.loc));
                    continue;
                }
                "struct"
                | "union"
                | "enum"
                | "typeof"
                | "__typeof_unqual__"
                | "__builtin_va_list"
                | "__builtin_ms_va_list"
                | "__builtin_sysv_va_list" => {
                    if other.is_some() {
                        return err(t.loc, "two types in one declaration");
                    }
                    self.pos += 1;
                    other = Some(match &*t.text {
                        "struct" | "union" => self.without_symbol(|p| p.record_spec(&*t.text == "union"))?,
                        "enum" => self.without_symbol(Parser::enum_spec)?,
                        "typeof" => {
                            let (ty, quals) = self.typeof_spec()?;
                            attrs.quals = attrs.quals.or(quals);
                            ty
                        }
                        // Without its qualifiers (C23), `_Atomic` one of
                        // them.
                        "__typeof_unqual__" => {
                            let (ty, quals) = self.typeof_spec()?;
                            attrs.quals = attrs.quals.or(Quals { align: quals.align, ..Quals::default() });
                            ty.value().clone()
                        }
                        "__builtin_va_list" => self.va_list_type(),
                        // On x86-64 but macOS, whichever convention it is of.
                        _ if self.arch != Arch::X86_64 || self.os == Os::Macos => {
                            return err(t.loc, format!("'{}' is not supported on this target", t.text));
                        }
                        "__builtin_ms_va_list" => Type::ptr(self.char_type()),
                        _ if self.os == Os::Windows => {
                            return err(t.loc, "'__builtin_sysv_va_list' is not supported on Windows");
                        }
                        _ => self.va_list_type(),
                    });
                    continue;
                }
                _ => {
                    let counted = void
                        + bool_
                        + char_
                        + short
                        + int
                        + long
                        + float
                        + double
                        + signed
                        + unsigned
                        + int128
                        + complex;
                    if counted == 0
                        && half.is_none()
                        && other.is_none()
                        && let Some(Sym::Typedef(ty, quals, id)) = self.lookup(&t.text)
                    {
                        other = Some(ty.clone());
                        attrs.quals = attrs.quals.or(*quals);
                        name = *id;
                        self.pos += 1;
                        continue;
                    }
                    break;
                }
            }
            self.pos += 1;
        }
        let counted = void + bool_ + char_ + short + int + long + float + double + signed + unsigned + int128;
        if quad.is_some() && (counted > 0 || other.is_some() || bitint.is_some() || half.is_some() || complex > 1) {
            return err(loc, "invalid combination of type specifiers");
        }
        if complex > 0 && (complex > 1 || other.is_some() || int128 > 0 || bitint.is_some()) {
            return err(loc, "invalid combination of type specifiers with _Complex");
        }
        if let Some(storage_only) = half {
            if complex > 0 {
                return err(loc, "_Complex _Float16 is not supported");
            }
            if counted > 0 || other.is_some() || bitint.is_some() {
                return err(loc, "invalid combination of type specifiers");
            }
            other = Some(Type::Half(storage_only));
        }
        // `_Complex` alone, as GCC and clang have it.
        if complex > 0 && counted == 0 {
            double = 1;
        }
        let part = quad.clone().filter(|_| complex > 0);
        if complex == 0 && quad.is_some() {
            other = quad;
        }
        let counted = counted + complex;
        if let Some((n, nloc)) = bitint {
            if other.is_some() || counted != signed + unsigned || signed + unsigned > 1 {
                return err(loc, "invalid combination of type specifiers");
            }
            let is_signed = unsigned == 0;
            if n < 1 + is_signed as u32 {
                return err(
                    nloc,
                    format!(
                        "a {}_BitInt has at least {} bits",
                        if is_signed { "" } else { "unsigned " },
                        1 + is_signed as u32
                    ),
                );
            }
            let most = self.types.bitint_maxwidth();
            if n > most {
                let on = if most < BITINT_MAXWIDTH { " on this target" } else { "" };
                return err(nloc, format!("a _BitInt of more than {most} bits is not supported{on}"));
            }
            if attrs.vector.is_some() {
                return err(loc, "a vector of _BitInt is not supported");
            }
            return Ok((Type::int(IntKind::BitInt(n as u8), is_signed), storage, attrs));
        }
        // No type but `auto` in C23, or `__auto_type`: that of the
        // initializer, which the declaration reads.
        if counted == 0 && other.is_none() && (auto_type || auto && self.c23) {
            attrs.infer = true;
            return Ok((Type::Void, storage, attrs));
        }
        if let Some(id) = name {
            attrs.quals.name = Some(TypeName { id, quals: spelled });
        }
        let ty = match other {
            Some(t) => {
                if counted > 0 {
                    return err(loc, "invalid combination of type specifiers");
                }
                t
            }
            None if int128 > 0 && attrs.vector.is_some() => {
                return err(loc, "a vector of __int128 is not supported");
            }
            None => {
                if signed > 0 && unsigned > 0 || signed > 1 || unsigned > 1 {
                    return err(loc, "invalid combination of signed and unsigned");
                }
                let is_signed = unsigned == 0;
                if int128 > 0 {
                    if int128 > 1 || counted > int128 + signed + unsigned {
                        return err(loc, "invalid combination of type specifiers");
                    }
                    return Ok((Type::int(IntKind::Int128, is_signed), storage, attrs));
                }
                match (void, bool_, char_, short, int, long, float, double) {
                    (1, 0, 0, 0, 0, 0, 0, 0) if signed + unsigned == 0 => Type::Void,
                    (0, 1, 0, 0, 0, 0, 0, 0) if signed + unsigned == 0 => BOOL,
                    (0, 0, 1, 0, 0, 0, 0, 0) => {
                        if signed + unsigned == 0 {
                            self.char_type()
                        } else {
                            Type::char_type(is_signed)
                        }
                    }
                    (0, 0, 0, 1, 0 | 1, 0, 0, 0) => Type::int(IntKind::Short, is_signed),
                    (0, 0, 0, 0, 0 | 1, 0, 0, 0) => {
                        if counted == 0 {
                            if self.at_end() {
                                return err(loc, "expected a declaration");
                            }
                            // The first of two names, or a name before a
                            // `*`, is that of a type nothing declares; else
                            // the type is missing, an `int` in C89.
                            let name = self.is_ident()
                                && self
                                    .peek_at(1)
                                    .is_none_or(|t| t.is("*") || matches!(t.kind, Kind::Ident | Kind::Name));
                            if name || self.pos == start && !may_miss {
                                return err(loc, format!("unknown type name '{}'", self.peek().text));
                            }
                            if !self.dialect.implicit_int {
                                return err(
                                    self.loc(),
                                    "type specifier missing, defaults to 'int'; ISO C99 and later do not support implicit int",
                                );
                            }
                        }
                        Type::int(IntKind::Int, is_signed)
                    }
                    (0, 0, 0, 0, 0 | 1, 1, 0, 0) => Type::int(self.long_kind(), is_signed),
                    (0, 0, 0, 0, 0 | 1, 2, 0, 0) => Type::int(IntKind::LongLong, is_signed),
                    (0, 0, 0, 0, 0, 0, 1, 0) if signed + unsigned == 0 => Type::Float,
                    (0, 0, 0, 0, 0, 0, 0, 1) if signed + unsigned == 0 => Type::Double(false),
                    (0, 0, 0, 0, 0, 1, 0, 1) if signed + unsigned == 0 => Type::Double(true),
                    _ => return err(loc, "invalid combination of type specifiers"),
                }
            }
        };
        let ty = if complex > 0 {
            let ty = part.unwrap_or(ty);
            let Some(ty) = Type::complex(&ty) else {
                return err(loc, format!("'_Complex {}' is invalid", self.types.name(&ty)));
            };
            if attrs.vector.is_some_and(|v| v.1 != VectorAttr::Complex) {
                return err(loc, "a mode or a vector of _Complex numbers is not supported");
            }
            ty
        } else {
            ty
        };
        let ty = self.vector_type(ty, attrs.vector.take())?;
        Ok((ty, storage, attrs))
    }

    /// The type `ty` made a vector by the attribute `vector` (see
    /// [`Attrs::vector`]), if there is one: as GCC has it, the vector is
    /// the type at the bottom of the pointers, arrays and functions `ty`
    /// is made of. Its elements are integers (not `_Bool` nor `__int128`),
    /// `float` or `double`, their number a power of two.
    fn vector_type(&self, ty: Type, vector: Option<(u64, VectorAttr, Loc)>) -> Result<Type> {
        let Some((n, kind, loc)) = vector else { return Ok(ty) };
        let ext = kind == VectorAttr::Ext;
        Ok(match ty {
            Type::Ptr(t) => Type::Ptr(Rc::new(self.vector_type((*t).clone(), vector)?)),
            Type::Const(t) => Type::Const(Rc::new(self.vector_type((*t).clone(), vector)?)),
            Type::Volatile(t) => Type::Volatile(Rc::new(self.vector_type((*t).clone(), vector)?)),
            // A vector of the type inside, aligned as a vector.
            Type::Aligned(t, _) => self.vector_type((*t).clone(), vector)?,
            Type::Array(t, len) => Type::Array(Rc::new(self.vector_type((*t).clone(), vector)?), len),
            Type::Func(f) => {
                let ret = self.vector_type(f.ret.clone(), vector)?;
                Type::Func(Rc::new(FuncType { ret, ..(*f).clone() }))
            }
            old if kind == VectorAttr::Complex => {
                let Some(part) = old.complex_part().filter(|p| p.is_float()) else {
                    let name = self.types.name(&old);
                    return err(loc, format!("the mode is not one of the type '{name}'"));
                };
                let part = self.vector_type(part.clone(), Some((n, VectorAttr::Scalar(true), loc)))?;
                Type::complex(&part).expect("a floating type")
            }
            old if matches!(kind, VectorAttr::Scalar(_)) => {
                let float = kind == VectorAttr::Scalar(true);
                match (&old, n) {
                    (Type::Int(_, signed, _), _) if !float => {
                        let kind = match n {
                            1 => IntKind::Char,
                            2 => IntKind::Short,
                            4 => IntKind::Int,
                            8 if self.types.pointer_size() == 8 && self.os != Os::Windows => IntKind::Long,
                            8 => IntKind::LongLong,
                            _ if self.types.pointer_size() == 8 => IntKind::Int128,
                            _ => return err(loc, "an integer of 16 bytes is not supported on this target"),
                        };
                        Type::int(kind, *signed)
                    }
                    (Type::Float | Type::Double(_), 2) if float => HALF,
                    (Type::Float | Type::Double(_), 4) if float => Type::Float,
                    (Type::Float | Type::Double(_), 8) if float => Type::Double(false),
                    (Type::Float | Type::Double(_), 10) if float => Type::Double(true),
                    (Type::Float | Type::Double(_), _) if float => {
                        if self.types.x87 {
                            Type::Float128
                        } else {
                            Type::Double(true)
                        }
                    }
                    _ => {
                        let name = self.types.name(&old);
                        return err(loc, format!("the mode is not one of the type '{name}'"));
                    }
                }
            }
            elem => {
                let what = match kind {
                    VectorAttr::Ext => "ext_vector_type",
                    VectorAttr::Size => "vector_size",
                    VectorAttr::Mode(..) | VectorAttr::Scalar(_) | VectorAttr::Complex => "mode",
                };
                let ok = match &elem {
                    Type::Int(k, _, _) => !matches!(k, IntKind::Bool | IntKind::Int128),
                    Type::Float | Type::Double(false) => true,
                    Type::Double(true) => !self.types.quad,
                    // Those of `<arm_neon.h>`.
                    Type::Half(_) => self.arch == Arch::Aarch64,
                    _ => false,
                };
                if !ok {
                    let name = self.types.name(&elem);
                    return err(loc, format!("{what} on '{name}': the elements of a vector are integers or floats"));
                }
                let size = self.types.size(&elem);
                if let VectorAttr::Mode(bytes, float) = kind
                    && (bytes != size || elem.is_float() != float)
                {
                    let name = self.types.name(&elem);
                    return err(
                        loc,
                        format!("a vector mode of elements of {bytes} bytes on '{name}' is not supported"),
                    );
                }
                let count = if ext { n } else { n / size };
                if !ext && !n.is_multiple_of(size) || !count.is_power_of_two() || count > 1 << 16 {
                    return err(
                        loc,
                        format!(
                            "{what}({n}) on '{}': the number of elements must be a power of two",
                            self.types.name(&elem)
                        ),
                    );
                }
                self.types.vector_of(elem, count as u32)
            }
        })
    }

    /// A declared type with what follows its declarator: a vector by
    /// `vector_size`, and for a name of a type (`typedef`) the alignment
    /// asked of a vector, which may lower it, as GCC and clang have it.
    fn declared_type(&self, ty: Type, more: &Attrs, typedef: Option<u64>) -> Result<Type> {
        let ty = self.vector_type(ty, more.vector)?;
        let ty = self.declared_convention(ty, more.convention)?;
        Ok(match ty {
            Type::Vector(e, n, _) if typedef.is_some_and(|a| a > 0) => {
                Type::Vector(e, n, typedef.expect("some") as u32)
            }
            ty => ty,
        })
    }

    /// The type of `__builtin_va_list` on the target.
    fn va_list_type(&mut self) -> Type {
        if self.va_list_is_pointer() {
            return Type::ptr(self.char_type());
        }
        match self.arch {
            Arch::X86_64 => {
                // struct { unsigned gp_offset, fp_offset; void *overflow_arg_area, *reg_save_area; }[1]
                let id = self.va_record(&[("gp_offset", UINT), ("fp_offset", UINT)], 2);
                Type::Array(Rc::new(Type::Record(id)), Some(1))
            }
            Arch::Aarch64 => {
                // struct { void *__stack, *__gr_top, *__vr_top; int __gr_offs, __vr_offs; }
                Type::Record(self.va_record(&[("__gr_offs", INT), ("__vr_offs", INT)], 3))
            }
            Arch::S390x => {
                // struct { long __gpr, __fpr; void *__overflow_arg_area, *__reg_save_area; }[1]
                let id = self.va_record(&[("__gpr", LONG), ("__fpr", LONG)], 2);
                Type::Array(Rc::new(Type::Record(id)), Some(1))
            }
            _ => Type::ptr(Type::Void),
        }
    }

    /// The record of a `va_list`: `ptrs` pointers and the integers given, in
    /// the order of the target (x86-64 and s390x: integers first).
    fn va_record(&mut self, ints: &[(&str, Type)], ptrs: usize) -> u32 {
        let name: Rc<str> = "__va_list_tag".into();
        if let Some(Tag::Record(id)) = self.scopes[0].tags.get(&name) {
            return *id;
        }
        let id = self.types.records.len() as u32;
        self.types.records.push(Record {
            tag: Some(name.clone()),
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let vp = Type::ptr(Type::Void);
        let ptr_names = ["__stack", "__gr_top", "__vr_top"];
        let x86_ptrs = ["overflow_arg_area", "reg_save_area"];
        let s390_ptrs = ["__overflow_arg_area", "__reg_save_area"];
        let mut members = vec![];
        let ints_first = matches!(self.arch, Arch::X86_64 | Arch::S390x);
        if ints_first {
            members.extend(ints.iter().map(|(n, t)| Member::new(Some(Rc::from(*n)), t.clone())));
        }
        for i in 0..ptrs {
            let n = match self.arch {
                Arch::X86_64 => x86_ptrs[i],
                Arch::S390x => s390_ptrs[i],
                _ => ptr_names[i],
            };
            members.push(Member::new(Some(Rc::from(n)), vp.clone()));
        }
        if !ints_first {
            members.extend(ints.iter().map(|(n, t)| Member::new(Some(Rc::from(*n)), t.clone())));
        }
        self.types.layout(id, members, Packing::default());
        self.scopes[0].tags.insert(name, Tag::Record(id));
        id
    }

    /// The type of `typeof`, with its qualifiers: those of the object an
    /// lvalue designates, and the alignment the name of a type gives it
    /// ([`Quals::align`]), kept as GCC and clang keep it: `typeof(v)` of a
    /// variable declared `u32a v` is `u32a`, aligned as it says
    /// ([`Parser::typeof_align`]).
    fn typeof_spec(&mut self) -> Result<(Type, Quals)> {
        self.expect("(")?;
        let out = if self.is_type_start() {
            let (ty, quals) = self.qualified_type_name()?;
            (ty, Quals { name: None, below: Qualifiers::default(), ..quals })
        } else {
            let e = self.expr()?;
            let align = self.typeof_align(&e);
            let align = if align.on(&e.ty) == 0 { NamedAlign::NONE } else { align };
            let quals = Quals { constant: e.constant, volatile: e.volatile, align, ..Quals::default() };
            let ty = e.ty.clone();
            // C evaluates the operand, which may compute the sizes.
            if ty.is_variably_modified()
                && self.in_params == 0
                && let Some(e) = self.evaluated(e)
            {
                self.pending_sizes.push(e);
            }
            (ty, quals)
        };
        self.expect(")")?;
        Ok(out)
    }

    fn record_spec(&mut self, union: bool) -> Result<Type> {
        let mut attrs = Attrs::default();
        while self.is_attr_start() {
            self.any_attribute(&mut attrs)?;
        }
        let tag = if self.is_ident() { Some(self.ident()?) } else { None };
        if !self.is("{") {
            let Some((name, loc)) = tag else { return err(self.loc(), "expected '{' or a tag") };
            if let Some(t) = self.lookup_tag(&name) {
                // `struct S;` alone declares a new type in an inner scope.
                let alone = self.is(";") && !self.scopes.last().expect("scope").tags.contains_key(&name);
                if !alone {
                    return match t {
                        Tag::Record(id) if self.types.record(*id).union == union => Ok(Type::Record(*id)),
                        _ => err(loc, format!("'{name}' is not a {}", if union { "union" } else { "struct" })),
                    };
                }
            }
            let id = self.new_record(Some(name.clone()), union);
            self.scopes.last_mut().expect("scope").tags.insert(name, Tag::Record(id));
            return Ok(Type::Record(id));
        }
        // A definition: reuse an incomplete declaration of the same scope.
        let id = match &tag {
            Some((name, loc)) => match self.scopes.last().expect("scope").tags.get(name) {
                Some(Tag::Record(id)) if !self.types.record(*id).complete => {
                    if self.types.record(*id).union != union {
                        return err(*loc, format!("'{name}' is not a {}", if union { "union" } else { "struct" }));
                    }
                    *id
                }
                Some(_) => return err(*loc, format!("redefinition of '{name}'")),
                None => {
                    let id = self.new_record(Some(name.clone()), union);
                    self.scopes.last_mut().expect("scope").tags.insert(name.clone(), Tag::Record(id));
                    id
                }
            },
            None => self.new_record(None, union),
        };
        // The packing in force where the members start.
        let pack = self.packs.iter().take_while(|p| p.0 <= self.pos).last().map_or(0, |p| p.1);
        let open = self.expect("{")?;
        let mut members = vec![];
        while !self.eat("}") {
            if self.is("_Static_assert") {
                self.static_assert()?;
                continue;
            }
            if self.eat(";") {
                continue;
            }
            let start = self.loc();
            self.untagged = None;
            let (base, _, mattrs) = self.declspec()?;
            if self.is(";") {
                // An anonymous structure or union: without a tag, defined
                // here, but in the dialect of Microsoft.
                let anonymous = match base.unqualified() {
                    Type::Record(id) => self.dialect.ms_extensions || self.untagged == Some(*id),
                    _ => false,
                };
                self.pos += 1;
                if !anonymous {
                    self.say(crate::conversions::Kind::Nameless, start, || "the declaration declares nothing".into())?;
                    continue;
                }
                if !self.types.is_complete(&base) {
                    return err(start, format!("member of incomplete type '{}'", self.types.name(&base)));
                }
                members.push(Member { align: mattrs.align.max(1), packed: mattrs.packed, ..Member::new(None, base) });
                continue;
            }
            loop {
                let place = self.loc();
                let (name, ty, quals) = if self.is(":") {
                    (None, base.clone(), mattrs.quals)
                } else {
                    let d = self.declarator(base.clone(), mattrs.quals)?;
                    (d.name.map(|n| n.0), d.ty, d.quals)
                };
                let width = if self.eat(":") {
                    let e = self.constant_expr()?;
                    let Some(w) = consteval::int(&e, &self.types) else {
                        return err(e.loc, "the width of a bit-field must be an integer constant");
                    };
                    if !ty.is_integer() {
                        return err(e.loc, "a bit-field must have an integer type");
                    }
                    if ty.is_wide_int() {
                        return err(e.loc, format!("a bit-field of type {} is not supported", self.types.name(&ty)));
                    }
                    let bits = match ty {
                        Type::Int(k @ IntKind::BitInt(_), _, _) => u64::from(k.width()),
                        _ => self.size_of(&ty) * 8,
                    };
                    if w < 0 || w as u64 > bits {
                        return err(e.loc, "invalid width of a bit-field");
                    }
                    Some(w as u32)
                } else {
                    None
                };
                let (_, more) = self.decl_suffix()?;
                let ty = self.declared_type(ty, &more, None)?;
                if width.is_none() {
                    if ty.is_func() {
                        return err(self.loc(), "a member cannot be a function");
                    }
                    if ty.is_variably_modified() {
                        return err(self.loc(), "a member cannot have a variable length");
                    }
                    let flexible = matches!(ty, Type::Array(_, None));
                    if !flexible && !self.types.is_complete(&ty) {
                        return err(self.loc(), format!("member of incomplete type '{}'", self.types.name(&ty)));
                    }
                }
                let align = mattrs.align.max(more.align);
                if mattrs.alignas && width.is_some() {
                    return err(place, "'_Alignas' cannot be applied to a bit-field");
                }
                self.check_alignas_of(&ty, quals, &mattrs, align, place)?;
                members.push(Member {
                    name,
                    ty,
                    width,
                    align: align.max(1),
                    packed: mattrs.packed || more.packed,
                    volatile: quals.volatile,
                    quals: quals.chain(),
                    named_align: quals.align,
                });
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(";")?;
        }
        while self.is_attr_start() {
            self.any_attribute(&mut attrs)?;
        }
        let packing = Packing { packed: attrs.packed, align: attrs.align.max(1), pack };
        if self.types.too_large(union, &members, packing) {
            let limit = self.types.size_limit();
            let kind = if union { "union" } else { "structure" };
            return err(open, format!("the {kind} is too large: it reaches {limit} bytes"));
        }
        self.types.layout(id, members, packing);
        if let Some(loc) = attrs.transparent {
            self.transparent_union(&Type::Record(id), loc)?;
        }
        if tag.is_none() {
            self.untagged = Some(id);
        }
        Ok(Type::Record(id))
    }

    /// The attribute `transparent_union` on the type `ty`, or on a name of
    /// it. As with clang, it says nothing of another type than a complete
    /// union whose first member is no float nor vector and whose members all
    /// have its size and its alignment (GCC and clang warn of the others).
    /// An argument is passed as the first member is: RYVEX passes the union,
    /// which is the same thing for pointers and integers of the size of a
    /// pointer, and for the smaller ones where the lowest byte comes first.
    fn transparent_union(&mut self, ty: &Type, loc: Loc) -> Result<()> {
        let Type::Record(id) = ty else { return Ok(()) };
        let r = self.types.record(*id);
        if !r.union || !r.complete || ty.is_complex() {
            return Ok(());
        }
        let layout = |f: &Field| (self.types.size(&f.ty), self.types.align(&f.ty));
        let Some(first) = r.fields.first() else { return Ok(()) };
        if first.ty.is_float() || first.ty.is_vector() || r.fields.iter().any(|f| layout(f) != layout(first)) {
            return Ok(());
        }
        let plain = |t: &Type| t.value().is_pointer() || t.value().is_integer();
        let word = self.types.pointer_size();
        if !r.fields.iter().all(|f| plain(&f.ty) && f.bits.is_none())
            || r.size > word
            || r.size < word && self.types.big_endian
        {
            return err(loc, "the attribute 'transparent_union' on a union of these members is not supported");
        }
        self.types.transparent.insert(*id);
        Ok(())
    }

    fn new_record(&mut self, tag: Option<Rc<str>>, union: bool) -> u32 {
        self.types.records.push(Record {
            tag,
            union,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        self.types.records.len() as u32 - 1
    }

    fn enum_spec(&mut self) -> Result<Type> {
        let mut attrs = Attrs::default();
        while self.is_attr_start() {
            self.any_attribute(&mut attrs)?;
        }
        let tag = if self.is_ident() { Some(self.ident()?) } else { None };
        // The type of the values, fixed (C23, `enum e : unsigned char`):
        // what follows the colon is a type, not the width of a bit-field.
        let fixed = if self.is(":") && self.type_start_at(1) {
            let loc = self.expect(":")?;
            let (base, storage, battrs) = self.declspec()?;
            if storage != Storage::None || battrs.infer || !base.is_integer() || base.is_bool() {
                return err(loc, "the type of the values of an enumeration is an integer type other than bool");
            }
            Some(base)
        } else {
            None
        };
        if !self.is("{") {
            let Some((name, loc)) = tag else { return err(self.loc(), "expected '{' or a tag") };
            if let Some(ty) = fixed {
                // A declaration of the enumeration with its type, complete.
                return Ok(self.enum_type(ty, Some(name)));
            }
            return match self.lookup_tag(&name) {
                Some(Tag::Enum(t)) => Ok(t.clone()),
                Some(_) => err(loc, format!("'{name}' is not an enum")),
                // An enum declared before its definition: an int, until that
                // gives the type its values and its sign.
                None if self.in_params > 0 => Ok(INT),
                None => {
                    let ty = self.enum_type(INT, Some(name));
                    if let Type::Int(_, _, number) = ty {
                        self.early_enums.insert(number);
                    }
                    Ok(ty)
                }
            };
        }
        let tag = tag.map(|(name, _)| name);
        // Known by its tag to its own enumerators already.
        let fixed = fixed.map(|ty| self.enum_type(ty, tag.clone()));
        let open = self.expect("{")?;
        let wide = if self.long32() { IntKind::LongLong } else { IntKind::Long };
        let fits = |v: i128, bits: u32, signed: bool| match signed {
            true => (-1 << (bits - 1)..1 << (bits - 1)).contains(&v),
            false => (0..1 << bits).contains(&v),
        };
        let mut values: Vec<(Rc<str>, i128, Loc)> = vec![];
        // The next value, and the type of the one before.
        let (mut next, mut of) = (0i128, INT);
        while !self.eat("}") {
            let (name, loc) = self.ident()?;
            let (_, _) = self.decl_suffix()?;
            if self.eat("=") {
                let e = self.constant_expr()?;
                let Some(v) = self.known_int(&e) else {
                    return err(e.loc, "the value of an enumerator must be an integer constant");
                };
                (next, of) = (v, e.ty.unqualified().clone());
            }
            // Visible to the next enumerators already: an int where the
            // value is one, else of the type of the constant, or of a wider
            // one that a value after another needs.
            let own = if let Some(ty) = &fixed {
                if !fits(next, 8 * self.size_of(ty) as u32, ty.is_signed()) {
                    return err(loc, format!("the value of '{name}' does not fit in '{}'", self.types.name(ty)));
                }
                ty.clone()
            } else if fits(next, 32, true) || self.os == Os::Windows {
                INT
            } else if of.is_integer() && fits(next, 8 * self.size_of(&of) as u32, of.is_signed()) {
                match of {
                    Type::Int(kind, signed, _) => Type::int(kind, signed),
                    of => of,
                }
            } else if of.is_signed() && fits(next, 64, true) {
                Type::int(wide, true)
            } else {
                Type::int(wide, false)
            };
            if !fits(next, 64, true) && !fits(next, 64, false) {
                return err(loc, format!("the value of '{name}' does not fit in 64 bits"));
            }
            values.push((name.clone(), next, loc));
            self.declare(name, Sym::Enum(next as i64, own.clone()));
            (next, of) = (next + 1, own);
            if !self.eat(",") {
                self.expect("}")?;
                break;
            }
        }
        while self.is_attr_start() {
            self.any_attribute(&mut attrs)?;
        }
        // The type of the values: unsigned int without negative values (as
        // GCC does), else int; long (long long where long has 32 bits) when
        // int is too small.
        let min = values.iter().map(|v| v.1).min().unwrap_or(0);
        let max = values.iter().map(|v| v.1).max().unwrap_or(0);
        let ty = if let Some(ty) = fixed {
            // The values have the type of the enumeration.
            for (name, v, _) in values {
                self.declare(name, Sym::Enum(v as i64, ty.clone()));
            }
            return Ok(ty);
        } else if attrs.packed {
            // The narrowest type that holds the values, as GCC and clang
            // have it but for the Microsoft compiler's targets.
            if self.os == Os::Windows {
                return err(open, "the attribute 'packed' of an enumeration is not supported on this target");
            }
            let holds = |bits: u32| fits(min, bits, min < 0) && fits(max, bits, min < 0);
            let narrow = [(8, IntKind::Char), (16, IntKind::Short), (32, IntKind::Int)];
            Type::int(narrow.iter().find(|n| holds(n.0)).map_or(wide, |n| n.1), min < 0)
        } else if self.os == Os::Windows {
            // Always int, as the Microsoft compiler has it.
            INT
        } else if min >= 0 {
            if fits(max, 32, false) { UINT } else { Type::int(wide, false) }
        } else if fits(min, 32, true) && fits(max, 32, true) {
            INT
        } else if fits(max, 64, true) {
            Type::int(wide, true)
        } else {
            return err(open, "no integer type holds the values of the enumeration");
        };
        let ty = self.enum_type(ty, tag);
        if self.size_of(&ty) != 4 && matches!(ty, Type::Int(_, _, number) if self.early_enums.contains(&number)) {
            return err(open, "an enumeration used before its definition, whose values are not of the size of int");
        }
        // The constants are all ints where every one fits, else of the type of
        // the enumeration (C23, and GCC and clang in what comes before).
        let ints = fits(min, 32, true) && fits(max, 32, true) || self.os == Os::Windows;
        let cty = if ints { INT } else { ty.clone() };
        for (name, v, _) in values {
            let v = if self.os == Os::Windows { i64::from(v as i32) } else { v as i64 };
            self.declare(name, Sym::Enum(v, cty.clone()));
        }
        Ok(ty)
    }

    /// The type of an enumeration whose values have the integer type `ty`,
    /// under its tag if it has one: the one the tag has in this scope with
    /// that type (declared before its definition), else one of a new number
    /// ([`Type::Int`]).
    fn enum_type(&mut self, ty: Type, tag: Option<Rc<str>>) -> Type {
        let tags = &mut self.scopes.last_mut().expect("scope").tags;
        if let Some(name) = &tag
            && let Some(Tag::Enum(t)) = tags.get(name)
            && *t == ty
        {
            return t.clone();
        }
        // The number it was declared by.
        let early = match tag.as_ref().and_then(|name| tags.get(name)) {
            Some(Tag::Enum(Type::Int(_, _, number))) if self.early_enums.contains(number) => Some(*number),
            _ => None,
        };
        let ty = match ty {
            Type::Int(kind, signed, _) => {
                let number = early.unwrap_or_else(|| {
                    self.enums += 1;
                    self.enums
                });
                Type::Int(kind, signed, number)
            }
            ty => ty,
        };
        if let Some(name) = tag {
            tags.insert(name, Tag::Enum(ty.clone()));
        }
        ty
    }

    // --- Declarators ---

    /// The qualifiers and attributes before or after a `*`.
    fn qualifiers(&mut self) -> Result<Quals> {
        let mut quals = Quals::default();
        loop {
            if self.eat("const") {
                quals.constant = true;
            } else if self.eat("volatile") {
                quals.volatile = true;
            } else if self.eat("restrict") {
                quals.restrict = true;
            } else if self.is("_Atomic") {
                self.unit.atomics = true;
                quals.atomic = Some(self.loc());
                self.pos += 1;
            } else if self.is_attr_start() {
                let mut a = Attrs::default();
                self.any_attribute(&mut a)?;
                quals.convention = a.convention.or(quals.convention);
            } else {
                return Ok(quals);
            }
        }
    }

    /// A declarator, with or without a name (abstract), for a base type
    /// with its qualifiers. Those the declarator ends with are the ones of
    /// the object it declares: of its elements, for an array.
    fn declarator(&mut self, ty: Type, quals: Quals) -> Result<Declarator> {
        self.nested(|p| p.declarator_within(ty, quals))
    }

    fn declarator_within(&mut self, mut ty: Type, mut quals: Quals) -> Result<Declarator> {
        let of_all = quals.of_all.take();
        let more = self.qualifiers()?;
        let mut quals = quals.or(more);
        if let Some(loc) = quals.atomic.take() {
            ty = self.atomic_type(ty, loc)?;
        }
        // The convention is that of the type before it, a function or a
        // pointer to one, or of the function the declarator makes next
        // (`void *ms_abi f(int)`).
        let mut convention = quals.convention.take();
        let applied = |p: &Self, ty: Type, convention: &mut Option<Convention>| -> Result<Type> {
            let Some(said) = *convention else { return Ok(ty) };
            let Some(new) = p.convention(&ty, said)? else { return Ok(ty) };
            *convention = None;
            Ok(new)
        };
        let function = |p: &Self, ty: Type, convention: Option<Convention>| -> Result<Type> {
            let Some(said) = convention else { return Ok(ty) };
            if ty.is_func() { Ok(p.convention(&ty, said)?.expect("a function")) } else { misplaced_convention(said) }
        };
        ty = applied(self, ty, &mut convention)?;
        while self.eat("*") {
            if let Some(said) = convention {
                return misplaced_convention(said);
            }
            let below = self.types.named_below(&ty, quals.align);
            ty = Type::ptr_to_aligned(ty, quals.cv(), below);
            let below = quals.chain();
            quals = Quals { below, ..self.qualifiers()? };
            if let Some(loc) = quals.atomic.take() {
                ty = self.atomic_type(ty, loc)?;
            }
            convention = quals.convention.take();
            ty = applied(self, ty, &mut convention)?;
        }
        if self.is("(") && self.nested_declarator() {
            // The inside applies to the type built by what follows it.
            let start = self.pos;
            self.skip_parens()?;
            let elem = (!quals.align.is_none()).then(|| ty.clone());
            let loc = self.loc();
            let ty = self.type_suffix(ty)?;
            if let Some(elem) = elem
                && ty.dims() > elem.dims()
            {
                self.check_named_elements(&elem, quals.align, loc)?;
            }
            let ty = function(self, ty, convention)?;
            let saved_params = std::mem::take(&mut self.last_params);
            let saved_scope = std::mem::take(&mut self.last_scope);
            let end = self.pos;
            self.pos = start + 1;
            self.last_params = saved_params;
            self.last_scope = saved_scope;
            let mut d = self.declarator(ty, quals)?;
            self.expect(")")?;
            self.pos = end;
            d.ty = self.declared_convention(d.ty, of_all)?;
            return Ok(d);
        }
        let name = if self.is_ident() { Some(self.ident()?) } else { None };
        let loc = name.as_ref().map_or_else(|| self.loc(), |n| n.1);
        let mut name_attrs = Attrs::default();
        while name.is_some() && self.is("[") && self.is_at(1, "[") {
            self.std_attributes(&mut name_attrs)?;
        }
        let elem = (!quals.align.is_none()).then(|| ty.clone());
        let ty = self.type_suffix(ty)?;
        if let Some(elem) = elem
            && ty.dims() > elem.dims()
        {
            self.check_named_elements(&elem, quals.align, loc)?;
        }
        let ty = function(self, ty, convention)?;
        let ty = self.declared_convention(ty, of_all)?;
        let params = std::mem::take(&mut self.last_params);
        self.name_attrs = name_attrs;
        Ok(Declarator { name, ty, quals, params })
    }

    /// Refuses the arrays of elements of type `elem` declared with the
    /// name of a type that aligns them to `named` bytes, above their size
    /// or to what does not divide it (`typedef struct { int a; char b; } t
    /// __attribute__((aligned(16)))`, `t a[2]`): they could not all be so
    /// aligned, as GCC and clang refuse them.
    fn check_named_elements(&self, elem: &Type, named: NamedAlign, loc: Loc) -> Result<()> {
        if !self.types.is_complete(elem) || self.types.size(elem).is_multiple_of(self.types.named_align(elem, named)) {
            return Ok(());
        }
        err(loc, "alignment of array elements is greater than element size")
    }

    /// Refuses `_Alignas` where C forbids it, as GCC and clang do: on what
    /// is neither a variable nor a member, and below the alignment of the
    /// type ([`Parser::check_alignas_of`]).
    fn check_alignas(&self, d: &Declarator, storage: Storage, attrs: &Attrs, align: u64, loc: Loc) -> Result<()> {
        if attrs.alignas && (storage == Storage::Typedef || d.ty.is_func()) {
            return err(loc, "'_Alignas' only applies to variables and members");
        }
        self.check_alignas_of(&d.ty, d.quals, attrs, align, loc)
    }

    /// Refuses `_Alignas` on a variable or a member of type `ty` when what
    /// its declaration asks in all (`align`) is below the alignment its type
    /// has, as the name of the type may say it (`quals`). The attribute
    /// `aligned` alone may lower the alignment of a variable.
    fn check_alignas_of(&self, ty: &Type, quals: Quals, attrs: &Attrs, align: u64, loc: Loc) -> Result<()> {
        let least = self.types.named_align(ty, quals.align);
        if !attrs.alignas || align >= least {
            return Ok(());
        }
        let name = self.types.name(ty);
        err(loc, format!("requested alignment is less than minimum alignment of {least} for type '{name}'"))
    }

    /// Whether a `(` opens a nested declarator rather than parameters.
    fn nested_declarator(&self) -> bool {
        let Some(t) = self.peek_at(1) else { return false };
        if t.is("*") || t.is("(") || t.is("[") || t.is("^") {
            return true;
        }
        if t.is("__attribute__") || t.is("__attribute") {
            return true;
        }
        self.is_name(t) && !self.is_typedef_name(t)
    }

    fn type_suffix(&mut self, ty: Type) -> Result<Type> {
        self.nested(|p| p.type_suffix_within(ty))
    }

    fn type_suffix_within(&mut self, ty: Type) -> Result<Type> {
        if self.is("(") {
            let loc = self.loc();
            self.pos += 1;
            // `noreturn` of a parameter is not that of the function.
            let noreturn = self.symbol_attrs.noreturn;
            let f = self.params(ty, loc)?;
            self.symbol_attrs.noreturn = noreturn;
            return Ok(f);
        }
        if self.eat("[") {
            let loc = self.loc();
            let mut quals = Quals::default();
            loop {
                if self.eat("const") {
                    quals.constant = true;
                } else if self.eat("volatile") {
                    quals.volatile = true;
                } else if self.eat("restrict") {
                    quals.restrict = true;
                } else if !self.eat("static") {
                    break;
                }
            }
            // The length: none, a constant, or an expression evaluated
            // when the program runs (`[*]` in a prototype: unknown).
            let mut variable = None;
            let len = if self.eat("]") {
                None
            } else if self.is("*") && self.is_at(1, "]") {
                if self.in_params == 0 {
                    return err(loc, "'[*]' outside the parameters of a prototype");
                }
                self.pos += 2;
                variable = Some(None);
                None
            } else {
                let e = self.as_constant(Self::assign_expr)?;
                self.expect("]")?;
                match consteval::length(&e, &self.types) {
                    Some(Ok(n)) => Some(n),
                    Some(Err(true)) => return err(e.loc, "the size of an array is negative"),
                    Some(Err(false)) => return err(loc, "array is too large"),
                    None => {
                        variable = Some(Some(e));
                        None
                    }
                }
            };
            let first = self.pending_sizes.len();
            let elem = self.type_suffix(ty)?;
            self.bracket_quals = quals;
            if elem.is_func() {
                return err(loc, "an array of functions");
            }
            if !self.types.is_complete(&elem) && !elem.is_record() {
                return err(loc, format!("array of incomplete type '{}'", self.types.name(&elem)));
            }
            if variable.is_some() || elem.is_vla() {
                let len = match (variable, len) {
                    (Some(e), _) => e,
                    (None, Some(n)) => Some(Expr::int(n as u128, self.size_type(), loc)),
                    (None, None) => return err(loc, "an array of unknown size of arrays of variable length"),
                };
                return self.variable_array(elem, len, first, loc);
            }
            if let Some(n) = len {
                self.check_array_size(&elem, n, loc)?;
            }
            return Ok(Type::Array(Rc::new(elem), len));
        }
        Ok(ty)
    }

    /// Refuses an array of `n` elements that reaches the size no object has
    /// ([`Types::size_limit`]), as clang does.
    fn check_array_size(&self, elem: &Type, n: u64, loc: Loc) -> Result<()> {
        if self.types.size(elem).checked_mul(n).is_some_and(|size| size < self.types.size_limit()) {
            return Ok(());
        }
        err(loc, format!("array is too large ({n} elements)"))
    }

    /// An array of variable length of `elem`, of `len` elements: in a list
    /// of parameters, without a size, which only a definition computes
    /// ([`Parser::sized_param`]); in a function, with a hidden local for its
    /// size and the computation of it pending ([`Parser::pending_sizes`]).
    /// The pending computations from `first` on are those of `elem`: the
    /// lengths are evaluated in the order they are written, this one before
    /// them.
    fn variable_array(&mut self, elem: Type, len: Option<Expr>, first: usize, loc: Loc) -> Result<Type> {
        if !self.types.is_complete(&elem) {
            return err(loc, format!("array of incomplete type '{}'", self.types.name(&elem)));
        }
        if self.in_params > 0 {
            self.sized = true;
            return Ok(Type::Vla(Rc::new(elem), u32::MAX));
        }
        if self.fctx.is_none() {
            return err(loc, "an array of variable length outside a function");
        }
        // A definition reads its parameters again.
        let Some(len) = len else {
            return err(loc, "variable length array must be bound in function definition");
        };
        let len = self.rvalue(len);
        if !len.ty.is_integer() {
            return err(len.loc, "the length of an array is not an integer");
        }
        let st = self.size_type();
        let len = if self.dialect.vla_bound && consteval::int(&len, &self.types).is_none() {
            let (ty, loc) = (len.ty.clone(), len.loc);
            Expr::new(ExprKind::Builtin(crate::ast::Builtin::VlaLength, vec![len]), ty, loc)
        } else {
            len
        };
        let mut len = self.cast(len, &st);
        if self.pending_sizes.len() > first && consteval::int(&len, &self.types).is_none() {
            let id = self.add_local(".vla.length".into(), st.clone(), 1, false, loc);
            let local = Expr::new(ExprKind::Local(id), st.clone(), loc);
            let assign = ExprKind::Assign(Box::new(local.clone()), Box::new(len));
            self.pending_sizes.insert(first, Expr::new(assign, st.clone(), loc));
            len = local;
        }
        let elem_size = self.size_expr(&elem, loc);
        let id = self.add_local(".vla.size".into(), st.clone(), 1, false, loc);
        let total = Expr::new(ExprKind::Binary(BinOp::Mul, Box::new(len), Box::new(elem_size)), st.clone(), loc);
        let local = Expr::new(ExprKind::Local(id), st.clone(), loc);
        self.pending_sizes.push(Expr::new(ExprKind::Assign(Box::new(local), Box::new(total)), st, loc));
        Ok(Type::Vla(Rc::new(elem), id))
    }

    /// The size of a type, as an `unsigned long` expression: a constant, or
    /// the hidden local of an array of variable length.
    fn size_expr(&self, t: &Type, loc: Loc) -> Expr {
        match t {
            Type::Vla(_, id) => Expr::new(ExprKind::Local(*id), self.size_type(), loc),
            t => Expr::int(self.types.size(t) as u128, self.size_type(), loc),
        }
    }

    /// The parameters of a function declarator, after its `(`.
    fn params(&mut self, ret: Type, loc: Loc) -> Result<Type> {
        if ret.is_func() || ret.is_array() {
            return err(loc, "a function cannot return a function or an array");
        }
        self.last_scope = Scope::default();
        // The result and the parameters are values, which no qualifier
        // changes.
        let ret = ret.value().clone();
        let mut list = vec![];
        let mut variadic = false;
        let prototyped;
        if self.eat(")") {
            // C23: no parameters, as `(void)`.
            prototyped = self.c23;
        } else if self.is("void") && self.is_at(1, ")") {
            self.pos += 2;
            prototyped = true;
        } else if self.is_ident() && !self.is_type_start() && self.c23 {
            return err(
                self.loc(),
                format!("unknown type name '{}' (C23 has no definitions of the old style)", self.peek().text),
            );
        } else if self.is_ident() && !self.is_type_start() {
            // The identifiers of an old-style (K&R) definition: their types
            // follow the declarator ([`Parser::knr_params`]); `void` until
            // then.
            loop {
                let ploc = self.loc();
                let (name, _) = self.ident()?;
                list.push(Param {
                    name: Some(name),
                    ty: Type::Void,
                    loc: ploc,
                    volatile: false,
                    quals: Qualifiers::default(),
                    pos: None,
                    start: self.pos,
                    sized: None,
                });
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(")")?;
            self.last_params = list;
            return Ok(Type::Func(Rc::new(FuncType {
                ret,
                params: vec![],
                variadic: false,
                prototyped: false,
                conv: self.own_convention(false),
            })));
        } else {
            prototyped = true;
            self.scopes.push(Scope::default());
            self.in_params += 1;
            let list_result = self.without_symbol(|p| p.param_list(&mut list, &mut variadic));
            self.in_params -= 1;
            list_result?;
            self.last_scope = self.scopes.pop().unwrap_or_default();
            self.expect(")")?;
        }
        let params: Vec<Type> = list.iter().map(|p| p.ty.value().clone()).collect();
        self.last_params = list;
        let conv = self.own_convention(variadic);
        Ok(Type::Func(Rc::new(FuncType { ret, params, variadic, prototyped, conv })))
    }

    /// The declaration of a parameter in a list.
    fn param(&mut self) -> Result<Param> {
        let (loc, start) = (self.loc(), self.pos);
        self.pos_attr = None;
        let outer = std::mem::take(&mut self.sized);
        let (base, _, attrs) = self.declspec()?;
        if attrs.alignas {
            return err(loc, "'_Alignas' cannot be applied to a parameter");
        }
        let again = Sized { at: self.pos, base: base.clone(), quals: attrs.quals };
        let d = self.param_declarator(base, attrs.quals)?;
        let sized = self.sized.then_some(again);
        self.sized |= outer;
        let name = d.name.as_ref().map(|n| n.0.clone());
        let (ty, volatile, quals) = self.param_type(d, loc)?;
        Ok(Param { name, ty, loc, volatile, quals, pos: self.pos_attr.take(), start, sized })
    }

    /// The declarator of a parameter, with the attributes after it, as
    /// `int b __attribute__((unused))`: read and left, but a vector.
    fn param_declarator(&mut self, base: Type, quals: Quals) -> Result<Declarator> {
        self.bracket_quals = Quals::default();
        let mut d = self.declarator(base, quals)?;
        let mut more = std::mem::take(&mut self.name_attrs);
        while self.is_attr_start() {
            self.any_attribute(&mut more)?;
        }
        d.ty = self.declared_type(d.ty, &more, None)?;
        Ok(d)
    }

    /// The type and the qualifiers of a parameter declared by `d`. An array
    /// is a pointer to its elements, which have the qualifiers; the pointer
    /// has those in the brackets.
    fn param_type(&self, d: Declarator, loc: Loc) -> Result<(Type, bool, Qualifiers)> {
        Ok(match d.ty {
            Type::Array(e, _) | Type::Vla(e, _) => {
                let below = self.types.named_below(&e, d.quals.align);
                let ty = Type::ptr_to_aligned((*e).clone(), d.quals.cv(), below);
                let quals = Quals { below: d.quals.chain(), ..self.bracket_quals };
                (ty, quals.volatile, quals.chain())
            }
            t @ Type::Func(_) => (Type::ptr(t), false, Qualifiers::default()),
            t if t.is_void() => return err(loc, "a parameter cannot be void"),
            t => (t, d.quals.volatile, d.quals.chain()),
        })
    }

    /// The type of a parameter of the function being defined that has an
    /// array of variable length ([`Param::sized`]). Its declarator is read
    /// again, where the parameters before it are locals: the computation of
    /// the lengths is then pending ([`Parser::pending_sizes`]), that of the
    /// parameter itself too, which is a pointer, for what it does besides
    /// (`int a[i++]`).
    fn sized_param(&mut self, p: &Param, Sized { at, base, quals }: Sized) -> Result<Type> {
        let body = std::mem::replace(&mut self.pos, at);
        let (mut base, mut quals) = (base, quals);
        if base.is_variably_modified() {
            // `typeof(int[n]) *p`: the type before the declarators too.
            self.pos = p.start;
            let (again, _, attrs) = self.declspec()?;
            (base, quals) = (again, attrs.quals);
        }
        loop {
            let mark = self.pending_sizes.len();
            let d = self.param_declarator(base.clone(), quals)?;
            if d.name.as_ref().map(|n| &n.0) != p.name.as_ref() {
                // Another parameter of a declaration of the old style.
                self.pending_sizes.truncate(mark);
                self.expect(",")?;
                continue;
            }
            self.pos = body;
            return Ok(self.param_type(d, p.loc)?.0);
        }
    }

    /// The declarations of a list of parameters, up to its `)`.
    fn param_list(&mut self, list: &mut Vec<Param>, variadic: &mut bool) -> Result<()> {
        {
            loop {
                if self.eat("...") {
                    *variadic = true;
                    break;
                }
                let p = self.param()?;
                if let Some(n) = &p.name {
                    self.declare(n.clone(), Sym::Local(u32::MAX, p.ty.clone()));
                }
                list.push(p);
                if !self.eat(",") {
                    break;
                }
            }
        }
        Ok(())
    }

    /// A type name, as in casts and `sizeof`.
    fn type_name(&mut self) -> Result<Type> {
        Ok(self.qualified_type_name()?.0)
    }

    /// A type name, with its qualifiers and the alignment the name of a
    /// type gives it in place of that of the type ([`Quals::align`]), for
    /// `_Generic`, `typeof`, `_Alignof` and the compound literals.
    fn qualified_type_name(&mut self) -> Result<(Type, Quals)> {
        let (base, storage, attrs) = self.declspec()?;
        if storage != Storage::None {
            return err(self.loc(), "a storage class in a type name");
        }
        let d = self.declarator(base, attrs.quals)?;
        if let Some((n, loc)) = d.name {
            return err(loc, format!("unexpected name '{n}' in a type name"));
        }
        Ok((d.ty, d.quals))
    }

    // --- Global variables ---

    fn global_var(
        &mut self,
        name: Rc<str>,
        sym: Rc<str>,
        ty: Type,
        quals: Quals,
        storage: Storage,
        attrs: Attrs,
        loc: Loc,
    ) -> Result<()> {
        // One of another module may be, whose address alone is wanted: a
        // symbol that a linker script makes.
        if ty.is_void() && (storage != Storage::Extern || self.has_initializer()) {
            return err(loc, format!("variable '{name}' declared void"));
        }
        let linkage = if storage == Storage::Static { Linkage::Local } else { Linkage::Export };
        let has_init = self.has_initializer();
        let defines = has_init || storage != Storage::Extern;
        let index = match self.globals.get(&sym) {
            Some(g) => {
                let old = &self.unit.globals[g.index];
                if !self.types.compatible_loosely(&old.ty, &ty) {
                    return err(loc, format!("conflicting types for '{name}'"));
                }
                if let (Type::Array(_, None), Type::Array(_, Some(_))) = (&old.ty, &ty) {
                    self.unit.globals[g.index].ty = ty.clone();
                }
                // An enumeration that is defined now.
                let old = &self.unit.globals[g.index].ty;
                if matches!((old, &ty), (Type::Int(_, a, e), Type::Int(_, b, f)) if e == f && a != b) {
                    self.unit.globals[g.index].ty = ty.clone();
                }
                if storage == Storage::Static {
                    self.unit.globals[g.index].linkage = Linkage::Local;
                }
                g.index
            }
            None => {
                self.unit.globals.push(GlobalVar {
                    name: sym.clone(),
                    ty: ty.clone(),
                    linkage,
                    align: 0,
                    init: None,
                    loc,
                    readonly: false,
                    volatile: false,
                    quals: Qualifiers::default(),
                });
                self.globals.insert(sym.clone(), GlobalState { index: self.unit.globals.len() - 1, defined: false });
                self.unit.globals.len() - 1
            }
        };
        let gty = self.unit.globals[index].ty.clone();
        self.scopes[0].syms.insert(name.clone(), Sym::Global(sym.clone(), gty.clone()));
        if self.scopes.len() > 1 {
            self.declare(name.clone(), Sym::Global(sym.clone(), gty.clone()));
        }
        if attrs.thread_local {
            self.has_thread_locals(loc)?;
            self.unit.thread_locals.insert(sym.clone());
        }
        let named = self.variable_named_align(&gty, quals, attrs.align);
        if !named.is_none() {
            self.unit.named_aligns.insert(sym.clone(), named);
        }
        if !quals.align.is_none() {
            self.type_aligns.insert(sym.clone(), quals.align);
        }
        let g = &mut self.unit.globals[index];
        g.align = g.align.max(attrs.align);
        g.volatile |= quals.volatile;
        g.readonly |= quals.constant;
        g.quals = g.quals.or(quals.chain());
        if defines {
            self.globals.get_mut(&sym).expect("added").defined = true;
            self.unit.dllimports.remove(&sym);
        } else if attrs.dllimport && self.os == Os::Windows && !self.globals[&sym].defined {
            self.unit.dllimports.insert(sym.clone());
        }
        if has_init {
            if self.unit.globals[index].init.is_some() {
                return err(loc, format!("redefinition of '{name}'"));
            }
            let (init, ty) = self.read_initializer(gty)?;
            let init = self.constant_initializer(init)?;
            let g = &mut self.unit.globals[index];
            g.ty = ty.clone();
            g.init = Some(init);
            self.scopes[0].syms.insert(name.clone(), Sym::Global(sym.clone(), ty.clone()));
            if self.scopes.len() > 1 {
                self.declare(name, Sym::Global(sym, ty));
            }
        } else if defines && !self.types.is_complete(&gty) && !gty.is_array() {
            return err(loc, format!("'{name}' has an incomplete type"));
        }
        Ok(())
    }

    /// The initializer of an object with static storage, whose parts must be
    /// constants. A compound literal among them is one with its own
    /// initializer, as GCC and clang have it (`(spinlock_t){ 0 }`): its
    /// parts go in its place, and no object is made of it.
    fn constant_initializer(&mut self, init: Init) -> Result<Init> {
        let mut items = vec![];
        let mut literals = vec![];
        for mut item in init.items {
            let own = match &mut item.kind {
                InitKind::Copy(e) => self.literal_parts(e, &mut literals),
                InitKind::Scalar(e, _) if consteval::eval(e, &self.types).is_none() => {
                    self.settle(e, &mut literals);
                    None
                }
                _ => None,
            };
            match own {
                Some(own) => {
                    let placed = own.items.into_iter().map(|x| InitItem { offset: item.offset + x.offset, ..x });
                    items.extend(placed);
                }
                None => items.push(item),
            }
        }
        let init = Init { items };
        self.check_constant(&init)?;
        while let Some(last) = self.unit.globals.last().filter(|g| literals.contains(&g.name)) {
            self.globals.remove(&last.name);
            self.unit.named_aligns.remove(&last.name);
            self.type_aligns.remove(&last.name);
            self.unit.globals.pop();
        }
        Ok(init)
    }

    /// Puts in an expression of an initializer the values that GCC and clang
    /// know there though C does not call them constants: that of a `const`
    /// variable defined above (of the function too), or of a member of one, that of a scalar
    /// compound literal, whose name goes to `literals`, and the length of a
    /// string by `strlen`.
    fn settle(&self, e: &mut Expr, literals: &mut Vec<Rc<str>>) {
        if let Some((name, offset)) = self.place_of_static(e) {
            if let Some(v) = self.value_of_static(&name, offset, e) {
                *e = self.cast(v, &e.ty.unqualified().clone());
                if name.starts_with(".L.compound") {
                    literals.push(name);
                }
            }
            return;
        }
        if let ExprKind::Local(id) = &e.kind {
            if let Some(v) = self.fctx.as_ref().and_then(|f| f.constants.get(id)) {
                *e = v.clone();
            }
            return;
        }
        match &mut e.kind {
            ExprKind::Call(f, _, args)
                if !self.dialect.no_builtins
                    && matches!(&f.kind, ExprKind::Decay(f) if matches!(&f.kind, ExprKind::Global(n) if **n == *"strlen")) =>
            {
                if let Some(n) = args.first().and_then(|s| self.literal_length(s)) {
                    *e = Expr::int(n.into(), e.ty.clone(), e.loc);
                }
            }
            ExprKind::Cast(x) | ExprKind::Unary(_, x) => self.settle(x, literals),
            ExprKind::Binary(_, a, b) | ExprKind::PtrAdd(a, b, _) | ExprKind::PtrDiff(a, b, _) => {
                self.settle(a, literals);
                self.settle(b, literals);
            }
            ExprKind::LogAnd(a, b) | ExprKind::LogOr(a, b) => {
                self.settle(a, literals);
                self.settle(b, literals);
            }
            ExprKind::Cond(c, a, b) => {
                self.settle(c, literals);
                self.settle(a, literals);
                self.settle(b, literals);
            }
            _ => {}
        }
    }

    /// The object of the unit that an expression names, whole or a part of
    /// it, and where the part starts.
    fn place_of_static(&self, e: &Expr) -> Option<(Rc<str>, u64)> {
        match &e.kind {
            ExprKind::Global(name) => Some((name.clone(), 0)),
            ExprKind::Member(x, f) if f.bits.is_none() => {
                let (name, offset) = self.place_of_static(x)?;
                Some((name, offset + f.offset))
            }
            // An element: `t[2]`.
            ExprKind::Deref(p) => {
                let (array, by) = match &p.kind {
                    ExprKind::PtrAdd(a, i, size) => {
                        (a, u64::try_from(consteval::int(i, &self.types)?).ok()?.checked_mul(*size)?)
                    }
                    _ => (p, 0),
                };
                let ExprKind::Decay(x) = &array.kind else { return None };
                let (name, offset) = self.place_of_static(x)?;
                let end = by.checked_add(self.types.size(&e.ty))?;
                (end <= self.types.size(&x.ty)).then_some((name, offset + by))
            }
            _ => None,
        }
    }

    /// The initializer of the object `name`, where it always has the values
    /// this gives: a `const` one defined here, or a compound literal.
    fn values_of_static(&self, name: &Rc<str>) -> Option<&Init> {
        let g = &self.unit.globals[self.globals.get(name)?.index];
        let whole = g.readonly && g.linkage.is_final() || name.starts_with(".L.compound");
        g.init.as_ref().filter(|_| whole && !g.volatile)
    }

    /// The value the scalar `of` at `offset` in the object `name`
    /// always has: that of its initializer, where the object is `const` and
    /// defined here, or a compound literal.
    fn value_of_static(&self, name: &Rc<str>, offset: u64, of: &Expr) -> Option<Expr> {
        let ty = &of.ty;
        let init = self.values_of_static(name).filter(|_| ty.is_scalar())?;
        let end = offset + self.types.size(ty);
        let mut found = None;
        for item in &init.items {
            let size = item.bytes(&self.types);
            if item.offset >= end || item.offset + size <= offset {
                continue;
            }
            let InitKind::Scalar(e, None) = &item.kind else { return None };
            if item.offset != offset || size != end - offset {
                return None;
            }
            found = Some(e.clone());
        }
        Some(found.unwrap_or_else(|| Expr::int(0, ty.unqualified().clone(), of.loc)))
    }

    /// The initializer of the part of `size` bytes at `offset` in the object
    /// `name`, where its values are known.
    fn part_of_static(&self, name: &Rc<str>, offset: u64, size: u64) -> Option<Init> {
        let mut items = vec![];
        for item in &self.values_of_static(name)?.items {
            let end = item.offset + item.bytes(&self.types);
            if item.offset >= offset + size || end <= offset {
                continue;
            }
            if item.offset < offset || end > offset + size {
                return None;
            }
            items.push(InitItem { offset: item.offset - offset, ..item.clone() });
        }
        Some(Init { items })
    }

    /// The initializer of the value `e`, an aggregate, where it is a
    /// compound literal, that of an object of the unit, whose name goes to
    /// `literals`, or of a function; or a `const` object, or a part of one.
    fn literal_parts(&self, e: &Expr, literals: &mut Vec<Rc<str>>) -> Option<Init> {
        match &e.kind {
            ExprKind::Global(name) if name.starts_with(".L.compound") => {
                literals.push(name.clone());
                self.unit.globals[self.globals.get(name)?.index].init.clone()
            }
            ExprKind::CompoundLocal(_, init) => {
                let mut items = vec![];
                for item in &init.items {
                    match &item.kind {
                        InitKind::Copy(e) => {
                            let own = self.literal_parts(e, literals)?;
                            let placed =
                                own.items.into_iter().map(|x| InitItem { offset: item.offset + x.offset, ..x });
                            items.extend(placed);
                        }
                        _ => items.push(item.clone()),
                    }
                }
                Some(Init { items })
            }
            ExprKind::Cast(x) if x.ty.unqualified() == e.ty.unqualified() => self.literal_parts(x, literals),
            _ => {
                let (name, offset) = self.place_of_static(e)?;
                self.part_of_static(&name, offset, self.types.size(&e.ty))
            }
        }
    }

    /// Checks that an initializer of static storage is constant.
    fn check_constant(&self, init: &Init) -> Result<()> {
        for item in &init.items {
            match &item.kind {
                InitKind::Scalar(e, _) => {
                    if consteval::eval(e, &self.types).is_none() {
                        return err(e.loc, "the initializer of an object with static storage is not constant");
                    }
                }
                InitKind::Copy(e) if crate::complex::parts(e, &self.types).is_some() => {}
                InitKind::Copy(e) => {
                    return err(e.loc, "the initializer of an object with static storage is not constant");
                }
                InitKind::Bytes(_) => {}
            }
        }
        Ok(())
    }

    // --- Functions ---

    /// The declarations of the parameters of an old-style (K&R) definition,
    /// between its declarator and its body: `int f(a, s) char *s; { ... }`.
    /// A parameter not declared is an `int`, in C89. The function takes the
    /// arguments as C passes them to a function without a prototype (a
    /// `float` as a `double`, the integers narrower than `int` as an `int`),
    /// and converts each to the type of its parameter.
    fn knr_params(&mut self, f: &Rc<FuncType>, mut params: Vec<Param>) -> Result<(Rc<FuncType>, Vec<Param>)> {
        self.scopes.push(Scope::default());
        self.in_params += 1;
        let declared = self.knr_declarations(&mut params);
        self.in_params -= 1;
        self.last_scope = self.scopes.pop().unwrap_or_default();
        declared?;
        let mut promoted = vec![];
        for p in &mut params {
            if p.ty.is_void() {
                if !self.dialect.implicit_int {
                    let name = p.name.clone().unwrap_or_default();
                    return err(
                        p.loc,
                        format!(
                            "parameter '{name}' was not declared, defaults to 'int'; ISO C99 and later do not support implicit int"
                        ),
                    );
                }
                p.ty = INT;
            }
            promoted.push(match p.ty.value() {
                Type::Float | Type::Half(true) => DOUBLE,
                Type::Int(k, _, _) if *k < IntKind::Int => INT,
                t => t.clone(),
            });
        }
        let ty = FuncType { ret: f.ret.clone(), params: promoted, variadic: false, prototyped: true, conv: f.conv };
        Ok((Rc::new(ty), params))
    }

    /// The declarations of [`Parser::knr_params`], up to the body.
    fn knr_declarations(&mut self, params: &mut [Param]) -> Result<()> {
        while !self.is("{") {
            let start = self.pos;
            let (base, _, attrs) = self.declspec()?;
            let again = Sized { at: self.pos, base: base.clone(), quals: attrs.quals };
            loop {
                self.sized = false;
                let d = self.param_declarator(base.clone(), attrs.quals)?;
                let Some((name, loc)) = d.name.clone() else {
                    return err(self.loc(), "expected the name of a parameter");
                };
                let Some(p) = params.iter_mut().find(|p| p.name.as_ref() == Some(&name)) else {
                    return err(loc, format!("declaration of '{name}', which is not a parameter"));
                };
                if !p.ty.is_void() {
                    return err(loc, format!("redefinition of the parameter '{name}'"));
                }
                (p.ty, p.volatile, p.quals) = self.param_type(d, loc)?;
                (p.loc, p.start, p.sized) = (loc, start, self.sized.then(|| again.clone()));
                self.declare(name, Sym::Local(u32::MAX, p.ty.clone()));
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(";")?;
        }
        Ok(())
    }

    /// The symbol of the local copy of the inline definition of `name`.
    /// Two names may stand for one symbol: with `_FILE_OFFSET_BITS=64` and
    /// `_FORTIFY_SOURCE`, glibc defines `pread` and `pread64`, both
    /// `pread64` in the object.
    fn inline_copy(&self, name: &Rc<str>, sym: &str) -> Rc<str> {
        let copy = format!("{sym}.inline");
        let taken = !self.gnu_copies.contains_key(name) && self.unit.functions.iter().any(|f| *f.name == *copy);
        if taken { format!("{sym}.{name}.inline").into() } else { copy.into() }
    }

    fn function_def(
        &mut self,
        name: Rc<str>,
        sym: Rc<str>,
        (f, ret_quals): (Rc<FuncType>, Qualifiers),
        params: Vec<Param>,
        storage: Storage,
        loc: Loc,
        bind: bool,
    ) -> Result<()> {
        if self.unit.functions.iter().any(|d| d.name == sym) {
            return err(loc, format!("redefinition of '{name}'"));
        }
        if bind && self.known_calls.contains(&sym) {
            return err(loc, format!("'{name}' is a function of the compiler, called as such before this definition"));
        }
        let static_ = storage == Storage::Static || self.is_static_function(&sym);
        let ty = self.unit.func_types.get(&sym).cloned().unwrap_or(f.clone());
        // The definition decides the parameters.
        let ty = if f.prototyped { f.clone() } else { ty };
        self.unit.func_types.insert(sym.clone(), ty.clone());
        // An overload, or the local copy of an `extern inline` definition
        // (`gnu_inline`), is not what the name stands for.
        if bind {
            self.scopes[0].syms.insert(name.clone(), Sym::Global(sym.clone(), Type::Func(ty.clone())));
        }
        if !self.types.is_complete(&f.ret) && !f.ret.is_void() {
            return err(loc, format!("'{name}' returns an incomplete type"));
        }
        self.fctx = Some(FnCtx {
            name: name.clone(),
            sym: sym.clone(),
            ret: f.ret.clone(),
            locals: vec![],
            variadic: f.variadic,
            packs: None,
            end: Loc::default(),
            conv: f.conv,
            switches: vec![],
            breakable: 0,
            loops: 0,
            labels: HashMap::new(),
            within: vec![],
            statements: 0,
            gotos: vec![],
            addressed: HashMap::new(),
            computed_gotos: vec![],
            asm_gotos: vec![],
            local_labels: 0,
            constants: HashMap::new(),
            sizes: vec![],
            type_aligns: HashMap::new(),
        });
        // The tags and the enumerators of the parameters; these have their
        // locals below.
        let mut scope = std::mem::take(&mut self.last_scope);
        scope.syms.retain(|_, s| !matches!(s, Sym::Local(..)));
        self.scopes.push(scope);
        let mut ids = vec![];
        let mut named = vec![];
        for p in params {
            if !self.types.is_complete(&p.ty) {
                return err(p.loc, format!("parameter of incomplete type '{}'", self.types.name(&p.ty)));
            }
            let (ploc, pos) = (p.loc, p.pos);
            let id = self.add_local(p.name.clone().unwrap_or_default(), p.ty.clone(), 1, p.volatile, ploc);
            self.fctx().locals[id as usize].quals = p.quals;
            named.push((id, p));
            ids.push(id);
            // The size of the object the caller passes after it.
            if let Some((n, _)) = pos {
                let hidden = self.add_local("".into(), self.size_type(), 1, false, ploc);
                self.fctx().sizes.push((id, hidden, n));
                ids.push(hidden);
            }
        }
        // Their names, in the order of their declarations, each in the
        // lengths of the next ones.
        named.sort_by_key(|(_, p)| p.start);
        for (id, mut p) in named {
            if let Some(again) = p.sized.take() {
                p.ty = self.sized_param(&p, again)?;
                self.fctx().locals[id as usize].ty = p.ty.clone();
            }
            if let Some(name) = p.name {
                self.declare(name, Sym::Local(id, p.ty));
            }
        }
        // The lengths are computed first.
        let mut stmts: Vec<Stmt> = self.pending_sizes.drain(..).map(Stmt::Expr).collect();
        self.strict = self.fenv;
        self.cpu = self.unit.targets.get(&sym).copied().unwrap_or_else(cpu::current);
        let hook = self.dialect.instrument
            && !self.symbols.uninstrumented.contains(&sym)
            && !self.symbols.naked.contains(&sym)
            && !self.symbols.interrupts.contains_key(&sym);
        // Neither has a start that is not of its own code.
        let entry = if self.symbols.naked.contains(&sym) || self.symbols.interrupts.contains_key(&sym) {
            ryvex_ir::Entry::default()
        } else {
            let all = self.dialect.entry;
            let (before, after) = self.symbols.patchable.get(&sym).copied().unwrap_or((all.before, all.after));
            ryvex_ir::Entry { before, after, fentry: all.fentry && !self.symbols.uninstrumented.contains(&sym) }
        };
        let hooks = if hook { Some(self.hooks(&sym, &ty, loc)?) } else { None };
        let mut body = self.compound_stmt()?;
        if let Some([enter, exit]) = hooks {
            body = Stmt::Block(vec![Stmt::Expr(enter), Stmt::Cleanup(Rc::new(exit)), body]);
        }
        self.cpu = cpu::current();
        if !stmts.is_empty() {
            stmts.push(body);
            body = Stmt::Seq(stmts);
        }
        self.scopes.pop();
        let ctx = self.fctx.take().expect("in a function");
        let labels = Self::check_labels(&ctx)?;
        let linkage = if static_ { Linkage::Local } else { Linkage::Export };
        let inline = self.hints.get(&sym).copied().unwrap_or_default();
        let naked = self.symbols.naked.contains(&sym);
        if naked && !body.is_assembly() {
            return err(loc, format!("'{name}' is 'naked', and has something else than assembly in it"));
        }
        let interrupt = match self.symbols.interrupts.get(&sym) {
            Some(said) => Some(self.interrupt_kind(*said, &ty, &name, loc)?),
            None => None,
        };
        if interrupt.is_some() && naked {
            return err(loc, format!("'{name}' is 'naked' and 'interrupt'"));
        }
        self.unit.functions.push(FuncDef {
            name: sym,
            ty,
            linkage,
            inline,
            params: ids,
            locals: ctx.locals,
            body,
            labels,
            loc,
            end: ctx.end,
            ret_quals,
            contract: self.contract,
            strict_float: self.strict,
            entry,
            packs: ctx.packs,
            pack: None,
            naked,
            interrupt,
        });
        Ok(())
    }

    /// The calls of `-finstrument-functions` for the function `sym`, whose
    /// body is about to be read: `__cyg_profile_func_enter`, then
    /// `__cyg_profile_func_exit`, which every way out makes as those of
    /// `cleanup`, with its address and the one it returns to.
    fn hooks(&mut self, sym: &Rc<str>, ty: &Rc<FuncType>, loc: Loc) -> Result<[Expr; 2]> {
        if self.dialect.exceptions && (self.os == Os::Macos || self.arch == Arch::Wasm32) {
            return err(loc, "-finstrument-functions is not supported with -fexceptions on this target");
        }
        let id = self.add_local(".instrumented".into(), INT, 1, false, loc);
        self.fctx().within.push(Within::Cleanup(id));
        let void_ptr = Type::ptr(Type::Void);
        let hook = Rc::new(FuncType {
            ret: Type::Void,
            params: vec![void_ptr.clone(), void_ptr.clone()],
            variadic: false,
            prototyped: true,
            conv: self.own_convention(false),
        });
        let function = |name: Rc<str>, ty: &Rc<FuncType>| {
            let f = Expr::new(ExprKind::Global(name), Type::Func(ty.clone()), loc);
            Expr::new(ExprKind::Decay(Box::new(f)), Type::ptr(Type::Func(ty.clone())), loc)
        };
        Ok(["__cyg_profile_func_enter", "__cyg_profile_func_exit"].map(|name| {
            let this = self.cast(function(sym.clone(), ty), &void_ptr);
            let caller =
                Expr::new(ExprKind::Builtin(crate::ast::Builtin::ReturnAddress, vec![]), void_ptr.clone(), loc);
            let callee = Box::new(function(name.into(), &hook));
            Expr::new(ExprKind::Call(callee, hook.clone(), vec![this, caller]), Type::Void, loc)
        }))
    }

    /// How the processor calls a function `interrupt` of type `ty`, which has
    /// the parameters that the processor gives, and no result.
    fn interrupt_kind(
        &self,
        said: symbols::Interrupt,
        ty: &FuncType,
        name: &str,
        loc: Loc,
    ) -> Result<ryvex_asm::interrupt::Kind> {
        use ryvex_asm::interrupt::Kind;
        let fault = |what: &str| err(loc, format!("'{name}' is 'interrupt': {what}"));
        if !ty.ret.is_void() || ty.variadic {
            return fault("it gives no result, and has no variable arguments");
        }
        if self.arch != Arch::X86_64 {
            return match ty.params[..] {
                [] if said.supervisor => Ok(Kind::Supervisor),
                [] => Ok(Kind::Machine),
                _ => fault("it has no parameter"),
            };
        }
        let word = |t: &Type| t.is_integer() && self.types.size(t) == 8;
        match &ty.params[..] {
            [frame] if frame.is_pointer() => Ok(Kind::X86 { code: false }),
            [frame, code] if frame.is_pointer() && word(code) => Ok(Kind::X86 { code: true }),
            _ => fault("its parameters are a pointer, then an unsigned long for the exceptions with an error code"),
        }
    }

    /// The labels of a function whose body is parsed, with the numbers of
    /// those whose address is taken. Each label named must be there, and no
    /// `goto` may enter the scope of an array of variable length, that of a
    /// variable with `cleanup` or a statement expression, as clang refuses it
    /// too. A `goto *e` that does is only known when the program runs, and
    /// stops it.
    fn check_labels(ctx: &FnCtx) -> Result<HashMap<Rc<str>, Label>> {
        let undeclared = |label: &str, loc: Loc| {
            let label = label.split('#').next().unwrap_or_default();
            err(loc, format!("use of undeclared label '{label}'"))
        };
        for (name, from, loc) in &ctx.gotos {
            let Some(label) = ctx.labels.get(name) else { return undeclared(name, *loc) };
            if !label.reached_from(from) {
                let same = label.within.iter().zip(from).take_while(|(a, b)| a == b).count();
                return err(*loc, format!("a goto into {}", label.within[same].name()));
            }
        }
        // As clang has it. GCC takes both and calls nothing on the way.
        let uncleaned = |label: &Label, from: &[Within], loc: Loc| {
            if from.iter().any(|w| matches!(w, Within::Cleanup(_)) && !label.within.contains(w)) {
                return err(
                    loc,
                    "a computed goto or an 'asm goto' out of the scope of a variable with the attribute 'cleanup'",
                );
            }
            Ok(())
        };
        for (name, from, loc) in &ctx.asm_gotos {
            uncleaned(&ctx.labels[name], from, *loc)?;
        }
        for (from, loc) in &ctx.computed_gotos {
            for name in ctx.addressed.keys() {
                ctx.labels.get(name).map_or(Ok(()), |label| uncleaned(label, from, *loc))?;
            }
        }
        let mut labels = ctx.labels.clone();
        let mut addressed: Vec<_> = ctx.addressed.iter().collect();
        addressed.sort_by_key(|(_, (number, _))| *number);
        for (name, &(number, loc)) in addressed {
            let Some(label) = labels.get_mut(name) else { return undeclared(name, loc) };
            label.number = Some(number);
        }
        match ctx.computed_gotos.first() {
            Some((_, loc)) if ctx.addressed.is_empty() => {
                err(*loc, "a computed goto in a function that takes the address of no label")
            }
            _ => Ok(labels),
        }
    }

    /// `&&label`: the number of the label ([`Label::number`]), a `void *`.
    fn label_address(&mut self) -> Result<Expr> {
        let loc = self.expect("&&")?;
        let (name, _) = self.ident()?;
        if self.fctx.is_none() {
            return err(loc, "the address of a label outside a function");
        }
        let name = self.label_name(name);
        let next = self.addressed + 1;
        let (number, _) = *self.fctx().addressed.entry(name).or_insert((next, loc));
        self.addressed = self.addressed.max(number);
        Ok(Expr::int(number.into(), Type::ptr(Type::Void), loc))
    }

    fn add_local(&mut self, name: Rc<str>, ty: Type, align: u64, volatile: bool, loc: Loc) -> u32 {
        let ctx = self.fctx.as_mut().expect("in a function");
        let quals = Qualifiers::default();
        ctx.locals.push(Local { name, ty, align, volatile, loc, quals, named_align: NamedAlign::NONE, register: None });
        ctx.locals.len() as u32 - 1
    }

    fn fctx(&mut self) -> &mut FnCtx {
        self.fctx.as_mut().expect("in a function")
    }

    // --- Statements ---

    fn compound_stmt(&mut self) -> Result<Stmt> {
        self.expect("{")?;
        self.scopes.push(Scope::default());
        let within = self.fctx().within.len();
        self.local_labels()?;
        let mut stmts = vec![];
        if let Some(mode) = self.contract_pragmas()? {
            stmts.push(Stmt::Contract(mode));
        }
        let fenv = self.fenv;
        self.fenv_pragmas()?;
        let mut end = self.loc();
        while !self.eat("}") {
            if self.at_end() {
                self.scopes.pop();
                return err(self.loc(), "expected '}' at the end of the file");
            }
            stmts.push(self.block_item()?);
            end = self.loc();
        }
        self.fctx().end = end;
        self.scopes.pop();
        self.fctx().within.truncate(within);
        self.fenv = fenv;
        Ok(Stmt::Block(stmts))
    }

    /// The labels a block declares at its start (`__label__ a, b;`): each
    /// stands for a label of the block alone, so that a macro may have some
    /// and be used twice in a function.
    fn local_labels(&mut self) -> Result<()> {
        while self.eat("__label__") {
            loop {
                let (name, loc) = self.ident()?;
                self.fctx().local_labels += 1;
                let own: Rc<str> = format!("{name}#{}", self.fctx().local_labels).into();
                let scope = self.scopes.last_mut().expect("a scope");
                if scope.labels.insert(name.clone(), own).is_some() {
                    return err(loc, format!("redefinition of label '{name}'"));
                }
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(";")?;
        }
        Ok(())
    }

    /// The name in the function of the label `name` used or defined here.
    fn label_name(&self, name: Rc<str>) -> Rc<str> {
        self.scopes.iter().rev().find_map(|s| s.labels.get(&name).cloned()).unwrap_or(name)
    }

    fn block_item(&mut self) -> Result<Stmt> {
        if self.is("_Static_assert") {
            self.static_assert()?;
            return Ok(Stmt::Empty);
        }
        if self.attribute_statement()? {
            return Ok(Stmt::Empty);
        }
        // A label is not a declaration even if it names a type. The
        // attributes of C23 before a declaration are those of its
        // specifiers, before a statement those of the statement.
        let k = self.after_std_attributes(0);
        let declaration = self.type_start_at(k) && !self.is_at(k + 1, ":") || self.c23 && self.is_at(k, "constexpr");
        let item = if declaration { self.local_decl()? } else { self.stmt()? };
        // Sizes of types that no expression took (as in `_Alignof`), and
        // those of a statement that is not a declaration: computed before
        // it.
        if self.pending_sizes.is_empty() {
            return Ok(item);
        }
        let mut stmts: Vec<Stmt> = self.pending_sizes.drain(..).map(Stmt::Expr).collect();
        stmts.push(item);
        Ok(Stmt::Seq(stmts))
    }

    /// Attributes alone before a `;`, as `__attribute__((fallthrough));`:
    /// read, and true. False, with nothing read, when they start a
    /// declaration.
    fn attribute_statement(&mut self) -> Result<bool> {
        let start = self.pos;
        while self.is_attr_start() {
            self.any_attribute(&mut Attrs::default())?;
        }
        if self.pos > start && self.eat(";") {
            return Ok(true);
        }
        self.pos = start;
        Ok(false)
    }

    fn local_decl(&mut self) -> Result<Stmt> {
        self.symbol_attrs = SymbolAttrs::default();
        let (base, storage, attrs) = self.declspec()?;
        let spec_symbol = std::mem::take(&mut self.symbol_attrs);
        let mut items = vec![];
        // The declarations whose types compute sizes split the list: those
        // before, the sizes, and those after.
        let mut stmts = vec![];
        if self.eat(";") {
            self.no_symbol(&spec_symbol)?;
            return Ok(Stmt::Empty);
        }
        loop {
            self.symbol_attrs = SymbolAttrs::default();
            let mut d = self.declarator(base.clone(), attrs.quals)?;
            let (asm_name, more) = self.decl_suffix()?;
            let symbol_attrs = spec_symbol.with(std::mem::take(&mut self.symbol_attrs));
            let align = attrs.align.max(more.align);
            d.ty = self.declared_type(d.ty, &more, (storage == Storage::Typedef).then_some(align))?;
            let Some((name, loc)) = d.name.clone() else {
                return err(self.loc(), "expected the name of a declaration");
            };
            if attrs.infer {
                self.infer(&mut d, storage, loc)?;
            }
            self.check_alignas(&d, storage, &attrs, align, loc)?;
            // A `constexpr` object of a block: a constant with static
            // storage, which its name gives as a value.
            let storage = match (attrs.constexpr, storage) {
                (false, s) => s,
                (true, Storage::None | Storage::Static) if !attrs.thread_local && !d.ty.is_func() => {
                    if !self.has_initializer() {
                        return err(loc, format!("the constexpr object '{name}' needs an initializer"));
                    }
                    Storage::Static
                }
                (true, _) => return err(loc, "constexpr goes with no storage class but static"),
            };
            if !self.pending_sizes.is_empty() {
                if !items.is_empty() {
                    stmts.push(Stmt::Decl(std::mem::take(&mut items)));
                }
                stmts.extend(self.pending_sizes.drain(..).map(Stmt::Expr));
            }
            // A static pointer to such an array is allowed (C17 6.7.6.2p2).
            let refused = match storage {
                Storage::Static => d.ty.is_vla(),
                Storage::Extern => d.ty.is_variably_modified(),
                _ => false,
            };
            if refused {
                return err(loc, format!("'{name}' has a variable length and static storage"));
            }
            if storage == Storage::Typedef {
                if let Some(at) = attrs.with(more).transparent {
                    self.transparent_union(&d.ty, at)?;
                }
                let quals = self.typedef_quals(&d.ty, d.quals, align);
                self.declare_typedef(name, (d.ty, quals), loc);
            } else if let Type::Func(f) = &d.ty {
                let sym = self.symbol_of(&name, asm_name);
                self.block_symbol(&name, &sym, Storage::Extern, &symbol_attrs)?;
                self.declare_function(&name, &sym, f.clone(), loc)?;
                if symbol_attrs.noreturn {
                    self.unit.noreturns.insert(sym.clone());
                }
                self.align_code(&sym, align, loc)?;
            } else if storage == Storage::Extern {
                let sym = self.symbol_of(&name, asm_name);
                self.block_symbol(&name, &sym, storage, &symbol_attrs)?;
                self.say_visibility(&sym, None);
                let dllimport = attrs.dllimport || more.dllimport;
                let attrs = Attrs { align, dllimport, thread_local: attrs.thread_local, ..Attrs::default() };
                self.global_var(name, sym, d.ty, d.quals, storage, attrs, loc)?;
            } else if storage == Storage::Static {
                // A static local: a global of its own name.
                let fname = self.fctx().name.clone();
                let sym = self.fresh(&format!("{fname}.{name}"));
                if d.ty.is_void() {
                    return err(loc, format!("variable '{name}' declared void"));
                }
                self.block_symbol(&name, &sym, storage, &symbol_attrs)?;
                if self.unit.used.contains_key(&sym) && !attrs.thread_local {
                    let of = self.fctx().sym.clone();
                    self.unit.used_in.insert(sym.clone(), of);
                }
                self.unit.globals.push(GlobalVar {
                    name: sym.clone(),
                    ty: d.ty.clone(),
                    linkage: Linkage::Local,
                    align,
                    init: None,
                    loc,
                    readonly: d.quals.constant,
                    volatile: d.quals.volatile,
                    quals: d.quals.chain(),
                });
                let index = self.unit.globals.len() - 1;
                self.globals.insert(sym.clone(), GlobalState { index, defined: true });
                let named = self.variable_named_align(&d.ty, d.quals, align);
                if !named.is_none() {
                    self.unit.named_aligns.insert(sym.clone(), named);
                }
                if !d.quals.align.is_none() {
                    self.type_aligns.insert(sym.clone(), d.quals.align);
                }
                if attrs.thread_local {
                    self.has_thread_locals(loc)?;
                    self.unit.thread_locals.insert(sym.clone());
                }
                self.declare(name.clone(), Sym::Global(sym.clone(), d.ty.clone()));
                if self.has_initializer() {
                    let (init, ty) = self.as_constant(|p| p.read_initializer(d.ty))?;
                    let value = if attrs.constexpr { self.constexpr_value(Some(&init), &ty, loc)? } else { None };
                    let init = self.constant_initializer(init)?;
                    self.unit.globals[index].ty = ty.clone();
                    self.unit.globals[index].init = Some(init);
                    let entry = Sym::Global(sym, ty);
                    self.declare(name, if let Some(v) = value { Sym::Constexpr(Box::new(entry), v) } else { entry });
                } else if !self.types.is_complete(&d.ty) {
                    return err(loc, format!("'{name}' has an incomplete type"));
                }
            } else {
                if d.ty.is_void() {
                    return err(loc, format!("variable '{name}' declared void"));
                }
                self.no_symbol_of_block(&symbol_attrs)?;
                let id = self.add_local(name.clone(), d.ty.clone(), align.max(1), d.quals.volatile, loc);
                self.fctx().locals[id as usize].quals = d.quals.chain();
                if let Some(register) = asm_name {
                    if !attrs.register {
                        return err(loc, format!("'{name}' names a register and is not declared 'register'"));
                    }
                    self.fctx().locals[id as usize].register = Some(register.trim_start_matches('%').into());
                }
                self.fctx().locals[id as usize].named_align = self.variable_named_align(&d.ty, d.quals, align);
                if !d.quals.align.is_none() {
                    self.fctx().type_aligns.insert(id, d.quals.align);
                }
                self.declare(name.clone(), Sym::Local(id, d.ty.clone()));
                // `= {}` (C23): the array of variable length made zero
                // once its memory is taken.
                let zero_vla = d.ty.is_vla() && self.is("=") && self.is_at(1, "{") && self.is_at(2, "}");
                if zero_vla {
                    self.pos += 3;
                } else if d.ty.is_vla() && self.has_initializer() {
                    return err(self.loc(), "an array of variable length can only be initialized with {}");
                }
                let filled =
                    !attrs.uninitialized && !more.uninitialized && self.fctx().locals[id as usize].register.is_none();
                // A `_Bool` is 0 or 1, whatever the pattern.
                let fill = self.dialect.fill_locals.filter(|_| filled);
                let fill = if d.ty.is_bool() { fill.and(Some(0)) } else { fill };
                let vla = d.ty.is_vla();
                let mut fill_after = if zero_vla { Some(0) } else { fill.filter(|&byte| vla || byte != 0) };
                let init = if self.has_initializer() {
                    let (init, ty) = self.read_initializer(d.ty.clone())?;
                    self.check_extent(&init, &ty, loc)?;
                    if let [InitItem { offset: 0, kind: InitKind::Scalar(e, None) }] = &init.items[..]
                        && ty.is_integer()
                        && d.quals.constant
                        && !self.fctx().locals[id as usize].volatile
                        && let Some(v) = self.known_int(e)
                    {
                        let v = consteval::normalize(v as u128, &ty, &self.types);
                        let v = Expr::int(v, ty.unqualified().clone(), e.loc);
                        self.fctx().constants.insert(id, v);
                    }
                    self.fctx().locals[id as usize].ty = ty.clone();
                    self.declare(name, Sym::Local(id, ty));
                    Some(init)
                } else {
                    (fill == Some(0) && !vla).then_some(Init { items: vec![] })
                };
                if init.is_some() {
                    fill_after = None;
                }
                let ty = &self.fctx().locals[id as usize].ty.clone();
                if !self.types.is_complete(ty) {
                    return err(loc, format!("variable has incomplete type '{}'", self.types.name(ty)));
                }
                items.push((id, init));
                if d.ty.is_vla() {
                    self.fctx().within.push(Within::Array(id));
                }
                if let Some(byte) = fill_after {
                    stmts.push(Stmt::Decl(std::mem::take(&mut items)));
                    stmts.push(Stmt::Expr(self.memset_local(id, byte, loc)?));
                }
                if let Some(function) = attrs.with(more).cleanup {
                    let call = self.cleanup(function, id, loc)?;
                    if !items.is_empty() {
                        stmts.push(Stmt::Decl(std::mem::take(&mut items)));
                    }
                    stmts.push(Stmt::Cleanup(Rc::new(call)));
                    self.fctx().within.push(Within::Cleanup(id));
                }
            }
            if !self.eat(",") {
                break;
            }
        }
        self.expect(";")?;
        if stmts.is_empty() {
            return Ok(Stmt::Decl(items));
        }
        if !items.is_empty() {
            stmts.push(Stmt::Decl(items));
        }
        Ok(Stmt::Seq(stmts))
    }

    /// The call that the attribute `cleanup` of the local `id` makes when its
    /// scope is left, that of a function on the address of the variable; the
    /// name of the function is the token at `function`. GCC and clang leave
    /// the attribute, with a warning, on what is not a variable of a block
    /// with automatic storage, and so does RYVEX.
    fn cleanup(&mut self, function: usize, id: u32, loc: Loc) -> Result<Expr> {
        let after = std::mem::replace(&mut self.pos, function);
        let at = self.loc();
        if self.dialect.exceptions && (self.os == Os::Macos || self.arch == Arch::Wasm32) {
            return err(at, "the attribute 'cleanup' is not supported with -fexceptions on this target");
        }
        let name = self.peek().text.clone();
        let mut callee = self.primary()?;
        self.pos = after;
        // The copy of the unit of an inline function, as in another call.
        if let Some(copy) = self.gnu_copies.get(&name)
            && matches!(callee.kind, ExprKind::Global(_))
        {
            callee.kind = ExprKind::Global(copy.clone());
        }
        let callee = self.rvalue(callee);
        let Some(f) = callee.ty.func().cloned() else {
            return err(at, format!("'{name}', the argument of the attribute 'cleanup', is not a function"));
        };
        let ty = self.fctx().locals[id as usize].ty.clone();
        let l = &self.fctx().locals[id as usize];
        let cv = Cv { constant: l.quals.constant & 1 != 0, volatile: l.volatile };
        let address = self.address_of(Expr::new(ExprKind::Local(id), ty, loc).qualified(cv), loc)?;
        self.finish_call(callee, f, vec![address], at)
    }

    /// `return e;` (`e` of the type of the result), which leaves scopes of
    /// variables with `cleanup`: the value is computed, then they are
    /// cleaned.
    fn return_after(&mut self, e: Expr, loc: Loc) -> Stmt {
        let ty = e.ty.value().clone();
        let id = self.add_local(".return".into(), ty.clone(), 1, false, loc);
        let kind = if ty.is_aggregate_value() { InitKind::Copy(e) } else { InitKind::Scalar(e, None) };
        let init = Init { items: vec![InitItem { offset: 0, kind }] };
        let value = Expr::new(ExprKind::Local(id), ty, loc);
        Stmt::Seq(vec![Stmt::Decl(vec![(id, Some(init))]), Stmt::Leave, Stmt::Return(Some(value), loc)])
    }

    /// `memset(&object, byte, sizeof object)`, for a local: a call of the
    /// function of the C library (or of RYVEX's runtime).
    fn memset_local(&mut self, id: u32, byte: u8, loc: Loc) -> Result<Expr> {
        let ty = self.fctx().locals[id as usize].ty.clone();
        let object = Expr::new(ExprKind::Local(id), ty, loc);
        let size = self.size_expr(&object.ty, loc);
        let void_ptr = Type::ptr(Type::Void);
        let fty = Rc::new(FuncType {
            ret: void_ptr.clone(),
            params: vec![void_ptr.clone(), INT, self.size_type()],
            variadic: false,
            prototyped: true,
            conv: self.own_convention(false),
        });
        let function = Expr::new(ExprKind::Global("memset".into()), Type::Func(fty.clone()), loc);
        let callee = Expr::new(ExprKind::Decay(Box::new(function)), Type::ptr(Type::Func(fty.clone())), loc);
        let address = if object.ty.is_vla() { self.rvalue(object) } else { self.address_of(object, loc)? };
        let address = self.cast(address, &void_ptr);
        let args = vec![address, Expr::int(byte.into(), INT, loc), size];
        Ok(Expr::new(ExprKind::Call(Box::new(callee), fty, args), void_ptr, loc))
    }

    fn stmt(&mut self) -> Result<Stmt> {
        self.nested(Parser::stmt_within)
    }

    fn stmt_within(&mut self) -> Result<Stmt> {
        let loc = self.loc();
        if self.at_end() {
            return err(loc, "expected a statement at the end of the file");
        }
        if self.is("{") {
            return self.compound_stmt();
        }
        if self.eat(";") || self.attribute_statement()? {
            return Ok(Stmt::Empty);
        }
        // `[[likely]]`, `[[gnu::...]]` before a statement: read and left.
        let mut attributes = false;
        while self.is("[") && self.is_at(1, "[") {
            self.std_attributes(&mut Attrs::default())?;
            attributes = true;
        }
        // `[[likely]] { ... }`: a block may have them as any statement.
        if attributes && self.is("{") {
            return self.compound_stmt();
        }
        if let Some(label) = self.label()? {
            return self.labeled(label);
        }
        let word = self.peek().text.clone();
        if self.peek().kind != Kind::Ident {
            let e = self.expr_unused()?;
            self.expect(";")?;
            return Ok(Stmt::Expr(e));
        }
        match &*word {
            "if" => {
                // `else if`, as many as there are, without going deeper.
                let mut arms = vec![];
                loop {
                    self.pos += 1;
                    self.expect("(")?;
                    let c = self.cond_value()?;
                    self.expect(")")?;
                    arms.push((c, self.stmt()?));
                    if !self.eat("else") {
                        return Ok(Stmt::If(arms, None));
                    }
                    if !self.is("if") {
                        return Ok(Stmt::If(arms, Some(Box::new(self.stmt()?))));
                    }
                }
            }
            "while" => {
                self.pos += 1;
                self.expect("(")?;
                let c = self.cond_value()?;
                self.expect(")")?;
                let body = self.loop_body()?;
                Ok(Stmt::While(c, Box::new(body)))
            }
            "do" => {
                self.pos += 1;
                let body = self.loop_body()?;
                self.expect("while")?;
                self.expect("(")?;
                let c = self.cond_value()?;
                self.expect(")")?;
                self.expect(";")?;
                Ok(Stmt::DoWhile(Box::new(body), c))
            }
            "for" => {
                self.pos += 1;
                self.expect("(")?;
                self.scopes.push(Scope::default());
                let within = self.fctx().within.len();
                let k = self.after_std_attributes(0);
                let init = if self.eat(";") {
                    None
                } else if self.type_start_at(k) || self.c23 && self.is_at(k, "constexpr") {
                    Some(Box::new(self.local_decl()?))
                } else {
                    let e = self.expr_unused()?;
                    self.expect(";")?;
                    Some(Box::new(Stmt::Expr(e)))
                };
                let cond = if self.is(";") { None } else { Some(self.cond_value()?) };
                self.expect(";")?;
                let step = if self.is(")") { None } else { Some(self.expr_unused()?) };
                self.expect(")")?;
                let body = self.loop_body()?;
                self.scopes.pop();
                self.fctx().within.truncate(within);
                Ok(Stmt::For(init, cond, step, Box::new(body)))
            }
            "switch" => {
                self.pos += 1;
                self.expect("(")?;
                let e = self.expr()?;
                let e = self.rvalue(e);
                if !e.ty.is_integer() {
                    return err(e.loc, "the expression of a switch must have an integer type");
                }
                let ty = promote(&e.ty);
                let e = self.cast(e, &ty);
                self.expect(")")?;
                let within = self.fctx().within.len();
                let (cases, taken) = (vec![], BTreeMap::new());
                self.fctx().switches.push(SwitchCtx { within, cases, taken, default: false, ty });
                self.fctx().breakable += 1;
                let body = self.stmt();
                self.fctx().breakable -= 1;
                let sw = self.fctx().switches.pop().expect("pushed");
                Ok(Stmt::Switch(e, Box::new(body?), sw.cases, sw.default))
            }
            "break" => {
                self.pos += 1;
                self.expect(";")?;
                if self.fctx().breakable == 0 {
                    return err(loc, "'break' outside a loop or a switch");
                }
                Ok(Stmt::Break)
            }
            "continue" => {
                self.pos += 1;
                self.expect(";")?;
                if self.fctx().loops == 0 {
                    return err(loc, "'continue' outside a loop");
                }
                Ok(Stmt::Continue)
            }
            "goto" => {
                self.pos += 1;
                let within = self.fctx().within.clone();
                if self.eat("*") {
                    let e = self.expr()?;
                    let e = self.rvalue(e);
                    self.expect(";")?;
                    if !e.ty.is_pointer() {
                        let name = self.types.name(&e.ty);
                        return err(e.loc, format!("a computed goto to a value of type '{name}', not a pointer"));
                    }
                    self.fctx().computed_gotos.push((within.clone(), loc));
                    let e = self.cast(e, &self.size_type());
                    return Ok(Stmt::GotoValue(e, within, loc));
                }
                let (name, nloc) = self.ident()?;
                let name = self.label_name(name);
                self.expect(";")?;
                self.fctx().gotos.push((name.clone(), within, nloc));
                Ok(Stmt::Goto(name, nloc))
            }
            "return" => {
                self.pos += 1;
                let ret = self.fctx().ret.clone();
                let cleaned = self.fctx().within.iter().any(|w| matches!(w, Within::Cleanup(_)));
                if self.eat(";") {
                    if !ret.is_void() && self.fctx().name.as_ref() != "main" {
                        // Allowed by C for a caller that ignores the value.
                    }
                    if cleaned {
                        return Ok(Stmt::Seq(vec![Stmt::Leave, Stmt::Return(None, loc)]));
                    }
                    return Ok(Stmt::Return(None, loc));
                }
                let e = self.expr()?;
                self.expect(";")?;
                if ret.is_void() {
                    // `return f();` in a void function, with f void.
                    if e.ty.is_void() {
                        let mut stmts = vec![Stmt::Expr(e), Stmt::Return(None, loc)];
                        if cleaned {
                            stmts.insert(1, Stmt::Leave);
                        }
                        return Ok(Stmt::Block(stmts));
                    }
                    return err(e.loc, "a void function returns a value");
                }
                let e = self.assign_conv(e, &ret, "return")?;
                if cleaned {
                    return Ok(self.return_after(e, loc));
                }
                Ok(Stmt::Return(Some(e), loc))
            }
            "asm" | "__asm__" | "__asm" => self.asm_stmt(),
            _ => {
                let e = self.expr_unused()?;
                self.expect(";")?;
                Ok(Stmt::Expr(e))
            }
        }
    }

    /// The label the tokens start with, if any: a name, `case` or
    /// `default`, up to its `:`.
    fn label(&mut self) -> Result<Option<Stmt>> {
        let loc = self.loc();
        if self.is_ident() && self.is_at(1, ":") {
            let (name, loc) = self.ident()?;
            self.pos += 1;
            let mut a = Attrs::default();
            while self.is_attr_start() {
                self.any_attribute(&mut a)?;
            }
            let label = self.label_name(name.clone());
            let within = self.fctx().within.clone();
            if self.fctx().labels.insert(label.clone(), Label { within, number: None }).is_some() {
                return err(loc, format!("redefinition of label '{name}'"));
            }
            return Ok(Some(Stmt::Label(label, loc)));
        }
        if self.peek().kind != Kind::Ident {
            return Ok(None);
        }
        let word = self.peek().text.clone();
        match &*word {
            "case" => {
                self.pos += 1;
                let lo = self.case_value()?;
                let hi = if self.eat("...") { self.case_value()? } else { lo };
                self.expect(":")?;
                self.reached_by_switch(loc)?;
                let Some(sw) = self.fctx().switches.last_mut() else { return err(loc, "'case' outside a switch") };
                let ty = sw.ty.clone();
                let (lo, hi) = (
                    consteval::normalize(lo as u128, &ty, &self.types),
                    consteval::normalize(hi as u128, &ty, &self.types),
                );
                // A switch on `__int128` compares the low word of values whose
                // high word only extends its sign.
                // (An unsigned type of 64 bits or fewer holds them all.)
                if self.types.size(&ty) > 8 && [lo, hi].iter().any(|&v| v as u64 as i64 as i128 as u128 != v) {
                    let name = self.types.name(&ty);
                    return err(loc, format!("a case of a switch on {name} beyond 64 bits is not supported"));
                }
                let (lo, hi) = (lo as u64, hi as u64);
                let signed = ty.is_signed();
                let sw = self.fctx().switches.last_mut().expect("checked");
                // In the order of the type: an unsigned range may cross 2^63.
                let order = |x: u64| if signed { x ^ (1 << 63) } else { x };
                let (first, last) = (order(lo), order(hi));
                // Those before are apart: the last of them that starts at
                // `last` or below is the one that ends the furthest.
                if sw.taken.range(..=last).next_back().is_some_and(|(_, &end)| end >= first) {
                    return err(loc, "duplicate case value");
                }
                // A range that holds nothing meets no other.
                if first <= last {
                    sw.taken.insert(first, last);
                }
                sw.cases.push((lo, hi));
                let n = sw.cases.len() - 1;
                Ok(Some(Stmt::Case(n)))
            }
            "default" => {
                self.pos += 1;
                self.expect(":")?;
                self.reached_by_switch(loc)?;
                let Some(sw) = self.fctx().switches.last_mut() else {
                    return err(loc, "'default' outside a switch");
                };
                if std::mem::replace(&mut sw.default, true) {
                    return err(loc, "multiple default labels in one switch");
                }
                Ok(Some(Stmt::Default))
            }
            _ => Ok(None),
        }
    }

    /// Refuses a label of a `switch`, at `loc`, in a scope that begins after
    /// the start of the `switch` and that no jump may enter.
    fn reached_by_switch(&mut self, loc: Loc) -> Result<()> {
        let ctx = self.fctx();
        match ctx.switches.last().and_then(|sw| ctx.within.get(sw.within)) {
            Some(scope) => err(loc, format!("a switch into {}", scope.name())),
            None => Ok(()),
        }
    }

    /// What follows a label: more of them (a `switch` may have thousands in
    /// a row), then a statement. As C23 has it, a label may end a compound
    /// statement or come before a declaration, which belongs to the block.
    fn labeled(&mut self, first: Stmt) -> Result<Stmt> {
        let mut stmts = vec![first];
        loop {
            if self.is("}") {
                return Ok(Stmt::Seq(stmts));
            }
            // Attributes there are those of the label, or of the empty
            // statement (`case 0: __attribute__((fallthrough));`), but
            // where a declaration follows.
            let start = self.pos;
            while self.is_attr_start() {
                self.any_attribute(&mut Attrs::default())?;
            }
            if self.type_start_at(0) && !self.is_at(1, ":") {
                self.pos = start;
            }
            let k = self.after_std_attributes(0);
            if self.type_start_at(k) && !self.is_at(k + 1, ":") || self.c23 && self.is_at(k, "constexpr") {
                let decl = self.local_decl()?;
                stmts.extend(self.pending_sizes.drain(..).map(Stmt::Expr));
                stmts.push(decl);
                return Ok(Stmt::Seq(stmts));
            }
            match self.label()? {
                Some(label) => stmts.push(label),
                None => {
                    stmts.push(self.stmt()?);
                    return Ok(Stmt::Seq(stmts));
                }
            }
        }
    }

    /// Reads what is to be a constant ([`Parser::wants_constant`]).
    fn as_constant<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let around = std::mem::replace(&mut self.wants_constant, true);
        let e = read(self);
        self.wants_constant = around;
        e
    }

    /// A constant expression, that of an enumeration, of a `case`...
    fn constant_expr(&mut self) -> Result<Expr> {
        self.as_constant(Self::cond_expr)
    }

    /// The value of an integer constant, or of one that reads `const`
    /// variables whose value is known ([`Parser::settle`]).
    fn known_int(&self, e: &Expr) -> Option<i128> {
        consteval::int128(e, &self.types).or_else(|| {
            let mut e = e.clone();
            self.settle(&mut e, &mut vec![]);
            consteval::int128(&e, &self.types)
        })
    }

    fn case_value(&mut self) -> Result<i128> {
        let e = self.constant_expr()?;
        match self.known_int(&e) {
            Some(v) => Ok(v),
            None => err(e.loc, "a case label must be an integer constant"),
        }
    }

    fn loop_body(&mut self) -> Result<Stmt> {
        self.fctx().breakable += 1;
        self.fctx().loops += 1;
        let s = self.stmt();
        self.fctx().breakable -= 1;
        self.fctx().loops -= 1;
        s
    }

    /// A controlling expression: a scalar.
    fn cond_value(&mut self) -> Result<Expr> {
        let e = self.expr()?;
        let e = self.rvalue(e);
        let e = self.as_condition(e);
        if !e.ty.is_scalar() {
            return err(e.loc, format!("a condition of type '{}', not a scalar", self.types.name(&e.ty)));
        }
        Ok(e)
    }

    // --- Initializers ---

    /// An initializer for an object of type `ty`: its parts, and the type
    /// completed (the length of an array of unknown size).
    fn initializer(&mut self, ty: Type) -> Result<(Init, Type)> {
        let loc = self.loc();
        let mut items = InitItems::default();
        let ty = match &ty {
            Type::Array(elem, None) => {
                let string = self.peek_at(1).is_some_and(|t| t.kind == Kind::Str) && is_char_like(elem, &self.types);
                let n = if self.is("{") && string {
                    // `char name[] = { "text" }`.
                    self.pos += 1;
                    let n = self.init_string(elem, None, 0, &mut items)?;
                    self.eat(",");
                    self.expect("}")?;
                    n
                } else if self.is("{") {
                    self.pos += 1;
                    self.init_array(elem, None, 0, &mut items, true)?
                } else if self.starts_string() && is_char_like(elem, &self.types) {
                    self.init_string(elem, None, 0, &mut items)?
                } else {
                    return err(self.loc(), "an array needs a braced initializer");
                };
                self.check_array_size(elem, n, loc)?;
                Type::Array(elem.clone(), Some(n))
            }
            _ => {
                self.init_elem(&ty, 0, &mut items, true)?;
                ty
            }
        };
        Ok((Init { items: items.list }, ty))
    }

    /// Adds a part to an initializer.
    fn init_put(&self, out: &mut InitItems, offset: u64, kind: InitKind) {
        let item = InitItem { offset, kind };
        out.end = out.end.max(offset + item.bytes(&self.types));
        out.list.push(item);
    }

    /// Whether a string literal is next as the whole of an initializer, in
    /// parentheses too, as GCC and clang take it for an array.
    fn starts_string(&self) -> bool {
        let around = (0..).take_while(|&k| self.is_at(k, "(")).count();
        let is_string = |k: usize| self.peek_at(k).is_some_and(|t| t.kind == Kind::Str);
        let strings = (around..).take_while(|&k| is_string(k)).count();
        let after = around + strings;
        strings > 0
            && (0..around).all(|k| self.is_at(after + k, ")"))
            && (around == 0 || [",", ";", "}"].iter().any(|end| self.is_at(after + around, end)))
    }

    /// Starts the braces, or the string, of an object of type `ty` at `off`:
    /// what designators gave of it before counts no more, each part that
    /// follows does not name being zero (C17 6.7.9p19).
    fn init_again(&self, ty: &Type, off: u64, out: &mut InitItems) {
        if out.end <= off || !self.types.is_complete(ty) {
            return;
        }
        let size = self.size_of(ty);
        let mut left = false;
        out.list.retain(|item| {
            let end = item.offset + item.bytes(&self.types);
            let inside = item.offset >= off && end <= off + size;
            left |= !inside && item.offset < off + size && off < end;
            !inside
        });
        // Under a part of a larger one, a structure copied whole.
        if left {
            self.init_put(out, off, InitKind::Bytes(vec![0; size as usize]));
        }
    }

    /// One element: braced, a string for a character array, an expression,
    /// or (when `top` is false) the start of an aggregate whose braces are
    /// left out.
    fn init_elem(&mut self, ty: &Type, off: u64, out: &mut InitItems, top: bool) -> Result<()> {
        self.nested(|p| p.init_elem_within(ty, off, out, top))
    }

    fn init_elem_within(&mut self, ty: &Type, off: u64, out: &mut InitItems, top: bool) -> Result<()> {
        // An `_Atomic` number of two parts has the initializers of a plain
        // one.
        let ty = if ty.value().is_complex() { ty.value() } else { ty };
        if self.is("{") {
            self.pos += 1;
            return self.init_braced(ty, off, out);
        }
        match ty {
            Type::Array(elem, n) => {
                if self.starts_string() && is_char_like(elem, &self.types) {
                    self.init_again(ty, off, out);
                    self.init_string(elem, *n, off, out)?;
                    return Ok(());
                }
                if top {
                    return err(self.loc(), "an array needs a braced initializer");
                }
                self.init_array(elem, *n, off, out, false)?;
                Ok(())
            }
            Type::Vector(elem, n, _) => {
                // A vector expression, or elements with braces left out.
                let start = self.pos;
                let e = self.assign_expr()?;
                let e = self.rvalue(e);
                if e.ty.is_vector() {
                    let e = self.assign_conv(e, ty, "initialization")?;
                    self.init_put(out, off, InitKind::Copy(e));
                    return Ok(());
                }
                if top {
                    return err(e.loc, format!("cannot initialize '{}' with this expression", self.types.name(ty)));
                }
                self.pos = start;
                self.init_array(elem, Some(*n as u64), off, out, false)?;
                Ok(())
            }
            Type::Record(_) if ty.is_complex() => {
                let e = self.assign_expr()?;
                let e = self.assign_conv(e, ty, "initialization")?;
                self.init_put(out, off, InitKind::Copy(e));
                Ok(())
            }
            Type::Record(id) => {
                // A structure expression, or members with braces left out.
                let start = self.pos;
                let e = self.assign_expr()?;
                if let Type::Record(eid) = e.ty
                    && eid == *id
                {
                    // A cast to a union, a constant where its value is one.
                    if let ExprKind::Union(init) = e.kind {
                        self.init_again(ty, off, out);
                        for item in init.items {
                            self.init_put(out, off + item.offset, item.kind);
                        }
                    } else {
                        self.init_put(out, off, InitKind::Copy(e));
                    }
                    return Ok(());
                }
                if top {
                    return err(e.loc, format!("cannot initialize '{}' with this expression", self.types.name(ty)));
                }
                self.pos = start;
                self.init_record(*id, off, out, false)
            }
            _ => {
                let loc = self.loc();
                let e = self.assign_expr()?;
                let e = self.assign_conv(e, ty, "initialization")?;
                let _ = loc;
                match e.kind {
                    // The bits of a signaling NaN of type `float`.
                    ExprKind::Union(init) => {
                        for item in init.items {
                            self.init_put(out, off + item.offset, item.kind);
                        }
                    }
                    _ => self.init_put(out, off, InitKind::Scalar(e, None)),
                }
                Ok(())
            }
        }
    }

    /// After `{`: the members or elements, up to the `}`.
    fn init_braced(&mut self, ty: &Type, off: u64, out: &mut InitItems) -> Result<()> {
        let ty = if ty.value().is_complex() { ty.value() } else { ty };
        if !ty.is_scalar() {
            self.init_again(ty, off, out);
        }
        match ty {
            Type::Array(elem, n) => {
                if self.peek().kind == Kind::Str && is_char_like(elem, &self.types) {
                    self.init_string(elem, *n, off, out)?;
                    self.eat(",");
                    self.expect("}")?;
                    return Ok(());
                }
                self.init_array(elem, *n, off, out, true)?;
                Ok(())
            }
            Type::Record(_) if ty.is_complex() => {
                if self.eat("}") {
                    let size = self.size_of(ty) as usize;
                    self.init_put(out, off, InitKind::Bytes(vec![0; size]));
                    return Ok(());
                }
                if let Some(e) = self.complex_braces(ty)? {
                    self.init_put(out, off, InitKind::Copy(e));
                    return Ok(());
                }
                self.init_elem(ty, off, out, false)?;
                self.eat(",");
                self.expect("}")?;
                Ok(())
            }
            Type::Record(id) => self.init_record(*id, off, out, true),
            Type::Vector(elem, n, _) => {
                self.init_array(elem, Some(*n as u64), off, out, true)?;
                Ok(())
            }
            _ => {
                if self.eat("}") {
                    // `= {}`: zero.
                    self.init_put(out, off, InitKind::Scalar(self.zero_of(ty), None));
                    return Ok(());
                }
                self.init_elem(ty, off, out, false)?;
                // Extra elements of a scalar are ignored.
                while self.eat(",") {
                    if self.is("}") {
                        break;
                    }
                    let mut ignore = InitItems::default();
                    self.init_elem(ty, off, &mut ignore, false)?;
                }
                self.expect("}")?;
                Ok(())
            }
        }
    }

    fn zero_of(&self, ty: &Type) -> Expr {
        let ty = ty.value();
        let loc = self.loc();
        if ty.is_float() { Expr::new(ExprKind::Float(0.0), ty.clone(), loc) } else { Expr::int(0, ty.clone(), loc) }
    }

    /// The elements of an array; gives the length it needs.
    fn init_array(
        &mut self,
        elem: &Type,
        len: Option<u64>,
        off: u64,
        out: &mut InitItems,
        braced: bool,
    ) -> Result<u64> {
        let esize = self.size_of(elem);
        let mut i: u64 = 0;
        let mut max: u64 = 0;
        let mut first = true;
        loop {
            if braced {
                if self.eat("}") {
                    break;
                }
                if !first {
                    self.expect(",")?;
                    if self.eat("}") {
                        break;
                    }
                }
            } else {
                if len.is_some_and(|n| i >= n) {
                    break;
                }
                if !first {
                    if !(self.is(",") && !self.is_at(1, "}") && !self.is_at(1, ".") && !self.is_at(1, "[")) {
                        break;
                    }
                    self.pos += 1;
                }
            }
            first = false;
            if braced && self.is("[") {
                let loc = self.loc();
                self.pos += 1;
                let lo = self.case_value()?;
                let hi = if self.eat("...") { self.case_value()? } else { lo };
                self.expect("]")?;
                if lo < 0 || hi < lo || len.is_some_and(|n| hi as u64 >= n) {
                    return err(loc, "array index in initializer out of bounds");
                }
                for k in lo..=hi {
                    let save = self.pos;
                    self.designated(elem, off + k as u64 * esize, out)?;
                    if k < hi {
                        self.pos = save;
                    }
                }
                i = hi as u64 + 1;
                max = max.max(i);
                continue;
            }
            if len.is_some_and(|n| i >= n) {
                if braced {
                    // Excess elements: parsed and dropped.
                    let mut ignore = InitItems::default();
                    self.init_elem(elem, 0, &mut ignore, false)?;
                    continue;
                }
                break;
            }
            self.init_elem(elem, off + i * esize, out, false)?;
            i += 1;
            max = max.max(i);
        }
        Ok(max)
    }

    /// Whether a member is designated here as GNU C did before C99:
    /// `{ x: 1 }`. No expression starts with a name and a `:`.
    fn is_old_designator(&self) -> bool {
        self.is_ident() && self.is_at(1, ":")
    }

    /// What follows a designator: more designators, then `=` and the value.
    fn designated(&mut self, ty: &Type, off: u64, out: &mut InitItems) -> Result<()> {
        if self.is("[") {
            let (elem, n) = match ty {
                Type::Array(elem, n) => (elem.clone(), *n),
                Type::Vector(elem, n, _) => (elem.clone(), Some(*n as u64)),
                _ => return err(self.loc(), "array designator for a non-array"),
            };
            let loc = self.loc();
            self.pos += 1;
            let k = self.case_value()?;
            self.expect("]")?;
            if k < 0 || n.is_some_and(|n| k as u64 >= n) {
                return err(loc, "array index in initializer out of bounds");
            }
            let esize = self.size_of(&elem);
            return self.designated(&elem, off + k as u64 * esize, out);
        }
        if self.is(".") || self.is_old_designator() && ty.is_record() {
            let Type::Record(id) = ty else { return err(self.loc(), "field designator for a non-structure") };
            let old = !self.eat(".");
            let (name, loc) = self.ident()?;
            if old {
                self.expect(":")?;
            }
            let Some(path) = self.types.find_field(*id, &name) else {
                return err(loc, format!("no member named '{name}' in '{}'", self.types.name(ty)));
            };
            let mut o = off;
            for f in &path[..path.len() - 1] {
                o += f.offset;
            }
            let f = path.last().expect("found");
            if let Some(unit) = f.unit {
                self.eat("=");
                let e = self.assign_expr()?;
                let e = self.assign_conv(e, &f.ty, "initialization")?;
                self.init_put(out, o + unit.offset, InitKind::Scalar(e, Some(unit)));
                return Ok(());
            }
            return self.designated(&f.ty.clone(), o + f.offset, out);
        }
        self.eat("=");
        self.init_elem(ty, off, out, false)
    }

    fn init_record(&mut self, id: u32, off: u64, out: &mut InitItems, braced: bool) -> Result<()> {
        let rec = self.types.record(id).clone();
        let fields: Vec<&Field> = rec.fields.iter().filter(|f| f.name.is_some() || f.bits.is_none()).collect();
        let mut i = 0;
        let mut first = true;
        loop {
            if braced {
                if self.eat("}") {
                    break;
                }
                if !first {
                    self.expect(",")?;
                    if self.eat("}") {
                        break;
                    }
                }
            } else {
                if i >= fields.len() || (rec.union && !first) {
                    break;
                }
                if !first {
                    if !(self.is(",") && !self.is_at(1, "}") && !self.is_at(1, ".") && !self.is_at(1, "[")) {
                        break;
                    }
                    self.pos += 1;
                }
            }
            first = false;
            if braced && (self.is(".") || self.is_old_designator()) {
                let save = self.pos;
                self.eat(".");
                let (name, loc) = self.ident()?;
                self.pos = save;
                // The member that follows is the one after the designated.
                let top = rec.fields.iter().position(|f| f.name.as_deref() == Some(&*name)).or_else(|| {
                    rec.fields.iter().position(|f| {
                        f.name.is_none()
                            && matches!(f.ty, Type::Record(inner) if self.types.find_field(inner, &name).is_some())
                    })
                });
                let Some(top) = top else {
                    return err(loc, format!("no member named '{name}' in '{}'", self.types.name(&Type::Record(id))));
                };
                self.designated(&Type::Record(id), off, out)?;
                i = fields.iter().position(|f| std::ptr::eq(*f, &rec.fields[top])).map_or(fields.len(), |p| p + 1);
                continue;
            }
            if i >= fields.len() || (rec.union && i > 0) {
                if braced {
                    let mut ignore = InitItems::default();
                    self.init_elem(&INT, 0, &mut ignore, false)?;
                    continue;
                }
                break;
            }
            let f = fields[i];
            match f.unit {
                Some(unit) => {
                    let e = if self.is("{") {
                        self.pos += 1;
                        let e = self.assign_expr()?;
                        self.eat(",");
                        self.expect("}")?;
                        e
                    } else {
                        self.assign_expr()?
                    };
                    let e = self.assign_conv(e, &f.ty, "initialization")?;
                    self.init_put(out, off + unit.offset, InitKind::Scalar(e, Some(unit)));
                }
                None => self.init_elem(&f.ty, off + f.offset, out, false)?,
            }
            i += 1;
        }
        Ok(())
    }

    /// A string literal into a character array; gives the length it needs.
    fn init_string(&mut self, elem: &Type, len: Option<u64>, off: u64, out: &mut InitItems) -> Result<u64> {
        let loc = self.loc();
        let mut around = 0;
        while self.eat("(") {
            around += 1;
        }
        let (mut bytes, esize) = self.string_literal()?;
        for _ in 0..around {
            self.expect(")")?;
        }
        let want = self.size_of(elem) as u32;
        if esize != want {
            return err(loc, "the string literal does not match the type of the array");
        }
        let n = (bytes.len() as u64) / esize as u64;
        let len = match len {
            Some(l) => {
                // The terminator may not fit, as C allows.
                bytes.truncate((l * esize as u64) as usize);
                l
            }
            None => n,
        };
        self.init_put(out, off, InitKind::Bytes(bytes));
        Ok(len)
    }
}

/// The parts of an initializer as they are read.
#[derive(Default)]
struct InitItems {
    list: Vec<InitItem>,
    /// The end of the last of their bytes: what is after is not given yet.
    end: u64,
}

/// Whether an array of this element type may be initialized by a string.
fn is_char_like(elem: &Type, types: &Types) -> bool {
    matches!(elem, Type::Int(IntKind::Char, _, _)) || (elem.is_integer() && matches!(types.size(elem), 2 | 4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lex::{Syntax, tokenize};

    fn parse_src(src: &str) -> std::result::Result<Unit, String> {
        parse(tokenize(src, 0, Syntax::default()), Arch::X86_64).map_err(|e| e[0].message.clone())
    }

    fn global<'a>(u: &'a Unit, name: &str) -> &'a GlobalVar {
        u.globals.iter().find(|g| &*g.name == name).unwrap()
    }

    /// `_Atomic` is a part of the type of what it qualifies, wherever it is,
    /// and of no value.
    #[test]
    fn atomic_types() {
        let u = parse_src(
            "typedef _Atomic(int) counter; _Atomic char *p; char *_Atomic q; int *_Atomic *r; counter a[3];\n\
             struct s { char c; _Atomic long l; } v; const volatile _Atomic short w; _Atomic counter twice;\n\
             int f(_Atomic int n, int *_Atomic m) { return n; } _Atomic int g(void);\n\
             typeof(a[0]) t; typeof(+a[0]) d;",
        )
        .unwrap();
        let name = |v: &str| u.types.name(&global(&u, v).ty);
        assert_eq!(name("p"), "_Atomic(char) *");
        assert_eq!(name("q"), "_Atomic(char *)");
        assert_eq!(name("r"), "_Atomic(int *) *");
        assert_eq!(name("a"), "_Atomic(int)[3]");
        assert_eq!(name("w"), "_Atomic(short)");
        assert_eq!(name("twice"), "_Atomic(int)");
        assert_eq!((name("t"), name("d")), ("_Atomic(int)".into(), "int".into()));
        let Type::Record(s) = global(&u, "v").ty else { panic!() };
        assert_eq!(u.types.record(s).fields[1].offset, 8);
        // The parameters are values, their objects in the function atomic.
        let f = u.functions.iter().find(|f| &*f.name == "f").unwrap();
        assert_eq!(f.ty.params, [INT, Type::ptr(INT)]);
        assert_eq!(u.types.name(&f.locals[1].ty), "_Atomic(int *)");
        assert_eq!(u.func_types["g"].ret, INT);
        // What is read is a value of the type inside.
        parse_src(
            "_Atomic int x; _Atomic(int *) y; int f(void) {\n\
             _Static_assert(_Generic(x, int: 1, default: 0) && _Generic(&x, int *: 0, _Atomic int *: 1), \"\");\n\
             _Static_assert(_Generic(x++, int: 1, default: 0) && _Generic(x = 1, int: 1, default: 0), \"\");\n\
             _Static_assert(_Generic(y, int *: 1, default: 0) && _Generic((_Atomic int)1, int: 1, default: 0), \"\");\n\
             _Static_assert(sizeof x == 4 && _Alignof(_Atomic(double)) == 8 && sizeof(_Atomic(char)) == 1, \"\");\n\
             return *y; }",
        )
        .unwrap();
        // An `auto` object takes the type of the value, without `_Atomic`.
        let u = parse23("_Atomic int x; int f(void) { auto v = x; return v; } typeof_unqual(x) n;").unwrap();
        assert_eq!((&u.functions[0].locals[0].ty, &global(&u, "n").ty), (&INT, &INT));
    }

    /// On i686, clang aligns an atomic object to its size, 8 for a `long
    /// long`, in structures too.
    #[test]
    fn atomic_alignment_on_i686() {
        let src = "struct s { char a; _Atomic long long b; char c; double d; } x;";
        let u = parse(tokenize(src, 0, Syntax::default()), Arch::I686).unwrap();
        let Type::Record(s) = global(&u, "x").ty else { panic!() };
        let r = u.types.record(s);
        assert_eq!((r.fields[1].offset, r.fields[3].offset, r.size, r.align), (8, 20, 32, 8));
    }

    #[test]
    fn declarators() {
        let u = parse_src("int *a[3]; int (*b)[3]; int (*f(int))(char); char **(*g)(void); int x, *y;").unwrap();
        let t = &u.types;
        assert_eq!(t.name(&global(&u, "a").ty), "int *[3]");
        assert_eq!(t.name(&global(&u, "b").ty), "int[3] *");
        assert_eq!(t.name(&Type::Func(u.func_types["f"].clone())), "int (*)(char) (int)");
        assert_eq!(t.name(&global(&u, "g").ty), "char * * (*)(void)");
        assert_eq!(t.name(&global(&u, "y").ty), "int *");
    }

    #[test]
    fn struct_and_typedef() {
        let u = parse_src(
            "typedef struct node { int v; struct node *next; } node; node n; \
             struct s { char c; union { int i; float f; }; } s; unsigned long z = sizeof(struct s);",
        )
        .unwrap();
        let Type::Record(id) = global(&u, "n").ty else { panic!() };
        assert_eq!(u.types.record(id).size, 16);
        assert!(
            u.types
                .find_field(
                    match global(&u, "s").ty {
                        Type::Record(i) => i,
                        _ => panic!(),
                    },
                    "f"
                )
                .is_some()
        );
        let z = global(&u, "z");
        let InitKind::Scalar(e, _) = &z.init.as_ref().unwrap().items[0].kind else { panic!() };
        assert_eq!(consteval::int(e, &u.types), Some(8));
    }

    #[test]
    fn initializers() {
        let u = parse_src(
            "int a[] = {1, 2, [5] = 9, 10}; char s[] = \"hi\"; struct p { int x, y; } ps[] = { 1, 2, {3, 4}, [2].y = 5 };\
             int m[2][3] = {1, 2, 3, 4};",
        )
        .unwrap();
        assert_eq!(global(&u, "a").ty, Type::Array(Rc::new(INT), Some(7)));
        assert_eq!(global(&u, "s").ty, Type::Array(Rc::new(Type::char_type(true)), Some(3)));
        // A string in braces, as `luac.c` writes it.
        let braced = parse_src("char out[] = { \"luac\" \".out\" };").unwrap();
        assert_eq!(global(&braced, "out").ty, Type::Array(Rc::new(Type::char_type(true)), Some(9)));
        // Or in parentheses, as the macros of Linux.
        let around =
            parse_src("typeof(\"abc\") out = ((\"ab\" \"c\")); struct { char s[4]; int n; } r = {(\"q\"), 3};")
                .unwrap();
        assert_eq!(global(&around, "out").ty, Type::Array(Rc::new(Type::char_type(true)), Some(4)));
        assert_eq!(global(&around, "r").init.as_ref().unwrap().items.len(), 2);
        parse_src("int f(void) { char c[] = {(\"abc\")[1], 0}; return c[0]; }").unwrap();
        assert!(parse_src("char c[] = (\"abc\"[1]);").unwrap_err().contains("braced"));
        let ps = global(&u, "ps");
        assert_eq!(u.types.size(&ps.ty), 24);
        let offs: Vec<u64> = ps.init.as_ref().unwrap().items.iter().map(|i| i.offset).collect();
        assert_eq!(offs, [0, 4, 8, 12, 20]);
        let m: Vec<u64> = global(&u, "m").init.as_ref().unwrap().items.iter().map(|i| i.offset).collect();
        assert_eq!(m, [0, 4, 8, 12]);
    }

    /// A file cut anywhere is an error, and ends.
    #[test]
    fn files_that_are_cut() {
        let whole = "__attribute__((unused, aligned(8))) static int a[(2)] = {1, [1] = 2};\n\
                     struct __attribute__((packed)) s { int x : 3; [[deprecated(\"d\")]] int y; };\n\
                     [[gnu::const, nodiscard]] int f(int n, ...) __attribute__((format(printf, 1, 2)));\n\
                     int g(void) { __asm__ volatile(\"\" : : \"r\"(1) : \"memory\"); return _Generic(1, int: ({ 2; })); }\n";
        for n in 1..whole.len() {
            let _ = parse_src(&whole[..n]);
            let _ = parse23(&whole[..n]);
        }
        for cut in ["__attribute__((", "__attribute__((unused", "int f(void) __attribute__((aligned(8", "[[nodiscard"] {
            assert!(parse23(cut).is_err(), "{cut}");
        }
    }

    #[test]
    fn enums_and_constants() {
        let u =
            parse_src("enum e { A, B = 5, C }; int x = C; int y = (A + B) * 2 << 1; _Static_assert(C == 6, \"c\");")
                .unwrap();
        let v = |n: &str| match &global(&u, n).init.as_ref().unwrap().items[0].kind {
            InitKind::Scalar(e, _) => consteval::int(e, &u.types).unwrap(),
            _ => panic!(),
        };
        assert_eq!((v("x"), v("y")), (6, 20));
        assert!(parse_src("_Static_assert(1 == 2, \"no\");").unwrap_err().contains("static assertion failed: no"));
        // The `const` variables whose value is known, as GCC and clang have
        // them.
        parse_src(
            "static const int g = 7; int f(int x) { const unsigned k = 540000, l = k + g; static int s = k; \
             enum { E = l - 1 }; switch (x) { case k: return 1; case l: return s; case g ... g + 2: return E; } return 0; }",
        )
        .unwrap();
        for k in ["const int k = x;", "int k = 5;", "const volatile int k = 5;"] {
            let text = format!("int f(int x) {{ {k} switch (x) {{ case k: return 3; }} return x; }}");
            assert!(parse_src(&text).unwrap_err().contains("integer constant"), "{k}");
        }
    }

    #[test]
    fn type_errors() {
        assert!(parse_src("int f(void) { return x; }").unwrap_err().contains("undeclared"));
        assert!(parse_src("struct s { int a; }; int f(struct s v) { return v + 1; }").unwrap_err().contains("invalid"));
        assert!(parse_src("int f(void) { int a; a.b = 1; }").unwrap_err().contains("structure"));
        assert!(parse_src("int f(int); int g(void) { return f(1, 2); }").unwrap_err().contains("arguments"));
        assert!(parse_src("void f(void) { break; }").unwrap_err().contains("break"));
        assert!(parse_src("int x; int x = 1; int x = 2;").unwrap_err().contains("redefinition"));
    }

    /// The associations of `_Generic`: a bit-field has the type it is
    /// declared with (as clang says, GCC giving it one of its width), a
    /// value has no qualifiers, and two compatible types are refused, as is
    /// a second default.
    #[test]
    fn choices_by_type() {
        let int = |cond: &str| {
            let src = format!(
                "struct s {{ unsigned b : 3; long l : 20; }} s; enum e {{ A }}; enum f {{ B }}; const int c; \
                 int a[{cond} ? 2 : 1];"
            );
            parse_src(&src).map(|u| global(&u, "a").ty.clone() == Type::Array(Rc::new(INT), Some(2)))
        };
        for yes in [
            "_Generic(s.b, unsigned: 1, int: 0)",
            "_Generic(s.l, long: 1, int: 0)",
            "_Generic(+s.b, unsigned: 0, int: 1)",
            "_Generic(c, const int: 0, int: 1)",
            "_Generic(&c, int *: 0, const int *: 1)",
            "_Generic(&c, int *: 0, default: 1, enum e *: 0)",
            "_Generic((enum e *)0, enum f *: 0, enum e *: 1)",
        ] {
            assert_eq!(int(yes), Ok(true), "{yes}");
        }
        for twice in [
            "_Generic(1, int: 1, signed: 0)",
            "_Generic(1, enum e: 1, unsigned: 0, default: 0)",
            "_Generic(1, int (*)(const int): 1, int (*)(int): 0, default: 0)",
        ] {
            assert!(int(twice).unwrap_err().contains("compatible types"), "{twice}");
        }
        assert!(int("_Generic(1, default: 1, default: 0)").unwrap_err().contains("two default"));
        assert_eq!(int("_Generic(1, const int: 0, int: 1, volatile int: 0, enum e: 0, enum f: 0)"), Ok(true));
    }

    fn parse23(src: &str) -> std::result::Result<Unit, String> {
        let dialect = Dialect { c23: true, ..Dialect::default() };
        parse_packed(
            tokenize(src, 0, Syntax::default()),
            Target::new(Arch::X86_64, Os::Linux),
            Pragmas::default(),
            dialect,
        )
        .map_err(|e| e[0].message.clone())
    }

    /// The words of C23 are words in C23 only: names before it.
    #[test]
    fn the_words_of_c23() {
        let old = "typedef int bool; enum { false, true }; int nullptr = 3; int constexpr = 2; \
                   int f() { return nullptr + constexpr + true; }";
        assert!(parse_src(old).is_ok());
        assert!(parse23(old).is_err());
        let u = parse23(
            "constexpr int N = 4; static int a[N * 2]; bool b = true; int *p = nullptr; \
             static_assert(N == 4); alignas(16) char c; thread_local int t; \
             int f(void) { auto x = 1.5; typeof_unqual(const int) y = 2; return (int)x + y + N; }",
        )
        .unwrap();
        assert_eq!(global(&u, "a").ty, Type::Array(Rc::new(INT), Some(8)));
        assert_eq!(global(&u, "b").ty, BOOL);
        assert_eq!(global(&u, "c").align, 16);
        // `constexpr` at file scope has internal linkage.
        assert_eq!(global(&u, "N").linkage, Linkage::Local);
    }

    /// C23: `int f()` has no parameters, and the definitions of the old
    /// style and the implicit declarations are gone.
    #[test]
    fn prototypes_of_c23() {
        assert!(parse23("int f(); int g(void) { return f(1); }").unwrap_err().contains("arguments"));
        assert!(parse23("int f(a) int a; { return a; }").unwrap_err().contains("old style"));
        assert!(parse23("int g(void) { return h(); }").unwrap_err().contains("undeclared"));
        assert!(parse23("int f(int, int b) { return b; }").is_ok());
    }

    /// The attributes of the code of a function that RYVEX does not write
    /// are errors, but where they ask for nothing or on what is defined
    /// elsewhere.
    #[test]
    fn attributes_of_the_code_that_are_missing() {
        let of = |which: &str, rest: &str| {
            parse_src(&format!("__attribute__((zero_call_used_regs(\"{which}\"))) void f(void){rest}"))
        };
        assert!(of("used-gpr", " {}").unwrap_err().contains("is not supported"));
        assert!(of("used-gpr", "; void f(void) {}").unwrap_err().contains("is not supported"));
        assert!(of("used-gpr", ";").is_ok());
        assert!(of("skip", " {}").is_ok());
    }

    /// The instructions left at the start of a function: before it, and
    /// after its first address.
    #[test]
    fn instructions_left_at_the_start() {
        let of = |attribute: &str| {
            let u = parse_src(&format!("__attribute__(({attribute})) int f(void); int f(void) {{ return 1; }}"))?;
            Ok::<_, String>((u.functions[0].entry.before, u.functions[0].entry.after))
        };
        assert_eq!(of("patchable_function_entry(2)"), Ok((0, 2)));
        assert_eq!(of("__patchable_function_entry__(5, 1)"), Ok((1, 4)));
        assert_eq!(of("patchable_function_entry(0, 0)"), Ok((0, 0)));
        for wrong in ["patchable_function_entry", "patchable_function_entry(1, 2)", "patchable_function_entry(65536)"] {
            assert!(of(wrong).unwrap_err().contains("how many instructions"), "{wrong}");
        }
    }

    /// `auto`, `constexpr`, enumerations of a fixed type, labels before
    /// declarations, the attributes of C23, `_BitInt`.
    #[test]
    fn declarations_of_c23() {
        assert!(parse23("int f(void) { auto x; return 0; }").unwrap_err().contains("initializer"));
        assert!(parse23("int f(void) { auto *p = 0; return 0; }").unwrap_err().contains("name alone"));
        assert!(
            parse23("int g(int); int f(int v) { constexpr int k = g(v); return k; }")
                .unwrap_err()
                .contains("not a constant")
        );
        assert!(parse23("int f(void) { constexpr int k; return 0; }").unwrap_err().contains("initializer"));
        let u =
            parse23("enum e : unsigned char { A, B = 255 }; enum e x; enum : long long { C = 1LL << 40 } y;").unwrap();
        assert_eq!(global(&u, "x").ty, Type::int(IntKind::Char, false));
        assert_eq!(global(&u, "y").ty, Type::int(IntKind::LongLong, true));
        assert!(parse23("enum e : unsigned char { A = 256 };").unwrap_err().contains("does not fit"));
        assert!(parse23("void f(int n) { int a[n] = {}, b[n][2] = {}; }").is_ok());
        assert!(parse23("void f(int n) { int a[n] = { 1 }; }").unwrap_err().contains("only be initialized with {}"));
        // A bit-field of an enumeration, not its type.
        assert!(parse23("enum e { E }; struct s { enum e : 3; };").is_ok());
        assert!(
            parse23("int f(int v) { switch (v) { case 1: int x = 2; return x; } l: int y = 1; return y; e: }").is_ok()
        );
        assert!(
            parse23(
                "[[nodiscard, gnu::noinline]] int f(int x [[maybe_unused]], [[maybe_unused]] int y); \
                 struct [[deprecated]] s { [[maybe_unused]] int a; }; \
                 int f(int x, int y) { [[maybe_unused]] int z = 0; switch (x) { case 0: [[fallthrough]]; default: } \
                 [[clang::likely]] return y + z; }"
            )
            .is_ok()
        );
        let u = parse_src("unsigned _BitInt(7) a; _BitInt(40) b; struct t { _BitInt(9) f : 9; } c;").unwrap();
        assert_eq!(global(&u, "a").ty, Type::int(IntKind::BitInt(7), false));
        assert_eq!(u.types.size(&global(&u, "b").ty), 8);
        let u = parse_src("_BitInt(65) a; unsigned _BitInt(128) b; struct { char c; _BitInt(100) d; } s;").unwrap();
        assert_eq!(global(&u, "a").ty, Type::int(IntKind::BitInt(65), true));
        assert_eq!((u.types.size(&global(&u, "b").ty), u.types.align(&global(&u, "b").ty)), (16, 8));
        assert_eq!(u.types.size(&global(&u, "s").ty), 24);
        assert!(parse_src("_BitInt(129) z;").unwrap_err().contains("128 bits"));
        let on32 = parse_for(tokenize("_BitInt(65) z;", 0, Syntax::default()), Target::new(Arch::I686, Os::Linux));
        assert!(on32.unwrap_err()[0].message.contains("64 bits is not supported on this target"));
        assert!(parse_src("_BitInt(1) z;").unwrap_err().contains("at least 2"));
        assert!(parse_src("struct t { _BitInt(9) f : 10; };").unwrap_err().contains("width"));
    }

    #[test]
    fn inline_definitions() {
        let linkage = |u: &Unit, name: &str| u.functions.iter().find(|f| &*f.name == name).unwrap().linkage;
        let u = parse_src("inline int sq(int x) { return x * x; } int g(void) { return sq(2); }").unwrap();
        // The local copy of the calls; `sq` itself is of another unit.
        assert_eq!(linkage(&u, "sq.inline"), Linkage::Local);
        assert_eq!(linkage(&u, "g"), Linkage::Export);
        assert!(u.functions.iter().all(|f| &*f.name != "sq") && u.external_inlines.is_empty());
        // Unless a later declaration makes the definition the external one.
        let u = parse_src("inline int sq(int x) { return x * x; } int g(void) { return sq(2); } int sq(int);").unwrap();
        assert_eq!(linkage(&u, "sq"), Linkage::Export);
        assert_eq!(u.external_inlines.get("sq.inline").map(|s| &**s), Some("sq"));
        let u = parse_src("int sq(int); inline int sq(int x) { return x * x; }").unwrap();
        assert_eq!(linkage(&u, "sq"), Linkage::Export);
        let u = parse_src("extern inline int sq(int x) { return x * x; }").unwrap();
        assert_eq!(linkage(&u, "sq"), Linkage::Export);
    }

    /// A `weakref` alone leaves its target weak; a call of the target by its
    /// name, as a builtin or without a declaration, needs it.
    #[test]
    fn what_a_weakref_names_and_a_builtin_calls() {
        let weak = "static void maybe(void *) __attribute__((weakref(\"free\")));\n\
                    void f(void *p) { if (maybe) maybe(p); }\n";
        let is_weak = |u: Unit| u.types.weak.contains("free");
        assert!(is_weak(parse89(weak).unwrap()));
        for call in ["__builtin_free(p)", "free(p)"] {
            let src = format!("{weak}void g(void *p) {{ {call}; }}");
            assert!(!is_weak(parse89(&src).unwrap()), "{call}");
        }
        let declared = format!("{weak}void free(void *);\nvoid g(void *p) {{ __builtin_free(p); }}");
        assert!(!is_weak(parse89(&declared).unwrap()));
    }

    /// A unit of C89, with its implicit declarations and its `inline`.
    fn parse89(src: &str) -> std::result::Result<Unit, String> {
        let dialect = Dialect { implicit_functions: true, implicit_int: true, gnu_inline: true, ..Dialect::default() };
        parse_packed(
            tokenize(src, 0, Syntax::default()),
            Target::new(Arch::X86_64, Os::Linux),
            Pragmas::default(),
            dialect,
        )
        .map_err(|e| e[0].message.clone())
    }

    #[test]
    fn inline_definitions_of_gnu_c89() {
        let linkage = |u: &Unit, name: &str| u.functions.iter().find(|f| &*f.name == name).unwrap().linkage;
        let u = parse89("inline int a(int x) { return x; } extern inline int b(int x) { return x; }").unwrap();
        assert_eq!((linkage(&u, "a"), linkage(&u, "b.inline")), (Linkage::Export, Linkage::Local));
        assert!(!u.functions.iter().any(|f| &*f.name == "b"));
        // The attribute of a first declaration holds for the definition.
        let first = "__attribute__((gnu_inline)) extern inline int b(int);";
        let u = parse_src(&format!("{first} extern inline int b(int x) {{ return x; }}")).unwrap();
        assert_eq!(linkage(&u, "b.inline"), Linkage::Local);
    }

    #[test]
    fn old_style_definitions() {
        let def = |u: &Unit, name: &str| u.functions.iter().find(|f| &*f.name == name).unwrap().clone();
        let u =
            parse89("double h(x, c, n, v, g) char c; float x; int v[]; int g(); { return x + c + n + v[0] + g(); }")
                .unwrap();
        let h = def(&u, "h");
        // The types of the calls: those the arguments are promoted to.
        assert!(h.ty.prototyped && !h.ty.variadic);
        let names: Vec<String> = h.ty.params.iter().map(|t| u.types.name(t)).collect();
        assert_eq!(names, ["double", "int", "int", "int *", "int (*)()"]);
        // The types of the parameters in the body: those declared, in the
        // order of the identifier list; `n` is an int.
        let locals: Vec<String> = h.params.iter().map(|&l| u.types.name(&h.locals[l as usize].ty)).collect();
        assert_eq!(locals, ["float", "char", "int", "int *", "int (*)()"]);
        assert!(parse_src("int f(a) { return a; }").unwrap_err().contains("parameter 'a' was not declared"));
        assert!(parse_src("int f(a) int b; { return a; }").unwrap_err().contains("not a parameter"));
        assert!(parse_src("int f(a) int a; long a; { return a; }").unwrap_err().contains("redefinition"));
        // A list of identifiers declares nothing but in a definition.
        assert!(parse_src("int f(a, b);").is_err());
    }

    #[test]
    fn implicit_declarations() {
        // A call of an undeclared function declares `extern int f()`, as C89
        // does, and one of the C library with its type there.
        let u = parse89("int g(void) { return f(1, 2.5) + f(); }").unwrap();
        let f = &u.func_types["f"];
        assert!(!f.prototyped && f.ret == INT);
        let u = parse89("int g(void) { return strchr(\"x\", 'x') != 0; }").unwrap();
        assert_eq!(u.types.name(&u.func_types["strchr"].ret), "char *");
        assert!(parse_src("int g(void) { return h(); }").unwrap_err().contains("ISO C99 and later"));
        assert!(parse_src("int g(void) { return __builtin_nothing(1); }").unwrap_err().contains("undeclared function"));
        assert!(parse_src("int g(void) { return f + 1; }").unwrap_err().contains("undeclared identifier"));
        // A declaration without a type is an `int`, but where the name is
        // that of a type nothing declares.
        assert_eq!(global(&parse89("static x; f() { register i = 1; return i; }").unwrap(), "x").ty, INT);
        assert!(parse89("foo x;").unwrap_err().contains("unknown type name 'foo'"));
        assert!(parse89("const foo *x;").unwrap_err().contains("unknown type name 'foo'"));
        for refused in ["static x;", "f(void) { return 0; }", "int f(void) { register i = 1; return i; }"] {
            assert!(parse_src(refused).unwrap_err().contains("type specifier missing"), "{refused}");
        }
    }

    /// The numbers of the labels, one count for the unit, are constants; the
    /// scopes no jump may enter.
    #[test]
    fn labels_as_values() {
        let u = parse_src(
            "int f(int i) { static void *t[] = {&&b, &&a}; goto *t[i]; a: return 1; b: return 2; } \
             int g(int i) { static int d[] = {&&y - &&x, &&x - &&y}; x: goto *(&&x + d[i]); y: return i; }",
        )
        .unwrap();
        let numbers = |f: &FuncDef| {
            let mut v: Vec<_> = f.labels.iter().map(|(name, l)| (name.to_string(), l.number)).collect();
            v.sort();
            v
        };
        assert_eq!(numbers(&u.functions[0]), [("a".to_string(), Some(2)), ("b".to_string(), Some(1))]);
        assert_eq!(numbers(&u.functions[1]), [("x".to_string(), Some(4)), ("y".to_string(), Some(3))]);
        let values = |name: &str| -> Vec<_> {
            let init = global(&u, name).init.as_ref().unwrap();
            let value = |i: &InitItem| match &i.kind {
                InitKind::Scalar(e, None) => consteval::int(e, &u.types),
                _ => None,
            };
            init.items.iter().map(value).collect()
        };
        let tables: Vec<_> = u.globals.iter().map(|g| values(&g.name)).collect();
        assert_eq!(tables, [[Some(1), Some(2)], [Some(-1), Some(1)]]);
        // The label of a statement expression, which no other goto reaches.
        let u = parse_src("void f(void *p) { p = ({ __label__ h; h: &&h; }); goto *p; a: p = &&a; }").unwrap();
        let from = |name: &str| u.functions[0].labels[name].reached_from(&[]);
        assert!(from("a") && !from("h#1"));

        let error = |src: &str| parse_src(src).map(|_| ()).unwrap_err();
        assert_eq!(error("void *p = &&a;"), "the address of a label outside a function");
        assert_eq!(error("void f(void) { void *p = &&a; goto *p; }"), "use of undeclared label 'a'");
        assert_eq!(error("void f(void) { __label__ b; void *p = &&b; }"), "use of undeclared label 'b'");
        assert_eq!(
            error("void f(void *p) { a: goto *p; }"),
            "a computed goto in a function that takes the address of no label"
        );
        assert_eq!(
            error("void f(int i) { void *p = &&a; a: goto *i; }"),
            "a computed goto to a value of type 'int', not a pointer"
        );
        assert_eq!(error("void f(void) { goto a; ({ a: 1; }); }"), "a goto into a statement expression");
        assert_eq!(
            error("void f(int n) { goto a; int x[n]; a:; }"),
            "a goto into the scope of an array of variable length"
        );
        assert!(
            parse_src(
                "int f(int n) { a:; int x[n]; { int y[n]; if (n) goto b; goto a; } b: return ({ if (n) goto a; 1; }); }"
            )
            .is_ok()
        );
    }

    #[test]
    fn labels_of_a_block() {
        assert!(parse_src("void f(void) { { __label__ a; goto a; a:; } { __label__ a; a:; } }").is_ok());
        let error = |src: &str| parse_src(src).unwrap_err();
        assert_eq!(error("void f(void) { __label__ a; goto a; }"), "use of undeclared label 'a'");
        assert_eq!(error("void f(void) { { __label__ a; a:; } goto a; }"), "use of undeclared label 'a'");
        assert_eq!(error("void f(void) { __label__ a, a; a:; }"), "redefinition of label 'a'");
    }
}
