//! A module of LLVM IR as [`crate::parse`] reads it from text.
//!
//! Only what the translation needs is kept: metadata, debug records and most
//! attributes are dropped by the parser. Names are kept without their sigil:
//! `%x` is `"x"`, `%0` is `"0"`, `@main` is `"main"`.

use std::collections::HashMap;

/// How many types, or constants, may be one in the other: the import goes
/// down as deep.
pub(crate) const MAX_NESTING: u32 = 256;

/// A type of LLVM IR.
#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Void,
    /// An integer of this many bits; `i1` is a boolean.
    Int(u32),
    Half,
    BFloat,
    Float,
    Double,
    X86Fp80,
    Fp128,
    PpcFp128,
    /// A pointer (all pointers are opaque since LLVM 17).
    Ptr,
    Label,
    Metadata,
    Token,
    Array(u64, Box<Ty>),
    Vector(u64, Box<Ty>),
    /// The fields, and whether the structure is packed (`<{ ... }>`).
    Struct(Vec<Ty>, bool),
    /// A named structure, `%struct.S`, defined in [`Module::types`].
    Named(String),
    /// A function type: result, parameters, and whether it takes `...`.
    Func(Box<Ty>, Vec<Ty>, bool),
    /// The body of a structure declared `opaque`.
    Opaque,
}

/// A constant.
#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    /// An integer, as written; `true` is 1. Its width is that of its type.
    Int(i128),
    /// An integer that 128 bits do not hold: its words, the lowest first,
    /// the last one with its sign.
    Words(Vec<u64>),
    /// A float, as a double (floats are written as the double of their value).
    Float(f64),
    /// A float of another kind (`0xK...`, `0xL...`, `0xH...`), as written.
    OtherFloat(String),
    Null,
    Undef,
    Poison,
    Zero,
    /// `none`, the null token.
    None,
    /// The address of a global variable or function.
    Global(String),
    /// The elements of an array, a structure or a vector.
    Aggregate(Vec<(Ty, Const)>),
    /// `c"..."`: the bytes of an array of `i8`.
    Bytes(Vec<u8>),
    /// `splat (T v)`: every element of a vector.
    Splat(Box<(Ty, Const)>),
    Expr(Box<ConstExpr>),
    /// `blockaddress(@f, %bb)`.
    BlockAddress(String, String),
}

/// A constant expression.
#[derive(Clone, Debug, PartialEq)]
pub enum ConstExpr {
    Gep {
        source: Ty,
        base: (Ty, Const),
        indices: Vec<(Ty, Const)>,
    },
    /// `trunc`, `ptrtoint`, `inttoptr`, `bitcast`, `addrspacecast`...
    Cast {
        op: String,
        value: (Ty, Const),
        to: Ty,
    },
    /// `add`, `sub`, `mul`, `xor`, `shl`...
    Bin {
        op: String,
        a: (Ty, Const),
        b: (Ty, Const),
    },
    /// `icmp ne (ptr @f, ptr null)`: whether a symbol that may be absent is
    /// there.
    Icmp {
        cond: String,
        a: (Ty, Const),
        b: (Ty, Const),
    },
}

/// An operand: a local value or a constant.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    Local(String),
    Const(Const),
    /// A `metadata` operand (of `llvm.dbg.*` and a few intrinsics), skipped.
    Metadata,
    /// Inline assembly.
    Asm(Box<InlineAsm>),
}

/// `asm sideeffect inteldialect "text", "constraints"`.
#[derive(Clone, Debug, PartialEq)]
pub struct InlineAsm {
    pub text: String,
    pub constraints: String,
    /// `sideeffect`: it does something its outputs do not say.
    pub volatile: bool,
    pub intel: bool,
    /// An exception may leave it.
    pub unwind: bool,
    /// How many labels it may jump to ([`Term::CallBr`]).
    pub labels: usize,
}

/// An operand with its type.
#[derive(Clone, Debug, PartialEq)]
pub struct Typed {
    pub ty: Ty,
    pub value: Operand,
}

/// The attributes of a parameter, an argument or a result that change how
/// values are passed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParamAttrs {
    /// `byval(T)`: the pointed-to value is copied into the stack arguments.
    pub byval: Option<Ty>,
    /// `sret(T)`: the pointer to the result.
    pub sret: Option<Ty>,
    /// `elementtype(T)`: what is at the address, for an operand in memory of
    /// inline assembly.
    pub elementtype: Option<Ty>,
    pub signext: bool,
    pub zeroext: bool,
    pub inreg: bool,
    /// `swiftself`: the context of a function of the Swift convention.
    pub swiftself: bool,
    /// `swifterror`: the pointer to the error a function of the Swift
    /// convention reads and writes; the convention keeps its value in a
    /// register.
    pub swifterror: bool,
    /// Among the attributes of a result: the calling convention `swiftcc`.
    pub swiftcc: bool,
    /// `noalias`: the callee reaches the memory at the address by no other
    /// one.
    pub noalias: bool,
    pub nonnull: bool,
    /// `align N` of a pointer: what the callee is told of its address (0:
    /// nothing; `llvm.memcpy` reads that as 1).
    pub align: u64,
    /// `inalloca`, `preallocated`, `swiftasync`... which nothing here handles.
    pub unsupported: Option<String>,
}

/// An argument of a call.
#[derive(Clone, Debug, PartialEq)]
pub struct Arg {
    pub ty: Ty,
    pub attrs: ParamAttrs,
    pub value: Operand,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InstKind {
    /// `add`, `sub`, `mul`, `udiv`, `sdiv`, `urem`, `srem`, `shl`, `lshr`,
    /// `ashr`, `and`, `or`, `xor`, `fadd`, `fsub`, `fmul`, `fdiv`, `frem`.
    Bin {
        op: String,
        ty: Ty,
        a: Operand,
        b: Operand,
        /// The flag `contract` (or `fast`): an `fmul` and the `fadd` or
        /// `fsub` that reads it may be fused ([`crate::contract`]).
        contract: bool,
        /// The flags `nsw` and `nuw` of an `add`, a `sub`, a `mul` or a
        /// `shl`: the result does not wrap, signed or unsigned.
        nsw: bool,
        nuw: bool,
    },
    FNeg {
        ty: Ty,
        a: Operand,
    },
    Icmp {
        cond: String,
        ty: Ty,
        a: Operand,
        b: Operand,
    },
    Fcmp {
        cond: String,
        ty: Ty,
        a: Operand,
        b: Operand,
    },
    /// `trunc`, `zext`, `sext`, `fptrunc`, `fpext`, `fptoui`, `fptosi`,
    /// `uitofp`, `sitofp`, `ptrtoint`, `inttoptr`, `bitcast`, `addrspacecast`.
    Cast {
        op: String,
        value: Typed,
        to: Ty,
        /// `trunc nuw` (`Some(false)`) or `trunc nsw` (`Some(true)`): the
        /// number loses nothing, without or with a sign.
        small: Option<bool>,
    },
    Select {
        cond: Typed,
        a: Typed,
        b: Typed,
    },
    Alloca {
        ty: Ty,
        count: Option<Typed>,
        align: u64,
    },
    /// `align`: what the instruction says of its address, 0 for nothing.
    Load {
        ty: Ty,
        ptr: Typed,
        atomic: bool,
        volatile: bool,
        align: u64,
    },
    Store {
        value: Typed,
        ptr: Typed,
        atomic: bool,
        /// Atomic, of an order that is not the whole program's (`release`,
        /// `monotonic`...).
        weak: bool,
        volatile: bool,
        align: u64,
    },
    /// `nusw` is also what `inbounds` promises; both promise that the
    /// arithmetic of the indices does not wrap ([`ryvex_ir::Wrap`]).
    Gep {
        source: Ty,
        base: Typed,
        indices: Vec<Typed>,
        nusw: bool,
        nuw: bool,
    },
    Phi {
        ty: Ty,
        incoming: Vec<(Operand, String)>,
    },
    /// A call: the type of its result, the parameters of the function type
    /// when written (`i32 (ptr, ...) @printf`), the callee and the arguments.
    Call {
        ret: Ty,
        ret_attrs: ParamAttrs,
        sig: Option<(Vec<Ty>, bool)>,
        callee: Operand,
        args: Vec<Arg>,
    },
    ExtractValue {
        agg: Typed,
        indices: Vec<u32>,
    },
    InsertValue {
        agg: Typed,
        value: Typed,
        indices: Vec<u32>,
    },
    ExtractElement {
        vector: Typed,
        index: Typed,
    },
    InsertElement {
        vector: Typed,
        value: Typed,
        index: Typed,
    },
    ShuffleVector {
        a: Typed,
        b: Typed,
        mask: Typed,
    },
    Freeze(Typed),
    AtomicRmw {
        op: String,
        ptr: Typed,
        value: Typed,
        align: u64,
    },
    CmpXchg {
        ptr: Typed,
        cmp: Typed,
        new: Typed,
        align: u64,
    },
    /// `weak`: of an order that is not the whole program's; `alone`: for
    /// this thread only (`syncscope("singlethread")`).
    Fence {
        weak: bool,
        alone: bool,
    },
    VaArg {
        list: Typed,
        ty: Ty,
    },
    /// `landingpad`: where an exception thrown through an `invoke` arrives.
    LandingPad {
        cleanup: bool,
        clauses: Vec<LandingClause>,
    },
    /// `catchpad within %switch [args]`: the start of a catch of the
    /// Microsoft convention. Its result names it ([`crate::funclets`]).
    CatchPad {
        within: String,
        args: Vec<Typed>,
    },
    /// `cleanuppad within %pad []`, or `within none`.
    CleanupPad {
        within: Option<String>,
    },
    /// An instruction the translation does not handle, by name.
    Unsupported(String),
}

/// A clause of a `landingpad`, with the type information it names.
#[derive(Clone, Debug, PartialEq)]
pub enum LandingClause {
    /// `catch ptr @type`, or `catch ptr null` for every exception.
    Catch(Const),
    /// `filter [n x ptr] [...]`: the types an exception specification lets through.
    Filter(Vec<Const>),
    /// The state of the calls that come here, in a function whose funclets
    /// are functions of their own ([`crate::funclets`]).
    State(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Inst {
    /// The value it defines, if it is named.
    pub name: Option<String>,
    pub kind: InstKind,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    Ret(Option<Typed>),
    Br(String),
    CondBr(Typed, String, String),
    Switch {
        value: Typed,
        default: String,
        cases: Vec<(Const, String)>,
    },
    Unreachable,
    /// `invoke ... to label %normal unwind label %landing`: the call is the
    /// last instruction of the block.
    Invoke(String, String),
    /// `callbr ... to label %next [label %a, label %b]`: the inline assembly
    /// that is the last instruction of the block goes on at the first block
    /// or jumps to one of the others.
    CallBr(String, Vec<String>),
    Resume(Typed),
    /// `indirectbr ptr %p, [label %a, ...]` (see the module `labels`).
    IndirectBr(Typed, Vec<String>),
    /// `%name = catchswitch within %pad [label %a, ...] unwind label %b`
    /// (`within none`; `unwind to caller`).
    CatchSwitch {
        name: String,
        within: Option<String>,
        handlers: Vec<String>,
        unwind: Option<String>,
    },
    /// `catchret from %pad to label %next`.
    CatchRet {
        from: String,
        to: String,
    },
    /// `cleanupret from %pad unwind label %next` (`unwind to caller`).
    CleanupRet {
        from: String,
        unwind: Option<String>,
    },
    /// A terminator the translation does not handle (`catchswitch`, `callbr`...).
    Unsupported(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct BasicBlock {
    pub name: String,
    pub insts: Vec<Inst>,
    pub term: Term,
    /// The line of the terminator.
    pub line: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage {
    External,
    Internal,
    Private,
    LinkOnce,
    LinkOnceOdr,
    Weak,
    WeakOdr,
    Common,
    Appending,
    ExternWeak,
    AvailableExternally,
}

impl Linkage {
    pub fn from_name(s: &str) -> Option<Linkage> {
        Some(match s {
            "external" => Linkage::External,
            "internal" => Linkage::Internal,
            "private" => Linkage::Private,
            "linkonce" => Linkage::LinkOnce,
            "linkonce_odr" => Linkage::LinkOnceOdr,
            "weak" => Linkage::Weak,
            "weak_odr" => Linkage::WeakOdr,
            "common" => Linkage::Common,
            "appending" => Linkage::Appending,
            "extern_weak" => Linkage::ExternWeak,
            "available_externally" => Linkage::AvailableExternally,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Param {
    pub ty: Ty,
    pub attrs: ParamAttrs,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Function {
    pub name: String,
    pub linkage: Linkage,
    pub ret: Ty,
    pub ret_attrs: ParamAttrs,
    pub params: Vec<Param>,
    pub varargs: bool,
    /// `personality ptr @routine`.
    pub personality: Option<Const>,
    /// Empty for a declaration.
    pub blocks: Vec<BasicBlock>,
    pub line: u32,
    /// The groups of attributes of the function (`#0`), by their number.
    pub attr_groups: Vec<String>,
    /// The attributes of the function of the form `"key"="value"` written
    /// after its parameters (`"key"` alone: an empty value).
    pub string_attrs: Vec<(String, String)>,
    /// `section "name"`, of a definition.
    pub section: Option<String>,
    /// `align N`, of a definition: 0 without it.
    pub code_align: u32,
    /// `hidden`: no other program or shared library sees the symbol.
    pub hidden: bool,
    /// `protected`: others see the symbol, and none takes its place in the
    /// shared library that defines it.
    pub protected: bool,
    /// `dso_local`: the symbol is that of the program or shared library the
    /// module is a part of.
    pub dso_local: bool,
    /// The words written after the parameters of a definition (`noinline`,
    /// `sspstrong`...; and the other words there).
    pub attr_words: Vec<String>,
    /// The states of the function and its funclets, once these are
    /// functions of the module ([`crate::funclets`]), or whose funclet the
    /// function is.
    pub funclets: Option<Box<ryvex_ir::Funclets>>,
    pub funclet: Option<Box<ryvex_ir::Funclet>>,
}

impl Function {
    pub fn is_declaration(&self) -> bool {
        self.blocks.is_empty()
    }

    /// The value of an attribute `"key"="value"` of the function, written
    /// with it or in one of its groups (`attributes #0 = {...}`); empty for
    /// one written `"key"` alone (`"stackrealign"`).
    pub fn string_attr<'a>(&'a self, module: &'a Module, key: &str) -> Option<&'a str> {
        let mut groups = self.attr_groups.iter().filter_map(|g| module.attributes.get(g)).flatten();
        self.string_attrs.iter().chain(&mut groups).find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Whether the function has an attribute of one word (`ssp`,
    /// `noinline`...), written with it or in one of its groups.
    pub fn has_attr(&self, module: &Module, word: &str) -> bool {
        let mut groups = self.attr_groups.iter().filter_map(|g| module.attribute_words.get(g)).flatten();
        self.attr_words.iter().chain(&mut groups).any(|w| w == word)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Global {
    pub name: String,
    pub linkage: Linkage,
    /// `constant` rather than `global`: the memory is never written.
    pub constant: bool,
    pub ty: Ty,
    /// `None` for an external variable.
    pub init: Option<Const>,
    pub align: Option<u64>,
    /// `section "name"`.
    pub section: Option<String>,
    pub thread_local: bool,
    /// See [`Function::hidden`].
    pub hidden: bool,
    /// See [`Function::protected`].
    pub protected: bool,
    /// See [`Function::dso_local`].
    pub dso_local: bool,
    /// `dllimport`: a variable of another library of a Windows program.
    pub dllimport: bool,
    /// `comdat` or `comdat($name)`: the name of its comdat.
    pub comdat: Option<String>,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Alias {
    pub name: String,
    pub linkage: Linkage,
    pub ty: Ty,
    pub aliasee: (Ty, Const),
    /// See [`Function::hidden`].
    pub hidden: bool,
    /// See [`Function::protected`].
    pub protected: bool,
    /// See [`Function::dso_local`].
    pub dso_local: bool,
    pub line: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Module {
    pub datalayout: Option<String>,
    pub triple: Option<String>,
    /// The named structures, `%name = type {...}`.
    pub types: HashMap<String, Ty>,
    pub globals: Vec<Global>,
    pub functions: Vec<Function>,
    pub aliases: Vec<Alias>,
    /// The `module asm` lines, but those that only say something of symbols,
    /// which the other fields then hold ([`crate::Imported::assembly`]).
    pub module_asm: Vec<String>,
    /// The symbols the module asks for by a `.globl` of its assembly and
    /// does not define, whether it uses them or not.
    pub asked: Vec<String>,
    /// The attributes `"key"="value"` of each group (`attributes #0 =
    /// {...}`), by its number.
    pub attributes: HashMap<String, Vec<(String, String)>>,
    /// The words of each group (`noinline`, `ssp`...; and the other words
    /// there), by its number.
    pub attribute_words: HashMap<String, Vec<String>>,
    /// The flags of the module (`!llvm.module.flags`) whose value is a
    /// string or an integer, by their names: `("PIC Level", "2")`,
    /// `("stack-protector-guard", "global")`.
    pub flags: Vec<(String, String)>,
    /// The comdats, with how the linker chooses one of each: `any`,
    /// `largest`, `exactmatch`, `samesize` or `nodeduplicate`.
    pub comdats: std::collections::HashMap<String, String>,
    /// An address space other than 0 that the module names (`ptr
    /// addrspace(10)`, a reference to an object of the host on WebAssembly).
    pub address_space: Option<String>,
    /// The debugging information, where it was asked for
    /// ([`crate::parse_debug`]) and the module has some.
    pub debug: Option<std::sync::Arc<crate::metadata::Metadata>>,
}

impl Module {
    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// The value of a flag of the module ([`Module::flags`]).
    pub fn flag(&self, name: &str) -> Option<&str> {
        self.flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn global(&self, name: &str) -> Option<&Global> {
        self.globals.iter().find(|g| g.name == name)
    }
}
