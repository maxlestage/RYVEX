//! DWARF 5 for a relocatable object of a C unit (`ryvex cc -g -c`): its
//! files, its types, its functions with their lines, parameters and
//! variables, and its variables with static storage, for the linker of the
//! system to put in the executable it makes.
//!
//! Nothing in the sections is an address yet: each address is a relocation
//! against the symbol of a function or of a variable, each offset into
//! another section of the debugging information a relocation against that
//! section (the linker puts the sections of every object one after the
//! other). [`data`] makes of the sections data objects of the module, in
//! sections of their name, which the writers of objects keep unloaded.
//!
//! The variables of a function are in memory over its whole body: in the
//! slots of its frame (at a register plus an offset) or at the address of
//! a symbol; or, in optimized code, in a register, a spill slot or a
//! constant over ranges of its code (a list of `.debug_loclists`). The
//! variables of the blocks of a function are in the lexical blocks of its
//! scopes ([`Scope`]), over the code of each (one range, or a list of
//! `.debug_rnglists`), so that a name hides the same name of a scope
//! around it, as in the source.
//!
//! A function inlined in another has an abstract entry
//! (`DW_TAG_subprogram` with `DW_AT_inline`) of its name, its type and its
//! variables ([`Abstract`]); each call inlined is an entry
//! (`DW_TAG_inlined_subroutine`) in the function it was inlined in, or in
//! the call it was inlined in, over its code, with the place of the call,
//! and the variables of the callee in it with their places there, each
//! naming its abstract entry (`DW_AT_abstract_origin`). Its code is on the
//! lines of the file of the callee ([`Function::files`]).

use crate::dwarf::{Format, sleb, uleb};
use std::collections::HashMap;

/// A type, by its index in [`Unit::types`].
pub type TypeId = usize;

/// A type of C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    /// An integer or a floating type: `DW_ATE_*` says which.
    Base { name: String, size: u64, encoding: u8 },
    /// A pointer of `size` bytes; to nothing known for `void *`.
    Pointer { size: u8, to: Option<TypeId> },
    /// A structure or a union; `declaration` for one never completed.
    Record { name: Option<String>, union: bool, size: u64, members: Vec<Member>, declaration: bool },
    /// An array, of a number of elements or of none known.
    Array { of: TypeId, count: Option<u64> },
    /// A function, what a pointer to a function points to: what it returns,
    /// the types of its parameters, whether it takes more (`...`).
    Function { ret: Option<TypeId>, params: Vec<TypeId>, variadic: bool },
    /// A type with a qualifier (`const`, `volatile`, `restrict`); of
    /// nothing known for `void`.
    Qualified { qualifier: Qualifier, of: Option<TypeId> },
    /// The name of a type (`typedef`), declared in a file (by its index in
    /// [`Unit::files`]) on a line; of nothing known for `void`.
    Typedef { name: String, of: Option<TypeId>, file: u32, line: u32 },
}

/// A qualifier of a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Qualifier {
    Const,
    Volatile,
    Restrict,
}

pub const DW_ATE_BOOLEAN: u8 = 0x02;
pub const DW_ATE_FLOAT: u8 = 0x04;
pub const DW_ATE_COMPLEX_FLOAT: u8 = 0x03;
pub const DW_ATE_LO_USER: u8 = 0x80;
pub const DW_ATE_SIGNED: u8 = 0x05;
pub const DW_ATE_SIGNED_CHAR: u8 = 0x06;
pub const DW_ATE_UNSIGNED: u8 = 0x07;
pub const DW_ATE_UNSIGNED_CHAR: u8 = 0x08;

/// A member of a structure or a union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: Option<String>,
    pub ty: TypeId,
    /// Its byte offset.
    pub offset: u64,
    /// For a bit-field: the offset of its first bit from the start of the
    /// record (`DW_AT_data_bit_offset`), and its width.
    pub bits: Option<(u64, u32)>,
}

/// Where a variable is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// A DWARF expression that holds over the whole function.
    Expr(Vec<u8>),
    /// At the address of a symbol.
    Symbol(String),
    /// Over ranges of the code of its function: (first offset, the offset
    /// after the last, the DWARF expression of its place there); nowhere
    /// else (`.debug_loclists`).
    List(Vec<(u64, u64, Vec<u8>)>),
    /// Not known: the debugger says it was optimized out.
    None,
}

/// A variable: of a function, or with static storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub ty: TypeId,
    /// The index of its file in [`Unit::files`], and its line.
    pub file: u32,
    pub line: u32,
    pub location: Location,
    /// Seen from other files (the variables with static storage).
    pub external: bool,
    /// For a variable of an inlined call ([`Inlined`]): the abstract entry
    /// of its function ([`Unit::abstracts`]) and its index in the variables
    /// of that entry (its parameters, then its other variables), which give
    /// its name, its type and its line; those of the variable itself are
    /// not written.
    pub origin: Option<(usize, usize)>,
}

/// A function of the unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    /// The symbol at the start of its code.
    pub symbol: String,
    pub external: bool,
    pub file: u32,
    pub line: u32,
    pub ret: Option<TypeId>,
    /// The bytes of its code.
    pub size: u64,
    /// (offset in its code, line of its file): from there on, the code is
    /// that of the line. Of several at one offset, the last counts.
    pub rows: Vec<(u64, u32)>,
    /// (offset in its code, column of the line of the row there), in the
    /// order of the code; that of the other rows is not known.
    pub columns: Vec<(u64, u32)>,
    /// The offset of its code where a breakpoint on the function goes, past
    /// the prologue (`DW_LNS_set_prologue_end` on the row there): debuggers
    /// read it rather than analyse the prologue, which they cannot for the
    /// frames of RYVEX on i686 and ARMv7. None: they analyse it.
    pub prologue_end: Option<u64>,
    pub params: Vec<Variable>,
    pub locals: Vec<Variable>,
    /// The scopes of its blocks that declare variables, outermost first.
    pub scopes: Vec<Scope>,
    /// The calls inlined in it.
    pub inlined: Vec<Inlined>,
    /// (offset in its code, index of a file in [`Unit::files`]): from there
    /// on, the rows are of lines of that file (the code of a function
    /// inlined from another file), until the next; before the first, of
    /// `file`. Empty for most functions.
    pub files: Vec<(u64, u32)>,
}

/// A function inlined somewhere in the unit, as its inlined calls name it:
/// its name, its type and its variables, without code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Abstract {
    pub name: String,
    pub external: bool,
    pub file: u32,
    pub line: u32,
    pub ret: Option<TypeId>,
    /// Their locations are not written.
    pub params: Vec<Variable>,
    /// Its other variables, each with the scope it is declared in (0: its
    /// body, else a number of [`Abstract::scopes`]).
    pub locals: Vec<(u32, Variable)>,
    /// The scopes of its blocks (lexical blocks without code), each a
    /// number and the scope it is in (0: the body), an outer one before
    /// those inside it. The scopes of its inlined calls name them
    /// ([`Scope::origin`]).
    pub scopes: Vec<(u32, u32)>,
}

/// A call inlined in a function (or in a call inlined in it): the code of
/// the body of the callee there, its variables there, the calls inlined in
/// it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inlined {
    /// The abstract entry of the callee ([`Unit::abstracts`]).
    pub origin: usize,
    /// (first offset, the offset after the last) in the code of the
    /// function, in order; one at least.
    pub ranges: Vec<(u64, u64)>,
    /// The place of the call: the index of its file in [`Unit::files`], its
    /// line and its column (0: not known).
    pub call_file: u32,
    pub call_line: u32,
    pub call_column: u32,
    /// Its variables, each with its [`Variable::origin`].
    pub params: Vec<Variable>,
    pub locals: Vec<Variable>,
    pub scopes: Vec<Scope>,
    pub inlined: Vec<Inlined>,
}

/// A scope of a function (a lexical block): the code it covers, its
/// variables and the scopes inside it, whose code is in its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// (first offset, the offset after the last) in the code of the
    /// function, in order; none: the scope is not written.
    pub ranges: Vec<(u64, u64)>,
    pub locals: Vec<Variable>,
    pub scopes: Vec<Scope>,
    /// In an inlined call: the abstract entry of its function and the
    /// number of the scope there ([`Abstract::scopes`]).
    pub origin: Option<(usize, u32)>,
    /// The calls inlined in it, whose code is in its own.
    pub inlined: Vec<Inlined>,
}

/// A unit of C.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    /// The files: the first is the source of the unit, the others the
    /// headers (relative to `dir`, or absolute).
    pub files: Vec<String>,
    /// The directory of the compilation.
    pub dir: String,
    pub producer: String,
    pub types: Vec<Type>,
    pub functions: Vec<Function>,
    pub globals: Vec<Variable>,
    /// The functions inlined in those of the unit.
    pub abstracts: Vec<Abstract>,
    /// The code of the unit: the symbol at the start of each piece, and its
    /// size. One piece when all is in one section; the functions that are in
    /// sections of their own are pieces of their own.
    pub code: Vec<(String, u64)>,
}

/// What a relocation points to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Symbol(String),
    /// The start of a section of the debugging information of the object.
    Section(&'static str),
}

/// A field of a section the linker fills: `size` bytes (4 or 8) at
/// `offset`, the address of the target plus the addend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reloc {
    pub offset: u64,
    pub size: u8,
    pub target: Target,
    pub addend: i64,
}

/// A section, with its relocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub name: &'static str,
    pub bytes: Vec<u8>,
    pub relocs: Vec<Reloc>,
}

// Tags.
const DW_TAG_ARRAY_TYPE: u64 = 0x01;
const DW_TAG_FORMAL_PARAMETER: u64 = 0x05;
const DW_TAG_MEMBER: u64 = 0x0d;
const DW_TAG_POINTER_TYPE: u64 = 0x0f;
const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_STRUCTURE_TYPE: u64 = 0x13;
const DW_TAG_SUBROUTINE_TYPE: u64 = 0x15;
const DW_TAG_UNION_TYPE: u64 = 0x17;
const DW_TAG_SUBRANGE_TYPE: u64 = 0x21;
const DW_TAG_BASE_TYPE: u64 = 0x24;
const DW_TAG_LEXICAL_BLOCK: u64 = 0x0b;
const DW_TAG_CONST_TYPE: u64 = 0x26;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_VARIABLE: u64 = 0x34;
const DW_TAG_VOLATILE_TYPE: u64 = 0x35;
const DW_TAG_RESTRICT_TYPE: u64 = 0x37;
const DW_TAG_TYPEDEF: u64 = 0x16;
const DW_TAG_INLINED_SUBROUTINE: u64 = 0x1d;
const DW_TAG_UNSPECIFIED_PARAMETERS: u64 = 0x18;
// Attributes.
const DW_AT_LOCATION: u64 = 0x02;
const DW_AT_NAME: u64 = 0x03;
const DW_AT_BYTE_SIZE: u64 = 0x0b;
const DW_AT_STMT_LIST: u64 = 0x10;
const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_HIGH_PC: u64 = 0x12;
const DW_AT_LANGUAGE: u64 = 0x13;
const DW_AT_COMP_DIR: u64 = 0x1b;
const DW_AT_PRODUCER: u64 = 0x25;
const DW_AT_PROTOTYPED: u64 = 0x27;
const DW_AT_COUNT: u64 = 0x37;
const DW_AT_DATA_MEMBER_LOCATION: u64 = 0x38;
const DW_AT_DECL_FILE: u64 = 0x3a;
const DW_AT_DECL_LINE: u64 = 0x3b;
const DW_AT_DECLARATION: u64 = 0x3c;
const DW_AT_ENCODING: u64 = 0x3e;
const DW_AT_EXTERNAL: u64 = 0x3f;
const DW_AT_FRAME_BASE: u64 = 0x40;
const DW_AT_TYPE: u64 = 0x49;
const DW_AT_RANGES: u64 = 0x55;
const DW_AT_DATA_BIT_OFFSET: u64 = 0x6b;
const DW_AT_BIT_SIZE: u64 = 0x0d;
const DW_AT_INLINE: u64 = 0x20;
const DW_AT_ABSTRACT_ORIGIN: u64 = 0x31;
const DW_AT_CALL_COLUMN: u64 = 0x57;
const DW_AT_CALL_FILE: u64 = 0x58;
const DW_AT_CALL_LINE: u64 = 0x59;
// Forms.
pub(crate) const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_DATA2: u64 = 0x05;
pub(crate) const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
pub(crate) const DW_FORM_STRP: u64 = 0x0e;
pub(crate) const DW_FORM_UDATA: u64 = 0x0f;
pub(crate) const DW_FORM_REF4: u64 = 0x13;
pub(crate) const DW_FORM_SEC_OFFSET: u64 = 0x17;
pub(crate) const DW_FORM_EXPRLOC: u64 = 0x18;
pub(crate) const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_UT_COMPILE: u8 = 0x01;
const DW_INL_INLINED: u8 = 0x01;
const DW_LANG_C11: u16 = 0x001d;
pub(crate) const DW_OP_ADDR: u8 = 0x03;
const DW_OP_CALL_FRAME_CFA: u8 = 0x9c;
pub(crate) const DW_LLE_END_OF_LIST: u8 = 0x00;
pub(crate) const DW_LLE_START_LENGTH: u8 = 0x08;
pub(crate) const DW_RLE_END_OF_LIST: u8 = 0x00;
pub(crate) const DW_RLE_START_LENGTH: u8 = 0x07;
// The line program.
const DW_LNCT_PATH: u64 = 0x1;
const DW_LNCT_DIRECTORY_INDEX: u64 = 0x2;
const DW_LNS_COPY: u8 = 1;
const DW_LNS_ADVANCE_PC: u8 = 2;
const DW_LNS_ADVANCE_LINE: u8 = 3;
const DW_LNS_SET_FILE: u8 = 4;
const DW_LNS_SET_COLUMN: u8 = 5;
const DW_LNS_SET_PROLOGUE_END: u8 = 10;
const DW_LNE_END_SEQUENCE: u8 = 1;
const DW_LNE_SET_ADDRESS: u8 = 2;
const LINE_BASE: i8 = -5;
const LINE_RANGE: u8 = 14;
const OPCODE_BASE: u8 = 13;
const STANDARD_LENGTHS: [u8; 12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];

// The abbreviations.
pub(crate) const AB_UNIT: u64 = 1;
const AB_FUNCTION: u64 = 2;
const AB_FUNCTION_VOID: u64 = 3;
const AB_PARAM: u64 = 4;
const AB_LOCAL: u64 = 5;
const AB_GLOBAL: u64 = 6;
const AB_BASE: u64 = 7;
const AB_POINTER: u64 = 8;
const AB_POINTER_VOID: u64 = 9;
const AB_RECORD: u64 = 10;
const AB_RECORD_ANONYMOUS: u64 = 11;
const AB_UNION: u64 = 12;
const AB_UNION_ANONYMOUS: u64 = 13;
const AB_MEMBER: u64 = 14;
const AB_MEMBER_ANONYMOUS: u64 = 15;
const AB_BIT_FIELD: u64 = 16;
const AB_ARRAY: u64 = 17;
const AB_SUBRANGE: u64 = 18;
const AB_SUBRANGE_UNKNOWN: u64 = 19;
const AB_FUNCTION_TYPE: u64 = 20;
const AB_FUNCTION_TYPE_VOID: u64 = 21;
const AB_RECORD_DECLARATION: u64 = 22;
const AB_UNION_DECLARATION: u64 = 23;
const AB_PARAM_NOWHERE: u64 = 24;
const AB_LOCAL_NOWHERE: u64 = 25;
const AB_PARAM_LIST: u64 = 26;
const AB_LOCAL_LIST: u64 = 27;
const AB_BLOCK: u64 = 28;
const AB_BLOCK_RANGES: u64 = 29;
const AB_CONST: u64 = 30;
const AB_CONST_VOID: u64 = 31;
const AB_VOLATILE: u64 = 32;
const AB_VOLATILE_VOID: u64 = 33;
const AB_RESTRICT: u64 = 34;
const AB_TYPEDEF: u64 = 35;
const AB_TYPEDEF_VOID: u64 = 36;
const AB_ABSTRACT: u64 = 37;
const AB_ABSTRACT_VOID: u64 = 38;
const AB_INLINED: u64 = 39;
const AB_INLINED_RANGES: u64 = 40;
const AB_PARAM_ORIGIN: u64 = 41;
const AB_PARAM_ORIGIN_NOWHERE: u64 = 42;
const AB_PARAM_ORIGIN_LIST: u64 = 43;
const AB_LOCAL_ORIGIN: u64 = 44;
const AB_LOCAL_ORIGIN_NOWHERE: u64 = 45;
const AB_LOCAL_ORIGIN_LIST: u64 = 46;
const AB_FUNCTION_TYPE_PARAMS: u64 = 47;
const AB_FUNCTION_TYPE_VOID_PARAMS: u64 = 48;
const AB_TYPE_PARAM: u64 = 49;
const AB_MORE_PARAMS: u64 = 50;
const AB_ABSTRACT_BLOCK: u64 = 51;
const AB_BLOCK_ORIGIN: u64 = 52;
const AB_BLOCK_RANGES_ORIGIN: u64 = 53;
pub(crate) const AB_UNIT_RANGES: u64 = 54;

/// An abbreviation: its code, its tag, whether it has children, and its
/// attributes with their forms.
pub(crate) type Abbreviation = (u64, u64, bool, Vec<(u64, u64)>);

/// The abbreviations of the unit.
pub(crate) fn abbreviations() -> Vec<Abbreviation> {
    let var = |tag, location: Option<u64>, external: bool| {
        let mut a = vec![
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_TYPE, DW_FORM_REF4),
        ];
        if external {
            a.push((DW_AT_EXTERNAL, DW_FORM_FLAG));
        }
        if let Some(form) = location {
            a.push((DW_AT_LOCATION, form));
        }
        (tag, a)
    };
    let function = |ret: bool| {
        let mut a = vec![
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_EXTERNAL, DW_FORM_FLAG),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT),
        ];
        if ret {
            a.push((DW_AT_TYPE, DW_FORM_REF4));
        }
        a.extend([(DW_AT_LOW_PC, DW_FORM_ADDR), (DW_AT_HIGH_PC, DW_FORM_DATA8), (DW_AT_FRAME_BASE, DW_FORM_EXPRLOC)]);
        a
    };
    // A function inlined: what its calls name.
    let abstract_function = |ret: bool| {
        let mut a = vec![
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_EXTERNAL, DW_FORM_FLAG),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT),
        ];
        if ret {
            a.push((DW_AT_TYPE, DW_FORM_REF4));
        }
        a.push((DW_AT_INLINE, DW_FORM_DATA1));
        a
    };
    // A call inlined: its function, its code, its place.
    let inlined = |code: &[(u64, u64)]| {
        let mut a = vec![(DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF4)];
        a.extend_from_slice(code);
        a.extend([
            (DW_AT_CALL_FILE, DW_FORM_UDATA),
            (DW_AT_CALL_LINE, DW_FORM_UDATA),
            (DW_AT_CALL_COLUMN, DW_FORM_UDATA),
        ]);
        a
    };
    // A variable of a call inlined: its abstract entry, and its place.
    let origin = |location: Option<u64>| {
        let mut a = vec![(DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF4)];
        if let Some(form) = location {
            a.push((DW_AT_LOCATION, form));
        }
        a
    };
    let record = |named: bool| {
        let mut a = vec![];
        if named {
            a.push((DW_AT_NAME, DW_FORM_STRP));
        }
        a.push((DW_AT_BYTE_SIZE, DW_FORM_UDATA));
        a
    };
    let expr = Some(DW_FORM_EXPRLOC);
    let (param, local, global) = (
        var(DW_TAG_FORMAL_PARAMETER, expr, false),
        var(DW_TAG_VARIABLE, expr, false),
        var(DW_TAG_VARIABLE, expr, true),
    );
    let (param_nowhere, local_nowhere) = (var(DW_TAG_FORMAL_PARAMETER, None, false), var(DW_TAG_VARIABLE, None, false));
    let list = Some(DW_FORM_SEC_OFFSET);
    let (param_list, local_list) = (var(DW_TAG_FORMAL_PARAMETER, list, false), var(DW_TAG_VARIABLE, list, false));
    vec![
        (
            AB_UNIT,
            DW_TAG_COMPILE_UNIT,
            true,
            vec![
                (DW_AT_PRODUCER, DW_FORM_STRP),
                (DW_AT_LANGUAGE, DW_FORM_DATA2),
                (DW_AT_NAME, DW_FORM_LINE_STRP),
                (DW_AT_COMP_DIR, DW_FORM_LINE_STRP),
                (DW_AT_LOW_PC, DW_FORM_ADDR),
                (DW_AT_HIGH_PC, DW_FORM_DATA8),
                (DW_AT_STMT_LIST, DW_FORM_SEC_OFFSET),
            ],
        ),
        (
            AB_UNIT_RANGES,
            DW_TAG_COMPILE_UNIT,
            true,
            vec![
                (DW_AT_PRODUCER, DW_FORM_STRP),
                (DW_AT_LANGUAGE, DW_FORM_DATA2),
                (DW_AT_NAME, DW_FORM_LINE_STRP),
                (DW_AT_COMP_DIR, DW_FORM_LINE_STRP),
                (DW_AT_LOW_PC, DW_FORM_ADDR),
                (DW_AT_RANGES, DW_FORM_SEC_OFFSET),
                (DW_AT_STMT_LIST, DW_FORM_SEC_OFFSET),
            ],
        ),
        (AB_FUNCTION, DW_TAG_SUBPROGRAM, true, function(true)),
        (AB_FUNCTION_VOID, DW_TAG_SUBPROGRAM, true, function(false)),
        (AB_PARAM, param.0, false, param.1),
        (AB_LOCAL, local.0, false, local.1),
        (AB_GLOBAL, global.0, false, global.1),
        (
            AB_BASE,
            DW_TAG_BASE_TYPE,
            false,
            vec![(DW_AT_NAME, DW_FORM_STRP), (DW_AT_ENCODING, DW_FORM_UDATA), (DW_AT_BYTE_SIZE, DW_FORM_UDATA)],
        ),
        (AB_POINTER, DW_TAG_POINTER_TYPE, false, vec![(DW_AT_BYTE_SIZE, DW_FORM_UDATA), (DW_AT_TYPE, DW_FORM_REF4)]),
        (AB_POINTER_VOID, DW_TAG_POINTER_TYPE, false, vec![(DW_AT_BYTE_SIZE, DW_FORM_UDATA)]),
        (AB_RECORD, DW_TAG_STRUCTURE_TYPE, true, record(true)),
        (AB_RECORD_ANONYMOUS, DW_TAG_STRUCTURE_TYPE, true, record(false)),
        (AB_UNION, DW_TAG_UNION_TYPE, true, record(true)),
        (AB_UNION_ANONYMOUS, DW_TAG_UNION_TYPE, true, record(false)),
        (
            AB_MEMBER,
            DW_TAG_MEMBER,
            false,
            vec![(DW_AT_NAME, DW_FORM_STRP), (DW_AT_TYPE, DW_FORM_REF4), (DW_AT_DATA_MEMBER_LOCATION, DW_FORM_UDATA)],
        ),
        (
            AB_MEMBER_ANONYMOUS,
            DW_TAG_MEMBER,
            false,
            vec![(DW_AT_TYPE, DW_FORM_REF4), (DW_AT_DATA_MEMBER_LOCATION, DW_FORM_UDATA)],
        ),
        (
            AB_BIT_FIELD,
            DW_TAG_MEMBER,
            false,
            vec![
                (DW_AT_NAME, DW_FORM_STRP),
                (DW_AT_TYPE, DW_FORM_REF4),
                (DW_AT_DATA_BIT_OFFSET, DW_FORM_UDATA),
                (DW_AT_BIT_SIZE, DW_FORM_UDATA),
            ],
        ),
        (AB_ARRAY, DW_TAG_ARRAY_TYPE, true, vec![(DW_AT_TYPE, DW_FORM_REF4)]),
        (AB_SUBRANGE, DW_TAG_SUBRANGE_TYPE, false, vec![(DW_AT_COUNT, DW_FORM_UDATA)]),
        (AB_SUBRANGE_UNKNOWN, DW_TAG_SUBRANGE_TYPE, false, vec![]),
        (
            AB_FUNCTION_TYPE,
            DW_TAG_SUBROUTINE_TYPE,
            false,
            vec![(DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT), (DW_AT_TYPE, DW_FORM_REF4)],
        ),
        (AB_FUNCTION_TYPE_VOID, DW_TAG_SUBROUTINE_TYPE, false, vec![(DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT)]),
        (
            AB_FUNCTION_TYPE_PARAMS,
            DW_TAG_SUBROUTINE_TYPE,
            true,
            vec![(DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT), (DW_AT_TYPE, DW_FORM_REF4)],
        ),
        (AB_FUNCTION_TYPE_VOID_PARAMS, DW_TAG_SUBROUTINE_TYPE, true, vec![(DW_AT_PROTOTYPED, DW_FORM_FLAG_PRESENT)]),
        (AB_TYPE_PARAM, DW_TAG_FORMAL_PARAMETER, false, vec![(DW_AT_TYPE, DW_FORM_REF4)]),
        (AB_MORE_PARAMS, DW_TAG_UNSPECIFIED_PARAMETERS, false, vec![]),
        (AB_ABSTRACT_BLOCK, DW_TAG_LEXICAL_BLOCK, true, vec![]),
        (
            AB_BLOCK_ORIGIN,
            DW_TAG_LEXICAL_BLOCK,
            true,
            vec![(DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF4), (DW_AT_LOW_PC, DW_FORM_ADDR), (DW_AT_HIGH_PC, DW_FORM_DATA8)],
        ),
        (
            AB_BLOCK_RANGES_ORIGIN,
            DW_TAG_LEXICAL_BLOCK,
            true,
            vec![(DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF4), (DW_AT_RANGES, DW_FORM_SEC_OFFSET)],
        ),
        (
            AB_RECORD_DECLARATION,
            DW_TAG_STRUCTURE_TYPE,
            false,
            vec![(DW_AT_NAME, DW_FORM_STRP), (DW_AT_DECLARATION, DW_FORM_FLAG_PRESENT)],
        ),
        (
            AB_UNION_DECLARATION,
            DW_TAG_UNION_TYPE,
            false,
            vec![(DW_AT_NAME, DW_FORM_STRP), (DW_AT_DECLARATION, DW_FORM_FLAG_PRESENT)],
        ),
        (AB_PARAM_NOWHERE, param_nowhere.0, false, param_nowhere.1),
        (AB_LOCAL_NOWHERE, local_nowhere.0, false, local_nowhere.1),
        (AB_PARAM_LIST, param_list.0, false, param_list.1),
        (AB_LOCAL_LIST, local_list.0, false, local_list.1),
        (AB_BLOCK, DW_TAG_LEXICAL_BLOCK, true, vec![(DW_AT_LOW_PC, DW_FORM_ADDR), (DW_AT_HIGH_PC, DW_FORM_DATA8)]),
        (AB_BLOCK_RANGES, DW_TAG_LEXICAL_BLOCK, true, vec![(DW_AT_RANGES, DW_FORM_SEC_OFFSET)]),
        (AB_CONST, DW_TAG_CONST_TYPE, false, vec![(DW_AT_TYPE, DW_FORM_REF4)]),
        (AB_CONST_VOID, DW_TAG_CONST_TYPE, false, vec![]),
        (AB_VOLATILE, DW_TAG_VOLATILE_TYPE, false, vec![(DW_AT_TYPE, DW_FORM_REF4)]),
        (AB_VOLATILE_VOID, DW_TAG_VOLATILE_TYPE, false, vec![]),
        (AB_RESTRICT, DW_TAG_RESTRICT_TYPE, false, vec![(DW_AT_TYPE, DW_FORM_REF4)]),
        (
            AB_TYPEDEF,
            DW_TAG_TYPEDEF,
            false,
            vec![
                (DW_AT_NAME, DW_FORM_STRP),
                (DW_AT_TYPE, DW_FORM_REF4),
                (DW_AT_DECL_FILE, DW_FORM_UDATA),
                (DW_AT_DECL_LINE, DW_FORM_UDATA),
            ],
        ),
        (
            AB_TYPEDEF_VOID,
            DW_TAG_TYPEDEF,
            false,
            vec![(DW_AT_NAME, DW_FORM_STRP), (DW_AT_DECL_FILE, DW_FORM_UDATA), (DW_AT_DECL_LINE, DW_FORM_UDATA)],
        ),
        (AB_ABSTRACT, DW_TAG_SUBPROGRAM, true, abstract_function(true)),
        (AB_ABSTRACT_VOID, DW_TAG_SUBPROGRAM, true, abstract_function(false)),
        (
            AB_INLINED,
            DW_TAG_INLINED_SUBROUTINE,
            true,
            inlined(&[(DW_AT_LOW_PC, DW_FORM_ADDR), (DW_AT_HIGH_PC, DW_FORM_DATA8)]),
        ),
        (AB_INLINED_RANGES, DW_TAG_INLINED_SUBROUTINE, true, inlined(&[(DW_AT_RANGES, DW_FORM_SEC_OFFSET)])),
        (AB_PARAM_ORIGIN, DW_TAG_FORMAL_PARAMETER, false, origin(Some(DW_FORM_EXPRLOC))),
        (AB_PARAM_ORIGIN_NOWHERE, DW_TAG_FORMAL_PARAMETER, false, origin(None)),
        (AB_PARAM_ORIGIN_LIST, DW_TAG_FORMAL_PARAMETER, false, origin(Some(DW_FORM_SEC_OFFSET))),
        (AB_LOCAL_ORIGIN, DW_TAG_VARIABLE, false, origin(Some(DW_FORM_EXPRLOC))),
        (AB_LOCAL_ORIGIN_NOWHERE, DW_TAG_VARIABLE, false, origin(None)),
        (AB_LOCAL_ORIGIN_LIST, DW_TAG_VARIABLE, false, origin(Some(DW_FORM_SEC_OFFSET))),
    ]
}

/// Bytes being written, with their relocations, in the byte order and the
/// size of addresses of the target.
pub(crate) struct Out {
    pub format: Format,
    pub bytes: Vec<u8>,
    pub relocs: Vec<Reloc>,
}

impl Out {
    pub fn new(format: Format) -> Out {
        Out { format, bytes: vec![], relocs: vec![] }
    }

    pub fn n(&mut self, x: u64, size: usize) {
        let b = x.to_le_bytes();
        if self.format.big_endian {
            self.bytes.extend(b[..size].iter().rev());
        } else {
            self.bytes.extend_from_slice(&b[..size]);
        }
    }

    pub fn u8(&mut self, x: u8) {
        self.bytes.push(x);
    }

    pub fn u16(&mut self, x: u16) {
        self.n(x as u64, 2);
    }

    pub fn u32(&mut self, x: u32) {
        self.n(x as u64, 4);
    }

    pub fn u64(&mut self, x: u64) {
        self.n(x, 8);
    }

    pub fn uleb(&mut self, x: u64) {
        uleb(&mut self.bytes, x);
    }

    pub fn sleb(&mut self, x: i64) {
        sleb(&mut self.bytes, x);
    }

    /// A field of `size` bytes the linker fills (zeros until then: the
    /// relocation holds the addend).
    pub fn reloc(&mut self, size: u8, target: Target, addend: i64) {
        self.relocs.push(Reloc { offset: self.bytes.len() as u64, size, target, addend });
        self.bytes.extend(std::iter::repeat_n(0, size as usize));
    }

    /// The address of a symbol plus an addend.
    pub fn addr(&mut self, symbol: &str, addend: i64) {
        self.reloc(self.format.address_size, Target::Symbol(symbol.into()), addend);
    }

    /// An offset in a section of the debugging information (32 bits).
    pub fn offset_in(&mut self, section: &'static str, offset: u32) {
        self.reloc(4, Target::Section(section), offset as i64);
    }

    /// Puts at `at` the 32-bit length of what follows the field.
    pub fn patch_length(&mut self, at: usize) {
        let len = (self.bytes.len() - at - 4) as u64;
        self.patch(at, len, 4);
    }

    pub fn patch(&mut self, at: usize, x: u64, size: usize) {
        let b = x.to_le_bytes();
        let field = &mut self.bytes[at..at + size];
        if self.format.big_endian {
            for (i, d) in b[..size].iter().rev().enumerate() {
                field[i] = *d;
            }
        } else {
            field.copy_from_slice(&b[..size]);
        }
    }

    pub fn section(self, name: &'static str) -> Section {
        Section { name, bytes: self.bytes, relocs: self.relocs }
    }
}

/// A section of strings: each once, ended by 0.
#[derive(Default)]
pub(crate) struct Strings {
    pub bytes: Vec<u8>,
    at: std::collections::HashMap<String, u32>,
}

impl Strings {
    pub fn add(&mut self, s: &str) -> u32 {
        if let Some(&i) = self.at.get(s) {
            return i;
        }
        let i = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.at.insert(s.to_string(), i);
        i
    }
}

/// The entries of the unit being written (`.debug_info`), with the lists
/// they name.
struct Entries {
    info: Out,
    /// The references to types to patch: (offset, type).
    refs: Vec<(usize, TypeId)>,
    strs: Strings,
    loclists: Out,
    rnglists: Out,
    /// The lists of places and of ranges written.
    lists: usize,
    ranges_lists: usize,
    /// The offset of the entry of each abstract function, of each of its
    /// variables, and of each of its scopes (by number).
    abstracts: Vec<(u32, Vec<u32>, HashMap<u32, u32>)>,
}

impl Entries {
    /// A reference to a type, patched when every type is written.
    fn reference(&mut self, ty: TypeId) {
        self.refs.push((self.info.bytes.len(), ty));
        self.info.u32(0);
    }

    /// A reference to an entry already written.
    fn entry(&mut self, at: u32) {
        self.info.u32(at);
    }

    /// What a variable is, where it is (`symbol`: of its function): with
    /// the abbreviation `code`.
    fn variable(&mut self, v: &Variable, code: u64, symbol: &str) {
        let format = self.info.format;
        self.info.uleb(code);
        match v.origin {
            Some((a, k)) => {
                let at = self.abstracts[a].1[k];
                self.entry(at);
            }
            None => {
                self.info.offset_in(".debug_str", self.strs.add(&v.name));
                self.info.uleb(v.file as u64 + 1);
                self.info.uleb(v.line as u64);
                self.reference(v.ty);
                if code == AB_GLOBAL {
                    self.info.u8(v.external as u8);
                }
            }
        }
        if matches!(code, AB_PARAM_NOWHERE | AB_LOCAL_NOWHERE | AB_PARAM_ORIGIN_NOWHERE | AB_LOCAL_ORIGIN_NOWHERE) {
            return;
        }
        match &v.location {
            Location::Expr(e) => {
                self.info.uleb(e.len() as u64);
                self.info.bytes.extend_from_slice(e);
            }
            Location::Symbol(s) => {
                self.info.uleb(1 + format.address_size as u64);
                self.info.u8(DW_OP_ADDR);
                self.info.addr(s, 0);
            }
            Location::List(ranges) => {
                self.info.offset_in(".debug_loclists", self.loclists.bytes.len() as u32);
                for (from, to, expr) in ranges {
                    self.loclists.u8(DW_LLE_START_LENGTH);
                    self.loclists.addr(symbol, *from as i64);
                    self.loclists.uleb(to - from);
                    self.loclists.uleb(expr.len() as u64);
                    self.loclists.bytes.extend_from_slice(expr);
                }
                self.loclists.u8(DW_LLE_END_OF_LIST);
                self.lists += 1;
            }
            Location::None => {}
        }
    }

    /// Parameters (`params`) or other variables of a function, of a scope
    /// or of an inlined call, each with the abbreviation of its place.
    fn variables(&mut self, vars: &[Variable], params: bool, symbol: &str) {
        for v in vars {
            let nowhere = match &v.location {
                Location::None => true,
                Location::List(ranges) => ranges.is_empty(),
                _ => false,
            };
            let list = matches!(v.location, Location::List(_));
            let code = match (params, v.origin.is_some(), nowhere, list) {
                (true, false, true, _) => AB_PARAM_NOWHERE,
                (true, false, false, true) => AB_PARAM_LIST,
                (true, false, false, false) => AB_PARAM,
                (false, false, true, _) => AB_LOCAL_NOWHERE,
                (false, false, false, true) => AB_LOCAL_LIST,
                (false, false, false, false) => AB_LOCAL,
                (true, true, true, _) => AB_PARAM_ORIGIN_NOWHERE,
                (true, true, false, true) => AB_PARAM_ORIGIN_LIST,
                (true, true, false, false) => AB_PARAM_ORIGIN,
                (false, true, true, _) => AB_LOCAL_ORIGIN_NOWHERE,
                (false, true, false, true) => AB_LOCAL_ORIGIN_LIST,
                (false, true, false, false) => AB_LOCAL_ORIGIN,
            };
            self.variable(v, code, symbol);
        }
    }

    /// The code of an entry: its start and its size for one range, else
    /// its list of `.debug_rnglists` (the abbreviation says which).
    fn ranges(&mut self, ranges: &[(u64, u64)], symbol: &str) {
        match ranges {
            [(from, to)] => {
                self.info.addr(symbol, *from as i64);
                self.info.u64(to - from);
            }
            _ => {
                self.info.offset_in(".debug_rnglists", self.rnglists.bytes.len() as u32);
                for &(from, to) in ranges {
                    self.rnglists.u8(DW_RLE_START_LENGTH);
                    self.rnglists.addr(symbol, from as i64);
                    self.rnglists.uleb(to - from);
                }
                self.rnglists.u8(DW_RLE_END_OF_LIST);
                self.ranges_lists += 1;
            }
        }
    }

    /// The scopes, depth first: each opened, its variables, the scopes
    /// inside it, then closed. A scope without code is not written.
    fn scopes(&mut self, scopes: &[Scope], symbol: &str) {
        for scope in scopes {
            if scope.ranges.is_empty() {
                continue;
            }
            let one = scope.ranges.len() == 1;
            match scope.origin.and_then(|(a, n)| self.abstracts[a].2.get(&n).copied()) {
                Some(at) => {
                    self.info.uleb(if one { AB_BLOCK_ORIGIN } else { AB_BLOCK_RANGES_ORIGIN });
                    self.entry(at);
                }
                None => self.info.uleb(if one { AB_BLOCK } else { AB_BLOCK_RANGES }),
            }
            self.ranges(&scope.ranges, symbol);
            self.variables(&scope.locals, false, symbol);
            self.scopes(&scope.scopes, symbol);
            for i in &scope.inlined {
                self.inlined(i, symbol);
            }
            self.info.u8(0);
        }
    }

    /// A call inlined, its variables, its scopes and the calls inlined in
    /// it. One without code is not written.
    fn inlined(&mut self, i: &Inlined, symbol: &str) {
        if i.ranges.is_empty() {
            return;
        }
        self.info.uleb(if i.ranges.len() == 1 { AB_INLINED } else { AB_INLINED_RANGES });
        let at = self.abstracts[i.origin].0;
        self.entry(at);
        self.ranges(&i.ranges, symbol);
        self.info.uleb(i.call_file as u64 + 1);
        self.info.uleb(i.call_line as u64);
        self.info.uleb(i.call_column as u64);
        self.variables(&i.params, true, symbol);
        self.variables(&i.locals, false, symbol);
        self.scopes(&i.scopes, symbol);
        for inner in &i.inlined {
            self.inlined(inner, symbol);
        }
        self.info.u8(0);
    }
}

/// The sections of a unit whose entry is written, but its children.
pub(crate) struct Start {
    pub abbrev: Vec<u8>,
    pub line: Section,
    pub info: Out,
    pub strs: Strings,
    pub line_strs: Strings,
    pub rnglists: Out,
}

/// The start of a section of lists (`.debug_loclists`, `.debug_rnglists`):
/// its header, whose length is to be patched.
pub(crate) fn lists(format: Format) -> Out {
    let mut out = Out::new(format);
    out.u32(0);
    out.u16(5);
    out.u8(format.address_size);
    out.u8(0); // segment selector size
    out.u32(0); // no table of offsets
    out
}

impl Unit {
    /// The sections: `.debug_abbrev`, `.debug_info`, `.debug_line`,
    /// `.debug_str` and `.debug_line_str`, and `.debug_loclists` when a
    /// variable has a list of places, for a target of `format`.
    pub fn write(&self, format: Format) -> Vec<Section> {
        let start = self.start(format, DW_LANG_C11, abbreviations());
        let Start { abbrev, line, mut info, mut strs, line_strs, rnglists } = start;

        // The types, each at its offset in the unit; the references to
        // those written after are patched at the end.
        let mut type_at = vec![0u32; self.types.len()];
        let mut refs: Vec<(usize, TypeId)> = vec![];
        let reference = |info: &mut Out, refs: &mut Vec<(usize, TypeId)>, ty: TypeId| {
            refs.push((info.bytes.len(), ty));
            info.u32(0);
        };
        for (i, t) in self.types.iter().enumerate() {
            type_at[i] = info.bytes.len() as u32;
            match t {
                Type::Base { name, size, encoding } => {
                    info.uleb(AB_BASE);
                    info.offset_in(".debug_str", strs.add(name));
                    info.uleb(*encoding as u64);
                    info.uleb(*size);
                }
                Type::Pointer { size, to } => {
                    info.uleb(if to.is_some() { AB_POINTER } else { AB_POINTER_VOID });
                    info.uleb(*size as u64);
                    if let Some(to) = to {
                        reference(&mut info, &mut refs, *to);
                    }
                }
                Type::Record { name, union, size, members, declaration } => {
                    if *declaration {
                        info.uleb(if *union { AB_UNION_DECLARATION } else { AB_RECORD_DECLARATION });
                        info.offset_in(".debug_str", strs.add(name.as_deref().unwrap_or("")));
                        continue;
                    }
                    let code = match (union, name.is_some()) {
                        (false, true) => AB_RECORD,
                        (false, false) => AB_RECORD_ANONYMOUS,
                        (true, true) => AB_UNION,
                        (true, false) => AB_UNION_ANONYMOUS,
                    };
                    info.uleb(code);
                    if let Some(name) = name {
                        info.offset_in(".debug_str", strs.add(name));
                    }
                    info.uleb(*size);
                    for m in members {
                        match (&m.name, m.bits) {
                            (Some(name), Some((bit, width))) => {
                                info.uleb(AB_BIT_FIELD);
                                info.offset_in(".debug_str", strs.add(name));
                                reference(&mut info, &mut refs, m.ty);
                                info.uleb(bit);
                                info.uleb(width as u64);
                            }
                            // An unnamed bit-field is padding.
                            (None, Some(_)) => {}
                            (Some(name), None) => {
                                info.uleb(AB_MEMBER);
                                info.offset_in(".debug_str", strs.add(name));
                                reference(&mut info, &mut refs, m.ty);
                                info.uleb(m.offset);
                            }
                            (None, None) => {
                                info.uleb(AB_MEMBER_ANONYMOUS);
                                reference(&mut info, &mut refs, m.ty);
                                info.uleb(m.offset);
                            }
                        }
                    }
                    info.u8(0);
                }
                Type::Array { of, count } => {
                    info.uleb(AB_ARRAY);
                    reference(&mut info, &mut refs, *of);
                    match count {
                        Some(n) => {
                            info.uleb(AB_SUBRANGE);
                            info.uleb(*n);
                        }
                        None => info.uleb(AB_SUBRANGE_UNKNOWN),
                    }
                    info.u8(0);
                }
                Type::Function { ret, params, variadic } => {
                    let children = !params.is_empty() || *variadic;
                    info.uleb(match (ret.is_some(), children) {
                        (true, false) => AB_FUNCTION_TYPE,
                        (false, false) => AB_FUNCTION_TYPE_VOID,
                        (true, true) => AB_FUNCTION_TYPE_PARAMS,
                        (false, true) => AB_FUNCTION_TYPE_VOID_PARAMS,
                    });
                    if let Some(ret) = ret {
                        reference(&mut info, &mut refs, *ret);
                    }
                    if children {
                        for &p in params {
                            info.uleb(AB_TYPE_PARAM);
                            reference(&mut info, &mut refs, p);
                        }
                        if *variadic {
                            info.uleb(AB_MORE_PARAMS);
                        }
                        info.u8(0);
                    }
                }
                Type::Qualified { qualifier, of } => {
                    let code = match (qualifier, of.is_some()) {
                        (Qualifier::Const, true) => AB_CONST,
                        (Qualifier::Const, false) => AB_CONST_VOID,
                        (Qualifier::Volatile, true) => AB_VOLATILE,
                        (Qualifier::Volatile, false) => AB_VOLATILE_VOID,
                        // `restrict` qualifies pointers only.
                        (Qualifier::Restrict, _) => AB_RESTRICT,
                    };
                    info.uleb(code);
                    if let Some(of) = of {
                        reference(&mut info, &mut refs, *of);
                    }
                }
                Type::Typedef { name, of, file, line } => {
                    info.uleb(if of.is_some() { AB_TYPEDEF } else { AB_TYPEDEF_VOID });
                    info.offset_in(".debug_str", strs.add(name));
                    if let Some(of) = of {
                        reference(&mut info, &mut refs, *of);
                    }
                    info.uleb(*file as u64 + 1);
                    info.uleb(*line as u64);
                }
            }
        }
        // The lists of places: a header, then each list, its ranges from
        // the address of its function.
        let loclists = lists(format);
        let ranges_lists = usize::from(self.code.len() > 1);
        let mut w = Entries { info, refs, strs, loclists, rnglists, lists: 0, ranges_lists, abstracts: vec![] };
        for g in &self.globals {
            if matches!(g.location, Location::Expr(_) | Location::Symbol(_)) {
                w.variable(g, AB_GLOBAL, "");
            }
        }
        // The functions inlined, before the entries that name them.
        for a in &self.abstracts {
            let at = w.info.bytes.len() as u32;
            w.info.uleb(if a.ret.is_some() { AB_ABSTRACT } else { AB_ABSTRACT_VOID });
            w.info.offset_in(".debug_str", w.strs.add(&a.name));
            w.info.u8(a.external as u8);
            w.info.uleb(a.file as u64 + 1);
            w.info.uleb(a.line as u64);
            if let Some(ret) = a.ret {
                w.reference(ret);
            }
            w.info.u8(DW_INL_INLINED);
            let mut vars = vec![0u32; a.params.len() + a.locals.len()];
            for (k, v) in a.params.iter().enumerate() {
                vars[k] = w.info.bytes.len() as u32;
                w.variable(v, AB_PARAM_NOWHERE, "");
            }
            // The variables of each scope, then the scopes inside it.
            let mut blocks = HashMap::new();
            let mut stack: Vec<Option<u32>> = vec![Some(0)];
            while let Some(item) = stack.pop() {
                let Some(scope) = item else {
                    w.info.u8(0);
                    continue;
                };
                if scope != 0 {
                    blocks.insert(scope, w.info.bytes.len() as u32);
                    w.info.uleb(AB_ABSTRACT_BLOCK);
                    stack.push(None);
                }
                for (k, (_, v)) in a.locals.iter().enumerate().filter(|(_, (s, _))| *s == scope) {
                    vars[a.params.len() + k] = w.info.bytes.len() as u32;
                    w.variable(v, AB_LOCAL_NOWHERE, "");
                }
                stack.extend(a.scopes.iter().rev().filter(|(_, p)| *p == scope).map(|(n, _)| Some(*n)));
            }
            w.info.u8(0);
            w.abstracts.push((at, vars, blocks));
        }
        for f in &self.functions {
            w.info.uleb(if f.ret.is_some() { AB_FUNCTION } else { AB_FUNCTION_VOID });
            w.info.offset_in(".debug_str", w.strs.add(&f.name));
            w.info.u8(f.external as u8);
            w.info.uleb(f.file as u64 + 1);
            w.info.uleb(f.line as u64);
            if let Some(ret) = f.ret {
                w.reference(ret);
            }
            w.info.addr(&f.symbol, 0);
            w.info.u64(f.size);
            w.info.uleb(1);
            w.info.u8(DW_OP_CALL_FRAME_CFA);
            w.variables(&f.params, true, &f.symbol);
            w.variables(&f.locals, false, &f.symbol);
            w.scopes(&f.scopes, &f.symbol);
            for i in &f.inlined {
                w.inlined(i, &f.symbol);
            }
            w.info.u8(0);
        }
        w.info.u8(0);
        let Entries { mut info, refs, strs, mut loclists, mut rnglists, lists, ranges_lists, .. } = w;
        for (at, ty) in refs {
            info.patch(at, type_at[ty] as u64, 4);
        }
        info.patch_length(0);

        let mut sections = vec![
            Section { name: ".debug_abbrev", bytes: abbrev, relocs: vec![] },
            info.section(".debug_info"),
            line,
            Section { name: ".debug_str", bytes: strs.bytes, relocs: vec![] },
            Section { name: ".debug_line_str", bytes: line_strs.bytes, relocs: vec![] },
        ];
        if lists > 0 {
            loclists.patch_length(0);
            sections.push(loclists.section(".debug_loclists"));
        }
        if ranges_lists > 0 {
            rnglists.patch_length(0);
            sections.push(rnglists.section(".debug_rnglists"));
        }
        sections
    }

    /// The start of the sections of the unit: the abbreviations given, the
    /// lines, the entry of the unit, whose children are to follow.
    pub(crate) fn start(&self, format: Format, language: u16, abbreviations: Vec<Abbreviation>) -> Start {
        let mut strs = Strings::default();
        let mut line_strs = Strings::default();
        let line = self.line_program(format, &mut line_strs);

        let mut abbrev = vec![];
        for (code, tag, children, attrs) in abbreviations {
            uleb(&mut abbrev, code);
            uleb(&mut abbrev, tag);
            abbrev.push(children as u8);
            for (a, f) in attrs {
                uleb(&mut abbrev, a);
                uleb(&mut abbrev, f);
            }
            abbrev.extend_from_slice(&[0, 0]);
        }
        abbrev.push(0);

        // The lists of ranges: of the unit whose code is in several pieces,
        // of the scopes and the inlined calls split in several.
        let mut rnglists = lists(format);
        let mut info = Out::new(format);
        info.u32(0);
        info.u16(5);
        info.u8(DW_UT_COMPILE);
        info.u8(format.address_size);
        info.offset_in(".debug_abbrev", 0);
        info.uleb(if self.code.len() > 1 { AB_UNIT_RANGES } else { AB_UNIT });
        info.offset_in(".debug_str", strs.add(&self.producer));
        info.u16(language);
        let name = self.files.first().map(String::as_str).unwrap_or("");
        info.offset_in(".debug_line_str", line_strs.add(name));
        info.offset_in(".debug_line_str", line_strs.add(&self.dir));
        match self.code.as_slice() {
            [(symbol, size)] => {
                info.addr(symbol, 0);
                info.u64(*size);
            }
            [] => {
                info.n(0, format.address_size as usize);
                info.u64(0);
            }
            pieces => {
                // Each range says its own address: 0 is that of the unit.
                info.n(0, format.address_size as usize);
                info.offset_in(".debug_rnglists", rnglists.bytes.len() as u32);
                for (symbol, size) in pieces {
                    rnglists.u8(DW_RLE_START_LENGTH);
                    rnglists.addr(symbol, 0);
                    rnglists.uleb(*size);
                }
                rnglists.u8(DW_RLE_END_OF_LIST);
            }
        }
        info.offset_in(".debug_line", 0);
        Start { abbrev, line, info, strs, line_strs, rnglists }
    }

    fn line_program(&self, format: Format, line_strs: &mut Strings) -> Section {
        let mut out = Out::new(format);
        out.u32(0);
        out.u16(5);
        out.u8(format.address_size);
        out.u8(0); // segment selector size
        let header_length_at = out.bytes.len();
        out.u32(0);
        out.u8(1); // minimum instruction length
        out.u8(1); // maximum operations per instruction
        out.u8(1); // default is_stmt
        out.u8(LINE_BASE as u8);
        out.u8(LINE_RANGE);
        out.u8(OPCODE_BASE);
        out.bytes.extend_from_slice(&STANDARD_LENGTHS);
        // Directories: one, that of the compilation.
        out.u8(1);
        out.uleb(DW_LNCT_PATH);
        out.uleb(DW_FORM_LINE_STRP);
        out.uleb(1);
        out.offset_in(".debug_line_str", line_strs.add(&self.dir));
        // Files: 0 and 1 the source, then the headers.
        out.u8(2);
        out.uleb(DW_LNCT_PATH);
        out.uleb(DW_FORM_LINE_STRP);
        out.uleb(DW_LNCT_DIRECTORY_INDEX);
        out.uleb(DW_FORM_UDATA);
        let first = self.files.first().cloned().unwrap_or_default();
        out.uleb(self.files.len() as u64 + 1);
        for f in std::iter::once(&first).chain(&self.files) {
            out.offset_in(".debug_line_str", line_strs.add(f));
            out.uleb(0);
        }
        let header_length = out.bytes.len() - header_length_at - 4;
        out.patch(header_length_at, header_length as u64, 4);

        for f in &self.functions {
            out.u8(0);
            out.uleb(1 + format.address_size as u64);
            out.u8(DW_LNE_SET_ADDRESS);
            out.addr(&f.symbol, 0);
            if f.file != 0 {
                out.u8(DW_LNS_SET_FILE);
                out.uleb(f.file as u64 + 1);
            }
            let (mut addr, mut line, mut column, mut file) = (0u64, 1i64, 0, f.file);
            for (at, l) in rows(f) {
                if at > addr {
                    out.u8(DW_LNS_ADVANCE_PC);
                    out.uleb(at - addr);
                    addr = at;
                }
                if file_at(f, at) != file {
                    file = file_at(f, at);
                    out.u8(DW_LNS_SET_FILE);
                    out.uleb(file as u64 + 1);
                }
                if l as i64 != line {
                    out.u8(DW_LNS_ADVANCE_LINE);
                    out.sleb(l as i64 - line);
                    line = l as i64;
                }
                if column_at(f, at) != column {
                    column = column_at(f, at);
                    out.u8(DW_LNS_SET_COLUMN);
                    out.uleb(column as u64);
                }
                if f.prologue_end == Some(at) {
                    out.u8(DW_LNS_SET_PROLOGUE_END);
                }
                out.u8(DW_LNS_COPY);
            }
            if f.size > addr {
                out.u8(DW_LNS_ADVANCE_PC);
                out.uleb(f.size - addr);
            }
            out.bytes.extend_from_slice(&[0, 1, DW_LNE_END_SEQUENCE]);
        }
        out.patch_length(0);
        out.section(".debug_line")
    }
}

/// The rows of a function in the order of the code, inside it, one per
/// offset (the last given wins), without repeating a line (but on the end
/// of the prologue, or at another column); a line of 0 is none and is left
/// out.
pub fn rows(f: &Function) -> Vec<(u64, u32)> {
    let mut rows: Vec<(u64, u32)> = f.rows.iter().copied().filter(|r| r.0 < f.size && r.1 > 0).collect();
    rows.sort_by_key(|r| r.0);
    let mut out: Vec<(u64, u32)> = vec![];
    for r in rows {
        match out.last_mut() {
            Some(last) if last.0 == r.0 => last.1 = r.1,
            _ => out.push(r),
        }
    }
    let same_column = |a: u64, b: u64| [0, column_at(f, a)].contains(&column_at(f, b));
    out.dedup_by(|b, a| {
        let same = a.1 == b.1 && file_at(f, a.0) == file_at(f, b.0) && same_column(a.0, b.0);
        same && f.prologue_end != Some(b.0)
    });
    out
}

/// The column of the row of a function at an offset of its code; 0 when it
/// is not known.
fn column_at(f: &Function, at: u64) -> u32 {
    f.columns.binary_search_by_key(&at, |c| c.0).map_or(0, |i| f.columns[i].1)
}

/// The file of the row of a function at an offset of its code
/// ([`Function::files`]).
fn file_at(f: &Function, at: u64) -> u32 {
    // In the order of the code.
    f.files[..f.files.partition_point(|x| x.0 <= at)].last().map_or(f.file, |x| x.1)
}

/// The call frame information of a function of the object: the rules of
/// its frame as call frame instructions, from its first byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The symbol at the start of its code.
    pub symbol: String,
    /// The bytes of its code.
    pub size: u64,
    pub instructions: Vec<u8>,
}

/// `.debug_frame` (version 4) of an object, for the targets whose objects
/// have no `.eh_frame` (RISC-V 32, and ARMv7 whose unwinding tables are
/// those of ARM): a common entry (CIE), then an entry (FDE) per function,
/// each padded with `DW_CFA_nop` to the size of an address. The offset of
/// the common entry in each entry is a relocation against the section, the
/// address of each function one against its symbol. None without functions.
pub fn debug_frame(format: Format, common: &crate::dwarf::FrameCommon, frames: &[Frame]) -> Option<Section> {
    if frames.is_empty() {
        return None;
    }
    let mut out = Out::new(format);
    let close = |out: &mut Out, start: usize| {
        while !(out.bytes.len() - start).is_multiple_of(format.address_size as usize) {
            out.u8(0);
        }
        out.patch_length(start);
    };
    out.u32(0);
    out.u32(0xffff_ffff); // the CIE id of .debug_frame
    out.u8(4); // the version
    out.u8(0); // no augmentation
    out.u8(format.address_size);
    out.u8(0); // segment selector size
    out.uleb(1);
    out.sleb(-(common.factor as i64));
    out.uleb(common.return_register as u64);
    out.bytes.extend_from_slice(&common.initial);
    close(&mut out, 0);
    for f in frames {
        let start = out.bytes.len();
        out.u32(0);
        out.offset_in(".debug_frame", 0);
        out.addr(&f.symbol, 0);
        out.n(f.size, format.address_size as usize);
        out.bytes.extend_from_slice(&f.instructions);
        close(&mut out, start);
    }
    Some(out.section(".debug_frame"))
}

/// The name of the data object that holds a section.
fn symbol_of(section: &str) -> String {
    format!(".L{}", section.trim_start_matches('.'))
}

/// The sections as data objects of a module, each in the section of its
/// name, with the relocations of their fields: what a writer of objects
/// puts in the object (unloaded, for the sections of `.debug_`).
pub fn data(sections: &[Section]) -> Vec<ryvex_ir::Data> {
    sections
        .iter()
        .map(|s| ryvex_ir::Data {
            name: symbol_of(s.name),
            linkage: ryvex_ir::Linkage::Local,
            writable: false,
            align: 1,
            bytes: s.bytes.clone(),
            zeros: 0,
            section: Some(s.name.to_string()),
            relocs: s
                .relocs
                .iter()
                .map(|r| ryvex_ir::Reloc {
                    offset: r.offset as u32,
                    symbol: match &r.target {
                        Target::Symbol(s) => s.clone(),
                        Target::Section(s) => symbol_of(s),
                    },
                    addend: r.addend,
                    form: if r.size == 8 { ryvex_ir::RelocForm::Abs64 } else { ryvex_ir::RelocForm::Abs32 },
                })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit() -> Unit {
        let int = Type::Base { name: "int".into(), size: 4, encoding: DW_ATE_SIGNED };
        let point = Type::Record {
            name: Some("point".into()),
            union: false,
            size: 8,
            members: vec![
                Member { name: Some("x".into()), ty: 0, offset: 0, bits: None },
                Member { name: Some("y".into()), ty: 0, offset: 4, bits: None },
            ],
            declaration: false,
        };
        let var = |name: &str, line, location| Variable {
            name: name.into(),
            ty: 0,
            file: 0,
            line,
            location,
            external: false,
            origin: None,
        };
        Unit {
            files: vec!["a.c".into(), "/usr/include/b.h".into()],
            dir: "/src".into(),
            producer: "test".into(),
            types: vec![int, Type::Pointer { size: 8, to: Some(2) }, point],
            functions: vec![Function {
                name: "f".into(),
                symbol: "f".into(),
                external: true,
                file: 0,
                line: 3,
                ret: Some(0),
                size: 32,
                rows: vec![(0, 3), (8, 4), (8, 5), (20, 5), (24, 0), (40, 9)],
                prologue_end: Some(8),
                params: vec![var("a", 3, Location::Expr(vec![0x76, 0x7c]))],
                locals: vec![var("s", 5, Location::Symbol("f.s.1".into())), var("gone", 4, Location::None)],
                scopes: vec![],
                ..Function::default()
            }],
            globals: vec![Variable { external: true, ..var("g", 1, Location::Symbol("g".into())) }],
            code: vec![("f".into(), 32)],
            abstracts: vec![],
        }
    }

    /// A unit whose functions are in several sections says the range of
    /// each.
    #[test]
    fn a_unit_in_several_sections() {
        let mut u = unit();
        u.code.push(("g".into(), 200));
        let sections = u.write(Format::LE64);
        let ranges = sections.last().unwrap();
        assert_eq!(ranges.name, ".debug_rnglists");
        // The header of 12 bytes, then a start of 8 bytes and a length each.
        let symbols: Vec<(u64, &Target)> = ranges.relocs.iter().map(|r| (r.offset, &r.target)).collect();
        assert_eq!(symbols, [(13, &Target::Symbol("f".into())), (23, &Target::Symbol("g".into()))]);
        assert_eq!((ranges.bytes[21], &ranges.bytes[31..]), (32, &[0xc8, 0x01, DW_RLE_END_OF_LIST][..]));
        let named = sections[1].relocs.iter().any(|r| r.target == Target::Section(".debug_rnglists"));
        assert!(named);
    }

    #[test]
    fn rows_are_in_order_once_each() {
        assert_eq!(rows(&unit().functions[0]), vec![(0, 3), (8, 5)]);
    }

    /// Every offset into another section and every address is a
    /// relocation; the line program reads back.
    #[test]
    fn relocations_of_an_object() {
        let sections = unit().write(Format::LE64);
        let names: Vec<&str> = sections.iter().map(|s| s.name).collect();
        assert_eq!(names, [".debug_abbrev", ".debug_info", ".debug_line", ".debug_str", ".debug_line_str"]);
        let info = &sections[1];
        let targets: Vec<&Target> = info.relocs.iter().map(|r| &r.target).collect();
        assert_eq!(targets[0], &Target::Section(".debug_abbrev"));
        assert!(targets.contains(&&Target::Section(".debug_line")));
        for sym in ["f", "g", "f.s.1"] {
            assert!(targets.contains(&&Target::Symbol(sym.into())), "{sym}");
        }
        for r in sections.iter().flat_map(|s| &s.relocs) {
            assert!(
                r.offset as usize + r.size as usize
                    <= sections.iter().find(|s| s.relocs.contains(r)).unwrap().bytes.len()
            );
        }
        let line = &sections[2];
        let lines = crate::dwarf::decode_lines(&line.bytes).unwrap();
        assert_eq!(lines, vec![(0, 3, false), (8, 5, false), (32, 5, true)]);
        assert_eq!(line.relocs.iter().filter(|r| r.target == Target::Symbol("f".into())).count(), 1);
        let data = data(&sections);
        assert_eq!(data[1].name, ".Ldebug_info");
        assert_eq!(data[1].section.as_deref(), Some(".debug_info"));
        assert!(data[1].relocs.iter().any(|r| r.symbol == ".Ldebug_str" && r.form == ryvex_ir::RelocForm::Abs32));
        assert!(data[1].relocs.iter().any(|r| r.symbol == "f" && r.form == ryvex_ir::RelocForm::Abs64));
    }

    /// The line program marks the end of the prologue.
    #[test]
    fn the_end_of_the_prologue() {
        let line = &unit().write(Format::LE64)[2];
        // DW_LNS_set_prologue_end, then DW_LNS_copy: the row of offset 8.
        assert!(line.bytes.windows(2).any(|w| w == [DW_LNS_SET_PROLOGUE_END, DW_LNS_COPY]));
        let mut u = unit();
        u.functions[0].prologue_end = None;
        assert!(!u.write(Format::LE64)[2].bytes.windows(2).any(|w| w == [DW_LNS_SET_PROLOGUE_END, DW_LNS_COPY]));
    }

    /// A variable in places over ranges of the code: a list of
    /// `.debug_loclists`, each range from the symbol of its function.
    #[test]
    fn lists_of_places() {
        let mut u = unit();
        u.functions[0].params[0].location = Location::List(vec![(4, 12, vec![0x50]), (20, 32, vec![0x70, 0x08])]);
        let sections = u.write(Format::BE64);
        assert_eq!(sections.last().unwrap().name, ".debug_loclists");
        assert!(sections[1].relocs.iter().any(|r| r.target == Target::Section(".debug_loclists")));
        let lists = sections.last().unwrap();
        // The header: its length, version 5 (big-endian), addresses of 8
        // bytes, no segments, no table of offsets.
        assert_eq!(&lists.bytes[4..12], &[0, 5, 8, 0, 0, 0, 0, 0]);
        assert_eq!(lists.bytes[0..4], ((lists.bytes.len() - 4) as u32).to_be_bytes());
        let relocs: Vec<(&Target, i64, u64)> = lists.relocs.iter().map(|r| (&r.target, r.addend, r.offset)).collect();
        let f = Target::Symbol("f".into());
        assert_eq!(relocs, [(&f, 4, 13), (&f, 20, 25)]);
        assert_eq!(&lists.bytes[21..24], &[8, 1, 0x50]);
        assert_eq!(lists.bytes.last(), Some(&DW_LLE_END_OF_LIST));
        // Nowhere: no list.
        u.functions[0].params[0].location = Location::List(vec![]);
        assert!(u.write(Format::BE64).iter().all(|s| s.name != ".debug_loclists"));
    }

    /// Lexical blocks: one range in the entry, several in a list of
    /// `.debug_rnglists`, a block without code not written; types with
    /// qualifiers, `const void` without a type.
    #[test]
    fn blocks_and_qualifiers() {
        let mut u = unit();
        let block = |ranges: Vec<(u64, u64)>, name: &str, scopes| Scope {
            ranges,
            locals: vec![Variable {
                name: name.into(),
                ty: 3,
                file: 0,
                line: 6,
                location: Location::None,
                external: false,
                origin: None,
            }],
            scopes,
            origin: None,
            inlined: vec![],
        };
        let inner = block(vec![(12, 16), (24, 28)], "y", vec![]);
        u.functions[0].scopes = vec![block(vec![(8, 30)], "x", vec![inner]), block(vec![], "z", vec![])];
        u.types.push(Type::Qualified { qualifier: Qualifier::Const, of: Some(0) });
        u.types.push(Type::Qualified { qualifier: Qualifier::Const, of: None });
        u.types.push(Type::Pointer { size: 8, to: Some(4) });
        u.types.push(Type::Qualified { qualifier: Qualifier::Restrict, of: Some(5) });
        u.types.push(Type::Qualified { qualifier: Qualifier::Volatile, of: Some(0) });
        let sections = u.write(Format::LE64);
        let names: Vec<&str> = sections.iter().map(|s| s.name).collect();
        assert_eq!(names.last(), Some(&".debug_rnglists"));
        assert!(sections[1].relocs.iter().any(|r| r.target == Target::Section(".debug_rnglists")));
        let lists = sections.last().unwrap();
        // The header, then the list: two ranges from the symbol of the
        // function, and its end.
        assert_eq!(&lists.bytes[4..12], &[5, 0, 8, 0, 0, 0, 0, 0]);
        assert_eq!(lists.bytes[12], DW_RLE_START_LENGTH);
        let relocs: Vec<(&Target, i64)> = lists.relocs.iter().map(|r| (&r.target, r.addend)).collect();
        let f = Target::Symbol("f".into());
        assert_eq!(relocs, [(&f, 12), (&f, 24)]);
        assert_eq!(lists.bytes.last(), Some(&DW_RLE_END_OF_LIST));
        // The names of the variables of the blocks written, not that of the
        // block without code.
        let strs = &sections[3].bytes;
        let has = |n: &str| strs.windows(n.len() + 1).any(|w| w[..n.len()] == *n.as_bytes() && w[n.len()] == 0);
        assert!(has("x") && has("y") && !has("z"));
        // The tags of the abbreviations.
        let abbrev = &sections[0].bytes;
        for tag in [DW_TAG_LEXICAL_BLOCK, DW_TAG_CONST_TYPE, DW_TAG_VOLATILE_TYPE, DW_TAG_RESTRICT_TYPE] {
            assert!(abbrev.windows(2).any(|w| w[0] as u64 == tag && w[1] <= 1), "{tag:#x}");
        }
        // Without blocks of several ranges: no list.
        u.functions[0].scopes[0].scopes.clear();
        assert!(u.write(Format::LE64).iter().all(|s| s.name != ".debug_rnglists"));
    }

    /// A name of a type, and a call inlined in a block: the function it
    /// calls written once (its name, its variables, its block), the call
    /// with its ranges and its place, its variables and its block naming
    /// those of the function.
    #[test]
    fn names_of_types_and_inlined_calls() {
        let mut u = unit();
        u.types.push(Type::Typedef { name: "count".into(), of: Some(0), file: 0, line: 1 });
        u.functions[0].params[0].ty = 3;
        let var = |name: &str, origin, location| Variable {
            name: name.into(),
            ty: 0,
            file: 0,
            line: 2,
            location,
            external: false,
            origin,
        };
        u.abstracts = vec![Abstract {
            name: "inner".into(),
            external: false,
            file: 0,
            line: 2,
            ret: Some(0),
            params: vec![var("v", None, Location::None)],
            locals: vec![(1, var("r", None, Location::None))],
            scopes: vec![(1, 0)],
        }];
        let call = Inlined {
            origin: 0,
            ranges: vec![(10, 14), (20, 24)],
            call_file: 0,
            call_line: 5,
            call_column: 3,
            params: vec![var("v", Some((0, 0)), Location::Expr(vec![0x50]))],
            locals: vec![],
            scopes: vec![Scope {
                ranges: vec![(10, 12)],
                locals: vec![var("r", Some((0, 1)), Location::None)],
                origin: Some((0, 1)),
                ..Scope::default()
            }],
            inlined: vec![],
        };
        u.functions[0].scopes = vec![Scope { ranges: vec![(8, 30)], inlined: vec![call], ..Scope::default() }];
        let sections = u.write(Format::LE64);
        let abbrev = &sections[0].bytes;
        for tag in [DW_TAG_TYPEDEF, DW_TAG_INLINED_SUBROUTINE, DW_TAG_LEXICAL_BLOCK] {
            assert!(abbrev.windows(2).any(|w| w[0] as u64 == tag && w[1] <= 1), "{tag:#x}");
        }
        for at in [DW_AT_INLINE, DW_AT_ABSTRACT_ORIGIN, DW_AT_CALL_LINE] {
            assert!(abbrev.windows(2).any(|w| w[0] as u64 == at), "{at:#x}");
        }
        // The names: once each, those of the function.
        let strs = &sections[3].bytes;
        let times = |n: &str| strs.split(|&b| b == 0).filter(|w| *w == n.as_bytes()).count();
        for name in ["count", "inner", "v", "r"] {
            assert_eq!(times(name), 1, "{name}");
        }
        // The ranges of the call, from the symbol of the function.
        let lists = sections.iter().find(|s| s.name == ".debug_rnglists").unwrap();
        let relocs: Vec<(&Target, i64)> = lists.relocs.iter().map(|r| (&r.target, r.addend)).collect();
        let f = Target::Symbol("f".into());
        assert_eq!(relocs, [(&f, 10), (&f, 20)]);
    }

    /// `.debug_frame` of an object: the common entry and the entries padded
    /// to the size of an address, the offset of the common entry relocated
    /// against the section, the address of each function against its symbol.
    #[test]
    fn frames_of_an_object() {
        let common = crate::dwarf::FrameCommon { factor: 4, return_register: 14, initial: vec![0x0c, 13, 0] };
        let frame = Frame { symbol: "f".into(), size: 32, instructions: vec![0x44, 0x0e, 8] };
        let s = debug_frame(Format::LE32, &common, &[frame]).unwrap();
        assert_eq!(s.name, ".debug_frame");
        // The common entry: 18 bytes, padded to 20.
        assert_eq!(&s.bytes[0..8], &[16, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(&s.bytes[8..12], &[4, 0, 4, 0]);
        let relocs: Vec<(u64, u8, &Target)> = s.relocs.iter().map(|r| (r.offset, r.size, &r.target)).collect();
        assert_eq!(relocs, [(24, 4, &Target::Section(".debug_frame")), (28, 4, &Target::Symbol("f".into()))]);
        assert_eq!(&s.bytes[32..36], &32u32.to_le_bytes());
        assert_eq!(s.bytes.len(), 40);
        assert!(debug_frame(Format::LE32, &common, &[]).is_none());
    }
}
