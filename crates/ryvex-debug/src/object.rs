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
//! a symbol. Every variable of a function is a child of the function: the
//! scopes of its blocks are not written.

use crate::dwarf::{Format, sleb, uleb};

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
    /// A function, what a pointer to a function points to (its parameters
    /// are not written).
    Function { ret: Option<TypeId> },
}

pub const DW_ATE_BOOLEAN: u8 = 0x02;
pub const DW_ATE_FLOAT: u8 = 0x04;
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
}

/// A function of the unit.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub params: Vec<Variable>,
    pub locals: Vec<Variable>,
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
    /// The symbol at the start of the code of the unit, and its size: the
    /// range of the unit.
    pub code: Option<(String, u64)>,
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
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_VARIABLE: u64 = 0x34;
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
const DW_AT_DATA_BIT_OFFSET: u64 = 0x6b;
const DW_AT_BIT_SIZE: u64 = 0x0d;
// Forms.
const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;
const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_UT_COMPILE: u8 = 0x01;
const DW_LANG_C11: u16 = 0x001d;
const DW_OP_ADDR: u8 = 0x03;
const DW_OP_CALL_FRAME_CFA: u8 = 0x9c;
// The line program.
const DW_LNCT_PATH: u64 = 0x1;
const DW_LNCT_DIRECTORY_INDEX: u64 = 0x2;
const DW_LNS_COPY: u8 = 1;
const DW_LNS_ADVANCE_PC: u8 = 2;
const DW_LNS_ADVANCE_LINE: u8 = 3;
const DW_LNS_SET_FILE: u8 = 4;
const DW_LNE_END_SEQUENCE: u8 = 1;
const DW_LNE_SET_ADDRESS: u8 = 2;
const LINE_BASE: i8 = -5;
const LINE_RANGE: u8 = 14;
const OPCODE_BASE: u8 = 13;
const STANDARD_LENGTHS: [u8; 12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];

// The abbreviations.
const AB_UNIT: u64 = 1;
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

/// An abbreviation: its code, its tag, whether it has children, and its
/// attributes with their forms.
type Abbreviation = (u64, u64, bool, Vec<(u64, u64)>);

/// The abbreviations of the unit.
fn abbreviations() -> Vec<Abbreviation> {
    let var = |tag, location: bool, external: bool| {
        let mut a = vec![
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_DECL_FILE, DW_FORM_UDATA),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_TYPE, DW_FORM_REF4),
        ];
        if external {
            a.push((DW_AT_EXTERNAL, DW_FORM_FLAG));
        }
        if location {
            a.push((DW_AT_LOCATION, DW_FORM_EXPRLOC));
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
    let record = |named: bool| {
        let mut a = vec![];
        if named {
            a.push((DW_AT_NAME, DW_FORM_STRP));
        }
        a.push((DW_AT_BYTE_SIZE, DW_FORM_UDATA));
        a
    };
    let (param, local, global) = (
        var(DW_TAG_FORMAL_PARAMETER, true, false),
        var(DW_TAG_VARIABLE, true, false),
        var(DW_TAG_VARIABLE, true, true),
    );
    let (param_nowhere, local_nowhere) =
        (var(DW_TAG_FORMAL_PARAMETER, false, false), var(DW_TAG_VARIABLE, false, false));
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
    ]
}

/// Bytes being written, with their relocations, in the byte order and the
/// size of addresses of the target.
struct Out {
    format: Format,
    bytes: Vec<u8>,
    relocs: Vec<Reloc>,
}

impl Out {
    fn new(format: Format) -> Out {
        Out { format, bytes: vec![], relocs: vec![] }
    }

    fn n(&mut self, x: u64, size: usize) {
        let b = x.to_le_bytes();
        if self.format.big_endian {
            self.bytes.extend(b[..size].iter().rev());
        } else {
            self.bytes.extend_from_slice(&b[..size]);
        }
    }

    fn u8(&mut self, x: u8) {
        self.bytes.push(x);
    }

    fn u16(&mut self, x: u16) {
        self.n(x as u64, 2);
    }

    fn u32(&mut self, x: u32) {
        self.n(x as u64, 4);
    }

    fn u64(&mut self, x: u64) {
        self.n(x, 8);
    }

    fn uleb(&mut self, x: u64) {
        uleb(&mut self.bytes, x);
    }

    fn sleb(&mut self, x: i64) {
        sleb(&mut self.bytes, x);
    }

    /// A field of `size` bytes the linker fills (zeros until then: the
    /// relocation holds the addend).
    fn reloc(&mut self, size: u8, target: Target, addend: i64) {
        self.relocs.push(Reloc { offset: self.bytes.len() as u64, size, target, addend });
        self.bytes.extend(std::iter::repeat_n(0, size as usize));
    }

    /// The address of a symbol plus an addend.
    fn addr(&mut self, symbol: &str, addend: i64) {
        self.reloc(self.format.address_size, Target::Symbol(symbol.into()), addend);
    }

    /// An offset in a section of the debugging information (32 bits).
    fn offset_in(&mut self, section: &'static str, offset: u32) {
        self.reloc(4, Target::Section(section), offset as i64);
    }

    /// Puts at `at` the 32-bit length of what follows the field.
    fn patch_length(&mut self, at: usize) {
        let len = (self.bytes.len() - at - 4) as u64;
        self.patch(at, len, 4);
    }

    fn patch(&mut self, at: usize, x: u64, size: usize) {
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

    fn section(self, name: &'static str) -> Section {
        Section { name, bytes: self.bytes, relocs: self.relocs }
    }
}

/// A section of strings: each once, ended by 0.
#[derive(Default)]
struct Strings {
    bytes: Vec<u8>,
    at: std::collections::HashMap<String, u32>,
}

impl Strings {
    fn add(&mut self, s: &str) -> u32 {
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

impl Unit {
    /// The sections: `.debug_abbrev`, `.debug_info`, `.debug_line`,
    /// `.debug_str` and `.debug_line_str`, for a target of `format`.
    pub fn write(&self, format: Format) -> Vec<Section> {
        let mut strs = Strings::default();
        let mut line_strs = Strings::default();
        let line = self.line_program(format, &mut line_strs);

        let mut abbrev = vec![];
        for (code, tag, children, attrs) in abbreviations() {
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

        let mut info = Out::new(format);
        info.u32(0);
        info.u16(5);
        info.u8(DW_UT_COMPILE);
        info.u8(format.address_size);
        info.offset_in(".debug_abbrev", 0);
        info.uleb(AB_UNIT);
        info.offset_in(".debug_str", strs.add(&self.producer));
        info.u16(DW_LANG_C11);
        let name = self.files.first().map(String::as_str).unwrap_or("");
        info.offset_in(".debug_line_str", line_strs.add(name));
        info.offset_in(".debug_line_str", line_strs.add(&self.dir));
        match &self.code {
            Some((symbol, size)) => {
                info.addr(symbol, 0);
                info.u64(*size);
            }
            None => {
                info.n(0, format.address_size as usize);
                info.u64(0);
            }
        }
        info.offset_in(".debug_line", 0);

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
                Type::Function { ret } => {
                    info.uleb(if ret.is_some() { AB_FUNCTION_TYPE } else { AB_FUNCTION_TYPE_VOID });
                    if let Some(ret) = ret {
                        reference(&mut info, &mut refs, *ret);
                    }
                }
            }
        }
        // What a variable is, where it is.
        let variable = |info: &mut Out, refs: &mut Vec<(usize, TypeId)>, strs: &mut Strings, v: &Variable, code| {
            info.uleb(code);
            info.offset_in(".debug_str", strs.add(&v.name));
            info.uleb(v.file as u64 + 1);
            info.uleb(v.line as u64);
            reference(info, refs, v.ty);
            if code == AB_GLOBAL {
                info.u8(v.external as u8);
            }
            match &v.location {
                Location::Expr(e) => {
                    info.uleb(e.len() as u64);
                    info.bytes.extend_from_slice(e);
                }
                Location::Symbol(s) => {
                    info.uleb(1 + format.address_size as u64);
                    info.u8(DW_OP_ADDR);
                    info.addr(s, 0);
                }
                Location::None => {}
            }
        };
        for g in &self.globals {
            if g.location != Location::None {
                variable(&mut info, &mut refs, &mut strs, g, AB_GLOBAL);
            }
        }
        for f in &self.functions {
            info.uleb(if f.ret.is_some() { AB_FUNCTION } else { AB_FUNCTION_VOID });
            info.offset_in(".debug_str", strs.add(&f.name));
            info.u8(f.external as u8);
            info.uleb(f.file as u64 + 1);
            info.uleb(f.line as u64);
            if let Some(ret) = f.ret {
                reference(&mut info, &mut refs, ret);
            }
            info.addr(&f.symbol, 0);
            info.u64(f.size);
            info.uleb(1);
            info.u8(DW_OP_CALL_FRAME_CFA);
            for (vars, (code, nowhere)) in
                [(&f.params, (AB_PARAM, AB_PARAM_NOWHERE)), (&f.locals, (AB_LOCAL, AB_LOCAL_NOWHERE))]
            {
                for v in vars {
                    let code = if v.location == Location::None { nowhere } else { code };
                    variable(&mut info, &mut refs, &mut strs, v, code);
                }
            }
            info.u8(0);
        }
        info.u8(0);
        for (at, ty) in refs {
            info.patch(at, type_at[ty] as u64, 4);
        }
        info.patch_length(0);

        vec![
            Section { name: ".debug_abbrev", bytes: abbrev, relocs: vec![] },
            info.section(".debug_info"),
            line,
            Section { name: ".debug_str", bytes: strs.bytes, relocs: vec![] },
            Section { name: ".debug_line_str", bytes: line_strs.bytes, relocs: vec![] },
        ]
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
            let (mut addr, mut line) = (0u64, 1i64);
            for (at, l) in rows(f) {
                if at > addr {
                    out.u8(DW_LNS_ADVANCE_PC);
                    out.uleb(at - addr);
                    addr = at;
                }
                if l as i64 != line {
                    out.u8(DW_LNS_ADVANCE_LINE);
                    out.sleb(l as i64 - line);
                    line = l as i64;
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
/// offset (the last given wins), without repeating a line; a line of 0 is
/// none and is left out.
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
    out.dedup_by(|b, a| a.1 == b.1);
    out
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
                params: vec![var("a", 3, Location::Expr(vec![0x76, 0x7c]))],
                locals: vec![var("s", 5, Location::Symbol("f.s.1".into())), var("gone", 4, Location::None)],
            }],
            globals: vec![Variable { external: true, ..var("g", 1, Location::Symbol("g".into())) }],
            code: Some(("f".into(), 32)),
        }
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
}
