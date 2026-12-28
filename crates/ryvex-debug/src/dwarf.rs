//! DWARF 5 debugging information for one source file: a compile unit with a
//! subprogram per function, and the line table that maps addresses of the
//! machine code to lines of the file.
//!
//! Only what a debugger needs to show lines, name functions and print the
//! values of the IR is written: `.debug_abbrev`, `.debug_info`,
//! `.debug_line`, `.debug_str`, `.debug_line_str`, and `.debug_loclists`
//! when functions have variables (a value of the IR is a variable of its
//! function, named as in the text, in a register or in memory over the code
//! where it is there). The call frame information is apart
//! ([`debug_frame`]): `.debug_frame`, the rules that find the frame of the
//! caller at each address of a function, which a debugger needs for the
//! backtrace.
//!
//! The sections are written for the class and the byte order of the
//! executable they go to ([`Format`]): 4- or 8-byte addresses, little- or
//! big-endian numbers.

/// An address of the code and the line it comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub address: u64,
    pub line: u32,
}

/// A function in the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subprogram {
    pub name: String,
    /// Seen from other files.
    pub external: bool,
    /// The line where it is declared.
    pub line: u32,
    /// Its first address, and the one after its last byte.
    pub low_pc: u64,
    pub high_pc: u64,
    /// The rows of the line table, by address, from `low_pc`.
    pub rows: Vec<Row>,
    /// Its variables.
    pub variables: Vec<Variable>,
}

/// A type of values: what `DW_TAG_base_type` says of it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseType {
    pub name: String,
    /// Its size in bytes.
    pub size: u8,
    /// `DW_ATE_*`: [`DW_ATE_SIGNED`], [`DW_ATE_UNSIGNED`], [`DW_ATE_FLOAT`].
    pub encoding: u8,
}

pub const DW_ATE_FLOAT: u8 = 0x04;
pub const DW_ATE_SIGNED: u8 = 0x05;
pub const DW_ATE_UNSIGNED: u8 = 0x08;

/// A variable of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    /// The line where it is declared.
    pub line: u32,
    pub ty: BaseType,
    /// Where it is: (first address, the address after the last, the DWARF
    /// expression of its place there); nowhere else.
    pub locations: Vec<(u64, u64, Vec<u8>)>,
}

/// The expression of a value in register `reg` (in the numbering of DWARF).
pub fn in_register(reg: u16) -> Vec<u8> {
    let mut e = vec![];
    if reg < 32 {
        e.push(DW_OP_REG0 + reg as u8);
    } else {
        e.push(DW_OP_REGX);
        uleb(&mut e, reg as u64);
    }
    e
}

/// The expression of a value in memory, at register `reg` plus `offset`.
pub fn in_memory(reg: u16, offset: i32) -> Vec<u8> {
    let mut e = vec![];
    if reg < 32 {
        e.push(DW_OP_BREG0 + reg as u8);
    } else {
        e.push(DW_OP_BREGX);
        uleb(&mut e, reg as u64);
    }
    sleb(&mut e, offset as i64);
    e
}

/// The expression of a value in memory at register `reg` plus `offset`,
/// rounded down to `round` bytes (a power of two; 0 or 1: not rounded): a
/// slot aligned beyond what its frame guarantees, whose address the code
/// computes when the program runs ([`ryvex_codegen::overalign`]). The mask
/// is `~(round - 1)`, which a debugger computes in the size of an address
/// of the target.
pub fn in_memory_rounded(reg: u16, offset: i32, round: u32) -> Vec<u8> {
    let mut e = in_memory(reg, offset);
    if round > 1 {
        e.push(DW_OP_CONSTU);
        uleb(&mut e, round as u64 - 1);
        e.push(DW_OP_NOT);
        e.push(DW_OP_AND);
    }
    e
}

/// The expression of a value that is in no place, by its bytes in the order
/// of the memory of the target.
pub fn constant(bytes: &[u8]) -> Vec<u8> {
    let mut e = vec![DW_OP_IMPLICIT_VALUE];
    uleb(&mut e, bytes.len() as u64);
    e.extend_from_slice(bytes);
    e
}

/// The expression of a value in pieces: each the expression of its place
/// and its size in bytes, the first piece the lowest bytes of the value in
/// memory.
pub fn in_pieces(pieces: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut e = vec![];
    for (place, size) in pieces {
        e.extend_from_slice(place);
        e.push(DW_OP_PIECE);
        uleb(&mut e, *size);
    }
    e
}

/// A compile unit: one source file and its functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The file, as the debugger looks for it (relative to `dir`, or absolute).
    pub file: String,
    /// The directory of the compilation.
    pub dir: String,
    pub producer: String,
    pub functions: Vec<Subprogram>,
}

/// The shape of the numbers of the target: the size of an address (4 or 8
/// bytes) and the byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub address_size: u8,
    pub big_endian: bool,
}

impl Format {
    /// 64-bit little-endian: x86-64, AArch64, RISC-V, LoongArch, PowerPC64 LE, MIPS64 LE.
    pub const LE64: Format = Format { address_size: 8, big_endian: false };
    /// 64-bit big-endian: PowerPC64, MIPS64, s390x, SPARC64.
    pub const BE64: Format = Format { address_size: 8, big_endian: true };
    /// 32-bit little-endian: i686.
    pub const LE32: Format = Format { address_size: 4, big_endian: false };
}

impl Default for Format {
    fn default() -> Format {
        Format::LE64
    }
}

/// The sections, ready to be added to an ELF file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sections {
    pub abbrev: Vec<u8>,
    pub info: Vec<u8>,
    pub line: Vec<u8>,
    pub str: Vec<u8>,
    pub line_str: Vec<u8>,
    /// Empty when no function has variables.
    pub loclists: Vec<u8>,
}

impl Sections {
    /// (name, bytes) of each section.
    pub fn named(&self) -> Vec<(&'static str, &[u8])> {
        let mut out = vec![
            (".debug_abbrev", &self.abbrev[..]),
            (".debug_info", &self.info),
            (".debug_line", &self.line),
            (".debug_str", &self.str),
            (".debug_line_str", &self.line_str),
        ];
        if !self.loclists.is_empty() {
            out.push((".debug_loclists", &self.loclists));
        }
        out
    }
}

// Tags, attributes and forms.
const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_BASE_TYPE: u64 = 0x24;
const DW_TAG_VARIABLE: u64 = 0x34;
const DW_AT_LOCATION: u64 = 0x02;
const DW_AT_BYTE_SIZE: u64 = 0x0b;
const DW_AT_ENCODING: u64 = 0x3e;
const DW_AT_TYPE: u64 = 0x49;
const DW_FORM_REF4: u64 = 0x13;
const DW_OP_REG0: u8 = 0x50;
const DW_OP_BREG0: u8 = 0x70;
const DW_OP_REGX: u8 = 0x90;
const DW_OP_BREGX: u8 = 0x92;
const DW_OP_PIECE: u8 = 0x93;
const DW_OP_IMPLICIT_VALUE: u8 = 0x9e;
const DW_OP_CONSTU: u8 = 0x10;
const DW_OP_AND: u8 = 0x1a;
const DW_OP_NOT: u8 = 0x20;
const DW_LLE_END_OF_LIST: u8 = 0x00;
const DW_LLE_START_LENGTH: u8 = 0x08;
const DW_CHILDREN_NO: u8 = 0;
const DW_CHILDREN_YES: u8 = 1;
const DW_AT_NAME: u64 = 0x03;
const DW_AT_STMT_LIST: u64 = 0x10;
const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_HIGH_PC: u64 = 0x12;
const DW_AT_LANGUAGE: u64 = 0x13;
const DW_AT_COMP_DIR: u64 = 0x1b;
const DW_AT_PRODUCER: u64 = 0x25;
const DW_AT_DECL_FILE: u64 = 0x3a;
const DW_AT_DECL_LINE: u64 = 0x3b;
const DW_AT_EXTERNAL: u64 = 0x3f;
const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_UT_COMPILE: u8 = 0x01;
/// The language of the unit: C99, whose integers and floats the values of
/// the IR are. Not the language of assembly sources, which the IR is also
/// close to: LLDB reads no function nor variable of such a unit.
const DW_LANG_C99: u16 = 0x000c;
// The line program.
const DW_LNCT_PATH: u64 = 0x1;
const DW_LNCT_DIRECTORY_INDEX: u64 = 0x2;
const DW_LNS_COPY: u8 = 1;
const DW_LNS_ADVANCE_PC: u8 = 2;
const DW_LNS_ADVANCE_LINE: u8 = 3;
const DW_LNE_END_SEQUENCE: u8 = 1;
const DW_LNE_SET_ADDRESS: u8 = 2;
const LINE_BASE: i8 = -5;
const LINE_RANGE: u8 = 14;
const OPCODE_BASE: u8 = 13;
const STANDARD_LENGTHS: [u8; 12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];

pub fn uleb(out: &mut Vec<u8>, mut x: u64) {
    loop {
        let byte = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

pub fn sleb(out: &mut Vec<u8>, mut x: i64) {
    loop {
        let byte = (x & 0x7f) as u8;
        x >>= 7;
        let done = (x == 0 && byte & 0x40 == 0) || (x == -1 && byte & 0x40 != 0);
        if done {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// A string section: each string once, ended by 0.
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

/// Writes numbers in the byte order of a target.
#[derive(Clone, Copy)]
struct Put(Format);

impl Put {
    fn u16(self, out: &mut Vec<u8>, x: u16) {
        out.extend_from_slice(&if self.0.big_endian { x.to_be_bytes() } else { x.to_le_bytes() });
    }

    fn u32(self, out: &mut Vec<u8>, x: u32) {
        out.extend_from_slice(&if self.0.big_endian { x.to_be_bytes() } else { x.to_le_bytes() });
    }

    fn u64(self, out: &mut Vec<u8>, x: u64) {
        out.extend_from_slice(&if self.0.big_endian { x.to_be_bytes() } else { x.to_le_bytes() });
    }

    /// An address, of the size of the target's.
    fn addr(self, out: &mut Vec<u8>, x: u64) {
        if self.0.address_size == 4 { self.u32(out, x as u32) } else { self.u64(out, x) }
    }

    /// Puts the 32-bit length of what follows it at `at`.
    fn patch_length(self, out: &mut [u8], at: usize) {
        let len = (out.len() - at - 4) as u32;
        let bytes = if self.0.big_endian { len.to_be_bytes() } else { len.to_le_bytes() };
        out[at..at + 4].copy_from_slice(&bytes);
    }
}

impl Unit {
    /// The sections for a 64-bit little-endian target.
    pub fn write(&self) -> Sections {
        self.write_as(Format::LE64)
    }

    /// The sections for a target of the given format.
    pub fn write_as(&self, format: Format) -> Sections {
        let put = Put(format);
        let mut strs = Strings::default();
        let mut line_strs = Strings::default();
        let file = line_strs.add(&self.file);
        let dir = line_strs.add(&self.dir);
        let line = self.line_program(put, file, dir);

        // Abbreviations: 1 the compile unit, 2 a subprogram, 3 a base
        // type, 4 a subprogram with variables, 5 a variable.
        let mut abbrev = vec![];
        let attrs = |out: &mut Vec<u8>, list: &[(u64, u64)]| {
            for &(a, f) in list {
                uleb(out, a);
                uleb(out, f);
            }
            out.extend_from_slice(&[0, 0]);
        };
        uleb(&mut abbrev, 1);
        uleb(&mut abbrev, DW_TAG_COMPILE_UNIT);
        abbrev.push(DW_CHILDREN_YES);
        attrs(
            &mut abbrev,
            &[
                (DW_AT_PRODUCER, DW_FORM_STRP),
                (DW_AT_LANGUAGE, DW_FORM_DATA2),
                (DW_AT_NAME, DW_FORM_LINE_STRP),
                (DW_AT_COMP_DIR, DW_FORM_LINE_STRP),
                (DW_AT_LOW_PC, DW_FORM_ADDR),
                (DW_AT_HIGH_PC, DW_FORM_DATA8),
                (DW_AT_STMT_LIST, DW_FORM_SEC_OFFSET),
            ],
        );
        let subprogram = [
            (DW_AT_NAME, DW_FORM_STRP),
            (DW_AT_EXTERNAL, DW_FORM_FLAG),
            (DW_AT_DECL_FILE, DW_FORM_DATA1),
            (DW_AT_DECL_LINE, DW_FORM_UDATA),
            (DW_AT_LOW_PC, DW_FORM_ADDR),
            (DW_AT_HIGH_PC, DW_FORM_DATA8),
        ];
        uleb(&mut abbrev, 2);
        uleb(&mut abbrev, DW_TAG_SUBPROGRAM);
        abbrev.push(DW_CHILDREN_NO);
        attrs(&mut abbrev, &subprogram);
        uleb(&mut abbrev, 3);
        uleb(&mut abbrev, DW_TAG_BASE_TYPE);
        abbrev.push(DW_CHILDREN_NO);
        attrs(
            &mut abbrev,
            &[(DW_AT_NAME, DW_FORM_STRP), (DW_AT_ENCODING, DW_FORM_DATA1), (DW_AT_BYTE_SIZE, DW_FORM_DATA1)],
        );
        uleb(&mut abbrev, 4);
        uleb(&mut abbrev, DW_TAG_SUBPROGRAM);
        abbrev.push(DW_CHILDREN_YES);
        attrs(&mut abbrev, &subprogram);
        uleb(&mut abbrev, 5);
        uleb(&mut abbrev, DW_TAG_VARIABLE);
        abbrev.push(DW_CHILDREN_NO);
        attrs(
            &mut abbrev,
            &[
                (DW_AT_NAME, DW_FORM_STRP),
                (DW_AT_DECL_FILE, DW_FORM_DATA1),
                (DW_AT_DECL_LINE, DW_FORM_UDATA),
                (DW_AT_TYPE, DW_FORM_REF4),
                (DW_AT_LOCATION, DW_FORM_SEC_OFFSET),
            ],
        );
        abbrev.push(0);

        // The compile unit.
        let low = self.functions.iter().map(|f| f.low_pc).min().unwrap_or(0);
        let high = self.functions.iter().map(|f| f.high_pc).max().unwrap_or(0);
        let mut info = vec![0; 4];
        put.u16(&mut info, 5);
        info.push(DW_UT_COMPILE);
        info.push(format.address_size);
        put.u32(&mut info, 0);
        uleb(&mut info, 1);
        put.u32(&mut info, strs.add(&self.producer));
        put.u16(&mut info, DW_LANG_C99);
        put.u32(&mut info, file);
        put.u32(&mut info, dir);
        put.addr(&mut info, low);
        put.u64(&mut info, high - low);
        put.u32(&mut info, 0);
        // The types of the variables, each once, at their offset in the unit.
        let mut types: Vec<(&BaseType, u32)> = vec![];
        for v in self.functions.iter().flat_map(|f| &f.variables) {
            if types.iter().all(|t| t.0 != &v.ty) {
                types.push((&v.ty, info.len() as u32));
                uleb(&mut info, 3);
                put.u32(&mut info, strs.add(&v.ty.name));
                info.push(v.ty.encoding);
                info.push(v.ty.size);
            }
        }
        // The lists of places of the variables.
        let mut loclists = vec![];
        if !types.is_empty() {
            loclists = vec![0; 4];
            put.u16(&mut loclists, 5);
            loclists.push(format.address_size);
            loclists.push(0); // segment selector size
            put.u32(&mut loclists, 0); // offset entry count
        }
        for f in &self.functions {
            let children = !f.variables.is_empty();
            uleb(&mut info, if children { 4 } else { 2 });
            put.u32(&mut info, strs.add(&f.name));
            info.push(f.external as u8);
            // File 1, the same as file 0: some debuggers read only from 1.
            info.push(1);
            uleb(&mut info, f.line as u64);
            put.addr(&mut info, f.low_pc);
            put.u64(&mut info, f.high_pc - f.low_pc);
            if !children {
                continue;
            }
            for v in &f.variables {
                uleb(&mut info, 5);
                put.u32(&mut info, strs.add(&v.name));
                info.push(1);
                uleb(&mut info, v.line as u64);
                let ty = types.iter().find(|t| t.0 == &v.ty).expect("written").1;
                put.u32(&mut info, ty);
                put.u32(&mut info, loclists.len() as u32);
                for (low, high, expr) in &v.locations {
                    loclists.push(DW_LLE_START_LENGTH);
                    put.addr(&mut loclists, *low);
                    uleb(&mut loclists, high - low);
                    uleb(&mut loclists, expr.len() as u64);
                    loclists.extend_from_slice(expr);
                }
                loclists.push(DW_LLE_END_OF_LIST);
            }
            info.push(0);
        }
        info.push(0);
        put.patch_length(&mut info, 0);
        if !loclists.is_empty() {
            put.patch_length(&mut loclists, 0);
        }
        Sections { abbrev, info, line, str: strs.bytes, line_str: line_strs.bytes, loclists }
    }

    fn line_program(&self, put: Put, file: u32, dir: u32) -> Vec<u8> {
        let mut out = vec![0; 4];
        put.u16(&mut out, 5);
        out.push(put.0.address_size);
        out.push(0); // segment selector size
        let header_length_at = out.len();
        put.u32(&mut out, 0);
        out.push(1); // minimum instruction length
        out.push(1); // maximum operations per instruction
        out.push(1); // default is_stmt
        out.push(LINE_BASE as u8);
        out.push(LINE_RANGE);
        out.push(OPCODE_BASE);
        out.extend_from_slice(&STANDARD_LENGTHS);
        // Directories: one, the directory of the compilation.
        out.push(1);
        uleb(&mut out, DW_LNCT_PATH);
        uleb(&mut out, DW_FORM_LINE_STRP);
        uleb(&mut out, 1);
        put.u32(&mut out, dir);
        // Files: 0 and 1, both the source.
        out.push(2);
        uleb(&mut out, DW_LNCT_PATH);
        uleb(&mut out, DW_FORM_LINE_STRP);
        uleb(&mut out, DW_LNCT_DIRECTORY_INDEX);
        uleb(&mut out, DW_FORM_UDATA);
        uleb(&mut out, 2);
        for _ in 0..2 {
            put.u32(&mut out, file);
            uleb(&mut out, 0);
        }
        put.patch_length(&mut out, header_length_at);

        for f in &self.functions {
            // A sequence per function; the registers start again at each.
            out.push(0);
            uleb(&mut out, 1 + put.0.address_size as u64);
            out.push(DW_LNE_SET_ADDRESS);
            put.addr(&mut out, f.low_pc);
            let (mut addr, mut line) = (f.low_pc, 1i64);
            for row in rows(f) {
                if row.address > addr {
                    out.push(DW_LNS_ADVANCE_PC);
                    uleb(&mut out, row.address - addr);
                    addr = row.address;
                }
                if row.line as i64 != line {
                    out.push(DW_LNS_ADVANCE_LINE);
                    sleb(&mut out, row.line as i64 - line);
                    line = row.line as i64;
                }
                out.push(DW_LNS_COPY);
            }
            if f.high_pc > addr {
                out.push(DW_LNS_ADVANCE_PC);
                uleb(&mut out, f.high_pc - addr);
            }
            out.extend_from_slice(&[0, 1, DW_LNE_END_SEQUENCE]);
        }
        put.patch_length(&mut out, 0);
        out
    }
}

/// The rows of a function in the order of addresses, inside it, one per
/// address (the last given wins), without repeating a line; but the first
/// row of the function (its `fn` line) stays before the next one when that
/// one has the same address: a function without prologue starts on its
/// line, then on that of its first instruction, at the same address, as
/// clang writes it.
fn rows(f: &Subprogram) -> Vec<Row> {
    let mut rows: Vec<Row> =
        f.rows.iter().copied().filter(|r| r.address >= f.low_pc && r.address < f.high_pc).collect();
    rows.sort_by_key(|r| r.address);
    let mut out: Vec<Row> = vec![];
    for r in rows {
        let first = out.len() == 1;
        match out.last_mut() {
            Some(last) if last.address == r.address && !(first && last.address == f.low_pc) => last.line = r.line,
            _ => out.push(r),
        }
    }
    out.dedup_by(|b, a| a.line == b.line);
    out
}

/// Reads back the rows of a line program written by [`Unit::write_as`] or
/// by [`crate::object`]: (address, line, end of sequence). For tests and
/// checks; it reads only the opcodes the writers use. The byte order is found from the version, the
/// size of the addresses from the header.
pub fn decode_lines(line: &[u8]) -> Result<Vec<(u64, u32, bool)>, String> {
    let get = |at: usize, n: usize| line.get(at..at + n).ok_or("the line table is cut short".to_string());
    let big = match get(4, 2)? {
        [5, 0] => false,
        [0, 5] => true,
        v => return Err(format!("DWARF version {v:?}")),
    };
    let number = |at: usize, n: usize| -> Result<u64, String> {
        let b = get(at, n)?;
        let fold = |x: u64, &d: &u8| x << 8 | d as u64;
        Ok(if big { b.iter().fold(0, fold) } else { b.iter().rev().fold(0, fold) })
    };
    let address_size = *line.get(6).ok_or("cut short")? as usize;
    if address_size != 4 && address_size != 8 {
        return Err(format!("addresses of {address_size} bytes"));
    }
    let unit_length = number(0, 4)? as usize;
    let header_length = number(8, 4)? as usize;
    let mut pos = 12 + header_length;
    let end = 4 + unit_length;
    let read_uleb = |pos: &mut usize| -> Result<u64, String> {
        let (mut x, mut shift) = (0u64, 0);
        loop {
            let b = *line.get(*pos).ok_or("a number is cut short")?;
            *pos += 1;
            x |= ((b & 0x7f) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(x);
            }
        }
    };
    let read_sleb = |pos: &mut usize| -> Result<i64, String> {
        let (mut x, mut shift) = (0i64, 0);
        loop {
            let b = *line.get(*pos).ok_or("a number is cut short")?;
            *pos += 1;
            x |= ((b & 0x7f) as i64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    x |= -1 << shift;
                }
                return Ok(x);
            }
        }
    };
    let mut out = vec![];
    let (mut addr, mut ln) = (0u64, 1i64);
    while pos < end {
        let op = line[pos];
        pos += 1;
        match op {
            0 => {
                let len = read_uleb(&mut pos)? as usize;
                let sub = *line.get(pos).ok_or("cut short")?;
                match sub {
                    DW_LNE_SET_ADDRESS => addr = number(pos + 1, address_size)?,
                    DW_LNE_END_SEQUENCE => {
                        out.push((addr, ln as u32, true));
                        addr = 0;
                        ln = 1;
                    }
                    _ => return Err(format!("extended opcode {sub}")),
                }
                pos += len;
            }
            DW_LNS_COPY => out.push((addr, ln as u32, false)),
            DW_LNS_ADVANCE_PC => addr += read_uleb(&mut pos)?,
            DW_LNS_ADVANCE_LINE => ln += read_sleb(&mut pos)?,
            // The file, the column and the instruction set (an operand
            // each), and the flags (none): not kept.
            4 | 5 | 12 => {
                read_uleb(&mut pos)?;
            }
            6..=8 | 10 | 11 => {}
            _ => return Err(format!("opcode {op}")),
        }
    }
    Ok(out)
}

/// The call frame information of a function: its addresses and the call
/// frame instructions of its rules, from its first address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameEntry {
    pub low_pc: u64,
    pub high_pc: u64,
    pub instructions: Vec<u8>,
}

/// What the call frame information of every function of a target starts
/// from: the factor of the offsets of saved registers (the data alignment
/// factor is its opposite; the code alignment factor is 1), the register
/// of the return address, and the call frame instructions of the entry of
/// a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameCommon {
    pub factor: u32,
    pub return_register: u8,
    pub initial: Vec<u8>,
}

/// `.debug_frame` (version 4): one common entry (CIE), and an entry (FDE)
/// per function, each padded with `DW_CFA_nop` to the size of an address.
/// Empty without functions.
pub fn debug_frame(format: Format, common: &FrameCommon, entries: &[FrameEntry]) -> Vec<u8> {
    if entries.is_empty() {
        return vec![];
    }
    let put = Put(format);
    let close = |out: &mut Vec<u8>, start: usize| {
        while !(out.len() - start).is_multiple_of(format.address_size as usize) {
            out.push(0);
        }
        put.patch_length(out, start);
    };
    let mut out = vec![0; 4];
    put.u32(&mut out, 0xffff_ffff); // the CIE id of .debug_frame
    out.push(4); // the version
    out.push(0); // no augmentation
    out.push(format.address_size);
    out.push(0); // segment selector size
    uleb(&mut out, 1);
    sleb(&mut out, -(common.factor as i64));
    uleb(&mut out, common.return_register as u64);
    out.extend_from_slice(&common.initial);
    close(&mut out, 0);
    for e in entries {
        let start = out.len();
        out.extend([0; 4]);
        put.u32(&mut out, 0); // the CIE, at the start of the section
        put.addr(&mut out, e.low_pc);
        put.addr(&mut out, e.high_pc - e.low_pc);
        out.extend_from_slice(&e.instructions);
        close(&mut out, start);
    }
    out
}
