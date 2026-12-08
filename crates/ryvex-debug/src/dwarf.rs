//! DWARF 5 debugging information for one source file: a compile unit with a
//! subprogram per function, and the line table that maps addresses of the
//! machine code to lines of the file.
//!
//! Only what a debugger needs to show lines and name functions is written:
//! `.debug_abbrev`, `.debug_info`, `.debug_line`, `.debug_str` and
//! `.debug_line_str`. There is no call frame information: the functions keep
//! the frame pointer, which debuggers follow without it.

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

/// The sections, ready to be added to an ELF file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sections {
    pub abbrev: Vec<u8>,
    pub info: Vec<u8>,
    pub line: Vec<u8>,
    pub str: Vec<u8>,
    pub line_str: Vec<u8>,
}

impl Sections {
    /// (name, bytes) of each section.
    pub fn named(&self) -> Vec<(&'static str, &[u8])> {
        vec![
            (".debug_abbrev", &self.abbrev),
            (".debug_info", &self.info),
            (".debug_line", &self.line),
            (".debug_str", &self.str),
            (".debug_line_str", &self.line_str),
        ]
    }
}

// Tags, attributes and forms.
const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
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
/// The language of assembly sources: what the IR is closest to.
const DW_LANG_MIPS_ASSEMBLER: u16 = 0x8001;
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

fn u16le(out: &mut Vec<u8>, x: u16) {
    out.extend_from_slice(&x.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, x: u32) {
    out.extend_from_slice(&x.to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, x: u64) {
    out.extend_from_slice(&x.to_le_bytes());
}

/// Puts the 32-bit length of what follows it at `at`.
fn patch_length(out: &mut [u8], at: usize) {
    let len = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
}

impl Unit {
    pub fn write(&self) -> Sections {
        let mut strs = Strings::default();
        let mut line_strs = Strings::default();
        let file = line_strs.add(&self.file);
        let dir = line_strs.add(&self.dir);
        let line = self.line_program(file, dir);

        // Abbreviations: 1 the compile unit, 2 a subprogram.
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
        uleb(&mut abbrev, 2);
        uleb(&mut abbrev, DW_TAG_SUBPROGRAM);
        abbrev.push(DW_CHILDREN_NO);
        attrs(
            &mut abbrev,
            &[
                (DW_AT_NAME, DW_FORM_STRP),
                (DW_AT_EXTERNAL, DW_FORM_FLAG),
                (DW_AT_DECL_FILE, DW_FORM_DATA1),
                (DW_AT_DECL_LINE, DW_FORM_UDATA),
                (DW_AT_LOW_PC, DW_FORM_ADDR),
                (DW_AT_HIGH_PC, DW_FORM_DATA8),
            ],
        );
        abbrev.push(0);

        // The compile unit.
        let low = self.functions.iter().map(|f| f.low_pc).min().unwrap_or(0);
        let high = self.functions.iter().map(|f| f.high_pc).max().unwrap_or(0);
        let mut info = vec![0; 4];
        u16le(&mut info, 5);
        info.push(DW_UT_COMPILE);
        info.push(8);
        u32le(&mut info, 0);
        uleb(&mut info, 1);
        u32le(&mut info, strs.add(&self.producer));
        u16le(&mut info, DW_LANG_MIPS_ASSEMBLER);
        u32le(&mut info, file);
        u32le(&mut info, dir);
        u64le(&mut info, low);
        u64le(&mut info, high - low);
        u32le(&mut info, 0);
        for f in &self.functions {
            uleb(&mut info, 2);
            u32le(&mut info, strs.add(&f.name));
            info.push(f.external as u8);
            // File 1, the same as file 0: some debuggers read only from 1.
            info.push(1);
            uleb(&mut info, f.line as u64);
            u64le(&mut info, f.low_pc);
            u64le(&mut info, f.high_pc - f.low_pc);
        }
        info.push(0);
        patch_length(&mut info, 0);
        Sections { abbrev, info, line, str: strs.bytes, line_str: line_strs.bytes }
    }

    fn line_program(&self, file: u32, dir: u32) -> Vec<u8> {
        let mut out = vec![0; 4];
        u16le(&mut out, 5);
        out.push(8); // address size
        out.push(0); // segment selector size
        let header_length_at = out.len();
        u32le(&mut out, 0);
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
        u32le(&mut out, dir);
        // Files: 0 and 1, both the source.
        out.push(2);
        uleb(&mut out, DW_LNCT_PATH);
        uleb(&mut out, DW_FORM_LINE_STRP);
        uleb(&mut out, DW_LNCT_DIRECTORY_INDEX);
        uleb(&mut out, DW_FORM_UDATA);
        uleb(&mut out, 2);
        for _ in 0..2 {
            u32le(&mut out, file);
            uleb(&mut out, 0);
        }
        let header_length = (out.len() - header_length_at - 4) as u32;
        out[header_length_at..header_length_at + 4].copy_from_slice(&header_length.to_le_bytes());

        for f in &self.functions {
            // A sequence per function; the registers start again at each.
            out.push(0);
            uleb(&mut out, 9);
            out.push(DW_LNE_SET_ADDRESS);
            u64le(&mut out, f.low_pc);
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
        patch_length(&mut out, 0);
        out
    }
}

/// The rows of a function in the order of addresses, inside it, one per
/// address (the last given wins), without repeating a line.
fn rows(f: &Subprogram) -> Vec<Row> {
    let mut rows: Vec<Row> =
        f.rows.iter().copied().filter(|r| r.address >= f.low_pc && r.address < f.high_pc).collect();
    rows.sort_by_key(|r| r.address);
    let mut out: Vec<Row> = vec![];
    for r in rows {
        match out.last_mut() {
            Some(last) if last.address == r.address => last.line = r.line,
            _ => out.push(r),
        }
    }
    out.dedup_by(|b, a| a.line == b.line);
    out
}

/// Reads back the rows of a line program written by [`Unit::write`]: (address,
/// line, end of sequence). For tests and checks; it reads only the opcodes the
/// writer uses.
pub fn decode_lines(line: &[u8]) -> Result<Vec<(u64, u32, bool)>, String> {
    let get = |at: usize, n: usize| line.get(at..at + n).ok_or("the line table is cut short".to_string());
    let unit_length = u32::from_le_bytes(get(0, 4)?.try_into().expect("4")) as usize;
    let version = u16::from_le_bytes(get(4, 2)?.try_into().expect("2"));
    if version != 5 {
        return Err(format!("DWARF version {version}"));
    }
    let header_length = u32::from_le_bytes(get(8, 4)?.try_into().expect("4")) as usize;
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
                    DW_LNE_SET_ADDRESS => addr = u64::from_le_bytes(get(pos + 1, 8)?.try_into().expect("8")),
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
            _ => return Err(format!("opcode {op}")),
        }
    }
    Ok(out)
}
