//! What the tests of Windows on ARM64 share, in the crates that include this
//! file: the unwinding information of the functions of a COFF object read
//! back (`.pdata`, `.xdata`, the handler and the language-specific data
//! after it), and a simulator that walks the unwind codes of every function.
//!
//! No machine runs Windows on ARM64 here, so the simulator does what the
//! system would do, at each instruction of a function: it runs the
//! instructions of the prologue, then those of the epilogue, on a machine
//! that knows only the stack and the registers a function must keep; the
//! instructions of the body only overwrite the registers they write. Then
//! it unwinds the frame from that state with the codes, as the unwinder of
//! the system does it (that of Wine, `dlls/ntdll/unwind.c`, which follows
//! the documentation of Microsoft): from the prologue, the codes of the
//! instructions already run; from an epilogue, the codes of the
//! instructions left; from the body, all of them, and only there the
//! handler. sp, x19 to x30 and d8 to d15 must come back with the values they
//! had when the function was entered, and the return address with them.
//! The same simulator reads the objects of clang, which keeps it honest.

#![allow(dead_code)]

use std::collections::HashMap;

pub const IMAGE_REL_ARM64_ADDR32NB: u16 = 2;
pub const IMAGE_REL_ARM64_ADDR64: u16 = 14;

/// A section of a COFF object: its name, its bytes, its relocations
/// (offset, symbol index, type).
pub struct Section {
    pub name: String,
    pub data: Vec<u8>,
    pub relocs: Vec<(u32, u32, u16)>,
}

/// A symbol: its name, value, section (from 1) and storage class. The
/// auxiliary records take an index each, as empty symbols.
#[derive(Clone, Default)]
pub struct Symbol {
    pub name: String,
    pub value: u32,
    pub section: i16,
    pub class: u8,
}

pub struct Coff {
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Reads a COFF object of ARM64.
pub fn read_coff(file: &[u8]) -> Coff {
    assert_eq!(u16_at(file, 0), 0xaa64, "not an object of ARM64");
    let count = u16_at(file, 2) as usize;
    let (symtab, nsyms) = (u32_at(file, 8) as usize, u32_at(file, 12) as usize);
    let strings = symtab + 18 * nsyms;
    let string = |at: usize| {
        let s = &file[strings + at..];
        String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).into_owned()
    };
    let short = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(8)]).into_owned();
    let headers = 20 + u16_at(file, 16) as usize;
    let mut sections = vec![];
    for i in 0..count {
        let h = &file[headers + 40 * i..headers + 40 * (i + 1)];
        let mut name = short(&h[..8]);
        if let Some(n) = name.strip_prefix('/') {
            name = string(n.parse().unwrap());
        }
        let (size, raw, rel) = (u32_at(h, 16) as usize, u32_at(h, 20) as usize, u32_at(h, 24) as usize);
        let mut nrel = u16_at(h, 32) as usize;
        let flags = u32_at(h, 36);
        let data = if flags & 0x80 != 0 || raw == 0 { vec![0; size] } else { file[raw..raw + size].to_vec() };
        let mut first = 0;
        // IMAGE_SCN_LNK_NRELOC_OVFL: the first relocation holds the count.
        if flags & 0x0100_0000 != 0 && nrel == 0xffff {
            nrel = u32_at(file, rel) as usize;
            first = 1;
        }
        let relocs = (first..nrel)
            .map(|k| {
                let r = rel + 10 * k;
                (u32_at(file, r), u32_at(file, r + 4), u16_at(file, r + 8))
            })
            .collect();
        sections.push(Section { name, data, relocs });
    }
    let mut symbols = vec![];
    let mut i = 0;
    while i < nsyms {
        let s = &file[symtab + 18 * i..symtab + 18 * (i + 1)];
        let name = if u32_at(s, 0) == 0 { string(u32_at(s, 4) as usize) } else { short(&s[..8]) };
        let aux = s[17] as usize;
        symbols.push(Symbol { name, value: u32_at(s, 8), section: u16_at(s, 12) as i16, class: s[16] });
        symbols.extend(std::iter::repeat_n(Symbol::default(), aux));
        i += 1 + aux;
    }
    Coff { sections, symbols }
}

impl Coff {
    /// The relocation of section `s` at `offset`: its symbol and type.
    fn reloc_at(&self, s: usize, offset: u32) -> Option<(&Symbol, u16)> {
        let r = self.sections[s].relocs.iter().find(|r| r.0 == offset)?;
        Some((&self.symbols[r.1 as usize], r.2))
    }

    /// The name of a function at `value` in section `section` (from 1).
    fn function_name(&self, section: i16, value: u32) -> String {
        let named = |s: &&Symbol| s.section == section && s.value == value && !s.name.is_empty();
        let all: Vec<&Symbol> = self.symbols.iter().filter(named).collect();
        let real = all.iter().find(|s| !s.name.starts_with('.') && !s.name.starts_with('$'));
        real.or(all.first()).map(|s| s.name.clone()).unwrap_or_else(|| format!("@{section}:{value:#x}"))
    }
}

/// The unwinding information of a function.
#[derive(Clone, Debug)]
pub enum Info {
    /// Packed in its entry of `.pdata`.
    Packed(u32),
    /// A record of `.xdata`.
    Full(Record),
}

/// A record of `.xdata`, decoded.
#[derive(Clone, Debug)]
pub struct Record {
    /// Instructions.
    pub length: u32,
    /// The `E` bit: one epilogue, at the end, its first code in the header.
    pub packed_epilogue: bool,
    /// The epilogues: where each starts (instructions), its first code.
    /// With `E`, the first code alone.
    pub epilogues: Vec<(u32, usize)>,
    pub codes: Vec<u8>,
    /// The handler, by name, and the language-specific data after it, with
    /// the types its 64-bit words name, by their offset in the data.
    pub handler: Option<String>,
    pub data: Vec<u8>,
    pub types: HashMap<usize, String>,
}

/// A function of an object, its code and its unwinding information.
#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub code: Vec<u8>,
    pub info: Info,
}

impl Function {
    pub fn handler(&self) -> Option<&str> {
        match &self.info {
            Info::Full(r) => r.handler.as_deref(),
            Info::Packed(_) => None,
        }
    }

    fn word(&self, at: u32) -> u32 {
        u32_at(&self.code, 4 * at as usize)
    }
}

/// Decodes the record of `.xdata` at `at` in section `s`.
fn record(coff: &Coff, s: usize, at: usize) -> Record {
    let x = &coff.sections[s].data;
    let header = u32_at(x, at);
    let length = header & 0x3_ffff;
    let (mut epilogs, mut words) = ((header >> 22 & 31) as usize, (header >> 27) as usize);
    let mut p = at + 4;
    if epilogs == 0 && words == 0 {
        let ext = u32_at(x, p);
        epilogs = (ext & 0xffff) as usize;
        words = (ext >> 16 & 0xff) as usize;
        p += 4;
    }
    let packed_epilogue = header & 1 << 21 != 0;
    let mut epilogues = vec![];
    if packed_epilogue {
        epilogues.push((u32::MAX, epilogs));
    } else {
        for _ in 0..epilogs {
            let scope = u32_at(x, p);
            epilogues.push((scope & 0x3_ffff, (scope >> 22) as usize));
            p += 4;
        }
    }
    let codes = x[p..p + 4 * words].to_vec();
    p += 4 * words;
    let (mut handler, mut data, mut types) = (None, vec![], HashMap::new());
    if header & 1 << 20 != 0 {
        let (symbol, kind) = coff.reloc_at(s, p as u32).expect("a relocation of the handler");
        assert_eq!(kind, IMAGE_REL_ARM64_ADDR32NB, "the handler is an address relative to the image");
        handler = Some(symbol.name.clone());
        // The data, up to the end of the section: what follows it is not
        // read.
        data = x[p + 4..].to_vec();
        for &(offset, symbol, kind) in &coff.sections[s].relocs {
            let o = offset as usize;
            if kind == IMAGE_REL_ARM64_ADDR64 && o >= p + 4 {
                types.insert(o - p - 4, coff.symbols[symbol as usize].name.clone());
            }
        }
    }
    Record { length, packed_epilogue, epilogues, codes, handler, data, types }
}

/// Every function of an object that `.pdata` describes, in its order.
pub fn functions(file: &[u8]) -> Vec<Function> {
    let coff = read_coff(file);
    let mut out = vec![];
    for (s, section) in coff.sections.iter().enumerate() {
        if !section.name.starts_with(".pdata") {
            continue;
        }
        for entry in (0..section.data.len()).step_by(8) {
            let (start, kind) = coff.reloc_at(s, entry as u32).expect("a relocation of the start of a function");
            assert_eq!(kind, IMAGE_REL_ARM64_ADDR32NB);
            let value = start.value + u32_at(&section.data, entry);
            let name = coff.function_name(start.section, value);
            let word = u32_at(&section.data, entry + 4);
            let info = match coff.reloc_at(s, entry as u32 + 4) {
                None => Info::Packed(word),
                Some((xdata, kind)) => {
                    assert_eq!(kind, IMAGE_REL_ARM64_ADDR32NB);
                    let x = (xdata.section - 1) as usize;
                    Info::Full(record(&coff, x, (xdata.value + word) as usize))
                }
            };
            let length = match &info {
                Info::Packed(w) => 4 * (w >> 2 & 0x7ff),
                Info::Full(r) => 4 * r.length,
            } as usize;
            let text = &coff.sections[(start.section - 1) as usize].data;
            let code = text[value as usize..value as usize + length].to_vec();
            out.push(Function { name, code, info });
        }
    }
    out
}

/// The length of each unwind code, by its first byte.
fn code_len(b: u8) -> usize {
    match b {
        0xc0..=0xdf | 0xe2 => 2,
        0xe0 => 4,
        0xe7 => 3,
        _ => 1,
    }
}

/// The instructions a sequence of codes describes: up to `end`, the codes
/// of custom frames left out.
fn sequence_len(codes: &[u8]) -> u32 {
    let (mut n, mut p) = (0, 0);
    while p < codes.len() && codes[p] != 0xe4 && codes[p] != 0xe5 {
        if codes[p] & 0xf8 != 0xe8 {
            n += 1;
        }
        p += code_len(codes[p]);
    }
    n
}

/// The value of a register or a word of memory that the function did not
/// keep: what the unwinder must not give back.
const LOST: u64 = 0xdead_0000_0000_0000;
const ENTRY_SP: u64 = 0x7fff_0000;

/// The registers the simulator knows: x0 to x30, sp, the low 64 bits of
/// v0 to v31; and the memory of the stack, by 8-byte words.
#[derive(Clone, Debug, PartialEq)]
struct Machine {
    x: [u64; 31],
    sp: u64,
    d: [u64; 32],
    mem: HashMap<u64, u64>,
}

impl Machine {
    fn entry() -> Machine {
        let x = std::array::from_fn(|i| 0x1000_0000_0000 + i as u64);
        let d = std::array::from_fn(|i| 0x2000_0000_0000 + i as u64);
        Machine { x, sp: ENTRY_SP, d, mem: HashMap::new() }
    }

    fn load(&self, at: u64) -> u64 {
        self.mem.get(&at).copied().unwrap_or(LOST | at)
    }

    /// A general register as a base or an operand: 31 is sp or zr.
    fn reg(&self, r: u32, sp: bool) -> u64 {
        match r {
            31 if sp => self.sp,
            31 => 0,
            r => self.x[r as usize],
        }
    }

    fn set(&mut self, r: u32, v: u64, sp: bool) {
        match r {
            31 if sp => self.sp = v,
            31 => {}
            r => self.x[r as usize] = v,
        }
    }

    /// The registers the unwinder must give back, and their values.
    fn kept(&self) -> Vec<(String, u64)> {
        let mut all = vec![("sp".to_string(), self.sp)];
        all.extend((19..=30).map(|r| (format!("x{r}"), self.x[r])));
        all.extend((8..=15).map(|r| (format!("d{r}"), self.d[r])));
        all
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    ((v as i64) << (64 - bits)) >> (64 - bits)
}

/// Runs an instruction of a prologue or of an epilogue: moves of sp,
/// stores and loads of registers, the setting of x29, the constants and
/// the loop of the probe of a large frame. Anything else is an error.
fn exec(m: &mut Machine, w: u32) -> Result<(), String> {
    let (rd, rn) = (w & 31, w >> 5 & 31);
    if w == 0xd503_201f || w & 0xffff_f01f == 0xd503_201f || w == 0xd65f_03c0 {
        return Ok(()); // nop, hints (pacibsp, autibsp), ret
    }
    if w & 0xff00_0010 == 0x5400_0000 || w & 0xfc00_0000 == 0x1400_0000 {
        return Ok(()); // b.cond, b: the loop of the probe
    }
    if w & 0xfc00_0000 == 0x9400_0000 {
        m.x[30] = LOST | 30; // bl: __chkstk
        return Ok(());
    }
    // Add and subtract (immediate), 64 bits.
    if w & 0x9f80_0000 == 0x9100_0000 {
        let (sub, flags) = (w >> 30 & 1 == 1, w >> 29 & 1 == 1);
        let imm = ((w >> 10 & 0xfff) as u64) << if w >> 22 & 1 == 1 { 12 } else { 0 };
        let a = m.reg(rn, true);
        let v = if sub { a.wrapping_sub(imm) } else { a.wrapping_add(imm) };
        m.set(rd, v, !flags);
        return Ok(());
    }
    // Add and subtract (extended register), 64 bits: sp and x15 or x16.
    if w & 0x9fe0_0000 == 0x8b20_0000 {
        let (sub, flags) = (w >> 30 & 1 == 1, w >> 29 & 1 == 1);
        let b = m.reg(w >> 16 & 31, false) << (w >> 10 & 7);
        let a = m.reg(rn, true);
        let v = if sub { a.wrapping_sub(b) } else { a.wrapping_add(b) };
        m.set(rd, v, !flags);
        return Ok(());
    }
    // Move wide (immediate): movn, movz, movk.
    if w & 0x1f80_0000 == 0x1280_0000 {
        let (wide, opc, hw) = (w >> 31 == 1, w >> 29 & 3, w >> 21 & 3);
        let imm = ((w >> 5 & 0xffff) as u64) << (16 * hw);
        let v = match opc {
            0 => !imm,
            2 => imm,
            3 => (m.x[rd as usize] & !(0xffff << (16 * hw))) | imm,
            _ => return Err(format!("{w:#010x}: not a move of a constant")),
        };
        m.set(rd, if wide { v } else { v & 0xffff_ffff }, false);
        return Ok(());
    }
    // Load and store pairs: x, d and q registers.
    if w & 0x3a00_0000 == 0x2800_0000 {
        let (opc, v, mode, load) = (w >> 30, w >> 26 & 1 == 1, w >> 23 & 3, w >> 22 & 1 == 1);
        let size: u64 = match (v, opc) {
            (false, 2) => 8,
            (true, 1) => 8,
            (true, 2) => 16,
            _ => return Err(format!("{w:#010x}: a pair of 32-bit registers")),
        };
        let offset = sext(w >> 15 & 0x7f, 7) * size as i64;
        let (t, t2) = (rd as usize, (w >> 10 & 31) as usize);
        let base = m.reg(rn, true);
        let at = if mode == 1 { base } else { base.wrapping_add(offset as u64) };
        for (k, r) in [t, t2].into_iter().enumerate() {
            let a = at + k as u64 * size;
            match (load, v) {
                (false, false) => {
                    let x = if r == 31 { 0 } else { m.x[r] };
                    m.mem.insert(a, x);
                }
                (false, true) => {
                    m.mem.insert(a, m.d[r]);
                    if size == 16 {
                        m.mem.insert(a + 8, LOST | (100 + r as u64));
                    }
                }
                (true, false) if r != 31 => m.x[r] = m.load(a),
                (true, true) => m.d[r] = m.load(a),
                _ => {}
            }
        }
        if mode == 1 || mode == 3 {
            m.set(rn, base.wrapping_add(offset as u64), true);
        }
        return Ok(());
    }
    // Load and store of one register: unsigned offset, pre- and post-index.
    if w & 0x3b00_0000 == 0x3900_0000 || w & 0x3b20_0400 == 0x3800_0400 {
        let (size, v, opc) = (w >> 30, w >> 26 & 1 == 1, w >> 22 & 3);
        if size != 3 || opc > 1 {
            return Err(format!("{w:#010x}: a load or store that is not of 64 bits"));
        }
        let load = opc == 1;
        let base = m.reg(rn, true);
        let (at, after) = if w & 0x0100_0000 != 0 {
            (base + ((w >> 10 & 0xfff) as u64) * 8, None)
        } else {
            let imm = sext(w >> 12 & 0x1ff, 9) as u64;
            let moved = base.wrapping_add(imm);
            if w >> 11 & 1 == 1 { (moved, Some(moved)) } else { (base, Some(moved)) }
        };
        let t = rd as usize;
        match (load, v) {
            (false, false) => {
                let x = if t == 31 { 0 } else { m.x[t] };
                m.mem.insert(at, x);
            }
            (false, true) => {
                m.mem.insert(at, m.d[t]);
            }
            (true, false) if t != 31 => m.x[t] = m.load(at),
            (true, true) => m.d[t] = m.load(at),
            _ => {} // ldr xzr: the probe of a page
        }
        if let Some(moved) = after {
            m.set(rn, moved, true);
        }
        return Ok(());
    }
    Err(format!("{w:#010x}: an instruction the simulator does not run in a prologue or an epilogue"))
}

/// What an instruction of the body of a function writes: general
/// registers (x0 to x30; 31 for sp) and float registers (32 + n for vn).
/// Every class of instructions is looked at; where a field may be either,
/// the register of the result is counted, so more is counted than written,
/// never less.
fn writes(w: u32) -> Vec<u32> {
    let rd = w & 31;
    let op0 = w >> 25 & 0xf;
    match op0 {
        // Data processing (immediate).
        0b1000 | 0b1001 => {
            // Add and subtract or logical: rd 31 is sp unless flags are set.
            let class = w >> 23 & 7;
            let flags = w >> 29 & 1 == 1;
            let sp_form = (class == 2 && !flags) || (class == 4 && w >> 29 & 3 != 3);
            if rd == 31 && !sp_form { vec![] } else { vec![rd] }
        }
        // Branches, exceptions, system.
        0b1010 | 0b1011 => {
            let bl = w & 0x7c00_0000 == 0x1400_0000 && w >> 31 == 1;
            let blr = w & 0xffff_fc1f == 0xd63f_0000;
            if bl || blr {
                vec![30]
            } else if w & 0xfff0_0000 == 0xd530_0000 {
                vec![rd] // mrs
            } else {
                vec![]
            }
        }
        // Loads and stores.
        _ if op0 & 0b0101 == 0b0100 => {
            let v = w >> 26 & 1 == 1;
            let reg = |r: u32| if v { 32 + r } else { r };
            let mut out = vec![];
            let pair = w >> 27 & 7 == 0b101;
            let single = w >> 27 & 7 == 0b111;
            let literal = w >> 27 & 7 == 0b011;
            let structure = w >> 27 & 7 == 0b001 && v && w >> 31 == 0;
            let atomic = single && !v && w >> 24 & 1 == 0 && w >> 21 & 1 == 1 && w >> 10 & 3 == 0;
            let load = if pair || literal {
                literal || w >> 22 & 1 == 1
            } else if structure {
                w >> 22 & 1 == 1
            } else if single && !atomic {
                let opc = w >> 22 & 3;
                let size = w >> 30;
                // q registers are stored with 10, loaded with 11; prfm
                // reads nothing in.
                if v { opc & 1 == 1 } else { opc != 0 && !(size == 3 && opc == 2) }
            } else {
                // Exclusive and atomic accesses: what they read is written.
                true
            };
            if load && !(rd == 31 && !v) {
                out.push(reg(rd));
            }
            // Up to four registers of a structure.
            if structure && load {
                out.extend((1..4).map(|k| reg((rd + k) % 32)));
            }
            if pair && load {
                out.push(reg(w >> 10 & 31));
            }
            // Writeback of the base.
            let back = (pair && w >> 23 & 3 != 2 && w >> 23 & 3 != 0)
                || (single && w >> 24 & 1 == 0 && w >> 21 & 1 == 0 && w >> 10 & 1 == 1)
                || (structure && w >> 23 & 1 == 1);
            if back {
                out.push(w >> 5 & 31);
            }
            out
        }
        // Data processing (register).
        0b0101 | 0b1101 => {
            // Add and subtract (extended register): rd 31 is sp.
            let extended = w & 0x1fe0_0000 == 0x0b20_0000 && w >> 29 & 1 == 0;
            if rd == 31 && !extended { vec![] } else { vec![rd] }
        }
        // Floats and vectors: a float register, but for the moves and
        // conversions to a general register.
        _ => {
            // Compares write the flags alone: their field of rd is opc.
            if w & 0xff20_fc07 == 0x1e20_2000 || w & 0xff20_0c00 == 0x1e20_0400 {
                return vec![];
            }
            let convert = w & 0x5f20_fc00 == 0x1e20_0000;
            let to_general = convert && matches!(w >> 16 & 7, 0 | 1 | 4 | 5 | 6);
            let umov = w & 0xbfe0_fc00 == 0x0e00_3c00 || w & 0xbfe0_fc00 == 0x0e00_2c00;
            if to_general || umov { if rd == 31 { vec![] } else { vec![rd] } } else { vec![32 + rd] }
        }
    }
}

/// Undoes what the codes say, as the unwinder of the system does, the first
/// `skip` codes left out.
fn unwind_codes(m: &mut Machine, codes: &[u8], mut skip: u32) -> Result<(), String> {
    let mut p = 0;
    while p < codes.len() && skip > 0 {
        if codes[p] == 0xe4 {
            break;
        }
        p += code_len(codes[p]);
        skip -= 1;
    }
    let mut next = 2usize;
    let restore = |m: &mut Machine, reg: usize, count: usize, pos: i64, float: bool| {
        let offset = pos.max(0) as u64;
        for i in 0..count as u64 {
            let v = m.load(m.sp + 8 * (i + offset));
            if float {
                m.d[reg + i as usize] = v;
            } else {
                m.x[reg + i as usize] = v;
            }
        }
        if pos < 0 {
            m.sp += (-8 * pos) as u64;
        }
    };
    while p < codes.len() {
        let b = codes[p];
        let len = code_len(b);
        if p + len > codes.len() {
            return Err("a code cut by the end of the codes".into());
        }
        let v = if len > 1 { (b as usize) << 8 | codes[p + 1] as usize } else { b as usize };
        match b {
            0x00..=0x1f => m.sp += 16 * (v & 0x1f) as u64, // alloc_s
            0x20..=0x3f => restore(m, 19, next, -((v & 0x1f) as i64), false), // save_r19r20_x
            0x40..=0x7f => restore(m, 29, 2, (v & 0x3f) as i64, false), // save_fplr
            0x80..=0xbf => restore(m, 29, 2, -((v & 0x3f) as i64) - 1, false), // save_fplr_x
            0xc0..=0xc7 => m.sp += 16 * (v & 0x7ff) as u64, // alloc_m
            0xc8..=0xcb => restore(m, 19 + (v >> 6 & 0xf), next, (v & 0x3f) as i64, false), // save_regp
            0xcc..=0xcf => restore(m, 19 + (v >> 6 & 0xf), next, -((v & 0x3f) as i64) - 1, false),
            0xd0..=0xd3 => restore(m, 19 + (v >> 6 & 0xf), 1, (v & 0x3f) as i64, false), // save_reg
            0xd4 | 0xd5 => restore(m, 19 + (v >> 5 & 0xf), 1, -((v & 0x1f) as i64) - 1, false),
            0xd6 | 0xd7 => {
                // save_lrpair
                restore(m, 19 + 2 * (v >> 6 & 7), 1, (v & 0x3f) as i64, false);
                restore(m, 30, 1, (v & 0x3f) as i64 + 1, false);
            }
            0xd8 | 0xd9 => restore(m, 8 + (v >> 6 & 7), next, (v & 0x3f) as i64, true), // save_fregp
            0xda | 0xdb => restore(m, 8 + (v >> 6 & 7), next, -((v & 0x3f) as i64) - 1, true),
            0xdc | 0xdd => restore(m, 8 + (v >> 6 & 7), 1, (v & 0x3f) as i64, true), // save_freg
            0xde => restore(m, 8 + (v >> 5 & 7), 1, -((v & 0x3f) as i64) - 1, true),
            0xe0 => {
                // alloc_l
                let n = (codes[p + 1] as u64) << 16 | (codes[p + 2] as u64) << 8 | codes[p + 3] as u64;
                m.sp += 16 * n;
            }
            0xe1 => m.sp = m.x[29],                         // set_fp
            0xe2 => m.sp = m.x[29] - 8 * (v & 0xff) as u64, // add_fp
            0xe3 | 0xe5 => {}                               // nop, end_c
            0xe4 => break,
            0xe6 => {
                next += 2;
                p += len;
                continue;
            }
            _ => return Err(format!("the unwind code {b:#04x}, which the simulator does not know")),
        }
        next = 2;
        p += len;
    }
    Ok(())
}

/// The codes of a packed entry, as the unwinder makes them: those of its
/// prologue, and those of its epilogue (the same, without the `nop`s of
/// the registers of the arguments saved).
fn packed_codes(word: u32) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (reg_f, reg_i, h, cr) = (word >> 13 & 7, word >> 16 & 15, word >> 20 & 1, word >> 21 & 3);
    let frame = (word >> 23) * 16;
    let mut int_size = reg_i * 8;
    let mut fp_size = reg_f * 8;
    if cr == 1 {
        int_size += 8;
    }
    if reg_f > 0 {
        fp_size += 8;
    }
    let regsave = (int_size + fp_size + 64 * h).next_multiple_of(16);
    let mut local = frame.checked_sub(regsave).ok_or("a packed frame smaller than its registers")?;
    if (cr == 2 || cr == 3) && local < 16 {
        return Err("a packed frame without room for x29 and x30".into());
    }
    let (int_regs, fp_regs, saved) = (int_size / 8, fp_size / 8, regsave / 8);
    let mut homing = h == 1;
    if h == 1 && reg_i == 0 && reg_f == 0 && cr != 1 {
        local += regsave;
        homing = false;
    }
    let (mut pro, mut epi) = (vec![], vec![]);
    let one = |pro: &mut Vec<u8>, epi: &mut Vec<u8>, b: u8| {
        pro.push(b);
        epi.push(b);
    };
    let two = |pro: &mut Vec<u8>, epi: &mut Vec<u8>, w: u32| {
        pro.extend([(w >> 8) as u8, w as u8]);
        epi.extend([(w >> 8) as u8, w as u8]);
    };
    if cr == 2 || cr == 3 {
        one(&mut pro, &mut epi, 0xe1);
        one(&mut pro, &mut epi, if local <= 512 { 0x80 | (local / 8 - 1) as u8 } else { 0x40 });
    }
    if (cr <= 1 && local > 0) || local > 512 {
        if local <= 512 {
            one(&mut pro, &mut epi, (local / 16) as u8);
        } else if local <= 4080 {
            two(&mut pro, &mut epi, 0xc000 | (local / 16));
        } else {
            one(&mut pro, &mut epi, ((local - 4080) / 16) as u8);
            two(&mut pro, &mut epi, 0xc000 | (4080 / 16));
        }
    }
    if homing {
        pro.extend([0xe3; 4]);
    }
    if reg_f > 0 {
        if reg_f % 2 == 0 {
            two(&mut pro, &mut epi, 0xdc00 | reg_f << 6 | (int_regs + fp_regs - 1));
        }
        for i in (0..reg_f.div_ceil(2)).rev() {
            if i == 0 && int_size == 0 {
                two(&mut pro, &mut epi, 0xda00 | (saved - 1));
            } else {
                two(&mut pro, &mut epi, 0xd800 | (2 * i) << 6 | (int_regs + 2 * i));
            }
        }
    }
    if cr == 1 && reg_i % 2 == 0 {
        if reg_i == 0 {
            two(&mut pro, &mut epi, 0xd400 | 11 << 5 | (saved - 1));
        } else {
            two(&mut pro, &mut epi, 0xd000 | 11 << 6 | (int_regs - 1));
        }
    }
    if reg_i > 0 {
        if reg_i % 2 == 1 {
            if cr == 1 {
                two(&mut pro, &mut epi, 0xd600 | ((reg_i - 1) / 2) << 6 | (int_regs - 2));
                if reg_i == 1 {
                    one(&mut pro, &mut epi, (saved / 2) as u8);
                }
            } else if reg_i == 1 {
                two(&mut pro, &mut epi, 0xd400 | (saved - 1));
            } else {
                two(&mut pro, &mut epi, 0xd000 | (int_regs - 1) << 6 | (int_regs - 1));
            }
        }
        for i in (0..reg_i / 2).rev() {
            if i > 0 {
                two(&mut pro, &mut epi, 0xc800 | (2 * i) << 6 | (2 * i));
            } else {
                two(&mut pro, &mut epi, 0xcc00 | (saved - 1));
            }
        }
    }
    if cr == 2 {
        one(&mut pro, &mut epi, 0xfc);
    }
    one(&mut pro, &mut epi, 0xe4);
    Ok((pro, epi))
}

/// Where a function's prologue ends and its epilogues are, in
/// instructions, as the unwinder finds them: the length of the prologue,
/// and for each epilogue where it starts and how many instructions it has
/// with its `ret`.
fn layout(f: &Function) -> Result<(u32, Vec<(u32, u32)>), String> {
    let short = || format!("{}: an epilogue longer than the function", f.name);
    match &f.info {
        Info::Packed(word) => {
            let (pro, epi) = packed_codes(*word)?;
            let length = word >> 2 & 0x7ff;
            let n = sequence_len(&epi) + 1;
            let start = length.checked_sub(n).ok_or_else(short)?;
            Ok((sequence_len(&pro), if word & 3 == 1 { vec![(start, n)] } else { vec![] }))
        }
        Info::Full(r) => {
            let mut epilogues = vec![];
            for &(start, index) in &r.epilogues {
                let codes = r.codes.get(index..).ok_or("an epilogue after the codes")?;
                let n = sequence_len(codes) + 1;
                let start = if r.packed_epilogue { r.length.checked_sub(n).ok_or_else(short)? } else { start };
                epilogues.push((start, n));
            }
            Ok((sequence_len(&r.codes), epilogues))
        }
    }
}

/// Unwinds a frame at instruction `offset` of a function as the unwinder of
/// Wine does: whether it gives the handler.
fn virtual_unwind(f: &Function, offset: u32, m: &mut Machine) -> Result<bool, String> {
    match &f.info {
        Info::Packed(word) => {
            let (pro, epi) = packed_codes(*word)?;
            let length = word >> 2 & 0x7ff;
            if word & 3 == 1 && (offset < pro.len() as u32 || offset >= length.saturating_sub(epi.len() as u32)) {
                let len = sequence_len(&pro);
                if offset < len {
                    unwind_codes(m, &pro, len - offset)?;
                    return Ok(false);
                }
                let len = sequence_len(&epi);
                if offset >= length.saturating_sub(len + 1) {
                    unwind_codes(m, &epi, offset - length.saturating_sub(len + 1))?;
                    return Ok(false);
                }
            }
            unwind_codes(m, &pro, 0)?;
            Ok(false)
        }
        Info::Full(r) => {
            let codes = &r.codes;
            if offset < codes.len() as u32 {
                let len = sequence_len(codes);
                if offset < len {
                    unwind_codes(m, codes, len - offset)?;
                    return Ok(false);
                }
            }
            if !r.packed_epilogue {
                for &(start, index) in &r.epilogues {
                    if offset < start {
                        break;
                    }
                    if offset - start < (codes.len() - index) as u32 {
                        let len = sequence_len(&codes[index..]);
                        if offset <= start + len {
                            unwind_codes(m, &codes[index..], offset - start)?;
                            return Ok(false);
                        }
                    }
                }
            } else if let Some(&(_, index)) = r.epilogues.first()
                && r.length - offset <= (codes.len() - index) as u32
            {
                let len = sequence_len(&codes[index..]) + 1;
                if offset >= r.length - len {
                    unwind_codes(m, &codes[index..], offset - (r.length - len))?;
                    return Ok(false);
                }
            }
            unwind_codes(m, codes, 0)?;
            Ok(r.handler.is_some())
        }
    }
}

/// What the simulator found of a function.
#[derive(Debug, Default)]
pub struct Walked {
    /// Instructions, each unwound.
    pub instructions: u32,
    /// The calls of the body, where the handler is given.
    pub calls: u32,
}

/// Unwinds the frame of `f` at each of its instructions, from the state the
/// machine has there: sp, x19 to x30 and d8 to d15 must have their values
/// of the entry back, and the handler must be given in the body alone, if
/// the function has one.
pub fn walk(f: &Function) -> Result<Walked, String> {
    let name = &f.name;
    let length = (f.code.len() / 4) as u32;
    let (prologue, epilogues) = layout(f)?;
    let entry = Machine::entry();
    let mut states = vec![entry.clone()];
    let mut m = entry.clone();
    if prologue > length {
        return Err(format!("{name}: a prologue of {prologue} instructions in {length}"));
    }
    for i in 0..prologue {
        exec(&mut m, f.word(i)).map_err(|e| format!("{name}, prologue, instruction {i}: {e}"))?;
        states.push(m.clone());
    }
    let fp = m.x[29] != entry.x[29] && m.sp <= m.x[29] && m.x[29] < ENTRY_SP;
    let in_epilogue = |i: u32| epilogues.iter().any(|&(s, n)| i >= s && i < s + n);
    // The body: what it writes is lost for who walks the stack, unless the
    // codes say where it was saved. With x29, sp may move in the body, the
    // codes giving it back from x29 there: LLVM leaves out of the prologue
    // the `sub sp` after `add x29` (a fixed amount, taken in the order of
    // the code, for the epilogues to give back).
    let mut body = m.clone();
    for i in prologue..length {
        if in_epilogue(i) {
            continue;
        }
        let w = f.word(i);
        for r in writes(w) {
            match r {
                31 if !fp => return Err(format!("{name}, instruction {i}: sp moves in the body, without x29")),
                29 if fp => return Err(format!("{name}, instruction {i}: x29 written in the body")),
                31 if matches!(w >> 23 & 0x1ff, 0x122 | 0x1a2) && w & 0x3ff == 0x3ff => {
                    exec(&mut body, w).map_err(|e| format!("{name}, instruction {i}: {e}"))?;
                }
                31 => body.sp = LOST | 0x100 | 31,
                0..=30 => body.x[r as usize] = LOST | 0x100 | r as u64,
                _ => body.d[(r - 32) as usize] = LOST | 0x200 | (r - 32) as u64,
            }
        }
    }
    let mut walked = Walked::default();
    for i in 0..length {
        let mut state = if i <= prologue { states[i as usize].clone() } else { body.clone() };
        let mut in_scope = false;
        for &(start, n) in &epilogues {
            if i >= start && i < start + n {
                in_scope = true;
                state = body.clone();
                for k in start..i {
                    exec(&mut state, f.word(k)).map_err(|e| format!("{name}, epilogue, instruction {k}: {e}"))?;
                }
            }
        }
        if i == prologue && !in_scope {
            state = body.clone();
        }
        let mut unwound = state;
        let handler = virtual_unwind(f, i, &mut unwound).map_err(|e| format!("{name}, instruction {i}: {e}"))?;
        let (got, want) = (unwound.kept(), entry.kept());
        if let Some(k) = (0..got.len()).find(|&k| got[k] != want[k]) {
            return Err(format!(
                "{name}, instruction {i} ({:#010x}): {} is {:#x} once unwound, {:#x} at the entry",
                f.word(i),
                got[k].0,
                got[k].1,
                want[k].1
            ));
        }
        let body_instruction = i >= prologue && !in_scope;
        if handler != (body_instruction && f.handler().is_some()) {
            return Err(format!("{name}, instruction {i}: the handler given: {handler}"));
        }
        let w = f.word(i);
        if body_instruction && (w & 0xfc00_0000 == 0x9400_0000 || w & 0xffff_fc1f == 0xd63f_0000) {
            walked.calls += 1;
        }
        walked.instructions += 1;
    }
    Ok(walked)
}

/// The language-specific data of the Itanium ABI after a handler, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lsda {
    /// The encodings of the start of the landing pads, of the type table,
    /// of the call sites.
    pub encodings: (u8, u8, u8),
    /// The call sites: start and length in bytes from the start of the
    /// function, landing pad (0 for none), first action (0 for none).
    pub sites: Vec<(u64, u64, u64, u64)>,
    /// The type table, from type 1: a type by its symbol, `None` for a
    /// catch-all.
    pub types: Vec<Option<String>>,
    /// What each landing pad does, as the actions of its call sites say:
    /// the clauses, in order (`catch T`, `catch ...`, `filter [T...]`,
    /// `cleanup`), a cleanup right after another counted once (LLVM may
    /// chain two).
    pub pads: Vec<Vec<String>>,
}

const CUT: &str = "the data is cut short";

fn byte(b: &[u8], p: &mut usize) -> Result<u8, String> {
    let c = *b.get(*p).ok_or(CUT)?;
    *p += 1;
    Ok(c)
}

fn uleb(b: &[u8], p: &mut usize) -> Result<u64, String> {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let c = byte(b, p)?;
        v |= ((c & 0x7f) as u64).checked_shl(shift).ok_or(CUT)?;
        shift += 7;
        if c & 0x80 == 0 {
            return Ok(v);
        }
    }
}

fn sleb(b: &[u8], p: &mut usize) -> Result<i64, String> {
    let (mut v, mut shift) = (0i64, 0);
    loop {
        let c = byte(b, p)?;
        v |= ((c & 0x7f) as i64).checked_shl(shift).ok_or(CUT)?;
        shift += 7;
        if c & 0x80 == 0 {
            if shift < 64 && c & 0x40 != 0 {
                v |= -1 << shift;
            }
            return Ok(v);
        }
    }
}

/// Decodes the data after the handler of a record: the type table holds
/// 8-byte addresses (`absptr`), as for `*-w64-mingw32`.
pub fn lsda(r: &Record) -> Result<Lsda, String> {
    let b = &r.data;
    let mut p = 0;
    let lp = byte(b, &mut p)?;
    if lp != 0xff {
        return Err(format!("a start of the landing pads encoded {lp:#x}"));
    }
    let ttype = byte(b, &mut p)?;
    let base = if ttype != 0xff {
        let off = uleb(b, &mut p)?;
        Some(p + off as usize)
    } else {
        None
    };
    let cs_enc = byte(b, &mut p)?;
    if cs_enc != 1 {
        return Err(format!("call sites encoded {cs_enc:#x}"));
    }
    let cs_len = uleb(b, &mut p)? as usize;
    let cs_end = p + cs_len;
    let mut sites = vec![];
    while p < cs_end {
        let s = (uleb(b, &mut p)?, uleb(b, &mut p)?, uleb(b, &mut p)?, uleb(b, &mut p)?);
        sites.push(s);
    }
    let actions = cs_end;
    let type_of = |n: i64| -> Result<Option<String>, String> {
        let base = base.ok_or("a type without a type table")?;
        let at = base.checked_sub(8 * n as usize).ok_or("a type before the data")?;
        Ok(r.types.get(&at).cloned())
    };
    if base.is_some() && ttype != 0 {
        return Err(format!("a type table encoded {ttype:#x}"));
    }
    // The type table has the types the actions and the filters name.
    let mut last = 0;
    let mut pads = vec![];
    for &(start, len, pad, action) in &sites {
        if start + len > 4 * r.length as u64 || pad >= 4 * r.length as u64 {
            return Err(format!("a call site {start:#x}+{len:#x} -> {pad:#x} outside the function"));
        }
        if pad == 0 {
            if action != 0 {
                return Err("an action without a landing pad".into());
            }
            continue;
        }
        let mut clauses = vec![];
        if action != 0 {
            let mut at = actions + action as usize - 1;
            loop {
                let mut q = at;
                let filter = sleb(b, &mut q)?;
                let field = q;
                let next = sleb(b, &mut q)?;
                last = last.max(filter);
                clauses.push(match filter {
                    0 => "cleanup".to_string(),
                    f if f > 0 => match type_of(f)? {
                        Some(t) => format!("catch {t}"),
                        None => "catch ...".to_string(),
                    },
                    f => {
                        let mut q = base.ok_or("a filter without a type table")? + (-f - 1) as usize;
                        let mut list = vec![];
                        loop {
                            let k = uleb(b, &mut q)?;
                            if k == 0 {
                                break;
                            }
                            last = last.max(k as i64);
                            list.push(type_of(k as i64)?.unwrap_or_else(|| "...".into()));
                        }
                        format!("filter [{}]", list.join(", "))
                    }
                });
                if next == 0 {
                    break;
                }
                at = (field as i64 + next) as usize;
            }
        } else {
            clauses.push("cleanup".to_string());
        }
        clauses.dedup_by(|a, b| a == "cleanup" && b == "cleanup");
        pads.push(clauses);
    }
    pads.sort();
    pads.dedup();
    let types = (1..=last).map(type_of).collect::<Result<_, _>>()?;
    Ok(Lsda { encodings: (lp, ttype, cs_enc), sites, types, pads })
}

/// The calls of a function that the call-site table leaves out: the bytes
/// of each `bl` and `blr` must be in an entry, or the personality ends the
/// program when an exception goes through it.
pub fn uncovered_calls(f: &Function, l: &Lsda) -> Vec<u64> {
    (0..f.code.len() / 4)
        .map(|i| (4 * i as u64, f.word(i as u32)))
        .filter(|&(_, w)| w & 0xfc00_0000 == 0x9400_0000 || w & 0xffff_fc1f == 0xd63f_0000)
        .filter(|&(at, _)| !l.sites.iter().any(|&(s, n, _, _)| at >= s && at + 4 <= s + n))
        .map(|(at, _)| at)
        .collect()
}
