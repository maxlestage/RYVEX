//! The pieces of the WebAssembly binary format: LEB128 integers, names,
//! sections, value and function types, and the opcodes the backend writes.

/// A WebAssembly value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
}

impl ValType {
    /// The byte that encodes the type.
    pub fn byte(self) -> u8 {
        match self {
            ValType::I32 => 0x7f,
            ValType::I64 => 0x7e,
            ValType::F32 => 0x7d,
            ValType::F64 => 0x7c,
        }
    }

    /// The name of the type in the text format: `i32`, `f64`.
    pub fn name(self) -> &'static str {
        match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F32 => "f32",
            ValType::F64 => "f64",
        }
    }

    /// The type of a [`ValType::name`].
    pub fn parse(s: &str) -> Option<ValType> {
        [ValType::I32, ValType::I64, ValType::F32, ValType::F64].into_iter().find(|t| t.name() == s)
    }
}

/// The signature of a function: parameter and result types.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

impl FuncType {
    /// Appends the encoding of the type (`0x60 vec(params) vec(results)`).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0x60);
        uleb(out, self.params.len() as u64);
        out.extend(self.params.iter().map(|t| t.byte()));
        uleb(out, self.results.len() as u64);
        out.extend(self.results.iter().map(|t| t.byte()));
    }
}

/// Appends an unsigned LEB128 integer.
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

/// Appends a signed LEB128 integer.
pub fn sleb(out: &mut Vec<u8>, mut x: i64) {
    loop {
        let byte = (x & 0x7f) as u8;
        x >>= 7;
        let sign_clear = byte & 0x40 == 0;
        if (x == 0 && sign_clear) || (x == -1 && !sign_clear) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Appends an unsigned LEB128 integer of 32 bits in 5 bytes, which a linker
/// writes again in place.
pub fn uleb_padded(out: &mut Vec<u8>, x: u32) {
    out.extend((0..5).map(|i| (x >> (7 * i)) as u8 & 0x7f | if i < 4 { 0x80 } else { 0 }));
}

/// Appends a signed LEB128 integer of 32 bits in 5 bytes.
pub fn sleb_padded(out: &mut Vec<u8>, x: i32) {
    out.extend((0..5).map(|i| ((x as i64) >> (7 * i)) as u8 & 0x7f | if i < 4 { 0x80 } else { 0 }));
}

/// Appends a name: its length in bytes, then its UTF-8 bytes.
pub fn name(out: &mut Vec<u8>, s: &str) {
    uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// Appends a section: its id, the size of its contents, the contents.
pub fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    uleb(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// The opcodes the backend uses.
pub mod op {
    pub const UNREACHABLE: u8 = 0x00;
    pub const BLOCK: u8 = 0x02;
    pub const LOOP: u8 = 0x03;
    pub const IF: u8 = 0x04;
    pub const ELSE: u8 = 0x05;
    pub const END: u8 = 0x0b;
    pub const BR: u8 = 0x0c;
    pub const BR_IF: u8 = 0x0d;
    pub const BR_TABLE: u8 = 0x0e;
    pub const RETURN: u8 = 0x0f;
    pub const CALL: u8 = 0x10;
    pub const CALL_INDIRECT: u8 = 0x11;
    pub const DROP: u8 = 0x1a;
    pub const SELECT: u8 = 0x1b;
    /// The block type of a block without parameters or results.
    pub const EMPTY: u8 = 0x40;

    pub const LOCAL_GET: u8 = 0x20;
    pub const LOCAL_SET: u8 = 0x21;
    pub const LOCAL_TEE: u8 = 0x22;
    pub const GLOBAL_GET: u8 = 0x23;
    pub const GLOBAL_SET: u8 = 0x24;

    /// Followed by the memory index, as the next.
    pub const MEMORY_SIZE: u8 = 0x3f;
    pub const MEMORY_GROW: u8 = 0x40;
    pub const I32_LOAD: u8 = 0x28;
    pub const I64_LOAD: u8 = 0x29;
    pub const F32_LOAD: u8 = 0x2a;
    pub const F64_LOAD: u8 = 0x2b;
    pub const I32_LOAD8_U: u8 = 0x2d;
    pub const I32_LOAD16_U: u8 = 0x2f;
    pub const I32_STORE: u8 = 0x36;
    pub const I64_STORE: u8 = 0x37;
    pub const F32_STORE: u8 = 0x38;
    pub const F64_STORE: u8 = 0x39;
    pub const I32_STORE8: u8 = 0x3a;
    pub const I32_STORE16: u8 = 0x3b;

    pub const I32_CONST: u8 = 0x41;
    pub const I64_CONST: u8 = 0x42;
    pub const F32_CONST: u8 = 0x43;
    pub const F64_CONST: u8 = 0x44;

    pub const I32_EQZ: u8 = 0x45;
    /// `i32.eq`; the other comparisons follow it: ne, lt_s, lt_u, gt_s,
    /// gt_u, le_s, le_u, ge_s, ge_u.
    pub const I32_EQ: u8 = 0x46;
    pub const I32_NE: u8 = 0x47;
    pub const I32_LT_S: u8 = 0x48;
    pub const I32_LT_U: u8 = 0x49;
    pub const I32_GT_S: u8 = 0x4a;
    pub const I32_GE_U: u8 = 0x4f;
    pub const I64_EQZ: u8 = 0x50;
    /// `i64.eq`, followed by the same comparisons as for i32.
    pub const I64_EQ: u8 = 0x51;
    pub const I64_NE: u8 = 0x52;
    pub const I64_LT_S: u8 = 0x53;
    pub const I64_GE_U: u8 = 0x5a;
    /// `f32.eq`; then ne, lt, gt, le, ge.
    pub const F32_EQ: u8 = 0x5b;
    /// `f64.eq`; then ne, lt, gt, le, ge.
    pub const F64_EQ: u8 = 0x61;

    /// `i32.add`; then sub, mul, div_s, div_u, rem_s, rem_u, and, or, xor,
    /// shl, shr_s, shr_u.
    pub const I32_ADD: u8 = 0x6a;
    pub const I32_SUB: u8 = 0x6b;
    pub const I32_AND: u8 = 0x71;
    pub const I32_OR: u8 = 0x72;
    pub const I32_XOR: u8 = 0x73;
    /// `i64.add`, in the same order as for i32.
    pub const I64_ADD: u8 = 0x7c;
    pub const I64_SUB: u8 = 0x7d;
    pub const I64_XOR: u8 = 0x85;
    pub const I32_SHR_S: u8 = 0x75;
    pub const I32_SHR_U: u8 = 0x76;

    pub const I32_CLZ: u8 = 0x67;
    pub const I32_CTZ: u8 = 0x68;
    pub const I64_CLZ: u8 = 0x79;
    pub const I64_CTZ: u8 = 0x7a;
    pub const F32_NEG: u8 = 0x8c;
    pub const F32_SQRT: u8 = 0x91;
    /// `f32.add`; then sub, mul, div.
    pub const F32_ADD: u8 = 0x92;
    pub const F64_NEG: u8 = 0x9a;
    pub const F64_SQRT: u8 = 0x9f;
    /// `f32.ceil`, `f32.floor`, `f32.trunc`, `f32.nearest`; those of
    /// `f64`.
    pub const F32_CEIL: u8 = 0x8d;
    pub const F32_FLOOR: u8 = 0x8e;
    pub const F32_TRUNC: u8 = 0x8f;
    pub const F32_NEAREST: u8 = 0x90;
    pub const F64_CEIL: u8 = 0x9b;
    pub const F64_FLOOR: u8 = 0x9c;
    pub const F64_TRUNC: u8 = 0x9d;
    pub const F64_NEAREST: u8 = 0x9e;
    /// `f64.add`; then sub, mul, div.
    pub const F64_ADD: u8 = 0xa0;

    pub const I32_WRAP_I64: u8 = 0xa7;
    pub const I64_EXTEND_I32_S: u8 = 0xac;
    pub const I64_EXTEND_I32_U: u8 = 0xad;
    pub const F32_CONVERT_I32_S: u8 = 0xb2;
    pub const F32_CONVERT_I32_U: u8 = 0xb3;
    pub const F32_CONVERT_I64_S: u8 = 0xb4;
    pub const F32_CONVERT_I64_U: u8 = 0xb5;
    pub const F32_DEMOTE_F64: u8 = 0xb6;
    pub const F64_CONVERT_I32_S: u8 = 0xb7;
    pub const F64_CONVERT_I32_U: u8 = 0xb8;
    pub const F64_CONVERT_I64_S: u8 = 0xb9;
    pub const F64_CONVERT_I64_U: u8 = 0xba;
    pub const F64_PROMOTE_F32: u8 = 0xbb;
    pub const I32_REINTERPRET_F32: u8 = 0xbc;
    pub const I64_REINTERPRET_F64: u8 = 0xbd;
    pub const F32_REINTERPRET_I32: u8 = 0xbe;
    pub const F64_REINTERPRET_I64: u8 = 0xbf;
    pub const I32_EXTEND8_S: u8 = 0xc0;
    pub const I32_EXTEND16_S: u8 = 0xc1;

    /// The prefix of the saturating conversions and the bulk memory operations.
    pub const PREFIX_FC: u8 = 0xfc;
    /// After [`PREFIX_FC`]: `i32.trunc_sat_f32_s`; then f32_u, f64_s, f64_u,
    /// and the same four for i64.
    pub const I32_TRUNC_SAT_F32_S: u32 = 0;
    pub const I64_TRUNC_SAT_F32_S: u32 = 4;
    /// After [`PREFIX_FC`]: `memory.fill`, followed by the memory index.
    pub const MEMORY_FILL: u32 = 11;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128() {
        let enc = |x: u64| {
            let mut v = vec![];
            uleb(&mut v, x);
            v
        };
        let senc = |x: i64| {
            let mut v = vec![];
            sleb(&mut v, x);
            v
        };
        assert_eq!(enc(0), [0]);
        assert_eq!(enc(127), [0x7f]);
        assert_eq!(enc(128), [0x80, 0x01]);
        assert_eq!(enc(624485), [0xe5, 0x8e, 0x26]);
        assert_eq!(senc(0), [0]);
        assert_eq!(senc(-1), [0x7f]);
        assert_eq!(senc(63), [0x3f]);
        assert_eq!(senc(64), [0xc0, 0x00]);
        assert_eq!(senc(-64), [0x40]);
        assert_eq!(senc(-65), [0xbf, 0x7f]);
        assert_eq!(senc(-123456), [0xc0, 0xbb, 0x78]);
        assert_eq!(senc(i64::MIN).len(), 10);
    }
}
