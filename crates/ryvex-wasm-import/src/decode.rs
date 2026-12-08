//! The decoder of the WebAssembly binary format.
//!
//! It reads WebAssembly 1.0 (MVP) and the extensions compilers emit by
//! default today: multi-value results and block types, mutable globals, sign
//! extension, non-trapping float-to-int conversions, bulk memory and
//! reference types (`funcref` and `externref` tables, `ref.*`, `table.*`).
//! SIMD, threads, exceptions, tail calls, multiple memories, 64-bit memories
//! and the GC proposal give an error that names them.
//!
//! The decoder checks the structure of the binary (sections, sizes, LEB128
//! encodings, nesting of blocks); the types of instructions are checked while
//! they are translated (see `func`).

use crate::Error;
use std::collections::HashMap;

/// A value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    FuncRef,
    ExternRef,
}

impl ValType {
    pub fn is_ref(self) -> bool {
        matches!(self, ValType::FuncRef | ValType::ExternRef)
    }

    pub fn name(self) -> &'static str {
        match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F32 => "f32",
            ValType::F64 => "f64",
            ValType::FuncRef => "funcref",
            ValType::ExternRef => "externref",
        }
    }
}

impl std::fmt::Display for ValType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The signature of a function.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

impl std::fmt::Display for FuncType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let list = |v: &[ValType]| v.iter().map(|t| t.name()).collect::<Vec<_>>().join(", ");
        write!(f, "({}) -> ({})", list(&self.params), list(&self.results))
    }
}

/// The size of a memory (in 64 KiB pages) or of a table (in elements).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub min: u32,
    pub max: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableType {
    pub elem: ValType,
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalType {
    pub ty: ValType,
    pub mutable: bool,
}

/// What an import brings.
#[derive(Clone, Debug, PartialEq)]
pub enum ImportKind {
    /// A function, by the index of its type.
    Func(u32),
    Table(TableType),
    Memory(Limits),
    Global(GlobalType),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    Func,
    Table,
    Memory,
    Global,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Export {
    pub name: String,
    pub kind: ExportKind,
    pub index: u32,
}

/// A constant expression: the instructions before its `end`.
#[derive(Clone, Debug, PartialEq)]
pub struct ConstExpr(pub Vec<Op>);

#[derive(Clone, Debug, PartialEq)]
pub struct Global {
    pub ty: GlobalType,
    pub init: ConstExpr,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ElemMode {
    Active { table: u32, offset: ConstExpr },
    Passive,
    Declarative,
}

/// An element segment: references to put in a table.
#[derive(Clone, Debug, PartialEq)]
pub struct Elem {
    pub ty: ValType,
    pub mode: ElemMode,
    /// One constant expression per element (`ref.func` or `ref.null`).
    pub items: Vec<ConstExpr>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DataMode {
    Active { memory: u32, offset: ConstExpr },
    Passive,
}

/// A data segment: bytes for the linear memory.
#[derive(Clone, Debug, PartialEq)]
pub struct DataSegment {
    pub mode: DataMode,
    pub bytes: Vec<u8>,
}

/// The type of a block: what it takes from the stack and what it leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockType {
    Empty,
    Value(ValType),
    /// The index of a function type.
    Func(u32),
}

/// The immediate of a load or a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemArg {
    /// The log2 of the alignment hint.
    pub align: u32,
    pub offset: u32,
}

/// An instruction.
#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    Unreachable,
    Nop,
    Block(BlockType),
    Loop(BlockType),
    If(BlockType),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    /// The labels, then the default.
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect {
        ty: u32,
        table: u32,
    },
    Drop,
    /// `select`, with its type for the typed form.
    Select(Option<ValType>),
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    TableGet(u32),
    TableSet(u32),
    /// A load, by its opcode (0x28 to 0x35).
    Load(u8, MemArg),
    /// A store, by its opcode (0x36 to 0x3e).
    Store(u8, MemArg),
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I64Const(i64),
    /// The bits of the constant.
    F32Const(u32),
    F64Const(u64),
    /// A numeric instruction without immediate, by its opcode (0x45 to 0xc4).
    Num(u8),
    /// A saturating conversion, by its number after the 0xfc prefix (0 to 7).
    TruncSat(u8),
    MemoryInit(u32),
    DataDrop(u32),
    MemoryCopy,
    MemoryFill,
    TableInit {
        elem: u32,
        table: u32,
    },
    ElemDrop(u32),
    TableCopy {
        dst: u32,
        src: u32,
    },
    TableGrow(u32),
    TableSize(u32),
    TableFill(u32),
    RefNull(ValType),
    RefIsNull,
    RefFunc(u32),
}

/// The body of a function.
#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    /// The types of the locals after the parameters.
    pub locals: Vec<ValType>,
    /// The instructions, the final `end` included.
    pub ops: Vec<Op>,
}

/// A decoded module. Functions, tables, memories and globals are numbered as
/// in WebAssembly: the imported ones first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WasmModule {
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    /// The type index of each function the module defines.
    pub functions: Vec<u32>,
    pub tables: Vec<TableType>,
    pub memories: Vec<Limits>,
    pub globals: Vec<Global>,
    pub exports: Vec<Export>,
    pub start: Option<u32>,
    pub elems: Vec<Elem>,
    pub data: Vec<DataSegment>,
    pub bodies: Vec<Body>,
    /// The names of functions, from the custom section "name".
    pub names: HashMap<u32, String>,
}

impl WasmModule {
    /// How many functions are imported; the defined ones follow.
    pub fn imported_functions(&self) -> u32 {
        self.imports.iter().filter(|i| matches!(i.kind, ImportKind::Func(_))).count() as u32
    }

    pub fn function_count(&self) -> u32 {
        self.imported_functions() + self.functions.len() as u32
    }

    /// The type index of a function (imported or defined).
    pub fn function_type_index(&self, func: u32) -> Option<u32> {
        let mut i = 0;
        for imp in &self.imports {
            if let ImportKind::Func(t) = imp.kind {
                if i == func {
                    return Some(t);
                }
                i += 1;
            }
        }
        self.functions.get((func - i) as usize).copied()
    }

    /// The signature of a function (imported or defined).
    pub fn function_type(&self, func: u32) -> Option<&FuncType> {
        self.function_type_index(func).and_then(|t| self.types.get(t as usize))
    }

    /// Every table: the imported ones, then the defined ones.
    pub fn all_tables(&self) -> Vec<TableType> {
        let mut v: Vec<TableType> = self
            .imports
            .iter()
            .filter_map(|i| match i.kind {
                ImportKind::Table(t) => Some(t),
                _ => None,
            })
            .collect();
        v.extend(self.tables.iter().copied());
        v
    }

    /// Every memory: the imported ones, then the defined ones.
    pub fn all_memories(&self) -> Vec<Limits> {
        let mut v: Vec<Limits> = self
            .imports
            .iter()
            .filter_map(|i| match i.kind {
                ImportKind::Memory(l) => Some(l),
                _ => None,
            })
            .collect();
        v.extend(self.memories.iter().copied());
        v
    }

    /// The types of the imported globals.
    pub fn imported_globals(&self) -> Vec<GlobalType> {
        self.imports
            .iter()
            .filter_map(|i| match i.kind {
                ImportKind::Global(g) => Some(g),
                _ => None,
            })
            .collect()
    }
}

/// Reads bytes, with the position for error messages.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// The position of `bytes[0]` in the whole binary.
    base: usize,
}

type Res<T> = Result<T, Error>;

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], base: usize) -> Reader<'a> {
        Reader { bytes, pos: 0, base }
    }

    fn err<T>(&self, msg: impl std::fmt::Display) -> Res<T> {
        Err(Error::new(format!("at offset {:#x}: {msg}", self.base + self.pos)))
    }

    fn done(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn u8(&mut self) -> Res<u8> {
        match self.bytes.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                Ok(b)
            }
            None => self.err("unexpected end of the data"),
        }
    }

    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.bytes.len() - self.pos < n {
            return self.err(format!("{n} bytes wanted, {} left", self.bytes.len() - self.pos));
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// An unsigned LEB128 integer of at most `bits` bits.
    fn uleb(&mut self, bits: u32) -> Res<u64> {
        let mut x: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            let low = (b & 0x7f) as u64;
            if shift + 7 > bits && (low >> (bits - shift)) != 0 {
                return self.err(format!("an integer too large for {bits} bits"));
            }
            x |= low << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(x);
            }
            if shift >= bits {
                return self.err(format!("an integer of more than {bits} bits"));
            }
        }
    }

    /// A signed LEB128 integer of at most `bits` bits.
    fn sleb(&mut self, bits: u32) -> Res<i64> {
        let mut x: i64 = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            let low = (b & 0x7f) as i64;
            if shift + 7 > bits {
                // The unused bits of the last byte repeat the sign.
                let used = bits - shift;
                let sign = (low >> (used - 1)) & 1;
                let rest = low >> used;
                let want = if sign == 1 { 0x7f >> used } else { 0 };
                if rest != want || b & 0x80 != 0 {
                    return self.err(format!("an integer too large for {bits} bits"));
                }
            }
            x |= low << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && low & 0x40 != 0 {
                    x |= -1i64 << shift;
                }
                return Ok(x);
            }
        }
    }

    fn u32(&mut self) -> Res<u32> {
        Ok(self.uleb(32)? as u32)
    }

    /// The length of a vector, checked against what remains (every element
    /// takes at least a byte).
    fn count(&mut self) -> Res<u32> {
        let n = self.u32()?;
        if n as usize > self.bytes.len() - self.pos {
            return self.err(format!("a vector of {n} elements in {} bytes", self.bytes.len() - self.pos));
        }
        Ok(n)
    }

    fn name(&mut self) -> Res<String> {
        let n = self.u32()? as usize;
        let bytes = self.take(n)?;
        match std::str::from_utf8(bytes) {
            Ok(s) => Ok(s.to_string()),
            Err(_) => self.err("a name that is not UTF-8"),
        }
    }

    fn valtype(&mut self) -> Res<ValType> {
        let b = self.u8()?;
        self.valtype_of(b)
    }

    fn valtype_of(&self, b: u8) -> Res<ValType> {
        Ok(match b {
            0x7f => ValType::I32,
            0x7e => ValType::I64,
            0x7d => ValType::F32,
            0x7c => ValType::F64,
            0x70 => ValType::FuncRef,
            0x6f => ValType::ExternRef,
            0x7b => return self.err("unsupported: the v128 type (SIMD)"),
            0x63 | 0x64 | 0x6e | 0x6d | 0x6c | 0x6b | 0x6a | 0x69 | 0x71 | 0x72 | 0x73 | 0x74 => {
                return self.err(format!("unsupported: the reference type {b:#04x} (GC or exceptions)"));
            }
            _ => return self.err(format!("unknown value type {b:#04x}")),
        })
    }

    fn reftype(&mut self) -> Res<ValType> {
        let t = self.valtype()?;
        if !t.is_ref() {
            return self.err(format!("{t} is not a reference type"));
        }
        Ok(t)
    }

    fn limits(&mut self, what: &str) -> Res<Limits> {
        let flags = self.u8()?;
        match flags {
            0x00 | 0x01 => {}
            0x02 | 0x03 => return self.err(format!("unsupported: a shared {what} (threads)")),
            0x04..=0x07 => return self.err(format!("unsupported: a 64-bit {what} (memory64)")),
            _ => return self.err(format!("bad limits flags {flags:#04x}")),
        }
        let min = self.u32()?;
        let max = if flags & 1 != 0 { Some(self.u32()?) } else { None };
        if max.is_some_and(|m| m < min) {
            return self.err(format!("the maximum of a {what} is below its minimum"));
        }
        Ok(Limits { min, max })
    }

    fn table_type(&mut self) -> Res<TableType> {
        let elem = self.reftype()?;
        Ok(TableType { elem, limits: self.limits("table")? })
    }

    fn memory_type(&mut self) -> Res<Limits> {
        let l = self.limits("memory")?;
        if l.min > 65536 || l.max.is_some_and(|m| m > 65536) {
            return self.err("a memory of more than 65536 pages");
        }
        Ok(l)
    }

    fn global_type(&mut self) -> Res<GlobalType> {
        let ty = self.valtype()?;
        let mutable = match self.u8()? {
            0 => false,
            1 => true,
            b => return self.err(format!("bad mutability {b:#04x}")),
        };
        Ok(GlobalType { ty, mutable })
    }

    fn block_type(&mut self) -> Res<BlockType> {
        let b = *self.bytes.get(self.pos).ok_or_else(|| Error::new("unexpected end of a block type"))?;
        if b == 0x40 {
            self.pos += 1;
            return Ok(BlockType::Empty);
        }
        if b & 0x40 != 0 && b & 0x80 == 0 {
            // One byte with the sign bit: a value type.
            self.pos += 1;
            return Ok(BlockType::Value(self.valtype_of(b)?));
        }
        let x = self.sleb(33)?;
        if x < 0 {
            return self.err("bad block type");
        }
        Ok(BlockType::Func(x as u32))
    }

    fn memarg(&mut self) -> Res<MemArg> {
        let align = self.u32()?;
        if align & 0x40 != 0 {
            return self.err("unsupported: multiple memories");
        }
        if align >= 32 {
            return self.err("bad alignment");
        }
        let offset = self.uleb(32).map_err(|_| Error::new("unsupported: an offset of more than 32 bits (memory64)"))?;
        Ok(MemArg { align, offset: offset as u32 })
    }

    fn zero_byte(&mut self, what: &str) -> Res<()> {
        match self.u8()? {
            0 => Ok(()),
            _ => self.err(format!("unsupported: {what} of another memory than 0 (multiple memories)")),
        }
    }

    /// One instruction.
    fn op(&mut self) -> Res<Op> {
        let code = self.u8()?;
        Ok(match code {
            0x00 => Op::Unreachable,
            0x01 => Op::Nop,
            0x02 => Op::Block(self.block_type()?),
            0x03 => Op::Loop(self.block_type()?),
            0x04 => Op::If(self.block_type()?),
            0x05 => Op::Else,
            0x06..=0x0a | 0x18 | 0x19 | 0x1f => {
                return self.err(format!("unsupported: opcode {code:#04x} (exceptions)"));
            }
            0x0b => Op::End,
            0x0c => Op::Br(self.u32()?),
            0x0d => Op::BrIf(self.u32()?),
            0x0e => {
                let n = self.count()?;
                let labels = (0..n).map(|_| self.u32()).collect::<Res<Vec<_>>>()?;
                Op::BrTable(labels, self.u32()?)
            }
            0x0f => Op::Return,
            0x10 => Op::Call(self.u32()?),
            0x11 => {
                let ty = self.u32()?;
                Op::CallIndirect { ty, table: self.u32()? }
            }
            0x12 | 0x13 | 0x15 => return self.err(format!("unsupported: opcode {code:#04x} (tail calls)")),
            0x14 | 0xd3..=0xd6 => {
                return self.err(format!("unsupported: opcode {code:#04x} (typed function references)"));
            }
            0x1a => Op::Drop,
            0x1b => Op::Select(None),
            0x1c => {
                if self.u32()? != 1 {
                    return self.err("a typed select with other than one type");
                }
                Op::Select(Some(self.valtype()?))
            }
            0x20 => Op::LocalGet(self.u32()?),
            0x21 => Op::LocalSet(self.u32()?),
            0x22 => Op::LocalTee(self.u32()?),
            0x23 => Op::GlobalGet(self.u32()?),
            0x24 => Op::GlobalSet(self.u32()?),
            0x25 => Op::TableGet(self.u32()?),
            0x26 => Op::TableSet(self.u32()?),
            0x28..=0x35 => Op::Load(code, self.memarg()?),
            0x36..=0x3e => Op::Store(code, self.memarg()?),
            0x3f => {
                self.zero_byte("memory.size")?;
                Op::MemorySize
            }
            0x40 => {
                self.zero_byte("memory.grow")?;
                Op::MemoryGrow
            }
            0x41 => Op::I32Const(self.sleb(32)? as i32),
            0x42 => Op::I64Const(self.sleb(64)?),
            0x43 => Op::F32Const(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes"))),
            0x44 => Op::F64Const(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes"))),
            0x45..=0xc4 => Op::Num(code),
            0xd0 => Op::RefNull(self.reftype()?),
            0xd1 => Op::RefIsNull,
            0xd2 => Op::RefFunc(self.u32()?),
            0xfb => return self.err("unsupported: the 0xfb instructions (GC)"),
            0xfc => {
                let sub = self.u32()?;
                match sub {
                    0..=7 => Op::TruncSat(sub as u8),
                    8 => {
                        let seg = self.u32()?;
                        self.zero_byte("memory.init")?;
                        Op::MemoryInit(seg)
                    }
                    9 => Op::DataDrop(self.u32()?),
                    10 => {
                        self.zero_byte("memory.copy")?;
                        self.zero_byte("memory.copy")?;
                        Op::MemoryCopy
                    }
                    11 => {
                        self.zero_byte("memory.fill")?;
                        Op::MemoryFill
                    }
                    12 => {
                        let elem = self.u32()?;
                        Op::TableInit { elem, table: self.u32()? }
                    }
                    13 => Op::ElemDrop(self.u32()?),
                    14 => {
                        let dst = self.u32()?;
                        Op::TableCopy { dst, src: self.u32()? }
                    }
                    15 => Op::TableGrow(self.u32()?),
                    16 => Op::TableSize(self.u32()?),
                    17 => Op::TableFill(self.u32()?),
                    _ => return self.err(format!("unknown instruction 0xfc {sub}")),
                }
            }
            0xfd => return self.err("unsupported: SIMD instructions (prefix 0xfd)"),
            0xfe => return self.err("unsupported: atomic instructions (threads, prefix 0xfe)"),
            _ => return self.err(format!("unknown opcode {code:#04x}")),
        })
    }

    /// A constant expression, up to and with its `end`.
    fn const_expr(&mut self) -> Res<ConstExpr> {
        let mut ops = vec![];
        loop {
            let op = self.op()?;
            match op {
                Op::End => return Ok(ConstExpr(ops)),
                Op::I32Const(_)
                | Op::I64Const(_)
                | Op::F32Const(_)
                | Op::F64Const(_)
                | Op::RefNull(_)
                | Op::RefFunc(_)
                | Op::GlobalGet(_)
                // The extended constant expressions.
                | Op::Num(0x6a | 0x6b | 0x6c | 0x7c | 0x7d | 0x7e) => ops.push(op),
                _ => return self.err(format!("{op:?} in a constant expression")),
            }
        }
    }
}

/// Decodes a WebAssembly binary.
pub fn decode(bytes: &[u8]) -> Result<WasmModule, Error> {
    let mut r = Reader::new(bytes, 0);
    if r.take(4).ok() != Some(b"\0asm") {
        return Err(Error::new("not a WebAssembly module: the magic number \\0asm is missing"));
    }
    let version = r.take(4)?;
    if version != [1, 0, 0, 0] {
        if version[2..] == [1, 0] {
            return Err(Error::new("unsupported: a WebAssembly component (the component model)"));
        }
        return Err(Error::new(format!("unsupported binary version {version:?}")));
    }
    let mut m = WasmModule::default();
    let mut last_id = 0u8;
    let mut function_count: Option<u32> = None;
    let mut data_count: Option<u32> = None;
    // The order of the known sections; the data count comes before the code.
    let rank = |id: u8| match id {
        12 => 95,
        10 => 100,
        11 => 110,
        id => id as u32 * 10,
    };
    while !r.done() {
        let id = r.u8()?;
        let size = r.u32()? as usize;
        let start = r.pos;
        let body = r.take(size)?;
        let mut s = Reader::new(body, start);
        if id != 0 {
            if id > 12 {
                return Err(Error::new(match id {
                    13 => "unsupported: the tag section (exceptions)".to_string(),
                    _ => format!("at offset {:#x}: unknown section {id}", start),
                }));
            }
            if last_id != 0 && rank(id) <= rank(last_id) {
                return s.err(format!("section {id} out of order"));
            }
            last_id = id;
        }
        match id {
            0 => {
                let name = s.name()?;
                if name == "name" {
                    // A broken name section is ignored, as custom sections may be.
                    let _ = read_names(&mut s, &mut m.names);
                }
                continue;
            }
            1 => {
                for _ in 0..s.count()? {
                    match s.u8()? {
                        0x60 => {}
                        0x4e | 0x4f | 0x50 | 0x5e | 0x5f => {
                            return s.err("unsupported: recursive or structured types (GC)");
                        }
                        b => return s.err(format!("a type that is not a function ({b:#04x})")),
                    }
                    let params = (0..s.count()?).map(|_| s.valtype()).collect::<Res<Vec<_>>>()?;
                    let results = (0..s.count()?).map(|_| s.valtype()).collect::<Res<Vec<_>>>()?;
                    m.types.push(FuncType { params, results });
                }
            }
            2 => {
                for _ in 0..s.count()? {
                    let module = s.name()?;
                    let name = s.name()?;
                    let kind = match s.u8()? {
                        0 => ImportKind::Func(s.u32()?),
                        1 => ImportKind::Table(s.table_type()?),
                        2 => ImportKind::Memory(s.memory_type()?),
                        3 => ImportKind::Global(s.global_type()?),
                        4 => return s.err("unsupported: an imported tag (exceptions)"),
                        b => return s.err(format!("bad import kind {b:#04x}")),
                    };
                    if let ImportKind::Func(t) = kind
                        && t as usize >= m.types.len()
                    {
                        return s.err(format!("{module}.{name}: no type {t}"));
                    }
                    m.imports.push(Import { module, name, kind });
                }
            }
            3 => {
                let n = s.count()?;
                for _ in 0..n {
                    let t = s.u32()?;
                    if t as usize >= m.types.len() {
                        return s.err(format!("no type {t}"));
                    }
                    m.functions.push(t);
                }
                function_count = Some(n);
            }
            4 => {
                for _ in 0..s.count()? {
                    if s.bytes.get(s.pos) == Some(&0x40) {
                        return s.err("unsupported: a table with an initializer (typed function references)");
                    }
                    m.tables.push(s.table_type()?);
                }
            }
            5 => {
                for _ in 0..s.count()? {
                    m.memories.push(s.memory_type()?);
                }
            }
            6 => {
                for _ in 0..s.count()? {
                    let ty = s.global_type()?;
                    let init = s.const_expr()?;
                    m.globals.push(Global { ty, init });
                }
            }
            7 => {
                for _ in 0..s.count()? {
                    let name = s.name()?;
                    let kind = match s.u8()? {
                        0 => ExportKind::Func,
                        1 => ExportKind::Table,
                        2 => ExportKind::Memory,
                        3 => ExportKind::Global,
                        4 => return s.err("unsupported: an exported tag (exceptions)"),
                        b => return s.err(format!("bad export kind {b:#04x}")),
                    };
                    let index = s.u32()?;
                    if m.exports.iter().any(|e| e.name == name) {
                        return s.err(format!("the export {name} appears twice"));
                    }
                    m.exports.push(Export { name, kind, index });
                }
            }
            8 => m.start = Some(s.u32()?),
            9 => {
                for _ in 0..s.count()? {
                    m.elems.push(read_elem(&mut s)?);
                }
            }
            10 => {
                let n = s.count()?;
                if Some(n) != function_count.or(Some(0)) {
                    return s.err(format!("{n} bodies for {} functions", function_count.unwrap_or(0)));
                }
                for i in 0..n {
                    let size = s.u32()? as usize;
                    let at = s.base + s.pos;
                    let body = s.take(size)?;
                    let mut b = Reader::new(body, at);
                    m.bodies.push(
                        read_body(&mut b).map_err(|e| {
                            Error::new(format!("function {}: {}", m.imported_functions() + i, e.message))
                        })?,
                    );
                }
            }
            11 => {
                let n = s.count()?;
                if data_count.is_some_and(|c| c != n) {
                    return s.err("the data count does not match the data section");
                }
                for _ in 0..n {
                    let mode = match s.u32()? {
                        0 => DataMode::Active { memory: 0, offset: s.const_expr()? },
                        1 => DataMode::Passive,
                        2 => {
                            let memory = s.u32()?;
                            DataMode::Active { memory, offset: s.const_expr()? }
                        }
                        b => return s.err(format!("bad data segment flags {b}")),
                    };
                    let len = s.u32()? as usize;
                    let bytes = s.take(len)?.to_vec();
                    m.data.push(DataSegment { mode, bytes });
                }
            }
            12 => data_count = Some(s.u32()?),
            _ => unreachable!(),
        }
        if !s.done() {
            return s.err(format!("{} bytes left at the end of section {id}", s.bytes.len() - s.pos));
        }
    }
    if m.bodies.len() != m.functions.len() {
        return Err(Error::new(format!("{} functions declared, {} bodies", m.functions.len(), m.bodies.len())));
    }
    if data_count.is_some_and(|c| c as usize != m.data.len()) {
        return Err(Error::new("the data count does not match the data section"));
    }
    Ok(m)
}

fn read_names(s: &mut Reader, names: &mut HashMap<u32, String>) -> Res<()> {
    while !s.done() {
        let id = s.u8()?;
        let size = s.u32()? as usize;
        let body = s.take(size)?;
        if id == 1 {
            let mut r = Reader::new(body, 0);
            for _ in 0..r.count()? {
                let idx = r.u32()?;
                let name = r.name()?;
                names.insert(idx, name);
            }
        }
    }
    Ok(())
}

fn read_elem(s: &mut Reader) -> Res<Elem> {
    let flags = s.u32()?;
    if flags > 7 {
        return s.err(format!("bad element segment flags {flags}"));
    }
    let mode = match flags {
        0 | 4 => ElemMode::Active { table: 0, offset: s.const_expr()? },
        2 | 6 => {
            let table = s.u32()?;
            ElemMode::Active { table, offset: s.const_expr()? }
        }
        1 | 5 => ElemMode::Passive,
        _ => ElemMode::Declarative,
    };
    let exprs = flags & 4 != 0;
    // The kind (functions) or the type, except in the short forms 0 and 4.
    let ty = match flags {
        0 | 4 => ValType::FuncRef,
        _ if exprs => s.reftype()?,
        _ => match s.u8()? {
            0 => ValType::FuncRef,
            b => return s.err(format!("bad element kind {b:#04x}")),
        },
    };
    let n = s.count()?;
    let mut items = Vec::with_capacity(n as usize);
    for _ in 0..n {
        items.push(if exprs { s.const_expr()? } else { ConstExpr(vec![Op::RefFunc(s.u32()?)]) });
    }
    Ok(Elem { ty, mode, items })
}

/// Total locals a function may have; engines use the same bound.
const MAX_LOCALS: u64 = 50_000;

fn read_body(r: &mut Reader) -> Res<Body> {
    let mut locals = vec![];
    let mut total: u64 = 0;
    for _ in 0..r.count()? {
        let n = r.u32()?;
        total += n as u64;
        if total > MAX_LOCALS {
            return r.err(format!("more than {MAX_LOCALS} locals"));
        }
        let t = r.valtype()?;
        locals.extend(std::iter::repeat_n(t, n as usize));
    }
    let mut ops = vec![];
    let mut depth = 0usize;
    loop {
        let op = r.op()?;
        match op {
            Op::Block(_) | Op::Loop(_) | Op::If(_) => depth += 1,
            Op::End if depth == 0 => {
                ops.push(op);
                break;
            }
            Op::End => depth -= 1,
            _ => {}
        }
        ops.push(op);
    }
    if !r.done() {
        return r.err("bytes after the end of the function");
    }
    Ok(Body { locals, ops })
}
