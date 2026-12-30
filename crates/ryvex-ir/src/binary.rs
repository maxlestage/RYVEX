//! A compact binary form of functions and data objects, exact to the last
//! bit: what a function is in memory (its arena with the instructions in no
//! block, the numbers of its values, the bits of its float constants) is
//! what is read back. Builds that reuse earlier work keep functions in this
//! form, and their fingerprints ([`crate::fingerprint`]) hash it.
//!
//! The form belongs to one version of RYVEX: it is not an exchange format.

use crate::*;

/// Appends the bytes of the form.
#[derive(Default)]
pub struct Writer {
    pub bytes: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    pub fn u8(&mut self, x: u8) {
        self.bytes.push(x);
    }

    pub fn bool(&mut self, x: bool) {
        self.bytes.push(x as u8);
    }

    /// An unsigned number, 7 bits per byte (LEB128).
    pub fn uint(&mut self, mut x: u64) {
        loop {
            let byte = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                self.bytes.push(byte);
                return;
            }
            self.bytes.push(byte | 0x80);
        }
    }

    /// A signed number, zigzag then LEB128.
    pub fn int(&mut self, x: i64) {
        self.uint(((x << 1) ^ (x >> 63)) as u64);
    }

    pub fn raw(&mut self, b: &[u8]) {
        self.uint(b.len() as u64);
        self.bytes.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.raw(s.as_bytes());
    }

    pub fn opt_str(&mut self, s: Option<&str>) {
        match s {
            None => self.u8(0),
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
        }
    }

    fn ty(&mut self, t: Type) {
        self.u8(t.index());
    }

    pub fn opt_ty(&mut self, t: Option<Type>) {
        match t {
            None => self.u8(0xff),
            Some(t) => self.ty(t),
        }
    }

    fn types(&mut self, ts: &[Type]) {
        self.uint(ts.len() as u64);
        ts.iter().for_each(|&t| self.ty(t));
    }

    fn value(&mut self, v: Value) {
        self.uint(v.0 as u64);
    }

    fn values(&mut self, vs: &[Value]) {
        self.uint(vs.len() as u64);
        vs.iter().for_each(|&v| self.value(v));
    }

    fn block(&mut self, b: Block) {
        self.uint(b.0 as u64);
    }
}

/// Reads the bytes of the form.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

/// The bytes are not those of the form: damaged, or of another version.
fn bad() -> Error {
    Error::new("not a function in the binary form of this version of RYVEX")
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, pos: 0 }
    }

    pub fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    pub fn u8(&mut self) -> Result<u8> {
        let b = *self.bytes.get(self.pos).ok_or_else(bad)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad()),
        }
    }

    pub fn uint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            x |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(x);
            }
        }
        Err(bad())
    }

    pub fn int(&mut self) -> Result<i64> {
        let z = self.uint()?;
        Ok(((z >> 1) as i64) ^ -((z & 1) as i64))
    }

    /// A count of things that each take a byte at least: never more than
    /// the bytes left, so that damaged bytes allocate nothing large.
    pub fn count(&mut self) -> Result<usize> {
        let n = self.uint()?;
        if n > (self.bytes.len() - self.pos) as u64 {
            return Err(bad());
        }
        Ok(n as usize)
    }

    pub fn raw(&mut self) -> Result<&'a [u8]> {
        let n = self.count()?;
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn str(&mut self) -> Result<String> {
        String::from_utf8(self.raw()?.to_vec()).map_err(|_| bad())
    }

    pub fn opt_str(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            _ => Err(bad()),
        }
    }

    fn ty(&mut self) -> Result<Type> {
        Type::from_index(self.u8()?).ok_or_else(bad)
    }

    fn opt_ty(&mut self) -> Result<Option<Type>> {
        let b = self.u8()?;
        if b == 0xff { Ok(None) } else { Type::from_index(b).map(Some).ok_or_else(bad) }
    }

    fn types(&mut self) -> Result<Vec<Type>> {
        let n = self.count()?;
        (0..n).map(|_| self.ty()).collect()
    }

    fn value(&mut self) -> Result<Value> {
        u32::try_from(self.uint()?).map(Value).map_err(|_| bad())
    }

    fn values(&mut self) -> Result<Vec<Value>> {
        let n = self.count()?;
        (0..n).map(|_| self.value()).collect()
    }

    fn block(&mut self) -> Result<Block> {
        u32::try_from(self.uint()?).map(Block).map_err(|_| bad())
    }

    fn named<T: Copy>(&mut self, all: &[T]) -> Result<T> {
        all.get(self.u8()? as usize).copied().ok_or_else(bad)
    }
}

fn index_of<T: PartialEq>(all: &[T], x: &T) -> u8 {
    all.iter().position(|y| y == x).expect("every variant is in ALL") as u8
}

fn write_clause(w: &mut Writer, c: &Clause) {
    match c {
        Clause::Catch(t) => {
            w.u8(0);
            w.opt_str(t.as_deref());
        }
        Clause::Filter(list) => {
            w.u8(1);
            w.uint(list.len() as u64);
            list.iter().for_each(|t| w.str(t));
        }
        Clause::State(s) => {
            w.u8(2);
            w.uint(*s as u64);
        }
    }
}

fn read_clause(r: &mut Reader) -> Result<Clause> {
    match r.u8()? {
        0 => Ok(Clause::Catch(r.opt_str()?)),
        1 => {
            let n = r.count()?;
            Ok(Clause::Filter((0..n).map(|_| r.str()).collect::<Result<_>>()?))
        }
        2 => Ok(Clause::State(read_u32(r)?)),
        _ => Err(bad()),
    }
}

/// Writes a clause of a landing pad (for the tables of unwinding kept with
/// machine code).
pub fn write_clauses(w: &mut Writer, clauses: &[Clause]) {
    w.uint(clauses.len() as u64);
    clauses.iter().for_each(|c| write_clause(w, c));
}

fn write_conv(w: &mut Writer, conv: Conv) {
    w.u8(match conv {
        Conv::C => 0,
        Conv::Swift => 1,
        Conv::Win64 => 2,
        Conv::SysV => 3,
        Conv::Regparm(n) => 3 + n.clamp(1, 3),
    });
}

fn read_conv(r: &mut Reader) -> Result<Conv> {
    Ok(match r.u8()? {
        0 => Conv::C,
        1 => Conv::Swift,
        2 => Conv::Win64,
        3 => Conv::SysV,
        n @ 4..=6 => Conv::Regparm(n - 3),
        _ => return Err(bad()),
    })
}

/// Reads what [`write_clauses`] wrote.
pub fn read_clauses(r: &mut Reader) -> Result<Vec<Clause>> {
    let n = r.count()?;
    (0..n).map(|_| read_clause(r)).collect()
}

fn write_place(w: &mut Writer, p: &AsmPlace) {
    match p {
        AsmPlace::Class(c) => {
            w.u8(0);
            w.u8(index_of(AsmClass::ALL, c));
        }
        AsmPlace::Fixed(r) => {
            w.u8(1);
            w.str(r);
        }
        AsmPlace::Constant(takes) => {
            w.u8(2);
            w.uint(takes.len() as u64);
            for c in takes {
                match c {
                    AsmConstant::Range(min, max) => {
                        w.u8(0);
                        w.int(*min);
                        w.int(*max);
                    }
                    AsmConstant::Symbol => w.u8(1),
                    AsmConstant::Logical(bits) => {
                        w.u8(2);
                        w.u8(*bits);
                    }
                    AsmConstant::Move(bits) => {
                        w.u8(3);
                        w.u8(*bits);
                    }
                    AsmConstant::Add => w.u8(4),
                    AsmConstant::Sub => w.u8(5),
                }
            }
        }
    }
}

fn read_place(r: &mut Reader) -> Result<AsmPlace> {
    match r.u8()? {
        0 => Ok(AsmPlace::Class(r.named(AsmClass::ALL)?)),
        1 => Ok(AsmPlace::Fixed(r.str()?)),
        2 => {
            let n = r.count()?;
            let takes = (0..n).map(|_| {
                Ok(match r.u8()? {
                    0 => AsmConstant::Range(r.int()?, r.int()?),
                    1 => AsmConstant::Symbol,
                    2 => AsmConstant::Logical(r.u8()?),
                    3 => AsmConstant::Move(r.u8()?),
                    4 => AsmConstant::Add,
                    5 => AsmConstant::Sub,
                    _ => return Err(bad()),
                })
            });
            Ok(AsmPlace::Constant(takes.collect::<Result<_>>()?))
        }
        _ => Err(bad()),
    }
}

fn write_asm(w: &mut Writer, asm: &Asm) {
    w.str(&asm.template);
    w.u8(asm.intel as u8 | (asm.volatile as u8) << 1 | (asm.memory as u8) << 2 | (asm.anywhere as u8) << 3);
    w.uint(asm.operands.len() as u64);
    for o in &asm.operands {
        match o {
            AsmOperand::Out { ty, place, early } => {
                w.u8(if *early { 1 } else { 0 });
                w.ty(*ty);
                write_place(w, place);
            }
            AsmOperand::In { value, place } => {
                w.u8(2);
                w.value(*value);
                write_place(w, place);
            }
            AsmOperand::Tied { value, to } => {
                w.u8(3);
                w.value(*value);
                w.uint(*to as u64);
            }
            AsmOperand::Mem { addr, offset } => {
                w.u8(4);
                w.value(*addr);
                w.int(*offset as i64);
            }
        }
    }
    w.uint(asm.clobbers.len() as u64);
    asm.clobbers.iter().for_each(|c| w.str(c));
}

fn read_asm(r: &mut Reader) -> Result<Asm> {
    let template = r.str()?;
    let flags = r.u8()?;
    if flags > 15 {
        return Err(bad());
    }
    let n = r.count()?;
    let mut operands = vec![];
    for _ in 0..n {
        operands.push(match r.u8()? {
            early @ (0 | 1) => AsmOperand::Out { ty: r.ty()?, place: read_place(r)?, early: early == 1 },
            2 => AsmOperand::In { value: r.value()?, place: read_place(r)? },
            3 => AsmOperand::Tied { value: r.value()?, to: read_u32(r)? },
            4 => AsmOperand::Mem { addr: r.value()?, offset: read_i32(r)? },
            _ => return Err(bad()),
        });
    }
    let n = r.count()?;
    let clobbers = (0..n).map(|_| r.str()).collect::<Result<_>>()?;
    let (intel, volatile, memory, anywhere) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0);
    Ok(Asm { template, intel, volatile, memory, anywhere, operands, clobbers })
}

/// Writes an instruction (its operands as they are).
pub fn write_inst(w: &mut Writer, inst: &Inst) {
    match inst {
        Inst::Param(n) => {
            w.u8(0);
            w.uint(*n as u64);
        }
        Inst::Iconst(x) => {
            w.u8(1);
            w.uint(*x);
        }
        Inst::Fconst(x) => {
            w.u8(2);
            // The bits: every NaN is kept as it is.
            w.bytes.extend_from_slice(&x.to_bits().to_le_bytes());
        }
        Inst::Bin(op, a, b, wrap) => {
            // Without flags as before them; with them, another code and
            // their bits after the operands.
            w.u8(if wrap.is_none() { 3 } else { 40 });
            w.u8(index_of(BinOp::ALL, op));
            w.value(*a);
            w.value(*b);
            if !wrap.is_none() {
                w.u8(wrap.bits());
            }
        }
        Inst::Unary(op, a) => {
            w.u8(4);
            w.u8(index_of(UnOp::ALL, op));
            w.value(*a);
        }
        Inst::Icmp(c, a, b) => {
            w.u8(5);
            w.u8(index_of(ICond::ALL, c));
            w.value(*a);
            w.value(*b);
        }
        Inst::Fcmp(c, a, b) => {
            w.u8(6);
            w.u8(index_of(FCond::ALL, c));
            w.value(*a);
            w.value(*b);
        }
        Inst::Cast(op, a) => {
            w.u8(7);
            w.u8(index_of(CastOp::ALL, op));
            w.value(*a);
        }
        Inst::Select(c, a, b) => {
            w.u8(8);
            w.value(*c);
            w.value(*a);
            w.value(*b);
        }
        Inst::Load(a, off) => {
            w.u8(9);
            w.value(*a);
            w.int(*off as i64);
        }
        Inst::Store(v, a, off) => {
            w.u8(10);
            w.value(*v);
            w.value(*a);
            w.int(*off as i64);
        }
        Inst::Slot { size, align } => {
            w.u8(11);
            w.uint(*size as u64);
            w.uint(*align as u64);
        }
        Inst::Addr(s) => {
            w.u8(12);
            w.str(s);
        }
        Inst::Call(s, args, sret) => {
            w.u8(13);
            w.str(s);
            w.values(args);
            w.bool(*sret);
        }
        Inst::CallInd(p, args, sret) => {
            w.u8(14);
            w.value(*p);
            w.values(args);
            w.bool(*sret);
        }
        Inst::CallAs(conv, callee, args, sret) => {
            w.u8(15);
            write_conv(w, *conv);
            match callee {
                Callee::Symbol(s) => {
                    w.u8(0);
                    w.str(s);
                }
                Callee::Value(v) => {
                    w.u8(1);
                    w.value(*v);
                }
            }
            w.values(args);
            w.bool(*sret);
        }
        Inst::Phi(incoming) => {
            w.u8(16);
            w.uint(incoming.len() as u64);
            for &(b, v) in incoming {
                w.block(b);
                w.value(v);
            }
        }
        Inst::Sys(op, args) => {
            w.u8(17);
            w.u8(index_of(SysOp::ALL, op));
            w.values(args);
        }
        Inst::Copy(v) => {
            w.u8(18);
            w.value(*v);
        }
        Inst::Result(v, n) => {
            w.u8(19);
            w.value(*v);
            w.uint(*n as u64);
        }
        Inst::RetExtra(n, v) => {
            w.u8(20);
            w.uint(*n as u64);
            w.value(*v);
        }
        Inst::LandingPad { cleanup, clauses } => {
            w.u8(21);
            w.bool(*cleanup);
            write_clauses(w, clauses);
        }
        Inst::TypeId(s) => {
            w.u8(22);
            w.str(s);
        }
        Inst::Nop => w.u8(23),
        Inst::Alloca(size, align) => {
            w.u8(24);
            w.value(*size);
            w.uint(*align as u64);
        }
        Inst::StackSave => w.u8(25),
        Inst::StackArgs(n) => {
            w.u8(28);
            w.uint(*n as u64);
        }
        Inst::StackRestore(level) => {
            w.u8(26);
            w.value(*level);
        }
        Inst::VConst(bytes) => {
            w.u8(29);
            w.raw(vector_bytes(bytes));
        }
        Inst::VBin(op, a, b) => {
            w.u8(30);
            w.u8(index_of(BinOp::ALL, op));
            w.value(*a);
            w.value(*b);
        }
        Inst::VIcmp(c, a, b) => {
            w.u8(31);
            w.u8(index_of(ICond::ALL, c));
            w.value(*a);
            w.value(*b);
        }
        Inst::VFcmp(c, a, b) => {
            w.u8(32);
            w.u8(index_of(FCond::ALL, c));
            w.value(*a);
            w.value(*b);
        }
        Inst::VSplat(a) => {
            w.u8(33);
            w.value(*a);
        }
        Inst::VExtract(a, n) => {
            w.u8(34);
            w.value(*a);
            w.u8(*n);
        }
        Inst::VInsert(a, x, n) => {
            w.u8(35);
            w.value(*a);
            w.value(*x);
            w.u8(*n);
        }
        Inst::VShuffle(a, b, picks) => {
            w.u8(36);
            w.value(*a);
            w.value(*b);
            w.raw(vector_bytes(picks));
        }
        Inst::VHalf(a, n) => {
            w.u8(37);
            w.value(*a);
            w.u8(*n);
        }
        Inst::VConcat(a, b) => {
            w.u8(38);
            w.value(*a);
            w.value(*b);
        }
        Inst::Fma(op, a, b, c) => {
            w.u8(39);
            w.u8(index_of(FmaOp::ALL, op));
            w.value(*a);
            w.value(*b);
            w.value(*c);
        }
        Inst::Asm(asm) => {
            w.u8(41);
            write_asm(w, asm);
        }
        Inst::Debug(var, what) => {
            w.u8(27);
            w.uint(*var as u64);
            match what {
                DebugValue::Addr(v) => {
                    w.u8(0);
                    w.value(*v);
                }
                DebugValue::Value(v) => {
                    w.u8(1);
                    w.value(*v);
                }
                DebugValue::Const(t, bits) => {
                    w.u8(2);
                    w.ty(*t);
                    w.uint(*bits);
                }
                DebugValue::Unknown => w.u8(3),
                DebugValue::Out => w.u8(4),
                DebugValue::Declared => w.u8(5),
                DebugValue::Line(line, column) => {
                    w.u8(6);
                    w.uint(*line as u64);
                    w.uint(*column as u64);
                }
            }
        }
    }
}

fn read_u32(r: &mut Reader) -> Result<u32> {
    u32::try_from(r.uint()?).map_err(|_| bad())
}

fn read_i32(r: &mut Reader) -> Result<i32> {
    i32::try_from(r.int()?).map_err(|_| bad())
}

fn read_inst(r: &mut Reader) -> Result<Inst> {
    Ok(match r.u8()? {
        0 => Inst::Param(read_u32(r)?),
        1 => Inst::Iconst(r.uint()?),
        2 => {
            let mut b = [0u8; 8];
            for x in &mut b {
                *x = r.u8()?;
            }
            Inst::Fconst(f64::from_bits(u64::from_le_bytes(b)))
        }
        3 => Inst::Bin(r.named(BinOp::ALL)?, r.value()?, r.value()?, Wrap::NONE),
        40 => {
            let (op, a, b) = (r.named(BinOp::ALL)?, r.value()?, r.value()?);
            match Wrap::from_bits(r.u8()?) {
                Some(w) if !w.is_none() => Inst::Bin(op, a, b, w),
                _ => return Err(bad()),
            }
        }
        4 => Inst::Unary(r.named(UnOp::ALL)?, r.value()?),
        5 => Inst::Icmp(r.named(ICond::ALL)?, r.value()?, r.value()?),
        6 => Inst::Fcmp(r.named(FCond::ALL)?, r.value()?, r.value()?),
        7 => Inst::Cast(r.named(CastOp::ALL)?, r.value()?),
        8 => Inst::Select(r.value()?, r.value()?, r.value()?),
        9 => Inst::Load(r.value()?, read_i32(r)?),
        10 => Inst::Store(r.value()?, r.value()?, read_i32(r)?),
        11 => Inst::Slot { size: read_u32(r)?, align: read_u32(r)? },
        12 => Inst::Addr(r.str()?),
        13 => Inst::Call(r.str()?, r.values()?, r.bool()?),
        14 => Inst::CallInd(r.value()?, r.values()?, r.bool()?),
        15 => {
            let conv = read_conv(r)?;
            let callee = match r.u8()? {
                0 => Callee::Symbol(r.str()?),
                1 => Callee::Value(r.value()?),
                _ => return Err(bad()),
            };
            Inst::CallAs(conv, callee, r.values()?, r.bool()?)
        }
        16 => {
            let n = r.count()?;
            Inst::Phi((0..n).map(|_| Ok((r.block()?, r.value()?))).collect::<Result<_>>()?)
        }
        17 => Inst::Sys(r.named(SysOp::ALL)?, r.values()?),
        18 => Inst::Copy(r.value()?),
        19 => Inst::Result(r.value()?, read_u32(r)?),
        20 => Inst::RetExtra(read_u32(r)?, r.value()?),
        21 => Inst::LandingPad { cleanup: r.bool()?, clauses: read_clauses(r)? },
        22 => Inst::TypeId(r.str()?),
        23 => Inst::Nop,
        24 => Inst::Alloca(r.value()?, read_u32(r)?),
        25 => Inst::StackSave,
        28 => Inst::StackArgs(read_u32(r)?),
        26 => Inst::StackRestore(r.value()?),
        27 => {
            let var = read_u32(r)?;
            let what = match r.u8()? {
                0 => DebugValue::Addr(r.value()?),
                1 => DebugValue::Value(r.value()?),
                2 => DebugValue::Const(r.ty()?, r.uint()?),
                3 => DebugValue::Unknown,
                4 => DebugValue::Out,
                5 => DebugValue::Declared,
                6 => DebugValue::Line(read_u32(r)?, read_u32(r)?),
                _ => return Err(bad()),
            };
            Inst::Debug(var, what)
        }
        29 => Inst::VConst(read_vector_bytes(r)?),
        30 => Inst::VBin(r.named(BinOp::ALL)?, r.value()?, r.value()?),
        31 => Inst::VIcmp(r.named(ICond::ALL)?, r.value()?, r.value()?),
        32 => Inst::VFcmp(r.named(FCond::ALL)?, r.value()?, r.value()?),
        33 => Inst::VSplat(r.value()?),
        34 => Inst::VExtract(r.value()?, r.u8()?),
        35 => Inst::VInsert(r.value()?, r.value()?, r.u8()?),
        36 => Inst::VShuffle(r.value()?, r.value()?, read_vector_bytes(r)?),
        37 => Inst::VHalf(r.value()?, r.u8()?),
        38 => Inst::VConcat(r.value()?, r.value()?),
        41 => Inst::Asm(Box::new(read_asm(r)?)),
        39 => Inst::Fma(r.named(FmaOp::ALL)?, r.value()?, r.value()?, r.value()?),
        _ => return Err(bad()),
    })
}

/// The bytes of a vector constant or of the picks of a shuffle, as the
/// binary form keeps them: 16, unless one past them is set (those of 32
/// bytes, whose high half is not 0).
fn vector_bytes(bytes: &[u8; 32]) -> &[u8] {
    if bytes[16..].iter().all(|&b| b == 0) { &bytes[..16] } else { bytes }
}

fn read_vector_bytes(r: &mut Reader) -> Result<[u8; 32]> {
    let raw = r.raw()?;
    if raw.len() != 16 && raw.len() != 32 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    out[..raw.len()].copy_from_slice(raw);
    Ok(out)
}

/// Writes the end of a block.
pub fn write_term(w: &mut Writer, t: &Term) {
    match t {
        Term::Ret(v) => {
            w.u8(0);
            match v {
                None => w.u8(0),
                Some(v) => {
                    w.u8(1);
                    w.value(*v);
                }
            }
        }
        Term::Jump(b) => {
            w.u8(1);
            w.block(*b);
        }
        Term::Br(c, a, b) => {
            w.u8(2);
            w.value(*c);
            w.block(*a);
            w.block(*b);
        }
        Term::Switch(v, cases, default) => {
            w.u8(3);
            w.value(*v);
            w.uint(cases.len() as u64);
            for &(x, b) in cases {
                w.uint(x);
                w.block(b);
            }
            w.block(*default);
        }
        Term::Trap => w.u8(4),
        Term::Unreachable => w.u8(7),
        Term::Invoke(a, b) => {
            w.u8(5);
            w.block(*a);
            w.block(*b);
        }
        Term::Resume(v) => {
            w.u8(6);
            w.value(*v);
        }
    }
}

fn read_term(r: &mut Reader) -> Result<Term> {
    Ok(match r.u8()? {
        0 => Term::Ret(match r.u8()? {
            0 => None,
            1 => Some(r.value()?),
            _ => return Err(bad()),
        }),
        1 => Term::Jump(r.block()?),
        2 => Term::Br(r.value()?, r.block()?, r.block()?),
        3 => {
            let v = r.value()?;
            let n = r.count()?;
            let cases = (0..n).map(|_| Ok((r.uint()?, r.block()?))).collect::<Result<_>>()?;
            Term::Switch(v, cases, r.block()?)
        }
        4 => Term::Trap,
        5 => Term::Invoke(r.block()?, r.block()?),
        6 => Term::Resume(r.value()?),
        7 => Term::Unreachable,
        _ => return Err(bad()),
    })
}

pub fn write_linkage(w: &mut Writer, l: Linkage) {
    w.u8(match l {
        Linkage::Export => 0,
        Linkage::Local => 1,
        Linkage::Weak => 2,
        Linkage::Once => 3,
    });
}

pub fn read_linkage(r: &mut Reader) -> Result<Linkage> {
    match r.u8()? {
        0 => Ok(Linkage::Export),
        1 => Ok(Linkage::Local),
        2 => Ok(Linkage::Weak),
        3 => Ok(Linkage::Once),
        _ => Err(bad()),
    }
}

/// The signature and the attributes of a function: everything but its body.
pub fn write_signature(w: &mut Writer, f: &Function) {
    w.str(&f.name);
    write_linkage(w, f.linkage);
    w.types(&f.params);
    w.opt_ty(f.ret);
    w.types(&f.extra_rets);
    w.bool(f.sret);
    w.uint(f.quads.len() as u64);
    for &q in &f.quads {
        w.uint(q as u64);
    }
    w.uint(f.noalias.len() as u64);
    for &k in &f.noalias {
        w.uint(k as u64);
    }
    w.uint(f.nonnull.len() as u64);
    for &k in &f.nonnull {
        w.uint(k as u64);
    }
    w.bool(f.quad_ret);
    write_conv(w, f.conv);
    w.opt_str(f.personality.as_deref());
    let inline = match f.inline {
        Inline::Auto => 0,
        Inline::Never => 1,
        Inline::Always => 2,
        Inline::Hint => 3,
    };
    let section = if f.section.is_some() { SECTION } else { 0 };
    let align = if f.code_align != 0 { CODE_ALIGN } else { 0 };
    let cpu = if f.cpu.is_some() { CPU } else { 0 };
    let siblings = SIBLINGS * f.siblings as u8;
    w.u8(inline | if f.strict_float { STRICT_FLOAT } else { 0 } | siblings | section | align | cpu);
    w.u8(f.protect.code());
    if let Some(s) = &f.section {
        w.str(s);
    }
    if f.code_align != 0 {
        w.uint(f.code_align as u64);
    }
    if let Some(names) = &f.cpu {
        w.str(names);
    }
    // One byte, 0, for the functions with nothing at their start.
    let patchable = f.entry.patchable();
    w.u8(u8::from(patchable) | u8::from(f.entry.fentry) << 1 | u8::from(f.part.is_some()) << 2);
    if patchable {
        w.uint(f.entry.before as u64);
        w.uint(f.entry.after as u64);
    }
    if let Some(part) = &f.part {
        w.str(&part.whole);
        w.uint(part.params.len() as u64);
        part.params.iter().for_each(|k| w.uint(k.map_or(0, |k| u64::from(k) + 1)));
    }
}

/// The bit of [`Function::strict_float`] in the byte of
/// [`Function::inline`]: the functions without it are written as before.
const STRICT_FLOAT: u8 = 4;

/// The bit of a function that names its section ([`Function::section`]) in
/// the same byte: the name follows the attributes.
const SECTION: u8 = 8;

/// The bit of a function that asks for an alignment
/// ([`Function::code_align`]) in the same byte: it follows the section.
const CODE_ALIGN: u8 = 16;

/// The bit of a function with extensions of its own ([`Function::cpu`]) in
/// the same byte: their names follow the alignment.
const CPU: u8 = 32;

/// The first of the two bits of [`Function::siblings`] in the same byte.
const SIBLINGS: u8 = 64;

/// What a function says of funclets ([`crate::funclets`]).
pub fn write_funclets(w: &mut Writer, f: &Function) {
    use crate::funclets::To;
    w.bool(f.funclets.is_some());
    if let Some(all) = &f.funclets {
        w.uint(all.states.len() as u64);
        for s in &all.states {
            w.uint(s.to.map_or(0, |to| to as u64 + 1));
            w.opt_str(s.cleanup.as_deref());
        }
        w.uint(all.tries.len() as u64);
        for t in &all.tries {
            for x in [t.low, t.high, t.catch_high, t.handlers.len() as u32] {
                w.uint(x as u64);
            }
            for h in &t.handlers {
                w.uint(h.flags as u64);
                w.opt_str(h.ty.as_deref());
                w.uint(h.object.map_or(0, |at| at as u64 + 1));
                match &h.to {
                    To::Funclet(name) => {
                        w.u8(0);
                        w.str(name);
                    }
                    To::Here(n) => {
                        w.u8(1);
                        w.uint(*n as u64);
                    }
                }
            }
        }
    }
    w.bool(f.funclet.is_some());
    if let Some(of) = &f.funclet {
        w.str(&of.parent);
        w.opt_str(of.within.as_deref());
    }
}

/// Reads what [`write_funclets`] wrote.
fn read_funclets(r: &mut Reader, f: &mut Function) -> Result<()> {
    use crate::funclets::{Funclet, Funclets, Handler, State, To, Try};
    // A number plus one, 0 for none.
    let optional = |r: &mut Reader| -> Result<Option<u32>> {
        match r.uint()? {
            0 => Ok(None),
            n => u32::try_from(n - 1).map(Some).map_err(|_| bad()),
        }
    };
    if r.bool()? {
        let mut all = Funclets::default();
        for _ in 0..r.count()? {
            all.states.push(State { to: optional(r)?, cleanup: r.opt_str()? });
        }
        for _ in 0..r.count()? {
            let (low, high, catch_high) = (read_u32(r)?, read_u32(r)?, read_u32(r)?);
            let mut handlers = vec![];
            for _ in 0..r.count()? {
                let (flags, ty, object) = (read_u32(r)?, r.opt_str()?, optional(r)?);
                let to = match r.u8()? {
                    0 => To::Funclet(r.str()?),
                    1 => To::Here(read_u32(r)?),
                    _ => return Err(bad()),
                };
                handlers.push(Handler { flags, ty, object, to });
            }
            all.tries.push(Try { low, high, catch_high, handlers });
        }
        f.funclets = Some(Box::new(all));
    }
    if r.bool()? {
        f.funclet = Some(Box::new(Funclet { parent: r.str()?, within: r.opt_str()? }));
    }
    Ok(())
}

/// Writes a function, exactly.
pub fn write_function(w: &mut Writer, f: &Function) {
    write_signature(w, f);
    write_funclets(w, f);
    w.uint(f.insts.len() as u64);
    for d in &f.insts {
        w.opt_ty(d.ty);
        write_inst(w, &d.inst);
        w.uint(d.tag.bits());
        w.uint(d.align as u64);
        w.uint(d.hint as u64);
    }
    w.uint(f.blocks.len() as u64);
    for b in &f.blocks {
        w.values(&b.insts);
        write_term(w, &b.term);
    }
    // Twice the number of the calls inlined, plus 1 with lines of the source.
    let lines = f.has_lines();
    w.uint(f.inlined.len() as u64 * 2 + u64::from(lines));
    for c in &f.inlined {
        w.str(&c.callee);
        for x in [c.parent, c.line, c.column] {
            w.uint(x as u64);
        }
    }
    if lines {
        let sites = f.insts.iter().map(|d| d.site).chain(f.blocks.iter().map(|b| b.site));
        let mut last = Site::NONE;
        for s in sites {
            // Most are the one before.
            if (s.line, s.scope) == (last.line, last.scope) {
                w.uint(0);
                continue;
            }
            w.uint(1 + u64::from(s.line));
            w.uint(u64::from(s.scope));
            last = s;
        }
    }
}

/// Reads what [`write_function`] wrote. The function is not verified: it is
/// what was written.
pub fn read_function(r: &mut Reader) -> Result<Function> {
    let mut f = Function::new(r.str()?, vec![], None);
    f.linkage = read_linkage(r)?;
    f.params = r.types()?;
    f.ret = r.opt_ty()?;
    f.extra_rets = r.types()?;
    f.sret = r.bool()?;
    let n = r.uint()?;
    for _ in 0..n {
        f.quads.push(u32::try_from(r.uint()?).map_err(|_| bad())?);
    }
    let n = r.uint()?;
    for _ in 0..n {
        f.noalias.push(u32::try_from(r.uint()?).map_err(|_| bad())?);
    }
    let n = r.uint()?;
    for _ in 0..n {
        f.nonnull.push(u32::try_from(r.uint()?).map_err(|_| bad())?);
    }
    f.quad_ret = r.bool()?;
    f.conv = read_conv(r)?;
    f.personality = r.opt_str()?;
    let inline = r.u8()?;
    f.strict_float = inline & STRICT_FLOAT != 0;
    f.siblings = match inline / SIBLINGS {
        0 => Siblings::Unknown,
        1 => Siblings::Never,
        2 => Siblings::May,
        _ => return Err(bad()),
    };
    f.inline = match (inline % SIBLINGS) & !(STRICT_FLOAT | SECTION | CODE_ALIGN | CPU) {
        0 => Inline::Auto,
        1 => Inline::Never,
        2 => Inline::Always,
        3 => Inline::Hint,
        _ => return Err(bad()),
    };
    f.protect = StackProtect::from_code(r.u8()?).ok_or_else(bad)?;
    f.section = if inline & SECTION != 0 { Some(r.str()?) } else { None };
    f.code_align = if inline & CODE_ALIGN != 0 { read_u32(r)? } else { 0 };
    f.cpu = if inline & CPU != 0 { Some(r.str()?) } else { None };
    let entry = r.u8()?;
    if entry > 7 {
        return Err(bad());
    }
    f.entry.fentry = entry & 2 != 0;
    if entry & 1 != 0 {
        let mut count = || u16::try_from(r.uint()?).map_err(|_| bad());
        (f.entry.before, f.entry.after) = (count()?, count()?);
    }
    if entry & 4 != 0 {
        let whole = r.str()?;
        let mut params = vec![];
        for _ in 0..r.count()? {
            params.push(read_u32(r)?.checked_sub(1));
        }
        f.part = Some(Box::new(PartOf { whole, params }));
    }
    read_funclets(r, &mut f)?;
    let n = r.count()?;
    f.insts.reserve(n);
    for _ in 0..n {
        let ty = r.opt_ty()?;
        let inst = read_inst(r)?;
        let tag = TypeTag::from_bits(r.uint()?).ok_or_else(bad)?;
        let align = read_u32(r)?;
        let hint = read_u32(r)?;
        f.insts.push(InstData { inst, ty, tag, align, hint, site: Site::NONE });
    }
    let n = r.count()?;
    for _ in 0..n {
        let insts = r.values()?;
        let term = read_term(r)?;
        f.blocks.push(BlockData { insts, term, site: Site::NONE });
    }
    let n = r.count()?;
    let lines = n % 2 == 1;
    for _ in 0..n / 2 {
        let callee = r.str()?;
        let (parent, line, column) = (read_u32(r)?, read_u32(r)?, read_u32(r)?);
        f.inlined.push(InlinedCall { callee, parent, line, column });
    }
    // Every value a block names is one of the arena.
    let size = f.insts.len();
    if f.blocks.iter().flat_map(|b| &b.insts).any(|v| v.index() >= size) {
        return Err(bad());
    }
    if lines {
        let mut last = Site::NONE;
        let insts = f.insts.iter_mut().map(|d| &mut d.site);
        for site in insts.chain(f.blocks.iter_mut().map(|b| &mut b.site)) {
            if let Some(line) = r.uint()?.checked_sub(1) {
                last = Site { line: u32::try_from(line).map_err(|_| bad())?, scope: read_u32(r)? };
            }
            *site = last;
        }
    }
    Ok(f)
}

/// Writes a data object, exactly.
pub fn write_data(w: &mut Writer, d: &Data) {
    w.str(&d.name);
    write_linkage(w, d.linkage);
    w.bool(d.writable);
    w.uint(d.align as u64);
    w.raw(&d.bytes);
    w.uint(d.zeros);
    w.opt_str(d.section.as_deref());
    w.uint(d.relocs.len() as u64);
    for r in &d.relocs {
        w.uint(r.offset as u64);
        w.str(&r.symbol);
        w.int(r.addend);
        w.u8(match r.form {
            RelocForm::Abs64 => 0,
            RelocForm::Rel32 => 1,
            RelocForm::Abs32 => 2,
            RelocForm::Prel31 => 3,
            RelocForm::Needs => 4,
            RelocForm::ImageRel32 => 5,
            RelocForm::GotRel32 => 6,
        });
    }
}

/// Reads a data object [`write_data`] wrote.
pub fn read_data(r: &mut Reader) -> Result<Data> {
    let name = r.str()?;
    let linkage = read_linkage(r)?;
    let writable = r.bool()?;
    let align = u32::try_from(r.uint()?).map_err(|_| bad())?;
    let bytes = r.raw()?.to_vec();
    let zeros = r.uint()?;
    let section = r.opt_str()?;
    let n = r.count()?;
    let mut relocs = Vec::with_capacity(n);
    for _ in 0..n {
        let offset = u32::try_from(r.uint()?).map_err(|_| bad())?;
        let symbol = r.str()?;
        let addend = r.int()?;
        let form = match r.u8()? {
            0 => RelocForm::Abs64,
            1 => RelocForm::Rel32,
            2 => RelocForm::Abs32,
            3 => RelocForm::Prel31,
            4 => RelocForm::Needs,
            5 => RelocForm::ImageRel32,
            6 => RelocForm::GotRel32,
            _ => return Err(bad()),
        };
        relocs.push(Reloc { offset, symbol, addend, form });
    }
    Ok(Data { name, linkage, writable, align, bytes, zeros, section, relocs })
}

/// Writes an alias.
pub fn write_alias(w: &mut Writer, a: &Alias) {
    w.str(&a.name);
    write_linkage(w, a.linkage);
    w.str(&a.target);
    w.uint(a.offset);
}

/// Reads an alias [`write_alias`] wrote.
pub fn read_alias(r: &mut Reader) -> Result<Alias> {
    Ok(Alias { name: r.str()?, linkage: read_linkage(r)?, target: r.str()?, offset: r.uint()? })
}

/// The bytes of a function the loader chooses.
pub fn write_ifunc(w: &mut Writer, i: &Ifunc) {
    w.str(&i.name);
    write_linkage(w, i.linkage);
    w.str(&i.resolver);
}

/// Reads what [`write_ifunc`] wrote.
pub fn read_ifunc(r: &mut Reader) -> Result<Ifunc> {
    Ok(Ifunc { name: r.str()?, linkage: read_linkage(r)?, resolver: r.str()? })
}

/// The bytes of a function in the form.
pub fn function(f: &Function) -> Vec<u8> {
    let mut w = Writer::new();
    write_function(&mut w, f);
    w.bytes
}

/// The function of [`function`]'s bytes.
pub fn read(bytes: &[u8]) -> Result<Function> {
    let mut r = Reader::new(bytes);
    let f = read_function(&mut r)?;
    if !r.at_end() {
        return Err(bad());
    }
    Ok(f)
}

/// The bytes of a whole module: its data objects, its functions, the
/// symbols that may be absent, the functions of other modules without
/// variable arguments, those no exception leaves, its aliases, the functions the loader
/// chooses, then the symbols kept though nothing names them.
pub fn module(m: &Module) -> Vec<u8> {
    let mut w = Writer::new();
    w.uint(m.data.len() as u64);
    m.data.iter().for_each(|d| write_data(&mut w, d));
    w.uint(m.functions.len() as u64);
    m.functions.iter().for_each(|f| write_function(&mut w, f));
    w.uint(m.weak_refs.len() as u64);
    m.weak_refs.iter().for_each(|s| w.str(s));
    w.uint(m.fixed.len() as u64);
    m.fixed.iter().for_each(|s| w.str(s));
    w.uint(m.nounwind.len() as u64);
    m.nounwind.iter().for_each(|s| w.str(s));
    w.uint(m.unnamed.len() as u64);
    m.unnamed.iter().for_each(|s| w.str(s));
    w.uint(m.aliases.len() as u64);
    m.aliases.iter().for_each(|a| write_alias(&mut w, a));
    w.uint(m.ifuncs.len() as u64);
    m.ifuncs.iter().for_each(|i| write_ifunc(&mut w, i));
    w.uint(m.used.len() as u64);
    for u in &m.used {
        w.str(&u.symbol);
        w.bool(u.retain);
    }
    w.bytes
}

/// Reads the module [`module`] wrote. The module is not verified: it is
/// what was written.
pub fn read_module(bytes: &[u8]) -> Result<Module> {
    let r = &mut Reader::new(bytes);
    let mut m = Module::default();
    let n = r.count()?;
    for _ in 0..n {
        m.data.push(read_data(r)?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.functions.push(read_function(r)?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.weak_refs.push(r.str()?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.fixed.push(r.str()?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.nounwind.push(r.str()?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.unnamed.push(r.str()?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.aliases.push(read_alias(r)?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.ifuncs.push(read_ifunc(r)?);
    }
    let n = r.count()?;
    for _ in 0..n {
        m.used.push(Used { symbol: r.str()?, retain: r.bool()? });
    }
    if !r.at_end() {
        return Err(bad());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_come_back_exactly() {
        for text in [
            include_str!("../tests/sample.ry-ir"),
            include_str!("../tests/unwind.ry-ir"),
            include_str!("../tests/swift.ry-ir"),
            include_str!("../tests/convs.ry-ir"),
            include_str!("../tests/system.ry-ir"),
        ] {
            let m = parse::module(text).unwrap();
            for f in &m.functions {
                let bytes = function(f);
                assert_eq!(&read(&bytes).unwrap(), f, "@{}", f.name);
            }
        }
    }

    /// The lines that a debugger is told of are part of the function.
    #[test]
    fn lines_come_back() {
        let text = "fn @f(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:i32 = add v0, v0\n  v2:i32 = mul v1, v0\n  jump b1\nb1:\n  ret v2\n}\n";
        let mut f = parse::module(text).unwrap().functions.remove(0);
        f.insts[1].site = Site { line: 7, scope: 0 };
        f.insts[2].site = Site { line: 7, scope: 0 };
        f.blocks[0].site = Site { line: 900, scope: 2 };
        let back = read(&function(&f)).unwrap();
        let sites = |f: &Function| -> Vec<(u32, u32)> {
            let all = f.insts.iter().map(|d| d.site).chain(f.blocks.iter().map(|b| b.site));
            all.map(|s| (s.line, s.scope)).collect()
        };
        assert_eq!(back, f);
        assert_eq!(sites(&back), sites(&f));
        assert_eq!(sites(&back), [(0, 0), (7, 0), (7, 0), (900, 2), (0, 0)]);
    }

    #[test]
    fn data_come_back_exactly() {
        let m = parse::module(include_str!("../tests/sample.ry-ir")).unwrap();
        let mut d = m.data[0].clone();
        d.section = Some("my_table".into());
        d.zeros = 1 << 33;
        d.relocs.push(Reloc { offset: 4, symbol: "f".into(), addend: -8, form: RelocForm::Rel32 });
        for d in m.data.iter().chain([&d]) {
            let mut w = Writer::new();
            write_data(&mut w, d);
            let mut r = Reader::new(&w.bytes);
            assert_eq!(&read_data(&mut r).unwrap(), d);
            assert!(r.at_end());
            for cut in 0..w.bytes.len() {
                assert!(read_data(&mut Reader::new(&w.bytes[..cut])).is_err());
            }
        }
    }

    #[test]
    fn modules_come_back_exactly() {
        for text in [include_str!("../tests/sample.ry-ir"), include_str!("../tests/unwind.ry-ir")] {
            let m = parse::module(text).unwrap();
            let bytes = module(&m);
            assert_eq!(read_module(&bytes).unwrap(), m);
            for cut in 0..bytes.len() {
                assert!(read_module(&bytes[..cut]).is_err());
            }
        }
    }

    #[test]
    fn the_bits_of_floats_are_kept() {
        let mut f = Function::new("f", vec![], Some(Type::F64));
        let nan = f64::from_bits(0x7ff8_0000_dead_beef);
        let v = f.add_inst(Inst::Fconst(nan), Some(Type::F64));
        let b = f.add_block();
        f.block_mut(b).insts.push(v);
        f.block_mut(b).term = Term::Ret(Some(v));
        let back = read(&function(&f)).unwrap();
        let Inst::Fconst(x) = back.inst(v) else { panic!() };
        assert_eq!(x.to_bits(), nan.to_bits());
    }

    /// The marks for a debugger, of every kind: read back from their text
    /// and their bytes, and taken out to leave the function without them.
    #[test]
    fn marks_for_a_debugger_come_back() {
        let text = "fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:ptr = slot 4, 4
  debug 0, addr v1
  debug 1, declared
  debug 1, v0
  debug 2, const i32 4294967295
  debug 2, unknown
  v6:i32 = add v0, v0
  debug 1, v6
  debug 0, out
  ret v6
}
";
        let f = parse::function(text).unwrap();
        crate::verify::function(&f).unwrap();
        assert_eq!(f.to_string(), text);
        assert_eq!(read(&function(&f)).unwrap(), f);
        assert!(f.has_debug());
        let (bare, old) = f.without_debug();
        assert!(!bare.has_debug());
        // The seven marks taken out, every other instruction kept, in its
        // order.
        let without: String =
            text.lines().filter(|l| !l.trim_start().starts_with("debug")).map(|l| l.to_string() + "\n").collect();
        assert_eq!(bare.to_string().lines().count(), without.lines().count());
        assert_eq!(old.len(), bare.insts.len());
        for (i, &v) in old.iter().enumerate() {
            assert_eq!(bare.insts[i].ty, f.insts[v.index()].ty);
            assert!(!f.inst(v).is_debug());
        }
        assert_eq!(bare.insts.len() + 7, f.insts.len());
        // A constant that does not fit its type is refused.
        let wide = parse::function(&text.replace("4294967295", "4294967296"));
        assert!(wide.is_err() || crate::verify::function(&wide.unwrap()).is_err());
    }

    #[test]
    fn damaged_bytes_are_refused() {
        let m = parse::module(include_str!("../tests/sample.ry-ir")).unwrap();
        let bytes = function(&m.functions[0]);
        for cut in 0..bytes.len() {
            assert!(read(&bytes[..cut]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(read(&longer).is_err());
    }
}
