//! The functions of the vectors of x86 ([`crate::simd`]): operations of the
//! IR where one computes exactly what the instruction does, else one
//! instruction of inline assembly whose operands are in registers the
//! allocator chooses.
//!
//! A vector is in memory between two of them, as every vector here, in a
//! slot the optimizer makes a register of. Where a statement of assembly
//! cannot have a vector as an operand (the 16 bytes of i686, the 32 bytes of
//! Windows), its text reads the slots into registers of its own and writes
//! its result to another ([`FnGen::by_memory`]).

use super::*;
use crate::simd::{self, How, Instruction, Kind, Row};
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace, Lane};

/// The value of an argument, or of a result.
#[derive(Clone, Copy, Debug)]
enum Arg {
    /// The address of a vector.
    Mem(Value),
    Val(Value),
    /// A constant.
    Imm(i64),
    None,
}

/// A statement of assembly being written.
#[derive(Default)]
struct Text {
    operands: Vec<AsmOperand>,
    /// Before the instruction, and after it.
    before: Vec<String>,
    after: Vec<String>,
    lines: Vec<String>,
    clobbers: Vec<String>,
    /// The registers of vectors the text has taken by itself.
    taken: u8,
    /// It has a vector of 32 bytes in them.
    wide: bool,
    volatile: bool,
    memory: bool,
}

/// An output: the operand of a register, or the place of a vector that the
/// text writes itself.
#[derive(Clone, Copy)]
enum Out {
    Register(usize, T),
    Place(Value),
}

impl Text {
    fn push(&mut self, o: AsmOperand) -> usize {
        self.operands.push(o);
        self.operands.len() - 1
    }

    /// A register of vectors of the text itself, by its number.
    fn take(&mut self, wide: bool) -> String {
        let n = self.taken;
        self.taken += 1;
        self.clobber(&format!("xmm{n}"));
        self.wide |= wide;
        format!("%%{}mm{n}", if wide { 'y' } else { 'x' })
    }

    fn clobber(&mut self, register: &str) {
        if !self.clobbers.iter().any(|c| c == register) {
            self.clobbers.push(register.into());
        }
    }
}

impl FnGen<'_> {
    /// The value of a call of a function of the table.
    pub(super) fn intrinsic(&mut self, row: &'static Row, args: &[Expr], loc: Loc) -> Result<RV> {
        let mut values = vec![];
        for (kind, e) in row.params.iter().zip(args) {
            values.push(match kind {
                Kind::Vector { .. } | Kind::Mmx => Arg::Mem(self.mem(e)?),
                Kind::Int { .. } | Kind::Constant(_) if e.ty.is_integer() => match consteval::int(e, self.types) {
                    // A byte, which the program may have as a negative `char`.
                    Some(n) if matches!(kind, Kind::Constant(255)) => Arg::Imm(n & 255),
                    Some(n) => Arg::Imm(n),
                    None => Arg::Val(self.rval(e)?),
                },
                _ => Arg::Val(self.rval(e)?),
            });
        }
        let r = self.intrinsic_row(row, &values, loc)?;
        Ok(match (r, row.ret) {
            (_, Kind::Void) => RV::None,
            (Arg::Mem(a), _) => RV::Mem(a),
            (r, kind) => RV::Val(self.scalar_of(r, kind)),
        })
    }

    /// The type of the IR of a scalar.
    fn scalar_type(&self, kind: Kind) -> T {
        match kind {
            Kind::Float => T::F32,
            Kind::Double => T::F64,
            Kind::Pointer { .. } => T::Ptr,
            Kind::Int { bytes: 1, .. } => T::I8,
            Kind::Int { bytes: 2, .. } => T::I16,
            Kind::Int { bytes: 8, .. } | Kind::Mmx => T::I64,
            Kind::Int { bytes: 0, .. } => self.size_t(),
            _ => T::I32,
        }
    }

    /// A scalar as a value of its type.
    fn scalar_of(&mut self, a: Arg, kind: Kind) -> Value {
        let t = self.scalar_type(kind);
        self.scalar_as(a, t)
    }

    /// An integer extended with zeros, or cut, to the type `t`; a `__m64`
    /// as its 64 bits.
    fn scalar_as(&mut self, a: Arg, t: T) -> Value {
        match a {
            Arg::Imm(n) if t.is_float() => self.fconst(t, n as f64),
            Arg::Imm(n) => self.iconst(t, n),
            Arg::Val(v) if t.is_int() && self.ty(v) != t && self.ty(v) != T::Ptr => self.resize(v, t, false),
            Arg::Val(v) => v,
            Arg::Mem(a) => self.load(t, a, 0),
            Arg::None => self.zero_of(t),
        }
    }

    /// An address: that of a vector, or a pointer.
    fn address_of(&mut self, a: Arg) -> Value {
        match a {
            Arg::Mem(a) => a,
            a => self.scalar_as(a, T::Ptr),
        }
    }

    /// The parts of a vector of so many bytes that the IR computes at once,
    /// on lanes `lane`: the type of each and their number.
    fn parts_of(&self, lane: Lane, bytes: u64) -> (T, i64) {
        match bytes {
            32 if self.conv == Conv::SysV => (T::Wide(lane), 1),
            32 => (T::Vector(lane), 2),
            _ => (T::Vector(lane), 1),
        }
    }

    /// A slot for a vector of a kind (or of 8 bytes, for a `__m64`).
    fn place_of(&mut self, kind: Kind) -> Value {
        let bytes = kind.vector_bytes().max(8);
        self.slot(bytes, bytes)
    }

    /// Computes each part of a vector of the kind `ret` from the same parts
    /// of `args`.
    fn by_parts(&mut self, ret: Kind, lane: Lane, args: &[Arg], each: impl Fn(&mut Self, T, &[Value]) -> Value) -> Arg {
        let (t, parts) = self.parts_of(lane, ret.vector_bytes());
        let out = self.place_of(ret);
        for i in 0..parts {
            let mut values = vec![];
            for &a in args {
                let Arg::Mem(a) = a else { continue };
                values.push(self.load(t, a, 16 * i));
            }
            let v = each(self, t, &values);
            self.store(v, out, 16 * i);
        }
        Arg::Mem(out)
    }

    fn intrinsic_row(&mut self, row: &'static Row, args: &[Arg], loc: Loc) -> Result<Arg> {
        match &row.how {
            How::Instruction(i) => Ok(self.instruction(row, i, args)),
            How::Verb(verb, words) => self.verb(row, verb, words, args, loc),
            How::Expression(text) => {
                let mut rest = *text;
                let r = self.expression(&mut rest, args, loc)?;
                Ok(match row.ret {
                    Kind::Vector { .. } | Kind::Void | Kind::Mmx => r,
                    kind => Arg::Val(self.scalar_of(r, kind)),
                })
            }
        }
    }

    /// An expression of other functions, up to the comma or the parenthesis
    /// after it.
    fn expression(&mut self, rest: &mut &'static str, args: &[Arg], loc: Loc) -> Result<Arg> {
        let text = *rest;
        let end = text.find([',', '(', ')']).unwrap_or(text.len());
        let word = &text[..end];
        *rest = &text[end..];
        if !rest.starts_with('(') {
            return Ok(match word.parse() {
                Ok(n) => Arg::Imm(n),
                Err(_) => args[usize::from(word.as_bytes()[0] - b'a')],
            });
        }
        let mut values = vec![];
        while !rest.starts_with(')') {
            *rest = &rest[1..];
            values.push(self.expression(rest, args, loc)?);
        }
        *rest = &rest[1..];
        if word == ":bextr" {
            // The start of the field, and its length, in the second byte.
            let (start, length) = (self.scalar_as(values[0], T::I32), self.scalar_as(values[1], T::I32));
            let (low, eight) = (self.iconst(T::I32, 255), self.iconst(T::I32, 8));
            let start = self.bin(IrBin::And, start, low);
            let length = self.bin(IrBin::And, length, low);
            let length = self.bin(IrBin::Shl, length, eight);
            return Ok(Arg::Val(self.bin(IrBin::Or, start, length)));
        }
        let row = simd::find(word, false).expect("a function of the table");
        self.intrinsic_row(row, &values, loc)
    }

    // --- Assembly ---

    /// Whether a vector of so many bytes is no operand of a statement of
    /// assembly.
    fn by_memory(&self, bytes: u64) -> bool {
        self.conv == Conv::I386 && bytes > 0 || self.conv == Conv::Win64 && bytes > 16
    }

    /// The name of a general register for the target.
    fn general(&self, name: &str) -> AsmPlace {
        AsmPlace::Fixed(format!("{}{name}", if self.conv == Conv::I386 { 'e' } else { 'r' }))
    }

    /// Any general register for a scalar: on i686, a byte is in one of the
    /// four that have a name for it.
    fn any_general(&self, t: T) -> AsmPlace {
        let byte = t == T::I8 && self.conv == Conv::I386;
        AsmPlace::Class(if byte { AsmClass::Byte } else { AsmClass::Int })
    }

    /// The instruction that moves a vector for the text itself.
    fn mover(&self) -> &'static str {
        if cpu::current().has(Features::AVX) { "vmovups" } else { "movups" }
    }

    /// The operand of the text for an argument that is read; `memory`, all
    /// the vectors of the statement are the text's own.
    fn read(&mut self, t: &mut Text, a: Arg, kind: Kind, memory: bool) -> String {
        match (kind, a) {
            (Kind::Vector { wide, .. }, Arg::Mem(addr)) if memory => {
                let from = t.push(AsmOperand::Mem { addr, offset: 0 });
                let register = t.take(wide);
                t.before.push(format!("{} %{from}, {register}", self.mover()));
                register
            }
            (Kind::Vector { .. }, Arg::Mem(addr)) => {
                let value = self.load(vector_type(kind), addr, 0);
                format!("%{}", t.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Vector) }))
            }
            (Kind::Constant(_), Arg::Imm(n)) => format!("${n}"),
            (Kind::Constant(most), a) => {
                let value = self.scalar_as(a, T::I32);
                // A byte that the program has as a `char`.
                let least = if most == 255 { -128 } else { 0 };
                let takes = vec![AsmConstant::Range(least, i64::from(most))];
                format!("%{}", t.push(AsmOperand::In { value, place: AsmPlace::Constant(takes) }))
            }
            (Kind::Pointer { .. }, a) => {
                let addr = self.address_of(a);
                format!("%{}", t.push(AsmOperand::Mem { addr, offset: 0 }))
            }
            (kind, a) => {
                let value = self.scalar_of(a, kind);
                let place = self.any_general(self.ty(value));
                let n = t.push(AsmOperand::In { value, place });
                format!("%{}{n}", width(self.ty(value)))
            }
        }
    }

    /// The operand of the text for a result, in the register of `tied` if
    /// there is one.
    fn write(
        &mut self,
        t: &mut Text,
        kind: Kind,
        tied: Option<(Arg, Kind)>,
        early: bool,
        memory: bool,
    ) -> (String, Out) {
        if let Kind::Vector { wide, .. } = kind {
            if memory {
                let place = self.place_of(kind);
                let to = t.push(AsmOperand::Mem { addr: place, offset: 0 });
                let register = match tied {
                    Some((a, from)) => self.read(t, a, from, true),
                    None => t.take(wide),
                };
                t.after.push(format!("{} {register}, %{to}", self.mover()));
                return (register, Out::Place(place));
            }
            let ty = vector_type(kind);
            let n = t.push(AsmOperand::Out { ty, place: AsmPlace::Class(AsmClass::Vector), early });
            if let Some((Arg::Mem(addr), _)) = tied {
                let value = self.load(ty, addr, 0);
                t.push(AsmOperand::Tied { value, to: n as u32 });
            }
            return (format!("%{n}"), Out::Register(n, ty));
        }
        let ty = self.scalar_type(kind);
        let place = self.any_general(ty);
        let n = t.push(AsmOperand::Out { ty, place, early });
        if let Some((a, _)) = tied {
            let value = self.scalar_as(a, ty);
            t.push(AsmOperand::Tied { value, to: n as u32 });
        }
        (format!("%{}{n}", width(ty)), Out::Register(n, ty))
    }

    /// Ends a statement: what each of its outputs gives, in order.
    fn finish(&mut self, mut t: Text, outs: &[Out]) -> Vec<Arg> {
        let mut lines = std::mem::take(&mut t.before);
        lines.append(&mut t.lines);
        lines.append(&mut t.after);
        if t.wide {
            // The code after may be of SSE.
            lines.push("vzeroupper".into());
            for i in 0..if self.conv == Conv::I386 { 8 } else { 6 } {
                t.clobber(&format!("xmm{i}"));
            }
        }
        // An output nothing is given of is none for the caller either.
        let first = t.operands.iter().find_map(|o| match o {
            AsmOperand::Out { ty, .. } => Some(*ty),
            _ => None,
        });
        let order: Vec<usize> = t
            .operands
            .iter()
            .enumerate()
            .filter(|(_, o)| matches!(o, AsmOperand::Out { .. }))
            .map(|(i, _)| i)
            .collect();
        let asm = Asm {
            template: lines.join("\n\t"),
            intel: false,
            volatile: t.volatile || first.is_none(),
            memory: t.memory,
            anywhere: true,
            operands: t.operands,
            clobbers: t.clobbers,
        };
        let v = self.push(Inst::Asm(Box::new(asm)), first);
        let mut args = vec![];
        for out in outs {
            args.push(match *out {
                Out::Place(a) => Arg::Mem(a),
                Out::Register(n, ty) => {
                    let i = order.iter().position(|&o| o == n).expect("an output");
                    let x = if i == 0 { v } else { self.push(Inst::Result(v, i as u32), Some(ty)) };
                    if ty.is_vector() {
                        let bytes = u64::from(ty.bytes());
                        let out = self.slot(bytes, bytes);
                        self.store(x, out, 0);
                        Arg::Mem(out)
                    } else {
                        Arg::Val(x)
                    }
                }
            });
        }
        args
    }

    /// Whether the vectors of a statement for `row` are the text's own.
    fn own_registers(&self, row: &Row) -> bool {
        row.params.iter().chain([&row.ret]).any(|k| self.by_memory(k.vector_bytes()))
    }

    /// The instruction of a line of the table.
    fn instruction(&mut self, row: &Row, i: &Instruction, args: &[Arg]) -> Arg {
        let memory = self.own_registers(row);
        let vectors = row.params.iter().chain([&row.ret]).any(|k| matches!(k, Kind::Vector { .. }));
        let avx = i.name.starts_with('v') || vectors && !i.legacy && cpu::current().has(Features::AVX);
        let name = if avx && !i.name.starts_with('v') { format!("v{}", i.name) } else { i.name.to_string() };
        let mut sources: Vec<(Arg, Kind)> = i.sources.iter().map(|&s| (args[s], row.params[s])).collect();
        let mut t = Text::default();
        if row.ret == Kind::Void {
            // The sources, and the memory it writes.
            let places =
                i.sources.iter().zip(&sources).filter(|(_, (_, k))| matches!(k, Kind::Pointer { written: true }));
            let place = places.map(|(_, &x)| x).next();
            sources.retain(|(_, k)| !matches!(k, Kind::Pointer { written: true }));
            let mut words: Vec<String> = sources.iter().rev().map(|&(a, k)| self.read(&mut t, a, k, memory)).collect();
            words.extend(place.map(|(a, k)| self.read(&mut t, a, k, memory)));
            t.lines.push(format!("{name} {}", words.join(", ")));
            t.volatile = true;
            t.memory = row.params.is_empty();
            self.finish(t, &[]);
            return Arg::None;
        }
        // The destination is the first source: said by the line, or in the
        // encoding of SSE that has no other place for it.
        let several = sources.iter().filter(|(_, k)| !matches!(k, Kind::Constant(_))).count() > 1;
        let tied = if avx { i.tied && i.name.starts_with('v') } else { i.tied || vectors && several };
        let tied = tied.then(|| sources.remove(0));
        // An instruction on 64 bits whose result is an `int`.
        let long = !vectors && name.ends_with('q') && row.ret == Kind::Int { bytes: 4, signed: true };
        let ret = if long { Kind::Int { bytes: 8, signed: true } } else { row.ret };
        let (d, out) = self.write(&mut t, ret, tied, false, memory);
        let mut words: Vec<String> = sources.iter().rev().map(|&(a, k)| self.read(&mut t, a, k, memory)).collect();
        words.push(d);
        t.lines.push(format!("{name} {}", words.join(", ")));
        let r = self.finish(t, &[out])[0];
        if long { Arg::Val(self.scalar_as(r, T::I32)) } else { r }
    }

    /// A condition of the flags after an instruction on two vectors: 1 or
    /// 0, an `int`. `both` is a second condition that must hold too.
    fn flags(&mut self, row: &Row, name: &str, (a, b): (usize, usize), args: &[Arg], conditions: &[&str]) -> Arg {
        let memory = self.own_registers(row);
        let mut t = Text::default();
        let byte = Kind::Int { bytes: 1, signed: false };
        let mut outs = vec![];
        for _ in conditions {
            outs.push(self.write(&mut t, byte, None, false, false));
        }
        let y = self.read(&mut t, args[b], row.params[b], memory);
        let x = self.read(&mut t, args[a], row.params[a], memory);
        t.lines.push(format!("{name} {y}, {x}"));
        for (c, (d, _)) in conditions.iter().zip(&outs) {
            t.lines.push(format!("set{c} {d}"));
        }
        let outs: Vec<Out> = outs.iter().map(|o| o.1).collect();
        let bits = self.finish(t, &outs);
        let mut v = self.scalar_as(bits[0], T::I32);
        for &more in &bits[1..] {
            let more = self.scalar_as(more, T::I32);
            v = self.bin(IrBin::And, v, more);
        }
        Arg::Val(v)
    }

    /// A statement on general registers alone: the text, then its outputs
    /// (the type, the register, the number of the input tied to it) and its
    /// inputs (the value and its register, any for `None`).
    fn general_asm(
        &mut self,
        text: &str,
        outs: &[(T, Option<&str>, Option<Value>)],
        ins: &[(Value, Option<&str>)],
        effects: (bool, bool),
    ) -> Vec<Value> {
        let mut t = Text { volatile: effects.0, memory: effects.1, ..Text::default() };
        let place = |f: &Self, ty: T, register: Option<&str>| match register {
            Some(r) => f.general(r),
            None => f.any_general(ty),
        };
        let mut given = vec![];
        for (i, &(ty, register, _)) in outs.iter().enumerate() {
            let place = place(self, ty, register);
            t.push(AsmOperand::Out { ty, place, early: false });
            given.push(Out::Register(i, ty));
        }
        for &(value, register) in ins {
            let place = place(self, self.ty(value), register);
            t.push(AsmOperand::In { value, place });
        }
        for (i, (_, _, tied)) in outs.iter().enumerate() {
            if let Some(value) = *tied {
                t.push(AsmOperand::Tied { value, to: i as u32 });
            }
        }
        t.lines.push(text.into());
        let args = self.finish(t, &given);
        args.iter()
            .map(|a| match a {
                Arg::Val(v) => *v,
                _ => unreachable!("a general register"),
            })
            .collect()
    }

    /// The 64 bits of two halves of 32.
    fn joined(&mut self, low: Value, high: Value) -> Arg {
        let (low, high) = (self.cast_ir(CastOp::Zext, low, T::I64), self.cast_ir(CastOp::Zext, high, T::I64));
        let n = self.iconst(T::I64, 32);
        let high = self.bin(IrBin::Shl, high, n);
        Arg::Val(self.bin(IrBin::Or, low, high))
    }

    // --- Operations ---

    /// The vector of scalars, the first in the lowest lane.
    fn vector_of_lanes(&mut self, lane: Lane, values: &[Value]) -> Value {
        if let [x] = values {
            // The lowest lane, zeros above it.
            let rest = self.push(Inst::VConst([0; 32]), Some(T::Vector(lane)));
            return self.push(Inst::VInsert(rest, *x, 0), Some(T::Vector(lane)));
        }
        let ty = T::Vector(lane);
        let bits = |f: &Self, v: Value| match f.func.inst(v) {
            Inst::Iconst(n) => Some(*n),
            Inst::Fconst(x) if lane == Lane::F32 => Some(u64::from((*x as f32).to_bits())),
            Inst::Fconst(x) => Some(x.to_bits()),
            _ => None,
        };
        let known: Vec<Option<u64>> = values.iter().map(|&v| bits(self, v)).collect();
        if known.iter().all(Option::is_none) && values.iter().all(|&v| v == values[0]) {
            return self.push(Inst::VSplat(values[0]), Some(ty));
        }
        // By pairs, then pairs of pairs, where no instruction writes one
        // lane.
        let inserts = lane == Lane::I16 || !lane.is_float() && cpu::current().has(Features::SSE4_1);
        if !inserts && known.iter().filter(|k| k.is_none()).count() * 2 > values.len() && self.conv != Conv::I386 {
            return self.by_pairs(lane, values);
        }
        let constant = ryvex_ir::vector::constant(lane, known.iter().map(|k| k.unwrap_or(0)));
        let mut v = self.push(constant, Some(ty));
        for (i, &x) in values.iter().enumerate() {
            if known[i].is_none() {
                v = self.push(Inst::VInsert(v, x, i as u8), Some(ty));
            }
        }
        v
    }

    /// The vector of scalars, none of them known, made of its two halves of
    /// lanes `unpcklps`, `punpckldq` and the others put together.
    fn by_pairs(&mut self, lane: Lane, values: &[Value]) -> Value {
        let ty = T::Vector(lane);
        let mut wide = lane.bytes();
        let mut parts: Vec<Value> = values.to_vec();
        if !lane.is_float() {
            for x in &mut parts {
                *x = self.vector_of_lanes(lane, &[*x]);
            }
        }
        // (A float is the low lane of its register.)
        while parts.len() > 1 {
            let name = match (lane.is_float(), wide) {
                (true, 4) => "unpcklps",
                (true, _) => "unpcklpd",
                (_, 1) => "punpcklbw",
                (_, 2) => "punpcklwd",
                (_, 4) => "punpckldq",
                _ => "punpcklqdq",
            };
            let pairs: Vec<Value> = parts.chunks(2).map(|p| self.unpack(name, ty, p[0], p[1])).collect();
            parts = pairs;
            wide *= 2;
        }
        parts[0]
    }

    /// `name` of two registers of vectors.
    fn unpack(&mut self, name: &str, ty: T, a: Value, b: Value) -> Value {
        let class = AsmPlace::Class(AsmClass::Vector);
        let mut operands = vec![AsmOperand::Out { ty, place: class.clone(), early: false }];
        let template = if cpu::current().has(Features::AVX) {
            operands.push(AsmOperand::In { value: a, place: class.clone() });
            format!("v{name} %2, %1, %0")
        } else {
            operands.push(AsmOperand::Tied { value: a, to: 0 });
            format!("{name} %2, %0")
        };
        operands.push(AsmOperand::In { value: b, place: class });
        let asm =
            Asm { template, intel: false, volatile: false, memory: false, anywhere: true, operands, clobbers: vec![] };
        self.push(Inst::Asm(Box::new(asm)), Some(ty))
    }

    /// Stores a vector made of parts of 16 bytes.
    fn vector_of(&mut self, ret: Kind, parts: &[Value]) -> Arg {
        let out = self.place_of(ret);
        if parts.len() == 2 && self.conv == Conv::SysV {
            let lane = self.ty(parts[0]).lane().expect("a vector");
            let whole = self.push(Inst::VConcat(parts[0], parts[1]), Some(T::Wide(lane)));
            self.store(whole, out, 0);
        } else {
            for (i, &p) in parts.iter().enumerate() {
                self.store(p, out, 16 * i as i64);
            }
        }
        Arg::Mem(out)
    }

    /// Half `n` of a vector of 32 bytes, or the vector of 16 bytes.
    fn half_of(&mut self, a: Arg, kind: Kind, lane: Lane, n: u8) -> Value {
        let addr = self.address_of(a);
        if kind.vector_bytes() == 32 && self.conv == Conv::SysV {
            let whole = self.load(T::Wide(lane), addr, 0);
            return self.push(Inst::VHalf(whole, n), Some(T::Vector(lane)));
        }
        self.load(T::Vector(lane), addr, 16 * i64::from(n))
    }

    fn verb(&mut self, row: &'static Row, verb: &str, words: &[&'static str], args: &[Arg], loc: Loc) -> Result<Arg> {
        let word = |i: usize| words.get(i).copied().unwrap_or_default();
        let lane = words.first().and_then(|w| Lane::ALL.into_iter().find(|l| scalar_name(l.ty()) == *w));
        let mut lane = lane.unwrap_or(Lane::I64);
        let scalar = lane.ty();
        let ret = row.ret;
        let wide = ret.vector_bytes() == 32;
        let param = |i: usize| row.params.get(i).copied().unwrap_or(Kind::Void);
        let arg = |i: usize| args.get(i).copied().unwrap_or(Arg::None);
        let whole = |f: &mut Self, op: IrBin| {
            f.by_parts(ret, lane, args, |f, t, v| f.push(Inst::VBin(op, v[0], v[1]), Some(t)))
        };
        let zero = |f: &mut Self, lane: Lane| f.push(Inst::VConst([0; 32]), Some(T::Vector(lane)));
        // Memory that no alignment is promised of.
        let read = |f: &mut Self, t: T, p: Value, off: i64| {
            let v = f.load(t, p, off);
            f.misaligned(v, t, 1);
            v
        };
        let write = |f: &mut Self, v: Value, p: Value, off: i64| {
            let t = f.ty(v);
            let s = f.store(v, p, off);
            f.misaligned(s, t, 1);
        };
        Ok(match verb {
            "fadd" => whole(self, IrBin::FAdd),
            "fsub" => whole(self, IrBin::FSub),
            "fmul" => whole(self, IrBin::FMul),
            "fdiv" => whole(self, IrBin::FDiv),
            "add" => whole(self, IrBin::Add),
            "sub" => whole(self, IrBin::Sub),
            "mul" => whole(self, IrBin::Mul),
            "and" => whole(self, IrBin::And),
            "or" => whole(self, IrBin::Or),
            "xor" => whole(self, IrBin::Xor),
            "cmpeq" | "cmpgt" => {
                let c = if verb == "cmpeq" { ICond::Eq } else { ICond::Sgt };
                self.by_parts(ret, lane, args, |f, t, v| f.push(Inst::VIcmp(c, v[0], v[1]), Some(t)))
            }
            "zero" => self.by_parts(ret, lane, &[], |f, t, _| f.push(Inst::VConst([0; 32]), Some(t))),
            "cast" => arg(0),
            "half" => {
                let v = self.half_of(arg(0), param(0), lane, 0);
                self.vector_of(ret, &[v])
            }
            "widen" => {
                let low = self.half_of(arg(0), param(0), lane, 0);
                let high = zero(self, lane);
                self.vector_of(ret, &[low, high])
            }
            "concat" => {
                let mut parts = vec![];
                for c in word(0).bytes() {
                    parts.push(self.half_of(arg(usize::from(c - b'a')), param(0), Lane::I64, 0));
                }
                self.vector_of(ret, &parts)
            }
            "set" | "setr" => {
                let mut values = vec![];
                for &a in args {
                    values.push(self.scalar_as(a, scalar));
                }
                if verb == "set" {
                    values.reverse();
                }
                let mut parts = vec![];
                for part in values.chunks(lane.count() as usize) {
                    parts.push(self.vector_of_lanes(lane, part));
                }
                self.vector_of(ret, &parts)
            }
            "set1" | "load1" => {
                let v = if verb == "set1" {
                    self.scalar_as(arg(0), scalar)
                } else {
                    let p = self.address_of(arg(0));
                    read(self, scalar, p, 0)
                };
                self.by_parts(ret, lane, &[], |f, t, _| f.push(Inst::VSplat(v), Some(t)))
            }
            "first" | "loadlane" => {
                let v = if verb == "first" {
                    self.scalar_as(arg(0), scalar)
                } else {
                    let p = self.address_of(arg(0));
                    // Where a load of a float clears the rest.
                    lane = match lane {
                        Lane::I32 => Lane::F32,
                        Lane::I64 => Lane::F64,
                        l => l,
                    };
                    read(self, lane.ty(), p, 0)
                };
                let v = self.vector_of_lanes(lane, &[v]);
                self.vector_of(ret, &[v])
            }
            "low" => {
                let v = self.half_of(arg(0), param(0), lane, 0);
                let x = self.push(Inst::VExtract(v, 0), Some(scalar));
                if ret == Kind::Mmx {
                    let out = self.place_of(ret);
                    self.store(x, out, 0);
                    Arg::Mem(out)
                } else {
                    Arg::Val(x)
                }
            }
            "extract" => match arg(1) {
                Arg::Imm(n) => {
                    let v = self.half_of(arg(0), param(0), lane, (n as u32 / lane.count()) as u8);
                    let x = self.push(Inst::VExtract(v, (n as u32 % lane.count()) as u8), Some(scalar));
                    Arg::Val(self.scalar_of(Arg::Val(x), ret))
                }
                // The optimizer may still find the constant.
                n if param(0).vector_bytes() == 16 => {
                    let i = Instruction { name: extractor(lane), sources: vec![0, 1], tied: false, legacy: false };
                    self.instruction(row, &i, &[arg(0), n])
                }
                n => {
                    let (half, n) = self.half_and_lane(lane, n);
                    let half = self.wide_row("_mm256_extractf128_si256", &[arg(0), half], loc)?;
                    self.wide_row(&format!("_mm_extract_epi{}", scalar.bits()), &[half, n], loc)?
                }
            },
            "insert" => match arg(2) {
                Arg::Imm(n) => {
                    let x = self.scalar_as(arg(1), scalar);
                    let n = n as u32;
                    let mut parts = vec![];
                    for i in 0..ret.vector_bytes() as u32 / 16 {
                        let mut v = self.half_of(arg(0), param(0), lane, i as u8);
                        if n / lane.count() == i {
                            v = self.push(Inst::VInsert(v, x, (n % lane.count()) as u8), Some(T::Vector(lane)));
                        }
                        parts.push(v);
                    }
                    self.vector_of(ret, &parts)
                }
                n if !wide => {
                    let i = Instruction { name: inserter(lane), sources: vec![0, 1, 2], tied: false, legacy: false };
                    let int = match arg(1) {
                        x if lane == Lane::I64 => x,
                        x => Arg::Val(self.scalar_as(x, T::I32)),
                    };
                    self.instruction(row, &i, &[arg(0), int, n])
                }
                n => {
                    let (at, n) = self.half_and_lane(lane, n);
                    let half = self.wide_row("_mm256_extractf128_si256", &[arg(0), at], loc)?;
                    let half = self.wide_row(&format!("_mm_insert_epi{}", scalar.bits()), &[half, arg(1), n], loc)?;
                    self.wide_row("_mm256_insertf128_si256", &[arg(0), half, at], loc)?
                }
            },
            "load" | "loadu" => {
                let p = self.address_of(arg(0));
                let lane = lane_of(ret);
                let (t, parts) = self.parts_of(lane, ret.vector_bytes());
                let out = self.place_of(ret);
                for i in 0..parts {
                    let v = if verb == "load" { self.load(t, p, 16 * i) } else { read(self, t, p, 16 * i) };
                    self.store(v, out, 16 * i);
                }
                Arg::Mem(out)
            }
            "store" | "storeu" => {
                let (p, from) = (self.address_of(arg(0)), self.address_of(arg(1)));
                let (t, parts) = self.parts_of(lane_of(param(1)), param(1).vector_bytes());
                for i in 0..parts {
                    let v = self.load(t, from, 16 * i);
                    if verb == "store" {
                        self.store(v, p, 16 * i);
                    } else {
                        write(self, v, p, 16 * i);
                    }
                }
                Arg::None
            }
            "store2" => {
                // The high half first, as the other compilers.
                let (high, low) = (self.address_of(arg(0)), self.address_of(arg(1)));
                let h = self.half_of(arg(2), param(2), lane_of(param(2)), 1);
                let l = self.half_of(arg(2), param(2), lane_of(param(2)), 0);
                write(self, l, low, 0);
                write(self, h, high, 0);
                Arg::None
            }
            "loadinto" => {
                let n = u8::from(word(1) == "1");
                let v = self.half_of(arg(0), param(0), Lane::F64, 0);
                let p = self.address_of(arg(1));
                let x = read(self, T::F64, p, 0);
                let v = self.push(Inst::VInsert(v, x, n), Some(T::Vector(Lane::F64)));
                self.vector_of(ret, &[v])
            }
            "storelane" => {
                let n = u8::from(word(1) == "1");
                let lane = if lane == Lane::I64 { Lane::F64 } else { lane };
                let p = self.address_of(arg(0));
                let v = self.half_of(arg(1), param(1), lane, 0);
                let x = self.push(Inst::VExtract(v, n), Some(lane.ty()));
                write(self, x, p, 0);
                Arg::None
            }
            "shift" => return self.shift_all(row, word(0), args),
            "comi" => {
                let (order, conditions): (_, &[&str]) = match word(1) {
                    // A NaN sets the three flags: the two operands are in the
                    // order that makes the condition false then.
                    "lt" => ((1, 0), &["a"]),
                    "le" => ((1, 0), &["ae"]),
                    "gt" => ((0, 1), &["a"]),
                    "ge" => ((0, 1), &["ae"]),
                    "eq" => ((0, 1), &["e", "np"]),
                    _ => ((0, 1), &["e", "np"]),
                };
                let name = self.vex(word(0));
                let r = self.flags(row, &name, order, args, conditions);
                if word(1) != "ne" {
                    return Ok(r);
                }
                let one = self.iconst(T::I32, 1);
                let r = self.scalar_as(r, T::I32);
                Arg::Val(self.bin(IrBin::Xor, r, one))
            }
            "test" => {
                let name = self.vex(word(0));
                self.flags(row, &name, (0, 1), args, &[word(1)])
            }
            "str" => self.compare_strings(row, word(0), word(1), args),
            "xmm0" => self.with_mask(row, word(0), args),
            "gather" => return self.gather(row, word(0), args, loc),
            "rotate" => {
                let t = self.scalar_type(ret);
                let (x, n) = (self.scalar_as(arg(0), t), self.scalar_as(arg(1), t));
                let (last, none) = (self.iconst(t, i64::from(t.bits()) - 1), self.iconst(t, 0));
                let back = self.bin(IrBin::Sub, none, n);
                let (n, back) = (self.bin(IrBin::And, n, last), self.bin(IrBin::And, back, last));
                let (l, r) = if word(0) == "l" { (n, back) } else { (back, n) };
                let (a, b) = (self.bin(IrBin::Shl, x, l), self.bin(IrBin::LShr, x, r));
                Arg::Val(self.bin(IrBin::Or, a, b))
            }
            "bswap" => {
                let x = self.scalar_of(arg(0), ret);
                Arg::Val(self.bswap(x))
            }
            "prefetch" => {
                // The hints of `<xmmintrin.h>`: to write for those from 4.
                const HINTS: [&str; 5] = ["prefetchnta", "prefetcht2", "prefetcht1", "prefetcht0", "prefetchw"];
                let prefetch = |f: &mut Self, name: &str| {
                    let mut t = Text { volatile: true, ..Text::default() };
                    let place = f.read(&mut t, arg(0), param(0), false);
                    t.lines.push(format!("{name} {place}"));
                    // The hint is the instruction, not a number in it: an
                    // operand that the text does not name asks that it be
                    // one of the constants.
                    f.read(&mut t, arg(1), param(1), false);
                    f.finish(t, &[]);
                };
                if let Arg::Imm(n) = arg(1) {
                    prefetch(self, HINTS[(n as usize).min(4)]);
                    return Ok(Arg::None);
                }
                // One that the optimizer must find is chosen among all.
                let hint = self.scalar_as(arg(1), T::I32);
                let end = self.new_block();
                for (n, name) in HINTS.iter().enumerate().take(4) {
                    let (this, others) = (self.new_block(), self.new_block());
                    let n = self.iconst(T::I32, n as i64);
                    let c = self.icmp(ICond::Eq, hint, n);
                    self.term(Term::Br(c, this, others));
                    self.cur = this;
                    prefetch(self, name);
                    self.jump(end);
                    self.cur = others;
                }
                prefetch(self, HINTS[4]);
                self.jump(end);
                self.cur = end;
                Arg::None
            }
            "getcsr" => {
                let place = self.slot(4, 4);
                let mut t = Text { volatile: true, ..Text::default() };
                let n = t.push(AsmOperand::Mem { addr: place, offset: 0 });
                t.lines.push(format!("stmxcsr %{n}"));
                self.finish(t, &[]);
                Arg::Val(self.load(T::I32, place, 0))
            }
            "setcsr" => {
                let place = self.slot(4, 4);
                let v = self.scalar_as(arg(0), T::I32);
                self.store(v, place, 0);
                let mut t = Text { volatile: true, memory: true, ..Text::default() };
                let n = t.push(AsmOperand::Mem { addr: place, offset: 0 });
                t.lines.push(format!("ldmxcsr %{n}"));
                self.finish(t, &[]);
                Arg::None
            }
            "maskmove" => {
                let memory = self.own_registers(row);
                let mut t = Text { volatile: true, memory: true, ..Text::default() };
                let value = self.address_of(arg(2));
                let place = self.general("di");
                t.push(AsmOperand::In { value, place });
                let mask = self.read(&mut t, arg(1), param(1), memory);
                let v = self.read(&mut t, arg(0), param(0), memory);
                let name = self.vex("maskmovdqu");
                t.lines.push(format!("{name} {mask}, {v}"));
                self.finish(t, &[]);
                Arg::None
            }
            "zeroall" | "zeroupper" => {
                let mut t = Text { volatile: true, ..Text::default() };
                for i in 0..if self.conv == Conv::I386 { 8 } else { 16 } {
                    t.clobber(&format!("xmm{i}"));
                }
                t.lines.push(format!("v{verb}"));
                self.finish(t, &[]);
                Arg::None
            }
            _ => return self.general_verb(row, verb, words, args, loc),
        })
    }

    /// Another function of the table, on values.
    fn wide_row(&mut self, name: &str, args: &[Arg], loc: Loc) -> Result<Arg> {
        self.intrinsic_row(simd::find(name, false).expect("a function of the table"), args, loc)
    }

    /// The half of a vector of 32 bytes that holds lane `n`, and the number
    /// of the lane there: constants once the optimizer has found `n`. The
    /// first is refused for a lane the vector does not have.
    fn half_and_lane(&mut self, lane: Lane, n: Arg) -> (Arg, Arg) {
        let n = self.scalar_as(n, T::I32);
        let bits = self.iconst(T::I32, i64::from(lane.count().trailing_zeros()));
        let last = self.iconst(T::I32, i64::from(lane.count()) - 1);
        (Arg::Val(self.bin(IrBin::LShr, n, bits)), Arg::Val(self.bin(IrBin::And, n, last)))
    }

    /// The name of an instruction for the encoding of the function.
    fn vex(&self, name: &str) -> String {
        if cpu::current().has(Features::AVX) && !name.starts_with('v') { format!("v{name}") } else { name.into() }
    }

    /// Every lane shifted by an `int`, which gives zeros, or the signs, from
    /// the bits of a lane on (and for a negative one).
    fn shift_all(&mut self, row: &'static Row, name: &'static str, args: &[Arg]) -> Result<Arg> {
        let short = name.trim_start_matches('v');
        let lane = match short.as_bytes()[short.len() - 1] {
            b'w' => Lane::I16,
            b'd' => Lane::I32,
            _ => Lane::I64,
        };
        let op = match &short[..4] {
            "psll" => IrBin::Shl,
            "psrl" => IrBin::LShr,
            _ => IrBin::AShr,
        };
        let bits = i64::from(lane.ty().bits());
        let Arg::Imm(n) = args[1] else {
            // The count in the low half of a register, whatever its value.
            let count = self.scalar_as(args[1], T::I32);
            let zero = self.push(Inst::VConst([0; 32]), Some(T::Vector(Lane::I32)));
            let count = self.push(Inst::VInsert(zero, count, 0), Some(T::Vector(Lane::I32)));
            let x = Kind::Vector { elem: 'x', wide: false };
            let count = self.vector_of(x, &[count]);
            let row = Row { params: vec![row.ret, x], ..row.clone() };
            let i = Instruction { name, sources: vec![0, 1], tied: false, legacy: false };
            return Ok(self.instruction(&row, &i, &[args[0], count]));
        };
        let n = i64::from(n as i32);
        let out = !(0..bits).contains(&n);
        if out && op != IrBin::AShr {
            return Ok(self.by_parts(row.ret, lane, &[], |f, t, _| f.push(Inst::VConst([0; 32]), Some(t))));
        }
        let n = if out { bits - 1 } else { n };
        Ok(self.by_parts(row.ret, lane, &args[..1], |f, t, v| {
            let n = f.iconst(T::I32, n);
            f.push(Inst::VBin(op, v[0], n), Some(t))
        }))
    }

    /// The comparisons of strings of SSE4.2: the index in ecx, the mask in
    /// xmm0 or a flag.
    fn compare_strings(&mut self, row: &Row, name: &str, gives: &str, args: &[Arg]) -> Arg {
        let memory = self.own_registers(row);
        let explicit = name.starts_with("pcmpestr");
        // The two vectors, the lengths, and the way to compare.
        let (a, b, how) = if explicit { (0, 2, 4) } else { (0, 1, 2) };
        let mut t = Text::default();
        let mask = matches!(row.ret, Kind::Vector { .. });
        let mut outs = vec![];
        if mask && !memory {
            let ty = vector_type(row.ret);
            let n = t.push(AsmOperand::Out { ty, place: AsmPlace::Fixed("xmm0".into()), early: false });
            outs.push(Out::Register(n, ty));
        } else if mask {
            // xmm0, whose value the text writes.
            let place = self.place_of(row.ret);
            let to = t.push(AsmOperand::Mem { addr: place, offset: 0 });
            let register = t.take(false);
            t.after.push(format!("{} {register}, %{to}", self.mover()));
            outs.push(Out::Place(place));
        } else if gives == "ecx" {
            let place = self.general("cx");
            let n = t.push(AsmOperand::Out { ty: T::I32, place, early: false });
            outs.push(Out::Register(n, T::I32));
        } else {
            let (d, out) = self.write(&mut t, Kind::Int { bytes: 1, signed: false }, None, false, false);
            t.after.push(format!("set{gives} {d}"));
            outs.push(out);
        }
        if explicit {
            for (n, register) in [(1, "ax"), (3, "dx")] {
                let value = self.scalar_as(args[n], T::I32);
                let place = self.general(register);
                t.push(AsmOperand::In { value, place });
            }
        }
        let way = self.read(&mut t, args[how], row.params[how], memory);
        let y = self.read(&mut t, args[b], row.params[b], memory);
        let x = self.read(&mut t, args[a], row.params[a], memory);
        let name = self.vex(name);
        t.lines.push(format!("{name} {way}, {y}, {x}"));
        if name.ends_with('m') && !mask {
            t.clobber("xmm0");
        }
        if name.ends_with('i') && gives != "ecx" {
            let AsmPlace::Fixed(cx) = self.general("cx") else { unreachable!("a register") };
            t.clobber(&cx);
        }
        let r = self.finish(t, &outs)[0];
        if mask { r } else { Arg::Val(self.scalar_as(r, T::I32)) }
    }

    /// The instructions of SSE whose third operand is xmm0: `vpblendvb` and
    /// its siblings have it anywhere.
    fn with_mask(&mut self, row: &Row, name: &str, args: &[Arg]) -> Arg {
        let memory = self.own_registers(row);
        let avx = cpu::current().has(Features::AVX) && !name.starts_with("sha");
        let mut t = Text::default();
        let kind = row.ret;
        if avx {
            let (d, out) = self.write(&mut t, kind, None, false, memory);
            let mut words = vec![];
            for i in [2, 1, 0] {
                words.push(self.read(&mut t, args[i], kind, memory));
            }
            t.lines.push(format!("v{name} {}, {d}", words.join(", ")));
            return self.finish(t, &[out])[0];
        }
        if memory {
            self.read(&mut t, args[2], kind, true);
        }
        let (d, out) = self.write(&mut t, kind, Some((args[0], kind)), false, memory);
        let b = self.read(&mut t, args[1], kind, memory);
        if !memory {
            let addr = self.address_of(args[2]);
            let value = self.load(vector_type(kind), addr, 0);
            t.push(AsmOperand::In { value, place: AsmPlace::Fixed("xmm0".into()) });
        }
        t.lines.push(format!("{name} %%xmm0, {b}, {d}"));
        self.finish(t, &[out])[0]
    }

    /// A copy of a vector in a slot that a statement reaches from the
    /// register of the frame: one aligned to 16 bytes at most.
    fn in_frame(&mut self, a: Arg, kind: Kind) -> Arg {
        let from = self.address_of(a);
        let (t, parts) = self.parts_of(Lane::I64, kind.vector_bytes());
        let to = self.slot(kind.vector_bytes(), 16);
        for i in 0..parts {
            let x = self.load(t, from, 16 * i);
            self.store(x, to, 16 * i);
        }
        Arg::Mem(to)
    }

    /// The elements of a table at the indices of a vector, those the signs
    /// of a mask choose.
    fn gather(&mut self, row: &Row, name: &str, args: &[Arg], loc: Loc) -> Result<Arg> {
        let memory = self.own_registers(row);
        let masked = args.len() == 5;
        let kind = row.ret;
        let (base, index, scale) = if masked { (1, 2, 4) } else { (0, 1, 2) };
        let scale = args[scale];
        if matches!(scale, Arg::Imm(n) if !matches!(n, 1 | 2 | 4 | 8)) {
            return err(loc, format!("the scale of '{}' is 1, 2, 4 or 8", row.name));
        }
        // (Without a mask, a value of its own cuts the dependence.)
        let (old, mask) = if masked {
            (args[0], args[3])
        } else {
            let all = |f: &mut Self, bits: u8| {
                f.by_parts(kind, Lane::I64, &[], |f, t, _| {
                    let bytes = std::array::from_fn(|i| if i < t.bytes() as usize { bits } else { 0 });
                    f.push(Inst::VConst(bytes), Some(t))
                })
            };
            (all(self, 0), all(self, 255))
        };
        let mut t = Text { volatile: false, memory: true, ..Text::default() };
        let mut places = [(old, kind), (mask, kind), (args[index], row.params[index])];
        if self.conv == Conv::I386 {
            // Vectors read from the frame, whose addresses take none of the
            // few registers.
            places = places.map(|(a, k)| (self.in_frame(a, k), k));
        }
        let [old, mask, index] = places;
        let (d, out) = self.write(&mut t, kind, Some(old), true, memory);
        let m = if memory {
            // (The text's own register, which it may change.)
            self.read(&mut t, mask.0, mask.1, true)
        } else {
            self.write(&mut t, kind, Some(mask), true, false).0
        };
        let base = self.address_of(args[base]);
        let base = t.push(AsmOperand::In { value: base, place: AsmPlace::Class(AsmClass::Int) });
        let i = self.read(&mut t, index.0, index.1, memory);
        let scale = match scale {
            Arg::Imm(n) => n.to_string(),
            // The optimizer may still find it.
            n => {
                let value = self.scalar_as(n, T::I32);
                let takes = [1, 2, 4, 8].map(|n| AsmConstant::Range(n, n)).to_vec();
                format!("%c{}", t.push(AsmOperand::In { value, place: AsmPlace::Constant(takes) }))
            }
        };
        t.lines.push(format!("{name} {m}, (%{base},{i},{scale}), {d}"));
        Ok(self.finish(t, &[out])[0])
    }

    /// The operations on general registers.
    fn general_verb(&mut self, row: &Row, verb: &str, words: &[&str], args: &[Arg], loc: Loc) -> Result<Arg> {
        let word = |i: usize| words.get(i).copied().unwrap_or_default();
        let t = self.scalar_type(row.ret);
        let size = |t: T| if t == T::I64 { "" } else { "k" };
        let write = |f: &mut Self, v: Value, p: Value, off: i64| {
            let t = f.ty(v);
            let s = f.store(v, p, off);
            f.misaligned(s, t, 1);
        };
        Ok(match verb {
            "mulx" => {
                let (a, b) = (self.scalar_as(args[0], t), self.scalar_as(args[1], t));
                let text = format!("{} %{1}2, %{1}0, %{1}1", word(0), size(t));
                let r = self.general_asm(
                    &text,
                    &[(t, None, None), (t, None, None)],
                    &[(b, None), (a, Some("dx"))],
                    (false, false),
                );
                let p = self.address_of(args[2]);
                write(self, r[1], p, 0);
                Arg::Val(r[0])
            }
            "carry" => {
                let t = self.scalar_type(row.params[1]);
                let c = self.scalar_as(args[0], T::I8);
                let (a, b) = (self.scalar_as(args[1], t), self.scalar_as(args[2], t));
                // The addition sets the carry if there is one to add.
                let text = format!("addb $-1, %b0\n\t{} %{1}2, %{1}1\n\tsetc %b0", word(0), size(t));
                let r = self.general_asm(
                    &text,
                    &[(T::I8, None, Some(c)), (t, None, Some(a))],
                    &[(b, None)],
                    (false, false),
                );
                let p = self.address_of(args[3]);
                write(self, r[1], p, 0);
                Arg::Val(r[0])
            }
            "random" => {
                let t = match word(0).as_bytes()[word(0).len() - 1] {
                    b'w' => T::I16,
                    b'l' => T::I32,
                    _ => T::I64,
                };
                let text = format!("{} %{}0\n\tsetc %b1", word(0), width(t));
                let r = self.general_asm(&text, &[(t, None, None), (T::I8, None, None)], &[], (true, false));
                let p = self.address_of(args[0]);
                write(self, r[0], p, 0);
                Arg::Val(self.scalar_as(Arg::Val(r[1]), T::I32))
            }
            "readreg" => {
                let text = format!("{} %{}0", word(0), size(t));
                Arg::Val(self.general_asm(&text, &[(t, None, None)], &[], (true, false))[0])
            }
            "rdtsc" | "rdtscp" | "rdpmc" | "xgetbv" => {
                let (low, high) = ((T::I32, Some("ax"), None), (T::I32, Some("dx"), None));
                let r = match verb {
                    "rdtsc" => self.general_asm(verb, &[low, high], &[], (true, false)),
                    "rdtscp" => self.general_asm(verb, &[low, high, (T::I32, Some("cx"), None)], &[], (true, false)),
                    _ => {
                        let n = self.scalar_as(args[0], T::I32);
                        self.general_asm(verb, &[low, high], &[(n, Some("cx"))], (true, false))
                    }
                };
                if verb == "rdtscp" {
                    let p = self.address_of(args[0]);
                    write(self, r[2], p, 0);
                }
                self.joined(r[0], r[1])
            }
            "monitor" => {
                let p = self.address_of(args[0]);
                let (e, h) = (self.scalar_as(args[1], T::I32), self.scalar_as(args[2], T::I32));
                self.general_asm("monitor", &[], &[(p, Some("ax")), (e, Some("cx")), (h, Some("dx"))], (true, true));
                Arg::None
            }
            "mwait" => {
                let (e, h) = (self.scalar_as(args[0], T::I32), self.scalar_as(args[1], T::I32));
                self.general_asm("mwait", &[], &[(e, Some("cx")), (h, Some("ax"))], (true, true));
                Arg::None
            }
            "barrier" => {
                self.general_asm("", &[], &[], (true, true));
                Arg::None
            }
            "xsetbv" => {
                let (n, x) = (self.scalar_as(args[0], T::I32), self.scalar_as(args[1], T::I64));
                let by = self.iconst(T::I64, 32);
                let high = self.bin(IrBin::LShr, x, by);
                let (low, high) = (self.resize(x, T::I32, false), self.resize(high, T::I32, false));
                let ins = [(n, Some("cx")), (low, Some("ax")), (high, Some("dx"))];
                self.general_asm("xsetbv", &[], &ins, (true, true));
                Arg::None
            }
            "cpuid" => {
                let leaf = self.scalar_as(args[1], T::I32);
                let sub = self.scalar_as(args.get(2).copied().unwrap_or(Arg::Imm(0)), T::I32);
                let outs = [
                    (T::I32, Some("ax"), Some(leaf)),
                    (T::I32, Some("bx"), None),
                    (T::I32, Some("cx"), Some(sub)),
                    (T::I32, Some("dx"), None),
                ];
                let r = self.general_asm("cpuid", &outs, &[], (true, false));
                let p = self.address_of(args[0]);
                for (i, &v) in r.iter().enumerate() {
                    write(self, v, p, 4 * i as i64);
                }
                Arg::None
            }
            "scan" => {
                let t = self.scalar_type(row.params[1]);
                let x = self.scalar_as(args[1], t);
                // Of 0, the index is not said: the bits of 0 here.
                let text = format!("{} %{1}1, %{1}0", word(0), size(t));
                let r = self.general_asm(&text, &[(t, None, Some(x))], &[(x, None)], (false, false));
                let index = self.scalar_as(Arg::Val(r[0]), T::I32);
                let p = self.address_of(args[0]);
                write(self, index, p, 0);
                let zero = self.iconst(t, 0);
                let some = self.icmp(ICond::Ne, x, zero);
                Arg::Val(some)
            }
            "widemul" => {
                let op = if word(0) == "s" { CastOp::Sext } else { CastOp::Zext };
                let (a, b) = (self.scalar_as(args[0], T::I32), self.scalar_as(args[1], T::I32));
                let (a, b) = (self.cast_ir(op, a, T::I64), self.cast_ir(op, b, T::I64));
                Arg::Val(self.bin(IrBin::Mul, a, b))
            }
            "mul128" => {
                let (a, b) = (self.scalar_as(args[0], T::I64), self.scalar_as(args[1], T::I64));
                let outs = [(T::I64, Some("ax"), Some(a)), (T::I64, Some("dx"), None)];
                let r = self.general_asm(&format!("{} %2", word(0)), &outs, &[(b, None)], (false, false));
                if word(1) == "high" {
                    return Ok(Arg::Val(r[1]));
                }
                let p = self.address_of(args[2]);
                write(self, r[1], p, 0);
                Arg::Val(r[0])
            }
            "div128" => {
                let (high, low) = (self.scalar_as(args[0], T::I64), self.scalar_as(args[1], T::I64));
                let by = self.scalar_as(args[2], T::I64);
                let outs = [(T::I64, Some("ax"), Some(low)), (T::I64, Some("dx"), Some(high))];
                let r = self.general_asm(&format!("{} %2", word(0)), &outs, &[(by, None)], (true, false));
                let p = self.address_of(args[3]);
                write(self, r[1], p, 0);
                Arg::Val(r[0])
            }
            "shift128" => {
                let (low, high) = (self.scalar_as(args[0], T::I64), self.scalar_as(args[1], T::I64));
                let n = self.scalar_as(args[2], T::I8);
                let (into, from, name) = if word(0) == "l" { (high, low, "shldq") } else { (low, high, "shrdq") };
                let text = format!("{name} %%cl, %1, %0");
                Arg::Val(
                    self.general_asm(
                        &text,
                        &[(T::I64, None, Some(into))],
                        &[(from, None), (n, Some("cx"))],
                        (false, false),
                    )[0],
                )
            }
            "string" => {
                let word = word(0);
                let to = self.address_of(args[0]);
                let n = self.scalar_as(args[2], self.size_t());
                let copy = word.starts_with("movs");
                let mut outs = vec![(T::Ptr, Some("di"), Some(to)), (self.size_t(), Some("cx"), Some(n))];
                let mut ins = vec![];
                if copy {
                    let from = self.address_of(args[1]);
                    outs.push((T::Ptr, Some("si"), Some(from)));
                } else {
                    let v = self.scalar_of(args[1], row.params[1]);
                    ins.push((v, Some("ax")));
                }
                self.general_asm(&format!("rep {word}"), &outs, &ins, (true, true));
                Arg::None
            }
            "segment" => {
                let at = self.scalar_as(args[0], T::I64);
                let text = format!("{} %%gs:(%1), %{}0", word(0), width(t));
                Arg::Val(self.general_asm(&text, &[(t, None, None)], &[(at, None)], (true, true))[0])
            }
            _ => return err(loc, format!("internal error: the operation '{verb}' of '{}'", row.name)),
        })
    }
}

/// The type of the IR of a vector: its lanes are those of its elements, so
/// that a slot mostly holds one type.
fn vector_type(kind: Kind) -> T {
    let lane = lane_of(kind);
    if kind.vector_bytes() == 32 { T::Wide(lane) } else { T::Vector(lane) }
}

fn lane_of(kind: Kind) -> Lane {
    match kind {
        Kind::Vector { elem: 'f', .. } => Lane::F32,
        Kind::Vector { elem: 'd', .. } => Lane::F64,
        _ => Lane::I64,
    }
}

/// The letter that names a general register in the width of a type.
fn width(t: T) -> &'static str {
    match t {
        T::I8 => "b",
        T::I16 => "w",
        T::I32 => "k",
        _ => "",
    }
}

fn scalar_name(t: T) -> &'static str {
    match t {
        T::I8 => "i8",
        T::I16 => "i16",
        T::I32 => "i32",
        T::F32 => "f32",
        T::F64 => "f64",
        _ => "i64",
    }
}

/// The instructions that read and write one lane.
fn extractor(lane: Lane) -> &'static str {
    match lane {
        Lane::I8 => "pextrb",
        Lane::I16 => "pextrw",
        Lane::I32 => "pextrd",
        _ => "pextrq",
    }
}

fn inserter(lane: Lane) -> &'static str {
    match lane {
        Lane::I8 => "pinsrb",
        Lane::I16 => "pinsrw",
        Lane::I32 => "pinsrd",
        _ => "pinsrq",
    }
}
