//! The functions of `<arm_neon.h>` and of `<arm_acle.h>`
//! ([`crate::simd::neon`]): one instruction of inline assembly each, whose
//! operands are in registers the allocator chooses, or an operation of the
//! IR where one does the same on 16 bytes.
//!
//! A vector is in memory between two of them, as every vector here, in a
//! slot the optimizer makes a register of: one of 8 bytes is the `f64` of
//! its bits, the `d` register of the instructions, as it is when it crosses
//! calls. A scalar goes to a register of vectors and comes back from it
//! where the instruction wants it there.

use super::*;
use crate::simd::neon::{Elem, How, Kind, Row};
use ryvex_ir::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace, Lane};

/// The value of an argument.
#[derive(Clone, Copy, Debug)]
enum Arg {
    /// The address of a vector, of a structure of them, or of 128 bits.
    Mem(Value),
    Val(Value),
    Num(Number),
}

/// The number of a lane, or another that an instruction holds.
#[derive(Clone, Copy, Debug)]
enum Number {
    Known(i64),
    /// What the optimizer must make a constant, between these two, once the
    /// function is a part of its callers: refused otherwise.
    Later(Value, i64, i64),
}

/// The registers that hold lists of vectors, which follow each other: those
/// a call overwrites and that carry no argument.
const LISTS: [&str; 4] = ["v16", "v17", "v18", "v19"];

const HALVES: T = T::Vector(Lane::F64);

/// The lane of the IR for an element.
fn lane_of(e: Elem) -> Lane {
    match (e.in_float(), e.bits) {
        (true, 32) => Lane::F32,
        (true, _) => Lane::F64,
        (_, 8) => Lane::I8,
        (_, 16) => Lane::I16,
        (_, 32) => Lane::I32,
        _ => Lane::I64,
    }
}

/// The type of a vector in a register.
fn vector_type(e: Elem, whole: bool) -> T {
    if whole { T::Vector(lane_of(e)) } else { T::F64 }
}

/// The letter of a lane, and of the scalar register of its size.
fn letter(bits: u32) -> char {
    match bits {
        8 => 'b',
        16 => 'h',
        32 => 's',
        64 => 'd',
        _ => 'q',
    }
}

/// The lanes of a vector as the assembler writes them: `8h`.
fn shape(bits: u32, whole: bool) -> String {
    format!("{}{}", (if whole { 128 } else { 64 }) / bits, letter(bits))
}

/// Whether an instruction works on bits, and is written on bytes.
fn of_bits(name: &str) -> bool {
    matches!(name, "and" | "orr" | "eor" | "bic" | "orn" | "bsl" | "not" | "eor3" | "bcax")
}

/// Whether a vector of one lane of 64 bits is written `v0.1d`, not `d0`.
fn one_lane_is_vector(name: &str) -> bool {
    name.ends_with("lp") || name.starts_with("pmull")
}

/// The operands of a statement, by their numbers.
#[derive(Default)]
struct Operands(Vec<AsmOperand>);

impl Operands {
    fn push(&mut self, o: AsmOperand) -> usize {
        self.0.push(o);
        self.0.len() - 1
    }

    fn output(&mut self, ty: T) -> usize {
        let class = if ty.is_int() { AsmClass::Int } else { AsmClass::Vector };
        self.push(AsmOperand::Out { ty, place: AsmPlace::Class(class), early: false })
    }

    /// A number, as the text has it.
    fn number(&mut self, n: Number) -> String {
        match n {
            Number::Known(n) => n.to_string(),
            Number::Later(value, low, high) => {
                let place = AsmPlace::Constant(vec![AsmConstant::Range(low, high)]);
                format!("%c{}", self.push(AsmOperand::In { value, place }))
            }
        }
    }

    /// A value in a register of vectors.
    fn vector(&mut self, value: Value) -> usize {
        self.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Vector) })
    }
}

impl FnGen<'_> {
    /// The value of a call of a function of the table.
    pub(super) fn neon(&mut self, row: &'static Row, args: &[Expr]) -> Result<RV> {
        let mut values = vec![];
        for (kind, e) in row.params.iter().zip(args) {
            values.push(match kind {
                Kind::Vector(..) | Kind::Several(..) | Kind::Scalar(Elem { bits: 128, .. }) => Arg::Mem(self.mem(e)?),
                Kind::Lane(_) | Kind::Constant(..) => Arg::Num(match consteval::int(e, self.types) {
                    Some(n) => Number::Known(n),
                    None => {
                        let (low, high) = match *kind {
                            Kind::Constant(low, high) => (low, high),
                            Kind::Lane(n) => (0, n - 1),
                            _ => unreachable!("a number"),
                        };
                        Number::Later(self.rval(e)?, low.into(), high.into())
                    }
                }),
                _ => Arg::Val(self.rval(e)?),
            });
        }
        let r = match &row.how {
            How::Instruction { name, tied, swapped, zero } => {
                if *swapped {
                    values.swap(0, 1);
                }
                self.neon_instruction(name, row.ret, &row.params, &values, *tied, *zero)
            }
            How::Verb { name, tied, words } => self.neon_verb(row, name, *tied, words, &values),
        };
        Ok(match r {
            None => RV::None,
            Some(Arg::Mem(a)) => RV::Mem(a),
            Some(Arg::Val(v)) => RV::Val(v),
            Some(Arg::Num(_)) => unreachable!("no constant is a result"),
        })
    }

    // --- Values in registers of vectors ---

    /// Reads a vector (or 8 or 16 bytes of a structure of them), whose
    /// alignment may be that of its elements alone.
    fn neon_load(&mut self, e: Elem, whole: bool, addr: Value, off: i64) -> Value {
        let t = vector_type(e, whole);
        let align = self.base_align(addr, off);
        let v = self.load(t, addr, off);
        self.misaligned(v, t, align);
        v
    }

    /// The value of a vector or of a scalar in a register of vectors.
    fn neon_register(&mut self, kind: Kind, a: Arg) -> Value {
        match (kind, a) {
            (Kind::Vector(e, whole), Arg::Mem(addr)) => self.neon_load(e, whole, addr, 0),
            (Kind::Scalar(Elem { bits: 128, .. }), Arg::Mem(addr)) => {
                let (low, high) = (self.load(T::I64, addr, 0), self.load(T::I64, addr, 8));
                let v = self.push(Inst::VSplat(low), Some(T::Vector(Lane::I64)));
                self.push(Inst::VInsert(v, high, 1), Some(T::Vector(Lane::I64)))
            }
            (_, Arg::Val(v)) => match self.ty(v) {
                t if t.is_float() => v,
                T::I64 => self.cast_ir(CastOp::Bitcast, v, T::F64),
                _ => {
                    let v = self.resize(v, T::I32, false);
                    self.cast_ir(CastOp::Bitcast, v, T::F32)
                }
            },
            _ => unreachable!("no value of a register: {kind:?}"),
        }
    }

    /// The type of the register a result comes in.
    fn neon_register_type(&self, kind: Kind) -> T {
        match kind {
            Kind::Vector(e, whole) => vector_type(e, whole),
            Kind::Scalar(e) if e.bits == 128 => T::Vector(Lane::I64),
            Kind::Scalar(e) if e.bits == 64 => T::F64,
            _ => T::F32,
        }
    }

    /// The value of C of a result in a register of vectors.
    fn neon_result(&mut self, kind: Kind, v: Value) -> Arg {
        match kind {
            Kind::Vector(_, whole) => {
                let bytes = if whole { 16 } else { 8 };
                let out = self.slot(bytes, bytes);
                self.store(v, out, 0);
                Arg::Mem(out)
            }
            Kind::Scalar(e) if e.bits == 128 => {
                let out = self.slot(16, 16);
                let v = self.cast_ir(CastOp::Bitcast, v, T::Vector(Lane::I64));
                for k in 0..2 {
                    let x = self.push(Inst::VExtract(v, k), Some(T::I64));
                    self.store(x, out, 8 * i64::from(k));
                }
                Arg::Mem(out)
            }
            Kind::Scalar(e) if e.in_float() => Arg::Val(v),
            Kind::Scalar(e) => {
                let wide = if e.bits == 64 { T::I64 } else { T::I32 };
                let x = self.cast_ir(CastOp::Bitcast, v, wide);
                Arg::Val(self.resize(x, lane_of(e).ty(), false))
            }
            _ => unreachable!("no result of a register: {kind:?}"),
        }
    }

    /// Lane `lane` of a vector in every lane of one of 16 bytes.
    fn neon_every(&mut self, e: Elem, whole: bool, addr: Value, lane: Number) -> Value {
        let t = T::Vector(lane_of(e));
        let v = self.neon_load(e, whole, addr, 0);
        let Number::Known(lane) = lane else {
            let mut o = Operands::default();
            o.output(t);
            o.vector(v);
            let lane = o.number(lane);
            let (s, c) = (shape(e.bits, true), letter(e.bits));
            return self.neon_statement(format!("dup %0.{s}, %1.{c}[{lane}]"), o)[0];
        };
        let v = if whole { v } else { self.short_of_bits(t, v) };
        let mut picks = [0u8; 32];
        picks[..lane_of(e).count() as usize].fill(lane as u8);
        self.push(Inst::VShuffle(v, v, picks), Some(t))
    }

    /// A statement: the values of its outputs, in their order.
    fn neon_statement(&mut self, template: String, operands: Operands) -> Vec<Value> {
        let outs: Vec<T> = operands
            .0
            .iter()
            .filter_map(|o| match o {
                AsmOperand::Out { ty, .. } => Some(*ty),
                _ => None,
            })
            .collect();
        let asm = Asm {
            template,
            intel: false,
            volatile: outs.is_empty(),
            memory: false,
            anywhere: true,
            operands: operands.0,
            clobbers: vec![],
        };
        let v = self.push(Inst::Asm(Box::new(asm)), outs.first().copied());
        let mut values = vec![v];
        for (i, &t) in outs.iter().enumerate().skip(1) {
            values.push(self.push(Inst::Result(v, i as u32), Some(t)));
        }
        values
    }

    // --- One instruction ---

    /// The instruction `name` on the parameters in their order.
    fn neon_instruction(
        &mut self,
        name: &str,
        ret: Kind,
        kinds: &[Kind],
        args: &[Arg],
        tied: bool,
        zero: bool,
    ) -> Option<Arg> {
        if let Some(r) = self.neon_plain(name, ret, kinds, args) {
            return Some(r);
        }
        // Only the scalars have a fused product of one `f64`.
        if matches!(name, "fmla" | "fmls")
            && matches!(ret, Kind::Vector(Elem { bits: 64, .. }, false))
            && kinds.len() == 3
            && kinds[2] == ret
        {
            let name = if name == "fmla" { "fmadd" } else { "fmsub" };
            let (kinds, args) = ([kinds[1], kinds[2], kinds[0]], [args[1], args[2], args[0]]);
            return self.neon_instruction(name, ret, &kinds, &args, false, false);
        }
        // Of scalars of 16 bits, by a lane: only the registers below v16 have
        // one the instruction names, those of the scalar instruction do not
        // matter.
        if matches!(name, "fmla" | "fmls")
            && matches!(ret, Kind::Scalar(e) if !e.in_float())
            && let (&[_, _, from, Kind::Lane(_)], &[_, _, Arg::Mem(v), Arg::Num(k)]) = (kinds, args)
        {
            let name = if name == "fmla" { "fmadd" } else { "fmsub" };
            let x = Arg::Val(self.neon_get(from, v, k));
            return self.neon_instruction(name, ret, &[ret; 3], &[args[1], x, args[0]], false, false);
        }
        let write = |n: usize, elem: Elem, whole: Option<bool>| match whole {
            // Of the bytes of a vector, whatever its lanes.
            Some(whole) if of_bits(name) => format!("%{n}.{}", shape(8, whole)),
            Some(whole) if elem.bits < 64 || whole || one_lane_is_vector(name) => {
                format!("%{n}.{}", shape(elem.bits, whole))
            }
            None if elem.bits == 128 => format!("%{n}.1q"),
            None if elem.bits == 64 && one_lane_is_vector(name) => format!("%{n}.1d"),
            _ => format!("%{}{n}", letter(elem.bits)),
        };
        let mut o = Operands::default();
        let ty = self.neon_register_type(ret);
        let out = o.output(ty);
        let mut words = vec![match ret {
            Kind::Vector(e, whole) => write(out, e, Some(whole)),
            Kind::Scalar(e) => write(out, e, None),
            _ => unreachable!("a result"),
        }];
        let mut first = 0;
        if tied {
            let v = self.neon_register(kinds[0], args[0]);
            // The low half of what becomes a whole vector.
            let value = if ty.is_vector() && self.ty(v) == T::F64 { self.short_of_bits(ty, v) } else { v };
            o.push(AsmOperand::Tied { value, to: out as u32 });
            first = 1;
        }
        for i in first..kinds.len() {
            let (kind, a) = (kinds[i], args[i]);
            let before = kinds[..i].last().copied();
            match (kind, kinds.get(i + 1), args.get(i + 1)) {
                // Four bytes of a vector, by their number.
                (Kind::Vector(..), Some(Kind::Constant(..)), Some(&Arg::Num(k))) if name.contains("dot") => {
                    let v = self.neon_register(kind, a);
                    words.push(format!("%{}.4b[{}]", o.vector(v), o.number(k)));
                    break;
                }
                // One lane of a vector: named by the instruction, but those
                // of 16 bits, which it takes from half of the registers
                // alone.
                (Kind::Vector(e, _), Some(Kind::Lane(_)), Some(&Arg::Num(k))) if e.bits >= 32 => {
                    let v = self.neon_register(kind, a);
                    words.push(format!("%{}.{}[{}]", o.vector(v), letter(e.bits), o.number(k)));
                }
                (Kind::Vector(e, whole), Some(Kind::Lane(_)), Some(&Arg::Num(k))) => {
                    let Arg::Mem(addr) = a else { unreachable!("a vector") };
                    let v = self.neon_every(e, whole, addr, k);
                    let n = o.vector(v);
                    words.push(match before {
                        Some(Kind::Vector(e, whole)) => write(n, e, Some(whole)),
                        _ => write(n, e, None),
                    });
                }
                // A scalar by every lane of the vector before it.
                (Kind::Scalar(e), ..) if let Some(Kind::Vector(_, whole)) = before => {
                    let Arg::Val(x) = a else { unreachable!("a scalar") };
                    if e.in_float() {
                        words.push(format!("%{}.{}[0]", o.vector(x), letter(e.bits)));
                    } else {
                        let v = self.push(Inst::VSplat(x), Some(T::Vector(lane_of(e))));
                        words.push(write(o.vector(v), e, Some(whole)));
                    }
                }
                (Kind::Vector(e, whole), ..) => {
                    let v = self.neon_register(kind, a);
                    words.push(write(o.vector(v), e, Some(whole)));
                }
                (Kind::Scalar(e), ..) => {
                    let v = self.neon_register(kind, a);
                    words.push(write(o.vector(v), e, None));
                }
                (Kind::Constant(..), ..) => {
                    let Arg::Num(k) = a else { unreachable!("a constant") };
                    words.push(format!("#{}", o.number(k)));
                }
                (Kind::Lane(_), ..) => {}
                _ => unreachable!("no operand of an instruction: {kind:?}"),
            }
        }
        if zero {
            words.push(if name.starts_with('f') { "#0.0" } else { "#0" }.into());
        }
        let v = self.neon_statement(format!("{name} {}", words.join(", ")), o)[0];
        Some(self.neon_result(ret, v))
    }

    /// What an operation of the IR computes: of two vectors of 16 bytes, of
    /// two integers of 64 bits.
    fn neon_plain(&mut self, name: &str, ret: Kind, kinds: &[Kind], args: &[Arg]) -> Option<Arg> {
        let op = match name {
            "add" => IrBin::Add,
            "sub" => IrBin::Sub,
            "mul" => IrBin::Mul,
            "and" => IrBin::And,
            "orr" => IrBin::Or,
            "eor" => IrBin::Xor,
            "fadd" => IrBin::FAdd,
            "fsub" => IrBin::FSub,
            "fmul" => IrBin::FMul,
            "fdiv" => IrBin::FDiv,
            _ => return None,
        };
        // The IR has no floats of 16 bits.
        if matches!(ret, Kind::Vector(e, _) if e.is_float() && !e.in_float()) {
            return None;
        }
        let ([a, b], true) = (kinds, kinds.iter().all(|k| *k == ret)) else { return None };
        if !matches!(ret, Kind::Vector(_, true)) && ret != Kind::Scalar(Elem { kind: 's', bits: 64 }) {
            return None;
        }
        let value = |f: &mut Self, k: Kind, a: Arg| match (k, a) {
            (Kind::Scalar(_), Arg::Val(v)) => v,
            _ => f.neon_register(k, a),
        };
        let (x, y) = (value(self, *a, args[0]), value(self, *b, args[1]));
        if let Kind::Scalar(_) = ret {
            return Some(Arg::Val(self.bin(op, x, y)));
        }
        let t = self.ty(x);
        let v = self.push(Inst::VBin(op, x, y), Some(t));
        Some(self.neon_result(ret, v))
    }

    // --- The others ---

    fn neon_verb(&mut self, row: &Row, verb: &str, tied: bool, words: &str, args: &[Arg]) -> Option<Arg> {
        let ret = row.ret;
        let mem = |i: usize| match args[i] {
            Arg::Mem(a) => a,
            _ => unreachable!("the argument {i} of {} is no vector", row.name),
        };
        let val = |i: usize| match args[i] {
            Arg::Val(v) => v,
            _ => unreachable!("the argument {i} of {} is no scalar", row.name),
        };
        let number = |i: usize| match args[i] {
            Arg::Num(k) => k,
            _ => unreachable!("the argument {i} of {} is no constant", row.name),
        };
        Some(match verb {
            // The same bits.
            "cast" => {
                let v = self.neon_register(row.params[0], args[0]);
                let v = self.cast_ir(CastOp::Bitcast, v, self.neon_register_type(ret));
                self.neon_result(ret, v)
            }
            // `a + b * c`, one operation as in the C of the documentation:
            // fused where the program allows it.
            "fmla" | "fmls" => {
                if self.contract != FpContract::Off {
                    return self.neon_instruction(verb, ret, &row.params, args, true, false);
                }
                let product = self.neon_instruction("fmul", ret, &row.params[1..], &args[1..], false, false)?;
                let name = if verb == "fmla" { "fadd" } else { "fsub" };
                return self.neon_instruction(name, ret, &[ret, ret], &[args[0], product], false, false);
            }
            // The two lanes of a vector of 8 bytes, to the first.
            "pair" => {
                let v = self.neon_register(row.params[0], args[0]);
                let mut o = Operands::default();
                o.output(T::F32);
                o.vector(v);
                let r = self.neon_statement(format!("{words} %0.2s, %1.2s, %1.2s"), o)[0];
                self.neon_result(ret, r)
            }
            // The four lanes of a vector, by pairs.
            "four" => {
                let v = self.neon_register(row.params[0], args[0]);
                let mut o = Operands::default();
                o.output(T::Vector(Lane::F32));
                o.vector(v);
                let two = self.neon_statement(format!("{words} %0.4s, %1.4s, %1.4s"), o)[0];
                let mut o = Operands::default();
                o.output(T::F32);
                o.vector(two);
                let r = self.neon_statement(format!("{words} %s0, %1.2s"), o)[0];
                self.neon_result(ret, r)
            }
            "ext" => {
                let Kind::Vector(e, whole) = ret else { unreachable!("vectors") };
                let (a, b) = (self.neon_register(ret, args[0]), self.neon_register(ret, args[1]));
                let mut o = Operands::default();
                o.output(self.neon_register_type(ret));
                o.vector(a);
                o.vector(b);
                let bytes = i64::from(e.bits / 8);
                let at = match number(2) {
                    Number::Known(n) => Number::Known(n * bytes),
                    Number::Later(n, low, high) => {
                        // A lane the vector does not have stays one of those.
                        let (n, by) = (self.resize(n, T::I64, true), self.iconst(T::I64, bytes));
                        Number::Later(self.bin(IrBin::Mul, n, by), low * bytes, high * bytes)
                    }
                };
                let (s, at) = (shape(8, whole), o.number(at));
                let r = self.neon_statement(format!("ext %0.{s}, %1.{s}, %2.{s}, #{at}"), o)[0];
                self.neon_result(ret, r)
            }
            "both" => {
                let Kind::Several(e, whole, _) = ret else { unreachable!("two vectors") };
                let bytes = if whole { 16 } else { 8 };
                let (a, b) = (self.neon_register(row.params[0], args[0]), self.neon_register(row.params[1], args[1]));
                let out = self.slot(2 * bytes, bytes);
                let s = shape(e.bits, whole);
                for k in 0..2 {
                    let mut o = Operands::default();
                    o.output(vector_type(e, whole));
                    o.vector(a);
                    o.vector(b);
                    let r = self.neon_statement(format!("{words}{} %0.{s}, %1.{s}, %2.{s}", k + 1), o)[0];
                    self.store(r, out, bytes as i64 * k);
                }
                Arg::Mem(out)
            }
            "tbl" => self.neon_table(ret, None, (row.params[0], mem(0)), args[1]),
            "tbx" => self.neon_table(ret, Some(args[0]), (row.params[1], mem(1)), args[2]),
            "combine" => {
                let (low, high) =
                    (self.neon_register(row.params[0], args[0]), self.neon_register(row.params[1], args[1]));
                let v = self.neon_combine(low, Some(high));
                let v = self.cast_ir(CastOp::Bitcast, v, self.neon_register_type(ret));
                self.neon_result(ret, v)
            }
            "half" => {
                let v = self.neon_register(row.params[0], args[0]);
                let v = self.cast_ir(CastOp::Bitcast, v, HALVES);
                let half = if words == "0" { 0 } else { 1 };
                let r = self.push(Inst::VExtract(v, half), Some(T::F64));
                self.neon_result(ret, r)
            }
            "get" => Arg::Val(self.neon_get(row.params[0], mem(0), number(1))),
            "set" => self.neon_set(ret, val(0), mem(1), number(2)),
            "copy" => {
                let (Kind::Vector(e, whole), Kind::Vector(_, from)) = (ret, row.params[2]) else {
                    unreachable!("vectors")
                };
                if e.count(whole) == 1 {
                    return Some(self.neon_splat(ret, e, from, mem(2), number(3)));
                }
                let (a, b) = (self.neon_register(ret, args[0]), self.neon_register(row.params[2], args[2]));
                let mut o = Operands::default();
                let out = o.output(self.neon_register_type(ret));
                o.push(AsmOperand::Tied { value: a, to: out as u32 });
                o.vector(b);
                let (c, to, from) = (letter(e.bits), o.number(number(1)), o.number(number(3)));
                let r = self.neon_statement(format!("ins %0.{c}[{to}], %2.{c}[{from}]"), o)[0];
                self.neon_result(ret, r)
            }
            "dup" => self.neon_dup(ret, val(0)),
            "splat" => {
                let Kind::Vector(e, from) = row.params[0] else { unreachable!("a vector") };
                self.neon_splat(ret, e, from, mem(0), number(1))
            }
            "load" => {
                let p = val(0);
                if let Kind::Scalar(_) = ret {
                    let out = self.slot(16, 16);
                    for k in 0..2 {
                        let x = self.load(T::I64, p, 8 * k);
                        self.misaligned(x, T::I64, 1);
                        self.store(x, out, 8 * k);
                    }
                    return Some(Arg::Mem(out));
                }
                let t = self.neon_register_type(ret);
                let v = self.load(t, p, 0);
                self.misaligned(v, t, 1);
                self.neon_result(ret, v)
            }
            "store" => {
                let p = val(0);
                if let Kind::Scalar(_) = row.params[1] {
                    for k in 0..2 {
                        let x = self.load(T::I64, mem(1), 8 * k);
                        let s = self.store(x, p, 8 * k);
                        self.misaligned(s, T::I64, 1);
                    }
                    return None;
                }
                let v = self.neon_register(row.params[1], args[1]);
                let s = self.store(v, p, 0);
                let t = self.ty(v);
                self.misaligned(s, t, 1);
                return None;
            }
            "load1" => {
                let Kind::Vector(e, _) = ret else { unreachable!("a vector") };
                let x = self.neon_element(e, val(0));
                self.neon_dup(ret, x)
            }
            "loadlane" => {
                let Kind::Vector(e, _) = ret else { unreachable!("a vector") };
                let x = self.neon_element(e, val(0));
                self.neon_set(ret, x, mem(1), number(2))
            }
            "storelane" => {
                let x = self.neon_get(row.params[1], mem(1), number(2));
                let s = self.store(x, val(0), 0);
                let t = self.ty(x);
                self.misaligned(s, t, 1);
                return None;
            }
            "read" => self.neon_read(row, words, val(0), args),
            "write" => {
                self.neon_write(row, words, val(0), args);
                return None;
            }
            "turn" => {
                let Kind::Vector(e, whole) = ret else { unreachable!("a vector") };
                let (name, turn) = words.split_once(' ').expect("an instruction and an angle");
                let mut o = Operands::default();
                let out = o.output(self.neon_register_type(ret));
                let first = usize::from(name == "fcmla");
                if first == 1 {
                    let value = self.neon_register(ret, args[0]);
                    o.push(AsmOperand::Tied { value, to: out as u32 });
                }
                let s = shape(e.bits, whole);
                let mut text = format!("{name} %{out}.{s}");
                for i in first..first + 2 {
                    let v = match (args.get(i + 1), row.params[i]) {
                        // One number of a vector of them: two lanes.
                        (Some(&Arg::Num(k)), Kind::Vector(_, from)) => {
                            self.neon_every(Elem { kind: 'u', bits: 2 * e.bits }, from, mem(i), k)
                        }
                        (_, kind) => self.neon_register(kind, args[i]),
                    };
                    text.push_str(&format!(", %{}.{s}", o.vector(v)));
                }
                let r = self.neon_statement(format!("{text}, #{turn}"), o)[0];
                self.neon_result(ret, r)
            }
            // The text of the line, its scalars in the registers of vectors.
            "text" => {
                let mut o = Operands::default();
                let out = o.output(self.neon_register_type(ret));
                for (i, &kind) in row.params.iter().enumerate() {
                    let value = self.neon_register(kind, args[i]);
                    if i == 0 && tied {
                        o.push(AsmOperand::Tied { value, to: out as u32 });
                    } else {
                        o.vector(value);
                    }
                }
                let r = self.neon_statement(words.into(), o)[0];
                self.neon_result(ret, r)
            }
            // The same, its integers in general registers.
            "general" => {
                let Kind::Scalar(e) = ret else { unreachable!("a scalar") };
                let mut o = Operands::default();
                o.output(if e.is_float() { self.neon_register_type(ret) } else { lane_of(e).ty() });
                let mut text = words.to_string();
                for (i, &a) in args.iter().enumerate() {
                    let value = match (a, row.params[i]) {
                        (Arg::Num(k), _) => {
                            text.push_str(&format!(", #{}", o.number(k)));
                            continue;
                        }
                        (_, kind @ Kind::Scalar(e)) if e.is_float() => self.neon_register(kind, a),
                        _ => val(i),
                    };
                    let class = if self.ty(value).is_float() { AsmClass::Vector } else { AsmClass::Int };
                    o.push(AsmOperand::In { value, place: AsmPlace::Class(class) });
                }
                let r = self.neon_statement(text, o)[0];
                if e.is_float() { self.neon_result(ret, r) } else { Arg::Val(r) }
            }
            _ => unreachable!("no verb of the table: {verb}"),
        })
    }

    /// An element of memory.
    fn neon_element(&mut self, e: Elem, p: Value) -> Value {
        let t = lane_of(e).ty();
        let x = self.load(t, p, 0);
        self.misaligned(x, t, 1);
        x
    }

    /// Two halves, the high one zero when there is none.
    fn neon_combine(&mut self, low: Value, high: Option<Value>) -> Value {
        let v = self.push(Inst::VSplat(low), Some(HALVES));
        let high = high.unwrap_or_else(|| self.fconst(T::F64, 0.0));
        self.push(Inst::VInsert(v, high, 1), Some(HALVES))
    }

    /// One lane, as a value of its type.
    fn neon_get(&mut self, kind: Kind, addr: Value, lane: Number) -> Value {
        let Kind::Vector(e, whole) = kind else { unreachable!("a vector") };
        let (t, v) = (lane_of(e).ty(), self.neon_load(e, whole, addr, 0));
        match lane {
            Number::Known(lane) if whole => return self.push(Inst::VExtract(v, lane as u8), Some(t)),
            Number::Known(_) if e.bits == 64 => return self.cast_ir(CastOp::Bitcast, v, t),
            _ => {}
        }
        let mut o = Operands::default();
        o.output(t);
        o.vector(v);
        let (c, lane) = (letter(e.bits), o.number(lane));
        let text = match (e.in_float(), e.bits) {
            (true, _) => format!("dup %{c}0, %1.{c}[{lane}]"),
            (_, 64) => format!("umov %x0, %1.d[{lane}]"),
            _ => format!("umov %w0, %1.{c}[{lane}]"),
        };
        self.neon_statement(text, o)[0]
    }

    /// A vector with a scalar in one lane.
    fn neon_set(&mut self, kind: Kind, x: Value, addr: Value, lane: Number) -> Arg {
        let Kind::Vector(e, whole) = kind else { unreachable!("a vector") };
        if e.count(whole) == 1 && matches!(lane, Number::Known(_)) {
            return self.neon_dup(kind, x);
        }
        let v = self.neon_load(e, whole, addr, 0);
        let t = self.ty(v);
        let r = if let (Number::Known(lane), true) = (lane, whole) {
            self.push(Inst::VInsert(v, x, lane as u8), Some(t))
        } else {
            let c = letter(e.bits);
            let mut o = Operands::default();
            let out = o.output(t);
            o.push(AsmOperand::Tied { value: v, to: out as u32 });
            let from = if e.in_float() {
                format!("%{}.{c}[0]", o.vector(x))
            } else {
                let n = o.push(AsmOperand::In { value: x, place: AsmPlace::Class(AsmClass::Int) });
                format!("%{}{n}", if e.bits == 64 { 'x' } else { 'w' })
            };
            let lane = o.number(lane);
            self.neon_statement(format!("ins %0.{c}[{lane}], {from}"), o)[0]
        };
        self.neon_result(kind, r)
    }

    /// A scalar in every lane.
    fn neon_dup(&mut self, kind: Kind, x: Value) -> Arg {
        let Kind::Vector(e, whole) = kind else { unreachable!("a vector") };
        let v = if whole {
            self.push(Inst::VSplat(x), Some(vector_type(e, true)))
        } else if e.bits == 64 {
            self.cast_ir(CastOp::Bitcast, x, T::F64)
        } else if let Inst::Iconst(n) = *self.func.inst(x) {
            // The bits of a constant, in each lane.
            let n = n & ((1 << e.bits) - 1);
            let all = (0..64).step_by(e.bits as usize).fold(0, |all, at| all | n << at);
            let v = self.iconst(T::I64, all as i64);
            self.cast_ir(CastOp::Bitcast, v, T::F64)
        } else {
            let mut o = Operands::default();
            o.output(T::F64);
            let from = if e.in_float() {
                format!("%{}.s[0]", o.vector(x))
            } else {
                format!("%w{}", o.push(AsmOperand::In { value: x, place: AsmPlace::Class(AsmClass::Int) }))
            };
            self.neon_statement(format!("dup %0.{}, {from}", shape(e.bits, false)), o)[0]
        };
        self.neon_result(kind, v)
    }

    /// Lane `lane` of a vector in every lane of the result.
    fn neon_splat(&mut self, ret: Kind, e: Elem, from: bool, addr: Value, lane: Number) -> Arg {
        let Kind::Vector(_, whole) = ret else { unreachable!("a vector") };
        if whole {
            let v = self.neon_every(e, from, addr, lane);
            return self.neon_result(ret, v);
        }
        let v = self.neon_load(e, from, addr, 0);
        if e.bits == 64 && !from && matches!(lane, Number::Known(_)) {
            return self.neon_result(ret, v);
        }
        let mut o = Operands::default();
        o.output(T::F64);
        o.vector(v);
        let lane = o.number(lane);
        let to = if e.bits == 64 { "%d0".to_string() } else { format!("%0.{}", shape(e.bits, false)) };
        let r = self.neon_statement(format!("dup {to}, %1.{}[{lane}]", letter(e.bits)), o)[0];
        self.neon_result(ret, r)
    }

    /// `tbl`, or `tbx`, which keeps the lanes of `kept` whose index is
    /// beyond the table. A table of vectors of 8 bytes is one of 16, the
    /// last half zeros.
    fn neon_table(&mut self, ret: Kind, kept: Option<Arg>, (table, addr): (Kind, Value), index: Arg) -> Arg {
        let Kind::Vector(_, whole) = ret else { unreachable!("a vector") };
        let (e, long, n) = match table {
            Kind::Vector(e, q) => (e, q, 1),
            Kind::Several(e, q, n) => (e, q, i64::from(n)),
            _ => unreachable!("a table"),
        };
        let mut parts = vec![];
        let mut k = 0;
        while k < n {
            if long {
                parts.push(self.neon_load(e, true, addr, 16 * k));
                k += 1;
            } else {
                let low = self.neon_load(e, false, addr, 8 * k);
                let high = (k + 1 < n).then(|| self.neon_load(e, false, addr, 8 * k + 8));
                parts.push(self.neon_combine(low, high));
                k += 2;
            }
        }
        let bytes = Elem { kind: 'u', bits: 8 };
        let index = self.neon_register(Kind::Vector(bytes, whole), index);
        let old = kept.map(|a| self.neon_register(ret, a));
        // The half of zeros is not beyond the table for `tbx`.
        let padded = !long && n % 2 == 1;
        let s = shape(8, whole);
        let mut o = Operands::default();
        let t = self.neon_register_type(ret);
        let out = o.output(t);
        let name = match old {
            Some(value) if !padded => {
                o.push(AsmOperand::Tied { value, to: out as u32 });
                "tbx"
            }
            _ => "tbl",
        };
        let list = if let [part] = parts[..] {
            format!("%{}.16b", o.vector(part))
        } else {
            for (&value, name) in parts.iter().zip(LISTS) {
                o.push(AsmOperand::In { value, place: AsmPlace::Fixed(name.into()) });
            }
            let names: Vec<String> = LISTS[..parts.len()].iter().map(|r| format!("{r}.16b")).collect();
            names.join(", ")
        };
        let i = o.vector(index);
        let r = self.neon_statement(format!("{name} %0.{s}, {{{list}}}, %{i}.{s}"), o)[0];
        let Some(old) = old.filter(|_| padded) else { return self.neon_result(ret, r) };
        // Those of the vector where the index is beyond.
        let most = self.iconst(T::I8, 8 * n - 1);
        let mask = Kind::Vector(bytes, whole);
        let most = self.neon_dup(mask, most);
        let most = self.neon_register(mask, most);
        let mut o = Operands::default();
        o.output(t);
        o.vector(index);
        o.vector(most);
        let beyond = self.neon_statement(format!("cmhi %0.{s}, %1.{s}, %2.{s}"), o)[0];
        let mut o = Operands::default();
        o.output(t);
        o.push(AsmOperand::Tied { value: beyond, to: 0 });
        o.vector(old);
        o.vector(r);
        let r = self.neon_statement(format!("bsl %0.{s}, %2.{s}, %3.{s}"), o)[0];
        self.neon_result(ret, r)
    }

    /// The registers of a list of `n` vectors, and how it is written; `one`,
    /// of one lane of each.
    fn neon_list(name: &str, e: Elem, whole: bool, n: usize, lane: Option<String>) -> (String, String) {
        let single = e.bits == 64 && !whole;
        // Vectors of one lane are not interleaved.
        let name =
            if single && lane.is_none() && !name.ends_with('r') { format!("{}1", &name[..2]) } else { name.into() };
        let s = if lane.is_some() { letter(e.bits).to_string() } else { shape(e.bits, whole) };
        let list: Vec<String> = LISTS[..n].iter().map(|r| format!("{r}.{s}")).collect();
        let at = lane.map_or(String::new(), |k| format!("[{k}]"));
        (name, format!("{{{}}}{at}", list.join(", ")))
    }

    /// `ld2 {v0.16b, v1.16b}, [x0]` and the others of several vectors, or of
    /// one lane of each.
    fn neon_read(&mut self, row: &Row, name: &str, p: Value, args: &[Arg]) -> Arg {
        let Kind::Several(e, whole, n) = row.ret else { unreachable!("several vectors") };
        let n = usize::from(n);
        let (t, bytes) = (vector_type(e, whole), if whole { 16 } else { 8 });
        let mut o = Operands::default();
        for r in &LISTS[..n] {
            o.push(AsmOperand::Out { ty: t, place: AsmPlace::Fixed(r.to_string()), early: false });
        }
        if let Some(&Arg::Mem(old)) = args.get(1) {
            for k in 0..n {
                let value = self.neon_load(e, whole, old, bytes * k as i64);
                o.push(AsmOperand::Tied { value, to: k as u32 });
            }
        }
        let from = o.push(AsmOperand::Mem { addr: p, offset: 0 });
        let lane = args.get(2).map(|a| match a {
            Arg::Num(k) => o.number(*k),
            _ => unreachable!("a lane"),
        });
        let (name, list) = Self::neon_list(name, e, whole, n, lane);
        let values = self.neon_statement(format!("{name} {list}, %{from}"), o);
        let out = self.slot(bytes as u64 * n as u64, bytes as u64);
        for (k, v) in values.into_iter().enumerate() {
            self.store(v, out, bytes * k as i64);
        }
        Arg::Mem(out)
    }

    /// `st2 {v0.16b, v1.16b}, [x0]` and the others.
    fn neon_write(&mut self, row: &Row, name: &str, p: Value, args: &[Arg]) {
        let (Kind::Several(e, whole, n), Arg::Mem(from)) = (row.params[1], args[1]) else {
            unreachable!("several vectors")
        };
        let n = usize::from(n);
        let bytes = if whole { 16 } else { 8 };
        let mut o = Operands::default();
        for (k, r) in LISTS[..n].iter().enumerate() {
            let value = self.neon_load(e, whole, from, bytes * k as i64);
            o.push(AsmOperand::In { value, place: AsmPlace::Fixed(r.to_string()) });
        }
        let to = o.push(AsmOperand::Mem { addr: p, offset: 0 });
        let lane = args.get(2).map(|a| match a {
            Arg::Num(k) => o.number(*k),
            _ => unreachable!("a lane"),
        });
        let (name, list) = Self::neon_list(name, e, whole, n, lane);
        self.neon_statement(format!("{name} {list}, %{to}"), o);
    }
}
