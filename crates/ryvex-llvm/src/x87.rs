//! `x86_fp80`, the `long double` of C on x86-64 and i686 Linux: 80 bits,
//! which the IR of RYVEX has no value for. It is kept as the integers of
//! its bits (the 64 of the significand, then the 16 of the sign and the
//! exponent: the leaves of an `i80`), and computed with the functions of
//! [`ryvex_codegen::x87`], whose operands are in memory, as the C front-end
//! does.
//!
//! The convention passes it on the stack, 16 bytes aligned on 16 (12 bytes
//! on i686), and returns it in st0: a function that returns one loads it
//! there last, and a caller stores it first.

use crate::Error;
use crate::layout::{container, show};
use crate::llvm::{Arg, Const, Operand, ParamAttrs, Ty, Typed};
use crate::translate::Fx;
use ryvex_codegen::x87::Op;
use ryvex_ir::{BinOp, ICond, Inst, Type, Value};

const FP80: Ty = Ty::X86Fp80;

fn err<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, message))
}

/// The function of the C library that an intrinsic on a `long double` is,
/// with the number of its operands.
fn library(base: &str) -> Option<(&'static str, usize)> {
    Some(match base {
        "sqrt" => ("sqrtl", 1),
        "floor" => ("floorl", 1),
        "ceil" => ("ceill", 1),
        "trunc" => ("truncl", 1),
        "round" => ("roundl", 1),
        "roundeven" => ("roundevenl", 1),
        "rint" => ("rintl", 1),
        "nearbyint" => ("nearbyintl", 1),
        "sin" => ("sinl", 1),
        "cos" => ("cosl", 1),
        "tan" => ("tanl", 1),
        "asin" => ("asinl", 1),
        "acos" => ("acosl", 1),
        "atan" => ("atanl", 1),
        "sinh" => ("sinhl", 1),
        "cosh" => ("coshl", 1),
        "tanh" => ("tanhl", 1),
        "exp" => ("expl", 1),
        "exp2" => ("exp2l", 1),
        "exp10" => ("exp10l", 1),
        "log" => ("logl", 1),
        "log2" => ("log2l", 1),
        "log10" => ("log10l", 1),
        "lrint" => ("lrintl", 1),
        "llrint" => ("llrintl", 1),
        "lround" => ("lroundl", 1),
        "llround" => ("llroundl", 1),
        "pow" => ("powl", 2),
        "atan2" => ("atan2l", 2),
        "ldexp" => ("ldexpl", 2),
        "powi" => ("__powixf2", 2),
        "minnum" => ("fminl", 2),
        "maxnum" => ("fmaxl", 2),
        "fma" => ("fmal", 3),
        _ => return None,
    })
}

impl Fx<'_, '_> {
    pub(crate) fn is_fp80(&self, ty: &Ty) -> bool {
        matches!(self.lay().resolve(ty), Ok(Ty::X86Fp80))
    }

    fn x87(&mut self, op: Op, args: Vec<Value>) {
        self.push(Inst::Call(op.name().into(), args, false), None);
    }

    /// An operation that writes a `long double`: its value.
    fn x87_giving(&mut self, op: Op, operands: &[Value]) -> Result<Vec<Value>, Error> {
        let out = self.slot(16, 16)?;
        self.x87(op, [&[out], operands].concat());
        self.load_value(&FP80, out)
    }

    /// The result of a call that just returned.
    pub(crate) fn x87_result(&mut self) -> Result<Vec<Value>, Error> {
        self.x87_giving(Op::Result, &[])
    }

    /// Loads the result of the function in st0; nothing comes between that
    /// and the return.
    pub(crate) fn x87_return(&mut self, v: &[Value]) -> Result<(), Error> {
        let a = self.spill(&FP80, v)?;
        self.x87(Op::Return, vec![a]);
        Ok(())
    }

    pub(crate) fn x87_bin(&mut self, op: &str, a: &[Value], b: &[Value]) -> Result<Vec<Value>, Error> {
        let x87 = match op {
            "fadd" => Op::Add,
            "fsub" => Op::Sub,
            "fmul" => Op::Mul,
            "fdiv" => Op::Div,
            "frem" => return self.x87_library("fmodl", &FP80, &[(FP80, a.to_vec()), (FP80, b.to_vec())]),
            _ => return err(format!("{op} on x86_fp80 is not supported")),
        };
        let (a, b) = (self.spill(&FP80, a)?, self.spill(&FP80, b)?);
        self.x87_giving(x87, &[a, b])
    }

    /// The bits of the sign, changed by an operation with a constant.
    fn x87_sign(&mut self, v: &[Value], op: BinOp, with: u64) -> Vec<Value> {
        vec![v[0], self.bin_k(op, v[1], with)]
    }

    pub(crate) fn x87_neg(&mut self, v: &[Value]) -> Vec<Value> {
        self.x87_sign(v, BinOp::Xor, 0x8000)
    }

    pub(crate) fn x87_cmp(&mut self, cond: &str, a: &[Value], b: &[Value]) -> Result<Value, Error> {
        // Which of equal (bit 0), less (1), greater (2) and unordered (3)
        // make the condition true.
        let holds = match cond {
            "false" => 0b0000u64,
            "oeq" => 0b0001,
            "olt" => 0b0010,
            "ole" => 0b0011,
            "ogt" => 0b0100,
            "oge" => 0b0101,
            "one" => 0b0110,
            "ord" => 0b0111,
            "uno" => 0b1000,
            "ueq" => 0b1001,
            "ult" => 0b1010,
            "ule" => 0b1011,
            "ugt" => 0b1100,
            "uge" => 0b1101,
            "une" => 0b1110,
            "true" => 0b1111,
            c => return err(format!("unknown condition {c}")),
        };
        let (a, b) = (self.spill(&FP80, a)?, self.spill(&FP80, b)?);
        let r = self.push(Inst::Call(Op::Cmp.name().into(), vec![a, b], false), Some(Type::I32));
        Ok(if holds.count_ones() == 1 {
            let k = self.iconst(Type::I32, holds.trailing_zeros().into());
            self.icmp(ICond::Eq, r, k)
        } else {
            let set = self.iconst(Type::I32, holds);
            let bit = self.bin(BinOp::LShr, set, r);
            let bit = self.bin_k(BinOp::And, bit, 1);
            self.resize(bit, Type::I8)
        })
    }

    /// A conversion from or to `x86_fp80`, but for a `bitcast`.
    pub(crate) fn x87_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let refused = || err(format!("{op} from {} to {} is not supported", show(from), show(to)));
        let int = |this: &Self, ty: &Ty| match this.lay().resolve(ty) {
            Ok(Ty::Int(bits)) if *bits <= 64 => Some(*bits),
            _ => None,
        };
        let (of, x) = match (op, self.lay().resolve(from)?) {
            ("fpext" | "fptrunc", Ty::X86Fp80) if self.is_fp80(to) => return Ok(v),
            ("fpext", Ty::Float) => (Op::FromF32, v[0]),
            ("fpext", Ty::Double) => (Op::FromF64, v[0]),
            ("sitofp", Ty::Int(bits)) if *bits <= 64 => {
                let bits = *bits;
                let x = self.sext_in(v[0], bits);
                if bits <= 32 { (Op::FromI32, self.sresize(x, Type::I32)) } else { (Op::FromI64, x) }
            }
            // An unsigned integer of fewer bits is a signed one of more.
            ("uitofp", Ty::Int(bits)) if *bits <= 64 => match *bits {
                0..=31 => (Op::FromI32, self.resize(v[0], Type::I32)),
                32..=63 => (Op::FromI64, self.resize(v[0], Type::I64)),
                _ => (Op::FromU64, v[0]),
            },
            ("fptrunc", Ty::X86Fp80) => {
                let (op, t) = match self.lay().resolve(to)? {
                    Ty::Float => (Op::ToF32, Type::F32),
                    Ty::Double => (Op::ToF64, Type::F64),
                    _ => return refused(),
                };
                return Ok(vec![self.x87_to(op, &v, t)?]);
            }
            ("fptosi" | "fptoui", Ty::X86Fp80)
                if self.lay().ptr_bytes == 8 && matches!(self.lay().resolve(to)?, Ty::Int(128)) =>
            {
                let f = if op == "fptosi" { "__fixxfti" } else { "__fixunsxfti" };
                return self.x87_library(f, to, &[(FP80, v)]);
            }
            ("fptosi" | "fptoui", Ty::X86Fp80) => {
                let Some(bits) = int(self, to) else { return refused() };
                let (op, t) = match (op, bits) {
                    ("fptosi", 0..=32) | (_, 0..=31) => (Op::ToI32, Type::I32),
                    ("fptosi", _) | (_, 0..=63) => (Op::ToI64, Type::I64),
                    _ => (Op::ToU64, Type::I64),
                };
                let r = self.x87_to(op, &v, t)?;
                let r = self.resize(r, container(bits));
                return Ok(vec![self.canon(r, bits)]);
            }
            // libgcc and compiler-rt have those of 128 bits.
            ("sitofp" | "uitofp", Ty::Int(128)) if self.lay().ptr_bytes == 8 => {
                let f = if op == "sitofp" { "__floattixf" } else { "__floatuntixf" };
                return self.x87_library(f, &FP80, &[(from.clone(), v)]);
            }
            _ => return refused(),
        };
        let p = self.slot(8, 8)?;
        self.store(x, p, 0);
        self.x87_giving(of, &[p])
    }

    /// An operation from a `long double` to a scalar.
    fn x87_to(&mut self, op: Op, v: &[Value], t: Type) -> Result<Value, Error> {
        let a = self.spill(&FP80, v)?;
        let out = self.slot(8, 8)?;
        self.x87(op, vec![out, a]);
        Ok(self.load(t, out, 0))
    }

    /// The intrinsics of LLVM on a `long double`.
    pub(crate) fn x87_intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let base = name.split('.').nth(1).unwrap_or("");
        let mut vals = vec![];
        for a in args {
            vals.push((a.ty.clone(), self.operand(&a.ty, &a.value)?));
        }
        match (base, vals.as_slice()) {
            ("fabs", [(_, x)]) => Ok(self.x87_sign(x, BinOp::And, 0x7fff)),
            ("copysign", [(_, x), (_, s)]) => {
                let magnitude = self.bin_k(BinOp::And, x[1], 0x7fff);
                let sign = self.bin_k(BinOp::And, s[1], 0x8000);
                Ok(vec![x[0], self.bin(BinOp::Or, magnitude, sign)])
            }
            ("is", [(_, x), _]) if name.starts_with("llvm.is.fpclass.") => {
                let Some(classes) = self.const_int(&Typed { ty: args[1].ty.clone(), value: args[1].value.clone() })
                else {
                    return err(format!("@{name} of classes that are not a constant"));
                };
                Ok(vec![self.x87_class(x, classes as u64)])
            }
            ("frexp" | "modf", [(_, x)]) if base == "modf" || name.ends_with(".i32") => {
                let to = self.slot(16, 16)?;
                let f = if base == "frexp" { "frexpl" } else { "modfl" };
                let mut out = self.x87_library(f, &FP80, &[(FP80, x.clone()), (Ty::Ptr, vec![to])])?;
                if base == "frexp" {
                    out.push(self.load(Type::I32, to, 0));
                } else {
                    out.extend(self.load_value(&FP80, to)?);
                }
                Ok(out)
            }
            ("sincos", [(_, x)]) => {
                let mut out = self.x87_library("sinl", &FP80, &[(FP80, x.clone())])?;
                out.extend(self.x87_library("cosl", &FP80, &[(FP80, x.clone())])?);
                Ok(out)
            }
            // LLVM has no fused operation of x87 either.
            ("fmuladd", [(_, a), (_, b), (_, c)]) => {
                let product = self.x87_bin("fmul", a, b)?;
                self.x87_bin("fadd", &product, c)
            }
            _ => match library(base) {
                Some((f, n)) if n == vals.len() => self.x87_library(f, ret, &vals),
                _ => err(format!("the intrinsic @{name} is not supported")),
            },
        }
    }

    /// `llvm.is.fpclass`: whether the value is of one of the classes, one bit
    /// each: signaling and quiet NaN, then the negative infinity, normal,
    /// subnormal and zero, then the positive zero, subnormal, normal and
    /// infinity. A significand without its first bit is a NaN where x87 has
    /// no such number.
    fn x87_class(&mut self, v: &[Value], classes: u64) -> Value {
        let (lo, hi) = (v[0], self.resize(v[1], Type::I32));
        let exponent = self.bin_k(BinOp::And, hi, 0x7fff);
        let negative = self.bin_k(BinOp::And, hi, 0x8000);
        // Whether a class is asked, of each sign, as a number of 0 or 1.
        let asked = |this: &mut Self, positive: u64, below: u64| {
            let has = |bit: u64| u64::from(classes & bit != 0);
            if has(positive) == has(below) {
                return this.iconst(Type::I8, has(positive));
            }
            let (p, n) = (this.iconst(Type::I8, has(positive)), this.iconst(Type::I8, has(below)));
            this.select(negative, n, p)
        };
        let zero = asked(self, 1 << 6, 1 << 5);
        let subnormal = asked(self, 1 << 7, 1 << 4);
        let normal = asked(self, 1 << 8, 1 << 3);
        let infinity = asked(self, 1 << 9, 1 << 2);
        let quiet = asked(self, 1 << 1, 1 << 1);
        let signaling = asked(self, 1, 1);
        let small = self.select(lo, subnormal, zero);
        let bit = self.bin_k(BinOp::And, lo, 1 << 62);
        let nan = self.select(bit, quiet, signaling);
        let fraction = self.bin_k(BinOp::Shl, lo, 1);
        let high = self.select(fraction, nan, infinity);
        let top = self.iconst(Type::I32, 0x7fff);
        let is_top = self.icmp(ICond::Eq, exponent, top);
        let large = self.select(is_top, high, normal);
        let first = self.bin_k(BinOp::LShr, lo, 63);
        let large = self.select(first, large, signaling);
        self.select(exponent, large, small)
    }

    /// Calls a function of the C library (or of the compiler's), as a call
    /// of the module would.
    fn x87_library(&mut self, f: &str, ret: &Ty, args: &[(Ty, Vec<Value>)]) -> Result<Vec<Value>, Error> {
        let mut given = vec![];
        for (i, (ty, v)) in args.iter().enumerate() {
            // A name no value of LLVM has.
            let name = format!("\u{1}x87.{i}");
            self.vals.insert(name.clone(), v.clone());
            given.push(Arg { ty: ty.clone(), attrs: ParamAttrs::default(), value: Operand::Local(name) });
        }
        let sig = (args.iter().map(|a| a.0.clone()).collect(), false);
        // It ends no block: LLVM calls it in the middle of one.
        let unwind = self.unwind.take();
        let out = self.call(ret, &ParamAttrs::default(), &Some(sig), &Operand::Const(Const::Global(f.into())), &given);
        self.unwind = unwind;
        out
    }
}

/// Integers of 65 to 127 bits, two words as an `i128`: `std::signbit` of a
/// `long double` compares the `i80` of its bits with 0.
impl Fx<'_, '_> {
    /// The width of such an integer.
    pub(crate) fn two_words(&self, ty: &Ty) -> Option<u32> {
        match self.lay().resolve(ty) {
            Ok(Ty::Int(bits @ 65..=127)) => Some(*bits),
            _ => None,
        }
    }

    /// The value as an `i128`, its sign or zeros above.
    fn as_i128(&mut self, v: &[Value], bits: u32, signed: bool) -> Vec<Value> {
        let high = bits - 64;
        let hi = if signed { self.sext_in(v[1], high) } else { v[1] };
        let hi = if signed { self.sresize(hi, Type::I64) } else { self.resize(hi, Type::I64) };
        vec![v[0], hi]
    }

    pub(crate) fn two_words_bin(&mut self, op: &str, bits: u32, a: &[Value], b: &[Value]) -> Result<Vec<Value>, Error> {
        let signed = matches!(op, "ashr" | "sdiv" | "srem");
        let (a, b) = (self.as_i128(a, bits, signed), self.as_i128(b, bits, signed && op != "ashr"));
        let r = self.i128_bin(op, &a, &b)?;
        let hi = self.resize(r[1], container(bits - 64));
        Ok(vec![r[0], self.canon(hi, bits - 64)])
    }

    pub(crate) fn two_words_cmp(&mut self, cond: &str, bits: u32, a: &[Value], b: &[Value]) -> Result<Value, Error> {
        let signed = cond.starts_with('s');
        let (a, b) = (self.as_i128(a, bits, signed), self.as_i128(b, bits, signed));
        self.i128_cmp(cond, &a, &b)
    }
}
