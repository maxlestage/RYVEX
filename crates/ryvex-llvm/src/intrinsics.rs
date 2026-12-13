//! The intrinsics of LLVM (`llvm.memcpy`, `llvm.smax`, `llvm.ctpop`...), and
//! the operations on `i128`, kept as two `i64` (low, high).
//!
//! RYVEX's IR has no instruction for bit counts, byte swaps or rotations:
//! they are expanded into shifts, masks and selects. Mathematical functions
//! (`llvm.sqrt`, `llvm.floor`, `llvm.pow`...) become calls to the C math
//! library, which the system linker adds (`-lm`); `llvm.fmuladd` is a
//! multiplication then an addition.

use crate::Error;
use crate::abi::Abi;
use crate::layout::{container, show};
use crate::llvm::{Arg, Const, Operand, Ty};
use crate::translate::{Fx, Sc};
use ryvex_ir::{BinOp, ByteOrder, CastOp, ICond, Inst, Type, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// Copies and fills of at most this many bytes, of a constant size, are
/// expanded into loads and stores.
const INLINE_MEM: u64 = 128;

/// The C function of a mathematical intrinsic, for `double`; `f` is appended
/// for `float`.
fn libm(base: &str) -> Option<&'static str> {
    Some(match base {
        "sqrt" => "sqrt",
        "sin" => "sin",
        "cos" => "cos",
        "tan" => "tan",
        "exp" => "exp",
        "exp2" => "exp2",
        "exp10" => "exp10",
        "log" => "log",
        "log2" => "log2",
        "log10" => "log10",
        "pow" => "pow",
        "floor" => "floor",
        "ceil" => "ceil",
        "trunc" => "trunc",
        "round" => "round",
        "roundeven" => "roundeven",
        "rint" => "rint",
        "nearbyint" => "nearbyint",
        "fma" => "fma",
        "minnum" | "minimum" | "minimumnum" => "fmin",
        "maxnum" | "maximum" | "maximumnum" => "fmax",
        "ldexp" => "ldexp",
        "asin" => "asin",
        "acos" => "acos",
        "atan" => "atan",
        "atan2" => "atan2",
        "sinh" => "sinh",
        "cosh" => "cosh",
        "tanh" => "tanh",
        _ => return None,
    })
}

impl Fx<'_, '_> {
    fn arg(&mut self, a: &Arg) -> Result<Vec<Value>, Error> {
        self.operand(&a.ty, &a.value)
    }

    fn arg1(&mut self, a: &Arg) -> Result<Value, Error> {
        let v = self.arg(a)?;
        match v.as_slice() {
            [x] => Ok(*x),
            _ => err(format!("{} where a scalar is expected", show(&a.ty))),
        }
    }

    fn const_arg(&self, a: &Arg) -> Option<i128> {
        self.const_int(&crate::llvm::Typed { ty: a.ty.clone(), value: a.value.clone() })
    }

    /// A call to an intrinsic: `name` is the whole name, `llvm.` included.
    pub fn intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let parts: Vec<&str> = name.split('.').skip(1).collect();
        let base = parts.first().copied().unwrap_or("");
        let two = parts.get(..2).map(|p| p.join(".")).unwrap_or_default();
        let a = |i: usize| -> Result<&Arg, Error> {
            args.get(i).ok_or_else(|| Error::new(0, format!("@{name}: missing argument {i}")))
        };
        match base {
            // Hints, debug information, lifetimes: nothing to do.
            "dbg" | "lifetime" | "invariant" | "assume" | "sideeffect" | "prefetch" | "donothing" | "pseudoprobe"
            | "var" | "codeview" | "experimental"
                if base != "experimental" || two == "experimental.noalias" =>
            {
                return Ok(vec![]);
            }
            "expect" | "annotation" | "ptr" | "launder" | "strip" | "canonicalize" | "arithmetic" => {
                if base == "ptr" && two != "ptr.annotation" {
                    let hint = if name.starts_with("llvm.experimental.vp.") || name.starts_with("llvm.vp.") {
                        ": compile for the base ISA (-march=rv64gc, -march=armv8-a)"
                    } else {
                        ""
                    };
                    return err(format!("the intrinsic @{name} is not supported{hint}"));
                }
                return self.arg(a(0)?);
            }
            // The number a `landingpad` gives for a type it catches.
            "eh" if two == "eh.typeid" => {
                let Operand::Const(Const::Global(n)) = &a(0)?.value else {
                    return err(format!("@{name} of a type that is not a global"));
                };
                return Ok(vec![self.push(Inst::TypeId(crate::consts::symbol(n)), Some(Type::I32))]);
            }
            // An address with some of its bits cleared, to align it.
            "ptrmask" => {
                let (p, mask) = (self.arg1(a(0)?)?, self.arg1(a(1)?)?);
                let mask = self.resize(mask, Type::Ptr);
                return Ok(vec![self.bin(BinOp::And, p, mask)]);
            }
            "allow" => return Ok(vec![self.iconst(Type::I8, 1)]),
            "is" if two == "is.constant" => return Ok(vec![self.iconst(Type::I8, 0)]),
            "objectsize" => {
                let min = self.const_arg(a(1)?).unwrap_or(0) != 0;
                let t = self.scalar(ret)?.ty();
                return Ok(vec![self.iconst(t, if min { 0 } else { u64::MAX })]);
            }
            "memcpy" | "memmove" | "memset" => return self.mem(base, args).map(|_| vec![]),
            "trap" | "debugtrap" | "ubsantrap" => {
                self.trap();
                return Ok(vec![]);
            }
            // The stack of a function is the list of its blocks of a size
            // known only when the program runs, when it has some.
            "stacksave" => {
                return Ok(vec![match self.dynamic {
                    Some(list) => self.load(Type::Ptr, list, 0),
                    None => self.iconst(Type::Ptr, 0),
                }]);
            }
            "stackrestore" => {
                if let Some(list) = self.dynamic {
                    let to = self.arg1(a(0)?)?;
                    self.push(Inst::Call(crate::translate::DYNAMIC_RELEASE.into(), vec![list, to], false), None);
                }
                return Ok(vec![]);
            }
            "va_start" => {
                let ap = self.arg1(a(0)?)?;
                self.va_start(ap)?;
                return Ok(vec![]);
            }
            "va_end" => return Ok(vec![]),
            "va_copy" => {
                let (d, s) = (self.arg1(a(0)?)?, self.arg1(a(1)?)?);
                let n = self.va_list_size();
                self.copy_inline(d, s, n, false);
                return Ok(vec![]);
            }
            _ => {}
        }
        let ty = &a(0)?.ty;
        const ON_I128: [&str; 12] =
            ["abs", "sadd", "uadd", "ssub", "usub", "smul", "umul", "ctpop", "ctlz", "cttz", "bswap", "bitreverse"];
        if self.is_i128(ty) && !ON_I128.contains(&base) {
            return err(format!("the intrinsic @{name} on i128 is not supported"));
        }
        match base {
            "abs" if self.is_i128(ty) => {
                // With s the sign in every bit: (x ^ s) - s.
                let x = self.arg(a(0)?)?;
                let (lo, hi) = Self::pair(&x)?;
                let s = self.bin_k(BinOp::AShr, hi, 63);
                let flipped = [self.bin(BinOp::Xor, lo, s), self.bin(BinOp::Xor, hi, s)];
                self.i128_bin("sub", &flipped, &[s, s])
            }
            "abs" => {
                let x = self.arg(a(0)?)?;
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    let z = self.zero(t);
                    let n = self.bin(BinOp::Sub, z, v);
                    let bits = self.int_bits(ty)?;
                    let sv = self.sext_in(v, bits);
                    let sz = self.zero(t);
                    let neg = self.icmp(ICond::Slt, sv, sz);
                    let n = self.canon(n, bits);
                    out.push(self.select(neg, n, v));
                }
                Ok(out)
            }
            "smax" | "smin" | "umax" | "umin" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let cond = match base {
                    "smax" => "sgt",
                    "smin" => "slt",
                    "umax" => "ugt",
                    _ => "ult",
                };
                let c = self.icmp_op(cond, ty, x.clone(), y.clone())?;
                Ok((0..x.len()).map(|i| self.select(c[i], x[i], y[i])).collect())
            }
            "scmp" | "ucmp" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let (lt, gt) = if base == "scmp" { ("slt", "sgt") } else { ("ult", "ugt") };
                let l = self.icmp_op(lt, ty, x.clone(), y.clone())?;
                let g = self.icmp_op(gt, ty, x, y)?;
                let rt = self.scalar(ret)?;
                let Sc::Int(rbits) = rt else { return err("scmp of a float result") };
                let mut out = vec![];
                for (l, g) in l.into_iter().zip(g) {
                    let one = self.iconst(rt.ty(), 1);
                    let zero = self.iconst(rt.ty(), 0);
                    let minus = self.iconst(rt.ty(), u64::MAX);
                    let minus = self.canon(minus, rbits);
                    let r = self.select(g, one, zero);
                    out.push(self.select(l, minus, r));
                }
                Ok(out)
            }
            "is" if two == "is.fpclass" => {
                let Some(mask) = self.const_arg(a(1)?) else {
                    return err(format!("@{name} with classes that are not a constant"));
                };
                let x = self.arg(a(0)?)?;
                Ok(x.into_iter().map(|v| self.fpclass(v, mask as u32)).collect())
            }
            "fabs" | "copysign" => {
                let x = self.arg(a(0)?)?;
                let y = if base == "copysign" { Some(self.arg(a(1)?)?) } else { None };
                let mut out = vec![];
                for (i, v) in x.into_iter().enumerate() {
                    let t = self.ty(v);
                    let it = if t == Type::F32 { Type::I32 } else { Type::I64 };
                    let sign = 1u64 << (it.bits() - 1);
                    let bits = self.cast(CastOp::Bitcast, v, it);
                    let mut r = self.bin_k(BinOp::And, bits, !sign & it.mask());
                    if let Some(y) = &y {
                        let yb = self.cast(CastOp::Bitcast, y[i], it);
                        let s = self.bin_k(BinOp::And, yb, sign);
                        r = self.bin(BinOp::Or, r, s);
                    }
                    out.push(self.cast(CastOp::Bitcast, r, t));
                }
                Ok(out)
            }
            "fmuladd" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let z = self.arg(a(2)?)?;
                let mut out = vec![];
                for i in 0..x.len() {
                    let m = self.bin(BinOp::FMul, x[i], y[i]);
                    out.push(self.bin(BinOp::FAdd, m, z[i]));
                }
                Ok(out)
            }
            "powi" => {
                let x = self.arg(a(0)?)?;
                let n = self.arg1(a(1)?)?;
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    let f = if t == Type::F32 { "__powisf2" } else { "__powidf2" };
                    out.push(self.push(Inst::Call(f.into(), vec![v, n], false), Some(t)));
                }
                Ok(out)
            }
            "fptosi" | "fptoui" if parts.get(1) == Some(&"sat") => {
                // RYVEX's conversions saturate, NaN giving 0.
                let x = self.arg(a(0)?)?;
                let (_, te) = self.lanes(ret)?;
                let ts = self.scalar(&te)?;
                let (_, fe) = self.lanes(ty)?;
                let fs = self.scalar(&fe)?;
                let mut out = vec![];
                for v in x {
                    out.push(self.convert1(base, fs, ts, v)?);
                }
                Ok(out)
            }
            b if libm(b).is_some() => {
                let f = libm(b).expect("checked");
                let lists: Vec<Vec<Value>> = args.iter().map(|x| self.arg(x)).collect::<Result<_, _>>()?;
                let mut out = vec![];
                for i in 0..lists[0].len() {
                    let t = self.ty(lists[0][i]);
                    let name = if t == Type::F32 { format!("{f}f") } else { f.to_string() };
                    let call_args: Vec<Value> = lists.iter().map(|l| l[i]).collect();
                    out.push(self.push(Inst::Call(name, call_args, false), Some(t)));
                }
                Ok(out)
            }
            "ctpop" | "ctlz" | "cttz" | "bswap" | "bitreverse" if self.is_i128(ty) => {
                // Word by word; a count is a small number in the low word.
                let x = self.arg(a(0)?)?;
                let (lo, hi) = Self::pair(&x)?;
                let zero = self.iconst(Type::I64, 0);
                Ok(match base {
                    "ctpop" => {
                        let (l, h) = (self.popcount(lo), self.popcount(hi));
                        vec![self.bin(BinOp::Add, l, h), zero]
                    }
                    "ctlz" | "cttz" => {
                        // The zeros of the first word, and those of the
                        // second when the first is all zeros.
                        let (first, second) = if base == "ctlz" { (hi, lo) } else { (lo, hi) };
                        let count = |fx: &mut Self, v| if base == "ctlz" { fx.ctlz(v, 64) } else { fx.cttz(v, 64) };
                        let (n, more) = (count(self, first), count(self, second));
                        let more = self.bin_k(BinOp::Add, more, 64);
                        let empty = self.icmp(ICond::Eq, first, zero);
                        vec![self.select(empty, more, n), zero]
                    }
                    "bswap" => vec![self.bswap(hi, 64)?, self.bswap(lo, 64)?],
                    _ => vec![self.bitreverse(hi, 64), self.bitreverse(lo, 64)],
                })
            }
            "ctpop" | "ctlz" | "cttz" | "bswap" | "bitreverse" => {
                let x = self.arg(a(0)?)?;
                let bits = self.int_bits(ty)?;
                let mut out = vec![];
                for v in x {
                    out.push(match base {
                        "ctpop" => self.popcount(v),
                        "ctlz" => self.ctlz(v, bits),
                        "cttz" => self.cttz(v, bits),
                        "bswap" => self.bswap(v, bits)?,
                        _ => self.bitreverse(v, bits),
                    });
                }
                Ok(out)
            }
            "fshl" | "fshr" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let z = self.arg(a(2)?)?;
                let bits = self.int_bits(ty)?;
                let mut out = vec![];
                for i in 0..x.len() {
                    out.push(self.funnel(base == "fshl", x[i], y[i], z[i], bits));
                }
                Ok(out)
            }
            "sadd" | "uadd" | "ssub" | "usub" | "smul" | "umul" if parts.get(1) == Some(&"with") => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                if self.is_i128(ty) {
                    return self.i128_overflow(base, &x, &y);
                }
                let bits = self.int_bits(ty)?;
                let (r, o) = self.overflow(base, x[0], y[0], bits);
                Ok(vec![r, o])
            }
            "sadd" | "uadd" | "ssub" | "usub" if parts.get(1) == Some(&"sat") => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let bits = self.int_bits(ty)?;
                let mut out = vec![];
                for i in 0..x.len() {
                    let (r, o) = self.overflow(base, x[i], y[i], bits);
                    let t = self.ty(r);
                    let sat = match base {
                        "uadd" => self.iconst(t, u64::MAX),
                        "usub" => self.iconst(t, 0),
                        _ => {
                            // The bound on the side of the sign of x (adding) or
                            // the opposite of y's (subtracting).
                            let max = self.iconst(t, (1u64 << (bits - 1)) - 1);
                            let min = self.iconst(t, 1u64 << (bits - 1));
                            let sx = self.sext_in(x[i], bits);
                            let z = self.zero(t);
                            let neg = self.icmp(ICond::Slt, sx, z);
                            self.select(neg, min, max)
                        }
                    };
                    let sat = self.canon(sat, bits);
                    out.push(self.select(o, sat, r));
                }
                Ok(out)
            }
            "vector" if parts.get(1) == Some(&"reduce") => {
                let op = parts.get(2).copied().unwrap_or("");
                let (start, vec_arg) = if matches!(op, "fadd" | "fmul") { (Some(a(0)?), a(1)?) } else { (None, a(0)?) };
                let v = self.arg(vec_arg)?;
                let (_, e) = self.lanes(&vec_arg.ty)?;
                let sc = self.scalar(&e)?;
                let mut acc = match start {
                    Some(s) => self.arg1(s)?,
                    None => *v.first().ok_or(Error::new(0, "reduction of an empty vector"))?,
                };
                let rest = if start.is_some() { &v[..] } else { &v[1..] };
                for &x in rest {
                    acc = match op {
                        "add" | "mul" | "and" | "or" | "xor" | "fadd" | "fmul" => self.bin1(op, sc, acc, x)?,
                        "smax" | "smin" | "umax" | "umin" => {
                            let cond = match op {
                                "smax" => "sgt",
                                "smin" => "slt",
                                "umax" => "ugt",
                                _ => "ult",
                            };
                            let c = self.icmp_op(cond, &e, vec![acc], vec![x])?;
                            self.select(c[0], acc, x)
                        }
                        "fmax" | "fmin" | "fmaximum" | "fminimum" => {
                            let t = self.ty(x);
                            let f = if op.contains("max") { "fmax" } else { "fmin" };
                            let name = if t == Type::F32 { format!("{f}f") } else { f.to_string() };
                            self.push(Inst::Call(name, vec![acc, x], false), Some(t))
                        }
                        o => return err(format!("the reduction {o} is not supported")),
                    };
                }
                Ok(vec![acc])
            }
            "experimental" if two == "experimental.cttz" => {
                // The index of the first element that is not zero, or the count.
                let x = self.arg(a(0)?)?;
                let t = self.scalar(ret)?.ty();
                let mut r = self.iconst(t, x.len() as u64);
                for (i, &b) in x.iter().enumerate().rev() {
                    let k = self.iconst(t, i as u64);
                    let z = self.zero(self.ty(b));
                    let nz = self.icmp(ICond::Ne, b, z);
                    r = self.select(nz, k, r);
                }
                Ok(vec![r])
            }
            "load" if two == "load.relative" => {
                let p = self.arg1(a(0)?)?;
                let off = self.arg1(a(1)?)?;
                if let crate::llvm::Operand::Const(crate::llvm::Const::Global(g)) = &a(0)?.value
                    && self.cx.rel_tables.contains(&crate::consts::symbol(g))
                {
                    // A table of relative pointers kept as absolute ones,
                    // of 8 bytes on the targets of 64 bits.
                    let off2 = self.bin_k(BinOp::Shl, off, (self.lay().ptr_bytes == 8) as u64);
                    let q = self.ptr_add(p, off2);
                    return Ok(vec![self.load(Type::Ptr, q, 0)]);
                }
                let q = self.ptr_add(p, off);
                let rel = self.load(Type::I32, q, 0);
                Ok(vec![self.ptr_add(p, rel)])
            }
            "threadlocal" => err("thread-local variables are not supported"),
            _ => err(format!("the intrinsic @{name} is not supported")),
        }
    }

    /// Whether a float is of one of the classes of `mask`, as
    /// `llvm.is.fpclass` numbers them: signaling and quiet NaN, then
    /// infinity, normal, subnormal and zero, negative from bit 2 up and
    /// positive from bit 9 down. Read from the bits of the number: no
    /// comparison of floats, which a signaling NaN would disturb.
    fn fpclass(&mut self, v: Value, mask: u32) -> Value {
        let t = self.ty(v);
        let (it, inf, quiet, least_normal) = if t == Type::F32 {
            (Type::I32, 0x7f80_0000u64, 0x0040_0000u64, 0x0080_0000u64)
        } else {
            (Type::I64, 0x7ff0u64 << 48, 1u64 << 51, 1u64 << 52)
        };
        let sign = 1u64 << (it.bits() - 1);
        let bits = self.cast(CastOp::Bitcast, v, it);
        let abs = self.bin_k(BinOp::And, bits, !sign & it.mask());
        let top = self.bin_k(BinOp::And, bits, sign);
        let zero = self.zero(it);
        let negative = self.icmp(ICond::Ne, top, zero);
        let positive = self.not1(negative);
        let inf = self.iconst(it, inf);
        let nan = self.icmp(ICond::Ugt, abs, inf);
        let quiet = self.bin_k(BinOp::And, abs, quiet);
        let quiet = self.icmp(ICond::Ne, quiet, zero);
        let loud = self.not1(quiet);
        let least = self.iconst(it, least_normal);
        let below_normal = self.icmp(ICond::Ult, abs, least);
        let below_inf = self.icmp(ICond::Ult, abs, inf);
        let is_zero = self.icmp(ICond::Eq, abs, zero);
        let not_zero = self.not1(is_zero);
        let not_below = self.not1(below_normal);
        // Each class, and the classes of `mask` it stands for when the
        // number is negative and when it is positive.
        let classes = [
            (self.bin(BinOp::And, nan, loud), 1 << 0, 1 << 0),
            (self.bin(BinOp::And, nan, quiet), 1 << 1, 1 << 1),
            (self.icmp(ICond::Eq, abs, inf), 1 << 2, 1 << 9),
            (self.bin(BinOp::And, not_below, below_inf), 1 << 3, 1 << 8),
            (self.bin(BinOp::And, below_normal, not_zero), 1 << 4, 1 << 7),
            (is_zero, 1 << 5, 1 << 6),
        ];
        let mut found = self.iconst(Type::I8, 0);
        for (class, when_negative, when_positive) in classes {
            let class = match (mask & when_negative != 0, mask & when_positive != 0) {
                (true, true) => class,
                (true, false) => self.bin(BinOp::And, class, negative),
                (false, true) => self.bin(BinOp::And, class, positive),
                (false, false) => continue,
            };
            found = self.bin(BinOp::Or, found, class);
        }
        found
    }

    fn int_bits(&self, ty: &Ty) -> Result<u32, Error> {
        let (_, e) = self.lanes(ty)?;
        match self.scalar(&e)? {
            Sc::Int(b) => Ok(b),
            _ => err(format!("an integer operation on {}", show(ty))),
        }
    }

    /// `llvm.memcpy`, `llvm.memmove`, `llvm.memset`: expanded when the size is
    /// a small constant, else calls to the C functions.
    fn mem(&mut self, base: &str, args: &[Arg]) -> Result<(), Error> {
        if args.len() < 3 {
            return err(format!("llvm.{base} takes 3 arguments"));
        }
        let d = self.arg1(&args[0])?;
        let x = self.arg1(&args[1])?;
        let n = self.const_arg(&args[2]);
        if let Some(n) = n.filter(|&n| (0..=INLINE_MEM as i128).contains(&n)) {
            let n = n as u64;
            if base == "memset" {
                let byte = self.resize(x, Type::I8);
                self.fill_inline(d, byte, n);
            } else {
                self.copy_inline(d, x, n, base == "memmove");
            }
            return Ok(());
        }
        let len = self.arg1(&args[2])?;
        let len = self.resize(len, self.size_type());
        let x = if base == "memset" { self.resize(x, Type::I32) } else { x };
        self.push(Inst::Call(base.into(), vec![d, x, len], false), Some(Type::Ptr));
        Ok(())
    }

    /// Copies `n` bytes by words; for `memmove`, every load before the stores.
    pub fn copy_inline(&mut self, d: Value, s: Value, n: u64, overlap: bool) {
        let mut chunks = vec![];
        let mut off = 0;
        for size in [8u64, 4, 2, 1] {
            while n - off >= size {
                chunks.push((off, size));
                off += size;
            }
        }
        let mut loaded = vec![];
        for &(o, size) in &chunks {
            let v = self.load(container(size as u32 * 8), s, o as i64);
            if overlap {
                loaded.push(v);
            } else {
                self.store(v, d, o as i64);
            }
        }
        for (&(o, _), v) in chunks.iter().zip(loaded) {
            self.store(v, d, o as i64);
        }
    }

    fn fill_inline(&mut self, d: Value, byte: Value, n: u64) {
        let b64 = self.resize(byte, Type::I64);
        let wide = self.bin_k(BinOp::Mul, b64, 0x0101_0101_0101_0101);
        let mut off = 0;
        for size in [8u64, 4, 2, 1] {
            while n - off >= size {
                let t = container(size as u32 * 8);
                let v = self.resize(wide, t);
                self.store(v, d, off as i64);
                off += size;
            }
        }
    }

    /// The number of bits set in an integer (canonical: its upper bits clear).
    fn popcount(&mut self, v: Value) -> Value {
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        // The classic: sums of 2, 4, 8 bits, then a multiplication.
        let a = self.bin_k(BinOp::LShr, x, 1);
        let a = self.bin_k(BinOp::And, a, 0x5555_5555_5555_5555);
        let x = self.bin(BinOp::Sub, x, a);
        let l = self.bin_k(BinOp::And, x, 0x3333_3333_3333_3333);
        let h = self.bin_k(BinOp::LShr, x, 2);
        let h = self.bin_k(BinOp::And, h, 0x3333_3333_3333_3333);
        let x = self.bin(BinOp::Add, l, h);
        let s = self.bin_k(BinOp::LShr, x, 4);
        let x = self.bin(BinOp::Add, x, s);
        let x = self.bin_k(BinOp::And, x, 0x0f0f_0f0f_0f0f_0f0f);
        let x = self.bin_k(BinOp::Mul, x, 0x0101_0101_0101_0101);
        let x = self.bin_k(BinOp::LShr, x, 56);
        self.resize(x, t)
    }

    /// Leading zeros: `bits` minus the bits of `v` once every bit below the
    /// highest set is set too.
    fn ctlz(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let mut x = self.resize(v, Type::I64);
        for s in [1u64, 2, 4, 8, 16, 32] {
            let y = self.bin_k(BinOp::LShr, x, s);
            x = self.bin(BinOp::Or, x, y);
        }
        let n = self.popcount(x);
        let n = self.resize(n, Type::I64);
        let w = self.iconst(Type::I64, bits as u64);
        let r = self.bin(BinOp::Sub, w, n);
        self.resize(r, t)
    }

    /// Trailing zeros: the bits of `(v & -v) - 1`, `bits` for 0.
    fn cttz(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        let z = self.iconst(Type::I64, 0);
        let neg = self.bin(BinOp::Sub, z, x);
        let low = self.bin(BinOp::And, x, neg);
        let m = self.bin_k(BinOp::Sub, low, 1);
        let m = if bits < 64 { self.bin_k(BinOp::And, m, (1u64 << bits) - 1) } else { m };
        let n = self.popcount(m);
        self.resize(n, t)
    }

    fn bswap(&mut self, v: Value, bits: u32) -> Result<Value, Error> {
        if !bits.is_multiple_of(16) {
            return err(format!("bswap of an i{bits}"));
        }
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        let mut acc = self.iconst(Type::I64, 0);
        let n = bits / 8;
        for i in 0..n {
            let byte = self.bin_k(BinOp::LShr, x, 8 * i as u64);
            let byte = self.bin_k(BinOp::And, byte, 0xff);
            let byte = self.bin_k(BinOp::Shl, byte, 8 * (n - 1 - i) as u64);
            acc = self.bin(BinOp::Or, acc, byte);
        }
        Ok(self.resize(acc, t))
    }

    fn bitreverse(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        let mut acc = self.iconst(Type::I64, 0);
        for i in 0..bits {
            let b = self.bin_k(BinOp::LShr, x, i as u64);
            let b = self.bin_k(BinOp::And, b, 1);
            let b = self.bin_k(BinOp::Shl, b, (bits - 1 - i) as u64);
            acc = self.bin(BinOp::Or, acc, b);
        }
        self.resize(acc, t)
    }

    /// `fshl(a, b, c)`: the high half of `a:b << c % bits`; `fshr`: the low half
    /// of `a:b >> c % bits`.
    fn funnel(&mut self, left: bool, a: Value, b: Value, c: Value, bits: u32) -> Value {
        let t = self.ty(a);
        let w = Type::I64;
        let (a64, b64) = (self.resize(a, w), self.resize(b, w));
        let c64 = self.resize(c, w);
        let s = self.bin_k(BinOp::URem, c64, bits as u64);
        let width = self.iconst(w, bits as u64);
        let rs = self.bin(BinOp::Sub, width, s);
        let r = if left {
            let hi = self.bin(BinOp::Shl, a64, s);
            let lo = self.shr_wide(b64, rs, bits);
            self.bin(BinOp::Or, hi, lo)
        } else {
            let lo = self.bin(BinOp::LShr, b64, s);
            let hi = self.shl_wide(a64, rs, bits);
            self.bin(BinOp::Or, hi, lo)
        };
        let r = if bits < 64 { self.bin_k(BinOp::And, r, (1u64 << bits) - 1) } else { r };
        // A shift by 0 gives the first (fshl) or second (fshr) operand whole.
        let z = self.iconst(w, 0);
        let zero = self.icmp(ICond::Eq, s, z);
        let whole = if left { a64 } else { b64 };
        let r = self.select(zero, whole, r);
        self.resize(r, t)
    }

    /// `x >> n` for `n` in 1..=bits, 0 when `n` is `bits` (64-bit shifts take
    /// their count modulo 64).
    fn shr_wide(&mut self, x: Value, n: Value, bits: u32) -> Value {
        let r = self.bin(BinOp::LShr, x, n);
        if bits < 64 {
            return r;
        }
        let k = self.iconst(Type::I64, 64);
        let full = self.icmp(ICond::Eq, n, k);
        let z = self.iconst(Type::I64, 0);
        self.select(full, z, r)
    }

    fn shl_wide(&mut self, x: Value, n: Value, bits: u32) -> Value {
        let r = self.bin(BinOp::Shl, x, n);
        if bits < 64 {
            return r;
        }
        let k = self.iconst(Type::I64, 64);
        let full = self.icmp(ICond::Eq, n, k);
        let z = self.iconst(Type::I64, 0);
        self.select(full, z, r)
    }

    /// The result of an operation with overflow check, and whether it
    /// overflowed (`i8` 0 or 1).
    fn overflow(&mut self, base: &str, x: Value, y: Value, bits: u32) -> (Value, Value) {
        let t = self.ty(x);
        let op = match base {
            "sadd" | "uadd" => BinOp::Add,
            "ssub" | "usub" => BinOp::Sub,
            _ => BinOp::Mul,
        };
        let raw = self.bin(op, x, y);
        let r = self.canon(raw, bits);
        let o = match base {
            "uadd" => self.icmp(ICond::Ult, r, x),
            "usub" => self.icmp(ICond::Ult, x, y),
            "sadd" | "ssub" => {
                // Overflow when the sign of the result differs from the sign
                // both operands share (add), or from the sign of x when the
                // operands have different signs (sub).
                let sr = self.sext_in(r, bits);
                let sx = self.sext_in(x, bits);
                let sy = self.sext_in(y, bits);
                let a = self.bin(BinOp::Xor, sx, sr);
                let b = if base == "sadd" { self.bin(BinOp::Xor, sy, sr) } else { self.bin(BinOp::Xor, sx, sy) };
                let both = self.bin(BinOp::And, a, b);
                let z = self.zero(t);
                self.icmp(ICond::Slt, both, z)
            }
            "umul" => {
                if bits <= 32 {
                    let wx = self.resize(x, Type::I64);
                    let wy = self.resize(y, Type::I64);
                    let p = self.bin(BinOp::Mul, wx, wy);
                    let hi = self.bin_k(BinOp::LShr, p, bits as u64);
                    let z = self.iconst(Type::I64, 0);
                    self.icmp(ICond::Ne, hi, z)
                } else {
                    // y != 0 && r / y != x
                    let z = self.zero(t);
                    let ynz = self.icmp(ICond::Ne, y, z);
                    let one = self.iconst(t, 1);
                    let safe = self.select(ynz, y, one);
                    let q = self.bin(BinOp::UDiv, r, safe);
                    let ne = self.icmp(ICond::Ne, q, x);
                    self.bin(BinOp::And, ynz, ne)
                }
            }
            _ => {
                // smul
                if bits <= 32 {
                    let sx = self.sext_in(x, bits);
                    let sy = self.sext_in(y, bits);
                    let wx = self.sresize(sx, Type::I64);
                    let wy = self.sresize(sy, Type::I64);
                    let p = self.bin(BinOp::Mul, wx, wy);
                    let back = self.bin_k(BinOp::Shl, p, 64 - bits as u64);
                    let back = self.bin_k(BinOp::AShr, back, 64 - bits as u64);
                    self.icmp(ICond::Ne, back, p)
                } else {
                    // y == -1: overflow iff x == MIN; else y != 0 && r / y != x.
                    let min = self.iconst(t, 1u64 << 63);
                    let m1 = self.iconst(t, u64::MAX);
                    let z = self.zero(t);
                    let one = self.iconst(t, 1);
                    let is_m1 = self.icmp(ICond::Eq, y, m1);
                    let ynz = self.icmp(ICond::Ne, y, z);
                    let usable = {
                        let n = self.not1(is_m1);
                        self.bin(BinOp::And, ynz, n)
                    };
                    let safe = self.select(usable, y, one);
                    let q = self.bin(BinOp::SDiv, r, safe);
                    let ne = self.icmp(ICond::Ne, q, x);
                    let o1 = self.bin(BinOp::And, usable, ne);
                    let xmin = self.icmp(ICond::Eq, x, min);
                    let o2 = self.bin(BinOp::And, is_m1, xmin);
                    self.bin(BinOp::Or, o1, o2)
                }
            }
        };
        (r, o)
    }

    // --- i128 ------------------------------------------------------------------------

    fn pair(v: &[Value]) -> Result<(Value, Value), Error> {
        match v {
            [lo, hi] => Ok((*lo, *hi)),
            _ => err("an i128 that is not two words"),
        }
    }

    pub fn i128_bin(&mut self, op: &str, a: &[Value], b: &[Value]) -> Result<Vec<Value>, Error> {
        let (al, ah) = Self::pair(a)?;
        let (bl, bh) = Self::pair(b)?;
        Ok(match op {
            "and" | "or" | "xor" => {
                let o = match op {
                    "and" => BinOp::And,
                    "or" => BinOp::Or,
                    _ => BinOp::Xor,
                };
                vec![self.bin(o, al, bl), self.bin(o, ah, bh)]
            }
            "add" => {
                let lo = self.bin(BinOp::Add, al, bl);
                let c = self.icmp(ICond::Ult, lo, al);
                let c = self.resize(c, Type::I64);
                let hi = self.bin(BinOp::Add, ah, bh);
                vec![lo, self.bin(BinOp::Add, hi, c)]
            }
            "sub" => {
                let lo = self.bin(BinOp::Sub, al, bl);
                let c = self.icmp(ICond::Ult, al, bl);
                let c = self.resize(c, Type::I64);
                let hi = self.bin(BinOp::Sub, ah, bh);
                vec![lo, self.bin(BinOp::Sub, hi, c)]
            }
            "mul" => {
                let lo = self.bin(BinOp::Mul, al, bl);
                let high = self.mulhu(al, bl);
                let c1 = self.bin(BinOp::Mul, al, bh);
                let c2 = self.bin(BinOp::Mul, ah, bl);
                let hi = self.bin(BinOp::Add, high, c1);
                vec![lo, self.bin(BinOp::Add, hi, c2)]
            }
            "shl" | "lshr" | "ashr" => {
                let s = self.bin_k(BinOp::And, bl, 127);
                let small = self.bin_k(BinOp::And, s, 63);
                let k = self.iconst(Type::I64, 64);
                let big = self.icmp(ICond::Uge, s, k);
                let inv = self.iconst(Type::I64, 63);
                let inv = self.bin(BinOp::Sub, inv, small);
                match op {
                    "shl" => {
                        let l1 = self.bin_k(BinOp::LShr, al, 1);
                        let carry = self.bin(BinOp::LShr, l1, inv);
                        let h = self.bin(BinOp::Shl, ah, small);
                        let hi_small = self.bin(BinOp::Or, h, carry);
                        let lo_small = self.bin(BinOp::Shl, al, small);
                        let z = self.iconst(Type::I64, 0);
                        let lo = self.select(big, z, lo_small);
                        let hi = self.select(big, lo_small, hi_small);
                        vec![lo, hi]
                    }
                    _ => {
                        let arith = op == "ashr";
                        let h1 = self.bin_k(BinOp::Shl, ah, 1);
                        let carry = self.bin(BinOp::Shl, h1, inv);
                        let l = self.bin(BinOp::LShr, al, small);
                        let lo_small = self.bin(BinOp::Or, l, carry);
                        let sop = if arith { BinOp::AShr } else { BinOp::LShr };
                        let hi_small = self.bin(sop, ah, small);
                        let fill = if arith { self.bin_k(BinOp::AShr, ah, 63) } else { self.iconst(Type::I64, 0) };
                        let lo = self.select(big, hi_small, lo_small);
                        let hi = self.select(big, fill, hi_small);
                        vec![lo, hi]
                    }
                }
            }
            "udiv" | "sdiv" | "urem" | "srem" => {
                let f = match op {
                    "udiv" => "__udivti3",
                    "sdiv" => "__divti3",
                    "urem" => "__umodti3",
                    _ => "__modti3",
                };
                let mut args = vec![];
                self.wide_arg(al, ah, &mut args)?;
                self.wide_arg(bl, bh, &mut args)?;
                self.wide_call(f, args)?
            }
            o => return err(format!("{o} on i128 is not supported")),
        })
    }

    /// Refuses a function of the compiler's library on `i128` where the
    /// program has none: on Windows (x86-64 and ARM64) it is linked with
    /// `msvcrt.dll` alone, and on x86-64 the library of clang takes and
    /// returns its `i128`s in another way there (through addresses, and in
    /// xmm0).
    fn wide_library(&self, f: &str) -> Result<(), Error> {
        if self.cx.abi.windows() {
            return err(format!(
                "this operation on i128 calls @{f} of a compiler's library, which a Windows program does not have"
            ));
        }
        Ok(())
    }

    /// An `i128` among the arguments of a function of the compiler's
    /// library (`__udivti3`...), as the C convention of the target passes
    /// it: in two registers, the word at the lower address first, or
    /// through its address (s390x).
    fn wide_arg(&mut self, lo: Value, hi: Value, args: &mut Vec<Value>) -> Result<(), Error> {
        match (self.cx.abi, self.lay().order) {
            (Abi::S390x, _) => {
                let p = self.slot(16, 8)?;
                self.store(hi, p, 0);
                self.store(lo, p, 8);
                args.push(p);
            }
            (_, ByteOrder::Big) => args.extend([hi, lo]),
            (_, ByteOrder::Little) => args.extend([lo, hi]),
        }
        Ok(())
    }

    /// Calls a function of the compiler's library that returns an `i128`:
    /// its two words, the low one first. They come back in two registers,
    /// or where the address given before the arguments says (s390x).
    fn wide_call(&mut self, f: &str, mut args: Vec<Value>) -> Result<Vec<Value>, Error> {
        self.wide_library(f)?;
        Ok(match (self.cx.abi, self.lay().order) {
            (Abi::S390x, _) => {
                let to = self.slot(16, 8)?;
                args.insert(0, to);
                self.push(Inst::Call(f.into(), args, false), None);
                vec![self.load(Type::I64, to, 8), self.load(Type::I64, to, 0)]
            }
            (_, ByteOrder::Big) => {
                let hi = self.push(Inst::Call(f.into(), args, false), Some(Type::I64));
                let lo = self.push(Inst::Result(hi, 1), Some(Type::I64));
                vec![lo, hi]
            }
            (_, ByteOrder::Little) => {
                let lo = self.push(Inst::Call(f.into(), args, false), Some(Type::I64));
                let hi = self.push(Inst::Result(lo, 1), Some(Type::I64));
                vec![lo, hi]
            }
        })
    }

    /// The high 64 bits of the product of two `i64`.
    fn mulhu(&mut self, a: Value, b: Value) -> Value {
        let m = 0xffff_ffffu64;
        let a0 = self.bin_k(BinOp::And, a, m);
        let a1 = self.bin_k(BinOp::LShr, a, 32);
        let b0 = self.bin_k(BinOp::And, b, m);
        let b1 = self.bin_k(BinOp::LShr, b, 32);
        let p00 = self.bin(BinOp::Mul, a0, b0);
        let p01 = self.bin(BinOp::Mul, a0, b1);
        let p10 = self.bin(BinOp::Mul, a1, b0);
        let p11 = self.bin(BinOp::Mul, a1, b1);
        let c = self.bin_k(BinOp::LShr, p00, 32);
        let l01 = self.bin_k(BinOp::And, p01, m);
        let l10 = self.bin_k(BinOp::And, p10, m);
        let mid = self.bin(BinOp::Add, c, l01);
        let mid = self.bin(BinOp::Add, mid, l10);
        let h01 = self.bin_k(BinOp::LShr, p01, 32);
        let h10 = self.bin_k(BinOp::LShr, p10, 32);
        let hm = self.bin_k(BinOp::LShr, mid, 32);
        let r = self.bin(BinOp::Add, p11, h01);
        let r = self.bin(BinOp::Add, r, h10);
        self.bin(BinOp::Add, r, hm)
    }

    pub fn i128_cmp(&mut self, cond: &str, a: &[Value], b: &[Value]) -> Result<Value, Error> {
        let (al, ah) = Self::pair(a)?;
        let (bl, bh) = Self::pair(b)?;
        let el = self.icmp(ICond::Eq, al, bl);
        let eh = self.icmp(ICond::Eq, ah, bh);
        let eq = self.bin(BinOp::And, el, eh);
        let (hi_c, lo_c) = match cond {
            "eq" => return Ok(eq),
            "ne" => return Ok(self.not1(eq)),
            "ult" => (ICond::Ult, ICond::Ult),
            "ule" => (ICond::Ult, ICond::Ule),
            "ugt" => (ICond::Ugt, ICond::Ugt),
            "uge" => (ICond::Ugt, ICond::Uge),
            "slt" => (ICond::Slt, ICond::Ult),
            "sle" => (ICond::Slt, ICond::Ule),
            "sgt" => (ICond::Sgt, ICond::Ugt),
            "sge" => (ICond::Sgt, ICond::Uge),
            c => return err(format!("unknown condition {c}")),
        };
        let h = self.icmp(hi_c, ah, bh);
        let l = self.icmp(lo_c, al, bl);
        let l = self.bin(BinOp::And, eh, l);
        Ok(self.bin(BinOp::Or, h, l))
    }

    pub fn i128_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let fi = self.is_i128(from);
        let ti = self.is_i128(to);
        match (op, fi, ti) {
            ("zext" | "sext", false, true) => {
                let bits = self.int_bits(from)?;
                let x = v[0];
                if op == "zext" {
                    let lo = self.resize(x, Type::I64);
                    Ok(vec![lo, self.iconst(Type::I64, 0)])
                } else {
                    let s = self.sext_in(x, bits);
                    let lo = self.sresize(s, Type::I64);
                    let hi = self.bin_k(BinOp::AShr, lo, 63);
                    Ok(vec![lo, hi])
                }
            }
            ("trunc", true, false) => {
                let bits = self.int_bits(to)?;
                let r = self.resize(v[0], container(bits));
                Ok(vec![self.canon(r, bits)])
            }
            ("sitofp" | "uitofp", true, false) => {
                let t = self.scalar(to)?.ty();
                let f = match (op, t) {
                    ("sitofp", Type::F32) => "__floattisf",
                    ("sitofp", _) => "__floattidf",
                    ("uitofp", Type::F32) => "__floatuntisf",
                    _ => "__floatuntidf",
                };
                self.wide_library(f)?;
                let (lo, hi) = Self::pair(&v)?;
                let mut args = vec![];
                self.wide_arg(lo, hi, &mut args)?;
                Ok(vec![self.push(Inst::Call(f.into(), args, false), Some(t))])
            }
            ("fptosi" | "fptoui", false, true) => {
                let t = self.ty(v[0]);
                let f = match (op, t) {
                    ("fptosi", Type::F32) => "__fixsfti",
                    ("fptosi", _) => "__fixdfti",
                    ("fptoui", Type::F32) => "__fixunssfti",
                    _ => "__fixunsdfti",
                };
                self.wide_call(f, v)
            }
            _ => err(format!("{op} from {} to {} is not supported", show(from), show(to))),
        }
    }

    /// The product of two `u128`, and whether it overflowed.
    fn u128_mulo(&mut self, x: &[Value], y: &[Value]) -> Result<(Vec<Value>, Value), Error> {
        let (al, ah) = Self::pair(x)?;
        let (bl, bh) = Self::pair(y)?;
        let z = self.iconst(Type::I64, 0);
        let lo = self.bin(BinOp::Mul, al, bl);
        let mid = self.mulhu(al, bl);
        let t1 = self.bin(BinOp::Mul, al, bh);
        let t1h = self.mulhu(al, bh);
        let t2 = self.bin(BinOp::Mul, ah, bl);
        let t2h = self.mulhu(ah, bl);
        let s1 = self.bin(BinOp::Add, mid, t1);
        let c1 = self.icmp(ICond::Ult, s1, mid);
        let hi = self.bin(BinOp::Add, s1, t2);
        let c2 = self.icmp(ICond::Ult, hi, s1);
        let anz = self.icmp(ICond::Ne, ah, z);
        let bnz = self.icmp(ICond::Ne, bh, z);
        let both = self.bin(BinOp::And, anz, bnz);
        let h1 = self.icmp(ICond::Ne, t1h, z);
        let h2 = self.icmp(ICond::Ne, t2h, z);
        let mut o = both;
        for f in [h1, h2, c1, c2] {
            o = self.bin(BinOp::Or, o, f);
        }
        Ok((vec![lo, hi], o))
    }

    /// The negation of an `i128`.
    fn neg128(&mut self, x: &[Value]) -> Result<Vec<Value>, Error> {
        let z = self.iconst(Type::I64, 0);
        self.i128_bin("sub", &[z, z], x)
    }

    fn i128_overflow(&mut self, base: &str, x: &[Value], y: &[Value]) -> Result<Vec<Value>, Error> {
        if base == "umul" {
            let (r, o) = self.u128_mulo(x, y)?;
            return Ok(vec![r[0], r[1], o]);
        }
        if base == "smul" {
            // The product of the magnitudes, then the sign.
            let z = self.iconst(Type::I64, 0);
            let xn = self.icmp(ICond::Slt, x[1], z);
            let yn = self.icmp(ICond::Slt, y[1], z);
            let nx = self.neg128(x)?;
            let ny = self.neg128(y)?;
            let ax: Vec<Value> = (0..2).map(|i| self.select(xn, nx[i], x[i])).collect();
            let ay: Vec<Value> = (0..2).map(|i| self.select(yn, ny[i], y[i])).collect();
            let (p, o) = self.u128_mulo(&ax, &ay)?;
            let neg = self.bin(BinOp::Xor, xn, yn);
            // The magnitude fits below 2^127, or is 2^127 for a negative result.
            let top = self.bin_k(BinOp::LShr, p[1], 63);
            let top = self.resize(top, Type::I8);
            let rest_nz = {
                let h = self.bin_k(BinOp::And, p[1], (1u64 << 63) - 1);
                let r = self.bin(BinOp::Or, h, p[0]);
                self.icmp(ICond::Ne, r, z)
            };
            let not_neg = self.not1(neg);
            let big = self.bin(BinOp::Or, not_neg, rest_nz);
            let too_big = self.bin(BinOp::And, top, big);
            let o = self.bin(BinOp::Or, o, too_big);
            let np = self.neg128(&p)?;
            let lo = self.select(neg, np[0], p[0]);
            let hi = self.select(neg, np[1], p[1]);
            return Ok(vec![lo, hi, o]);
        }
        let op = if matches!(base, "sadd" | "uadd") { "add" } else { "sub" };
        let r = self.i128_bin(op, x, y)?;
        let o = match base {
            "uadd" => self.i128_cmp("ult", &r, x)?,
            "usub" => self.i128_cmp("ult", x, y)?,
            _ => {
                let a = self.bin(BinOp::Xor, x[1], r[1]);
                let b =
                    if base == "sadd" { self.bin(BinOp::Xor, y[1], r[1]) } else { self.bin(BinOp::Xor, x[1], y[1]) };
                let both = self.bin(BinOp::And, a, b);
                let z = self.iconst(Type::I64, 0);
                self.icmp(ICond::Slt, both, z)
            }
        };
        let mut out = r;
        out.push(o);
        Ok(out)
    }
}
