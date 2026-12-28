//! Integers wider than 128 bits, as the words of 64 bits of
//! [`crate::layout::Layout::leaves`], the lowest first: the products of
//! numbers of several words (`i256`), the bits of a vector looked at as one
//! number, the masks of tables. Every operation is written with those on
//! one word. The divisions and the conversions to a float are refused.
//!
//! The vectors whose elements take two words or more (`<2 x i128>`) are
//! here too: each element is computed as a number alone.

use crate::Error;
use crate::layout::show;
use crate::llvm::Ty;
use crate::translate::Fx;
use ryvex_codegen::int128;
use ryvex_ir::{BinOp, ICond, Type, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// The most bits a shift by an amount known only when the program runs is
/// written for: it takes several choices for each word.
const MAX_SHIFT: u32 = 1024;

impl Fx<'_, '_> {
    /// The width of an integer of more than 128 bits.
    pub(crate) fn many_words(&self, ty: &Ty) -> Option<u32> {
        match self.lay().resolve(ty) {
            Ok(Ty::Int(bits)) if *bits > 128 => Some(*bits),
            _ => None,
        }
    }

    /// The element of a vector, and how many values each one is, when it is
    /// more than one.
    pub(crate) fn wide_lanes(&self, ty: &Ty) -> Result<Option<(Ty, usize)>, Error> {
        let Ty::Vector(_, e) = self.lay().resolve(ty)? else { return Ok(None) };
        let words = match self.lay().resolve(e)? {
            Ty::Int(bits) if *bits > 64 => self.leaves(e)?.len(),
            _ => return Ok(None),
        };
        Ok(Some(((**e).clone(), words)))
    }

    /// The words of a number of `bits`, the last one whole: its sign above
    /// the bits it has, or zeros.
    fn whole_words(&mut self, v: &[Value], bits: u32, signed: bool) -> Vec<Value> {
        let mut words = v.to_vec();
        let above = bits % 64;
        if let (Some(last), true) = (words.last_mut(), above != 0) {
            *last = if signed {
                let x = self.sext_in(*last, above);
                self.sresize(x, Type::I64)
            } else {
                self.resize(*last, Type::I64)
            };
        }
        words
    }

    /// The number of type `ty` whose words are these, its last one cut to
    /// the bits it has.
    fn cut_words(&mut self, words: Vec<Value>, ty: &Ty) -> Result<Vec<Value>, Error> {
        let leaves = self.leaves(ty)?;
        Ok(leaves
            .iter()
            .zip(words)
            .map(|(l, w)| {
                let w = self.resize(w, l.ty);
                self.canon(w, l.bits)
            })
            .collect())
    }

    pub(crate) fn many_words_bin(
        &mut self,
        op: &str,
        ty: &Ty,
        bits: u32,
        a: &[Value],
        b: &[Value],
    ) -> Result<Vec<Value>, Error> {
        let x = self.whole_words(a, bits, op == "ashr");
        let y = self.whole_words(b, bits, false);
        let words = match op {
            "and" | "or" | "xor" => {
                let op = match op {
                    "and" => BinOp::And,
                    "or" => BinOp::Or,
                    _ => BinOp::Xor,
                };
                x.iter().zip(&y).map(|(&x, &y)| self.bin(op, x, y)).collect()
            }
            "add" => self.add_words(&x, &y),
            "sub" => self.sub_words(&x, &y).0,
            "mul" => self.mul_words(&x, &y),
            "shl" | "lshr" | "ashr" => self.shift_words(op, bits, x, y[0])?,
            _ => return err(format!("{op} on {} is not supported", show(ty))),
        };
        self.cut_words(words, ty)
    }

    /// The sum, without its last carry.
    fn add_words(&mut self, x: &[Value], y: &[Value]) -> Vec<Value> {
        let mut carry: Option<Value> = None;
        let mut out = vec![];
        for (&x, &y) in x.iter().zip(y) {
            let sum = self.bin(BinOp::Add, x, y);
            let over = self.icmp(ICond::Ult, sum, x);
            let (sum, over) = match carry {
                None => (sum, over),
                Some(c) => {
                    let c = self.resize(c, Type::I64);
                    let more = self.bin(BinOp::Add, sum, c);
                    let again = self.icmp(ICond::Ult, more, sum);
                    (more, self.bin(BinOp::Or, over, again))
                }
            };
            out.push(sum);
            carry = Some(over);
        }
        out
    }

    /// The difference, and whether `x` is below `y`, both without a sign.
    fn sub_words(&mut self, x: &[Value], y: &[Value]) -> (Vec<Value>, Value) {
        let mut below = self.iconst(Type::I8, 0);
        let mut out = vec![];
        for (&x, &y) in x.iter().zip(y) {
            let d = self.bin(BinOp::Sub, x, y);
            let first = self.icmp(ICond::Ult, x, y);
            let b = self.resize(below, Type::I64);
            let second = self.icmp(ICond::Ult, d, b);
            out.push(self.bin(BinOp::Sub, d, b));
            below = self.bin(BinOp::Or, first, second);
        }
        (out, below)
    }

    /// The product, cut to as many words as the operands have: that of each
    /// pair of words, as on paper.
    fn mul_words(&mut self, x: &[Value], y: &[Value]) -> Vec<Value> {
        let n = x.len();
        let zero = self.iconst(Type::I64, 0);
        let mut out = vec![zero; n];
        for i in 0..n {
            // What the words before carry to this one.
            let mut carry = zero;
            for j in 0..n - i {
                let lo = self.bin(BinOp::Mul, x[i], y[j]);
                // `x * y + carry + out` holds in two words.
                let sum = self.bin(BinOp::Add, lo, carry);
                let first = self.icmp(ICond::Ult, sum, lo);
                let total = self.bin(BinOp::Add, sum, out[i + j]);
                let second = self.icmp(ICond::Ult, total, sum);
                out[i + j] = total;
                if j + 1 < n - i {
                    let hi = int128::mulhu(self, x[i], y[j]);
                    let first = self.resize(first, Type::I64);
                    let second = self.resize(second, Type::I64);
                    let hi = self.bin(BinOp::Add, hi, first);
                    carry = self.bin(BinOp::Add, hi, second);
                }
            }
        }
        out
    }

    /// A shift: by whole words, then by the bits left. An amount of the
    /// width or more has no meaning (it is poison).
    fn shift_words(&mut self, op: &str, bits: u32, x: Vec<Value>, by: Value) -> Result<Vec<Value>, Error> {
        let left = op == "shl";
        let n = x.len();
        let fill = match op {
            "ashr" => self.bin_k(BinOp::AShr, x[n - 1], 63),
            _ => self.iconst(Type::I64, 0),
        };
        // The word that comes to the place `i` from `k` words away.
        let from = |x: &[Value], i: usize, k: usize| {
            let at = if left { i.checked_sub(k) } else { Some(i + k) };
            at.and_then(|at| x.get(at).copied()).unwrap_or(fill)
        };
        let known = self.constant_bits(by);
        let mut words = x;
        if let Some(by) = known {
            let k = (by / 64).min(n as u64) as usize;
            words = (0..n).map(|i| from(&words, i, k)).collect();
            if by % 64 == 0 {
                return Ok(words);
            }
        } else {
            if bits > MAX_SHIFT {
                return err(format!("{op} on i{bits} by an amount that is not a constant is not supported"));
            }
            // By 1, 2, 4... words, each if its bit is in the amount.
            let mut k = 1;
            while k < n {
                let bit = self.bin_k(BinOp::And, by, 64 * k as u64);
                let zero = self.iconst(Type::I64, 0);
                let moved = self.icmp(ICond::Ne, bit, zero);
                words = (0..n).map(|i| (words[i], from(&words, i, k))).map(|(w, f)| self.select(moved, f, w)).collect();
                k *= 2;
            }
        }
        // The bits that come from the word beside: by 1 then by 63 - n,
        // which is a shift of 64 when n is 0.
        let n_bits = self.bin_k(BinOp::And, by, 63);
        let rest = self.bin_k(BinOp::Xor, n_bits, 63);
        let last = if op == "ashr" { BinOp::AShr } else { BinOp::LShr };
        let mut out = vec![];
        for i in 0..n {
            let beside = from(&words, i, 1);
            if left {
                let own = self.bin(BinOp::Shl, words[i], n_bits);
                let once = self.bin_k(BinOp::LShr, beside, 1);
                let in_ = self.bin(BinOp::LShr, once, rest);
                out.push(self.bin(BinOp::Or, own, in_));
            } else if i + 1 == n {
                out.push(self.bin(last, words[i], n_bits));
            } else {
                let own = self.bin(BinOp::LShr, words[i], n_bits);
                let once = self.bin_k(BinOp::Shl, beside, 1);
                let in_ = self.bin(BinOp::Shl, once, rest);
                out.push(self.bin(BinOp::Or, own, in_));
            }
        }
        Ok(out)
    }

    /// `llvm.sadd.with.overflow` and the others on an integer of more than 64
    /// bits other than `i128`: the operation on numbers wide enough to hold
    /// its result, whether that is one of the type, and its bits. Those of 65
    /// bits are what `__builtin_add_overflow` asks of a `long` and an
    /// `unsigned long`.
    pub(crate) fn wide_overflow(
        &mut self,
        base: &str,
        ty: &Ty,
        x: Vec<Value>,
        y: Vec<Value>,
    ) -> Result<Vec<Value>, Error> {
        let Ty::Int(bits) = *self.lay().resolve(ty)? else { return err(format!("{base} of {}", show(ty))) };
        let extend = if base.starts_with('s') { "sext" } else { "zext" };
        let op = &base[1..];
        let wide = Ty::Int(match op {
            _ if bits < 128 => 128,
            "mul" => 2 * bits,
            _ => bits + 1,
        });
        let x = self.wide_convert(extend, ty, x, &wide)?;
        let y = self.wide_convert(extend, ty, y, &wide)?;
        // The product of two numbers of 127 bits is wider than an `i128`.
        let (r, past) = if op == "mul" && wide == Ty::Int(128) {
            let mut r = self.i128_overflow(base, &x, &y)?;
            let past = r.pop();
            (r, past)
        } else {
            (self.binop(op, &wide, x, y)?, None)
        };
        let mut out = self.wide_convert("trunc", &wide, r.clone(), ty)?;
        let back = self.wide_convert(extend, ty, out.clone(), &wide)?;
        let other = self.icmp_op("ne", &wide, back, r)?[0];
        out.push(match past {
            Some(past) => self.bin(BinOp::Or, past, other),
            None => other,
        });
        Ok(out)
    }

    pub(crate) fn many_words_cmp(&mut self, cond: &str, bits: u32, a: &[Value], b: &[Value]) -> Result<Value, Error> {
        let signed = cond.starts_with('s');
        let mut x = self.whole_words(a, bits, signed);
        let mut y = self.whole_words(b, bits, signed);
        if matches!(cond, "eq" | "ne") {
            let mut any = self.iconst(Type::I64, 0);
            for (&x, &y) in x.iter().zip(&y) {
                let d = self.bin(BinOp::Xor, x, y);
                any = self.bin(BinOp::Or, any, d);
            }
            let zero = self.iconst(Type::I64, 0);
            return Ok(self.icmp(if cond == "eq" { ICond::Eq } else { ICond::Ne }, any, zero));
        }
        // With their signs flipped, the numbers compare as without a sign.
        if signed {
            for v in [&mut x, &mut y] {
                if let Some(last) = v.last_mut() {
                    *last = self.bin_k(BinOp::Xor, *last, 1 << 63);
                }
            }
        }
        Ok(match cond.trim_start_matches(['s', 'u']) {
            "lt" => self.sub_words(&x, &y).1,
            "gt" => self.sub_words(&y, &x).1,
            "ge" => {
                let below = self.sub_words(&x, &y).1;
                self.not1(below)
            }
            "le" => {
                let below = self.sub_words(&y, &x).1;
                self.not1(below)
            }
            _ => return err(format!("unknown condition {cond}")),
        })
    }
}
