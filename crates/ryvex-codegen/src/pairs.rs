//! Sums of pairs of lanes, as the vectorizer writes them: each lane of the
//! result is the sum of the two lanes half as wide that it covers, extended,
//! or the sum of the two products of those of two vectors.
//!
//! In lanes of 32 bits, the low half of a lane `x` is `x << 16 >> 16`, with
//! zeros or with the sign above it, and the high half `x >> 16`. The first
//! is `x & 0xffff` too, which needs a constant. A backend that has an
//! instruction for the whole (`psadbw`, `pmaddwd`, `uaddlp`, `smull`) uses it
//! in place of these.

use ryvex_ir::{BinOp, CastOp, Function, Inst, Lane, Type, Value, vector};

/// A sum of pairs of lanes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pairs {
    /// The lanes added, half as wide as those of the sum.
    pub from: Lane,
    pub signed: bool,
    /// The vector whose lanes are added, or the two whose products are.
    pub a: Value,
    pub b: Option<Value>,
    /// The instructions it is made of, but the last addition.
    pub made: Vec<Value>,
}

/// The half of each lane of a vector: the vector, whether it is the high
/// half, whether it has its sign, and what makes it but the value itself.
fn half(f: &Function, v: Value) -> Option<(Value, bool, bool, Option<Value>)> {
    let bits = f.ty(v)?.lane()?.bits();
    let by = |x: Value| matches!(f.inst(x), Inst::Iconst(k) if *k == bits as u64 / 2);
    match *f.inst(v) {
        Inst::VBin(BinOp::And, x, m) if is_low(f, m) => Some((x, false, false, None)),
        Inst::VBin(op @ (BinOp::LShr | BinOp::AShr), x, k) if by(k) => {
            let signed = op == BinOp::AShr;
            match *f.inst(x) {
                Inst::VBin(BinOp::Shl, y, k) if by(k) => Some((y, false, signed, Some(x))),
                _ => Some((x, true, signed, None)),
            }
        }
        _ => None,
    }
}

/// Whether a vector has ones in the low half of each lane, and zeros in the
/// other.
pub fn is_low(f: &Function, m: Value) -> bool {
    let (Inst::VConst(bytes), Some(lane)) = (f.inst(m), f.ty(m).and_then(Type::lane)) else { return false };
    let low = (1u64 << (lane.bits() / 2)) - 1;
    *bytes == vector::to_bytes(vector::from_lanes(lane, (0..lane.count()).map(|_| low)))
}

/// The vector under the changes of the type of its lanes, which `made` takes.
pub fn bare(f: &Function, mut v: Value, made: &mut Vec<Value>) -> Value {
    while let Inst::Cast(CastOp::Bitcast, x) = *f.inst(v)
        && f.ty(x).is_some_and(Type::is_vector)
    {
        made.push(v);
        v = x;
    }
    v
}

/// The sum of pairs that an addition ends, when it is one.
pub fn pairs(f: &Function, v: Value) -> Option<Pairs> {
    let Inst::VBin(BinOp::Add, p, q) = *f.inst(v) else { return None };
    let lane = f.ty(v)?.lane()?;
    let from = match lane {
        Lane::I16 => Lane::I8,
        Lane::I32 => Lane::I16,
        Lane::I64 => Lane::I32,
        _ => return None,
    };
    if let (Some((a, false, signed, more)), Some((b, true, high, None))) = (half(f, p), half(f, q)) {
        let made = [p, q].into_iter().chain(more).collect();
        return (a == b && signed == high).then_some(Pairs { from, signed, a, b: None, made });
    }
    let (Inst::VBin(BinOp::Mul, a, b), Inst::VBin(BinOp::Mul, c, d)) = (f.inst(p), f.inst(q)) else { return None };
    let mut made = vec![p, q, *a, *b, *c, *d];
    let mut of = |x: Value, high: bool| match half(f, x) {
        Some((x, h, true, more)) if h == high => {
            made.extend(more);
            Some(x)
        }
        _ => None,
    };
    let (a, b, c, d) = (of(*a, false)?, of(*b, false)?, of(*c, true)?, of(*d, true)?);
    ((a, b) == (c, d) || (a, b) == (d, c)).then_some(Pairs { from, signed: true, a, b: Some(b), made })
}

/// The sum of the eight bytes of each lane of 64 bits (`psadbw`), made of
/// three sums of pairs: the vector of the bytes.
pub fn bytes(f: &Function, v: Value) -> Option<Pairs> {
    let mut all = pairs(f, v).filter(|p| p.from == Lane::I32 && !p.signed && p.b.is_none())?;
    for from in [Lane::I16, Lane::I8] {
        let x = bare(f, all.a, &mut all.made);
        let next = pairs(f, x).filter(|p| p.from == from && !p.signed && p.b.is_none())?;
        all.made.push(x);
        all.made.extend(next.made);
        all.a = next.a;
    }
    all.from = Lane::I8;
    Some(all)
}

/// The product of the low halves of the lanes, with their signs, of two
/// vectors of which the first has zeros in the high halves: `pmaddwd` gives
/// it.
pub fn product(f: &Function, v: Value) -> Option<Pairs> {
    let Inst::VBin(BinOp::Mul, x, y) = *f.inst(v) else { return None };
    if f.ty(v)?.lane()? != Lane::I32 {
        return None;
    }
    let (Some((a, false, true, m)), Some((b, false, true, n))) = (half(f, x), half(f, y)) else { return None };
    let clear = |v: Value| matches!(*f.inst(v), Inst::VBin(BinOp::And, _, m) if is_low(f, m));
    let (a, b) = if clear(a) {
        (a, b)
    } else if clear(b) {
        (b, a)
    } else {
        return None;
    };
    let made = [x, y].into_iter().chain(m).chain(n).collect();
    Some(Pairs { from: Lane::I16, signed: true, a, b: Some(b), made })
}

/// Whether only `v` and one another read the instructions `made`, in the
/// block of `insts`: they can be left out.
pub fn alone(f: &Function, insts: &[Value], uses: &[u32], v: Value, made: &[Value]) -> bool {
    let mut made = made.to_vec();
    made.sort_unstable();
    made.dedup();
    made.iter().all(|m| {
        let mut read = 0;
        for &u in made.iter().chain([&v]) {
            f.inst(u).for_each_arg(|a| read += (a == *m) as u32);
        }
        read == uses[m.index()] && insts.contains(m)
    })
}

/// The text of a program that writes what [`sample_program`] says.
struct Sample {
    body: String,
    /// The next value, and the bytes written.
    next: u32,
    at: u32,
}

impl Sample {
    fn put(&mut self, ty: &str, inst: &str) -> String {
        use std::fmt::Write;
        let v = format!("v{}", self.next);
        self.next += 1;
        writeln!(self.body, "  {v}:{ty} = {inst}").unwrap();
        v
    }

    fn store(&mut self, v: &str) {
        self.body += &format!("  store {v}, v1+{}\n", self.at);
        self.at += 16;
    }

    /// A vector of the number in every lane.
    fn every(&mut self, ty: &str, lanes: u32, k: u64) -> String {
        let all = vec![k.to_string(); lanes as usize].join(", ");
        self.put(ty, &format!("vconst [{all}]"))
    }

    /// The half of each lane, of `bits` bits.
    fn half(&mut self, ty: &str, bits: u32, x: &str, high: bool, signed: bool) -> String {
        let k = self.put("i32", &format!("iconst {}", bits / 2));
        let x = if high { x.into() } else { self.put(ty, &format!("vshl {x}, {k}")) };
        self.put(ty, &format!("{} {x}, {k}", if signed { "vashr" } else { "vlshr" }))
    }

    fn pair(&mut self, ty: &str, bits: u32, x: &str, signed: bool) -> String {
        let (low, high) = (self.half(ty, bits, x, false, signed), self.half(ty, bits, x, true, signed));
        self.put(ty, &format!("vadd {low}, {high}"))
    }

    /// `(a - b) & (a >= b)`, the comparison written in four ways.
    fn less(&mut self, ty: &str, way: u32, a: &str, b: &str) -> String {
        let mask = match way % 4 {
            0 => format!("vicmp uge {a}, {b}"),
            1 => format!("vicmp ugt {a}, {b}"),
            2 => format!("vicmp ule {b}, {a}"),
            _ => format!("vicmp ult {b}, {a}"),
        };
        let (mask, d) = (self.put(ty, &mask), self.put(ty, &format!("vsub {a}, {b}")));
        self.put(ty, &if way < 2 { format!("vand {mask}, {d}") } else { format!("vand {d}, {mask}") })
    }

    fn apart(&mut self, ty: &str, a: &str, b: &str) -> String {
        let (x, y) = (self.less(ty, 0, a, b), self.less(ty, 2, b, a));
        self.put(ty, &format!("vor {x}, {y}"))
    }

    fn mean(&mut self, ty: &str, bits: u32, a: &str, b: &str, up: bool) -> String {
        let xor = self.put(ty, &format!("vxor {a}, {b}"));
        let one = self.put("i32", "iconst 1");
        let half = if bits == 16 {
            self.put(ty, &format!("vlshr {xor}, {one}"))
        } else {
            let high = self.every(ty, 128 / bits, (1 << bits) - 2);
            let x = self.put(ty, &format!("vand {xor}, {high}"));
            let words = self.put("i16x8", &format!("bitcast {x}"));
            let half = self.put("i16x8", &format!("vlshr {words}, {one}"));
            self.put(ty, &format!("bitcast {half}"))
        };
        let both = self.put(ty, &format!("{} {a}, {b}", if up { "vor" } else { "vand" }));
        self.put(ty, &format!("{} {both}, {half}", if up { "vsub" } else { "vadd" }))
    }
}

/// A program that writes what the vectorizer computes by one instruction of
/// the targets, of bytes at the ends of the lanes and in the middle: the
/// differences that stop at 0 and those without their signs, the means, the
/// sums of pairs of lanes and of their products, the sums of eight bytes;
/// and the same when something else reads a part of them. A test runs it and
/// compares with the interpreter.
#[doc(hidden)]
pub fn sample_program() -> String {
    let a = "\\x00\\x80\\xff\\x7f\\x01\\x00\\x00\\x80\\xff\\xff\\xff\\xff\\x05\\x80\\x7f\\x00";
    let b = "\\x01\\x7f\\xff\\x80\\x00\\x00\\x00\\x80\\x00\\x00\\x00\\x00\\x05\\x7f\\x80\\xff";
    let c = "\\x00\\x80\\x00\\x80\\xff\\x7f\\xff\\x7f\\xfe\\xff\\x34\\x12\\x00\\x80\\xff\\xff";
    let mut s = Sample { body: String::new(), next: 2, at: 0 };
    let types = [("i8x16", 8), ("i16x8", 16), ("i32x4", 32), ("i64x2", 64)];
    for (x, y) in [(0, 16), (16, 32), (32, 0), (32, 32)] {
        for twice in [false, true] {
            for (n, &(ty, bits)) in types.iter().enumerate() {
                let (x, y) = (s.put(ty, &format!("load v0+{x}")), s.put(ty, &format!("load v0+{y}")));
                // A part read by something else too, the last one made
                // before the result.
                let done = |s: &mut Sample, v: String| {
                    s.store(&v);
                    if twice {
                        let part = format!("v{}", s.next - 2);
                        s.store(&part);
                    }
                };
                if bits < 64 {
                    for way in 0..4 {
                        let v = s.less(ty, way, &x, &y);
                        done(&mut s, v);
                    }
                    let v = s.apart(ty, &x, &y);
                    done(&mut s, v);
                }
                if bits < 32 {
                    for up in [false, true] {
                        let v = s.mean(ty, bits, &x, &y, up);
                        done(&mut s, v);
                    }
                }
                if bits > 8 {
                    for signed in [false, true] {
                        let v = s.pair(ty, bits, &x, signed);
                        done(&mut s, v);
                    }
                }
                if bits == 8 {
                    let apart = s.apart(ty, &x, &y);
                    for mut v in [x.clone(), apart] {
                        for &(ty, bits) in &types[n + 1..] {
                            let wide = s.put(ty, &format!("bitcast {v}"));
                            v = s.pair(ty, bits, &wide, false);
                        }
                        done(&mut s, v);
                    }
                }
                if bits == 32 {
                    let (a, b) = (s.half(ty, bits, &x, false, true), s.half(ty, bits, &y, false, true));
                    let (c, d) = (s.half(ty, bits, &x, true, true), s.half(ty, bits, &y, true, true));
                    let (low, high) = (s.put(ty, &format!("vmul {a}, {b}")), s.put(ty, &format!("vmul {d}, {c}")));
                    let v = s.put(ty, &format!("vadd {low}, {high}"));
                    done(&mut s, v);
                    let low = s.every(ty, 128 / bits, 0xffff);
                    let clear = s.put(ty, &format!("vand {y}, {low}"));
                    let (a, b) = (s.half(ty, bits, &x, false, true), s.half(ty, bits, &clear, false, true));
                    let v = s.put(ty, &format!("vmul {a}, {b}"));
                    done(&mut s, v);
                }
            }
        }
    }
    let (one, n) = (s.put("i32", "iconst 1"), s.put("i64", &format!("iconst {}", s.at)));
    s.put("i64", &format!("sys write({one}, v1, {n})"));
    let zero = s.put("i32", "iconst 0");
    format!(
        "data mut @in align 16 = \"{a}{b}{c}\"
data mut @out align 16 = zeroes {}
export fn @main() -> i32 {{
b0:
  v0:ptr = addr @in
  v1:ptr = addr @out
{}  ret {zero}
}}
",
        s.at, s.body
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(body: &str, ty: &str, last: u32) -> ryvex_ir::Module {
        let text = format!(
            "export fn @f({ty}, {ty}) -> {ty} {{
b0:
  v0:{ty} = param 0
  v1:{ty} = param 1
  v2:i32 = iconst 16
  v3:i32x4 = vconst [65535, 65535, 65535, 65535]
{body}
  ret v{last}
}}
"
        );
        ryvex_ir::parse::module(&text).expect("the text")
    }

    #[test]
    fn pairs_of_numbers_and_of_products() {
        let low = |v: u32, x: &str| format!("  v{v}:i32x4 = vshl {x}, v2\n  v{}:i32x4 = vashr v{v}, v2\n", v + 1);
        let high = |v: u32, x: &str| format!("  v{v}:i32x4 = vashr {x}, v2\n");
        let sum = |a: &str, b: &str| format!("{}{}  v7:i32x4 = vadd v5, v6", low(4, a), high(6, b));
        let find = |text: &str| {
            let m = of(text, "i32x4", 7);
            let f = &m.functions[0];
            let v = *f.blocks[0].insts.last().unwrap();
            let p = pairs(f, v)?;
            assert!(alone(f, &f.blocks[0].insts, &f.use_counts(), v, &p.made));
            Some((p.from, p.signed, p.b))
        };
        assert_eq!(find(&sum("v0", "v0")), Some((Lane::I16, true, None)));
        assert_eq!(find(&sum("v0", "v1")), None);
        let zeros = "  v5:i32x4 = vand v0, v3\n  v6:i32x4 = vlshr v0, v2\n  v7:i32x4 = vadd v5, v6";
        assert_eq!(find(zeros), Some((Lane::I16, false, None)));
        assert_eq!(find(&sum("v0", "v0").replace("vashr", "vlshr")), Some((Lane::I16, false, None)));
        // The halves with zeros and with the sign.
        assert_eq!(find(&zeros.replace("vlshr", "vashr")), None);
        let products = |c: &str, d: &str| {
            let m = of(
                &format!(
                    "{}{}{}{}  v20:i32x4 = vmul v5, v9\n  v21:i32x4 = vmul v12, v14\n  v7:i32x4 = vadd v20, v21",
                    low(4, "v0"),
                    low(8, "v1"),
                    high(12, c),
                    high(14, d)
                ),
                "i32x4",
                7,
            );
            let f = &m.functions[0];
            let v = *f.blocks[0].insts.last().unwrap();
            pairs(f, v).map(|p| {
                (p.a.index(), p.b.map(|b| b.index()), alone(f, &f.blocks[0].insts, &f.use_counts(), v, &p.made))
            })
        };
        assert_eq!(products("v0", "v1"), Some((0, Some(1), true)));
        assert_eq!(products("v1", "v0"), Some((0, Some(1), true)));
        assert_eq!(products("v0", "v0"), None);
    }
}
