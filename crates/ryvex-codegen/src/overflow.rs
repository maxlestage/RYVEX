//! Sums, differences and products whose overflow a branch asks for
//! (`__builtin_add_overflow`, `llvm.sadd.with.overflow`, the checks of
//! Rust): the processor that computes them says it in its flags, and the
//! branch reads these. The front ends write the test on integers, in the
//! forms looked for here ([`checked`]):
//!
//! - the sign of `(a ^ r) & (b ^ r)`, or of `(a ^ r) & (a ^ b)` for a
//!   difference `r`;
//! - `r < a`, or `a < b` for a difference, without a sign;
//! - an operation of 32 bits made on 64, that its low half, extended, does
//!   not equal;
//! - `r >> 63`, which is not the high half of the product `r`.

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};

/// An operand of a [`Checked`] operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    Value(Value),
    Const(u64),
}

/// An operation whose overflow is the condition of a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// `add`, `sub` or `mul`.
    pub op: BinOp,
    /// `i32` or `i64`.
    pub ty: Type,
    pub a: Operand,
    pub b: Operand,
    /// Whether the overflow is that of numbers with a sign.
    pub signed: bool,
    /// Whether the branch is taken when it overflows, or when it does not.
    pub overflows: bool,
    /// The value that is its result, if it is computed with the flags: it
    /// is not where it was.
    pub result: Option<Value>,
    /// The values that nothing else reads: not made.
    pub made: Vec<Value>,
}

/// The operation whose overflow the comparison `c` is, that the branch
/// ending the block of the instructions `insts` alone reads. `takes` says
/// whether the processor has an instruction for it (its operation, its
/// type, whether it has a sign).
pub fn checked(
    f: &Function,
    insts: &[Value],
    uses: &[u32],
    c: Value,
    takes: &dyn Fn(BinOp, Type, bool) -> bool,
) -> Option<Checked> {
    let Inst::Icmp(cond, x, y) = *f.inst(c) else { return None };
    let at = |v: Value| insts.iter().position(|&u| u == v);
    let once = |v: Value| uses[v.index()] == 1 && at(v).is_some();
    if !once(c) {
        return None;
    }
    let bin = |v: Value| if let Inst::Bin(op, a, b, _) = *f.inst(v) { Some((op, a, b)) } else { None };
    let int = |v: Value| if let Inst::Iconst(k) = *f.inst(v) { Some(k) } else { None };
    let side = |v: Value| int(v).map_or(Operand::Value(v), Operand::Const);
    // Whether the result may be computed at the end of the block: nothing
    // there reads it but what is left out.
    let late = |r: Value, made: &[Value]| {
        at(r).is_some_and(|k| {
            insts[k + 1..].iter().all(|&u| {
                let mut reads = false;
                f.inst(u).for_each_arg(|v| reads |= v == r);
                !reads || made.contains(&u) || u == c
            })
        })
    };
    let ty = f.ty(x)?;
    let wide = matches!(ty, Type::I32 | Type::I64);
    match cond {
        // The sign of `(a ^ r) & (b ^ r)`.
        ICond::Slt | ICond::Sge if wide && int(y) == Some(0) && once(x) => {
            let (BinOp::And, p, q) = bin(x)? else { return None };
            if !once(p) || !once(q) || p == q {
                return None;
            }
            let ((BinOp::Xor, p0, p1), (BinOp::Xor, q0, q1)) = (bin(p)?, bin(q)?) else { return None };
            let has = |(x, y): (Value, Value), a: Value, b: Value| (x, y) == (a, b) || (x, y) == (b, a);
            let (p, q) = ((p, (p0, p1)), (q, (q0, q1)));
            let found = [p0, p1, q0, q1].into_iter().find_map(|r| {
                let (op, a, b) = bin(r)?;
                let second = match op {
                    BinOp::Add => (b, r),
                    BinOp::Sub => (a, b),
                    _ => return None,
                };
                let fits = |p: (Value, Value), q: (Value, Value)| has(p, a, r) && has(q, second.0, second.1);
                (fits(p.1, q.1) || fits(q.1, p.1)).then_some((r, op, a, b))
            });
            let (r, op, a, b) = found?;
            let made = vec![x, p.0, q.0];
            takes(op, ty, true).then(|| Checked {
                op,
                ty,
                a: side(a),
                b: side(b),
                signed: true,
                overflows: cond == ICond::Slt,
                result: late(r, &made).then_some(r),
                made,
            })
        }
        // `r < a` or `r < b`, `a < b`: only with the result, else the
        // comparison is as short.
        ICond::Ult | ICond::Uge | ICond::Ugt | ICond::Ule if wide => {
            let (low, high) = if matches!(cond, ICond::Ult | ICond::Uge) { (x, y) } else { (y, x) };
            let overflows = matches!(cond, ICond::Ult | ICond::Ugt);
            let sum = match bin(low) {
                Some((BinOp::Add, a, b)) if a == high || b == high => Some((low, BinOp::Add, a, b)),
                _ => None,
            };
            let difference = |&&r: &&Value| matches!(bin(r), Some((BinOp::Sub, a, b)) if (a, b) == (low, high));
            let (r, op, a, b) = sum.or_else(|| insts.iter().find(difference).map(|&r| (r, BinOp::Sub, low, high)))?;
            (takes(op, ty, false) && late(r, &[])).then(|| Checked {
                op,
                ty,
                a: side(a),
                b: side(b),
                signed: false,
                overflows,
                result: Some(r),
                made: vec![],
            })
        }
        ICond::Ne | ICond::Eq if ty == Type::I64 => {
            let overflows = cond == ICond::Ne;
            [(x, y), (y, x)].into_iter().find_map(|(back, w)| {
                let (op, a, b) = bin(w)?;
                // The high half of a product, and the sign of the low one.
                if op == BinOp::SMulH {
                    let (BinOp::AShr, r, k) = bin(back)? else { return None };
                    let (BinOp::Mul, p, q) = bin(r)? else { return None };
                    if int(k) != Some(63) || !once(back) || !once(w) || (p, q) != (a, b) && (p, q) != (b, a) {
                        return None;
                    }
                    let made = vec![back, w];
                    let result = Some(late(r, &made).then_some(r)?);
                    let (a, b) = (side(a), side(b));
                    let (signed, ty) = (true, Type::I64);
                    return takes(BinOp::Mul, ty, true).then_some(Checked {
                        op: BinOp::Mul,
                        ty,
                        a,
                        b,
                        signed,
                        overflows,
                        result,
                        made,
                    });
                }
                if !matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul) || !takes(op, Type::I32, true) {
                    return None;
                }
                // The operands, integers of 32 bits.
                let mut made = vec![];
                let mut narrow = |v: Value| match *f.inst(v) {
                    Inst::Iconst(k) => i32::try_from(k as i64).ok().map(|k| Operand::Const(u64::from(k as u32))),
                    Inst::Cast(CastOp::Sext, n) if f.ty(n) == Some(Type::I32) => {
                        if once(v) {
                            made.push(v);
                        }
                        Some(Operand::Value(n))
                    }
                    _ => None,
                };
                let (a, b) = (narrow(a)?, narrow(b)?);
                // `w` cut to 32 bits, or the operation made on 32 bits, and
                // extended.
                let Inst::Cast(CastOp::Sext, r) = *f.inst(back) else { return None };
                let reads = match *f.inst(r) {
                    Inst::Cast(CastOp::Trunc, of) if of == w => 2,
                    Inst::Bin(same, p, q, _) if same == op => {
                        let cut = |v: Value| match side(v) {
                            Operand::Const(k) => Operand::Const(k & 0xffff_ffff),
                            v => v,
                        };
                        if (cut(p), cut(q)) != (a, b) {
                            return None;
                        }
                        1
                    }
                    _ => return None,
                };
                if f.ty(r) != Some(Type::I32) || !once(back) || uses[w.index()] != reads || at(w).is_none() {
                    return None;
                }
                made.extend([w, back]);
                let result = Some(late(r, &made).then_some(r)?);
                Some(Checked { op, ty: Type::I32, a, b, signed: true, overflows, result, made })
            })
        }
        _ => None,
    }
}

/// The exact result of an operation of 32 bits made on 64, where only one
/// side of the branch on its overflow reads it (the sum as a float, for a
/// language whose integers become floats), is computed again there: the
/// branch reads the flags of the operation on 32 bits.
pub fn apart(f: &mut Function, takes: &dyn Fn(BinOp, Type, bool) -> bool) {
    let mut known: Option<(Cfg, Vec<u32>)> = None;
    for b in f.block_ids().collect::<Vec<_>>() {
        let Term::Br(c, then, other) = f.block(b).term else { continue };
        let Inst::Icmp(ICond::Ne | ICond::Eq, x, y) = *f.inst(c) else { continue };
        let wide = |w: Value| {
            f.ty(w) == Some(Type::I64) && matches!(f.inst(w), Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul, ..))
        };
        let extended = |v: Value| if let Inst::Cast(CastOp::Sext, r) = *f.inst(v) { Some(r) } else { None };
        let pair = [(x, y), (y, x)].into_iter().find_map(|(back, w)| Some((extended(back).filter(|_| wide(w))?, w)));
        let Some((r, w)) = pair.filter(|_| then != other) else { continue };
        let (cfg, uses) = known.get_or_insert_with(|| (Cfg::new(f), f.use_counts()));
        let own = 1 + u32::from(matches!(*f.inst(r), Inst::Cast(CastOp::Trunc, of) if of == w));
        let side = [then, other].into_iter().find(|s| {
            let block = f.block(*s);
            let mut reads = u32::from(block.term.arg() == Some(w));
            for &u in block.insts.iter().filter(|&&u| !matches!(f.inst(u), Inst::Phi(_))) {
                f.inst(u).for_each_arg(|v| reads += u32::from(v == w));
            }
            reads > 0 && own + reads == uses[w.index()] && cfg.preds[s.index()][..] == [b]
        });
        let Some(side) = side else { continue };
        let all = std::mem::replace(&mut uses[w.index()], own);
        if checked(f, &f.block(b).insts, uses, c, takes).is_none() {
            uses[w.index()] = all;
            continue;
        }
        remade(f, w, side);
        // The new values are read there alone.
        uses.resize(f.insts.len(), 1);
    }
}

/// Computes `w` again at the start of the block `side`, which reads that.
fn remade(f: &mut Function, w: Value, side: Block) {
    let Inst::Bin(op, p, q, wrap) = *f.inst(w) else { return };
    let mut new = vec![];
    let [p, q] = [p, q].map(|v| match *f.inst(v) {
        Inst::Cast(CastOp::Sext, n) => {
            let v = f.add_inst(Inst::Cast(CastOp::Sext, n), Some(Type::I64));
            new.push(v);
            v
        }
        _ => v,
    });
    let again = f.add_inst(Inst::Bin(op, p, q, wrap), Some(Type::I64));
    new.push(again);
    let insts = f.block(side).insts.clone();
    let turn = |v: &mut Value| {
        if *v == w {
            *v = again;
        }
    };
    let phis = insts.iter().take_while(|&&u| matches!(f.inst(u), Inst::Phi(_))).count();
    for &u in &insts[phis..] {
        f.inst_mut(u).map_args(turn);
    }
    let block = f.block_mut(side);
    block.term.map_arg(turn);
    block.insts.splice(phis..phis, new);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is found in a function whose first block ends with `br c`; `c`
    /// is the last value of it.
    fn found(body: &str, takes: bool) -> Option<Checked> {
        let text = format!(
            "fn @f(i64, i64, i32, i32, ptr) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  v2:i32 = param 2\n  v3:i32 = param 3\n  v4:ptr = param 4\n{body}}}"
        );
        let f = ryvex_ir::parse::function(&text).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let ryvex_ir::Term::Br(c, ..) = f.blocks[0].term else { panic!("a branch") };
        checked(&f, &f.blocks[0].insts, &f.use_counts(), c, &|_, _, _| takes)
    }

    const END: &str = "  br v12, b1, b2\nb1:\n  ret v0\nb2:\n  ret v5\n";

    #[test]
    fn sums_and_differences_with_a_sign() {
        for (op, second) in [("add", "xor v5, v1"), ("sub", "xor v1, v0")] {
            for (cond, overflows) in [("slt", true), ("sge", false)] {
                let body = format!(
                    "  v5:i64 = {op} v0, v1\n  v6:i64 = xor v0, v5\n  v7:i64 = {second}\n  v8:i64 = and v7, v6\n  \
                     v9:i64 = iconst 0\n  v12:i8 = icmp {cond} v8, v9\n"
                );
                let k = found(&format!("{body}{END}"), true).expect("checked");
                assert_eq!((k.op.to_string().as_str(), k.ty, k.signed, k.overflows), (op, Type::I64, true, overflows));
                assert_eq!((k.a, k.b), (Operand::Value(Value(0)), Operand::Value(Value(1))));
                assert_eq!((k.result, k.made.len()), (Some(Value(5)), 3));
                assert_eq!(found(&format!("{body}{END}"), false), None);
                // The result read before the end of the block: made where it was.
                let k = found(&format!("{body}  store v5, v4\n{END}"), true).expect("checked");
                assert_eq!(k.result, None);
            }
        }
        // Not the operands of the sum.
        let other = "  v5:i64 = add v0, v1\n  v6:i64 = xor v0, v5\n  v7:i64 = xor v0, v1\n  v8:i64 = and v6, v7\n  \
                     v9:i64 = iconst 0\n  v12:i8 = icmp slt v8, v9\n";
        assert_eq!(found(&format!("{other}{END}"), true), None);
    }

    #[test]
    fn sums_and_differences_without_a_sign() {
        for (op, test, overflows) in [
            ("add", "ult v5, v0", true),
            ("add", "ult v5, v1", true),
            ("add", "ugt v1, v5", true),
            ("add", "uge v5, v0", false),
            ("sub", "ult v0, v1", true),
            ("sub", "ule v1, v0", false),
        ] {
            let body = format!("  v5:i64 = {op} v0, v1\n  v12:i8 = icmp {test}\n");
            let k = found(&format!("{body}{END}"), true).expect(test);
            assert_eq!((k.op.to_string().as_str(), k.signed, k.overflows), (op, false, overflows));
            assert_eq!(k.result, Some(Value(5)));
            assert_eq!(found(&format!("{body}  store v5, v4\n{END}"), true), None);
        }
        // `r > a` is not an overflow, nor is `b < a`.
        for body in [
            "  v5:i64 = add v0, v1\n  v12:i8 = icmp ugt v5, v0\n",
            "  v5:i64 = sub v0, v1\n  v12:i8 = icmp ult v1, v0\n",
        ] {
            assert_eq!(found(&format!("{body}{END}"), true), None);
        }
    }

    #[test]
    fn operations_of_32_bits() {
        let end = "  br v12, b1, b2\nb1:\n  ret v0\nb2:\n  v13:i64 = zext v5\n  ret v13\n";
        for op in ["add", "sub", "mul"] {
            let extended = format!("  v6:i64 = sext v2\n  v7:i64 = sext v3\n  v8:i64 = {op} v6, v7\n");
            for (cut, back) in
                [("trunc v8", "ne v9, v8"), ("trunc v8", "ne v8, v9"), (&format!("{op} v2, v3"), "ne v8, v9")]
            {
                let body = format!("{extended}  v5:i32 = {cut}\n  v9:i64 = sext v5\n  v12:i8 = icmp {back}\n");
                let k = found(&format!("{body}{end}"), true).expect(op);
                assert_eq!((k.op.to_string().as_str(), k.ty, k.signed, k.overflows), (op, Type::I32, true, true));
                assert_eq!((k.a, k.b), (Operand::Value(Value(2)), Operand::Value(Value(3))));
                assert_eq!((k.result, k.made.len()), (Some(Value(5)), 4));
            }
            // A constant, and one that 32 bits do not hold.
            for (n, holds) in [(-5i64, true), (1 << 31, false)] {
                let body = format!(
                    "  v6:i64 = sext v2\n  v7:i64 = iconst {n}\n  v8:i64 = {op} v6, v7\n  v5:i32 = trunc v8\n  \
                     v9:i64 = sext v5\n  v12:i8 = icmp eq v9, v8\n"
                );
                let k = found(&format!("{body}{end}"), true);
                assert_eq!(k.map(|k| (k.b, k.overflows)), holds.then_some((Operand::Const(0xffff_fffb), false)));
            }
        }
    }

    #[test]
    fn products_of_64_bits() {
        let body = "  v5:i64 = mul v0, v1\n  v6:i64 = smulh v1, v0\n  v7:i64 = iconst 63\n  v8:i64 = ashr v5, v7\n  \
                    v12:i8 = icmp ne v8, v6\n";
        let k = found(&format!("{body}{END}"), true).expect("checked");
        assert_eq!((k.op, k.ty, k.result, k.made.len()), (BinOp::Mul, Type::I64, Some(Value(5)), 2));
        assert_eq!(found(&format!("{}{END}", body.replace("smulh", "umulh")), true), None);
    }

    /// The exact sum that the side where 32 bits do not hold it reads is
    /// computed again there, and nowhere else.
    #[test]
    fn the_exact_sum_apart() {
        let text = |last: &str| {
            format!(
                "fn @f(i32, i32) -> f64 {{\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  v2:i64 = sext v0\n  \
                 v3:i64 = sext v1\n  v4:i64 = add nsw v2, v3\n  v5:i32 = trunc v4\n  v6:i64 = sext v5\n  \
                 v7:i8 = icmp ne v6, v4\n  br v7, b1, b2\nb1:\n  v8:f64 = sitofp v4\n  ret v8\nb2:\n  \
                 v9:f64 = sitofp {last}\n  ret v9\n}}"
            )
        };
        for (last, moves) in [("v5", true), ("v4", false)] {
            let mut f = ryvex_ir::parse::function(&text(last)).unwrap();
            apart(&mut f, &|_, _, _| true);
            ryvex_ir::verify::function(&f).unwrap();
            assert_eq!(f.block(Block(1)).insts.len(), if moves { 4 } else { 1 }, "{f}");
            let Term::Br(c, ..) = f.blocks[0].term else { panic!("a branch") };
            let found = checked(&f, &f.blocks[0].insts, &f.use_counts(), c, &|_, _, _| true);
            assert_eq!(found.is_some(), moves);
        }
    }
}
