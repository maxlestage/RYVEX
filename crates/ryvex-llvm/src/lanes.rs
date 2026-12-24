//! The intrinsics of LLVM that move the elements of vectors, choose among
//! them or put them together, whatever the processor (`llvm.vector.*`,
//! `llvm.masked.udiv`, `llvm.get.active.lane.mask`). A value of a vector
//! type is here the list of its elements, one after the other, so most of
//! them only name others.

use crate::Error;
use crate::layout::show;
use crate::llvm::{Arg, Ty};
use crate::translate::{Fx, Sc};
use ryvex_ir::{BinOp, ICond, Type, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

impl Fx<'_, '_> {
    /// `llvm.vector.OP`, but the reductions, which `intrinsics` has; `None`
    /// for one it does not know.
    pub(crate) fn vector_intrinsic(
        &mut self,
        name: &str,
        parts: &[&str],
        ret: &Ty,
        args: &[Arg],
    ) -> Result<Option<Vec<Value>>, Error> {
        let mut v = vec![];
        for a in args {
            v.push(self.operand(&a.ty, &a.value)?);
        }
        // How many values an element is: two for an `i128`.
        let (n, elem) = self.lanes(&args[0].ty)?;
        let each = self.leaves(&elem)?.len();
        let short = || err(format!("@{name}: unexpected arguments"));
        if n * each != v[0].len() {
            return short();
        }
        let two_alike = args.len() >= 2 && self.lay().resolve(&args[0].ty)? == self.lay().resolve(&args[1].ty)?;
        // The place given by the last argument, in elements.
        let place = |fx: &Fx| match args.last().and_then(|a| fx.const_arg(a)) {
            Some(k) if (0..=u32::MAX.into()).contains(&k) => Ok(k as usize),
            _ => err(format!("@{name} with a place that is not a constant is not supported")),
        };
        Ok(Some(match parts {
            ["reverse", ..] => v[0].chunks(each).rev().flatten().copied().collect(),
            // The two vectors one after the other, seen from an element of
            // the first on, or up to one of the second.
            ["splice", side @ ("left" | "right"), ..] if args.len() == 3 && two_alike => {
                let k = place(self)?;
                if k > n {
                    return err(format!("@{name}: {k} elements of a vector of {n}"));
                }
                let from = if *side == "left" { k } else { n - k };
                let both: Vec<Value> = v[0].iter().chain(&v[1]).copied().collect();
                both[from * each..(from + n) * each].to_vec()
            }
            ["insert", ..] if args.len() == 3 => {
                let k = place(self)? * each;
                let (mut out, part) = (v[0].clone(), &v[1]);
                let Some(there) = out.get_mut(k..k + part.len()) else { return short() };
                there.copy_from_slice(part);
                out
            }
            ["extract", ..] if args.len() == 2 => {
                let k = place(self)? * each;
                let m = self.leaves(ret)?.len();
                let Some(there) = v[0].get(k..k + m) else { return short() };
                there.to_vec()
            }
            [op, ..] if op.starts_with("interleave") => {
                if v.iter().any(|x| x.len() != n * each) {
                    return short();
                }
                (0..n).flat_map(|i| v.iter().flat_map(move |x| x[i * each..(i + 1) * each].to_vec())).collect()
            }
            [op, ..] if op.starts_with("deinterleave") => {
                let k = op["deinterleave".len()..].parse().unwrap_or(0);
                if k < 2 || n % k != 0 {
                    return short();
                }
                let one = |i: usize| v[0].chunks(each).skip(i).step_by(k).flatten().copied();
                (0..k).flat_map(one).collect()
            }
            // Only the sum of all the elements is told by LLVM, not to which
            // one of the result each is added.
            ["partial", "reduce", op @ ("add" | "fadd"), ..] if args.len() == 2 && each == 1 && n > 0 => {
                let sc = self.scalar(&elem)?;
                if v[1].len() % n != 0 || matches!(sc, Sc::Int(_)) != (*op == "add") {
                    return short();
                }
                let mut out = v[0].clone();
                for (i, &x) in v[1].iter().enumerate() {
                    out[i % n] = self.bin1(op, sc, out[i % n], x)?;
                }
                out
            }
            _ => return Ok(None),
        }))
    }

    /// `llvm.masked.udiv` and the others: a division of the elements whose
    /// bit of the mask is set. The others are divided by 1, and have no
    /// meaning.
    pub(crate) fn masked_division(&mut self, name: &str, op: &str, ty: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let [a, b, mask] = args else { return err(format!("@{name}: unexpected arguments")) };
        let (n, elem) = self.lanes(ty)?;
        let Sc::Int(_) = self.scalar(&elem)? else { return err(format!("@{name} of {}", show(ty))) };
        let bits = self.mask_bits(mask, n)?;
        let x = self.operand(&a.ty, &a.value)?;
        let y = self.operand(&b.ty, &b.value)?;
        let mut by = vec![];
        for (&bit, y) in bits.iter().zip(y) {
            let one = self.iconst(self.ty(y), 1);
            by.push(self.select(bit, y, one));
        }
        self.binop(op, ty, x, by)
    }

    /// `llvm.get.active.lane.mask`: whether `base + i < end`, with no
    /// overflow, for each element `i`.
    pub(crate) fn active_lanes(&mut self, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let [base, end] = args else { return err("@llvm.get.active.lane.mask: unexpected arguments") };
        let (n, _) = self.lanes(ret)?;
        let base = self.arg1(base)?;
        let end = self.arg1(end)?;
        let (base, end) = (self.resize(base, Type::I64), self.resize(end, Type::I64));
        // How many are left, none if `base` is past the end.
        let left = self.bin(BinOp::Sub, end, base);
        let some = self.icmp(ICond::Ult, base, end);
        let zero = self.iconst(Type::I64, 0);
        let left = self.select(some, left, zero);
        Ok((0..n)
            .map(|i| {
                let i = self.iconst(Type::I64, i as u64);
                self.icmp(ICond::Ult, i, left)
            })
            .collect())
    }
}
