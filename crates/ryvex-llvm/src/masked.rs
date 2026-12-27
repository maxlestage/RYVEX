//! The loads and stores of vectors under a mask: `@llvm.masked.load`,
//! `@llvm.masked.store`, `@llvm.masked.gather`, `@llvm.masked.scatter`,
//! `@llvm.masked.expandload` and `@llvm.masked.compressstore`, which the
//! vectorizer of clang writes for the end of a loop or a condition in it
//! (with AVX and AVX2 on x86-64, among others).
//!
//! A lane whose bit of the mask is clear must not be read or written: its
//! address may be outside any object, past the end of the array the loop
//! walks. Each lane is read or written on its own, at its address when its
//! bit is set, and otherwise at a slot of the frame kept for that purpose
//! (a `select` of the two addresses, no branch); the value read is the
//! element when the bit is set, the lane given to pass through otherwise.
//! The lanes are written in order, as LLVM writes them, the last one
//! winning when two addresses of a scatter are the same. Each says the
//! alignment the call gives when it is below the size of an element (see
//! [`ryvex_ir::Function::align`]).

use crate::Error;
use crate::layout::show;
use crate::llvm::{Arg, Const, Operand, Ty};
use crate::translate::Fx;
use ryvex_ir::{BinOp, Inst, Type, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

impl Fx<'_, '_> {
    /// A call to an intrinsic `llvm.masked.*`: `op` is the word after
    /// `masked`.
    pub fn masked(&mut self, name: &str, op: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        // The alignment of the elements: an `i32` constant, which newer
        // versions of LLVM give as an attribute of the pointer instead.
        let given = args.iter().find_map(|a| match (&a.value, self.lay().resolve(&a.ty)) {
            (Operand::Const(Const::Int(n)), Ok(Ty::Int(_))) => u64::try_from(*n).ok(),
            _ => None,
        });
        let args: Vec<&Arg> = args.iter().filter(|a| !matches!(self.lay().resolve(&a.ty), Ok(Ty::Int(_)))).collect();
        let [x, y, z] = args[..] else {
            return err(format!("@{name}: unexpected arguments"));
        };
        let (store, at, mask, value) = match op {
            "load" | "gather" | "expandload" => (false, x, y, z),
            "store" | "scatter" | "compressstore" => (true, y, z, x),
            _ => return err(format!("the intrinsic @{name} is not supported")),
        };
        let (n, elem) = self.lanes(&value.ty)?;
        let bits = self.mask_bits(mask, n)?;
        // The address of each lane: from a vector of addresses, or one after
        // the other from the first, in turn for the lanes set alone.
        let size = self.lay().size(&elem)?;
        let per_lane = matches!(op, "gather" | "scatter");
        let addrs = self.arg_values(at)?;
        if addrs.len() != if per_lane { n } else { 1 } {
            return err(format!("@{name}: unexpected address"));
        }
        let leaf = self.element(&elem, name)?;
        let ty = if store { None } else { Some(ret) };
        if let Some(t) = ty {
            let (m, _) = self.lanes(t)?;
            if m != n {
                return err(format!("@{name}: {} for a mask of {n} lanes", show(t)));
            }
        }
        let vals = self.arg_values(value)?;
        if vals.len() != n {
            return err(format!("@{name}: a value of {} lanes for a mask of {n}", vals.len()));
        }
        // A lane passed through that is undefined is the element read in
        // any case.
        let undefined = !store && matches!(value.value, Operand::Const(Const::Undef | Const::Poison));
        let packed = matches!(op, "expandload" | "compressstore");
        if matches!(op, "load" | "store") {
            // A lane passed through that is undefined is a constant 0 here.
            if let Some(r) = self.whole_masked(&value.ty, addrs[0], &bits, &vals, store) {
                return Ok(r);
            }
        }
        let scratch = match bits.iter().any(|&b| self.known(b).is_none()) {
            true => Some(self.masked_scratch()?),
            false => None,
        };
        // The loads and stores of the lanes say it (see [`Fx::load`]).
        self.access_align = given.unwrap_or(at.attrs.align);
        let mut next = addrs[0];
        let mut out = Vec::with_capacity(n);
        for (i, &v) in vals.iter().enumerate() {
            let lane = if per_lane {
                addrs[i]
            } else if packed {
                next
            } else {
                self.ptr_add_k(addrs[0], (i as u64 * size) as i64)
            };
            let bit = bits[i];
            match self.known(bit) {
                // Clear: nothing read or written.
                Some(false) => out.push(v),
                Some(true) => {
                    if store {
                        self.store(v, lane, 0);
                    } else {
                        out.push(self.load(leaf, lane, 0));
                    }
                    if packed {
                        next = self.ptr_add_k(lane, size as i64);
                    }
                }
                None => {
                    let p = self.select(bit, lane, scratch.expect("a slot"));
                    if store {
                        self.store(v, p, 0);
                    } else {
                        let x = self.load(leaf, p, 0);
                        out.push(if undefined { x } else { self.select(bit, x, v) });
                    }
                    if packed && i + 1 < n {
                        // The next address: one element further when the
                        // bit is set.
                        let step = self.resize(bit, Type::I64);
                        let step = self.bin_k(BinOp::Mul, step, size);
                        next = self.ptr_add(lane, step);
                    }
                }
            }
        }
        self.access_align = 0;
        Ok(out)
    }

    /// The bits of a mask of `n` lanes, one value of 0 or 1 for each.
    pub(crate) fn mask_bits(&mut self, mask: &Arg, n: usize) -> Result<Vec<Value>, Error> {
        match self.lay().resolve(&mask.ty)? {
            Ty::Vector(m, e) if *m as usize == n && matches!(**e, Ty::Int(1)) => {}
            t => return err(format!("a mask of type {} for {n} lanes", show(t))),
        }
        self.arg_values(mask)
    }

    fn arg_values(&mut self, a: &Arg) -> Result<Vec<Value>, Error> {
        self.operand(&a.ty, &a.value)
    }

    /// The RYVEX type of an element read or written alone: a scalar of 1,
    /// 2, 4 or 8 bytes.
    fn element(&mut self, elem: &Ty, name: &str) -> Result<Type, Error> {
        let leaves = self.leaves(elem)?;
        match leaves[..] {
            [l] if !l.ty.is_int() || l.ty == Type::Ptr || matches!(l.bits, 8 | 16 | 32 | 64) => Ok(l.ty),
            _ => err(format!("@{name} of elements of type {}", show(elem))),
        }
    }

    /// The value of a bit of the mask, when it is a constant.
    fn known(&self, bit: Value) -> Option<bool> {
        match *self.f.inst(bit) {
            Inst::Iconst(x) => Some(x & 1 != 0),
            _ => None,
        }
    }

    /// The slot that the lanes whose bit is clear read and write instead
    /// of their address: one for the function, of the largest element.
    fn masked_scratch(&mut self) -> Result<Value, Error> {
        if let Some(s) = self.scratch {
            return Ok(s);
        }
        let s = self.slot(8, 8)?;
        self.scratch = Some(s);
        Ok(s)
    }
}
