//! Atomic operations. The RYVEX IR has no atomic instructions; the loads
//! and stores of x86-64 are atomic when aligned (the volatile ones of the IR,
//! which no pass merges, moves or drops, nor moves another access across)
//! and in order, but for a load after a store to another place, which a
//! `SeqCst` store keeps after it; this one and the others are calls of the functions of
//! [`ryvex_codegen::threads`], which the backends make in place or add to
//! the object of a module that calls them; what these do not have is a loop
//! of compare-and-exchange. Elsewhere than on x86-64 loads and stores go
//! through them too: a plain one orders nothing on these processors.

use rustc_middle::ty::{AtomicOrdering, GenericArgs};
use ryvex_codegen::Arch;
use ryvex_ir::{BinOp, ICond, Inst, Term, Type, Value};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

/// The name of an operation on `size` bytes.
fn function(op: &str, size: u32) -> String {
    format!("{}{op}_{size}", ryvex_codegen::threads::PREFIXES[0])
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn codegen_atomic(&mut self, name: &str, gargs: GenericArgs<'tcx>, ops: &[OpRef<'tcx>], dest: PlaceRef<'tcx>) {
        // Aligned loads and stores of x86-64 are atomic and ordered.
        let plain = self.cx.arch == Arch::X86_64;
        // The order asked for, where the program says one: that of a store
        // or of a fence is the whole program's, or an exchange or a fence
        // are not needed there.
        let whole = |at: usize| {
            let order = gargs.const_at(at).to_value().to_branch()[0].to_leaf().to_atomic_ordering();
            matches!(order, AtomicOrdering::SeqCst)
        };
        match name {
            "atomic_load" if plain => {
                let p = self.imm(ops[0]);
                let op = self.load_volatile(PlaceRef::new(p, dest.layout));
                self.store_to(op, dest);
                return;
            }
            "atomic_store" if plain && !whole(1) => {
                let p = self.imm(ops[0]);
                self.store_volatile(ops[1], p, ops[1].layout.align);
                return;
            }
            "atomic_fence" => {
                match plain && !whole(0) {
                    true => self.compiler_fence(),
                    false => self.atomic_fence(),
                }
                return;
            }
            "atomic_singlethreadfence" => {
                self.compiler_fence();
                return;
            }
            _ => {}
        }
        let layout = self.layout(gargs.type_at(0));
        let size = layout.size.bytes() as u32;
        let Repr::Scalar(t) = repr(layout) else {
            self.unsupported(&format!("{name} on `{}`", layout.ty));
            return;
        };
        if !matches!(size, 1 | 2 | 4 | 8) {
            self.unsupported(&format!("{name} on `{}`", layout.ty));
            return;
        }
        let p = self.imm(ops[0]);
        let result = |fx: &mut Self, v: Value| {
            let v = fx.atomic_unword(v, t);
            fx.store_to(OpRef { val: OpVal::Imm(v), layout: dest.layout }, dest);
        };
        match name {
            "atomic_load" => {
                let v = self.call(&function("load", size), vec![p], Some(Type::I64));
                result(self, v);
            }
            "atomic_store" => {
                let v = self.imm(ops[1]);
                let v = self.atomic_word(v);
                self.call(&function("store", size), vec![p, v], None);
            }
            "atomic_xchg" | "atomic_xadd" | "atomic_xsub" => {
                let v = self.imm(ops[1]);
                let mut v = self.atomic_word(v);
                if name == "atomic_xsub" {
                    v = self.bx().unary(ryvex_ir::UnOp::Neg, v);
                }
                let op = if name == "atomic_xchg" { "swap" } else { "add" };
                let old = self.call(&function(op, size), vec![p, v], Some(Type::I64));
                result(self, old);
            }
            "atomic_cxchg" | "atomic_cxchgweak" => {
                let old = self.imm(ops[1]);
                let new = self.imm(ops[2]);
                let (old, new) = (self.atomic_word(old), self.atomic_word(new));
                let (prev, ok) = self.cmpxchg(size, p, old, new);
                let prev = self.atomic_unword(prev, t);
                self.store_to(OpRef { val: OpVal::Pair(prev, ok), layout: dest.layout }, dest);
            }
            _ => {
                // and, nand, or, xor, max, min, umax, umin: a loop.
                let v = self.imm(ops[1]);
                let v = self.convert_scalar(v, t);
                let (head, done) = (self.new_block(), self.new_block());
                self.jump(head);
                self.switch_to(head);
                let cur = self.load(t, p, 0);
                let (ci, vi) = (self.bitcast_int(cur), self.bitcast_int(v));
                let new = match name {
                    "atomic_and" => self.bin(BinOp::And, ci, vi),
                    "atomic_or" => self.bin(BinOp::Or, ci, vi),
                    "atomic_xor" => self.bin(BinOp::Xor, ci, vi),
                    "atomic_nand" => {
                        let a = self.bin(BinOp::And, ci, vi);
                        self.bx().unary(ryvex_ir::UnOp::Not, a)
                    }
                    _ => {
                        let cond = match name {
                            "atomic_max" => ICond::Sgt,
                            "atomic_min" => ICond::Slt,
                            "atomic_umax" => ICond::Ugt,
                            _ => ICond::Ult,
                        };
                        let keep = self.bx().icmp(cond, ci, vi);
                        self.bx().select(keep, ci, vi)
                    }
                };
                let (c64, n64) = (self.atomic_word(cur), self.atomic_word(new));
                let (prev, ok) = self.cmpxchg(size, p, c64, n64);
                let _ = prev;
                self.term(Term::Br(ok, done, head));
                self.switch_to(done);
                // The value seen by the exchange that succeeded.
                result(self, c64);
            }
        }
    }

    /// A full memory barrier.
    pub fn atomic_fence(&mut self) {
        self.call("__ryvex_atomic_fence", vec![], None);
    }

    fn cmpxchg(&mut self, size: u32, p: Value, old: Value, new: Value) -> (Value, Value) {
        let prev = self.call(&function("cas", size), vec![p, old, new], Some(Type::I64));
        let ok = self.push(Inst::Result(prev, 1), Some(Type::I8));
        (prev, ok)
    }

    /// A scalar as the 64-bit integer the helpers take.
    fn atomic_word(&mut self, v: Value) -> Value {
        let v = self.bitcast_int(v);
        self.int_resize(v, Type::I64, false)
    }

    /// A helper's 64-bit result as a scalar of type `t`.
    fn atomic_unword(&mut self, v: Value, t: Type) -> Value {
        match t {
            Type::F32 => {
                let i = self.int_resize(v, Type::I32, false);
                self.bitcast(i, t)
            }
            Type::F64 | Type::Ptr => self.bitcast(v, t),
            _ => self.int_resize(v, t, false),
        }
    }
}
