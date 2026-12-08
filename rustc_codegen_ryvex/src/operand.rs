//! Operands: values as RYVEX values (one, two, or none) or in memory.

use rustc_middle::mir;
use rustc_middle::ty::layout::TyAndLayout;
use ryvex_ir::{Type, Value};

use crate::abi::{Repr, repr};
use crate::function::FnCx;
use crate::place::PlaceRef;

#[derive(Clone, Copy, Debug)]
pub enum OpVal {
    /// A value without bytes.
    Zst,
    /// A scalar.
    Imm(Value),
    /// A pair of scalars (a slice, a trait object, a `(T, bool)`...).
    Pair(Value, Value),
    /// The address of the value in memory.
    Mem(Value),
}

#[derive(Clone, Copy, Debug)]
pub struct OpRef<'tcx> {
    pub val: OpVal,
    pub layout: TyAndLayout<'tcx>,
}

impl<'tcx> OpRef<'tcx> {
    pub fn zst(layout: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        OpRef { val: OpVal::Zst, layout }
    }
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn codegen_operand(&mut self, op: &mir::Operand<'tcx>) -> OpRef<'tcx> {
        match op {
            mir::Operand::Copy(place) | mir::Operand::Move(place) => {
                let p = self.codegen_place(*place);
                self.load_operand(p)
            }
            mir::Operand::Constant(c) => self.codegen_constant(c),
            mir::Operand::RuntimeChecks(checks) => {
                let on = checks.value(self.tcx.sess);
                let v = self.iconst(Type::I8, on as i64);
                OpRef { val: OpVal::Imm(v), layout: self.layout(self.tcx.types.bool) }
            }
        }
    }

    /// Reads the value of a place: scalars and pairs are loaded, other
    /// values stay in memory.
    pub fn load_operand(&mut self, place: PlaceRef<'tcx>) -> OpRef<'tcx> {
        let layout = place.layout;
        let val = match repr(layout) {
            Repr::Zst => OpVal::Zst,
            Repr::Scalar(t) => OpVal::Imm(self.load(t, place.ptr, 0)),
            Repr::Pair(a, b, off) => {
                let x = self.load(a, place.ptr, 0);
                let y = self.load(b, place.ptr, off as i64);
                OpVal::Pair(x, y)
            }
            Repr::Mem => OpVal::Mem(place.ptr),
        };
        OpRef { val, layout }
    }

    /// Writes a value into memory, with the layout of the value.
    pub fn store_operand(&mut self, op: OpRef<'tcx>, dest: Value) {
        match op.val {
            OpVal::Zst => {}
            OpVal::Imm(v) => match repr(op.layout) {
                Repr::Scalar(t) => {
                    let v = self.convert_scalar(v, t);
                    self.store(v, dest, 0)
                }
                _ => self.store(v, dest, 0),
            },
            OpVal::Pair(a, b) => match repr(op.layout) {
                Repr::Pair(ta, tb, off) => {
                    let a = self.convert_scalar(a, ta);
                    let b = self.convert_scalar(b, tb);
                    self.store(a, dest, 0);
                    self.store(b, dest, off as i64);
                }
                _ => {
                    self.unsupported(&format!("storing a pair as `{}`", op.layout.ty));
                }
            },
            OpVal::Mem(src) => {
                if src != dest {
                    self.memcpy(dest, src, op.layout.size.bytes());
                }
            }
        }
    }

    /// A scalar given as the type its layout wants (a pointer for an
    /// integer of the same size, and so on).
    pub fn convert_scalar(&mut self, v: Value, t: Type) -> Value {
        let from = self.ty(v);
        if from == t {
            return v;
        }
        if from.is_float() || t.is_float() {
            return self.bitcast(v, t);
        }
        self.int_resize(v, t, false)
    }

    /// The scalar value of an operand.
    pub fn imm(&mut self, op: OpRef<'tcx>) -> Value {
        match op.val {
            OpVal::Imm(v) => v,
            OpVal::Mem(p) => match repr(op.layout) {
                Repr::Scalar(t) => self.load(t, p, 0),
                _ => {
                    self.unsupported(&format!("a value of `{}` used as a scalar", op.layout.ty));
                    self.undef(Type::I64)
                }
            },
            OpVal::Pair(a, _) => a,
            OpVal::Zst => {
                self.unsupported(&format!("a value of `{}` used as a scalar", op.layout.ty));
                self.undef(Type::I64)
            }
        }
    }

    /// The two scalars of a pair operand.
    pub fn pair(&mut self, op: OpRef<'tcx>) -> (Value, Value) {
        match op.val {
            OpVal::Pair(a, b) => (a, b),
            OpVal::Mem(p) => match repr(op.layout) {
                Repr::Pair(ta, tb, off) => {
                    let a = self.load(ta, p, 0);
                    let b = self.load(tb, p, off as i64);
                    (a, b)
                }
                _ => {
                    self.unsupported(&format!("a value of `{}` used as a pair", op.layout.ty));
                    (self.undef(Type::Ptr), self.undef(Type::I64))
                }
            },
            _ => {
                self.unsupported(&format!("a value of `{}` used as a pair", op.layout.ty));
                (self.undef(Type::Ptr), self.undef(Type::I64))
            }
        }
    }

    /// The address of a copy of the value in memory (the value itself when
    /// it is already in memory).
    pub fn spill(&mut self, op: OpRef<'tcx>) -> Value {
        if let OpVal::Mem(p) = op.val {
            return p;
        }
        let p = self.alloca_layout(op.layout);
        self.store_operand(op, p);
        p
    }

    /// The address of a fresh copy of the value in memory.
    pub fn spill_copy(&mut self, op: OpRef<'tcx>) -> Value {
        let p = self.alloca_layout(op.layout);
        self.store_operand(op, p);
        p
    }

    /// Field `i` of an operand.
    pub fn extract_field(&mut self, op: OpRef<'tcx>, i: usize) -> OpRef<'tcx> {
        let field = op.layout.field(&*self.cx, i);
        let offset = op.layout.fields.offset(i).bytes();
        if field.is_zst() {
            return OpRef::zst(field);
        }
        match op.val {
            OpVal::Mem(p) => {
                let place = PlaceRef::new(p, op.layout).project_field_with(self, i, field);
                self.load_operand(place)
            }
            OpVal::Imm(v) => OpRef { val: OpVal::Imm(v), layout: field },
            OpVal::Pair(a, b) => match (repr(field), offset) {
                (Repr::Pair(..), _) => OpRef { val: OpVal::Pair(a, b), layout: field },
                (_, 0) => OpRef { val: OpVal::Imm(a), layout: field },
                _ => OpRef { val: OpVal::Imm(b), layout: field },
            },
            OpVal::Zst => OpRef::zst(field),
        }
    }

    /// The operand as another layout of the same size (a transmute).
    pub fn transmute_operand(&mut self, op: OpRef<'tcx>, to: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        match (op.val, repr(to)) {
            (_, Repr::Zst) => OpRef::zst(to),
            (OpVal::Mem(p), _) => self.load_operand(PlaceRef::new(p, to)),
            (OpVal::Imm(v), Repr::Scalar(t)) if self.ty(v).bits() == t.bits() => {
                let v = self.bitcast(v, t);
                OpRef { val: OpVal::Imm(v), layout: to }
            }
            (OpVal::Pair(a, b), Repr::Pair(ta, tb, off))
                if matches!(repr(op.layout), Repr::Pair(xa, xb, xoff)
                    if xa.bits() == ta.bits() && xb.bits() == tb.bits() && xoff == off) =>
            {
                let a = self.bitcast(a, ta);
                let b = self.bitcast(b, tb);
                OpRef { val: OpVal::Pair(a, b), layout: to }
            }
            _ => {
                // Through memory.
                let size = op.layout.size.bytes().max(to.size.bytes()).next_multiple_of(8);
                let p = self.alloca(size, op.layout.align.bytes().max(to.align.bytes()));
                self.store_operand(op, p);
                self.load_operand(PlaceRef::new(p, to))
            }
        }
    }
}
