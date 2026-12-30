//! Constants: values computed by rustc's interpreter, turned into RYVEX
//! constants, or into data objects for what lives in memory; statics.

use rustc_middle::mir::interpret::Scalar;
use rustc_middle::mir::{ConstOperand, ConstValue};
use rustc_middle::ty::Instance;
use rustc_middle::ty::layout::TyAndLayout;
use rustc_span::def_id::DefId;
use ryvex_ir::{CastOp, Data, Linkage, Type, Value};

use crate::abi::{Repr, repr};
use crate::context::ModuleCx;
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn codegen_constant(&mut self, c: &ConstOperand<'tcx>) -> OpRef<'tcx> {
        let layout = self.layout(c.ty());
        match c.const_.eval(self.tcx, self.cx.typing_env(), c.span) {
            Ok(val) => self.const_value(val, layout),
            Err(_) => {
                self.unsupported("a constant that does not evaluate");
                OpRef::zst(layout)
            }
        }
    }

    pub fn const_value(&mut self, val: ConstValue, layout: TyAndLayout<'tcx>) -> OpRef<'tcx> {
        let val = match val {
            ConstValue::ZeroSized => OpVal::Zst,
            ConstValue::Scalar(s) => match repr(layout) {
                Repr::Zst => OpVal::Zst,
                Repr::Scalar(t) => OpVal::Imm(self.const_scalar(s, t)),
                _ => {
                    // A 128-bit integer: its bytes in a data object.
                    let size = layout.size.bytes() as usize;
                    let bits = match s {
                        Scalar::Int(i) => i.to_bits_unchecked(),
                        Scalar::Ptr(..) => {
                            self.unsupported("a pointer in a 128-bit constant");
                            0
                        }
                    };
                    let bytes = bits.to_le_bytes()[..size].to_vec();
                    let name = self.cx.bytes_data(bytes, layout.align.bytes() as u32);
                    let p = self.bx().addr(name);
                    OpVal::Mem(p, layout.align)
                }
            },
            ConstValue::Slice { alloc_id, meta } => {
                let sym = self.cx.alloc_symbol(alloc_id);
                let p = self.bx().addr(sym);
                let len = self.iconst(Type::I64, meta as i64);
                OpVal::Pair(p, len)
            }
            ConstValue::Indirect { alloc_id, offset } => {
                let sym = self.cx.alloc_symbol(alloc_id);
                let base = self.bx().addr(sym);
                let p = self.ptr_off(base, offset.bytes() as i64);
                return self.load_operand(PlaceRef::new(p, layout));
            }
        };
        OpRef { val, layout }
    }

    /// A scalar constant as a RYVEX value of type `t`.
    pub fn const_scalar(&mut self, s: Scalar, t: Type) -> Value {
        match s {
            Scalar::Int(i) => {
                let bits = i.to_bits_unchecked() as u64;
                match t {
                    Type::F32 => {
                        let x = self.iconst(Type::I32, bits as i64);
                        self.cast(CastOp::Bitcast, x, Type::F32)
                    }
                    Type::F64 => {
                        let x = self.iconst(Type::I64, bits as i64);
                        self.cast(CastOp::Bitcast, x, Type::F64)
                    }
                    _ => self.iconst(t, bits as i64),
                }
            }
            Scalar::Ptr(ptr, _) => {
                let (prov, offset) = ptr.prov_and_relative_offset();
                let id = prov.alloc_id();
                if self.cx.is_type_id(id) {
                    let v = self.iconst(Type::I64, offset.bytes() as i64);
                    return self.convert_scalar(v, t);
                }
                let sym = self.cx.alloc_symbol(id);
                let base = self.bx().addr(sym);
                let p = self.ptr_off(base, offset.bytes() as i64);
                self.convert_scalar(p, t)
            }
        }
    }
}

impl<'tcx> ModuleCx<'tcx> {
    /// A local read-only data object holding these bytes.
    pub fn bytes_data(&mut self, bytes: Vec<u8>, align: u32) -> String {
        let align = align.max(1);
        let mut h = ryvex_ir::sha256::Sha256::new();
        h.update(&align.to_le_bytes());
        h.update(&bytes);
        let digest = ryvex_ir::sha256::to_hex(&h.finish());
        let name = self.content_name("bytes", &digest, false);
        if !self.content_data.insert(name.clone()) {
            return name;
        }
        self.module.data.push(Data {
            name: name.clone(),
            linkage: Linkage::Local,
            writable: false,
            align,
            bytes,
            zeros: 0,
            section: None,
            relocs: vec![],
        });
        name
    }

    /// Defines a static: the bytes computed by rustc's interpreter, with the
    /// addresses they hold.
    pub fn define_static(&mut self, def_id: DefId, linkage: Linkage) {
        let tcx = self.tcx;
        let name = self.symbol(Instance::mono(tcx, def_id));
        if !self.defined.insert(name.clone()) {
            return;
        }
        self.debug_static(def_id, &name);
        if tcx.is_thread_local_static(def_id) {
            self.define_thread_local(def_id, name, linkage);
            return;
        }
        let alloc = match tcx.eval_static_initializer(def_id) {
            Ok(a) => a,
            Err(_) => {
                self.unsupported("a static whose value does not evaluate", &name);
                return;
            }
        };
        let writable = alloc.inner().mutability.is_mut() || tcx.is_mutable_static(def_id);
        let data = self.alloc_to_data(name, alloc, linkage, writable);
        self.module.data.push(data);
    }
}
