//! Atomic operations. The RYVEX IR has no atomic instructions; the loads
//! and stores of x86-64 are atomic when aligned (the volatile ones of the IR,
//! which no pass merges, moves or drops, nor moves another access across),
//! and the read-modify-write
//! operations go through three small functions written here in machine code
//! (`lock xadd`, `xchg`, `lock cmpxchg`); the others are loops of
//! compare-and-exchange.
//!
//! On the other architectures the functions come from the RYVEX backend of
//! the target (`ryvex_a64::helpers`, `ryvex_rv64::helpers`,
//! `ryvex_la64::helpers`, `ryvex_ppc64::helpers`: exclusive loads and
//! stores, `lr` / `sc`, `ll` / `sc`, `lwarx` / `stwcx.`), and loads and stores
//! go through them too: a plain load or store orders nothing on these
//! processors.

use rustc_middle::ty::GenericArgs;
use ryvex_codegen::{Arch, CompiledFunction};
use ryvex_ir::{BinOp, ICond, Inst, Linkage, Term, Type, Value};

use crate::abi::{Repr, repr};
use crate::context::ModuleCx;
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Helper {
    /// Not on x86-64.
    Load,
    /// Not on x86-64.
    Store,
    Xadd,
    Xchg,
    Cmpxchg,
    Fence,
}

/// The machine code of a helper for operands of `size` bytes. The pointer
/// is in rdi, the operands in rsi and rdx; results in rax (and rdx for the
/// success flag of cmpxchg).
fn helper_code(h: Helper, size: u32) -> Vec<u8> {
    let mut c = vec![];
    // mov rax, rsi (or eax, esi)
    if size == 8 {
        c.extend_from_slice(&[0x48, 0x89, 0xf0]);
    } else {
        c.extend_from_slice(&[0x89, 0xf0]);
    }
    let rex_w: &[u8] = if size == 8 { &[0x48] } else { &[] };
    let opsize: &[u8] = if size == 2 { &[0x66] } else { &[] };
    match h {
        Helper::Xadd => {
            c.push(0xf0); // lock
            c.extend_from_slice(opsize);
            c.extend_from_slice(rex_w);
            c.extend_from_slice(&[0x0f, if size == 1 { 0xc0 } else { 0xc1 }, 0x07]); // xadd [rdi], rax
        }
        Helper::Xchg => {
            c.extend_from_slice(opsize);
            c.extend_from_slice(rex_w);
            c.extend_from_slice(&[if size == 1 { 0x86 } else { 0x87 }, 0x07]); // xchg [rdi], rax
        }
        Helper::Cmpxchg => {
            c.push(0xf0);
            c.extend_from_slice(opsize);
            c.extend_from_slice(rex_w);
            c.extend_from_slice(&[0x0f, if size == 1 { 0xb0 } else { 0xb1 }, 0x17]); // cmpxchg [rdi], rdx
            c.extend_from_slice(&[0x0f, 0x94, 0xc2]); // sete dl
            c.extend_from_slice(&[0x0f, 0xb6, 0xd2]); // movzx edx, dl
        }
        Helper::Fence => {
            c.clear();
            c.extend_from_slice(&[0x0f, 0xae, 0xf0]); // mfence
            c.push(0xc3);
            return c;
        }
        Helper::Load | Helper::Store => unreachable!("plain loads and stores on x86-64"),
    }
    match size {
        1 => c.extend_from_slice(&[0x0f, 0xb6, 0xc0]), // movzx eax, al
        2 => c.extend_from_slice(&[0x0f, 0xb7, 0xc0]), // movzx eax, ax
        _ => {}
    }
    c.push(0xc3); // ret
    c
}

impl ModuleCx<'_> {
    /// The name of a helper, defined in the module on first use.
    fn atomic_helper(&mut self, h: Helper, size: u32) -> String {
        // The same operations under the names of the other backends.
        macro_rules! of_backend {
            ($helpers:path) => {{
                use $helpers as helpers;
                let op = match h {
                    Helper::Load => helpers::Atomic::Load,
                    Helper::Store => helpers::Atomic::Store,
                    Helper::Xadd => helpers::Atomic::Add,
                    Helper::Xchg => helpers::Atomic::Swap,
                    Helper::Cmpxchg => helpers::Atomic::CompareSwap,
                    Helper::Fence => helpers::Atomic::Fence,
                };
                // The backend adds the function to the object of a module
                // that calls it.
                return helpers::atomic_name(op, size);
            }};
        }
        match self.arch {
            Arch::Aarch64 => of_backend!(ryvex_a64::helpers),
            Arch::Riscv64 => of_backend!(ryvex_rv64::helpers),
            Arch::Loongarch64 => of_backend!(ryvex_la64::helpers),
            Arch::Ppc64le => of_backend!(ryvex_ppc64::helpers),
            _ => {}
        }
        let kind = match h {
            Helper::Xadd => "xadd",
            Helper::Xchg => "xchg",
            Helper::Cmpxchg => "cmpxchg",
            Helper::Fence => "fence",
            Helper::Load | Helper::Store => unreachable!("plain loads and stores on x86-64"),
        };
        let name = format!("__ryvex_atomic_{kind}_{size}");
        if self.defined.insert(name.clone()) {
            self.raw_functions.push(CompiledFunction {
                name: name.clone(),
                linkage: Linkage::Local,
                code: helper_code(h, size),
                relocs: vec![],
                align: 16,
                thumb: false,
            });
        }
        name
    }
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    pub fn codegen_atomic(&mut self, name: &str, gargs: GenericArgs<'tcx>, ops: &[OpRef<'tcx>], dest: PlaceRef<'tcx>) {
        // Aligned loads and stores of x86-64 are atomic and ordered.
        let plain = self.cx.arch == Arch::X86_64;
        match name {
            "atomic_load" if plain => {
                let p = self.imm(ops[0]);
                let op = self.load_volatile(PlaceRef::new(p, dest.layout));
                self.store_to(op, dest);
                return;
            }
            "atomic_store" if plain => {
                let p = self.imm(ops[0]);
                self.store_volatile(ops[1], p, ops[1].layout.align);
                return;
            }
            "atomic_fence" => {
                self.atomic_fence();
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
                let f = self.cx.atomic_helper(Helper::Load, size);
                let v = self.call(&f, vec![p], Some(Type::I64));
                result(self, v);
            }
            "atomic_store" => {
                let v = self.imm(ops[1]);
                let v = self.atomic_word(v);
                let f = self.cx.atomic_helper(Helper::Store, size);
                self.call(&f, vec![p, v], None);
            }
            "atomic_xchg" | "atomic_xadd" | "atomic_xsub" => {
                let v = self.imm(ops[1]);
                let mut v = self.atomic_word(v);
                if name == "atomic_xsub" {
                    v = self.bx().unary(ryvex_ir::UnOp::Neg, v);
                }
                let h = if name == "atomic_xchg" { Helper::Xchg } else { Helper::Xadd };
                let f = self.cx.atomic_helper(h, size);
                let old = self.call(&f, vec![p, v], Some(Type::I64));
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
        let f = self.cx.atomic_helper(Helper::Fence, 0);
        self.call(&f, vec![], None);
    }

    fn cmpxchg(&mut self, size: u32, p: Value, old: Value, new: Value) -> (Value, Value) {
        let f = self.cx.atomic_helper(Helper::Cmpxchg, size);
        let prev = self.call(&f, vec![p, old, new], Some(Type::I64));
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
