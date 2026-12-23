//! The accesses of memory that the optimizer must leave as they are: the
//! volatile ones and the atomic ones, which the loads and the stores of the
//! IR do not tell from plain ones. They are written as the C front-end of
//! RYVEX writes them.
//!
//! - An access that is `volatile` is a call of a small function of the
//!   module that does it and is never inlined ([`Access`]): the optimizer
//!   neither removes a call, nor merges two. A value of several pieces (an
//!   `i128`, a vector) is one call for each. A volatile `llvm.memcpy` or
//!   `llvm.memset` whose size is a small constant is made of volatile
//!   accesses of words, a larger one is the call of the C function, made as
//!   often as it is written.
//! - An atomic operation is a call of the functions the backend adds to the
//!   object ([`ryvex_codegen::threads`]), sequentially consistent whatever
//!   order the instruction asks for (`monotonic`, `acquire`...), and a loop
//!   of compare-and-exchange for the operations they do not have. `fence` is
//!   `__ryvex_atomic_fence`, for one thread (`syncscope("singlethread")`)
//!   too.
//!
//! What has no such function is refused: an atomic operation on more bytes
//! than the target has ([`ryvex_codegen::threads::atomic_bytes`]: 8, or 4 on
//! RISC-V 32), such as those on an `i128`, and one on an address that is
//! not said to be aligned to its size.

use crate::Error;
use crate::layout::container;
use crate::llvm::{Ty, Typed};
use crate::translate::{Fx, err};
use ryvex_ir::{Function, ICond, Inline, Inst, Linkage, Term, Type, UnOp, Value};

/// One volatile access: a read or a write of a scalar, aligned to so many
/// bytes when the instruction says less than the size of the access (0
/// otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    Load(Type, u32),
    Store(Type, u32),
}

impl Access {
    /// The name of its function, which no program has.
    fn symbol(self) -> String {
        let align = |a: u32| if a == 0 { String::new() } else { format!(".align{a}") };
        match self {
            Access::Load(t, a) => format!("volatile.load.{t}{}", align(a)),
            Access::Store(t, a) => format!("volatile.store.{t}{}", align(a)),
        }
    }

    /// `load(address)` or `store(value, address)`.
    pub fn function(self) -> Function {
        let (params, ret, align) = match self {
            Access::Load(t, a) => (vec![Type::Ptr], Some(t), a),
            Access::Store(t, a) => (vec![t, Type::Ptr], None, a),
        };
        let mut f = Function::new(self.symbol(), params, ret);
        f.linkage = Linkage::Local;
        f.inline = Inline::Never;
        let mut b = ryvex_ir::Builder::new(&mut f);
        let args = b.params();
        let result = match self {
            Access::Load(t, _) => Some(b.load_aligned(t, args[0], 0, align)),
            Access::Store(..) => {
                b.store_aligned(args[0], args[1], 0, align);
                None
            }
        };
        b.ret(result);
        f
    }
}

impl Fx<'_, '_> {
    /// Reads a scalar with a volatile access, of an alignment below its
    /// size or 0.
    pub fn volatile_load(&mut self, ty: Type, p: Value, align: u32) -> Value {
        let access = Access::Load(ty, align);
        self.cx.accesses.borrow_mut().insert(access.symbol(), access);
        self.push(Inst::Call(access.symbol(), vec![p], false), Some(ty))
    }

    pub fn volatile_store(&mut self, v: Value, p: Value, align: u32) {
        let access = Access::Store(self.ty(v), align);
        self.cx.accesses.borrow_mut().insert(access.symbol(), access);
        self.push(Inst::Call(access.symbol(), vec![v, p], false), None);
    }

    /// The type of the IR and the bytes of the object of an atomic
    /// operation on a value of type `ty`, aligned to `align` bytes (0: the
    /// instruction does not say, it is aligned to its size).
    fn atomic_type(&mut self, ty: &Ty, align: u64) -> Result<(Type, u64), Error> {
        let size = self.lay().store_size(ty)?;
        let widest = ryvex_codegen::threads::atomic_bytes(self.cx.target) as u64;
        if size > widest || !size.is_power_of_two() {
            return err(format!("atomic operations on {size} bytes are not supported on this target"));
        }
        // The ABI of i686 aligns 8 bytes to 4, where they are atomic too.
        let enough = if self.cx.target.arch == ryvex_codegen::Arch::I686 && size == 8 { 4 } else { size };
        if align != 0 && align < enough {
            return err(format!(
                "an atomic operation on {size} bytes at an address aligned to {align} is not supported"
            ));
        }
        let leaves = self.leaves(ty)?;
        match leaves.as_slice() {
            [l] => Ok((l.ty, size)),
            _ => err("an atomic operation on a value of several parts is not supported"),
        }
    }

    /// The bytes of a value as the 64-bit integer the functions take, zeros
    /// above them.
    fn atomic_bits(&mut self, v: Value, size: u64) -> Value {
        let int = container(8 * size as u32);
        let v = if self.ty(v).is_float() { self.cast(ryvex_ir::CastOp::Bitcast, v, int) } else { v };
        let v = self.resize(v, int);
        self.resize(v, Type::I64)
    }

    /// The value of type `ty` whose bytes [`Fx::atomic_bits`] gives.
    fn atomic_value(&mut self, bits: Value, ty: Type, size: u64) -> Value {
        let v = self.resize(bits, container(8 * size as u32));
        if ty.is_float() { self.cast(ryvex_ir::CastOp::Bitcast, v, ty) } else { self.resize(v, ty) }
    }

    fn atomic_call(&mut self, op: &str, size: u64, args: Vec<Value>) -> Value {
        let ret = (op != "store").then_some(Type::I64);
        self.push(Inst::Call(format!("__ryvex_atomic_{op}_{size}"), args, false), ret)
    }

    pub fn atomic_load(&mut self, ty: &Ty, p: Value, align: u64) -> Result<Vec<Value>, Error> {
        let (t, size) = self.atomic_type(ty, align)?;
        let bits = self.atomic_call("load", size, vec![p]);
        Ok(vec![self.atomic_value(bits, t, size)])
    }

    pub fn atomic_store(&mut self, ty: &Ty, v: &[Value], p: Value, align: u64) -> Result<(), Error> {
        let (_, size) = self.atomic_type(ty, align)?;
        let bits = self.atomic_bits(v[0], size);
        self.atomic_call("store", size, vec![p, bits]);
        Ok(())
    }

    /// `atomicrmw`: the value the object had.
    pub fn atomic_update(&mut self, op: &str, ptr: &Typed, value: &Typed, align: u64) -> Result<Vec<Value>, Error> {
        let p = self.scalar_op(ptr)?;
        let x = self.typed(value)?;
        let (t, size) = self.atomic_type(&value.ty, align)?;
        let int = container(8 * size as u32);
        let at_once = match op {
            "xchg" => Some(("swap", self.atomic_bits(x[0], size))),
            "add" => Some(("add", self.atomic_bits(x[0], size))),
            "sub" => {
                let v = self.resize(x[0], int);
                let v = self.push(Inst::Unary(UnOp::Neg, v), Some(int));
                Some(("add", self.atomic_bits(v, size)))
            }
            _ => None,
        };
        if let Some((op, by)) = at_once {
            let old = self.atomic_call(op, size, vec![p, by]);
            return Ok(vec![self.atomic_value(old, t, size)]);
        }
        // The value read, what the operation gives of it, written if the
        // object still holds the value read, again otherwise with the one
        // it holds.
        let first = self.atomic_call("load", size, vec![p]);
        let seen = self.slot(8, 8)?;
        self.store(first, seen, 0);
        let (again, done) = (self.f.add_block(), self.f.add_block());
        self.f.blocks[self.cur.index()].term = Term::Jump(again);
        self.cur = again;
        let was = self.load(Type::I64, seen, 0);
        let old = vec![self.atomic_value(was, t, size)];
        let new = match op {
            "and" | "or" | "xor" | "fadd" | "fsub" => self.binop(op, &value.ty, old.clone(), x)?,
            "nand" => {
                let a = self.binop("and", &value.ty, old.clone(), x)?;
                vec![self.push(Inst::Unary(UnOp::Not, a[0]), Some(t))]
            }
            "max" | "min" | "umax" | "umin" => {
                let cond = match op {
                    "max" => "sgt",
                    "min" => "slt",
                    "umax" => "ugt",
                    _ => "ult",
                };
                let c = self.icmp_op(cond, &value.ty, old.clone(), x.clone())?;
                vec![self.select(c[0], old[0], x[0])]
            }
            o => return err(format!("atomicrmw {o} is not supported")),
        };
        let bits = self.atomic_bits(new[0], size);
        let now = self.atomic_call("cas", size, vec![p, was, bits]);
        self.store(now, seen, 0);
        let wrote = self.icmp(ICond::Eq, now, was);
        self.f.blocks[self.cur.index()].term = Term::Br(wrote, done, again);
        self.cur = done;
        Ok(old)
    }

    /// `cmpxchg`: the value the object had, and whether the new one was
    /// written.
    pub fn atomic_exchange(&mut self, ptr: &Typed, cmp: &Typed, new: &Typed, align: u64) -> Result<Vec<Value>, Error> {
        let p = self.scalar_op(ptr)?;
        let c = self.typed(cmp)?;
        let n = self.typed(new)?;
        let (t, size) = self.atomic_type(&cmp.ty, align)?;
        let (c, n) = (self.atomic_bits(c[0], size), self.atomic_bits(n[0], size));
        let seen = self.atomic_call("cas", size, vec![p, c, n]);
        let wrote = self.icmp(ICond::Eq, seen, c);
        Ok(vec![self.atomic_value(seen, t, size), wrote])
    }

    pub fn atomic_fence(&mut self) -> Result<(), Error> {
        if ryvex_codegen::threads::atomic_bytes(self.cx.target) == 0 {
            return err("`fence` is not supported on this target");
        }
        self.push(Inst::Call("__ryvex_atomic_fence".into(), vec![], false), None);
        Ok(())
    }
}
