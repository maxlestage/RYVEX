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
//!   object ([`ryvex_codegen::threads`]) or makes in place
//!   ([`ryvex_codegen::atomics`]), sequentially consistent whatever order
//!   the instruction asks for (`monotonic`, `acquire`...) but for the stores
//!   and the fences of a weaker one, and a loop of compare-and-exchange for
//!   the operations they do not have. `fence` is `__ryvex_atomic_fence` or
//!   `__ryvex_atomic_order`; for one thread (`syncscope("singlethread")`) it
//!   is an empty statement of assembly, which no access crosses.
//!
//! - An `i128` has [`ryvex_codegen::threads::CAS_16`] on AArch64, and on
//!   x86-64 in a function for processors with `cmpxchg16b` (`-mcx16`): a
//!   read writes back what it finds, as LLVM has it there.
//! - The rest goes through the library of the compiler, `libatomic`, as LLVM
//!   does: `__atomic_load`, `__atomic_store`, `__atomic_exchange` and
//!   `__atomic_compare_exchange`, which take any size and any alignment and
//!   agree with the other functions of that library. The program is linked
//!   with `-latomic`. That is the case of more bytes than the target has
//!   ([`ryvex_codegen::threads::atomic_bytes`]: 8, or 4 on RISC-V 32), and of
//!   an address that is not said to be aligned to the size. It is refused
//!   for the systems without that library: Windows, macOS, WebAssembly.

use crate::Error;
use crate::layout::container;
use crate::llvm::{Arg, Const, Operand, ParamAttrs, Ty, Typed};
use crate::translate::{Fx, err};
use ryvex_codegen::{Arch, threads};
use ryvex_ir::{BinOp, Function, ICond, Inline, Inst, Linkage, Term, Type, UnOp, Value};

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

/// How an atomic operation is done.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// By the functions of the backend, on a value of this type of the IR
    /// and so many bytes.
    Word(Type, u64),
    /// By [`threads::CAS_16`].
    Pair,
    /// By `libatomic`, on so many bytes.
    Library(u64),
}

impl Fx<'_, '_> {
    /// Reads a scalar with a volatile access, of an alignment below its
    /// size or 0.
    pub fn volatile_load(&mut self, ty: Type, p: Value, align: u32) -> Value {
        self.access(Access::Load(ty, align), vec![p], Some(ty)).expect("a load has a value")
    }

    pub fn volatile_store(&mut self, v: Value, p: Value, align: u32) {
        self.access(Access::Store(self.ty(v), align), vec![v, p], None);
    }

    /// The call of the function of an access.
    pub fn access(&mut self, access: Access, args: Vec<Value>, ret: Option<Type>) -> Option<Value> {
        self.cx.accesses.borrow_mut().insert(access.symbol(), access);
        let v = self.push(Inst::Call(access.symbol(), args, false), ret);
        ret.map(|_| v)
    }

    /// Whether the program has one thread, whose atomic operations are plain
    /// ones: WebAssembly without `atomics` (see `crate::wasm`).
    fn alone(&self) -> bool {
        self.cx.arch == Arch::Wasm32
    }

    /// How an atomic operation on a value of type `ty`, aligned to `align`
    /// bytes (0: the instruction does not say, it is aligned to its size),
    /// is done.
    fn atomic_way(&mut self, ty: &Ty, align: u64) -> Result<Way, Error> {
        let size = self.lay().store_size(ty)?;
        let target = self.cx.target;
        let widest = threads::atomic_bytes(target) as u64;
        // The ABI of i686 aligns 8 bytes to 4, where they are atomic too.
        let enough = if target.arch == Arch::I686 && size == 8 { 4 } else { size };
        let aligned = align == 0 || align >= enough;
        if !size.is_power_of_two() {
            return err(format!("atomic operations on {size} bytes are not supported"));
        }
        if size <= widest && aligned {
            return match self.leaves(ty)?.as_slice() {
                [l] => Ok(Way::Word(l.ty, size)),
                _ => err("an atomic operation on a value of several parts is not supported"),
            };
        }
        let pair = match target.arch {
            Arch::Aarch64 => true,
            Arch::X86_64 => self.cx16,
            _ => false,
        };
        if pair && aligned && *self.lay().resolve(ty)? == Ty::Int(128) {
            return Ok(Way::Pair);
        }
        if !target.os.elf() || target.arch == Arch::Wasm32 {
            return err(if aligned {
                format!("atomic operations on {size} bytes are not supported on this target")
            } else {
                format!("an atomic operation on {size} bytes at an address aligned to {align} is not supported")
            });
        }
        Ok(Way::Library(size))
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
        let ret = (!matches!(op, "store" | "put")).then_some(Type::I64);
        self.push(Inst::Call(format!("__ryvex_atomic_{op}_{size}"), args, false), ret)
    }

    pub fn atomic_load(&mut self, ty: &Ty, p: Value, align: u64) -> Result<Vec<Value>, Error> {
        if self.alone() {
            return self.load_value(ty, p);
        }
        match self.atomic_way(ty, align)? {
            Way::Word(t, size) => {
                let bits = self.atomic_call("load", size, vec![p]);
                Ok(vec![self.atomic_value(bits, t, size)])
            }
            Way::Pair => {
                let zero = self.iconst(Type::I64, 0);
                Ok(self.pair_cas(p, &[zero, zero], &[zero, zero]))
            }
            Way::Library(size) => {
                let to = self.slot(size.max(16), 16)?;
                self.atomic_library("load", size, &[p, to])?;
                self.load_value(ty, to)
            }
        }
    }

    pub fn atomic_store(&mut self, ty: &Ty, v: &[Value], p: Value, align: u64, weak: bool) -> Result<(), Error> {
        if self.alone() {
            return self.store_value(ty, v.to_vec(), p);
        }
        match self.atomic_way(ty, align)? {
            Way::Word(_, size) => {
                let bits = self.atomic_bits(v[0], size);
                let put = weak && ryvex_codegen::atomics::in_place(self.cx.arch);
                self.atomic_call(if put { "put" } else { "store" }, size, vec![p, bits]);
            }
            way @ Way::Pair => {
                self.atomic_loop(way, ty, p, |_, _| Ok(v.to_vec()))?;
            }
            Way::Library(size) => {
                let from = self.spill(ty, v)?;
                self.atomic_library("store", size, &[p, from])?;
            }
        }
        Ok(())
    }

    /// `atomicrmw`: the value the object had.
    pub fn atomic_update(&mut self, op: &str, ptr: &Typed, value: &Typed, align: u64) -> Result<Vec<Value>, Error> {
        let p = self.scalar_op(ptr)?;
        let x = self.typed(value)?;
        if self.alone() {
            let old = self.load_value(&value.ty, p)?;
            let new = self.updated(op, &value.ty, &old, &x)?;
            self.store_value(&value.ty, new, p)?;
            return Ok(old);
        }
        let way = self.atomic_way(&value.ty, align)?;
        if let Way::Word(t, size) = way {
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
        }
        self.atomic_loop(way, &value.ty, p, |fx, old| fx.updated(op, &value.ty, old, &x))
    }

    /// What an `atomicrmw` writes for the value it finds.
    fn updated(&mut self, op: &str, ty: &Ty, old: &[Value], x: &[Value]) -> Result<Vec<Value>, Error> {
        let choose = |fx: &mut Self, c: Value, a: &[Value], b: &[Value]| -> Vec<Value> {
            a.iter().zip(b).map(|(&a, &b)| fx.select(c, a, b)).collect()
        };
        let number = |fx: &mut Self, n: i128| fx.constant(ty, &Const::Int(n));
        let (was, by) = (old.to_vec(), x.to_vec());
        Ok(match op {
            "xchg" => by,
            "add" | "sub" | "and" | "or" | "xor" | "fadd" | "fsub" => self.binop(op, ty, was, by)?,
            "nand" => {
                let both = self.binop("and", ty, was, by)?;
                let ones = number(self, -1)?;
                self.binop("xor", ty, both, ones)?
            }
            "max" | "min" | "umax" | "umin" => {
                let cond = match op {
                    "max" => "sgt",
                    "min" => "slt",
                    "umax" => "ugt",
                    _ => "ult",
                };
                let c = self.icmp_op(cond, ty, was, by)?;
                choose(self, c[0], old, x)
            }
            // As `llvm.maxnum` and `llvm.maximum`, and the two others.
            "fmax" | "fmin" => vec![self.minmax(op == "fmax", old[0], x[0])],
            "fmaximum" | "fminimum" => vec![self.minimum(op == "fmaximum", old[0], x[0])],
            // One more, or 0 from the bound on.
            "uinc_wrap" => {
                let one = number(self, 1)?;
                let more = self.binop("add", ty, was.clone(), one)?;
                let zero = number(self, 0)?;
                let c = self.icmp_op("uge", ty, was, by)?;
                choose(self, c[0], &zero, &more)
            }
            // One less, or the bound from 0 and from above the bound.
            "udec_wrap" => {
                let one = number(self, 1)?;
                let less = self.binop("sub", ty, was.clone(), one)?;
                let zero = number(self, 0)?;
                let above = self.icmp_op("ugt", ty, was.clone(), by)?;
                let none = self.icmp_op("eq", ty, was, zero)?;
                let c = self.bin(BinOp::Or, above[0], none[0]);
                choose(self, c, x, &less)
            }
            // The difference if it is not negative: the value itself
            // otherwise, or 0.
            "usub_cond" | "usub_sat" => {
                let difference = self.binop("sub", ty, was.clone(), by.clone())?;
                let other = if op == "usub_cond" { was.clone() } else { number(self, 0)? };
                let c = self.icmp_op("uge", ty, was, by)?;
                choose(self, c[0], &difference, &other)
            }
            o => return err(format!("atomicrmw {o} is not supported")),
        })
    }

    /// Reads the object, computes what it becomes, writes it if the object
    /// still holds the value read, and does it again otherwise with the
    /// value it holds: the value it had.
    fn atomic_loop(
        &mut self,
        way: Way,
        ty: &Ty,
        p: Value,
        new: impl Fn(&mut Self, &[Value]) -> Result<Vec<Value>, Error>,
    ) -> Result<Vec<Value>, Error> {
        let seen = match way {
            Way::Library(size) => self.slot(size.max(16), 16)?,
            _ => self.slot(16, 16)?,
        };
        match way {
            Way::Word(_, size) => {
                let first = self.atomic_call("load", size, vec![p]);
                self.store(first, seen, 0);
            }
            // Two plain reads: a value never there is refused by the first
            // turn of the loop, which gives the true one.
            Way::Pair => {
                let first = self.load_value(ty, p)?;
                self.store_value(ty, first, seen)?;
            }
            Way::Library(size) => self.atomic_library("load", size, &[p, seen])?,
        }
        let (again, done) = (self.f.add_block(), self.f.add_block());
        self.f.blocks[self.cur.index()].term = Term::Jump(again);
        self.cur = again;
        let (old, wrote) = match way {
            Way::Word(t, size) => {
                let was = self.load(Type::I64, seen, 0);
                let old = vec![self.atomic_value(was, t, size)];
                let new = new(self, &old)?;
                let bits = self.atomic_bits(new[0], size);
                let now = self.atomic_call("cas", size, vec![p, was, bits]);
                self.store(now, seen, 0);
                (old, self.icmp(ICond::Eq, now, was))
            }
            Way::Pair => {
                let old = self.load_value(ty, seen)?;
                let new = new(self, &old)?;
                let now = self.pair_cas(p, &old, &new);
                self.store_value(ty, now.clone(), seen)?;
                let same = self.i128_cmp("eq", &now, &old)?;
                (old, same)
            }
            Way::Library(size) => {
                let old = self.load_value(ty, seen)?;
                let new = new(self, &old)?;
                let to = self.spill(ty, &new)?;
                (old, self.library_cas(size, p, seen, to)?)
            }
        };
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
        if self.alone() {
            let mut old = self.load_value(&cmp.ty, p)?;
            let same = self.icmp_op("eq", &cmp.ty, old.clone(), c)?[0];
            let new = old.iter().zip(&n).map(|(&o, &n)| self.select(same, n, o)).collect();
            self.store_value(&cmp.ty, new, p)?;
            old.push(same);
            return Ok(old);
        }
        Ok(match self.atomic_way(&cmp.ty, align)? {
            Way::Word(t, size) => {
                let (c, n) = (self.atomic_bits(c[0], size), self.atomic_bits(n[0], size));
                let seen = self.atomic_call("cas", size, vec![p, c, n]);
                let wrote = self.icmp(ICond::Eq, seen, c);
                vec![self.atomic_value(seen, t, size), wrote]
            }
            Way::Pair => {
                let mut seen = self.pair_cas(p, &c, &n);
                let wrote = self.i128_cmp("eq", &seen, &c)?;
                seen.push(wrote);
                seen
            }
            Way::Library(size) => {
                // What it expects becomes what it found.
                let seen = self.slot(size.max(16), 16)?;
                self.store_value(&cmp.ty, c, seen)?;
                let to = self.spill(&cmp.ty, &n)?;
                let wrote = self.library_cas(size, p, seen, to)?;
                let mut out = self.load_value(&cmp.ty, seen)?;
                out.push(wrote);
                out
            }
        })
    }

    /// The compare-and-exchange of an `i128`: the value it had.
    fn pair_cas(&mut self, p: Value, was: &[Value], new: &[Value]) -> Vec<Value> {
        let args = vec![p, was[0], was[1], new[0], new[1]];
        let low = self.push(Inst::Call(threads::CAS_16.into(), args, false), Some(Type::I64));
        vec![low, self.push(Inst::Result(low, 1), Some(Type::I64))]
    }

    /// `__atomic_compare_exchange` of the library: whether it wrote.
    fn library_cas(&mut self, size: u64, p: Value, seen: Value, to: Value) -> Result<Value, Error> {
        let wrote = self.library_call("compare_exchange", size, &[p, seen, to], 2, &Ty::Int(1))?;
        Ok(wrote[0])
    }

    fn atomic_library(&mut self, op: &str, size: u64, addresses: &[Value]) -> Result<(), Error> {
        self.library_call(op, size, addresses, 1, &Ty::Void).map(|_| ())
    }

    /// `__atomic_OP(size, addresses..., orders...)`, each order the
    /// sequentially consistent one (5), as a call of the module would.
    fn library_call(
        &mut self,
        op: &str,
        size: u64,
        addresses: &[Value],
        orders: usize,
        ret: &Ty,
    ) -> Result<Vec<Value>, Error> {
        let long = Ty::Int(8 * self.lay().ptr_bytes as u32);
        let plain = |ty: Ty, value: Operand| Arg { ty, attrs: ParamAttrs::default(), value };
        let mut args = vec![plain(long, Operand::Const(Const::Int(size.into())))];
        for (i, &a) in addresses.iter().enumerate() {
            // A name no value of LLVM has.
            let name = format!("\u{1}atomic.{i}");
            self.vals.insert(name.clone(), vec![a]);
            args.push(plain(Ty::Ptr, Operand::Local(name)));
        }
        args.extend((0..orders).map(|_| plain(Ty::Int(32), Operand::Const(Const::Int(5)))));
        let sig = (args.iter().map(|a| a.ty.clone()).collect(), false);
        let zeroext = ParamAttrs { zeroext: true, ..Default::default() };
        let attrs = if *ret == Ty::Void { ParamAttrs::default() } else { zeroext };
        let unwind = self.unwind.take();
        let callee = Operand::Const(Const::Global(format!("__atomic_{op}")));
        let out = self.call(ret, &attrs, &Some(sig), &callee, &args);
        self.unwind = unwind;
        out
    }

    /// `weak`: not of the order of the whole program; `alone`: for this thread
    /// alone, whose accesses stay in the order they are written in.
    pub fn atomic_fence(&mut self, weak: bool, alone: bool) -> Result<(), Error> {
        if threads::atomic_bytes(self.cx.target) == 0 {
            return err("`fence` is not supported on this target");
        }
        let fence = match weak && ryvex_codegen::atomics::in_place(self.cx.arch) {
            _ if alone => Inst::Asm(Box::new(ryvex_ir::Asm::barrier())),
            true => Inst::Call("__ryvex_atomic_order".into(), vec![], false),
            false => Inst::Call("__ryvex_atomic_fence".into(), vec![], false),
        };
        self.push(fence, None);
        Ok(())
    }
}
