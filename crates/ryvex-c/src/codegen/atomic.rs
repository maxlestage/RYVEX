//! The atomic operations on `_Complex` numbers, and those of a `_Complex`
//! operand on a real number: of the bytes of the object, 2 to 32 of them,
//! in memory on both sides, since no value of the IR has them.
//!
//! Three ways ([`Way`]), the ones clang has: the functions of
//! [`ryvex_codegen::threads`] on the sizes the target has (`_Complex float`
//! nearly everywhere); [`threads::CAS_16`], of which every operation on 16
//! bytes is made, on AArch64 and on x86-64 but for ELF, whose clang does not
//! count on `cmpxchg16b`; the generic functions of libatomic for the rest
//! (`__atomic_load` and the like, a program that has them is linked with
//! `-latomic`), which take a lock where the processor has no instruction. An
//! object is always reached in one way, the one its other users have: the
//! functions of libatomic for 16 bytes and the instruction agree.
//!
//! An arithmetic operator reads the object, computes and writes with a
//! compare-and-exchange until no other thread wrote between them.

use super::complex::plain;
use super::*;
use ryvex_codegen::threads;

/// How the operations on an object are done.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// By the functions of the size of the object, on an integer.
    Word,
    /// By a compare-and-exchange of two integers.
    Pair,
    /// By libatomic.
    Library,
}

/// The object of an operation: its address, its size and its way.
#[derive(Clone, Copy)]
struct Place {
    p: Value,
    size: u64,
    way: Way,
}

impl FnGen<'_> {
    /// [`FnGen::atomic`] on a `_Complex` object, or with a `_Complex`
    /// operand; the value of a `_Complex` type is in a slot of its own.
    pub(super) fn atomic_complex(
        &mut self,
        op: &AtomicOp,
        object: &Expr,
        args: &[Expr],
        ty: &Type,
        loc: Loc,
    ) -> Result<RV> {
        let of = object.ty.value();
        match op {
            AtomicOp::Load => {
                let at = self.complex_place(object, loc)?;
                let tmp = self.atomic_slot(at.size);
                self.read_atomic(at, tmp, loc)?;
                Ok(RV::Mem(tmp))
            }
            AtomicOp::Store | AtomicOp::Swap => {
                let new = self.complex_bytes(&args[0], of)?;
                let at = self.complex_place(object, loc)?;
                let old = self.exchange(at, new, *op == AtomicOp::Swap, loc)?;
                Ok(match old {
                    Some(old) => RV::Mem(old),
                    None if ty.is_void() => RV::None,
                    None => RV::Mem(new),
                })
            }
            AtomicOp::CompareExchange => self.compare_exchange_complex(object, args, loc),
            AtomicOp::Update { op: UpdateOp::Arith(op), comp, old, .. } => {
                let by = self.operand(&args[0])?;
                let at = self.complex_place(object, loc)?;
                let (seen, new) = (self.atomic_slot(at.size), self.atomic_slot(at.size));
                self.read_atomic(at, seen, loc)?;
                let (again, done) = (self.new_block(), self.new_block());
                self.enter(again);
                let part = comp.complex_part().expect("a _Complex type");
                let x = match of.complex_part() {
                    Some(own) => {
                        let parts = self.load_parts(plain(seen), own);
                        let [re, im] = self.convert_parts(parts, own, part, loc)?;
                        (re, Some(im))
                    }
                    None => {
                        let old = RV::Val(self.load_lv(plain(seen), of));
                        (self.convert(old, of, part, loc)?, None)
                    }
                };
                let sum = self.complex_arith(*op, x, by, comp, loc)?;
                match of.complex_part() {
                    Some(own) => {
                        let parts = self.convert_parts(sum, part, own, loc)?;
                        self.write_parts(parts, new, own)?;
                    }
                    None => {
                        let real = self.real_of(sum, part, of, loc)?;
                        let real = self.rv_scalar(real, loc)?;
                        self.store_lv(plain(new), real, of);
                    }
                }
                let wrote = self.compare_swap(at, seen, new, loc)?;
                self.term(Term::Br(wrote, done, again));
                self.switch_to(done);
                let value = if *old { seen } else { new };
                Ok(if of.is_complex() { RV::Mem(value) } else { RV::Val(self.load_lv(plain(value), of)) })
            }
            _ => err(loc, "internal error: an atomic operation on a _Complex number"),
        }
    }

    /// The object of an operation and its way, or an error where there is
    /// none.
    fn complex_place(&mut self, object: &Expr, loc: Loc) -> Result<Place> {
        let (size, align) = (self.size(&object.ty), self.lv_align(object));
        let aligned = align >= size;
        let way = if aligned && size <= u64::from(self.unit.atomic_bytes) {
            Way::Word
        } else if aligned && size == 16 && self.unit.atomic_pair {
            Way::Pair
        } else if self.unit.os.elf() {
            Way::Library
        } else if aligned {
            return err(loc, format!("atomic operations on {size} bytes are not supported on this target"));
        } else {
            let what = format!("an atomic operation on {size} bytes at an address aligned to {align} is not supported");
            return err(loc, what);
        };
        let lv = self.lvalue(object)?;
        Ok(Place { p: self.lv_addr(lv), size, way })
    }

    /// Room for the bytes of an object, aligned for every way.
    fn atomic_slot(&mut self, size: u64) -> Value {
        self.slot(size.next_multiple_of(8), 16)
    }

    /// The bytes of a value of the `_Complex` type `of`, in a slot of their
    /// own.
    fn complex_bytes(&mut self, e: &Expr, of: &Type) -> Result<Value> {
        let part = of.complex_part().expect("a _Complex type");
        let parts = self.parts(e)?;
        let at = self.atomic_slot(self.size(of));
        self.write_parts(parts, at, part)?;
        Ok(at)
    }

    /// Stores two parts at `at`, zeros in the padding of the 80-bit `long
    /// double`: a compare-and-exchange compares every byte.
    fn write_parts(&mut self, parts: [RV; 2], at: Value, part: &Type) -> Result<()> {
        let padded = self.padded(part);
        let parts = parts.map(|v| match v {
            RV::Wide(p) if padded => {
                let low = self.iconst(T::I64, 0xffff);
                RV::Wide(Pair::new(p.lo, self.bin(IrBin::And, p.hi, low)))
            }
            v => v,
        });
        self.store_parts(parts, plain(at), part)
    }

    /// Whether the type of the parts has bytes that say nothing of its
    /// value.
    fn padded(&self, part: &Type) -> bool {
        self.types.x87 && self.types.is_quad(part)
    }

    /// `atomic_compare_exchange`: whether it wrote.
    fn compare_exchange_complex(&mut self, object: &Expr, args: &[Expr], loc: Loc) -> Result<RV> {
        let of = object.ty.value();
        let part = of.complex_part().expect("a _Complex type");
        let new = self.complex_bytes(&args[1], of)?;
        let expected = self.lvalue(&args[0])?;
        let at = self.complex_place(object, loc)?;
        let (seen, align) = (self.atomic_slot(at.size), self.types.align(of));
        self.copy_lv(plain(seen), expected, at.size, align);
        let first = self.load_parts(plain(seen), part);
        let (again, failed, end) = (self.new_block(), self.new_block(), self.new_block());
        self.enter(again);
        let wrote = self.compare_swap(at, seen, new, loc)?;
        if self.padded(part) {
            // The object may hold the value expected with other bytes in the
            // padding: once more, with those it has.
            let other = self.new_block();
            self.term(Term::Br(wrote, end, other));
            self.switch_to(other);
            let now = self.load_parts(plain(seen), part);
            let mut same = self.iconst(T::I8, 1);
            for (a, b) in first.into_iter().zip(now) {
                let (RV::Wide(a), RV::Wide(b)) = (a, b) else {
                    return err(loc, "internal error: expected parts of two words");
                };
                let low = self.iconst(T::I64, 0xffff);
                let (ah, bh) = (self.bin(IrBin::And, a.hi, low), self.bin(IrBin::And, b.hi, low));
                for (a, b) in [(a.lo, b.lo), (ah, bh)] {
                    let equal = self.icmp(ICond::Eq, a, b);
                    same = self.bin(IrBin::And, same, equal);
                }
            }
            self.term(Term::Br(same, again, failed));
        } else {
            self.term(Term::Br(wrote, end, failed));
        }
        self.switch_to(failed);
        self.copy_lv(expected, plain(seen), at.size, align);
        self.jump(end);
        self.switch_to(end);
        Ok(RV::Val(wrote))
    }

    /// Reads the object into the slot `to`.
    fn read_atomic(&mut self, at: Place, to: Value, loc: Loc) -> Result<()> {
        match at.way {
            Way::Word => {
                let bits = self.atomic_call("load", at.size, vec![at.p]);
                self.store_bits(bits, to, at.size);
            }
            // Zeros written if the object holds zeros.
            Way::Pair => {
                let zero = self.iconst(T::I64, 0);
                self.pair_cas(at.p, [zero; 2], [zero; 2], to);
            }
            Way::Library => {
                self.library_atomic("load", at.size, &[at.p, to], 1, loc)?;
            }
        }
        Ok(())
    }

    /// Writes the bytes of the slot `new` in the object; with `old`, the
    /// slot of the bytes it had.
    fn exchange(&mut self, at: Place, new: Value, old: bool, loc: Loc) -> Result<Option<Value>> {
        let seen = if old || at.way == Way::Pair { Some(self.atomic_slot(at.size)) } else { None };
        match (at.way, seen) {
            (Way::Word, None) => {
                let bits = self.load_bits(new, at.size);
                self.atomic_call("store", at.size, vec![at.p, bits]);
            }
            (Way::Word, Some(seen)) => {
                let bits = self.load_bits(new, at.size);
                let was = self.atomic_call("swap", at.size, vec![at.p, bits]);
                self.store_bits(was, seen, at.size);
            }
            (Way::Library, None) => {
                self.library_atomic("store", at.size, &[at.p, new], 1, loc)?;
            }
            (Way::Library, Some(seen)) => {
                self.library_atomic("exchange", at.size, &[at.p, new, seen], 1, loc)?;
            }
            (Way::Pair, seen) => {
                let seen = seen.expect("a slot");
                self.read_atomic(at, seen, loc)?;
                let (again, done) = (self.new_block(), self.new_block());
                self.enter(again);
                let wrote = self.compare_swap(at, seen, new, loc)?;
                self.term(Term::Br(wrote, done, again));
                self.switch_to(done);
            }
        }
        Ok(seen.filter(|_| old))
    }

    /// Writes the bytes of `new` if the object holds those of `seen`, which
    /// gets the bytes the object holds if it does not; whether it wrote.
    fn compare_swap(&mut self, at: Place, seen: Value, new: Value, loc: Loc) -> Result<Value> {
        match at.way {
            Way::Word => {
                let (was, bits) = (self.load_bits(seen, at.size), self.load_bits(new, at.size));
                let now = self.atomic_call("cas", at.size, vec![at.p, was, bits]);
                self.store_bits(now, seen, at.size);
                Ok(self.icmp(ICond::Eq, now, was))
            }
            Way::Pair => {
                let [was, bits] = [seen, new].map(|m| [0, 8].map(|off| self.load(T::I64, m, off)));
                let now = self.pair_cas(at.p, was, bits, seen);
                let low = self.icmp(ICond::Eq, now[0], was[0]);
                let high = self.icmp(ICond::Eq, now[1], was[1]);
                Ok(self.bin(IrBin::And, low, high))
            }
            Way::Library => {
                let wrote = self.library_atomic("compare_exchange", at.size, &[at.p, seen, new], 2, loc)?;
                let wrote = self.rv_scalar(wrote, loc)?;
                let t = self.ty(wrote);
                let zero = self.iconst(t, 0);
                Ok(self.icmp(ICond::Ne, wrote, zero))
            }
        }
    }

    /// [`threads::CAS_16`]: the two integers the object held, which go to
    /// the slot `to` too.
    fn pair_cas(&mut self, p: Value, was: [Value; 2], new: [Value; 2], to: Value) -> [Value; 2] {
        let args = vec![p, was[0], was[1], new[0], new[1]];
        let low = self.push(Inst::Call(threads::CAS_16.into(), args, false), Some(T::I64));
        let high = self.push(Inst::Result(low, 1), Some(T::I64));
        self.store(low, to, 0);
        self.store(high, to, 8);
        [low, high]
    }

    /// The generic function `op` of libatomic: the size, the addresses and
    /// the memory orders, all sequentially consistent.
    fn library_atomic(&mut self, op: &str, size: u64, addresses: &[Value], orders: usize, loc: Loc) -> Result<RV> {
        let int = |g: &mut Self, t: &Type, n: u64| (RV::Val(g.iconst(vt(t), n as i64)), t.clone(), false);
        let size_type = if self.types.ilp32 { &crate::types::UINT } else { &crate::types::ULONG };
        let mut vals = vec![int(self, size_type, size)];
        vals.extend(addresses.iter().map(|&p| (RV::Val(p), Type::ptr(Type::Void), false)));
        vals.extend((0..orders).map(|_| int(self, &crate::types::INT, 5)));
        let ret = if orders == 2 { crate::types::BOOL } else { Type::Void };
        let params = vals.iter().map(|v| v.1.clone()).collect();
        let fty = FuncType { ret: ret.clone(), params, variadic: false, prototyped: true, conv: ryvex_ir::Conv::C };
        self.call_values(Ok(format!("__atomic_{op}").into()), Rc::new(fty), vals, &ret, &[], loc)
    }

    /// The `size` bytes at `at`, 8 at most, as the functions take them.
    fn load_bits(&mut self, at: Value, size: u64) -> Value {
        let v = self.load(Self::atomic_int(size), at, 0);
        self.resize(v, T::I64, false)
    }

    fn store_bits(&mut self, bits: Value, at: Value, size: u64) {
        let v = self.resize(bits, Self::atomic_int(size), false);
        self.store(v, at, 0);
    }
}
