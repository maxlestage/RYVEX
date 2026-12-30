//! Atomic types and operations: `_Atomic` as a specifier and as a qualifier,
//! `++` and `--` on such objects, and the builtins of GCC and clang,
//! `__atomic_...` (on any object), `__c11_atomic_...` (on `_Atomic` ones, what
//! `<stdatomic.h>` calls) and `__sync_...`.
//!
//! The memory orders are evaluated and not followed: every operation is
//! sequentially consistent, which every other order allows. An operation the
//! target does not have, or that would not be atomic (an object of another
//! size than 1, 2, 4 or 8 bytes, or aligned to less than its size), is an
//! error, never a plain access; those on `_Complex` numbers, of any size,
//! are calls of libatomic then, where there is one (the module `atomic` of
//! [`crate::codegen`]).

use super::expr::{bx, mk};
use super::*;

/// The operation of `fetch_OP` and `OP_fetch`.
fn update_op(name: &str) -> Option<UpdateOp> {
    Some(match name {
        "add" => UpdateOp::Arith(BinOp::Add),
        "sub" => UpdateOp::Arith(BinOp::Sub),
        "and" => UpdateOp::Arith(BinOp::And),
        "or" => UpdateOp::Arith(BinOp::Or),
        "xor" => UpdateOp::Arith(BinOp::Xor),
        "nand" => UpdateOp::Nand,
        "min" => UpdateOp::Min,
        "max" => UpdateOp::Max,
        _ => return None,
    })
}

impl Parser {
    // --- Types ---

    /// The type `T` of `_Atomic(T)`, after the parenthesis, made atomic, and
    /// the alignment its name gives it.
    pub(super) fn atomic_specifier(&mut self, loc: Loc) -> Result<(Type, NamedAlign)> {
        let (base, storage, attrs) = self.declspec()?;
        if storage != Storage::None {
            return err(loc, "a storage class in a type name");
        }
        let d = self.declarator(base, attrs.quals)?;
        if let Some((n, loc)) = d.name {
            return err(loc, format!("unexpected name '{n}' in a type name"));
        }
        if d.quals.constant || d.quals.volatile || d.quals.restrict {
            return err(loc, "_Atomic cannot be applied to a qualified type");
        }
        if d.ty.is_atomic() {
            return err(loc, format!("_Atomic cannot be applied to atomic type '{}'", self.types.name(&d.ty)));
        }
        Ok((self.atomic_type(d.ty, loc)?, d.quals.align))
    }

    /// The type `ty` qualified `_Atomic` ([`Type::Atomic`]): an integer, a
    /// floating type or a pointer of 8 bytes at most, or a `_Complex` number.
    pub(super) fn atomic_type(&self, ty: Type, loc: Loc) -> Result<Type> {
        let name = self.types.name(&ty);
        let refused = |what: &str| err(loc, format!("_Atomic cannot be applied to {what} '{name}'"));
        match &ty {
            Type::Atomic(_) => Ok(ty),
            Type::Array(..) | Type::Vla(..) => refused("array type"),
            Type::Func(_) => refused("function type"),
            t if !self.types.is_complete(t) => refused("incomplete type"),
            Type::Int(IntKind::BitInt(_), _, _) => refused("integer type"),
            t if t.is_complex() => Ok(Type::Atomic(Rc::new(ty))),
            Type::Record(_) | Type::Vector(..) => {
                err(loc, format!("an _Atomic structure, union or vector is not supported ('{name}')"))
            }
            t if self.types.size(t) > 8 => {
                err(loc, format!("an _Atomic object of {} bytes is not supported ('{name}')", self.types.size(t)))
            }
            _ => Ok(Type::Atomic(Rc::new(ty))),
        }
    }

    // --- Operations ---

    /// `++` and `--` on an `_Atomic` object: one atomic operation, whose
    /// value is that from before it for the postfix ones.
    pub(super) fn atomic_inc_dec(&self, e: Expr, prefix: bool, inc: bool, loc: Loc) -> Result<Expr> {
        let ty = e.ty.value().clone();
        let op = if inc { BinOp::Add } else { BinOp::Sub };
        let (one, comp, scale) = if ty.is_pointer() {
            if ty.pointee().is_some_and(Type::is_vla) {
                return err(loc, "'++' and '--' on an _Atomic pointer to arrays of variable length are not supported");
            }
            let index = self.ptrdiff_type();
            (Expr::int(1, index.clone(), loc), index, self.elem_size(&ty))
        } else if let Some(part) = ty.complex_part() {
            // One more or one less of the real part.
            let one = if part.is_float() { ExprKind::Float(1.0) } else { ExprKind::Int(1) };
            (mk(one, part.clone(), loc), ty, 0)
        } else if ty.is_float() {
            (mk(ExprKind::Float(1.0), ty.clone(), loc), ty, 0)
        } else {
            let p = promote(&ty);
            (Expr::int(1, p.clone(), loc), p, 0)
        };
        Ok(Self::updated(op, e, one, (comp, scale), !prefix, loc))
    }

    /// The arguments of a builtin, after its name.
    pub(super) fn builtin_args(&mut self) -> Result<Vec<Expr>> {
        self.expect("(")?;
        let mut args = vec![];
        if self.eat(")") {
            return Ok(args);
        }
        loop {
            args.push(self.assign_expr()?);
            if !self.eat(",") {
                break;
            }
        }
        self.expect(")")?;
        Ok(args)
    }

    /// The object the first argument of the builtin `name` points to: an
    /// `_Atomic` one for those of C11; for the others, `scalar` says it is
    /// an integer, a floating type or a pointer, else a structure or a
    /// union may be there too.
    fn atomic_object(&self, name: &str, p: Expr, c11: bool, scalar: bool) -> Result<Expr> {
        let loc = p.loc;
        let p = self.rvalue(p);
        let bad = |what: &str| {
            err(
                loc,
                format!("the first argument of {name} must be a pointer to {what}, not '{}'", self.types.name(&p.ty)),
            )
        };
        let Some(to) = p.ty.pointee().filter(|_| p.ty.is_pointer()) else { return bad("an object") };
        if c11 && !to.is_atomic() {
            return bad("an _Atomic type");
        }
        let v = to.value();
        let number = v.is_scalar() && !matches!(v, Type::Int(IntKind::BitInt(_), _, _));
        if v.is_complex() && (c11 || !scalar) {
            return self.deref(p, loc);
        }
        if !number && (scalar || !v.is_record() || !self.types.is_complete(v)) {
            return bad(if scalar { "an integer, a float or a pointer" } else { "a complete type" });
        }
        let size = self.types.size(v);
        if !matches!(size, 1 | 2 | 4 | 8) {
            return err(loc, format!("{name} on an object of {size} bytes is not supported (1, 2, 4 or 8 are)"));
        }
        self.deref(p, loc)
    }

    /// The object the argument `p` of the builtin `name` points to, of the
    /// type `ty` of the values of the atomic one: read or written as any
    /// other.
    fn plain_object(&self, name: &str, p: Expr, ty: &Type) -> Result<Expr> {
        let loc = p.loc;
        let p = self.rvalue(p);
        let of_type = |to: &Type| {
            self.types.compatible_loosely(to, ty)
                || to.is_integer() && ty.is_integer() && self.types.size(to) == self.types.size(ty)
                || to.is_pointer() && ty.is_pointer()
        };
        match p.ty.pointee() {
            Some(to) if p.ty.is_pointer() && of_type(to) => self.deref(p, loc),
            _ => err(
                loc,
                format!(
                    "an argument of {name} must point to '{}', not '{}'",
                    self.types.name(ty),
                    self.types.name(&p.ty)
                ),
            ),
        }
    }

    /// `e` after the memory orders of a builtin, which count for what
    /// computing them does alone.
    fn after_orders(&self, name: &str, orders: Vec<Expr>, e: Expr) -> Result<Expr> {
        let mut out = e;
        for o in orders.into_iter().rev() {
            let o = self.rvalue(o);
            if !o.ty.is_integer() {
                return err(o.loc, format!("a memory order of {name} is not an integer"));
            }
            if consteval::int(&o, &self.types).is_none() {
                let (ty, loc) = (out.ty.clone(), out.loc);
                out = mk(ExprKind::Comma(bx(o), bx(out)), ty, loc);
            }
        }
        Ok(out)
    }

    /// Whether the target has the atomic operations of `size` bytes, a
    /// constant.
    fn lock_free(&self, name: &str, size: Expr, ty: Type, loc: Loc) -> Result<Expr> {
        let size = self.rvalue(size);
        let Some(n) = consteval::int(&size, &self.types) else {
            return err(size.loc, format!("the size given to {name} is not a constant"));
        };
        let free = matches!(n, 1 | 2 | 4 | 8) && n <= i64::from(self.unit.atomic_bytes);
        Ok(Expr::int(free as u128, ty, loc))
    }

    /// The operation `op` on `object` with the value `v`: `fetch_OP`, or
    /// `OP_fetch` without `old`. A pointer moves by objects with `scaled`
    /// (C11), else by bytes, as GCC and clang have it.
    fn fetch(&self, op: UpdateOp, object: Expr, v: Expr, scaled: bool, old: bool, loc: Loc) -> Result<Expr> {
        let ty = object.ty.value().clone();
        let add = matches!(op, UpdateOp::Arith(BinOp::Add | BinOp::Sub));
        let ordered = matches!(op, UpdateOp::Min | UpdateOp::Max);
        if ty.is_complex() {
            return err(loc, format!("invalid atomic operation on '{}'", self.types.name(&ty)));
        }
        let v = self.rvalue(v);
        let (v, comp, scale) = if ty.is_pointer() {
            if !add || !(v.ty.is_integer() || v.ty.is_pointer() && !scaled) {
                return err(loc, format!("invalid atomic operation on '{}'", self.types.name(&ty)));
            }
            let index = self.ptrdiff_type();
            (self.cast(v, &index), index, if scaled { self.elem_size(&ty) } else { 1 })
        } else {
            if ty.is_float() && !add && !ordered {
                return err(loc, format!("invalid atomic operation on '{}'", self.types.name(&ty)));
            }
            let v = self.assign_unsaid(v, &ty, "argument passing")?;
            let comp = promote(&ty);
            (self.cast(v, &comp), comp, 0)
        };
        let op = AtomicOp::Update { op, comp, scale, old };
        Ok(mk(ExprKind::Atomic(op, Some(bx(object)), vec![v]), ty, loc))
    }

    /// The atomic builtins of GCC and clang, their name read; `None` for
    /// another name.
    pub(super) fn atomic_builtin(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        if !self.is("(") {
            return Ok(None);
        }
        if let Some(base) = name.strip_prefix("__sync_") {
            return self.sync_builtin(name, base, loc);
        }
        let (base, c11) = match (name.strip_prefix("__c11_atomic_"), name.strip_prefix("__atomic_")) {
            (Some(b), _) => (b, true),
            (_, Some(b)) => (b, false),
            _ => return Ok(None),
        };
        // The operation, and how many operands and memory orders it has.
        let fetch = base
            .strip_prefix("fetch_")
            .map(|op| (op, true))
            .or_else(|| base.strip_suffix("_fetch").filter(|_| !c11).map(|op| (op, false)))
            .and_then(|(op, old)| Some((update_op(op)?, old)));
        let (operands, orders) = match (base, c11) {
            _ if fetch.is_some() => (2, 1),
            ("load", true) | ("load_n", false) => (1, 1),
            ("load", false) => (2, 1),
            ("init", true) => (2, 0),
            ("store", _) | ("store_n", false) => (2, 1),
            ("exchange", true) | ("exchange_n", false) => (2, 1),
            ("exchange", false) => (3, 1),
            ("compare_exchange_strong" | "compare_exchange_weak", true) => (3, 2),
            ("compare_exchange" | "compare_exchange_n", false) => (4, 2),
            ("test_and_set" | "clear", false) => (1, 1),
            ("thread_fence" | "signal_fence", _) => (0, 1),
            ("is_lock_free", true) => (1, 0),
            ("is_lock_free" | "always_lock_free", false) => (2, 0),
            _ => return Ok(None),
        };
        let mut args = self.builtin_args()?;
        if args.len() != operands + orders {
            return err(loc, format!("{name} takes {} arguments, given {}", operands + orders, args.len()));
        }
        let orders = args.split_off(operands);
        // Relaxed, consume, acquire, release or both: not the order of the
        // whole program, nor one that only the run knows.
        let weak = self.unit.atomic_orders
            && orders.first().and_then(|o| consteval::int(o, &self.types)).is_some_and(|o| (0..5).contains(&o));
        let store = if weak { AtomicOp::Put } else { AtomicOp::Store };
        let mut args = args.into_iter();
        let mut arg = || args.next().expect("counted");
        if base.ends_with("lock_free") {
            let ty = if c11 || base == "always_lock_free" { BOOL } else { INT };
            return self.lock_free(name, arg(), ty, loc).map(Some);
        }
        if base.ends_with("fence") {
            let op = match base {
                "signal_fence" => AtomicOp::Signal,
                _ if weak => AtomicOp::Order,
                _ => AtomicOp::Fence,
            };
            let fence = mk(ExprKind::Atomic(op, None, vec![]), Type::Void, loc);
            return self.after_orders(name, orders, fence).map(Some);
        }
        if base == "test_and_set" || base == "clear" {
            // A byte, whatever the pointer says it points to.
            let p = self.rvalue(arg());
            if !p.ty.is_pointer() {
                return err(p.loc, format!("the first argument of {name} must be a pointer"));
            }
            let byte = Type::char_type(false);
            let to = Type::ptr_to(byte.clone(), p.ty.pointee_cv());
            let object = self.deref(self.cast(p, &to), loc)?;
            let e = if base == "clear" {
                let zero = Expr::int(0, byte, loc);
                mk(ExprKind::Atomic(store, Some(bx(object)), vec![zero]), Type::Void, loc)
            } else {
                let one = Expr::int(1, byte.clone(), loc);
                self.cast(mk(ExprKind::Atomic(AtomicOp::Swap, Some(bx(object)), vec![one]), byte, loc), &BOOL)
            };
            return self.after_orders(name, orders, e).map(Some);
        }
        // The generic forms take their values by address.
        let generic = !c11 && matches!(base, "load" | "store" | "exchange" | "compare_exchange");
        let object = self.atomic_object(name, arg(), c11, !generic)?;
        let ty = object.ty.value().clone();
        let atomic = |op, args, ty| mk(ExprKind::Atomic(op, Some(bx(object.clone())), args), ty, loc);
        let operand = |e: Expr| {
            if generic {
                let e = self.plain_object(name, e, &ty)?;
                let e = self.rvalue(e);
                Ok(if ty.is_record() { e } else { self.cast(e, &ty) })
            } else if c11 {
                self.assign_conv(e, &ty, "argument passing")
            } else {
                self.assign_unsaid(e, &ty, "argument passing")
            }
        };
        // `*place = value`, of no value.
        let assign = |place: Expr, value: Expr| {
            let to = place.ty.clone();
            let value = if to.is_record() { value } else { self.cast(value, &to) };
            let set = mk(ExprKind::Assign(bx(place), bx(value)), to, loc);
            mk(ExprKind::Cast(bx(set)), Type::Void, loc)
        };
        let e = match (base, fetch) {
            (_, Some((op, old))) => self.fetch(op, object.clone(), arg(), c11, old, loc)?,
            ("load" | "load_n", _) => {
                let value = atomic(AtomicOp::Load, vec![], ty.clone());
                if generic { assign(self.plain_object(name, arg(), &ty)?, value) } else { value }
            }
            ("store" | "store_n" | "init", _) => atomic(store, vec![operand(arg())?], Type::Void),
            ("exchange" | "exchange_n", _) => {
                let value = atomic(AtomicOp::Swap, vec![operand(arg())?], ty.clone());
                if generic { assign(self.plain_object(name, arg(), &ty)?, value) } else { value }
            }
            _ => {
                let expected = self.plain_object(name, arg(), &ty)?;
                let desired = operand(arg())?;
                atomic(AtomicOp::CompareExchange, vec![expected, desired], BOOL)
            }
        };
        // Whether a compare-and-exchange may fail for nothing: none does.
        let mut left: Vec<Expr> = args.collect();
        left.extend(orders);
        self.after_orders(name, left, e).map(Some)
    }

    /// The builtins `__sync_...`, with the size of the object after their
    /// names or not (`__sync_fetch_and_add_4`): each a full barrier.
    fn sync_builtin(&mut self, name: &str, base: &str, loc: Loc) -> Result<Option<Expr>> {
        let (base, size) = match base.rsplit_once('_') {
            Some((b, n @ ("1" | "2" | "4" | "8"))) => (b, n.parse().expect("a digit")),
            _ => (base, 0u64),
        };
        let fetch = base
            .strip_prefix("fetch_and_")
            .map(|op| (op, true))
            .or_else(|| base.strip_suffix("_and_fetch").map(|op| (op, false)))
            .and_then(|(op, old)| Some((update_op(op)?, old)));
        let operands = match base {
            _ if fetch.is_some() => 2,
            "synchronize" => 0,
            "lock_release" => 1,
            "lock_test_and_set" | "swap" => 2,
            "bool_compare_and_swap" | "val_compare_and_swap" => 3,
            _ => return Ok(None),
        };
        // More arguments may name the objects protected: read and left.
        let args = self.builtin_args()?;
        if args.len() < operands {
            return err(loc, format!("{name} takes {operands} arguments, given {}", args.len()));
        }
        if base == "synchronize" {
            return Ok(Some(mk(ExprKind::Atomic(AtomicOp::Fence, None, vec![]), Type::Void, loc)));
        }
        let mut args = args.into_iter();
        let mut arg = || args.next().expect("counted");
        let object = self.atomic_object(name, arg(), false, true)?;
        let ty = object.ty.value().clone();
        if size != 0 && size != self.types.size(&ty) {
            return err(loc, format!("{name} on an object of {} bytes", self.types.size(&ty)));
        }
        let mut operand = || self.assign_unsaid(arg(), &ty, "argument passing");
        let atomic = |op, args, ty| mk(ExprKind::Atomic(op, Some(bx(object.clone())), args), ty, loc);
        Ok(Some(match (base, fetch) {
            (_, Some((op, old))) => self.fetch(op, object.clone(), arg(), false, old, loc)?,
            ("lock_release", _) => {
                let zero = self.cast(Expr::int(0, INT, loc), &ty);
                let op = if self.unit.atomic_orders { AtomicOp::Put } else { AtomicOp::Store };
                atomic(op, vec![zero], Type::Void)
            }
            ("lock_test_and_set" | "swap", _) => atomic(AtomicOp::Swap, vec![operand()?], ty.clone()),
            _ => {
                let (old, new) = (operand()?, operand()?);
                let wrote = base == "bool_compare_and_swap";
                let op = AtomicOp::CompareSwap { wrote };
                atomic(op, vec![old, new], if wrote { BOOL } else { ty.clone() })
            }
        }))
    }
}
