//! The tests of `-fsanitize=` ([`crate::sanitize`]).

use super::{FnGen, vt};
use crate::ast::{self, *};
use crate::diag::{Loc, Result};
use crate::sanitize::Checks;
use crate::types::{IntKind, Type};
use ryvex_ir::{BinOp as IrBin, CastOp, Data, FCond, ICond, Inst, Linkage, Reloc, RelocForm, Term, Type as T, Value};

/// What a place is reached for, as the runtime says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reach {
    Load = 0,
    Store = 1,
    Member = 3,
}

/// A description that the runtime reads.
#[derive(Default)]
struct Words {
    bytes: Vec<u8>,
    relocs: Vec<Reloc>,
    align: u32,
}

/// A name made of what the object holds: the same objects of several
/// functions are one.
fn name_of(kind: &str, bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    format!("ubsan.{kind}.{hash:016x}")
}

/// Whether an integer is signed, before the conversion of the operator that
/// takes it.
fn signed_itself(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Cast(n) if n.ty.is_integer() => n.ty.is_signed(),
        _ => e.ty.is_signed(),
    }
}

impl FnGen<'_> {
    pub(super) fn looks_for(&self, checks: Checks) -> bool {
        self.sanitize.checks.has(checks)
    }

    fn number(&self, d: &mut Words, n: u64, bytes: usize) {
        d.align = d.align.max(bytes as u32);
        let v = n.to_le_bytes();
        let v = &v[..bytes];
        if self.types.big_endian { d.bytes.extend(v.iter().rev()) } else { d.bytes.extend(v) }
    }

    fn address(&self, d: &mut Words, symbol: String) {
        let form = if self.word() == 4 { RelocForm::Abs32 } else { RelocForm::Abs64 };
        d.relocs.push(Reloc { offset: d.bytes.len() as u32, symbol, addend: 0, form });
        self.number(d, 0, self.word() as usize);
    }

    /// An object that nothing writes, by what it holds.
    fn constant(&mut self, kind: &str, d: Words) -> String {
        let name = name_of(kind, &d.bytes);
        if !self.extra_data.iter().any(|e| e.name == name) {
            self.extra_data.push(Data {
                name: name.clone(),
                linkage: Linkage::Local,
                writable: false,
                align: d.align.max(1),
                bytes: d.bytes,
                zeros: 0,
                section: None,
                relocs: vec![],
            });
        }
        name
    }

    /// The start of a description: the file, the line and the column.
    fn at_place(&mut self, loc: Loc) -> Words {
        let (file, line, col) = self.unit.places.of(loc);
        let text = [file.as_bytes(), b"\0"].concat();
        let file = self.constant("file", Words { bytes: text, relocs: vec![], align: 1 });
        let mut d = Words::default();
        self.address(&mut d, file);
        self.number(&mut d, line.into(), 4);
        self.number(&mut d, col.into(), 4);
        d
    }

    /// Adds the address of the description of a type: a kind (0 for an
    /// integer, 1 for a float), its bits, its name.
    fn type_word(&mut self, d: &mut Words, ty: &Type) {
        self.type_said(d, ty, ty.is_signed());
    }

    fn type_said(&mut self, d: &mut Words, ty: &Type, signed: bool) {
        let (kind, info) = match ty {
            _ if ty.is_integer() && vt(ty) != T::Ptr => {
                (0, u64::from((self.types.size(ty) as u32 * 8).ilog2()) << 1 | u64::from(signed))
            }
            _ if ty.is_float() => (1, self.types.size(ty) * 8),
            _ => (0xffff, 0),
        };
        let mut t = Words::default();
        self.number(&mut t, kind, 2);
        self.number(&mut t, info, 2);
        t.bytes.extend(format!("'{}'\0", self.types.name(ty)).bytes());
        let name = self.constant("type", t);
        self.address(d, name);
    }

    /// A value as the runtime takes it: in a word where it fits, else the
    /// address of a copy.
    fn handed(&mut self, v: Value) -> Value {
        let (t, word) = (self.ty(v), self.index_type());
        if t == T::Ptr {
            return v;
        }
        if t.bits() > word.bits() {
            let place = self.slot(u64::from(t.bytes()), u64::from(t.bytes()));
            self.store(v, place, 0);
            return place;
        }
        let v = match t {
            T::F32 => self.cast_ir(CastOp::Bitcast, v, T::I32),
            T::F64 => self.cast_ir(CastOp::Bitcast, v, T::I64),
            _ => v,
        };
        self.resize(v, word, false)
    }

    /// Goes on where `ok` holds; elsewhere says what happened, by the
    /// function `handler` of the runtime, or stops.
    fn require(
        &mut self,
        ok: Value,
        of: Checks,
        handler: &str,
        loc: Loc,
        more: impl FnOnce(&mut Self, &mut Words),
        values: &[Value],
    ) {
        if matches!(self.func.inst(ok), Inst::Iconst(n) if *n != 0) {
            return;
        }
        let (fine, bad) = (self.new_block(), self.new_block());
        self.term(Term::Br(ok, fine, bad));
        self.switch_to(bad);
        self.say(of, handler, loc, more, values);
        if self.sanitize.trap.has(of) || self.sanitize.fatal.has(of) {
            self.term(Term::Trap);
        } else {
            self.jump(fine);
        }
        self.switch_to(fine);
    }

    fn say(&mut self, of: Checks, handler: &str, loc: Loc, more: impl FnOnce(&mut Self, &mut Words), values: &[Value]) {
        if self.sanitize.trap.has(of) {
            return;
        }
        let mut d = self.at_place(loc);
        more(self, &mut d);
        // The place is marked once said: another object each time, but for
        // the two tests of one operation.
        let last = self.extra_data.iter().rfind(|o| o.writable);
        let name = match last.filter(|o| o.bytes == d.bytes && o.relocs == d.relocs) {
            Some(same) => same.name.clone(),
            None => {
                let name = format!("{}.ubsan.{}", self.def.name, self.extra_data.len());
                self.extra_data.push(Data {
                    name: name.clone(),
                    linkage: Linkage::Local,
                    writable: true,
                    align: d.align.max(self.word() as u32),
                    bytes: d.bytes,
                    zeros: 0,
                    section: None,
                    relocs: d.relocs,
                });
                name
            }
        };
        let data = self.addr_of_symbol(&name);
        let mut args = vec![data];
        for &v in values {
            args.push(self.handed(v));
        }
        // Unreachable code has one function, that never comes back.
        let once = self.sanitize.fatal.has(of) && of != Checks::UNREACHABLE;
        let name = format!("__ubsan_handle_{handler}{}", if once { "_abort" } else { "" });
        self.push(Inst::Call(name, args, false), None);
    }

    /// Both hold.
    fn both(&mut self, a: Value, b: Value) -> Value {
        self.bin(IrBin::And, a, b)
    }

    fn either(&mut self, a: Value, b: Value) -> Value {
        self.bin(IrBin::Or, a, b)
    }

    /// Before `x op y` of integers or floats of type `ty`; `count` is the
    /// expression of the number of bits of a shift.
    pub(super) fn sanitize_arith(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type, count: &Expr, loc: Loc) {
        use ast::BinOp::*;
        if self.sanitize.checks.is_none() {
            return;
        }
        let t = self.ty(x);
        if ty.is_float() {
            if op == Div && self.looks_for(Checks::FLOAT_DIVIDE) && matches!(t, T::F32 | T::F64) {
                let zero = self.fconst(t, 0.0);
                let ok = self.fcmp(FCond::Ne, y, zero);
                self.require(ok, Checks::FLOAT_DIVIDE, "divrem_overflow", loc, |g, d| g.type_word(d, ty), &[x, y]);
            }
            return;
        }
        if !matches!(t, T::I32 | T::I64)
            || self.ty(y) != t
            || matches!(ty.unqualified(), Type::Int(IntKind::BitInt(_), ..))
        {
            return;
        }
        let signed = ty.is_signed();
        match op {
            Add | Sub | Mul => {
                let of = if signed { Checks::SIGNED_OVERFLOW } else { Checks::UNSIGNED_OVERFLOW };
                if !self.looks_for(of) {
                    return;
                }
                let bad = self.exceeds(op, x, y, signed);
                let zero = self.iconst(T::I8, 0);
                let ok = self.icmp(ICond::Eq, bad, zero);
                let handler = match op {
                    Add => "add_overflow",
                    Sub => "sub_overflow",
                    _ => "mul_overflow",
                };
                self.require(ok, of, handler, loc, |g, d| g.type_word(d, ty), &[x, y]);
            }
            Div | Rem => {
                if self.looks_for(Checks::DIVIDE) {
                    let zero = self.iconst(t, 0);
                    let ok = self.icmp(ICond::Ne, y, zero);
                    self.require(ok, Checks::DIVIDE, "divrem_overflow", loc, |g, d| g.type_word(d, ty), &[x, y]);
                }
                if signed && self.looks_for(Checks::SIGNED_OVERFLOW) {
                    let least = self.iconst(t, if t == T::I32 { i64::from(i32::MIN) } else { i64::MIN });
                    let less = self.iconst(t, -1);
                    let (a, b) = (self.icmp(ICond::Ne, x, least), self.icmp(ICond::Ne, y, less));
                    let ok = self.either(a, b);
                    let of = Checks::SIGNED_OVERFLOW;
                    self.require(ok, of, "divrem_overflow", loc, |g, d| g.type_word(d, ty), &[x, y]);
                }
            }
            Shl | Shr => {
                // The count has the type of the value here.
                let own = signed_itself(count);
                let types = |g: &mut Self, d: &mut Words| {
                    g.type_word(d, ty);
                    g.type_said(d, ty, own);
                };
                let most = self.iconst(t, i64::from(t.bits()) - 1);
                let within = self.icmp(ICond::Ule, y, most);
                if self.looks_for(Checks::SHIFT_EXPONENT) {
                    self.require(within, Checks::SHIFT_EXPONENT, "shift_out_of_bounds", loc, types, &[x, y]);
                }
                if op == Shl && signed && self.looks_for(Checks::SHIFT_BASE) {
                    // The bits that go out, and the sign, are zeros.
                    let left = self.bin(IrBin::Sub, most, y);
                    let zero = self.iconst(t, 0);
                    let left = self.select(within, left, zero);
                    let out = self.bin(IrBin::LShr, x, left);
                    let none = self.icmp(ICond::Eq, out, zero);
                    let one = self.iconst(T::I8, 1);
                    let beyond = self.bin(IrBin::Xor, within, one);
                    let ok = self.either(none, beyond);
                    self.require(ok, Checks::SHIFT_BASE, "shift_out_of_bounds", loc, types, &[x, y]);
                }
            }
            _ => {}
        }
    }

    /// Whether the exact result of an operation is not in its type.
    fn exceeds(&mut self, op: ast::BinOp, x: Value, y: Value, signed: bool) -> Value {
        let irop = match op {
            ast::BinOp::Add => IrBin::Add,
            ast::BinOp::Sub => IrBin::Sub,
            _ => IrBin::Mul,
        };
        if self.ty(x) == T::I32 {
            let (a, b) = (self.resize(x, T::I64, signed), self.resize(y, T::I64, signed));
            let r = self.bin(irop, a, b);
            let low = self.resize(r, T::I32, false);
            let back = self.resize(low, T::I64, signed);
            return self.icmp(ICond::Ne, back, r);
        }
        if op == ast::BinOp::Mul {
            return self.overflow_mixed(op, (x, signed), (y, signed), T::I64, signed).1;
        }
        let r = self.bin(irop, x, y);
        match (op, signed) {
            (ast::BinOp::Add, false) => self.icmp(ICond::Ult, r, x),
            (_, false) => self.icmp(ICond::Ult, x, y),
            _ => {
                let a = self.bin(IrBin::Xor, x, r);
                let b = if op == ast::BinOp::Add { r } else { x };
                let b = self.bin(IrBin::Xor, y, b);
                let both = self.bin(IrBin::And, a, b);
                let zero = self.iconst(T::I64, 0);
                self.icmp(ICond::Slt, both, zero)
            }
        }
    }

    /// Before `-x`.
    pub(super) fn sanitize_neg(&mut self, x: Value, ty: &Type, loc: Loc) {
        let t = self.ty(x);
        let whole = matches!(t, T::I32 | T::I64) && !matches!(ty.unqualified(), Type::Int(IntKind::BitInt(_), ..));
        if !self.looks_for(Checks::SIGNED_OVERFLOW) || !whole || !ty.is_signed() {
            return;
        }
        let least = self.iconst(t, if t == T::I32 { i64::from(i32::MIN) } else { i64::MIN });
        let ok = self.icmp(ICond::Ne, x, least);
        self.require(ok, Checks::SIGNED_OVERFLOW, "negate_overflow", loc, |g, d| g.type_word(d, ty), &[x]);
    }

    /// Before the conversion of a float to an integer.
    pub(super) fn sanitize_cast(&mut self, v: Value, from: &Type, to: &Type, loc: Loc) {
        let t = self.ty(v);
        if !self.looks_for(Checks::FLOAT_CAST)
            || !matches!(t, T::F32 | T::F64)
            || !to.is_integer()
            || matches!(to.unqualified(), Type::Int(IntKind::Bool | IntKind::BitInt(_) | IntKind::Int128, ..))
        {
            return;
        }
        let bits = vt(to).bits() as i32;
        let digits = if t == T::F32 { 24 } else { 53 };
        // Beyond the smallest number by less than one, or that number where
        // the float has none so near.
        let (above, least, below) = if !to.is_signed() {
            (FCond::Gt, -1.0, 2f64.powi(bits))
        } else if bits <= digits {
            (FCond::Gt, -2f64.powi(bits - 1) - 1.0, 2f64.powi(bits - 1))
        } else {
            (FCond::Ge, -2f64.powi(bits - 1), 2f64.powi(bits - 1))
        };
        let (least, below) = (self.fconst(t, least), self.fconst(t, below));
        let (a, b) = (self.fcmp(above, v, least), self.fcmp(FCond::Lt, v, below));
        let ok = self.both(a, b);
        let types = |g: &mut Self, d: &mut Words| {
            g.type_word(d, from);
            g.type_word(d, to);
        };
        self.require(ok, Checks::FLOAT_CAST, "float_cast_overflow", loc, types, &[v]);
    }

    /// The elements of the array that a pointer is the first of, when its
    /// type says all of them: the last member of a structure may have more.
    fn elements(&self, p: &Expr) -> Option<(u64, Type)> {
        let ExprKind::Decay(array) = &p.kind else { return None };
        let Type::Array(_, Some(n)) = array.ty.unqualified() else { return None };
        if let ExprKind::Member(of, f) = &array.kind
            && !self.sanitize.checks.has(Checks::BOUNDS_STRICT)
            && let Type::Record(id) = of.ty.unqualified()
        {
            let r = self.types.record(*id);
            if r.union || r.fields.last().is_some_and(|last| last.offset == f.offset) {
                return None;
            }
        }
        Some((*n, array.ty.clone()))
    }

    /// Before `p + i`: the index `i`, of the value `at`, in the array that
    /// `p` is the first element of; one past it where nothing is accessed.
    pub(super) fn sanitize_index(&mut self, p: &Expr, i: &Expr, at: Value, accessed: bool, loc: Loc) {
        if !self.looks_for(Checks::BOUNDS) {
            return;
        }
        let Some((n, array)) = self.elements(p) else { return };
        let i = match &i.kind {
            ExprKind::Cast(x) if x.ty.is_integer() => x,
            _ => i,
        };
        let most = if accessed { n } else { n.saturating_add(1) };
        if let ExprKind::Int(k) = i.kind
            && k < u128::from(most)
        {
            return;
        }
        let word = self.index_type();
        let at = self.resize(at, word, i.ty.is_signed());
        let limit = self.iconst(word, most as i64);
        let ok = self.icmp(ICond::Ult, at, limit);
        let ty = if word == T::I64 { Type::Int(IntKind::Long, i.ty.is_signed(), 0) } else { i.ty.clone() };
        let types = |g: &mut Self, d: &mut Words| {
            g.type_word(d, &array);
            g.type_word(d, &ty);
        };
        self.require(ok, Checks::BOUNDS, "out_of_bounds", loc, types, &[at]);
    }

    /// After `p + off`, that gives `sum`.
    pub(super) fn sanitize_offset(
        &mut self,
        p: &Expr,
        (base, off, sum): (Value, Value, Value),
        by: Option<&Expr>,
        loc: Loc,
    ) {
        let signed = by.is_none_or(signed_itself);
        if !self.looks_for(Checks::POINTER_OVERFLOW) || self.elements(p).is_some() {
            return;
        }
        let word = self.index_type();
        let zero = self.iconst(word, 0);
        let (a, b) = (self.resize(base, word, false), self.resize(sum, word, false));
        let up = self.icmp(ICond::Uge, b, a);
        let ok = if signed {
            let off = self.resize(off, word, true);
            let (forward, down) = (self.icmp(ICond::Sge, off, zero), self.icmp(ICond::Ult, b, a));
            self.select(forward, up, down)
        } else {
            up
        };
        // From null to null, from an object to an object.
        let (some, still) = (self.icmp(ICond::Ne, a, zero), self.icmp(ICond::Ne, b, zero));
        let same = self.icmp(ICond::Eq, some, still);
        let ok = self.both(ok, same);
        self.require(ok, Checks::POINTER_OVERFLOW, "pointer_overflow", loc, |_, _| {}, &[a, b]);
    }

    /// Before the object of the type of `e` that `p` points to is reached:
    /// neither a null pointer nor one aligned below the type.
    pub(super) fn sanitize_reach(&mut self, reach: Option<Reach>, p: &Expr, at: Value, off: i64, e: &Expr) {
        let Some(reach) = reach else { return };
        if !self.looks_for(Checks::NULL.with(Checks::ALIGNMENT)) || e.ty.is_func() || e.ty.is_void() {
            return;
        }
        // An object of the program itself.
        let mut from = p;
        while let ExprKind::PtrAdd(q, ..) | ExprKind::Cast(q) = &from.kind {
            from = q;
        }
        if matches!(&from.kind, ExprKind::Decay(x) | ExprKind::Addr(x) if !matches!(x.kind, ExprKind::Deref(_) | ExprKind::Member(..)))
            && !matches!(p.kind, ExprKind::Cast(_))
        {
            return;
        }
        let ty = e.ty.clone();
        let align = self.pointee_align(p).min(self.types.align(&ty)).max(1);
        let at = if off != 0 { self.ptr_add_const(at, off) } else { at };
        let word = self.index_type();
        let address = self.resize(at, word, false);
        let zero = self.iconst(word, 0);
        let said = |g: &mut Self, d: &mut Words| {
            g.type_word(d, &ty);
            g.number(d, u64::from(align.trailing_zeros()), 1);
            g.number(d, reach as u64, 1);
            d.bytes.resize(d.bytes.len().next_multiple_of(g.word() as usize), 0);
        };
        if self.looks_for(Checks::NULL) {
            let ok = self.icmp(ICond::Ne, address, zero);
            self.require(ok, Checks::NULL, "type_mismatch_v1", e.loc, said, &[at]);
        }
        if align > 1 && self.looks_for(Checks::ALIGNMENT) {
            let mask = self.iconst(word, align as i64 - 1);
            let low = self.bin(IrBin::And, address, mask);
            let ok = self.icmp(ICond::Eq, low, zero);
            self.require(ok, Checks::ALIGNMENT, "type_mismatch_v1", e.loc, said, &[at]);
        }
    }

    /// After a `_Bool` is read.
    pub(super) fn sanitize_bool(&mut self, v: Value, ty: &Type, loc: Loc) {
        if !self.looks_for(Checks::BOOL) || !matches!(ty.unqualified(), Type::Int(IntKind::Bool, ..)) {
            return;
        }
        let one = self.iconst(self.ty(v), 1);
        let ok = self.icmp(ICond::Ule, v, one);
        self.require(ok, Checks::BOOL, "load_invalid_value", loc, |g, d| g.type_word(d, ty), &[v]);
    }

    /// Before the zeros of `x` are counted from an end (`kind` 0: the low
    /// one).
    pub(super) fn sanitize_zeros(&mut self, x: Value, kind: u64, loc: Loc) {
        if !self.looks_for(Checks::BUILTIN) {
            return;
        }
        let zero = self.iconst(self.ty(x), 0);
        let ok = self.icmp(ICond::Ne, x, zero);
        let said = |g: &mut Self, d: &mut Words| {
            g.number(d, kind, 1);
            d.bytes.resize(d.bytes.len().next_multiple_of(g.word() as usize), 0);
        };
        self.require(ok, Checks::BUILTIN, "invalid_builtin", loc, said, &[]);
    }

    /// Where the program says that it never comes.
    pub(super) fn sanitize_unreachable(&mut self, loc: Loc) {
        self.say(Checks::UNREACHABLE, "builtin_unreachable", loc, |_, _| {}, &[]);
        self.term(Term::Trap);
    }

    /// The number of elements of an array of variable length.
    pub(super) fn sanitize_length(&mut self, n: &Expr, loc: Loc) -> Result<Value> {
        let v = self.rval(n)?;
        if n.ty.is_signed() {
            let zero = self.iconst(self.ty(v), 0);
            let ok = self.icmp(ICond::Sgt, v, zero);
            let ty = n.ty.clone();
            let said = |g: &mut Self, d: &mut Words| g.type_word(d, &ty);
            self.require(ok, Checks::VLA_BOUND, "vla_bound_not_positive", loc, said, &[v]);
        }
        Ok(v)
    }
}
