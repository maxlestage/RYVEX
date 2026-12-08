//! The types of C, and the layout of structures and unions (LP64, as the
//! System V ABIs of x86-64, AArch64 and RISC-V lay them out).
//!
//! Qualifiers (`const`, `volatile`, `restrict`) are accepted and dropped:
//! they change neither the layout nor the code RYVEX generates. Enumerations
//! are their underlying integer type. `long double` is `double`.

use std::rc::Rc;

/// The integer types, by rank.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IntKind {
    Bool,
    Char,
    Short,
    Int,
    Long,
    LongLong,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Type {
    Void,
    /// An integer: its kind and whether it is signed. `_Bool` is unsigned.
    Int(IntKind, bool),
    Float,
    /// `double`, and `long double` (with `true`), which has the same
    /// representation here.
    Double(bool),
    Ptr(Rc<Type>),
    /// An array; no length for an array of unknown size.
    Array(Rc<Type>, Option<u64>),
    Func(Rc<FuncType>),
    /// A structure or a union, by its index in the table of records.
    Record(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FuncType {
    pub ret: Type,
    pub params: Vec<Type>,
    pub variadic: bool,
    /// Declared with a list of parameters (`int f(void)`), not `int f()`.
    pub prototyped: bool,
}

/// A member of a structure or a union.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// No name: an anonymous structure or union, or an unnamed bit-field.
    pub name: Option<Rc<str>>,
    pub ty: Type,
    /// The byte offset; for a bit-field, that of its storage unit (an object
    /// of its type, aligned).
    pub offset: u64,
    /// For a bit-field: the offset of its lowest bit in the unit, and its
    /// width.
    pub bits: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub tag: Option<Rc<str>>,
    pub union: bool,
    pub fields: Vec<Field>,
    pub size: u64,
    pub align: u64,
    pub complete: bool,
}

/// A member to lay out: its name (none for an anonymous structure or union,
/// or an unnamed bit-field), its type, its bit-field width, and the
/// alignment asked with an attribute or `_Alignas`.
pub type Member = (Option<Rc<str>>, Type, Option<u32>, u64);

pub const INT: Type = Type::Int(IntKind::Int, true);
pub const UINT: Type = Type::Int(IntKind::Int, false);
pub const LONG: Type = Type::Int(IntKind::Long, true);
pub const ULONG: Type = Type::Int(IntKind::Long, false);
pub const BOOL: Type = Type::Int(IntKind::Bool, false);
pub const DOUBLE: Type = Type::Double(false);

impl Type {
    pub fn ptr(to: Type) -> Type {
        Type::Ptr(Rc::new(to))
    }

    pub fn char_type(signed: bool) -> Type {
        Type::Int(IntKind::Char, signed)
    }

    pub fn is_void(&self) -> bool {
        matches!(self, Type::Void)
    }

    pub fn is_integer(&self) -> bool {
        matches!(self, Type::Int(..))
    }

    pub fn is_float(&self) -> bool {
        matches!(self, Type::Float | Type::Double(_))
    }

    pub fn is_arith(&self) -> bool {
        self.is_integer() || self.is_float()
    }

    pub fn is_pointer(&self) -> bool {
        matches!(self, Type::Ptr(_))
    }

    pub fn is_scalar(&self) -> bool {
        self.is_arith() || self.is_pointer()
    }

    pub fn is_array(&self) -> bool {
        matches!(self, Type::Array(..))
    }

    pub fn is_func(&self) -> bool {
        matches!(self, Type::Func(_))
    }

    pub fn is_record(&self) -> bool {
        matches!(self, Type::Record(_))
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Type::Int(IntKind::Bool, _))
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Type::Int(_, true))
    }

    /// What a pointer or an array points to.
    pub fn pointee(&self) -> Option<&Type> {
        match self {
            Type::Ptr(t) | Type::Array(t, _) => Some(t),
            _ => None,
        }
    }

    pub fn func(&self) -> Option<&Rc<FuncType>> {
        match self {
            Type::Func(f) => Some(f),
            Type::Ptr(t) => match &**t {
                Type::Func(f) => Some(f),
                _ => None,
            },
            _ => None,
        }
    }

    /// The type a value of this type has once used: arrays become pointers
    /// to their first element, functions pointers to them.
    pub fn decay(&self) -> Type {
        match self {
            Type::Array(t, _) => Type::Ptr(t.clone()),
            Type::Func(_) => Type::ptr(self.clone()),
            t => t.clone(),
        }
    }

    pub fn int_kind(&self) -> Option<IntKind> {
        match self {
            Type::Int(k, _) => Some(*k),
            _ => None,
        }
    }
}

/// The table of structures and unions, with the sizes of all types.
#[derive(Clone, Debug, Default)]
pub struct Types {
    pub records: Vec<Record>,
}

impl Types {
    pub fn record(&self, id: u32) -> &Record {
        &self.records[id as usize]
    }

    /// The size in bytes; 0 for void, functions and incomplete types (and
    /// 1 for void under `sizeof`, as GNU C has it, decided by the caller).
    pub fn size(&self, t: &Type) -> u64 {
        match t {
            Type::Void | Type::Func(_) => 0,
            Type::Int(k, _) => match k {
                IntKind::Bool | IntKind::Char => 1,
                IntKind::Short => 2,
                IntKind::Int => 4,
                IntKind::Long | IntKind::LongLong => 8,
            },
            Type::Float => 4,
            Type::Double(_) | Type::Ptr(_) => 8,
            Type::Array(e, n) => self.size(e) * n.unwrap_or(0),
            Type::Record(id) => self.record(*id).size,
        }
    }

    pub fn align(&self, t: &Type) -> u64 {
        match t {
            Type::Void | Type::Func(_) => 1,
            Type::Array(e, _) => self.align(e),
            Type::Record(id) => self.record(*id).align,
            t => self.size(t).max(1),
        }
    }

    /// Whether the size is known.
    pub fn is_complete(&self, t: &Type) -> bool {
        match t {
            Type::Void | Type::Func(_) => false,
            Type::Array(e, n) => n.is_some() && self.is_complete(e),
            Type::Record(id) => self.record(*id).complete,
            _ => true,
        }
    }

    /// Finds a member by name, in anonymous members too: the fields to go
    /// through, outermost first, and the member.
    pub fn find_field(&self, rec: u32, name: &str) -> Option<Vec<Field>> {
        for f in &self.record(rec).fields {
            match &f.name {
                Some(n) if &**n == name => return Some(vec![f.clone()]),
                None if f.bits.is_none() => {
                    if let Type::Record(inner) = f.ty
                        && let Some(mut path) = self.find_field(inner, name)
                    {
                        path.insert(0, f.clone());
                        return Some(path);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Lays out a structure or a union and completes the record `id`.
    /// Members are (name, type, bit-field width, alignment asked with an
    /// attribute or `_Alignas`).
    pub fn layout(&mut self, id: u32, members: Vec<Member>, packed: bool, min_align: u64) {
        let union = self.record(id).union;
        let mut fields = vec![];
        let mut bit: u64 = 0;
        let mut size: u64 = 0;
        let mut align: u64 = min_align.max(1);
        for (name, ty, width, extra_align) in members {
            let tsize = self.size(&ty);
            let talign = if packed { 1 } else { self.align(&ty).max(extra_align) };
            if union {
                bit = 0;
            }
            match width {
                Some(w) => {
                    let unit = tsize * 8;
                    if w == 0 {
                        bit = bit.next_multiple_of(unit.max(8));
                        continue;
                    }
                    // A bit-field does not cross a boundary of its type.
                    if !packed && bit / unit != (bit + w as u64 - 1) / unit {
                        bit = bit.next_multiple_of(unit);
                    }
                    let offset = if packed { bit / 8 } else { (bit / unit) * tsize };
                    fields.push(Field { name: name.clone(), ty, offset, bits: Some(((bit - offset * 8) as u32, w)) });
                    bit += w as u64;
                    if name.is_some() {
                        align = align.max(talign);
                    }
                }
                None => {
                    bit = bit.next_multiple_of(talign * 8);
                    fields.push(Field { name, ty, offset: bit / 8, bits: None });
                    bit += tsize * 8;
                    align = align.max(talign);
                }
            }
            size = size.max(bit.div_ceil(8));
        }
        let r = &mut self.records[id as usize];
        r.fields = fields;
        r.align = align;
        r.size = size.next_multiple_of(align);
        r.complete = true;
    }

    /// A readable name of a type, for messages.
    pub fn name(&self, t: &Type) -> String {
        match t {
            Type::Void => "void".into(),
            Type::Int(k, s) => {
                let base = match k {
                    IntKind::Bool => return "_Bool".into(),
                    IntKind::Char => "char",
                    IntKind::Short => "short",
                    IntKind::Int => "int",
                    IntKind::Long => "long",
                    IntKind::LongLong => "long long",
                };
                if *s { base.into() } else { format!("unsigned {base}") }
            }
            Type::Float => "float".into(),
            Type::Double(false) => "double".into(),
            Type::Double(true) => "long double".into(),
            Type::Ptr(p) => match &**p {
                Type::Func(f) => format!("{} (*)({})", self.name(&f.ret), self.params(f)),
                p => format!("{} *", self.name(p)),
            },
            Type::Array(e, n) => match n {
                Some(n) => format!("{}[{n}]", self.name(e)),
                None => format!("{}[]", self.name(e)),
            },
            Type::Func(f) => format!("{} ({})", self.name(&f.ret), self.params(f)),
            Type::Record(id) => {
                let r = self.record(*id);
                let kw = if r.union { "union" } else { "struct" };
                match &r.tag {
                    Some(t) => format!("{kw} {t}"),
                    None => format!("{kw} <anonymous>"),
                }
            }
        }
    }

    fn params(&self, f: &FuncType) -> String {
        let mut v: Vec<String> = f.params.iter().map(|p| self.name(p)).collect();
        if f.variadic {
            v.push("...".into());
        }
        if v.is_empty() && f.prototyped {
            v.push("void".into());
        }
        v.join(", ")
    }

    /// Whether two types are compatible (C17 6.2.7), loosely: qualifiers are
    /// not kept, and an unprototyped function matches any.
    pub fn compatible(&self, a: &Type, b: &Type) -> bool {
        match (a, b) {
            (Type::Ptr(x), Type::Ptr(y)) => self.compatible(x, y),
            (Type::Array(x, n), Type::Array(y, m)) => self.compatible(x, y) && (n.is_none() || m.is_none() || n == m),
            (Type::Func(f), Type::Func(g)) => {
                self.compatible(&f.ret, &g.ret)
                    && (!f.prototyped
                        || !g.prototyped
                        || (f.variadic == g.variadic
                            && f.params.len() == g.params.len()
                            && f.params.iter().zip(&g.params).all(|(x, y)| self.compatible(x, y))))
            }
            (Type::Double(_), Type::Double(_)) => a == b,
            _ => a == b,
        }
    }
}

/// The integer promotions: types narrower than `int` become `int`.
pub fn promote(t: &Type) -> Type {
    match t {
        Type::Int(k, _) if *k < IntKind::Int => INT,
        t => t.clone(),
    }
}

/// The common type of the usual arithmetic conversions.
pub fn common(a: &Type, b: &Type) -> Type {
    match (a, b) {
        (Type::Double(x), Type::Double(y)) => Type::Double(*x || *y),
        (Type::Double(x), _) | (_, Type::Double(x)) => Type::Double(*x),
        (Type::Float, _) | (_, Type::Float) => Type::Float,
        _ => {
            let (a, b) = (promote(a), promote(b));
            let (Type::Int(ka, sa), Type::Int(kb, sb)) = (&a, &b) else { return a };
            // long long and long have the same width: rank by width first.
            let rank = |k: IntKind| if k == IntKind::LongLong { IntKind::Long } else { k };
            let (ra, rb) = (rank(*ka), rank(*kb));
            if sa == sb {
                return if ra >= rb { a.clone() } else { b.clone() };
            }
            let (s, u, rs, ru) = if *sa { (&a, &b, ra, rb) } else { (&b, &a, rb, ra) };
            if ru >= rs {
                u.clone()
            } else {
                // The signed type is wider: it holds every value of the other.
                s.clone()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(t: &mut Types, union: bool, members: Vec<(&str, Type, Option<u32>)>) -> u32 {
        let id = t.records.len() as u32;
        t.records.push(Record { tag: None, union, fields: vec![], size: 0, align: 1, complete: false });
        t.layout(id, members.into_iter().map(|(n, ty, w)| (Some(n.into()), ty, w, 1)).collect(), false, 1);
        id
    }

    #[test]
    fn struct_layout() {
        let mut t = Types::default();
        let s = record(&mut t, false, vec![("c", Type::char_type(true), None), ("d", DOUBLE, None), ("i", INT, None)]);
        let r = t.record(s);
        assert_eq!((r.size, r.align), (24, 8));
        assert_eq!(r.fields.iter().map(|f| f.offset).collect::<Vec<_>>(), [0, 8, 16]);
        let u = record(&mut t, true, vec![("c", Type::char_type(true), None), ("l", LONG, None)]);
        assert_eq!((t.record(u).size, t.record(u).align), (8, 8));
    }

    #[test]
    fn bit_fields() {
        let mut t = Types::default();
        let s = record(
            &mut t,
            false,
            vec![
                ("a", UINT, Some(3)),
                ("b", UINT, Some(30)),
                ("c", Type::char_type(true), None),
                ("d", Type::Int(IntKind::Short, false), Some(4)),
            ],
        );
        let r = t.record(s);
        assert_eq!(r.fields[0].bits, Some((0, 3)));
        // b does not fit beside a in one unsigned: it starts the next one.
        assert_eq!((r.fields[1].offset, r.fields[1].bits), (4, Some((0, 30))));
        // b leaves 2 bits of its unit, c takes the next byte.
        assert_eq!(r.fields[2].offset, 8);
        assert_eq!((r.fields[3].offset, r.fields[3].bits), (8, Some((8, 4))));
        assert_eq!((r.size, r.align), (12, 4));
    }

    #[test]
    fn arithmetic_conversions() {
        let uc = Type::char_type(false);
        assert_eq!(promote(&uc), INT);
        assert_eq!(common(&INT, &UINT), UINT);
        assert_eq!(common(&UINT, &LONG), LONG);
        assert_eq!(common(&LONG, &Type::Int(IntKind::LongLong, false)), Type::Int(IntKind::LongLong, false));
        assert_eq!(common(&ULONG, &Type::Int(IntKind::LongLong, true)), ULONG);
        assert_eq!(common(&Type::Float, &LONG), Type::Float);
        assert_eq!(common(&Type::Float, &DOUBLE), DOUBLE);
        assert_eq!(common(&Type::Int(IntKind::Short, true), &uc), INT);
    }
}
