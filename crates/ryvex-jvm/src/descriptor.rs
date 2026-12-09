//! Field and method descriptors (JVMS 4.3).

use ryvex_ir::Type;

/// A type of a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum JType {
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    /// A class in the internal form (`java/lang/String`), or an array type
    /// as its descriptor (`[I`, `[Ljava/lang/String;`): what a `Class`
    /// constant holds.
    Ref(String),
    Void,
}

impl JType {
    /// The type of the value on the operand stack: `boolean`, `byte`, `char`
    /// and `short` are `int`s there.
    pub fn stack(&self) -> Type {
        match self {
            JType::Long => Type::I64,
            JType::Float => Type::F32,
            JType::Double => Type::F64,
            JType::Ref(_) => Type::Ptr,
            _ => Type::I32,
        }
    }

    /// The type of the value in a field or an array element.
    pub fn storage(&self) -> Type {
        match self {
            JType::Boolean | JType::Byte => Type::I8,
            JType::Char | JType::Short => Type::I16,
            t => t.stack(),
        }
    }

    /// Whether a stored value is extended with zeros when it is read.
    pub fn unsigned(&self) -> bool {
        matches!(self, JType::Boolean | JType::Char)
    }

    pub fn is_ref(&self) -> bool {
        matches!(self, JType::Ref(_))
    }

    /// The descriptor of the type.
    pub fn descriptor(&self) -> String {
        match self {
            JType::Boolean => "Z".into(),
            JType::Byte => "B".into(),
            JType::Char => "C".into(),
            JType::Short => "S".into(),
            JType::Int => "I".into(),
            JType::Long => "J".into(),
            JType::Float => "F".into(),
            JType::Double => "D".into(),
            JType::Void => "V".into(),
            JType::Ref(name) if name.starts_with('[') => name.clone(),
            JType::Ref(name) => format!("L{name};"),
        }
    }
}

/// Reads one type at the start of `s`; gives it and what follows.
fn one(s: &str) -> Option<(JType, &str)> {
    let rest = s.get(1..)?;
    Some(match s.as_bytes()[0] {
        b'Z' => (JType::Boolean, rest),
        b'B' => (JType::Byte, rest),
        b'C' => (JType::Char, rest),
        b'S' => (JType::Short, rest),
        b'I' => (JType::Int, rest),
        b'J' => (JType::Long, rest),
        b'F' => (JType::Float, rest),
        b'D' => (JType::Double, rest),
        b'V' => (JType::Void, rest),
        b'L' => {
            let end = rest.find(';')?;
            if end == 0 {
                return None;
            }
            (JType::Ref(rest[..end].to_string()), &rest[end + 1..])
        }
        b'[' => {
            let (elem, after) = one(rest)?;
            if elem == JType::Void {
                return None;
            }
            (JType::Ref(s[..s.len() - after.len()].to_string()), after)
        }
        _ => return None,
    })
}

/// The type of a field descriptor.
pub fn field_type(desc: &str) -> Option<JType> {
    match one(desc)? {
        (JType::Void, _) => None,
        (t, "") => Some(t),
        _ => None,
    }
}

/// The parameters and the result of a method descriptor.
pub fn method_type(desc: &str) -> Option<(Vec<JType>, JType)> {
    let mut s = desc.strip_prefix('(')?;
    let mut params = vec![];
    while !s.starts_with(')') {
        let (t, rest) = one(s)?;
        if t == JType::Void {
            return None;
        }
        params.push(t);
        s = rest;
    }
    match one(&s[1..])? {
        (t, "") => Some((params, t)),
        _ => None,
    }
}

/// The type of the elements of an array type given as its descriptor.
pub fn element(array: &str) -> Option<JType> {
    field_type(array.strip_prefix('[')?)
}

/// The name of a class as Java prints it: `java.lang.String`, `[I`,
/// `[Ljava.lang.String;`.
pub fn dotted(name: &str) -> String {
    name.replace('/', ".")
}
