//! The reader of the class file format (JVMS chapter 4).
//!
//! It reads the constant pool, the fields, the methods with their `Code`
//! attribute (bytecode and exception table) and the `BootstrapMethods` of
//! the class; the other attributes are skipped. Class files up to version 69
//! (Java 25) are accepted. The structure is checked here (sizes, tags, the
//! kinds of the constants that names and descriptors point to); what the
//! bytecode does is checked while it is translated.

use crate::Error;

pub const ACC_PUBLIC: u16 = 0x0001;
pub const ACC_PRIVATE: u16 = 0x0002;
pub const ACC_PROTECTED: u16 = 0x0004;
pub const ACC_STATIC: u16 = 0x0008;
pub const ACC_FINAL: u16 = 0x0010;
pub const ACC_SYNCHRONIZED: u16 = 0x0020;
pub const ACC_VOLATILE: u16 = 0x0040;
pub const ACC_INTERFACE: u16 = 0x0200;
pub const ACC_ABSTRACT: u16 = 0x0400;
pub const ACC_NATIVE: u16 = 0x0100;
pub const ACC_ENUM: u16 = 0x4000;

/// The newest class file version read: Java 25.
pub const MAX_MAJOR: u16 = 69;

/// An entry of the constant pool (JVMS 4.4). Indices point to other entries.
#[derive(Clone, Debug, PartialEq)]
pub enum Constant {
    /// Entry 0, and the second half of a `long` or a `double`.
    Unusable,
    /// Text in modified UTF-8, as written in the file.
    Utf8(Vec<u8>),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    String(u16),
    Fieldref(u16, u16),
    Methodref(u16, u16),
    InterfaceMethodref(u16, u16),
    NameAndType(u16, u16),
    /// The kind of reference (1 to 9) and the member it names.
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
    /// The bootstrap method and the name and type of the call site.
    InvokeDynamic(u16, u16),
    Module(u16),
    Package(u16),
}

/// A range of bytecode protected by a handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    pub start: u32,
    pub end: u32,
    pub target: u32,
    /// The class caught, an index in the constant pool; 0 catches everything.
    pub catch_type: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    pub max_stack: u16,
    pub max_locals: u16,
    pub bytes: Vec<u8>,
    pub handlers: Vec<Handler>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub access: u16,
    pub name: String,
    pub descriptor: String,
    /// The `ConstantValue` attribute: an index in the constant pool.
    pub constant: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    pub access: u16,
    pub name: String,
    pub descriptor: String,
    pub code: Option<Code>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapMethod {
    /// A `MethodHandle` of the constant pool.
    pub method: u16,
    pub arguments: Vec<u16>,
}

/// A parsed class file. Names are in the internal form (`java/lang/Object`).
#[derive(Clone, Debug, PartialEq)]
pub struct Class {
    pub minor: u16,
    pub major: u16,
    pub access: u16,
    pub name: String,
    /// `None` for `java/lang/Object` only.
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub pool: Vec<Constant>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub bootstrap_methods: Vec<BootstrapMethod>,
}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(msg))
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        match self.bytes.get(self.pos..).filter(|rest| rest.len() >= n) {
            Some(rest) => {
                self.pos += n;
                Ok(&rest[..n])
            }
            None => err(format!("class file: truncated at byte {}", self.pos)),
        }
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok((self.u32()? as u64) << 32 | self.u32()? as u64)
    }
}

/// Decodes modified UTF-8 (JVMS 4.4.7) into UTF-16 code units: one to three
/// bytes per unit, `C0 80` for U+0000, surrogates encoded one by one.
pub fn decode_mutf8(bytes: &[u8]) -> Result<Vec<u16>, Error> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let bad = || Error::new("class file: bad modified UTF-8 in the constant pool");
    while i < bytes.len() {
        let b = bytes[i];
        let cont = |k: usize| match bytes.get(i + k) {
            Some(&c) if c & 0xc0 == 0x80 => Ok((c & 0x3f) as u16),
            _ => Err(bad()),
        };
        if b & 0x80 == 0 {
            if b == 0 {
                return Err(bad());
            }
            out.push(b as u16);
            i += 1;
        } else if b & 0xe0 == 0xc0 {
            out.push(((b & 0x1f) as u16) << 6 | cont(1)?);
            i += 2;
        } else if b & 0xf0 == 0xe0 {
            out.push(((b & 0x0f) as u16) << 12 | cont(1)? << 6 | cont(2)?);
            i += 3;
        } else {
            return Err(bad());
        }
    }
    Ok(out)
}

impl Class {
    fn entry(&self, index: u16) -> Result<&Constant, Error> {
        match self.pool.get(index as usize) {
            Some(Constant::Unusable) | None => err(format!("class file: no constant {index} in the pool")),
            Some(c) => Ok(c),
        }
    }

    /// The constant `index`, which the file is known to hold.
    pub fn constant(&self, index: u16) -> Result<&Constant, Error> {
        self.entry(index)
    }

    /// The text of a `Utf8` constant, as UTF-16 code units.
    pub fn utf16(&self, index: u16) -> Result<Vec<u16>, Error> {
        match self.entry(index)? {
            Constant::Utf8(bytes) => decode_mutf8(bytes),
            _ => err(format!("class file: constant {index} is not text")),
        }
    }

    /// The text of a `Utf8` constant; unpaired surrogates are replaced.
    pub fn utf8(&self, index: u16) -> Result<String, Error> {
        Ok(String::from_utf16_lossy(&self.utf16(index)?))
    }

    /// The name of a `Class` constant: a class in the internal form, or the
    /// descriptor of an array type.
    pub fn class_name(&self, index: u16) -> Result<String, Error> {
        match self.entry(index)? {
            Constant::Class(name) => self.utf8(*name),
            _ => err(format!("class file: constant {index} is not a class")),
        }
    }

    /// The name and the descriptor of a `NameAndType` constant.
    pub fn name_and_type(&self, index: u16) -> Result<(String, String), Error> {
        match self.entry(index)? {
            Constant::NameAndType(name, desc) => Ok((self.utf8(*name)?, self.utf8(*desc)?)),
            _ => err(format!("class file: constant {index} is not a name and type")),
        }
    }

    /// A field or method reference: the class, the name, the descriptor, and
    /// whether the constant is an `InterfaceMethodref`.
    pub fn member_ref(&self, index: u16) -> Result<(String, String, String, bool), Error> {
        let (class, nat, interface) = match self.entry(index)? {
            Constant::Fieldref(c, n) | Constant::Methodref(c, n) => (*c, *n, false),
            Constant::InterfaceMethodref(c, n) => (*c, *n, true),
            _ => return err(format!("class file: constant {index} is not a field or a method")),
        };
        let (name, desc) = self.name_and_type(nat)?;
        Ok((self.class_name(class)?, name, desc, interface))
    }

    /// The method `name` with the descriptor `desc`, declared by this class.
    pub fn method(&self, name: &str, desc: &str) -> Option<&Method> {
        self.methods.iter().find(|m| m.name == name && m.descriptor == desc)
    }
}

/// Parses a class file.
pub fn parse_class(bytes: &[u8]) -> Result<Class, Error> {
    let mut r = Reader { bytes, pos: 0 };
    if r.u32()? != 0xCAFE_BABE {
        return err("class file: the magic number is not CAFEBABE");
    }
    let minor = r.u16()?;
    let major = r.u16()?;
    if !(45..=MAX_MAJOR).contains(&major) {
        return err(format!("class file: version {major}.{minor} is not supported (45 to {MAX_MAJOR}, Java 25, are)"));
    }
    let count = r.u16()? as usize;
    let mut pool = vec![Constant::Unusable];
    while pool.len() < count {
        let tag = r.u8()?;
        let c = match tag {
            1 => {
                let n = r.u16()? as usize;
                Constant::Utf8(r.take(n)?.to_vec())
            }
            3 => Constant::Integer(r.u32()? as i32),
            4 => Constant::Float(f32::from_bits(r.u32()?)),
            5 => Constant::Long(r.u64()? as i64),
            6 => Constant::Double(f64::from_bits(r.u64()?)),
            7 => Constant::Class(r.u16()?),
            8 => Constant::String(r.u16()?),
            9 => Constant::Fieldref(r.u16()?, r.u16()?),
            10 => Constant::Methodref(r.u16()?, r.u16()?),
            11 => Constant::InterfaceMethodref(r.u16()?, r.u16()?),
            12 => Constant::NameAndType(r.u16()?, r.u16()?),
            15 => Constant::MethodHandle(r.u8()?, r.u16()?),
            16 => Constant::MethodType(r.u16()?),
            17 => Constant::Dynamic(r.u16()?, r.u16()?),
            18 => Constant::InvokeDynamic(r.u16()?, r.u16()?),
            19 => Constant::Module(r.u16()?),
            20 => Constant::Package(r.u16()?),
            _ => return err(format!("class file: unknown constant tag {tag} at entry {}", pool.len())),
        };
        let wide = matches!(c, Constant::Long(_) | Constant::Double(_));
        pool.push(c);
        if wide {
            pool.push(Constant::Unusable);
        }
    }
    if pool.len() != count.max(1) {
        return err("class file: a long or double constant runs past the end of the pool");
    }
    let mut class = Class {
        minor,
        major,
        access: 0,
        name: String::new(),
        super_name: None,
        interfaces: vec![],
        pool,
        fields: vec![],
        methods: vec![],
        bootstrap_methods: vec![],
    };
    class.access = r.u16()?;
    class.name = class.class_name(r.u16()?)?;
    let super_index = r.u16()?;
    if super_index != 0 {
        class.super_name = Some(class.class_name(super_index)?);
    }
    for _ in 0..r.u16()? {
        let name = class.class_name(r.u16()?)?;
        class.interfaces.push(name);
    }
    for _ in 0..r.u16()? {
        let access = r.u16()?;
        let name = class.utf8(r.u16()?)?;
        let descriptor = class.utf8(r.u16()?)?;
        let mut constant = None;
        for _ in 0..r.u16()? {
            let attr = class.utf8(r.u16()?)?;
            let len = r.u32()? as usize;
            let body = r.take(len)?;
            if attr == "ConstantValue" {
                if body.len() != 2 {
                    return err(format!("class file: bad ConstantValue of the field {name}"));
                }
                constant = Some(u16::from_be_bytes([body[0], body[1]]));
            }
        }
        if crate::descriptor::field_type(&descriptor).is_none() {
            return err(format!("class file: the field {name} has the bad descriptor {descriptor}"));
        }
        class.fields.push(Field { access, name, descriptor, constant });
    }
    for _ in 0..r.u16()? {
        let access = r.u16()?;
        let name = class.utf8(r.u16()?)?;
        let descriptor = class.utf8(r.u16()?)?;
        let mut code = None;
        for _ in 0..r.u16()? {
            let attr = class.utf8(r.u16()?)?;
            let len = r.u32()? as usize;
            let body = r.take(len)?;
            if attr == "Code" {
                code = Some(parse_code(body, &name)?);
            }
        }
        if crate::descriptor::method_type(&descriptor).is_none() {
            return err(format!("class file: the method {name} has the bad descriptor {descriptor}"));
        }
        class.methods.push(Method { access, name, descriptor, code });
    }
    for _ in 0..r.u16()? {
        let attr = class.utf8(r.u16()?)?;
        let len = r.u32()? as usize;
        let body = r.take(len)?;
        if attr == "BootstrapMethods" {
            let mut b = Reader { bytes: body, pos: 0 };
            for _ in 0..b.u16()? {
                let method = b.u16()?;
                let mut arguments = vec![];
                for _ in 0..b.u16()? {
                    arguments.push(b.u16()?);
                }
                class.bootstrap_methods.push(BootstrapMethod { method, arguments });
            }
        }
    }
    if r.pos != bytes.len() {
        return err(format!("class file: {} bytes after the end of the class", bytes.len() - r.pos));
    }
    Ok(class)
}

fn parse_code(body: &[u8], method: &str) -> Result<Code, Error> {
    let mut r = Reader { bytes: body, pos: 0 };
    let max_stack = r.u16()?;
    let max_locals = r.u16()?;
    let len = r.u32()? as usize;
    if len == 0 || len > 65535 {
        return err(format!("class file: the code of {method} has {len} bytes"));
    }
    let bytes = r.take(len)?.to_vec();
    let mut handlers = vec![];
    for _ in 0..r.u16()? {
        let (start, end, target, catch_type) = (r.u16()? as u32, r.u16()? as u32, r.u16()? as u32, r.u16()?);
        if start >= end || end as usize > len || target as usize >= len {
            return err(format!("class file: a handler of {method} is out of its code"));
        }
        handlers.push(Handler { start, end, target, catch_type });
    }
    // The attributes of the code (line numbers, stack maps) are not needed.
    Ok(Code { max_stack, max_locals, bytes, handlers })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_utf8() {
        assert_eq!(decode_mutf8(b"plain").unwrap(), "plain".encode_utf16().collect::<Vec<_>>());
        // U+0000 on two bytes, U+00E9, U+20AC, and U+1F600 as two surrogates of three bytes each.
        let bytes = [0xc0, 0x80, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80];
        assert_eq!(decode_mutf8(&bytes).unwrap(), [0, 0xe9, 0x20ac, 0xd83d, 0xde00]);
        for bad in [&[0u8][..], &[0xc3], &[0xc3, 0x41], &[0xe2, 0x82], &[0xf0, 0x9f, 0x98, 0x80], &[0x80]] {
            assert!(decode_mutf8(bad).is_err(), "{bad:x?}");
        }
    }
}
