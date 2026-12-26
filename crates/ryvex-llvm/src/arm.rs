//! The intrinsics of AArch64 (`llvm.aarch64.*`) that `<arm_neon.h>`, and
//! `core::arch` of Rust, are written with where no operation of LLVM
//! computes the same: each one is an instruction of NEON or of the
//! extensions for cryptography, written as inline assembly whose operands
//! are in registers the allocator chooses.
//!
//! Most have the name of their instruction and take its operands in order;
//! [`TABLE`] says which. The assembler of RYVEX refuses one it does not
//! know, or one on elements the instruction has no form for. Those of the
//! scalable vectors, of BFloat16 and of the floats of 8 bits are refused.

use crate::Error;
use crate::layout::show;
use crate::llvm::{Arg, Ty};
use crate::processor::Text;
use crate::translate::Fx;
use ryvex_ir::{AsmClass, AsmOperand, AsmPlace, BinOp, CastOp, ICond, Lane, Type, Value};

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// How the operands of an instruction are written.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Form {
    /// The result, then the arguments. An argument of type `i32` after
    /// vectors is a number of the instruction.
    Plain,
    /// The first argument is in the register of the result.
    Tied,
    /// As [`Form::Plain`], on bytes whatever the elements.
    Bytes,
    /// As [`Form::Plain`], and a number that the name does not say.
    Rotated(u32),
    /// As [`Form::Tied`], and such a number.
    TiedRotated(u32),
}

/// The letter of a form, then the intrinsics that have it, without
/// `llvm.aarch64.` nor the types, each followed by `=` and its instruction
/// where the last word of its name is not the instruction.
const TABLE: &str = "
plain neon.abs neon.addhn neon.addp neon.cls neon.fabd neon.facge neon.facgt neon.faddp
plain neon.fcvtas neon.fcvtau neon.fcvtms neon.fcvtmu neon.fcvtns neon.fcvtnu neon.fcvtps neon.fcvtpu
plain neon.fcvtzs neon.fcvtzu neon.fcvtxn neon.fmax neon.fmaxnm neon.fmaxnmp neon.fmaxp neon.fmin
plain neon.fminnm neon.fminnmp neon.fminp neon.fmulx neon.frecpe neon.frecps neon.frecpx neon.frint32x
plain neon.frint32z neon.frint64x neon.frint64z neon.frsqrte neon.frsqrts neon.pmul neon.pmull
plain neon.pmull64=pmull neon.raddhn neon.rshrn neon.rsubhn neon.sabd neon.saddlp neon.shadd neon.shsub
plain neon.smax neon.smaxp neon.smin neon.sminp neon.smull neon.sqabs neon.sqadd neon.sqdmulh
plain neon.sqdmull neon.sqdmulls.scalar=sqdmull neon.sqneg neon.sqrdmulh neon.sqrshl neon.sqrshrn
plain neon.sqrshrun neon.sqshl neon.sqshlu neon.sqshrn neon.sqshrun neon.sqsub neon.sqxtn neon.sqxtun
plain neon.scalar.sqxtn neon.scalar.sqxtun neon.scalar.uqxtn neon.srhadd neon.srshl neon.sshl neon.subhn
plain neon.uabd neon.uaddlp neon.uhadd neon.uhsub neon.umax neon.umaxp neon.umin neon.uminp neon.umull
plain neon.uqadd neon.uqrshl neon.uqrshrn neon.uqshl neon.uqshrn neon.uqsub neon.uqxtn neon.urecpe
plain neon.urhadd neon.urshl neon.ursqrte neon.ushl neon.vcvtfp2fxs=fcvtzs neon.vcvtfp2fxu=fcvtzu
plain neon.vcvtfxs2fp=scvtf neon.vcvtfxu2fp=ucvtf sisd.fabd sisd.fcvtxn
plain crypto.aesmc crypto.aesimc crypto.sha1h crypto.rax1 crypto.xar
tied neon.sdot neon.udot neon.usdot neon.smmla neon.ummla neon.usmmla neon.sqrdmlah neon.sqrdmlsh
tied neon.suqadd neon.usqadd neon.vsli=sli neon.vsri=sri
tied crypto.aesd crypto.aese crypto.sha1c crypto.sha1m crypto.sha1p crypto.sha1su0 crypto.sha1su1
tied crypto.sha256h crypto.sha256h2 crypto.sha256su0 crypto.sha256su1
tied crypto.sha512h crypto.sha512h2 crypto.sha512su0 crypto.sha512su1
bytes crypto.bcaxs=bcax crypto.bcaxu=bcax crypto.eor3s=eor3 crypto.eor3u=eor3
90 neon.vcadd.rot90=fcadd
270 neon.vcadd.rot270=fcadd
tied0 neon.vcmla.rot0=fcmla
tied90 neon.vcmla.rot90=fcmla
tied180 neon.vcmla.rot180=fcmla
tied270 neon.vcmla.rot270=fcmla
";

/// The form and the instruction of an intrinsic of [`TABLE`]: `own` is its
/// name with its types, without `llvm.aarch64.`.
fn find(own: &str) -> Option<(Form, &'static str)> {
    for line in TABLE.lines() {
        let mut words = line.split(' ');
        let form = match words.next()? {
            "plain" => Form::Plain,
            "tied" => Form::Tied,
            "bytes" => Form::Bytes,
            n if n.starts_with("tied") => Form::TiedRotated(n[4..].parse().ok()?),
            n => match n.parse() {
                Ok(n) => Form::Rotated(n),
                Err(_) => continue,
            },
        };
        for w in words {
            let (name, instruction) = w.split_once('=').unwrap_or((w, w.rsplit('.').next()?));
            // The types follow a point.
            let types = own.strip_prefix(name).filter(|r| r.is_empty() || r.starts_with('.'));
            if types.is_some_and(|r| !r.starts_with(".lane")) {
                return Some((form, instruction));
            }
        }
    }
    None
}

/// The extension of the processor an intrinsic needs, as LLVM names it, the
/// others that bring it, and the version 8.x of the architecture it is part
/// of, if any: none for those of NEON alone. LLVM has no instruction for the
/// intrinsic in a function without it.
fn extension(own: &str) -> Option<(&'static str, &'static [&'static str], Option<u32>)> {
    let starts = |names: &[&str]| names.iter().any(|n| own.starts_with(n));
    Some(if starts(&["crc32"]) {
        ("crc", &["v8r"], Some(1))
    } else if starts(&["crypto.aes", "neon.pmull64"]) {
        ("aes", &["crypto"], None)
    } else if starts(&["crypto.sha1", "crypto.sha256"]) {
        ("sha2", &["crypto", "sha3"], None)
    } else if starts(&["crypto."]) {
        ("sha3", &[], None)
    } else if starts(&["neon.sqrdmlah", "neon.sqrdmlsh"]) {
        ("rdm", &[], Some(1))
    } else if starts(&["neon.vcadd.", "neon.vcmla."]) {
        ("complxnum", &[], Some(3))
    } else if starts(&["neon.sdot", "neon.udot"]) {
        ("dotprod", &[], Some(4))
    } else if starts(&["neon.frint32", "neon.frint64"]) {
        ("fptoint", &[], Some(5))
    } else if starts(&["neon.usdot", "neon.smmla", "neon.ummla", "neon.usmmla"]) {
        ("i8mm", &[], Some(6))
    } else {
        return None;
    })
}

/// Whether a word of `"target-features"` is a version of the architecture
/// that has what came with 8.`minor`: 9.x has what 8.(x + 5) has.
fn version_has(word: &str, minor: u32) -> bool {
    let (word, more) = match word.strip_prefix("v9") {
        Some(rest) => (rest, 5),
        None => (word.strip_prefix("v8").unwrap_or(""), 0),
    };
    let own =
        word.strip_suffix('a').and_then(|x| if x.is_empty() { Some(0) } else { x.strip_prefix('.')?.parse().ok() });
    own.is_some_and(|x: u32| x + more >= minor)
}

/// The registers of a list of vectors, which must follow each other: those
/// a call overwrites and that carry no argument.
const LIST: [&str; 4] = ["v16", "v17", "v18", "v19"];

/// A value of LLVM in a register of vectors.
#[derive(Clone, Copy, Debug)]
struct Register {
    /// Its type in the IR: a vector whose low half holds one of 8 bytes, or
    /// a float for a value alone.
    ty: Type,
    /// Its elements and their size in bits.
    n: u32,
    bits: u32,
    /// Whether it is a value alone, or a vector of one element.
    scalar: bool,
}

impl Register {
    fn letter(self) -> char {
        match self.bits {
            8 => 'b',
            16 => 'h',
            32 => 's',
            64 => 'd',
            _ => 'q',
        }
    }

    /// The elements as the assembler writes them: `8h`.
    fn shape(self) -> String {
        format!("{}{}", self.n, self.letter())
    }
}

impl Fx<'_, '_> {
    /// How a value of a type is in a register of vectors.
    fn register_of(&self, name: &str, ty: &Ty) -> Result<Register, Error> {
        if let Some((vt, n)) = self.vector_lanes(ty) {
            let bits = 128 / vt.lanes();
            return Ok(Register { ty: vt, n: n as u32, bits, scalar: false });
        }
        let (one, elem) = self.lanes(ty)?;
        let bits = match self.lay().resolve(&elem)? {
            Ty::Int(b @ (32 | 64)) => *b,
            Ty::Float => 32,
            Ty::Double => 64,
            _ => 0,
        };
        // A vector of one element of 4 bytes is not a register.
        if one != 1 || bits == 0 || bits == 32 && matches!(self.lay().resolve(ty)?, Ty::Vector(..)) {
            return err(format!("the intrinsic @{name} on {} is not supported", show(ty)));
        }
        Ok(Register { ty: if bits == 32 { Type::F32 } else { Type::F64 }, n: 1, bits, scalar: true })
    }

    /// The elements of a value, in its register.
    fn in_register(&mut self, r: Register, v: &[Value]) -> Value {
        if r.scalar {
            return if self.ty(v[0]).is_float() { v[0] } else { self.cast(CastOp::Bitcast, v[0], r.ty) };
        }
        self.pack(r.ty, v)
    }

    fn argument(&mut self, name: &str, a: &Arg) -> Result<(Register, Value), Error> {
        let r = self.register_of(name, &a.ty)?;
        let v = self.operand(&a.ty, &a.value)?;
        Ok((r, self.in_register(r, &v)))
    }

    /// The elements of a value of type `ty` from its register.
    fn register_elements(&mut self, ty: &Ty, r: Register, v: Value) -> Result<Vec<Value>, Error> {
        if !r.scalar {
            return Ok(self.unpack_n(v, r.n as usize));
        }
        let t = self.leaves(ty)?[0].ty;
        Ok(vec![if t.is_float() { v } else { self.cast(CastOp::Bitcast, v, t) }])
    }

    /// An intrinsic of AArch64: `name` is the whole name.
    pub(crate) fn arm_intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let own = name.strip_prefix("llvm.aarch64.").unwrap_or(name);
        if let Some((extension, others, version)) = extension(own)
            && !self.arm_has(extension, others, version)
        {
            return err(format!("the intrinsic @{name} in a function that is not made for the extension {extension}"));
        }
        if let Some((form, instruction)) = find(own) {
            return self.arm_instruction(name, instruction, form, ret, args);
        }
        let parts: Vec<&str> = own.split('.').collect();
        match parts[..] {
            [crc @ ("crc32b" | "crc32h" | "crc32w" | "crc32x" | "crc32cb" | "crc32ch" | "crc32cw" | "crc32cx")]
                if args.len() == 2 =>
            {
                let (sum, x) = (self.arg1(&args[0])?, self.arg1(&args[1])?);
                let letter = if crc.ends_with('x') { 'x' } else { 'w' };
                self.arm_integers(format!("{crc} %w0, %w1, %{letter}2"), Type::I32, &[sum, x])
            }
            // By zero they give zero.
            [op @ ("udiv" | "sdiv"), "i32" | "i64"] if args.len() == 2 => {
                let (x, y) = (self.arg1(&args[0])?, self.arg1(&args[1])?);
                let t = self.ty(x);
                let w = if t == Type::I64 { 'x' } else { 'w' };
                self.arm_integers(format!("{op} %{w}0, %{w}1, %{w}2"), t, &[x, y])
            }
            [cls @ ("cls" | "cls64")] if args.len() == 1 => {
                let x = self.arg1(&args[0])?;
                let w = if cls == "cls64" { 'x' } else { 'w' };
                let t = self.ty(x);
                let r = self.arm_integers(format!("cls %{w}0, %{w}1"), t, &[x])?;
                Ok(vec![self.resize(r[0], Type::I32)])
            }
            // One lane of the last vector, by a number.
            ["neon", op @ ("sqdmulh" | "sqrdmulh"), "lane" | "laneq", ..] if args.len() == 3 => {
                let v = self.operand(&args[1].ty, &args[1].value)?;
                let Some(k) = self.const_arg(&args[2]).and_then(|k| v.get(usize::try_from(k).ok()?).copied()) else {
                    return err(format!("@{name} of a lane that is not a constant"));
                };
                let (r, x) = self.argument(name, &args[0])?;
                let y = self.pack(r.ty, &vec![k; r.n as usize]);
                let s = r.shape();
                let v = self.arm_vectors(format!("{op} %0.{s}, %1.{s}, %2.{s}"), r.ty, &[x, y]);
                self.register_elements(ret, r, v)
            }
            ["neon", op, ..] if op.len() == 4 && (op.starts_with("tbl") || op.starts_with("tbx")) => {
                self.arm_table(name, op, ret, args)
            }
            ["neon", op, ..] if op.starts_with("ld") || op.starts_with("st") => self.arm_list(name, op, ret, args),
            ["neon", op, ..] if args.len() == 1 && (op.ends_with('v')) => self.arm_across(name, op, ret, &args[0]),
            _ => err(format!("the intrinsic @{name} is not supported")),
        }
    }

    /// Whether the function may use an extension (see [`extension`]): the
    /// last word that tells wins. A processor with a name may have any,
    /// which only LLVM knows, but for those the words take away.
    fn arm_has(&self, extension: &str, others: &[&str], version: Option<u32>) -> bool {
        let text = self.lf.string_attr(self.cx.m, "target-features").unwrap_or("");
        let told = text.split(',').rev().find_map(|word| {
            let (on, name) = (word.starts_with('+'), word.get(1..)?);
            let brings = others.contains(&name) || version.is_some_and(|v| version_has(name, v));
            (name == extension || on && brings).then_some(on)
        });
        let cpu = self.lf.string_attr(self.cx.m, "target-cpu").unwrap_or("");
        told.unwrap_or(!matches!(cpu, "" | "generic"))
    }

    /// A statement on general registers: the result, then the operands.
    fn arm_integers(&mut self, text: String, ret: Type, from: &[Value]) -> Result<Vec<Value>, Error> {
        let mut t = Text::default();
        t.push(AsmOperand::Out { ty: ret, place: AsmPlace::Class(AsmClass::Int), early: false });
        for &value in from {
            t.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Int) });
        }
        t.lines.push(text);
        Ok(self.statement(t))
    }

    /// A statement on registers of vectors: the result, then the operands.
    fn arm_vectors(&mut self, text: String, ret: Type, from: &[Value]) -> Value {
        let mut t = Text::default();
        t.push(AsmOperand::Out { ty: ret, place: AsmPlace::Class(AsmClass::Vector), early: false });
        for &value in from {
            t.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Vector) });
        }
        t.lines.push(text);
        self.statement(t)[0]
    }

    /// The number that an instruction holds: an `i32`, or a vector of it.
    fn arm_number(&mut self, name: &str, a: &Arg) -> Result<i128, Error> {
        let n = match self.const_arg(a) {
            Some(n) => Some(n),
            None => {
                let v = self.operand(&a.ty, &a.value)?;
                let v: Vec<Option<u64>> = v.into_iter().map(|v| self.constant_bits(v)).collect();
                v[0].filter(|_| v.iter().all(|x| *x == v[0])).map(i128::from)
            }
        };
        n.map_or_else(|| err(format!("@{name} by a number that is not a constant")), Ok)
    }

    /// An instruction of [`TABLE`].
    fn arm_instruction(
        &mut self,
        name: &str,
        instruction: &str,
        form: Form,
        ret: &Ty,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        let (tied, turn) = match form {
            Form::Plain | Form::Bytes => (false, None),
            Form::Tied => (true, None),
            Form::Rotated(n) => (false, Some(n)),
            Form::TiedRotated(n) => (true, Some(n)),
        };
        let write = |r: Register, n: usize| -> String {
            // The registers of 16 bytes of SHA: a name for the hash, and
            // the elements of the words.
            let whole = match instruction {
                "sha1c" | "sha1m" | "sha1p" => n == 0,
                "sha256h" | "sha256h2" | "sha512h" | "sha512h2" => n <= 2,
                _ => false,
            };
            match () {
                () if whole && !r.scalar => format!("%q{n}"),
                () if form == Form::Bytes => format!("%{n}.16b"),
                // The product of two polynomials of 64 bits.
                () if instruction == "pmull" && r.n == 16 && args.iter().all(|a| a.ty == Ty::Int(64)) => {
                    format!("%{n}.1q")
                }
                () if r.scalar && (instruction == "pmull" || instruction.ends_with("lp")) => {
                    format!("%{n}.1{}", r.letter())
                }
                () if r.scalar => format!("%{}{n}", r.letter()),
                () => format!("%{n}.{}", r.shape()),
            }
        };
        // A conversion of a float alone gives a general register, of any
        // size, unless a number says where the point is.
        let to_general = instruction.starts_with("fcvt")
            && instruction != "fcvtxn"
            && args.len() == 1
            && matches!(self.lay().resolve(ret)?, Ty::Int(32 | 64));
        let mut t = Text::default();
        let mut words = vec![];
        let to = if to_general {
            let ty = self.scalar(ret)?.ty();
            t.push(AsmOperand::Out { ty, place: AsmPlace::Class(AsmClass::Int), early: false });
            words.push(if ty == Type::I64 { "%x0" } else { "%w0" }.to_string());
            None
        } else {
            let r = self.register_of(name, ret)?;
            t.push(AsmOperand::Out { ty: r.ty, place: AsmPlace::Class(AsmClass::Vector), early: false });
            words.push(write(r, 0));
            Some(r)
        };
        for (i, a) in args.iter().enumerate() {
            let number = i > 0
                && i + 1 == args.len()
                && (instruction.ends_with("rn")
                    || instruction.ends_with("run")
                    || matches!(instruction, "sli" | "sri" | "xar" | "sqshlu")
                    || name.contains(".vcvtfx")
                    || name.contains(".vcvtfp"));
            if number {
                words.push(format!("#{}", self.arm_number(name, a)?));
                continue;
            }
            let (r, value) = self.argument(name, a)?;
            if i == 0 && tied {
                if to.is_none_or(|to| to.ty != r.ty) {
                    return err(format!("the intrinsic @{name} on {} is not supported", show(&a.ty)));
                }
                t.push(AsmOperand::Tied { value, to: 0 });
                continue;
            }
            let n = t.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Vector) });
            words.push(write(r, n));
        }
        if let Some(n) = turn {
            words.push(format!("#{n}"));
        }
        t.lines.push(format!("{instruction} {}", words.join(", ")));
        let v = self.statement(t)[0];
        match to {
            None => Ok(vec![v]),
            Some(r) => self.register_elements(ret, r, v),
        }
    }

    /// `tbl` and `tbx`: bytes of one to four vectors, by their numbers.
    fn arm_table(&mut self, name: &str, op: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let r = self.register_of(name, ret)?;
        let mut t = Text::default();
        t.push(AsmOperand::Out { ty: r.ty, place: AsmPlace::Class(AsmClass::Vector), early: true });
        let (keep, args) = if op.starts_with("tbx") { args.split_at(1) } else { args.split_at(0) };
        let Some((index, table)) = args.split_last().filter(|(_, t)| (1..=4).contains(&t.len())) else {
            return err(format!("@{name}: unexpected arguments"));
        };
        if let [a] = keep {
            let (_, value) = self.argument(name, a)?;
            t.push(AsmOperand::Tied { value, to: 0 });
        }
        for (a, place) in table.iter().zip(LIST) {
            let (_, value) = self.argument(name, a)?;
            t.push(AsmOperand::In { value, place: AsmPlace::Fixed(place.into()) });
        }
        let (_, value) = self.argument(name, index)?;
        let n = t.push(AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Vector) });
        let list: Vec<String> = LIST[..table.len()].iter().map(|v| format!("{v}.16b")).collect();
        let s = r.shape();
        t.lines.push(format!("{} %0.{s}, {{{}}}, %{n}.{s}", &op[..3], list.join(", ")));
        let v = self.statement(t)[0];
        self.register_elements(ret, r, v)
    }

    /// The reads and the writes of several vectors: `ld2` to `ld4` and `st2`
    /// to `st4`, which take the elements of each in turn, `ld1x2` and the
    /// others, one vector after the other, `ld2r`, the same element
    /// everywhere, and `ld2lane`, one element of each.
    fn arm_list(&mut self, name: &str, op: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let unknown = || err(format!("the intrinsic @{name} is not supported"));
        let load = op.starts_with("ld");
        let (count, base, lane) = match op.as_bytes() {
            [_, _, b'1', b'x', n @ b'2'..=b'4'] => (n - b'0', &op[..3], false),
            [_, _, n @ b'2'..=b'4'] => (n - b'0', op, false),
            [_, _, n @ b'2'..=b'4', b'r'] if load => (n - b'0', op, false),
            [_, _, n @ b'2'..=b'4', b'l', b'a', b'n', b'e'] => (n - b'0', &op[..3], true),
            _ => return unknown(),
        };
        let count = usize::from(count);
        let vectors = if load && !lane { 0 } else { count };
        if args.len() != vectors + usize::from(lane) + 1 {
            return unknown();
        }
        let types: Vec<Ty> = if load {
            match self.lay().resolve(ret)? {
                Ty::Struct(fields, _) if fields.len() == count => fields.clone(),
                _ => return unknown(),
            }
        } else {
            args[..count].iter().map(|a| a.ty.clone()).collect()
        };
        let r = self.register_of(name, &types[0])?;
        let mut t = Text { memory: true, volatile: !load, ..Text::default() };
        if load {
            for place in &LIST[..count] {
                t.push(AsmOperand::Out { ty: r.ty, place: AsmPlace::Fixed(place.to_string()), early: false });
            }
        }
        for (i, a) in args[..vectors].iter().enumerate() {
            let (_, value) = self.argument(name, a)?;
            t.push(match load {
                true => AsmOperand::Tied { value, to: i as u32 },
                false => AsmOperand::In { value, place: AsmPlace::Fixed(LIST[i].into()) },
            });
        }
        let addr = self.arg1(&args[args.len() - 1])?;
        let at = t.push(AsmOperand::Mem { addr, offset: 0 });
        let (shape, index) = if lane {
            let Some(k) = self.const_arg(&args[vectors]).filter(|k| (0..i128::from(r.n)).contains(k)) else {
                return err(format!("@{name} of a lane that is not a constant"));
            };
            (r.letter().to_string(), format!("[{k}]"))
        } else {
            (format!("{}{}", r.n, r.letter()), String::new())
        };
        // Vectors of one element are read one after the other.
        let base = if r.n == 1 && !lane && !base.ends_with('r') { format!("{}1", &base[..2]) } else { base.into() };
        let list: Vec<String> = LIST[..count].iter().map(|v| format!("{v}.{shape}")).collect();
        t.lines.push(format!("{base} {{{}}}{index}, %{at}", list.join(", ")));
        let values = self.statement(t);
        let mut out = vec![];
        for (ty, v) in types.iter().zip(values).filter(|_| load) {
            out.extend(self.register_elements(ty, r, v)?);
        }
        Ok(out)
    }

    /// The sum, the smallest or the greatest of the elements of a vector.
    fn arm_across(&mut self, name: &str, op: &str, ret: &Ty, a: &Arg) -> Result<Vec<Value>, Error> {
        let (r, x) = self.argument(name, a)?;
        let to = self.leaves(ret)?[0].ty;
        let s = r.shape();
        let float = |b: u32| if b == 32 { Type::F32 } else { Type::F64 };
        if r.scalar || !matches!(self.lay().resolve(ret)?, Ty::Int(32 | 64) | Ty::Float | Ty::Double) {
            return err(format!("the intrinsic @{name} on {} is not supported", show(&a.ty)));
        }
        if to.is_float() {
            // Two by two: `((a + b) + (c + d))`.
            let pair = match op {
                "faddv" => "faddp",
                "fmaxv" => "fmaxp",
                "fminv" => "fminp",
                "fmaxnmv" => "fmaxnmp",
                "fminnmv" => "fminnmp",
                _ => return err(format!("the intrinsic @{name} is not supported")),
            };
            if r.bits < 32 || float(r.bits) != to {
                return err(format!("the intrinsic @{name} on {} is not supported", show(&a.ty)));
            }
            let x = match r.n {
                4 => self.arm_vectors(format!("{pair} %0.4s, %1.4s, %1.4s"), r.ty, &[x]),
                _ => x,
            };
            let text = if to == Type::F32 { format!("{pair} %s0, %1.2s") } else { format!("{pair} %d0, %1.2d") };
            return Ok(vec![self.arm_vectors(text, to, &[x])]);
        }
        let signed = op.starts_with('s');
        if !matches!(r.ty.lane(), Some(Lane::I8 | Lane::I16 | Lane::I32 | Lane::I64)) {
            return err(format!("the intrinsic @{name} on {} is not supported", show(&a.ty)));
        }
        if r.n == 2 {
            // No instruction takes two elements.
            let v = self.operand(&a.ty, &a.value)?;
            let [mut p, mut q] = v[..] else { return err(format!("@{name}: unexpected arguments")) };
            if op.ends_with("lv") {
                let cast = |fx: &mut Self, x| if signed { fx.sresize(x, to) } else { fx.resize(x, to) };
                (p, q) = (cast(self, p), cast(self, q));
            }
            let less = match op {
                "saddv" | "uaddv" | "saddlv" | "uaddlv" => {
                    let sum = self.bin(BinOp::Add, p, q);
                    return Ok(vec![if self.ty(sum) == to { sum } else { self.sresize(sum, to) }]);
                }
                "smaxv" => ICond::Sgt,
                "umaxv" => ICond::Ugt,
                "sminv" => ICond::Slt,
                "uminv" => ICond::Ult,
                _ => return err(format!("the intrinsic @{name} is not supported")),
            };
            let c = self.icmp(less, p, q);
            let r = self.select(c, p, q);
            return Ok(vec![if self.ty(r) == to { r } else { self.resize(r, to) }]);
        }
        let (instruction, bits) = match op {
            "saddlv" | "uaddlv" => (op, 2 * r.bits),
            "saddv" | "uaddv" => ("addv", r.bits),
            "smaxv" | "umaxv" | "sminv" | "uminv" => (op, r.bits),
            _ => return err(format!("the intrinsic @{name} is not supported")),
        };
        let wide = Register { ty: r.ty, n: 1, bits, scalar: true };
        // The register keeps zeros above the sum: the sign is written here.
        let v = self.arm_vectors(format!("{instruction} %{}0, %1.{s}", wide.letter()), float(bits.max(32)), &[x]);
        let v = self.cast(CastOp::Bitcast, v, if bits == 64 { Type::I64 } else { Type::I32 });
        let v = if signed && bits < 32 { self.sext_in(v, bits) } else { v };
        Ok(vec![if self.ty(v) == to {
            v
        } else if signed {
            self.sresize(v, to)
        } else {
            self.resize(v, to)
        }])
    }
}
