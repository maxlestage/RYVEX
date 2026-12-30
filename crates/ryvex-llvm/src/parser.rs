//! The parser of textual LLVM IR, as LLVM 18 to 23 print it.
//!
//! Lines the translation has no use for are skipped whole: metadata
//! (`!0 = ...`) but the flags of the module, comdats, debug records
//! (`#dbg_value(...)`); of the attribute groups (`attributes #0 = ...`),
//! only their `"key"="value"` pairs and their words are kept.
//! Instructions are one per line (except `switch`), so what follows the
//! operands on the line (`, align 4`, `, !dbg !12`, `#3`) is skipped as
//! well.
//!
//! Where the debugging information is asked for ([`parse_debug`]), the
//! tokens are kept with the places of what it needs ([`crate::metadata`]),
//! and a debug record is a call of the intrinsic it replaced
//! (`llvm.dbg.value`), which older versions of LLVM write: the rest of the
//! importer has one form to pass over.

use crate::Error;
use crate::lexer::{Tok, Token, lex};
use crate::llvm::*;
use crate::metadata::{Metadata, Record};
use std::collections::HashMap;

pub fn parse(text: &str) -> Result<Module, Error> {
    parse_with(text, None)
}

/// As [`parse`], with the debugging information of the module
/// ([`Module::debug`]) when it has some ([`Metadata::exact`]).
pub fn parse_debug(text: &str, exact: bool) -> Result<Module, Error> {
    parse_with(text, Some(Metadata::new(exact)))
}

fn parse_with(text: &str, debug: Option<Metadata>) -> Result<Module, Error> {
    let toks = lex(text)?;
    let (pairs, flags) = (HashMap::new(), vec![]);
    let mut p = Parser { toks, pos: 0, module: Module::default(), pairs, flags, nesting: 0, debug };
    p.module()?;
    let flags = p.flags.iter().filter_map(|n| p.pairs.get(n).cloned()).collect();
    p.module.flags = flags;
    if let Some(mut debug) = p.debug.filter(|d| !d.units.is_empty()) {
        debug.toks = p.toks;
        p.module.debug = Some(std::sync::Arc::new(debug));
    }
    Ok(p.module)
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    module: Module,
    /// The nodes of metadata of the form `!{i32 K, !"name", value}`, a
    /// string or an integer, by their names: the flags of the module are
    /// among them.
    pairs: HashMap<String, (String, String)>,
    /// The nodes `!llvm.module.flags` names.
    flags: Vec<String>,
    /// How many types and constants it is in ([`MAX_NESTING`]).
    nesting: u32,
    /// The places of the debugging information, where it is asked for.
    debug: Option<Metadata>,
}

/// The words that start a constant (and so end a list of attributes).
const VALUE_WORDS: &[&str] = &[
    "true",
    "false",
    "null",
    "undef",
    "poison",
    "zeroinitializer",
    "none",
    "splat",
    "blockaddress",
    "dso_local_equivalent",
    "no_cfi",
    "asm",
    "getelementptr",
    "trunc",
    "zext",
    "sext",
    "fptrunc",
    "fpext",
    "fptoui",
    "fptosi",
    "uitofp",
    "sitofp",
    "ptrtoint",
    "ptrtoaddr",
    "inttoptr",
    "bitcast",
    "addrspacecast",
    "add",
    "sub",
    "mul",
    "xor",
    "shl",
    "and",
    "or",
    "lshr",
    "ashr",
    "icmp",
    "fcmp",
    "select",
    "extractelement",
    "insertelement",
    "shufflevector",
    "ptrauth",
];

const CAST_OPS: &[&str] = &[
    "trunc",
    "zext",
    "sext",
    "fptrunc",
    "fpext",
    "fptoui",
    "fptosi",
    "uitofp",
    "sitofp",
    "ptrtoint",
    "ptrtoaddr",
    "inttoptr",
    "bitcast",
    "addrspacecast",
];

const BIN_OPS: &[&str] = &[
    "add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "shl", "lshr", "ashr", "and", "or", "xor", "fadd", "fsub",
    "fmul", "fdiv", "frem",
];

/// Flags of instructions, which change nothing here but `contract` (and
/// `fast`, which has it) on `fmul`, `fadd` and `fsub` (see
/// [`crate::contract`]), and `nsw` and `nuw` on `add`, `sub`, `mul` and
/// `shl` (see [`ryvex_ir::Wrap`]).
const FLAGS: &[&str] = &[
    "nuw", "nsw", "exact", "disjoint", "nneg", "samesign", "fast", "nnan", "ninf", "nsz", "arcp", "contract", "afn",
    "reassoc", "inbounds", "nusw", "tail", "musttail", "notail",
];

/// The flags of an instruction that count ([`FLAGS`]).
#[derive(Clone, Copy, Default)]
struct Flags {
    contract: bool,
    nsw: bool,
    nuw: bool,
}

/// The width of an integer type, `iN`, or of a type of bytes of LLVM 23,
/// `bN`: those may hold parts of a pointer, which is an integer here.
fn is_int_type(s: &str) -> Option<u32> {
    s.strip_prefix(['i', 'b'])
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|r| r.parse().ok())
}

fn is_type_word(s: &str) -> bool {
    is_int_type(s).is_some()
        || matches!(
            s,
            "void"
                | "half"
                | "bfloat"
                | "float"
                | "double"
                | "x86_fp80"
                | "fp128"
                | "ppc_fp128"
                | "ptr"
                | "label"
                | "metadata"
                | "token"
                | "x86_amx"
                | "x86_mmx"
                | "target"
        )
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    fn peek_at(&self, k: usize) -> Option<&Tok> {
        self.toks.get(self.pos + k).map(|t| &t.tok)
    }

    fn line(&self) -> u32 {
        self.toks.get(self.pos).or(self.toks.last()).map_or(0, |t| t.line)
    }

    fn next(&mut self) -> Result<Tok, Error> {
        match self.toks.get(self.pos) {
            Some(t) => {
                self.pos += 1;
                Ok(t.tok.clone())
            }
            None => Err(Error::new(self.line(), "unexpected end of file")),
        }
    }

    fn err<T>(&self, msg: impl Into<String>) -> Result<T, Error> {
        Err(Error::new(self.line(), msg))
    }

    fn unexpected<T>(&self, what: &str) -> Result<T, Error> {
        match self.peek() {
            Some(t) => self.err(format!("expected {what}, found {}", show(t))),
            None => self.err(format!("expected {what}, found the end of the file")),
        }
    }

    fn is_punct(&self, c: char) -> bool {
        self.peek() == Some(&Tok::Punct(c))
    }

    fn eat_punct(&mut self, c: char) -> bool {
        if self.is_punct(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, c: char) -> Result<(), Error> {
        if self.eat_punct(c) { Ok(()) } else { self.unexpected(&format!("`{c}`")) }
    }

    fn is_ident(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(x)) if x == s)
    }

    fn eat_ident(&mut self, s: &str) -> bool {
        if self.is_ident(s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self, s: &str) -> Result<(), Error> {
        if self.eat_ident(s) { Ok(()) } else { self.unexpected(&format!("`{s}`")) }
    }

    fn ident(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Ident(s)) => Some(s),
            _ => None,
        }
    }

    /// Skips every token of the line of the current token.
    fn skip_line(&mut self) {
        let line = self.line();
        while self.toks.get(self.pos).is_some_and(|t| t.line == line) {
            self.pos += 1;
        }
    }

    /// The `, align N` of a load or a store, among the tokens left on its
    /// line (after its ordering, before its metadata); 0 without one.
    fn access_align(&self) -> u64 {
        let Some(line) = self.pos.checked_sub(1).and_then(|p| self.toks.get(p)).map(|t| t.line) else { return 0 };
        let rest: Vec<&Tok> = self.toks[self.pos..].iter().take_while(|t| t.line == line).map(|t| &t.tok).collect();
        rest.windows(3)
            .find_map(|w| match w {
                [Tok::Punct(','), Tok::Ident(a), Tok::Int(n)] if a == "align" => n.parse().ok(),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Whether the rest of the instruction, on the line of the token before,
    /// has this word, or this string.
    fn on_line(&self, word: &str) -> bool {
        let Some(line) = self.pos.checked_sub(1).and_then(|p| self.toks.get(p)).map(|t| t.line) else { return false };
        let mut rest = self.toks[self.pos..].iter().take_while(|t| t.line == line);
        rest.any(|t| match &t.tok {
            Tok::Ident(w) => w == word,
            Tok::Str(s) => s.as_slice() == word.as_bytes(),
            _ => false,
        })
    }

    /// Skips the tokens left on `line`.
    fn finish_line(&mut self, line: u32) {
        while self.toks.get(self.pos).is_some_and(|t| t.line == line) {
            self.pos += 1;
        }
    }

    /// Skips a balanced group starting at `(`, `[`, `{` or `<`.
    fn skip_group(&mut self) -> Result<(), Error> {
        let mut depth = 0i32;
        loop {
            match self.next()? {
                Tok::Punct('(' | '[' | '{' | '<') => depth += 1,
                Tok::Punct(')' | ']' | '}' | '>') => depth -= 1,
                _ => {}
            }
            if depth <= 0 {
                return Ok(());
            }
        }
    }

    /// The group after `addrspace`: the module keeps the first number that is
    /// not 0, or the name of one.
    fn address_space(&mut self) -> Result<(), Error> {
        let space = match self.peek_at(1) {
            Some(Tok::Int(n)) if n == "0" => None,
            Some(Tok::Int(n)) => Some(n.clone()),
            _ => Some("?".into()),
        };
        self.module.address_space = self.module.address_space.take().or(space);
        self.skip_group()
    }

    fn int(&mut self) -> Result<i128, Error> {
        match self.next()? {
            Tok::Int(s) => match crate::consts::integer(&s) {
                Some(Const::Int(n)) => Ok(n),
                _ => self.err("bad integer"),
            },
            t => self.err(format!("expected an integer, found {}", show(&t))),
        }
    }

    fn module(&mut self) -> Result<(), Error> {
        while let Some(t) = self.peek().cloned() {
            match t {
                Tok::Ident(w) if w == "target" => {
                    self.pos += 1;
                    let which = self.ident().map(str::to_string);
                    self.pos += 1;
                    if self.eat_punct('=')
                        && let Some(Tok::Str(s)) = self.peek().cloned()
                    {
                        let s = String::from_utf8_lossy(&s).into_owned();
                        match which.as_deref() {
                            Some("datalayout") => self.module.datalayout = Some(s),
                            Some("triple") => self.module.triple = Some(s),
                            _ => {}
                        }
                    }
                    self.skip_line();
                }
                Tok::Ident(w) if w == "module" => {
                    self.pos += 1;
                    self.expect_ident("asm")?;
                    // `(target_features: "+avx", ...)`, since LLVM 23: what
                    // its assembler may read there. That of RYVEX reads all
                    // it knows.
                    if self.is_punct('(') {
                        self.skip_group()?;
                    }
                    // One string for each line of the text, since LLVM 23.
                    let Some(Tok::Str(_)) = self.peek() else { return self.unexpected("the text of `module asm`") };
                    while let Some(Tok::Str(s)) = self.peek() {
                        if !s.is_empty() {
                            let s = ryvex_asm::file::text(s);
                            self.module.module_asm.push(s);
                        }
                        self.pos += 1;
                    }
                }
                Tok::Ident(w) if w == "define" || w == "declare" => self.function(w == "define")?,
                Tok::Ident(w) if w == "attributes" && matches!(self.peek_at(1), Some(Tok::Hash(_))) => {
                    self.attribute_group()?
                }
                Tok::Local(name) => {
                    self.pos += 1;
                    self.expect_punct('=')?;
                    self.expect_ident("type")?;
                    let ty = if self.eat_ident("opaque") { Ty::Opaque } else { self.ty()? };
                    self.module.types.insert(name, ty);
                }
                Tok::Global(name) => self.global(name)?,
                Tok::Meta(name) if !name.is_empty() => self.metadata(name),
                // `$name = comdat any`: how the linker chooses among the
                // definitions of several objects.
                Tok::Comdat(name) => {
                    self.pos += 1;
                    self.expect_punct('=')?;
                    self.expect_ident("comdat")?;
                    let Tok::Ident(selection) = self.next()? else {
                        return self.err(format!("${name}: no selection"));
                    };
                    self.module.comdats.insert(name, selection);
                }
                // source_filename, attributes, summaries,
                // uselistorder...
                _ => self.skip_line(),
            }
        }
        Ok(())
    }

    // --- Types -----------------------------------------------------------------

    /// Reads a type or a constant, by `piece`, that others may hold.
    fn nested<T>(&mut self, piece: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        if self.nesting >= MAX_NESTING {
            return self.err("types or constants nested too deep");
        }
        self.nesting += 1;
        let r = piece(self);
        self.nesting -= 1;
        r
    }

    fn ty(&mut self) -> Result<Ty, Error> {
        self.nested(Self::ty_within)
    }

    fn ty_within(&mut self) -> Result<Ty, Error> {
        let mut ty = match self.next()? {
            Tok::Ident(w) => {
                if let Some(n) = is_int_type(&w) {
                    Ty::Int(n)
                } else {
                    match w.as_str() {
                        "void" => Ty::Void,
                        "half" => Ty::Half,
                        "bfloat" => Ty::BFloat,
                        "float" => Ty::Float,
                        "double" => Ty::Double,
                        "x86_fp80" => Ty::X86Fp80,
                        "fp128" => Ty::Fp128,
                        "ppc_fp128" => Ty::PpcFp128,
                        "ptr" => {
                            if self.eat_ident("addrspace") {
                                self.address_space()?;
                            }
                            Ty::Ptr
                        }
                        "label" => Ty::Label,
                        "metadata" => Ty::Metadata,
                        "token" => Ty::Token,
                        "target" => {
                            self.skip_group()?;
                            Ty::Opaque
                        }
                        _ => return self.err(format!("unknown type `{w}`")),
                    }
                }
            }
            Tok::Local(name) => Ty::Named(name),
            Tok::Punct('[') => {
                let n = self.int()? as u64;
                self.expect_ident("x")?;
                let elem = self.ty()?;
                self.expect_punct(']')?;
                Ty::Array(n, Box::new(elem))
            }
            Tok::Punct('<') => {
                if self.eat_punct('{') {
                    let fields = self.fields('}')?;
                    self.expect_punct('>')?;
                    Ty::Struct(fields, true)
                } else {
                    if self.is_ident("vscale") {
                        return self.err(
                            "scalable vectors are not supported: compile for the base ISA (-march=rv64gc, -march=armv8-a)",
                        );
                    }
                    let n = self.int()? as u64;
                    self.expect_ident("x")?;
                    let elem = self.ty()?;
                    self.expect_punct('>')?;
                    Ty::Vector(n, Box::new(elem))
                }
            }
            Tok::Punct('{') => Ty::Struct(self.fields('}')?, false),
            t => return self.err(format!("expected a type, found {}", show(&t))),
        };
        loop {
            if self.eat_punct('*') {
                ty = Ty::Ptr;
            } else if self.is_punct('(') && self.starts_type_list() {
                self.pos += 1;
                let (params, varargs) = self.type_list()?;
                ty = Ty::Func(Box::new(ty), params, varargs);
            } else {
                return Ok(ty);
            }
        }
    }

    /// Whether the `(` at the current token opens a list of types (of a
    /// function type), not of values.
    fn starts_type_list(&self) -> bool {
        match self.peek_at(1) {
            Some(Tok::Punct(')')) | Some(Tok::Ellipsis) | Some(Tok::Punct('{' | '[' | '<')) => true,
            Some(Tok::Local(_)) => true,
            Some(Tok::Ident(w)) => is_type_word(w),
            _ => false,
        }
    }

    fn type_list(&mut self) -> Result<(Vec<Ty>, bool), Error> {
        let mut params = vec![];
        let mut varargs = false;
        while !self.eat_punct(')') {
            if self.peek() == Some(&Tok::Ellipsis) {
                self.pos += 1;
                varargs = true;
                continue;
            }
            params.push(self.ty()?);
            // Attributes may follow in function types of calls.
            while let Some(w) = self.ident() {
                if is_type_word(w) {
                    break;
                }
                self.pos += 1;
                if self.is_punct('(') {
                    self.skip_group()?;
                }
            }
            self.eat_punct(',');
        }
        Ok((params, varargs))
    }

    fn fields(&mut self, close: char) -> Result<Vec<Ty>, Error> {
        let mut fields = vec![];
        while !self.eat_punct(close) {
            fields.push(self.ty()?);
            if !self.eat_punct(',') {
                self.expect_punct(close)?;
                break;
            }
        }
        Ok(fields)
    }

    // --- Constants and operands --------------------------------------------------

    fn typed_const(&mut self) -> Result<(Ty, Const), Error> {
        let ty = self.ty()?;
        let c = self.constant(&ty)?;
        Ok((ty, c))
    }

    fn const_list(&mut self, close: char) -> Result<Vec<(Ty, Const)>, Error> {
        let mut items = vec![];
        while !self.eat_punct(close) {
            items.push(self.typed_const()?);
            if !self.eat_punct(',') {
                self.expect_punct(close)?;
                break;
            }
        }
        Ok(items)
    }

    fn constant(&mut self, ty: &Ty) -> Result<Const, Error> {
        self.nested(|p| p.constant_within(ty))
    }

    fn constant_within(&mut self, ty: &Ty) -> Result<Const, Error> {
        let line = self.line();
        Ok(match self.next()? {
            Tok::Int(s) => {
                let x = crate::consts::integer(&s).ok_or_else(|| Error::new(line, "bad integer"))?;
                match (x, ty) {
                    (Const::Int(x), Ty::Float | Ty::Double | Ty::Half) => Const::Float(x as f64),
                    // A number of 128 bits written without its sign.
                    (Const::Words(w), Ty::Int(..=128)) => match w[..] {
                        [lo, hi, 0] => Const::Int((u128::from(hi) << 64 | u128::from(lo)) as i128),
                        _ => return Err(Error::new(line, "bad integer")),
                    },
                    (x, _) => x,
                }
            }
            Tok::Float(s) => {
                crate::consts::float(&s, ty).ok_or_else(|| Error::new(line, format!("bad float `{s}`")))?
            }
            // `f0x...`: the bits of a float in the format of its own type;
            // `+inf`, `-nan(0x12)`: those of what is no number.
            Tok::HexFloat(s) if s.starts_with(['f', '+', '-']) => {
                let bits = match s.strip_prefix("f0x") {
                    Some(digits) => u128::from_str_radix(digits, 16).ok(),
                    None => crate::consts::no_number(&s, ty),
                };
                let bits = bits.ok_or_else(|| Error::new(line, format!("bad `{s}`")))?;
                match ty {
                    Ty::Float => Const::Float(crate::consts::float_as_double(bits as u32)),
                    Ty::Double => Const::Float(f64::from_bits(bits as u64)),
                    Ty::X86Fp80 => Const::Int(bits as i128),
                    Ty::Half | Ty::BFloat => Const::OtherFloat(format!("f0x{bits:04X}")),
                    _ => Const::OtherFloat(s),
                }
            }
            Tok::HexFloat(s) => {
                let digits = &s[2..];
                if let (Some(bits), Ty::X86Fp80) = (digits.strip_prefix('K'), ty) {
                    // The sign and the exponent, then the significand.
                    let bits = u128::from_str_radix(bits, 16).map_err(|_| Error::new(line, format!("bad `{s}`")))?;
                    Const::Int(bits as i128)
                } else if digits.starts_with(['K', 'L', 'M', 'H', 'R']) {
                    Const::OtherFloat(s)
                } else {
                    let bits = u64::from_str_radix(digits, 16).map_err(|_| Error::new(line, format!("bad `{s}`")))?;
                    Const::Float(f64::from_bits(bits))
                }
            }
            Tok::Global(name) => Const::Global(name),
            Tok::CStr(bytes) => Const::Bytes(bytes),
            Tok::Punct('{') => Const::Aggregate(self.const_list('}')?),
            Tok::Punct('[') => Const::Aggregate(self.const_list(']')?),
            Tok::Punct('<') => {
                if self.eat_punct('{') {
                    let items = self.const_list('}')?;
                    self.expect_punct('>')?;
                    Const::Aggregate(items)
                } else {
                    Const::Aggregate(self.const_list('>')?)
                }
            }
            Tok::Ident(w) => match w.as_str() {
                "true" => Const::Int(1),
                "false" => Const::Int(0),
                "null" => Const::Null,
                "undef" => Const::Undef,
                "poison" => Const::Poison,
                "zeroinitializer" => Const::Zero,
                "none" => Const::None,
                "splat" => {
                    self.expect_punct('(')?;
                    let item = self.typed_const()?;
                    self.expect_punct(')')?;
                    Const::Splat(Box::new(item))
                }
                "dso_local_equivalent" | "no_cfi" => match self.next()? {
                    Tok::Global(name) => Const::Global(name),
                    _ => return self.err(format!("expected a global after `{w}`")),
                },
                "blockaddress" => {
                    self.expect_punct('(')?;
                    let f = match self.next()? {
                        Tok::Global(n) => n,
                        _ => return self.err("expected a function in blockaddress"),
                    };
                    self.expect_punct(',')?;
                    let b = match self.next()? {
                        Tok::Local(n) => n,
                        _ => return self.err("expected a block in blockaddress"),
                    };
                    self.expect_punct(')')?;
                    Const::BlockAddress(f, b)
                }
                "getelementptr" => {
                    self.const_flags()?;
                    self.expect_punct('(')?;
                    let source = self.ty()?;
                    self.expect_punct(',')?;
                    let base = self.typed_const()?;
                    let mut indices = vec![];
                    while self.eat_punct(',') {
                        // `inrange` before an index: the form of LLVM 18 and
                        // before, without the range LLVM 19 gives it.
                        if self.eat_ident("inrange") && self.is_punct('(') {
                            self.skip_group()?;
                        }
                        indices.push(self.typed_const()?);
                    }
                    self.expect_punct(')')?;
                    Const::Expr(Box::new(ConstExpr::Gep { source, base, indices }))
                }
                w if CAST_OPS.contains(&w) => {
                    self.const_flags()?;
                    self.expect_punct('(')?;
                    let value = self.typed_const()?;
                    self.expect_ident("to")?;
                    let to = self.ty()?;
                    self.expect_punct(')')?;
                    Const::Expr(Box::new(ConstExpr::Cast { op: w.to_string(), value, to }))
                }
                w if BIN_OPS.contains(&w) => {
                    self.const_flags()?;
                    self.expect_punct('(')?;
                    let a = self.typed_const()?;
                    self.expect_punct(',')?;
                    let b = self.typed_const()?;
                    self.expect_punct(')')?;
                    Const::Expr(Box::new(ConstExpr::Bin { op: w.to_string(), a, b }))
                }
                "icmp" => {
                    let Tok::Ident(cond) = self.next()? else { return self.unexpected("a condition") };
                    self.expect_punct('(')?;
                    let a = self.typed_const()?;
                    self.expect_punct(',')?;
                    let b = self.typed_const()?;
                    self.expect_punct(')')?;
                    Const::Expr(Box::new(ConstExpr::Icmp { cond, a, b }))
                }
                w => return self.err(format!("unsupported constant `{w}`")),
            },
            Tok::Local(n) => return self.err(format!("%{n} where a constant is expected")),
            t => return self.err(format!("expected a constant, found {}", show(&t))),
        })
    }

    /// Skips the flags of a constant expression (`inbounds`, `nuw`, `inrange(...)`).
    fn const_flags(&mut self) -> Result<(), Error> {
        while let Some(w) = self.ident() {
            if w == "inrange" {
                self.pos += 1;
                self.skip_group()?;
            } else if FLAGS.contains(&w) {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// The flags of a `getelementptr`: whether it promises `nusw` (or
    /// `inbounds`, which says as much) and `nuw`.
    fn gep_flags(&mut self) -> Result<(bool, bool), Error> {
        let (mut nusw, mut nuw) = (false, false);
        while let Some(w) = self.ident() {
            if w == "inrange" {
                self.pos += 1;
                self.skip_group()?;
                continue;
            }
            if !FLAGS.contains(&w) {
                break;
            }
            nusw |= matches!(w, "inbounds" | "nusw");
            nuw |= w == "nuw";
            self.pos += 1;
        }
        Ok((nusw, nuw))
    }

    fn operand(&mut self, ty: &Ty) -> Result<Operand, Error> {
        match self.peek() {
            Some(Tok::Local(n)) => {
                let n = n.clone();
                self.pos += 1;
                Ok(Operand::Local(n))
            }
            _ => Ok(Operand::Const(self.constant(ty)?)),
        }
    }

    fn typed(&mut self) -> Result<Typed, Error> {
        let ty = self.ty()?;
        let value = self.operand(&ty)?;
        Ok(Typed { ty, value })
    }

    // --- Attributes --------------------------------------------------------------

    /// Reads the attributes of a parameter, an argument or a result, up to
    /// what is neither an attribute nor `cc N`.
    fn attrs(&mut self) -> Result<ParamAttrs, Error> {
        let mut a = ParamAttrs::default();
        loop {
            match self.peek().cloned() {
                Some(Tok::Ident(w)) if !is_type_word(&w) && !VALUE_WORDS.contains(&w.as_str()) => {
                    self.pos += 1;
                    match w.as_str() {
                        "signext" => a.signext = true,
                        "zeroext" => a.zeroext = true,
                        "inreg" => a.inreg = true,
                        "align" if let Some(Tok::Int(n)) = self.peek() => {
                            a.align = n.parse().unwrap_or(0);
                            self.pos += 1;
                        }
                        "cc" if let Some(Tok::Int(n)) = self.peek() => {
                            if n != "0" {
                                a.unsupported = Some(format!("cc {n}"));
                            }
                            self.pos += 1;
                        }
                        "byval" | "sret" | "elementtype" | "inalloca" | "preallocated" if self.is_punct('(') => {
                            self.pos += 1;
                            let ty = self.ty()?;
                            self.expect_punct(')')?;
                            match w.as_str() {
                                "byval" => a.byval = Some(ty),
                                "sret" => a.sret = Some(ty),
                                "elementtype" => a.elementtype = Some(ty),
                                _ => a.unsupported = Some(w.clone()),
                            }
                        }
                        "swiftself" => a.swiftself = true,
                        "swifterror" => a.swifterror = true,
                        "noalias" => a.noalias = true,
                        "nonnull" => a.nonnull = true,
                        "swiftcc" => a.swiftcc = true,
                        "swiftasync" | "swifttailcc" | "nest" => a.unsupported = Some(w.clone()),
                        // Conventions of 32-bit x86 and ARM other than the
                        // one of the triple: where the callee pops, which
                        // registers carry what.
                        "x86_stdcallcc" | "x86_fastcallcc" | "x86_thiscallcc" | "x86_vectorcallcc"
                        | "x86_regcallcc" | "arm_apcscc" | "arm_aapcscc" => a.unsupported = Some(w.clone()),
                        "ccc" | "fastcc" | "coldcc" | "tailcc" => {}
                        // Any other convention (`preserve_mostcc`, `win64cc`,
                        // `aarch64_vector_pcs`...).
                        w if w.ends_with("cc") || w.ends_with("_pcs") => a.unsupported = Some(w.to_string()),
                        _ => {
                            if self.is_punct('(') {
                                self.skip_group()?;
                            }
                        }
                    }
                }
                Some(Tok::Str(_)) if self.peek_at(1) == Some(&Tok::Punct('=')) => self.pos += 3,
                _ => return Ok(a),
            }
        }
    }

    // --- Globals and functions -------------------------------------------------

    fn global(&mut self, name: String) -> Result<(), Error> {
        let line = self.line();
        self.pos += 1;
        self.expect_punct('=')?;
        let mut linkage = Linkage::External;
        let mut explicit_external = false;
        let mut thread_local = false;
        let mut dllimport = false;
        let (mut hidden, mut protected, mut dso_local) = (false, false, false);
        let kind = loop {
            match self.next()? {
                Tok::Ident(w) => match w.as_str() {
                    "global" | "constant" | "alias" | "ifunc" => break w,
                    "thread_local" => {
                        thread_local = true;
                        if self.is_punct('(') {
                            self.skip_group()?;
                        }
                    }
                    "addrspace" => self.address_space()?,
                    "partition" => self.skip_group()?,
                    "dllimport" => dllimport = true,
                    "hidden" => hidden = true,
                    "protected" => protected = true,
                    "dso_local" => dso_local = true,
                    w => {
                        if let Some(l) = Linkage::from_name(w) {
                            linkage = l;
                            explicit_external = matches!(l, Linkage::External | Linkage::ExternWeak);
                        }
                    }
                },
                t => return self.err(format!("unexpected {} in the definition of @{name}", show(&t))),
            }
        };
        match kind.as_str() {
            "ifunc" => return self.err(format!("@{name}: ifuncs are not supported")),
            "alias" => {
                let ty = self.ty()?;
                self.expect_punct(',')?;
                // A constant expression is written without its type.
                let aliasee = match self.peek() {
                    Some(Tok::Ident(w)) if !is_type_word(w) => (Ty::Ptr, self.constant(&Ty::Ptr)?),
                    _ => self.typed_const()?,
                };
                self.module.aliases.push(Alias { name, linkage, ty, aliasee, hidden, protected, dso_local, line });
            }
            _ => {
                self.attachments(line, &name);
                let ty = self.ty()?;
                let init = if explicit_external { None } else { Some(self.constant(&ty)?) };
                let mut align = None;
                let mut section = None;
                let mut comdat = None;
                while self.toks.get(self.pos).is_some_and(|t| t.line == line) {
                    if self.eat_ident("align") {
                        align = Some(self.int()? as u64);
                    } else if self.eat_ident("section") {
                        if let Some(Tok::Str(s)) = self.peek() {
                            section = Some(String::from_utf8_lossy(s).into_owned());
                        }
                    } else if self.eat_ident("comdat") {
                        comdat = Some(match (self.peek(), self.peek_at(1)) {
                            (Some(Tok::Punct('(')), Some(Tok::Comdat(c))) => c.clone(),
                            _ => name.clone(),
                        });
                    } else {
                        self.pos += 1;
                    }
                }
                self.module.globals.push(Global {
                    name,
                    linkage,
                    constant: kind == "constant",
                    ty,
                    init,
                    align,
                    section,
                    thread_local,
                    hidden,
                    protected,
                    dso_local,
                    dllimport,
                    comdat,
                    line,
                });
            }
        }
        self.finish_line(line);
        Ok(())
    }

    /// Keeps the places of the `!dbg !N` of a variable, on what is left of
    /// its line.
    fn attachments(&mut self, line: u32, name: &str) {
        let Some(debug) = &mut self.debug else { return };
        for (i, w) in self.toks[self.pos..].windows(2).enumerate().take_while(|(_, w)| w[1].line == line) {
            if matches!((&w[0].tok, &w[1].tok), (Tok::Meta(k), Tok::Meta(_)) if k == "dbg") {
                debug.globals.entry(name.to_string()).or_default().push((self.pos + i + 1) as u32);
            }
        }
    }

    /// `attributes #N = { ... }`: the attributes `"key"="value"` of the
    /// group, and its words.
    fn attribute_group(&mut self) -> Result<(), Error> {
        self.pos += 1;
        let Tok::Hash(n) = self.next()? else { return self.unexpected("`#`") };
        self.expect_punct('=')?;
        self.expect_punct('{')?;
        let (mut attrs, mut words) = (vec![], vec![]);
        loop {
            match self.next()? {
                Tok::Punct('}') => break,
                Tok::Str(k) => {
                    if let (Some(Tok::Punct('=')), Some(Tok::Str(v))) = (self.peek(), self.peek_at(1)) {
                        attrs.push((String::from_utf8_lossy(&k).into_owned(), String::from_utf8_lossy(v).into_owned()));
                        self.pos += 2;
                    } else {
                        // `"stackrealign"`: a key without a value.
                        attrs.push((String::from_utf8_lossy(&k).into_owned(), String::new()));
                    }
                }
                Tok::Ident(w) => words.push(w),
                _ => {}
            }
        }
        self.module.attributes.insert(n.clone(), attrs);
        self.module.attribute_words.insert(n, words);
        Ok(())
    }

    /// A line of metadata, `!name = ...`: kept when it is the list of the
    /// flags of the module, or a node that may be one of them (`!{i32 K,
    /// !"name", value}`, its value a string or an integer).
    fn metadata(&mut self, name: String) {
        let line = self.line();
        // Only a tuple, `!{...}`, can be: the others are passed over.
        let at = if matches!(self.peek_at(2), Some(Tok::Ident(d)) if d == "distinct") { 3 } else { 2 };
        if let Some(debug) = &mut self.debug {
            debug.define(&name, &self.toks, self.pos + at);
        }
        let tuple = matches!(self.peek_at(1), Some(Tok::Punct('=')))
            && matches!(self.peek_at(at), Some(Tok::Meta(m)) if m.is_empty())
            && matches!(self.peek_at(at + 1), Some(Tok::Punct('{')));
        if !tuple {
            self.skip_line();
            return;
        }
        let mut toks = vec![];
        while let Some(t) = self.toks.get(self.pos).filter(|t| t.line == line) {
            toks.push(t.tok.clone());
            self.pos += 1;
        }
        let body = match &toks[..] {
            [
                Tok::Meta(_),
                Tok::Punct('='),
                Tok::Ident(d),
                Tok::Meta(m),
                Tok::Punct('{'),
                body @ ..,
                Tok::Punct('}'),
            ] if d == "distinct" && m.is_empty() => body,
            [Tok::Meta(_), Tok::Punct('='), Tok::Meta(m), Tok::Punct('{'), body @ .., Tok::Punct('}')]
                if m.is_empty() =>
            {
                body
            }
            _ => return,
        };
        if name == "llvm.module.flags" {
            self.flags =
                body.iter().filter_map(|t| if let Tok::Meta(n) = t { Some(n.clone()) } else { None }).collect();
            return;
        }
        // The lexer reads `!"name"` as the name of a node.
        if let [Tok::Ident(_), Tok::Int(_), Tok::Punct(','), Tok::Meta(key), Tok::Punct(','), value @ ..] = body
            && !key.is_empty()
        {
            let value = match value {
                [Tok::Meta(v)] if !v.is_empty() => v.clone(),
                [Tok::Ident(_), Tok::Int(n)] => n.clone(),
                _ => return,
            };
            self.pairs.insert(name, (key.clone(), value));
        }
    }

    fn function(&mut self, define: bool) -> Result<(), Error> {
        let line = self.line();
        self.pos += 1;
        // The words before the name.
        let before = self.toks[self.pos..].iter().take_while(|t| t.line == line && !matches!(t.tok, Tok::Global(_)));
        let said = |word: &str| before.clone().any(|t| matches!(&t.tok, Tok::Ident(w) if w == word));
        let (hidden, protected, dso_local) = (said("hidden"), said("protected"), said("dso_local"));
        let mut linkage = Linkage::External;
        let mut ret_attrs = ParamAttrs::default();
        // Linkage, visibility, calling convention and attributes of the result.
        loop {
            match self.peek().cloned() {
                Some(Tok::Ident(w)) if !is_type_word(&w) => {
                    if let Some(l) = Linkage::from_name(&w) {
                        linkage = l;
                        self.pos += 1;
                    } else {
                        let a = self.attrs()?;
                        ret_attrs.signext |= a.signext;
                        ret_attrs.zeroext |= a.zeroext;
                        ret_attrs.inreg |= a.inreg;
                        ret_attrs.swiftcc |= a.swiftcc;
                        ret_attrs.unsupported = ret_attrs.unsupported.take().or(a.unsupported);
                        if self.ident().is_some_and(|w| !is_type_word(w) && Linkage::from_name(w).is_none()) {
                            // A word `attrs` stops at, such as `asm`: not a function.
                            return self.unexpected("the type of the result");
                        }
                    }
                }
                // Metadata attachments such as `!dbg !12` on declarations.
                Some(Tok::Meta(_)) => {
                    self.pos += 1;
                    if matches!(self.peek(), Some(Tok::Meta(_))) {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
        let ret = self.ty()?;
        let name = match self.next()? {
            Tok::Global(n) => n,
            t => return self.err(format!("expected the name of the function, found {}", show(&t))),
        };
        self.expect_punct('(')?;
        let mut params = vec![];
        let mut varargs = false;
        while !self.eat_punct(')') {
            if self.peek() == Some(&Tok::Ellipsis) {
                self.pos += 1;
                varargs = true;
                continue;
            }
            let ty = self.ty()?;
            let attrs = self.attrs()?;
            let pname = match self.peek() {
                Some(Tok::Local(n)) => {
                    let n = n.clone();
                    self.pos += 1;
                    Some(n)
                }
                _ => None,
            };
            params.push(Param { ty, attrs, name: pname });
            if !self.eat_punct(',') {
                self.expect_punct(')')?;
                break;
            }
        }
        let mut blocks = vec![];
        let mut personality = None;
        let mut section = None;
        let mut code_align = 0;
        let (mut attr_groups, mut string_attrs, mut attr_words) = (vec![], vec![], vec![]);
        if define {
            // Function attributes, section, comdat, personality... up to `{`.
            while !self.is_punct('{') {
                match self.peek() {
                    None => return self.err(format!("@{name}: no body")),
                    Some(Tok::Hash(n)) => attr_groups.push(n.clone()),
                    Some(Tok::Meta(k)) if k == "dbg" && matches!(self.peek_at(1), Some(Tok::Meta(_))) => {
                        if let Some(debug) = &mut self.debug {
                            debug.functions.insert(name.clone(), self.pos as u32 + 1);
                        }
                    }
                    Some(Tok::Ident(w)) => {
                        if let ("section", Some(Tok::Str(s))) = (w.as_str(), self.peek_at(1)) {
                            section = Some(String::from_utf8_lossy(s).into_owned());
                        }
                        if let ("align", Some(Tok::Int(n))) = (w.as_str(), self.peek_at(1)) {
                            code_align = match n.parse::<u32>() {
                                Ok(n) if n.is_power_of_two() => n,
                                _ => return self.err(format!("@{name}: the alignment {n} is not supported")),
                            };
                        }
                        attr_words.push(w.clone())
                    }
                    Some(Tok::Str(k)) => {
                        let k = String::from_utf8_lossy(k).into_owned();
                        if let (Some(Tok::Punct('=')), Some(Tok::Str(v))) = (self.peek_at(1), self.peek_at(2)) {
                            string_attrs.push((k, String::from_utf8_lossy(v).into_owned()));
                            self.pos += 2;
                        } else if !matches!(self.toks[self.pos - 1].tok, Tok::Ident(_)) {
                            // `"stackrealign"`, a key without a value (not
                            // the name of `section "..."` or `gc "..."`).
                            string_attrs.push((k, String::new()));
                        }
                    }
                    _ => {}
                }
                if self.eat_ident("personality") {
                    personality = Some(self.typed_const()?.1);
                    continue;
                }
                self.pos += 1;
            }
            self.pos += 1;
            let unnamed = params.iter().filter(|p| p.name.as_deref().is_some_and(|n| n.parse::<u64>().is_ok())).count();
            blocks = self.body(unnamed.to_string())?;
        } else {
            // The attributes of a declaration: the module and the name of an
            // import of WebAssembly.
            while self.toks.get(self.pos).is_some_and(|t| t.line == line) {
                match (self.peek(), self.peek_at(1), self.peek_at(2)) {
                    (Some(Tok::Hash(n)), ..) => attr_groups.push(n.clone()),
                    (Some(Tok::Str(k)), Some(Tok::Punct('=')), Some(Tok::Str(v))) => {
                        let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
                        string_attrs.push((text(k), text(v)));
                        self.pos += 2;
                    }
                    _ => {}
                }
                self.pos += 1;
            }
            self.finish_line(line);
        }
        self.module.functions.push(Function {
            name,
            linkage,
            ret,
            ret_attrs,
            params,
            varargs,
            personality,
            blocks,
            line,
            attr_groups,
            string_attrs,
            attr_words,
            section,
            code_align,
            hidden,
            protected,
            dso_local,
            funclets: None,
            funclet: None,
        });
        Ok(())
    }

    fn body(&mut self, entry: String) -> Result<Vec<BasicBlock>, Error> {
        let mut blocks = vec![];
        let mut name = Some(entry);
        let mut insts = vec![];
        // The debug records before an instruction that starts its block (a
        // phi, a landing pad): they go after it.
        let mut records: Vec<Inst> = vec![];
        loop {
            match self.peek().cloned() {
                None => return self.err("unexpected end of file in a function"),
                Some(Tok::Punct('}')) => {
                    self.pos += 1;
                    if name.is_some() {
                        return self.err("the last block of the function has no terminator");
                    }
                    return Ok(blocks);
                }
                Some(Tok::Label(l)) => {
                    self.pos += 1;
                    if name.is_some() && !insts.is_empty() {
                        return self.err(format!("the block before %{l} has no terminator"));
                    }
                    records.clear();
                    name = Some(l);
                }
                Some(Tok::Hash(kind)) => match self.debug_record(&kind) {
                    Some(record) => records.push(record),
                    None => self.skip_line(),
                },
                Some(_) => {
                    let line = self.line();
                    let Some(block) = name.clone() else {
                        return self.err("an instruction after a terminator");
                    };
                    let result = match (self.peek().cloned(), self.peek_at(1)) {
                        (Some(Tok::Local(n)), Some(Tok::Punct('='))) => {
                            self.pos += 2;
                            Some(n)
                        }
                        _ => None,
                    };
                    let op = match self.next()? {
                        Tok::Ident(w) => w,
                        t => return self.err(format!("expected an instruction, found {}", show(&t))),
                    };
                    let first = matches!(op.as_str(), "phi" | "landingpad" | "cleanuppad" | "catchpad" | "catchswitch");
                    if !first {
                        insts.append(&mut records);
                    }
                    if op == "callbr" {
                        let mut kind = self.call()?;
                        self.skip_to_label(&op)?;
                        let next = self.label()?;
                        self.expect_punct('[')?;
                        let mut labels = vec![];
                        while !self.eat_punct(']') {
                            labels.push(self.label()?);
                            self.eat_punct(',');
                        }
                        let InstKind::Call { callee: Operand::Asm(asm), .. } = &mut kind else {
                            return self.err("a `callbr` that is not one of inline assembly is not supported");
                        };
                        asm.labels = labels.len();
                        insts.push(Inst { name: result, kind, line });
                        let term = Term::CallBr(next, labels);
                        blocks.push(BasicBlock { name: block, insts: std::mem::take(&mut insts), term, line });
                        name = None;
                    } else if op == "invoke" {
                        // A call, the attributes of the callee, then the two blocks.
                        let kind = self.call()?;
                        self.skip_to_label(&op)?;
                        let normal = self.label()?;
                        self.expect_ident("unwind")?;
                        let landing = self.label()?;
                        insts.push(Inst { name: result, kind, line });
                        let term = Term::Invoke(normal, landing);
                        blocks.push(BasicBlock { name: block, insts: std::mem::take(&mut insts), term, line });
                        name = None;
                    } else if let Some(mut term) = self.terminator(&op)? {
                        if let Term::CatchSwitch { name, .. } = &mut term {
                            *name = result.clone().unwrap_or_default();
                        }
                        blocks.push(BasicBlock { name: block, insts: std::mem::take(&mut insts), term, line });
                        name = None;
                    } else {
                        let kind = self.inst(&op)?;
                        insts.push(Inst { name: result, kind, line });
                    }
                    // Trailing metadata follows the last token, which for `switch` is on a later line.
                    let last = self.toks[self.pos - 1].line;
                    self.location(line, last);
                    self.finish_line(last.max(line));
                }
            }
        }
    }

    /// Keeps the place of the location (`!dbg !N`) of the instruction of
    /// `line`, on what is left of its last line.
    fn location(&mut self, line: u32, last: u32) {
        let Some(debug) = &mut self.debug else { return };
        for (i, w) in self.toks[self.pos..].windows(2).enumerate().take_while(|(_, w)| w[1].line == last) {
            let at = (self.pos + i + 1) as u32;
            match (&w[0].tok, &w[1].tok) {
                (Tok::Meta(k), Tok::Meta(_)) if k == "dbg" => debug.locations.insert(line, at),
                (Tok::Meta(k), Tok::Meta(_)) if k == "DIAssignID" => debug.assign_ids.insert(line, at),
                _ => None,
            };
        }
    }

    /// A debug record (`#dbg_value(ptr %x, !12, !DIExpression(), !13)`), as
    /// the call of the intrinsic it stands for; none where the debugging
    /// information is not asked for, or for one that is not known.
    fn debug_record(&mut self, kind: &str) -> Option<Inst> {
        self.debug.as_ref()?;
        let intrinsic = match kind {
            "dbg_declare" => "llvm.dbg.declare",
            "dbg_value" => "llvm.dbg.value",
            "dbg_assign" => "llvm.dbg.assign",
            _ => return None,
        };
        let line = self.line();
        self.pos += 1;
        self.record(intrinsic, line);
        self.finish_line(line);
        let callee = Operand::Const(Const::Global(intrinsic.to_string()));
        let kind = InstKind::Call { ret: Ty::Void, ret_attrs: ParamAttrs::default(), sig: None, callee, args: vec![] };
        Some(Inst { name: None, kind, line })
    }

    /// Keeps what the record of `line` says, its arguments from the `(` at
    /// the current token on: a value, a variable, an expression. One that is
    /// not understood is left out. The parser may be anywhere on the line
    /// after it.
    fn record(&mut self, kind: &str, line: u32) {
        let end = self.toks[self.pos..].iter().take_while(|t| t.line == line).count() + self.pos;
        // The start of each argument.
        let mut starts = vec![self.pos + 1];
        let mut depth = 0;
        for (at, t) in self.toks.iter().enumerate().take(end).skip(self.pos) {
            match t.tok {
                Tok::Punct('(' | '[' | '{' | '<') => depth += 1,
                Tok::Punct(')' | ']' | '}' | '>') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                Tok::Punct(',') if depth == 1 => starts.push(at + 1),
                _ => {}
            }
        }
        let intrinsic = matches!(self.toks.get(starts[0]).map(|t| &t.tok), Some(Tok::Ident(w)) if w == "metadata");
        if intrinsic {
            starts.iter_mut().for_each(|at| *at += 1);
        }
        let value = |p: &mut Self, at: Option<&usize>| {
            p.pos = *at?;
            if matches!(p.peek(), Some(Tok::Meta(_)) | None) {
                return None;
            }
            p.typed().ok().filter(|_| p.pos <= end)
        };
        let assign = kind == "llvm.dbg.assign";
        let first = value(self, starts.first());
        let address = if assign { value(self, starts.get(4)) } else { None };
        let place = |k: usize| starts.get(k).filter(|&&at| at < end).map(|&at| at as u32);
        if let (Some(variable), Some(expression), Some(debug)) = (place(1), place(2), &mut self.debug) {
            let location = if intrinsic { None } else { place(if assign { 6 } else { 3 }) };
            if let Some(at) = location {
                debug.locations.insert(line, at);
            }
            let assigned = assign.then(|| (place(3), address, place(5)));
            let record = Record { declare: kind == "llvm.dbg.declare", value: first, variable, expression, assigned };
            debug.records.insert(line, record);
        }
        self.pos = end;
    }

    /// Skips the attributes of the callee of `invoke` or `callbr`, up to the
    /// blocks.
    fn skip_to_label(&mut self, op: &str) -> Result<(), Error> {
        while !(self.is_ident("to") && self.peek_at(1) == Some(&Tok::Ident("label".into()))) {
            if matches!(self.peek(), None | Some(Tok::Punct('}'))) {
                return self.err(format!("an `{op}` without `to label`"));
            }
            self.pos += 1;
        }
        self.pos += 1;
        Ok(())
    }

    fn label(&mut self) -> Result<String, Error> {
        self.expect_ident("label")?;
        match self.next()? {
            Tok::Local(n) => Ok(n),
            t => self.err(format!("expected a label, found {}", show(&t))),
        }
    }

    fn terminator(&mut self, op: &str) -> Result<Option<Term>, Error> {
        Ok(Some(match op {
            "ret" => {
                if self.eat_ident("void") {
                    Term::Ret(None)
                } else {
                    Term::Ret(Some(self.typed()?))
                }
            }
            "br" => {
                if self.is_ident("label") {
                    Term::Br(self.label()?)
                } else {
                    let c = self.typed()?;
                    self.expect_punct(',')?;
                    let t = self.label()?;
                    self.expect_punct(',')?;
                    let e = self.label()?;
                    Term::CondBr(c, t, e)
                }
            }
            "switch" => {
                let value = self.typed()?;
                self.expect_punct(',')?;
                let default = self.label()?;
                self.expect_punct('[')?;
                let mut cases = vec![];
                while !self.eat_punct(']') {
                    let (_, c) = self.typed_const()?;
                    self.expect_punct(',')?;
                    cases.push((c, self.label()?));
                }
                Term::Switch { value, default, cases }
            }
            "unreachable" => Term::Unreachable,
            "resume" => Term::Resume(self.typed()?),
            "indirectbr" => {
                let place = self.typed()?;
                self.expect_punct(',')?;
                self.expect_punct('[')?;
                let mut to = vec![];
                while !self.eat_punct(']') {
                    self.eat_punct(',');
                    to.push(self.label()?);
                }
                Term::IndirectBr(place, to)
            }
            "catchswitch" => {
                let within = self.within()?;
                self.expect_punct('[')?;
                let mut handlers = vec![];
                while !self.eat_punct(']') {
                    handlers.push(self.label()?);
                    self.eat_punct(',');
                }
                Term::CatchSwitch { name: String::new(), within, handlers, unwind: self.unwind()? }
            }
            "catchret" => {
                self.expect_ident("from")?;
                let from = self.pad()?.unwrap_or_default();
                self.expect_ident("to")?;
                Term::CatchRet { from, to: self.label()? }
            }
            "cleanupret" => {
                self.expect_ident("from")?;
                let from = self.pad()?.unwrap_or_default();
                Term::CleanupRet { from, unwind: self.unwind()? }
            }
            _ => return Ok(None),
        }))
    }

    /// The name of a pad, or `none`.
    fn pad(&mut self) -> Result<Option<String>, Error> {
        match self.next()? {
            Tok::Local(n) => Ok(Some(n)),
            Tok::Ident(w) if w == "none" => Ok(None),
            t => self.err(format!("expected a pad, found {}", show(&t))),
        }
    }

    /// `within %pad`, `within none`.
    fn within(&mut self) -> Result<Option<String>, Error> {
        self.expect_ident("within")?;
        self.pad()
    }

    /// `unwind label %b`, `unwind to caller`.
    fn unwind(&mut self) -> Result<Option<String>, Error> {
        self.expect_ident("unwind")?;
        if self.eat_ident("to") {
            self.expect_ident("caller")?;
            return Ok(None);
        }
        self.label().map(Some)
    }

    fn skip_flags(&mut self) {
        self.flags();
    }

    /// Skips the flags of an instruction: whether `contract` (or `fast`),
    /// `nsw` and `nuw` were among them.
    fn flags(&mut self) -> Flags {
        let mut out = Flags::default();
        while let Some(w) = self.ident().filter(|w| FLAGS.contains(w)) {
            out.contract |= matches!(w, "contract" | "fast");
            out.nsw |= w == "nsw";
            out.nuw |= w == "nuw";
            self.pos += 1;
        }
        out
    }

    fn inst(&mut self, op: &str) -> Result<InstKind, Error> {
        Ok(match op {
            op if BIN_OPS.contains(&op) => {
                let Flags { contract, nsw, nuw } = self.flags();
                let ty = self.ty()?;
                let a = self.operand(&ty)?;
                self.expect_punct(',')?;
                let b = self.operand(&ty)?;
                InstKind::Bin { op: op.to_string(), ty, a, b, contract, nsw, nuw }
            }
            "fneg" => {
                self.skip_flags();
                let ty = self.ty()?;
                let a = self.operand(&ty)?;
                InstKind::FNeg { ty, a }
            }
            "icmp" | "fcmp" => {
                self.skip_flags();
                let cond = match self.next()? {
                    Tok::Ident(c) => c,
                    t => return self.err(format!("expected a condition, found {}", show(&t))),
                };
                let ty = self.ty()?;
                let a = self.operand(&ty)?;
                self.expect_punct(',')?;
                let b = self.operand(&ty)?;
                if op == "icmp" { InstKind::Icmp { cond, ty, a, b } } else { InstKind::Fcmp { cond, ty, a, b } }
            }
            op if CAST_OPS.contains(&op) => {
                let flags = self.flags();
                let small = (op == "trunc" && (flags.nsw || flags.nuw)).then_some(flags.nsw);
                let value = self.typed()?;
                self.expect_ident("to")?;
                let to = self.ty()?;
                InstKind::Cast { op: op.to_string(), value, to, small }
            }
            "select" => {
                self.skip_flags();
                let cond = self.typed()?;
                self.expect_punct(',')?;
                let a = self.typed()?;
                self.expect_punct(',')?;
                let b = self.typed()?;
                InstKind::Select { cond, a, b }
            }
            "alloca" => {
                self.eat_ident("inalloca");
                self.eat_ident("swifterror");
                let ty = self.ty()?;
                let mut count = None;
                let mut align = 0;
                while self.eat_punct(',') {
                    if self.eat_ident("align") {
                        align = self.int()? as u64;
                    } else if self.eat_ident("addrspace") {
                        self.address_space()?;
                    } else if matches!(self.peek(), Some(Tok::Meta(_))) {
                        break;
                    } else {
                        count = Some(self.typed()?);
                    }
                }
                InstKind::Alloca { ty, count, align }
            }
            "load" => {
                let atomic = self.eat_ident("atomic");
                let volatile = self.eat_ident("volatile");
                let ty = self.ty()?;
                self.expect_punct(',')?;
                let ptr = self.typed()?;
                InstKind::Load { ty, ptr, atomic, volatile, align: self.access_align() }
            }
            "store" => {
                let atomic = self.eat_ident("atomic");
                let volatile = self.eat_ident("volatile");
                let value = self.typed()?;
                self.expect_punct(',')?;
                let ptr = self.typed()?;
                let weak = atomic && !self.on_line("seq_cst");
                InstKind::Store { value, ptr, atomic, weak, volatile, align: self.access_align() }
            }
            "getelementptr" => {
                let (nusw, nuw) = self.gep_flags()?;
                let source = self.ty()?;
                self.expect_punct(',')?;
                let base = self.typed()?;
                let mut indices = vec![];
                while self.eat_punct(',') {
                    if matches!(self.peek(), Some(Tok::Meta(_))) {
                        break;
                    }
                    if self.eat_ident("inrange") && self.is_punct('(') {
                        self.skip_group()?;
                    }
                    indices.push(self.typed()?);
                }
                InstKind::Gep { source, base, indices, nusw, nuw }
            }
            "phi" => {
                self.skip_flags();
                let ty = self.ty()?;
                let mut incoming = vec![];
                loop {
                    self.expect_punct('[')?;
                    let v = self.operand(&ty)?;
                    self.expect_punct(',')?;
                    let b = match self.next()? {
                        Tok::Local(n) => n,
                        t => return self.err(format!("expected a block, found {}", show(&t))),
                    };
                    self.expect_punct(']')?;
                    incoming.push((v, b));
                    if !(self.is_punct(',') && self.peek_at(1) == Some(&Tok::Punct('['))) {
                        break;
                    }
                    self.pos += 1;
                }
                InstKind::Phi { ty, incoming }
            }
            "tail" | "musttail" | "notail" | "call" => {
                if op != "call" {
                    self.expect_ident("call")?;
                }
                self.call()?
            }
            "extractvalue" => {
                let agg = self.typed()?;
                let mut indices = vec![];
                while self.eat_punct(',') {
                    if matches!(self.peek(), Some(Tok::Meta(_))) {
                        break;
                    }
                    indices.push(self.int()? as u32);
                }
                InstKind::ExtractValue { agg, indices }
            }
            "insertvalue" => {
                let agg = self.typed()?;
                self.expect_punct(',')?;
                let value = self.typed()?;
                let mut indices = vec![];
                while self.eat_punct(',') {
                    if matches!(self.peek(), Some(Tok::Meta(_))) {
                        break;
                    }
                    indices.push(self.int()? as u32);
                }
                InstKind::InsertValue { agg, value, indices }
            }
            "extractelement" => {
                let vector = self.typed()?;
                self.expect_punct(',')?;
                let index = self.typed()?;
                InstKind::ExtractElement { vector, index }
            }
            "insertelement" => {
                let vector = self.typed()?;
                self.expect_punct(',')?;
                let value = self.typed()?;
                self.expect_punct(',')?;
                let index = self.typed()?;
                InstKind::InsertElement { vector, value, index }
            }
            "shufflevector" => {
                let a = self.typed()?;
                self.expect_punct(',')?;
                let b = self.typed()?;
                self.expect_punct(',')?;
                let mask = self.typed()?;
                InstKind::ShuffleVector { a, b, mask }
            }
            "freeze" => InstKind::Freeze(self.typed()?),
            "atomicrmw" => {
                self.eat_ident("volatile");
                let op = match self.next()? {
                    // Each element of a vector on its own, since LLVM 23.
                    Tok::Ident(o) if o == "elementwise" => return self.err("`atomicrmw elementwise` is not supported"),
                    Tok::Ident(o) => o,
                    t => return self.err(format!("expected an operation, found {}", show(&t))),
                };
                let ptr = self.typed()?;
                self.expect_punct(',')?;
                let value = self.typed()?;
                InstKind::AtomicRmw { op, ptr, value, align: self.access_align() }
            }
            "cmpxchg" => {
                self.eat_ident("weak");
                self.eat_ident("volatile");
                let ptr = self.typed()?;
                self.expect_punct(',')?;
                let cmp = self.typed()?;
                self.expect_punct(',')?;
                let new = self.typed()?;
                InstKind::CmpXchg { ptr, cmp, new, align: self.access_align() }
            }
            "fence" => InstKind::Fence { weak: !self.on_line("seq_cst"), alone: self.on_line("singlethread") },
            "va_arg" => {
                let list = self.typed()?;
                self.expect_punct(',')?;
                let ty = self.ty()?;
                InstKind::VaArg { list, ty }
            }
            "landingpad" => {
                self.ty()?;
                let mut cleanup = false;
                let mut clauses = vec![];
                loop {
                    if self.eat_ident("cleanup") {
                        cleanup = true;
                    } else if self.eat_ident("catch") {
                        clauses.push(LandingClause::Catch(self.typed_const()?.1));
                    } else if self.eat_ident("filter") {
                        let line = self.line();
                        clauses.push(LandingClause::Filter(match self.typed_const()?.1 {
                            Const::Aggregate(items) => items.into_iter().map(|i| i.1).collect(),
                            Const::Zero | Const::Undef | Const::Poison => vec![],
                            _ => return Err(Error::new(line, "expected the types of a `filter`")),
                        }));
                    } else {
                        break;
                    }
                }
                InstKind::LandingPad { cleanup, clauses }
            }
            "catchpad" | "cleanuppad" => {
                let within = self.within()?;
                self.expect_punct('[')?;
                let mut args = vec![];
                while !self.eat_punct(']') {
                    args.push(self.typed()?);
                    self.eat_punct(',');
                }
                match (op, within) {
                    ("cleanuppad", within) => InstKind::CleanupPad { within },
                    (_, Some(within)) => InstKind::CatchPad { within, args },
                    _ => return self.err("a `catchpad` within no `catchswitch`"),
                }
            }
            op => InstKind::Unsupported(op.to_string()),
        })
    }

    fn call(&mut self) -> Result<InstKind, Error> {
        self.skip_flags();
        let ret_attrs = self.attrs()?;
        if self.eat_ident("addrspace") {
            self.skip_group()?;
        }
        let ty = self.ty()?;
        let (ret, sig) = match ty {
            Ty::Func(ret, params, varargs) => (*ret, Some((params, varargs))),
            t => (t, None),
        };
        let callee = if self.eat_ident("asm") {
            let (mut volatile, mut intel, mut unwind) = (false, false, false);
            while let Some(word) = self.ident() {
                match word {
                    "sideeffect" => volatile = true,
                    "inteldialect" => intel = true,
                    "unwind" => unwind = true,
                    // `alignstack`: the stack always is, where a function
                    // has inline assembly.
                    _ => {}
                }
                self.pos += 1;
            }
            let text = match self.next()? {
                Tok::Str(s) => String::from_utf8_lossy(&s).into_owned(),
                _ => return self.err("expected the text of the inline assembly"),
            };
            self.expect_punct(',')?;
            let constraints = match self.next()? {
                Tok::Str(s) => String::from_utf8_lossy(&s).into_owned(),
                _ => return self.err("expected the constraints of the inline assembly"),
            };
            Operand::Asm(Box::new(InlineAsm { text, constraints, volatile, intel, unwind, labels: 0 }))
        } else {
            self.operand(&Ty::Ptr)?
        };
        if self.debug.is_some()
            && let Operand::Const(Const::Global(name)) = &callee
            && matches!(name.as_str(), "llvm.dbg.declare" | "llvm.dbg.value" | "llvm.dbg.assign")
        {
            let (at, line, name) = (self.pos, self.line(), name.clone());
            self.record(&name, line);
            self.pos = at;
        }
        self.expect_punct('(')?;
        let mut args = vec![];
        while !self.eat_punct(')') {
            if self.eat_ident("metadata") {
                // A value of metadata: skipped up to the next `,` or `)`.
                let mut depth = 0;
                loop {
                    match self.peek() {
                        Some(Tok::Punct('(' | '[' | '{' | '<')) => depth += 1,
                        Some(Tok::Punct(')' | ']' | '}' | '>')) if depth > 0 => depth -= 1,
                        Some(Tok::Punct(',' | ')')) if depth == 0 => break,
                        None => return self.err("unexpected end of file in a call"),
                        _ => {}
                    }
                    self.pos += 1;
                }
                args.push(Arg { ty: Ty::Metadata, attrs: ParamAttrs::default(), value: Operand::Metadata });
            } else if self.peek() == Some(&Tok::Ellipsis) {
                // `musttail call ... (ptr %this, ...)`: clang writes it for
                // the address of a virtual function in the ABI of Microsoft.
                return self.err("a call that gives the variable arguments of its function is not supported");
            } else {
                let ty = self.ty()?;
                let attrs = self.attrs()?;
                let value = self.operand(&ty)?;
                args.push(Arg { ty, attrs, value });
            }
            if !self.eat_punct(',') {
                self.expect_punct(')')?;
                break;
            }
        }
        let assume = matches!(&callee, Operand::Const(Const::Global(n)) if n == "llvm.assume");
        self.bundles(assume)?;
        Ok(InstKind::Call { ret, ret_attrs, sig, callee, args })
    }

    /// Looks at the bundles that may follow the arguments of a call on its
    /// line (`[ "funclet"(token %pad) ]`): those that say what the call
    /// does more (a signature checked, a function of Objective-C called
    /// after it...) are refused. Those of `llvm.assume` are promises.
    fn bundles(&self, assume: bool) -> Result<(), Error> {
        let Some(line) = self.pos.checked_sub(1).and_then(|p| self.toks.get(p)).map(|t| t.line) else { return Ok(()) };
        let rest: Vec<&Tok> = self.toks[self.pos..].iter().take_while(|t| t.line == line).map(|t| &t.tok).collect();
        for w in rest.windows(3) {
            if let [Tok::Punct('[' | ','), Tok::Str(tag), Tok::Punct('(')] = w
                && !assume
                && !matches!(&tag[..], b"deopt" | b"funclet" | b"convergencectrl")
            {
                let tag = String::from_utf8_lossy(tag);
                return self.err(format!("the operand bundle \"{tag}\" of a call is not supported"));
            }
        }
        Ok(())
    }
}

fn show(t: &Tok) -> String {
    match t {
        Tok::Local(n) => format!("%{n}"),
        Tok::Global(n) => format!("@{n}"),
        Tok::Meta(n) => format!("!{n}"),
        Tok::Hash(n) => format!("#{n}"),
        Tok::Comdat(n) => format!("${n}"),
        Tok::Ident(n) | Tok::Int(n) | Tok::Float(n) | Tok::HexFloat(n) => format!("`{n}`"),
        Tok::Label(n) => format!("the label {n}:"),
        Tok::Str(_) => "a string".into(),
        Tok::CStr(_) => "a c string".into(),
        Tok::Ellipsis => "`...`".into(),
        Tok::Punct(c) => format!("`{c}`"),
    }
}
