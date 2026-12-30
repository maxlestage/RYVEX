//! Reads the text format written by [`crate::print`].
//!
//! Values and blocks keep the numbers they have in the text (`v12` is
//! `Value(12)`), so that printing what was read gives the same text. A `;`
//! starts a comment that runs to the end of the line.

use crate::*;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(String),
    Sym(String),
    Int(i128),
    Float(f64),
    Str(Vec<u8>),
    Punct(char),
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'$'
}

impl Lexer<'_> {
    fn err(&self, msg: impl std::fmt::Display) -> Error {
        Error::new(format!("line {}: {msg}", self.line))
    }

    fn tokens(mut self) -> Result<Vec<(Tok, usize)>> {
        let mut out = vec![];
        while self.pos < self.src.len() {
            let c = self.src[self.pos];
            match c {
                b'\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b';' => {
                    while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                b'@' => {
                    self.pos += 1;
                    let name = if self.src.get(self.pos) == Some(&b'"') {
                        String::from_utf8(self.string()?).map_err(|_| self.err("a symbol is not UTF-8"))?
                    } else {
                        self.word()
                    };
                    if name.is_empty() {
                        return Err(self.err("a symbol name is missing after @"));
                    }
                    out.push((Tok::Sym(name), self.line));
                }
                b'"' => {
                    let s = self.string()?;
                    out.push((Tok::Str(s), self.line));
                }
                b'0'..=b'9' => out.push((self.number()?, self.line)),
                b'-' if self.src.get(self.pos + 1).is_some_and(u8::is_ascii_digit) => {
                    out.push((self.number()?, self.line))
                }
                c if is_word(c) => {
                    let w = self.word();
                    out.push((Tok::Word(w), self.line));
                }
                b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b':' | b'=' | b'+' | b'-' => {
                    if c == b'-' && self.src.get(self.pos + 1) == Some(&b'>') {
                        self.pos += 2;
                        out.push((Tok::Punct('>'), self.line));
                    } else {
                        self.pos += 1;
                        out.push((Tok::Punct(c as char), self.line));
                    }
                }
                _ => return Err(self.err(format!("unexpected character {:?}", c as char))),
            }
        }
        Ok(out)
    }

    fn word(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.src.len() && is_word(self.src[self.pos]) {
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.src[start..self.pos]).into_owned()
    }

    fn number(&mut self) -> Result<Tok> {
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.src.len() {
            let c = self.src[self.pos];
            let exp_sign = (c == b'-' || c == b'+') && matches!(self.src[self.pos - 1], b'e' | b'E');
            if c.is_ascii_alphanumeric() || c == b'.' || exp_sign {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos]).expect("ASCII");
        if let Some(hex) = text.strip_prefix("0x") {
            return i128::from_str_radix(hex, 16).map(Tok::Int).map_err(|_| self.err(format!("bad number {text}")));
        }
        if let Ok(i) = text.parse::<i128>() {
            return Ok(Tok::Int(i));
        }
        text.parse::<f64>().map(Tok::Float).map_err(|_| self.err(format!("bad number {text}")))
    }

    fn string(&mut self) -> Result<Vec<u8>> {
        self.pos += 1;
        let mut out = vec![];
        loop {
            let Some(&c) = self.src.get(self.pos) else {
                return Err(self.err("a string is not closed"));
            };
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.src.get(self.pos).ok_or_else(|| self.err("a string is not closed"))?;
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'\\' | b'"' => out.push(e),
                        b'x' => {
                            let hex = self.src.get(self.pos..self.pos + 2).ok_or_else(|| self.err("bad \\x escape"))?;
                            let hex = std::str::from_utf8(hex).map_err(|_| self.err("bad \\x escape"))?;
                            out.push(u8::from_str_radix(hex, 16).map_err(|_| self.err("bad \\x escape"))?);
                            self.pos += 2;
                        }
                        _ => return Err(self.err(format!("unknown escape \\{}", e as char))),
                    }
                }
                b'\n' => return Err(self.err("a string runs past the end of the line")),
                _ => out.push(c),
            }
        }
    }
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    pos: usize,
}

impl Parser {
    /// The line of the last token read: where the error is.
    fn line(&self) -> usize {
        self.toks.get(self.pos.saturating_sub(1)).or(self.toks.last()).map_or(1, |t| t.1)
    }

    fn err<T>(&self, msg: impl std::fmt::Display) -> Result<T> {
        Err(Error::new(format!("line {}: {msg}", self.line())))
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.0)
    }

    fn peek_at(&self, n: usize) -> Option<&Tok> {
        self.toks.get(self.pos + n).map(|t| &t.0)
    }

    fn next(&mut self) -> Result<Tok> {
        match self.toks.get(self.pos) {
            Some(t) => {
                self.pos += 1;
                Ok(t.0.clone())
            }
            None => self.err("unexpected end of text"),
        }
    }

    fn is_punct(&self, c: char) -> bool {
        self.peek() == Some(&Tok::Punct(c))
    }

    fn eat_punct(&mut self, c: char) -> bool {
        let yes = self.is_punct(c);
        if yes {
            self.pos += 1;
        }
        yes
    }

    fn expect(&mut self, c: char) -> Result<()> {
        if self.eat_punct(c) { Ok(()) } else { self.err(format!("expected `{c}`, found {:?}", self.peek())) }
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }

    fn eat_word(&mut self, w: &str) -> bool {
        let yes = self.is_word(w);
        if yes {
            self.pos += 1;
        }
        yes
    }

    fn word(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Word(w) => Ok(w),
            t => self.err(format!("expected a word, found {t:?}")),
        }
    }

    fn symbol(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Sym(s) => Ok(s),
            t => self.err(format!("expected a @symbol, found {t:?}")),
        }
    }

    fn int(&mut self) -> Result<i128> {
        match self.next()? {
            Tok::Int(i) => Ok(i),
            t => self.err(format!("expected a number, found {t:?}")),
        }
    }

    fn u32(&mut self) -> Result<u32> {
        let i = self.int()?;
        u32::try_from(i).or_else(|_| self.err(format!("{i} is out of range")))
    }

    /// The number of a lane of a vector.
    fn lane_index(&mut self) -> Result<u8> {
        let i = self.int()?;
        u8::try_from(i).ok().filter(|&n| n < 64).map_or_else(|| self.err(format!("lane {i} is out of range")), Ok)
    }

    fn ty(&mut self) -> Result<Type> {
        let w = self.word()?;
        Type::from_name(&w).map_or_else(|| self.err(format!("unknown type {w}")), Ok)
    }

    fn numbered(&mut self, prefix: char) -> Result<u32> {
        let w = self.word()?;
        match w.strip_prefix(prefix).and_then(|n| n.parse().ok()) {
            Some(n) => Ok(n),
            None => self.err(format!("expected {prefix}N, found {w}")),
        }
    }

    fn value(&mut self) -> Result<Value> {
        self.numbered('v').map(Value)
    }

    fn block(&mut self) -> Result<Block> {
        self.numbered('b').map(Block)
    }

    /// A signed offset after an address: `+8`, `-8`, or nothing.
    fn offset(&mut self) -> Result<i64> {
        if self.eat_punct('+') {
            return Ok(self.int()? as i64);
        }
        if let Some(Tok::Int(i)) = self.peek()
            && *i < 0
        {
            let i = *i as i64;
            self.pos += 1;
            return Ok(i);
        }
        Ok(0)
    }

    /// The [`TypeTag`] after a load or a store, if any: `typed f64`, `typed
    /// i32 in 3 at 8 to 12`, `typed ptr in 3 at 16 to end`.
    fn type_tag(&mut self) -> Result<TypeTag> {
        if !self.eat_word("typed") {
            return Ok(TypeTag::NONE);
        }
        let name = match self.peek() {
            Some(Tok::Word(w)) => w.clone(),
            _ => return self.err("expected the scalar of a tag (bool, i16, i32, i64, f32, f64, ptr)"),
        };
        let Some(s) = Scalar::from_name(&name) else {
            return self.err(format!("`{name}` is not the scalar of a tag (bool, i16, i32, i64, f32, f64, ptr)"));
        };
        self.pos += 1;
        if !self.eat_word("in") {
            return Ok(TypeTag::scalar(s));
        }
        let aggregate = self.u32()?;
        if !self.eat_word("at") {
            return self.err("expected `at` and the bytes of the member");
        }
        let from = self.u32()?;
        if !self.eat_word("to") {
            return self.err("expected `to` and the end of the member");
        }
        let to = if self.eat_word("end") { None } else { Some(self.u32()?) };
        let tag = TypeTag::member(s, aggregate, from, to);
        if aggregate == 0 || tag.aggregate() != Some((aggregate, from, to)) {
            return self.err("the member of a tag is a structure numbered from 1, at bytes in order that it keeps");
        }
        Ok(tag)
    }

    fn values(&mut self, close: char) -> Result<Vec<Value>> {
        let mut out = vec![];
        if self.eat_punct(close) {
            return Ok(out);
        }
        loop {
            out.push(self.value()?);
            if self.eat_punct(close) {
                return Ok(out);
            }
            self.expect(',')?;
        }
    }

    fn module(&mut self) -> Result<Module> {
        let mut m = Module::default();
        while self.peek().is_some() {
            // A symbol that may be absent: `extern weak @f`; a function
            // without variable arguments: `extern fixed @f`; one no
            // exception leaves: `extern nounwind @f`; one whose address may
            // be that of another: `extern unnamed @f`.
            if self.eat_word("extern") {
                if self.eat_word("fixed") {
                    m.fixed.push(self.symbol()?);
                } else if self.eat_word("nounwind") {
                    m.nounwind.push(self.symbol()?);
                } else if self.eat_word("unnamed") {
                    m.unnamed.push(self.symbol()?);
                } else if self.eat_word("weak") {
                    m.weak_refs.push(self.symbol()?);
                } else {
                    return self.err(format!(
                        "expected `weak`, `fixed`, `nounwind` or `unnamed` after `extern`, found {:?}",
                        self.peek()
                    ));
                }
                continue;
            }
            // A symbol kept when nothing names it: `used @f`, `retain @f`.
            let retain = self.eat_word("retain");
            if retain || self.eat_word("used") {
                m.used.push(Used { symbol: self.symbol()?, retain });
                continue;
            }
            let linkage = if self.eat_word("export") {
                Linkage::Export
            } else if self.eat_word("weak") {
                Linkage::Weak
            } else if self.eat_word("once") {
                Linkage::Once
            } else {
                Linkage::Local
            };
            if self.eat_word("fn") {
                m.functions.push(self.function(linkage)?);
            } else if let Some(conv) = CONVENTIONS.into_iter().find(|w| self.eat_word(w)) {
                if !self.eat_word("fn") {
                    return self.err(format!("expected `fn` after `{conv}`, found {:?}", self.peek()));
                }
                let mut f = self.function(linkage)?;
                f.conv = Conv::from_word(conv).expect("a word of a convention");
                m.functions.push(f);
            } else if self.eat_word("data") {
                m.data.push(self.data(linkage)?);
            } else if self.eat_word("alias") {
                let name = self.symbol()?;
                self.expect('=')?;
                let target = self.symbol()?;
                let offset = self.offset()?;
                let Ok(offset) = u64::try_from(offset) else {
                    return self.err(format!("@{name}: {offset} bytes from the start of @{target}"));
                };
                m.aliases.push(Alias { name, linkage, target, offset });
            } else if self.eat_word("ifunc") {
                let name = self.symbol()?;
                self.expect('=')?;
                m.ifuncs.push(Ifunc { name, linkage, resolver: self.symbol()? });
            } else {
                return self.err(format!("expected `fn`, `data`, `alias` or `ifunc`, found {:?}", self.peek()));
            }
        }
        Ok(m)
    }

    /// The states and the `try` blocks of a function, between brackets
    /// ([`crate::funclets`]).
    fn funclets(&mut self) -> Result<crate::Funclets> {
        use crate::funclets::{Handler, State, To, Try};
        let mut all = crate::Funclets::default();
        self.expect('[')?;
        while !self.eat_punct(']') {
            if self.eat_word("state") {
                let to = if self.eat_word("none") { None } else { Some(self.u32()?) };
                let cleanup = if self.eat_word("cleanup") { Some(self.symbol()?) } else { None };
                all.states.push(State { to, cleanup });
            } else if self.eat_word("try") {
                let low = self.u32()?;
                if !self.eat_word("to") {
                    return self.err("expected `to` and the last state of the try");
                }
                let high = self.u32()?;
                if !self.eat_word("until") {
                    return self.err("expected `until` and the last state of the handlers");
                }
                all.tries.push(Try { low, high, catch_high: self.u32()?, handlers: vec![] });
            } else if self.eat_word("catch") {
                let flags = self.u32()?;
                let ty = if self.eat_word("null") { None } else { Some(self.symbol()?) };
                let object = if self.eat_word("at") { Some(self.u32()?) } else { None };
                let to = if self.eat_word("funclet") {
                    To::Funclet(self.symbol()?)
                } else if self.eat_word("here") {
                    To::Here(self.u32()?)
                } else {
                    return self.err("expected `funclet` or `here`: where the handler is");
                };
                match all.tries.last_mut() {
                    Some(t) => t.handlers.push(Handler { flags, ty, object, to }),
                    None => return self.err("a `catch` before any `try`"),
                }
            } else {
                return self.err(format!("expected `state`, `try` or `catch`, found {:?}", self.peek()));
            }
            self.eat_punct(',');
        }
        Ok(all)
    }

    /// The section of `@name`, if it says one: `section ".init_array"`.
    fn section(&mut self, name: &str) -> Result<Option<String>> {
        if !self.eat_word("section") {
            return Ok(None);
        }
        match self.next()?.clone() {
            Tok::Str(s) if std::str::from_utf8(&s).is_ok() => Ok(Some(String::from_utf8_lossy(&s).into_owned())),
            t => self.err(format!("@{name}: expected the name of its section, found {t:?}")),
        }
    }

    fn data(&mut self, linkage: Linkage) -> Result<Data> {
        let writable = self.eat_word("mut");
        let name = self.symbol()?;
        let section = self.section(&name)?;
        let align = if self.eat_word("align") { self.u32()? } else { 1 };
        self.expect('=')?;
        let bytes = match self.next()? {
            Tok::Str(s) => s,
            Tok::Word(w) if w == "zeroes" => vec![0; self.u32()? as usize],
            t => return self.err(format!("expected the bytes of @{name}, found {t:?}")),
        };
        // Zeros after the bytes, which no file holds.
        let zeros = if self.eat_word("zeroes") {
            let n = self.int()?;
            u64::try_from(n).map_or_else(|_| self.err(format!("@{name}: {n} zeroes")), Ok)?
        } else {
            0
        };
        let mut relocs = vec![];
        if self.eat_punct('{') {
            while !self.eat_punct('}') {
                let offset = self.u32()?;
                self.expect(':')?;
                let form = if self.eat_word("rel32") {
                    RelocForm::Rel32
                } else if self.eat_word("abs32") {
                    RelocForm::Abs32
                } else if self.eat_word("prel31") {
                    RelocForm::Prel31
                } else if self.eat_word("needs") {
                    RelocForm::Needs
                } else if self.eat_word("imagerel") {
                    RelocForm::ImageRel32
                } else if self.eat_word("gotrel") {
                    RelocForm::GotRel32
                } else {
                    RelocForm::Abs64
                };
                let symbol = self.symbol()?;
                let addend = self.offset()?;
                relocs.push(Reloc { offset, symbol, addend, form });
                self.eat_punct(',');
            }
        }
        Ok(Data { name, linkage, writable, align, bytes, zeros, section, relocs })
    }

    fn function(&mut self, linkage: Linkage) -> Result<Function> {
        let name = self.symbol()?;
        self.expect('(')?;
        let mut params = vec![];
        // `sret` before the first parameter: see `Function::sret`.
        let sret = self.eat_word("sret");
        // `quad` before the low half of a 128-bit float: see
        // `Function::quads`.
        let mut quads = vec![];
        // `noalias` before a `ptr`: see `Function::noalias`.
        let mut noalias = vec![];
        // `nonnull` before a `ptr`: see `Function::nonnull`.
        let mut nonnull = vec![];
        if sret || !self.eat_punct(')') {
            loop {
                if self.eat_word("quad") {
                    quads.push(params.len() as u32);
                }
                if self.eat_word("noalias") {
                    noalias.push(params.len() as u32);
                }
                if self.eat_word("nonnull") {
                    nonnull.push(params.len() as u32);
                }
                params.push(self.ty()?);
                if self.eat_punct(')') {
                    break;
                }
                self.expect(',')?;
            }
        }
        let mut extra_rets = vec![];
        let mut quad_ret = false;
        let ret = if self.eat_punct('>') {
            quad_ret = self.eat_word("quad");
            if self.eat_punct('(') {
                let first = self.ty()?;
                while self.eat_punct(',') {
                    extra_rets.push(self.ty()?);
                }
                self.expect(')')?;
                Some(first)
            } else {
                Some(self.ty()?)
            }
        } else {
            None
        };
        let mut f = Function::new(name, params, ret);
        if self.eat_word("personality") {
            f.personality = Some(self.symbol()?);
        }
        if self.eat_word("funclets") {
            f.funclets = Some(Box::new(self.funclets()?));
        }
        if self.eat_word("funclet") {
            let catch = self.eat_word("catch");
            if !catch && !self.eat_word("cleanup") || !self.eat_word("of") {
                return self.err("expected `catch of` or `cleanup of`, and the parent of the funclet");
            }
            let parent = self.symbol()?;
            if catch && !self.eat_word("in") {
                return self.err("expected `in` and the function that goes on after the catch");
            }
            let within = if catch { Some(self.symbol()?) } else { None };
            f.funclet = Some(Box::new(crate::Funclet { parent, within }));
        }
        if self.eat_word("noinline") {
            f.inline = Inline::Never;
        } else if self.eat_word("alwaysinline") {
            f.inline = Inline::Always;
        } else if self.eat_word("inlinehint") {
            f.inline = Inline::Hint;
        }
        if self.eat_word("ssp") {
            let (level, holds) = (self.word()?, self.word()?);
            match crate::StackProtect::from_words(&level, &holds) {
                Some(p) => f.protect = p,
                None => {
                    return self.err(format!(
                        "ssp {level} {holds}: a level (off, basic, strong, all), then what the frame holds \
                         (nothing, arrays, buffers)"
                    ));
                }
            }
        }
        f.strict_float = self.eat_word("strictfp");
        if self.eat_word("siblings") {
            f.siblings = Siblings::May;
        } else if self.eat_word("nosiblings") {
            f.siblings = Siblings::Never;
        }
        if self.eat_word("patchable") {
            let before = self.u32()?;
            self.expect(',')?;
            let after = self.u32()?;
            let (Ok(before), Ok(after)) = (u16::try_from(before), u16::try_from(after)) else {
                return self.err(format!("{before} and {after} instructions at the start of a function"));
            };
            (f.entry.before, f.entry.after) = (before, after);
        }
        f.entry.fentry = self.eat_word("fentry");
        if self.eat_word("align") {
            f.code_align = self.u32()?;
            if !f.code_align.is_power_of_two() {
                return self.err(format!("the alignment of a function is a power of two, not {}", f.code_align));
            }
        }
        if self.eat_word("cpu") {
            f.cpu = Some(self.text()?);
        }
        f.section = self.section(&f.name)?;
        if self.eat_word("part") {
            if !self.eat_word("of") {
                return self.err("expected `of`, and what the function is a part of");
            }
            let whole = self.symbol()?;
            self.expect('[')?;
            let mut params = vec![];
            while !self.eat_punct(']') {
                params.push(if self.eat_word("_") { None } else { Some(self.u32()?) });
                self.eat_punct(',');
            }
            f.part = Some(Box::new(crate::PartOf { whole, params }));
        }
        f.extra_rets = extra_rets;
        f.sret = sret;
        f.quads = quads;
        f.noalias = noalias;
        f.nonnull = nonnull;
        f.quad_ret = quad_ret;
        f.linkage = linkage;
        self.expect('{')?;
        // Those that a label starts, by their numbers, and how many.
        let mut defined: Vec<bool> = vec![];
        let mut count = 0;
        let mut current: Option<Block> = None;
        let mut body: Vec<(Block, Option<Value>, Inst, TypeTag, u32, u32)> = vec![];
        while !self.eat_punct('}') {
            if self.peek().is_none() {
                return self.err(format!(
                    "the text ends inside @{} (a `;` starts a comment, up to the end of its line)",
                    f.name
                ));
            }
            // A label: `bN:`.
            if matches!(self.peek(), Some(Tok::Word(w)) if w.starts_with('b'))
                && self.peek_at(1) == Some(&Tok::Punct(':'))
            {
                if current.is_some() {
                    return self.err("a block has no terminator");
                }
                let b = self.block()?;
                self.expect(':')?;
                while f.blocks.len() <= b.index() {
                    f.add_block();
                }
                defined.resize(f.blocks.len(), false);
                if std::mem::replace(&mut defined[b.index()], true) {
                    return self.err(format!("{b} is defined twice"));
                }
                count += 1;
                current = Some(b);
                continue;
            }
            // An inlined call, before the blocks: `inlined @g in 0 at 12:5`.
            if current.is_none() && count == 0 && self.eat_word("inlined") {
                let callee = self.symbol()?;
                if !self.eat_word("in") {
                    return self.err("expected `in` and the scope of the call");
                }
                let parent = self.u32()?;
                if !self.eat_word("at") {
                    return self.err("expected `at` and the place of the call");
                }
                let line = self.u32()?;
                self.expect(':')?;
                let column = self.u32()?;
                f.inlined.push(InlinedCall { callee, parent, line, column });
                continue;
            }
            let Some(b) = current else {
                return self.err("an instruction is outside a block");
            };
            if let Some(term) = self.term()? {
                f.block_mut(b).term = term;
                current = None;
                continue;
            }
            let (v, ty) = if matches!(self.peek(), Some(Tok::Word(w)) if w.starts_with('v'))
                && self.peek_at(1) == Some(&Tok::Punct(':'))
            {
                let v = self.value()?;
                self.expect(':')?;
                let ty = self.ty()?;
                self.expect('=')?;
                (Some(v), Some(ty))
            } else {
                (None, None)
            };
            let inst = self.inst(ty)?;
            let access = matches!(inst, Inst::Load(..) | Inst::Store(..));
            let memory = matches!(&inst, Inst::Call(name, ..) if MEMORY_FUNCTIONS.contains(&name.as_str()));
            let align = if (access || memory) && self.eat_word("align") { self.u32()? } else { 0 };
            let hint = if access && self.eat_word("hint") { self.u32()? } else { 0 };
            let tag = if access { self.type_tag()? } else { TypeTag::NONE };
            if let Some(v) = v {
                while f.insts.len() <= v.index() {
                    f.insts.push(InstData {
                        inst: Inst::Nop,
                        ty: None,
                        tag: TypeTag::NONE,
                        align: 0,
                        hint: 0,
                        site: Site::NONE,
                    });
                }
                if f.insts[v.index()].ty.is_some() {
                    return self.err(format!("{v} is defined twice"));
                }
                f.insts[v.index()] = InstData { inst: inst.clone(), ty, tag, align, hint, site: Site::NONE };
            }
            body.push((b, v, inst, tag, align, hint));
        }
        // Instructions without a value are numbered after the others.
        for (b, v, inst, tag, align, hint) in body {
            let v = match v {
                Some(v) => v,
                None => f.add_inst(inst, None),
            };
            f.set_tag(v, tag);
            f.set_align(v, align);
            f.set_hint(v, hint);
            f.block_mut(b).insts.push(v);
        }
        if current.is_some() {
            return self.err(format!("the last block of @{} has no terminator", f.name));
        }
        if count != f.blocks.len() {
            let missing = f.block_ids().find(|b| !defined[b.index()]).expect("one is missing");
            return self.err(format!("{missing} is used in @{} but not defined", f.name));
        }
        Ok(f)
    }

    fn term(&mut self) -> Result<Option<Term>> {
        let t = if self.eat_word("ret") {
            let has_value = matches!(self.peek(), Some(Tok::Word(w)) if w.starts_with('v'))
                && self.peek_at(1) != Some(&Tok::Punct(':'));
            Term::Ret(if has_value { Some(self.value()?) } else { None })
        } else if self.eat_word("jump") {
            Term::Jump(self.block()?)
        } else if self.eat_word("br") {
            let c = self.value()?;
            self.expect(',')?;
            let t = self.block()?;
            self.expect(',')?;
            Term::Br(c, t, self.block()?)
        } else if self.eat_word("switch") {
            let v = self.value()?;
            self.expect(',')?;
            self.expect('[')?;
            let mut cases = vec![];
            while !self.eat_punct(']') {
                let k = self.int()?;
                self.expect(':')?;
                cases.push((k as u64, self.block()?));
                self.eat_punct(',');
            }
            self.expect(',')?;
            Term::Switch(v, cases, self.block()?)
        } else if self.eat_word("trap") {
            Term::Trap
        } else if self.eat_word("unreachable") {
            Term::Unreachable
        } else if self.eat_word("invoke") {
            let next = self.block()?;
            self.expect(',')?;
            Term::Invoke(next, self.block()?)
        } else if self.eat_word("resume") {
            Term::Resume(self.value()?)
        } else {
            return Ok(None);
        };
        Ok(Some(t))
    }

    fn inst(&mut self, ty: Option<Type>) -> Result<Inst> {
        let op = self.word()?;
        let two = |p: &mut Parser| -> Result<(Value, Value)> {
            let a = p.value()?;
            p.expect(',')?;
            Ok((a, p.value()?))
        };
        if let Some(b) = BinOp::from_name(&op) {
            // The flags, `nuw` and `nsw`, in either order.
            let mut wrap = Wrap::NONE;
            loop {
                if self.eat_word("nuw") {
                    wrap = wrap.join(Wrap::NUW);
                } else if self.eat_word("nsw") {
                    wrap = wrap.join(Wrap::NSW);
                } else {
                    break;
                }
            }
            let (x, y) = two(self)?;
            return Ok(Inst::Bin(b, x, y, wrap));
        }
        if let Some(m) = FmaOp::from_name(&op) {
            let (a, b) = two(self)?;
            self.expect(',')?;
            return Ok(Inst::Fma(m, a, b, self.value()?));
        }
        if let Some(u) = UnOp::from_name(&op) {
            return Ok(Inst::Unary(u, self.value()?));
        }
        if let Some(c) = CastOp::from_name(&op) {
            return Ok(Inst::Cast(c, self.value()?));
        }
        if let Some(b) = op.strip_prefix('v').and_then(BinOp::from_name) {
            let (x, y) = two(self)?;
            return Ok(Inst::VBin(b, x, y));
        }
        Ok(match op.as_str() {
            "param" => Inst::Param(self.u32()?),
            "iconst" => {
                let i = self.int()?;
                let mask = ty.unwrap_or(Type::I64).mask();
                Inst::Iconst(i as u64 & mask)
            }
            "fconst" => {
                let neg = self.eat_punct('-');
                let x = match self.next()? {
                    Tok::Float(x) => x,
                    Tok::Int(i) => i as f64,
                    Tok::Word(w) if w == "inf" => f64::INFINITY,
                    Tok::Word(w) if w == "NaN" => f64::NAN,
                    t => return self.err(format!("expected a float, found {t:?}")),
                };
                Inst::Fconst(if neg { -x } else { x })
            }
            "icmp" => {
                let w = self.word()?;
                let c = ICond::from_name(&w).map_or_else(|| self.err(format!("unknown condition {w}")), Ok)?;
                let (x, y) = two(self)?;
                Inst::Icmp(c, x, y)
            }
            "fcmp" => {
                let w = self.word()?;
                let c = FCond::from_name(&w).map_or_else(|| self.err(format!("unknown condition {w}")), Ok)?;
                let (x, y) = two(self)?;
                Inst::Fcmp(c, x, y)
            }
            "vconst" => {
                let Some(lane) = ty.and_then(Type::lane) else {
                    return self.err("vconst gives a vector");
                };
                self.expect('[')?;
                let mut bytes = [0u8; 32];
                for i in 0..ty.map_or(0, Type::lanes) {
                    if i > 0 {
                        self.expect(',')?;
                    }
                    let neg = self.eat_punct('-');
                    let bits = match (lane.is_float(), self.next()?) {
                        (_, Tok::Int(x)) => {
                            let x = if neg { -x } else { x };
                            if x < -(1i128 << 63) || x > u64::MAX as i128 {
                                return self.err(format!("{x} is out of range"));
                            }
                            x as u64 & lane.ty().mask()
                        }
                        (true, Tok::Float(x)) => float_bits(lane, if neg { -x } else { x }),
                        (true, Tok::Word(w)) if w == "inf" => {
                            float_bits(lane, if neg { f64::NEG_INFINITY } else { f64::INFINITY })
                        }
                        (_, t) => return self.err(format!("expected a lane of {lane:?}, found {t:?}")),
                    };
                    vector::set_lane_bits(&mut bytes, lane, i, bits);
                }
                self.expect(']')?;
                Inst::VConst(bytes)
            }
            "vicmp" => {
                let w = self.word()?;
                let c = ICond::from_name(&w).map_or_else(|| self.err(format!("unknown condition {w}")), Ok)?;
                let (x, y) = two(self)?;
                Inst::VIcmp(c, x, y)
            }
            "vfcmp" => {
                let w = self.word()?;
                let c = FCond::from_name(&w).map_or_else(|| self.err(format!("unknown condition {w}")), Ok)?;
                let (x, y) = two(self)?;
                Inst::VFcmp(c, x, y)
            }
            "vsplat" => Inst::VSplat(self.value()?),
            "vhalf" => {
                let a = self.value()?;
                self.expect(',')?;
                Inst::VHalf(a, self.lane_index()?)
            }
            "vconcat" => {
                let (a, b) = two(self)?;
                Inst::VConcat(a, b)
            }
            "vextract" => {
                let a = self.value()?;
                self.expect(',')?;
                Inst::VExtract(a, self.lane_index()?)
            }
            "vinsert" => {
                let (a, x) = two(self)?;
                self.expect(',')?;
                Inst::VInsert(a, x, self.lane_index()?)
            }
            "vshuffle" => {
                let (a, b) = two(self)?;
                self.expect(',')?;
                self.expect('[')?;
                let mut picks = [0u8; 32];
                let mut n = 0;
                while !self.eat_punct(']') {
                    if n > 0 {
                        self.expect(',')?;
                    }
                    if n == 32 {
                        return self.err("more than 32 lanes");
                    }
                    picks[n] = self.lane_index()?;
                    n += 1;
                }
                Inst::VShuffle(a, b, picks)
            }
            "select" => {
                let c = self.value()?;
                self.expect(',')?;
                let (x, y) = two(self)?;
                Inst::Select(c, x, y)
            }
            "load" => {
                let a = self.value()?;
                Inst::Load(a, self.offset()? as i32)
            }
            "store" => {
                let (x, a) = two(self)?;
                Inst::Store(x, a, self.offset()? as i32)
            }
            "slot" => {
                let size = self.u32()?;
                self.expect(',')?;
                Inst::Slot { size, align: self.u32()? }
            }
            "addr" => Inst::Addr(self.symbol()?),
            "call" => {
                let callee = self.symbol()?;
                self.expect('(')?;
                let sret = self.eat_word("sret");
                Inst::Call(callee, self.values(')')?, sret)
            }
            "call_ind" => {
                let p = self.value()?;
                self.expect('(')?;
                let sret = self.eat_word("sret");
                Inst::CallInd(p, self.values(')')?, sret)
            }
            _ if let Some(conv) = op.strip_suffix("call").and_then(Conv::from_word) => {
                let callee = self.symbol()?;
                self.expect('(')?;
                let sret = self.eat_word("sret");
                Inst::CallAs(conv, Callee::Symbol(callee), self.values(')')?, sret)
            }
            _ if let Some(conv) = op.strip_suffix("call_ind").and_then(Conv::from_word) => {
                let p = self.value()?;
                self.expect('(')?;
                let sret = self.eat_word("sret");
                Inst::CallAs(conv, Callee::Value(p), self.values(')')?, sret)
            }
            "phi" => {
                let mut incoming = vec![];
                loop {
                    self.expect('[')?;
                    let b = self.block()?;
                    self.expect(':')?;
                    incoming.push((b, self.value()?));
                    self.expect(']')?;
                    if !self.eat_punct(',') {
                        break;
                    }
                }
                Inst::Phi(incoming)
            }
            "sys" => {
                let w = self.word()?;
                let s = SysOp::from_name(&w).map_or_else(|| self.err(format!("unknown system request {w}")), Ok)?;
                self.expect('(')?;
                Inst::Sys(s, self.values(')')?)
            }
            "copy" => Inst::Copy(self.value()?),
            "asm" => self.asm()?,
            "result" => {
                let c = self.value()?;
                self.expect(',')?;
                Inst::Result(c, self.u32()?)
            }
            "retx" => {
                let n = self.u32()?;
                self.expect(',')?;
                Inst::RetExtra(n, self.value()?)
            }
            "landingpad" => {
                let mut cleanup = false;
                let mut clauses = vec![];
                // A landing pad without clauses stands alone on its line.
                let mut more = ["cleanup", "catch", "filter", "state"].iter().any(|w| self.is_word(w));
                while more {
                    if self.eat_word("cleanup") {
                        cleanup = true;
                    } else if self.eat_word("catch") {
                        clauses.push(Clause::Catch(if self.eat_word("null") { None } else { Some(self.symbol()?) }));
                    } else if self.eat_word("filter") {
                        self.expect('[')?;
                        let mut types = vec![];
                        while !self.eat_punct(']') {
                            types.push(self.symbol()?);
                            self.eat_punct(',');
                        }
                        clauses.push(Clause::Filter(types));
                    } else if self.eat_word("state") {
                        clauses.push(Clause::State(self.u32()?));
                    } else {
                        return self.err(format!("expected a clause of the landing pad, found {:?}", self.peek()));
                    }
                    more = self.eat_punct(',');
                }
                Inst::LandingPad { cleanup, clauses }
            }
            "typeid" => Inst::TypeId(self.symbol()?),
            "nop" => Inst::Nop,
            "alloca" => {
                let size = self.value()?;
                self.expect(',')?;
                Inst::Alloca(size, self.u32()?)
            }
            "stacksave" => Inst::StackSave,
            "stackargs" => Inst::StackArgs(self.u32()?),
            "stackrestore" => Inst::StackRestore(self.value()?),
            "debug" => {
                let var = self.u32()?;
                self.expect(',')?;
                let what = if self.eat_word("addr") {
                    DebugValue::Addr(self.value()?)
                } else if self.eat_word("const") {
                    let t = self.ty()?;
                    let i = self.int()?;
                    let bits = u64::try_from(i).or_else(|_| self.err(format!("{i} is out of range")))?;
                    DebugValue::Const(t, bits)
                } else if self.eat_word("declared") {
                    DebugValue::Declared
                } else if self.eat_word("unknown") {
                    DebugValue::Unknown
                } else if self.eat_word("out") {
                    DebugValue::Out
                } else if self.eat_word("line") {
                    let line = self.u32()?;
                    self.expect(':')?;
                    DebugValue::Line(line, self.u32()?)
                } else {
                    DebugValue::Value(self.value()?)
                };
                Inst::Debug(var, what)
            }
            _ => return self.err(format!("unknown instruction {op}")),
        })
    }
}

impl Parser {
    /// A string of UTF-8.
    fn text(&mut self) -> Result<String> {
        match self.next()? {
            Tok::Str(s) => String::from_utf8(s).or_else(|_| self.err("a string that is not UTF-8")),
            t => self.err(format!("expected a string, found {t:?}")),
        }
    }

    /// What follows `asm`.
    fn asm(&mut self) -> Result<Inst> {
        let (mut volatile, mut memory, mut intel, mut anywhere) = (false, false, false, false);
        loop {
            if self.eat_word("volatile") {
                volatile = true;
            } else if self.eat_word("memory") {
                memory = true;
            } else if self.eat_word("intel") {
                intel = true;
            } else if self.eat_word("anywhere") {
                anywhere = true;
            } else {
                break;
            }
        }
        let template = self.text()?;
        self.expect('[')?;
        let mut operands = vec![];
        while !self.eat_punct(']') {
            let word = self.word()?;
            operands.push(match word.as_str() {
                "out" => {
                    let early = self.eat_word("early");
                    let ty = self.ty()?;
                    AsmOperand::Out { ty, place: self.asm_place()?, early }
                }
                "in" => {
                    let place = self.asm_place()?;
                    AsmOperand::In { value: self.value()?, place }
                }
                "tied" => {
                    let to = self.u32()?;
                    AsmOperand::Tied { value: self.value()?, to }
                }
                "mem" => {
                    let addr = self.value()?;
                    let o = self.offset()?;
                    let offset = i32::try_from(o).or_else(|_| self.err(format!("offset {o} is out of range")))?;
                    AsmOperand::Mem { addr, offset }
                }
                w => return self.err(format!("unknown operand of asm {w}")),
            });
            self.eat_punct(',');
        }
        let mut clobbers = vec![];
        if self.eat_word("clobber") {
            self.expect('[')?;
            while !self.eat_punct(']') {
                clobbers.push(self.text()?);
                self.eat_punct(',');
            }
        }
        Ok(Inst::Asm(Box::new(Asm { template, intel, volatile, memory, anywhere, operands, clobbers })))
    }

    /// The constants an operand takes, after `constant`.
    fn asm_constants(&mut self) -> Result<Vec<AsmConstant>> {
        if !self.eat_punct('(') {
            return Ok(AsmConstant::ANY.into());
        }
        let mut takes = vec![];
        while !self.eat_punct(')') {
            let bits = |p: &mut Parser| {
                let bits = p.u32()?;
                u8::try_from(bits).or_else(|_| p.err(format!("{bits} bits is out of range")))
            };
            takes.push(if self.eat_word("symbol") {
                AsmConstant::Symbol
            } else if self.eat_word("add") {
                AsmConstant::Add
            } else if self.eat_word("sub") {
                AsmConstant::Sub
            } else if self.eat_word("logical") {
                AsmConstant::Logical(bits(self)?)
            } else if self.eat_word("move") {
                AsmConstant::Move(bits(self)?)
            } else {
                let end = |p: &mut Parser| {
                    let i = p.int()?;
                    i64::try_from(i).or_else(|_| p.err(format!("{i} is out of range")))
                };
                let min = end(self)?;
                if !self.eat_word("to") {
                    return self.err("expected the end of the range of a constant: to N");
                }
                AsmConstant::Range(min, end(self)?)
            });
            self.eat_punct(',');
        }
        Ok(takes)
    }

    fn asm_place(&mut self) -> Result<AsmPlace> {
        if matches!(self.peek(), Some(Tok::Str(_))) {
            return Ok(AsmPlace::Fixed(self.text()?));
        }
        let w = self.word()?;
        if w == "constant" {
            return Ok(AsmPlace::Constant(self.asm_constants()?));
        }
        AsmClass::from_name(&w).map(AsmPlace::Class).map_or_else(|| self.err(format!("unknown class {w}")), Ok)
    }
}

/// Reads a module from its text.
pub fn module(text: &str) -> Result<Module> {
    let toks = Lexer { src: text.as_bytes(), pos: 0, line: 1 }.tokens()?;
    Parser { toks, pos: 0 }.module()
}

/// The words before `fn` of the functions of other conventions than that of C
/// ([`Conv::word`]).
const CONVENTIONS: [&str; 6] = ["swift", "win64", "sysv", "regparm1", "regparm2", "regparm3"];

/// The bytes, at least, of a text for [`module_jobs`] to read it in threads.
const MIN_PARALLEL: usize = 1 << 20;

/// [`module`], the text read in pieces by `jobs` threads at most (the
/// calling one included): the same module, or the same error.
///
/// No token runs past the end of its line (a string that does is an
/// error), so a line that begins with `fn `, `export `, `data ` or the
/// word of a convention begins with a token, outside any string or comment: the text is
/// cut there, near even sizes, and each piece read as a module. When every
/// piece reads, each ended on an item it had read whole (a function ends
/// with its `}`, and the end of a data object, at the end of a piece, is
/// read as before a `fn` or a `data`): the pieces, one after the other, are
/// the items of the whole text. When a piece does not read, the whole text
/// is read on this thread, for the error and its line as [`module`] gives
/// them.
pub fn module_jobs(text: &str, jobs: usize) -> Result<Module> {
    if jobs <= 1 || text.len() < MIN_PARALLEL {
        return module(text);
    }
    let bytes = text.as_bytes();
    let starts_item = |at: usize| {
        let word = |w: &str| bytes[at..].starts_with(w.as_bytes()) && bytes.get(at + w.len()) == Some(&b' ');
        ["fn", "export", "data"].into_iter().chain(CONVENTIONS).any(word)
    };
    let pieces = (jobs * 4).min(text.len() / (MIN_PARALLEL / 4)).max(1);
    let mut cuts = vec![0];
    for k in 1..pieces {
        let mut at = (text.len() * k / pieces).max(*cuts.last().unwrap_or(&0));
        let found = loop {
            match bytes[at..].iter().position(|&c| c == b'\n') {
                Some(n) if at + n + 1 < bytes.len() => {
                    at += n + 1;
                    if starts_item(at) {
                        break Some(at);
                    }
                }
                _ => break None,
            }
        };
        match found {
            Some(at) if at > *cuts.last().unwrap_or(&0) => cuts.push(at),
            Some(_) => {}
            None => break,
        }
    }
    cuts.push(text.len());
    if cuts.len() < 3 {
        return module(text);
    }
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let read: Vec<Mutex<Option<Result<Module>>>> = (1..cuts.len()).map(|_| Mutex::new(None)).collect();
    let run = || {
        loop {
            let k = next.fetch_add(1, Ordering::Relaxed);
            let Some(slot) = read.get(k) else { break };
            let piece = module(&text[cuts[k]..cuts[k + 1]]);
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(piece);
        }
    };
    std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..jobs.min(read.len()))
            .filter_map(|_| std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(scope, run).ok())
            .collect();
        run();
        for h in helpers {
            if let Err(panic) = h.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
    let mut m = Module::default();
    for slot in read {
        match slot.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(Ok(piece)) => {
                m.functions.extend(piece.functions);
                m.data.extend(piece.data);
            }
            _ => return module(text),
        }
    }
    Ok(m)
}

/// Reads a module holding a single function, and gives the function.
pub fn function(text: &str) -> Result<Function> {
    let mut m = module(text)?;
    if m.functions.len() != 1 {
        return Err(Error::new(format!("expected one function, found {}", m.functions.len())));
    }
    Ok(m.functions.remove(0))
}

/// The bits of a float lane.
fn float_bits(lane: Lane, x: f64) -> u64 {
    if lane == Lane::F32 { (x as f32).to_bits() as u64 } else { x.to_bits() }
}
