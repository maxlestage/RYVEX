//! Where each instruction of a `.ry-ir` file is: the line of every value,
//! void instruction, block label and terminator.
//!
//! The parser of `ryvex-ir` keeps no positions, so the text is scanned here
//! again. Values are numbered as the parser numbers them: `vN:` is `vN`, and
//! the instructions without a value are numbered after all the others, in the
//! order of the text, from one past the highest `vN` of the function.

use ryvex_ir::{BinOp, Block, CastOp, Module, UnOp, Value};

/// What a line holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The `fn` line.
    Header,
    /// A label `bN:`.
    Label(Block),
    /// An instruction, with a value or not.
    Inst(Block, Value),
    /// The terminator of a block.
    Term(Block),
    /// The closing brace.
    End,
}

/// The lines of one function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionLines {
    pub name: String,
    /// The line of `fn`.
    pub line: u32,
    /// The line of the closing brace.
    pub end: u32,
    /// The line of each value (`Value(i)` is `values[i]`), void instructions included.
    pub values: Vec<Option<u32>>,
    /// The line of each label (`Block(i)` is `labels[i]`).
    pub labels: Vec<Option<u32>>,
    /// The line of each terminator.
    pub terms: Vec<Option<u32>>,
    /// The instructions of each block, in order, as the parser places them.
    pub insts: Vec<Vec<Value>>,
    /// Every item in the order of the text: (line, place).
    pub items: Vec<(u32, Place)>,
}

impl FunctionLines {
    pub fn value_line(&self, v: Value) -> Option<u32> {
        self.values.get(v.index()).copied().flatten()
    }

    pub fn label_line(&self, b: Block) -> Option<u32> {
        self.labels.get(b.index()).copied().flatten()
    }

    pub fn term_line(&self, b: Block) -> Option<u32> {
        self.terms.get(b.index()).copied().flatten()
    }

    /// The line of the first instruction of a block, or of its terminator.
    pub fn block_code_line(&self, b: Block) -> Option<u32> {
        let first = self.insts.get(b.index()).and_then(|i| i.first()).and_then(|&v| self.value_line(v));
        first.or_else(|| self.term_line(b))
    }
}

/// The lines of every function of a file, in the order of the text (which is
/// the order of [`Module::functions`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineMap {
    pub functions: Vec<FunctionLines>,
}

impl LineMap {
    /// Scans the text of a module. It must be text the parser accepts; the
    /// errors here are only for what the scan cannot follow.
    pub fn scan(text: &str) -> Result<LineMap, String> {
        let toks = lex(text)?;
        let mut functions = vec![];
        let mut i = 0;
        while i < toks.len() {
            if toks[i].tok == Tok::Word("fn".into()) {
                let (f, next) = function(&toks, i)?;
                functions.push(f);
                i = next;
            } else {
                i += 1;
            }
        }
        Ok(LineMap { functions })
    }

    pub fn function(&self, name: &str) -> Option<&FunctionLines> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// Checks that the module is the one of the text: same functions, same
    /// blocks, same instructions with the same numbers.
    pub fn check(&self, m: &Module) -> Result<(), String> {
        if self.functions.len() != m.functions.len() {
            return Err(format!("the text has {} functions, the module {}", self.functions.len(), m.functions.len()));
        }
        for (fl, f) in self.functions.iter().zip(&m.functions) {
            self.check_function(fl, f)?;
        }
        Ok(())
    }

    /// Checks one function against its lines.
    pub fn check_function(&self, fl: &FunctionLines, f: &ryvex_ir::Function) -> Result<(), String> {
        if fl.name != f.name {
            return Err(format!("@{} in the text, @{} in the module", fl.name, f.name));
        }
        if fl.insts.len() != f.blocks.len() {
            return Err(format!(
                "@{}: {} blocks in the text, {} in the module",
                f.name,
                fl.insts.len(),
                f.blocks.len()
            ));
        }
        for b in f.block_ids() {
            if fl.insts[b.index()] != f.block(b).insts {
                return Err(format!("@{}: {b} differs between the text and the module", f.name));
            }
        }
        Ok(())
    }

    /// The function and the place at a line, if a line holds one.
    pub fn at_line(&self, line: u32) -> Option<(usize, Place)> {
        for (i, f) in self.functions.iter().enumerate() {
            if line < f.line || line > f.end {
                continue;
            }
            if let Some(&(_, p)) = f.items.iter().find(|it| it.0 == line) {
                return Some((i, p));
            }
            return None;
        }
        None
    }

    /// The function whose text holds a line.
    pub fn function_at_line(&self, line: u32) -> Option<usize> {
        self.functions.iter().position(|f| f.line <= line && line <= f.end)
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(String),
    Sym(String),
    Str,
    Num,
    Punct(char),
}

struct Token {
    tok: Tok,
    line: u32,
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'$'
}

/// Skips a quoted string starting at `pos`; gives the position after it.
fn skip_string(src: &[u8], mut pos: usize, line: u32) -> Result<usize, String> {
    pos += 1;
    loop {
        match src.get(pos) {
            None | Some(b'\n') => return Err(format!("line {line}: a string is not closed")),
            Some(b'"') => return Ok(pos + 1),
            Some(b'\\') => pos += 2,
            Some(_) => pos += 1,
        }
    }
}

fn lex(text: &str) -> Result<Vec<Token>, String> {
    let src = text.as_bytes();
    let mut out = vec![];
    let mut pos = 0;
    let mut line = 1u32;
    while pos < src.len() {
        let c = src[pos];
        match c {
            b'\n' => {
                line += 1;
                pos += 1;
            }
            b';' => {
                while pos < src.len() && src[pos] != b'\n' {
                    pos += 1;
                }
            }
            b'@' => {
                pos += 1;
                let name = if src.get(pos) == Some(&b'"') {
                    let end = skip_string(src, pos, line)?;
                    let s = String::from_utf8_lossy(&src[pos + 1..end - 1]).into_owned();
                    pos = end;
                    s
                } else {
                    let start = pos;
                    while pos < src.len() && is_word(src[pos]) {
                        pos += 1;
                    }
                    String::from_utf8_lossy(&src[start..pos]).into_owned()
                };
                out.push(Token { tok: Tok::Sym(name), line });
            }
            b'"' => {
                pos = skip_string(src, pos, line)?;
                out.push(Token { tok: Tok::Str, line });
            }
            b'0'..=b'9' => {
                pos = skip_number(src, pos);
                out.push(Token { tok: Tok::Num, line });
            }
            b'-' if src.get(pos + 1).is_some_and(u8::is_ascii_digit) => {
                pos = skip_number(src, pos);
                out.push(Token { tok: Tok::Num, line });
            }
            b'-' if src.get(pos + 1) == Some(&b'>') => {
                pos += 2;
                out.push(Token { tok: Tok::Punct('>'), line });
            }
            c if is_word(c) => {
                let start = pos;
                while pos < src.len() && is_word(src[pos]) {
                    pos += 1;
                }
                out.push(Token { tok: Tok::Word(String::from_utf8_lossy(&src[start..pos]).into_owned()), line });
            }
            c if c.is_ascii_whitespace() => pos += 1,
            c => {
                pos += 1;
                out.push(Token { tok: Tok::Punct(c as char), line });
            }
        }
    }
    Ok(out)
}

/// As the parser reads numbers: letters, digits, dots, and a sign after an exponent.
fn skip_number(src: &[u8], start: usize) -> usize {
    let mut pos = start + 1;
    while pos < src.len() {
        let c = src[pos];
        let exp_sign = (c == b'-' || c == b'+') && matches!(src[pos - 1], b'e' | b'E');
        if c.is_ascii_alphanumeric() || c == b'.' || exp_sign {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

const TERMS: [&str; 8] = ["ret", "jump", "br", "switch", "trap", "unreachable", "invoke", "resume"];

const OPS: [&str; 27] = [
    "param",
    "iconst",
    "fconst",
    "icmp",
    "fcmp",
    "select",
    "load",
    "store",
    "slot",
    "addr",
    "call",
    "call_ind",
    "phi",
    "sys",
    "copy",
    "result",
    "retx",
    "nop",
    "asm",
    "debug",
    "stackrestore",
    "swiftcall",
    "swiftcall_ind",
    "win64call",
    "win64call_ind",
    "sysvcall",
    "sysvcall_ind",
];

fn is_op(w: &str) -> bool {
    OPS.contains(&w) || BinOp::from_name(w).is_some() || UnOp::from_name(w).is_some() || CastOp::from_name(w).is_some()
}

fn numbered(w: &str, prefix: char) -> Option<u32> {
    w.strip_prefix(prefix).and_then(|n| n.parse().ok())
}

/// Scans a function from its `fn` token; gives it and the index after its body.
fn function(toks: &[Token], start: usize) -> Result<(FunctionLines, usize), String> {
    let line = toks[start].line;
    let name = match toks.get(start + 1).map(|t| &t.tok) {
        Some(Tok::Sym(s)) => s.clone(),
        _ => return Err(format!("line {line}: a function without a name")),
    };
    let mut i = start + 2;
    while i < toks.len() && toks[i].tok != Tok::Punct('{') {
        i += 1;
    }
    i += 1;
    let mut f = FunctionLines { name, line, ..FunctionLines::default() };
    // The block being read, and the instructions without a value: (block, index in it, line).
    let mut current: Option<Block> = None;
    let mut voids: Vec<(Block, usize, u32)> = vec![];
    let mut max_value: Option<u32> = None;
    let mut depth = 0i32;
    loop {
        let Some(t) = toks.get(i) else {
            return Err(format!("line {line}: @{} is not closed", f.name));
        };
        let next_is_colon = toks.get(i + 1).is_some_and(|n| n.tok == Tok::Punct(':'));
        let prev_is_eq = i > 0 && toks[i - 1].tok == Tok::Punct('=');
        match &t.tok {
            Tok::Punct('}') if depth == 0 => {
                f.end = t.line;
                i += 1;
                break;
            }
            Tok::Punct('[' | '(') => depth += 1,
            Tok::Punct(']' | ')') => depth -= 1,
            Tok::Word(w) if depth == 0 => {
                if let (Some(n), true) = (numbered(w, 'b'), next_is_colon) {
                    let b = Block(n);
                    grow(&mut f.labels, n as usize);
                    grow(&mut f.terms, n as usize);
                    while f.insts.len() <= n as usize {
                        f.insts.push(vec![]);
                    }
                    f.labels[n as usize] = Some(t.line);
                    f.items.push((t.line, Place::Label(b)));
                    current = Some(b);
                } else if let (Some(n), true) = (numbered(w, 'v'), next_is_colon) {
                    let b = current.ok_or_else(|| format!("line {}: an instruction outside a block", t.line))?;
                    let v = Value(n);
                    grow(&mut f.values, n as usize);
                    f.values[n as usize] = Some(t.line);
                    f.insts[b.index()].push(v);
                    f.items.push((t.line, Place::Inst(b, v)));
                    max_value = Some(max_value.map_or(n, |m| m.max(n)));
                    // Skips `vN : type =` and the operation.
                    i += 4;
                } else if TERMS.contains(&w.as_str()) {
                    let b = current.take().ok_or_else(|| format!("line {}: a terminator outside a block", t.line))?;
                    f.terms[b.index()] = Some(t.line);
                    f.items.push((t.line, Place::Term(b)));
                } else if is_op(w) && !prev_is_eq {
                    let b = current.ok_or_else(|| format!("line {}: an instruction outside a block", t.line))?;
                    // Numbered once the body is read; a placeholder until then.
                    voids.push((b, f.insts[b.index()].len(), t.line));
                    f.insts[b.index()].push(Value(u32::MAX));
                    f.items.push((t.line, Place::Inst(b, Value(u32::MAX))));
                }
            }
            _ => {}
        }
        i += 1;
    }
    // The instructions without a value, numbered after the others in the order of the text.
    let base = max_value.map_or(0, |m| m + 1);
    let mut void_items = f.items.iter_mut().filter(|it| matches!(it.1, Place::Inst(_, Value(u32::MAX))));
    for (k, &(b, at, line)) in voids.iter().enumerate() {
        let v = Value(base + k as u32);
        f.insts[b.index()][at] = v;
        grow(&mut f.values, v.index());
        f.values[v.index()] = Some(line);
        if let Some(item) = void_items.next() {
            item.1 = Place::Inst(b, v);
        }
    }
    f.items.insert(0, (line, Place::Header));
    f.items.push((f.end, Place::End));
    Ok((f, i))
}

fn grow(v: &mut Vec<Option<u32>>, index: usize) {
    if v.len() <= index {
        v.resize(index + 1, None);
    }
}
