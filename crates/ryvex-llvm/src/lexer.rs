//! The tokens of textual LLVM IR.

use crate::Error;

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    /// `%name`, `%0`, `%"quoted"`.
    Local(String),
    /// `@name`, `@0`, `@"quoted"`.
    Global(String),
    /// `!name` or `!0`; a lone `!` (before `{` or a string) is `Meta("")`.
    Meta(String),
    /// `#0`, `#dbg_value`.
    Hash(String),
    /// `$name`, a comdat.
    Comdat(String),
    /// A keyword or a type name: `define`, `i32`, `x`...
    Ident(String),
    /// `name:` at the start of a block.
    Label(String),
    /// An integer, as written: decimal, or `u0x...` and `s0x...`, in
    /// hexadecimal, without or with a sign.
    Int(String),
    /// A float, as written: decimal, or `0x1.8p3`, in the hexadecimal of C.
    Float(String),
    /// `0x...`, `0xK...`, `0xL...`, `0xH...`, `f0x...`: a float written in
    /// hexadecimal; and those that are no number, written with their sign
    /// (`+inf`, `-qnan`, `+nan(0x12)`, `-snan(0x1)`).
    HexFloat(String),
    /// `"..."`, unescaped.
    Str(Vec<u8>),
    /// `c"..."`, unescaped.
    CStr(Vec<u8>),
    /// `...`
    Ellipsis,
    Punct(char),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$' | b'-')
}

/// Reads a quoted string at `s[i]` (the opening quote); returns its bytes and
/// the index after the closing quote.
fn quoted(s: &[u8], mut i: usize, line: u32) -> Result<(Vec<u8>, usize), Error> {
    let mut out = vec![];
    i += 1;
    loop {
        match s.get(i) {
            None => return Err(Error::new(line, "unterminated string")),
            Some(b'"') => return Ok((out, i + 1)),
            Some(b'\\') => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (s.get(i + 1).copied().and_then(hex), s.get(i + 2).copied().and_then(hex)) {
                    (Some(a), Some(b)) => {
                        out.push((a * 16 + b) as u8);
                        i += 3;
                    }
                    _ if s.get(i + 1) == Some(&b'\\') => {
                        out.push(b'\\');
                        i += 2;
                    }
                    _ => {
                        out.push(b'\\');
                        i += 1;
                    }
                }
            }
            Some(&c) => {
                out.push(c);
                i += 1;
            }
        }
    }
}

/// A name after a sigil: quoted, or made of identifier characters.
fn name(s: &[u8], i: usize, line: u32) -> Result<(String, usize), Error> {
    if s.get(i) == Some(&b'"') {
        let (bytes, end) = quoted(s, i, line)?;
        return Ok((String::from_utf8_lossy(&bytes).into_owned(), end));
    }
    let mut end = i;
    while end < s.len() && is_ident_char(s[end]) {
        end += 1;
    }
    Ok((String::from_utf8_lossy(&s[i..end]).into_owned(), end))
}

/// The length of a float in the hexadecimal of C at the start of `s`: a sign
/// or none, `0x`, digits, a point, digits or none, `p` and the exponent.
fn c_float(s: &[u8]) -> Option<usize> {
    let mut at = usize::from(matches!(s.first(), Some(b'-' | b'+')));
    if s.get(at..at + 2) != Some(b"0x") {
        return None;
    }
    at += 2;
    let digits = |from: usize, hex: bool| {
        let digit = |c: &&u8| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() };
        from + s[from.min(s.len())..].iter().take_while(digit).count()
    };
    let point = digits(at, true);
    if point == at || s.get(point) != Some(&b'.') {
        return None;
    }
    let p = digits(point + 1, true);
    if s.get(p) != Some(&b'p') {
        return None;
    }
    let exponent = p + 1 + usize::from(matches!(s.get(p + 1), Some(b'-' | b'+')));
    let end = digits(exponent, false);
    (end > exponent).then_some(end)
}

pub fn lex(text: &str) -> Result<Vec<Token>, Error> {
    let s = text.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    let mut line = 1u32;
    while i < s.len() {
        let c = s[i];
        let push = |out: &mut Vec<Token>, tok: Tok| out.push(Token { tok, line });
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b';' => {
                while i < s.len() && s[i] != b'\n' {
                    i += 1;
                }
            }
            // `/* (nan inf) */`, which LLVM writes after some arguments.
            b'/' if s.get(i + 1) == Some(&b'*') => {
                let opened = line;
                i += 2;
                while !s[i.min(s.len())..].starts_with(b"*/") {
                    match s.get(i) {
                        None => return Err(Error::new(opened, "a comment without an end")),
                        Some(b'\n') => line += 1,
                        Some(_) => {}
                    }
                    i += 1;
                }
                i += 2;
            }
            b'%' | b'@' | b'$' => {
                let (n, end) = name(s, i + 1, line)?;
                push(
                    &mut out,
                    match c {
                        b'%' => Tok::Local(n),
                        b'@' => Tok::Global(n),
                        _ => Tok::Comdat(n),
                    },
                );
                i = end;
            }
            b'!' => {
                let (n, end) = name(s, i + 1, line)?;
                push(&mut out, Tok::Meta(n));
                i = end;
            }
            b'#' => {
                let (n, end) = name(s, i + 1, line)?;
                push(&mut out, Tok::Hash(n));
                i = end;
            }
            b'"' => {
                let (bytes, end) = quoted(s, i, line)?;
                if s.get(end) == Some(&b':') {
                    push(&mut out, Tok::Label(String::from_utf8_lossy(&bytes).into_owned()));
                    i = end + 1;
                } else {
                    push(&mut out, Tok::Str(bytes));
                    i = end;
                }
            }
            b'c' if s.get(i + 1) == Some(&b'"') => {
                let (bytes, end) = quoted(s, i + 1, line)?;
                push(&mut out, Tok::CStr(bytes));
                i = end;
            }
            b'.' if s[i..].starts_with(b"...") => {
                push(&mut out, Tok::Ellipsis);
                i += 3;
            }
            // `f0x...`, of newer versions of LLVM: the bits of the float.
            b'f' if s[i..].starts_with(b"f0x") && s.get(i + 3).is_some_and(|c| c.is_ascii_hexdigit()) => {
                let mut end = i + 3;
                while end < s.len() && s[end].is_ascii_hexdigit() {
                    end += 1;
                }
                push(&mut out, Tok::HexFloat(String::from_utf8_lossy(&s[i..end]).into_owned()));
                i = end;
            }
            // `0x1.8p3`, `-0x1.8p3`, `+0x1.8p3`.
            _ if c_float(&s[i..]).is_some() => {
                let end = i + c_float(&s[i..]).unwrap_or_default();
                push(&mut out, Tok::Float(String::from_utf8_lossy(&s[i..end]).into_owned()));
                i = end;
            }
            b'u' | b's' if s[i + 1..].starts_with(b"0x") && s.get(i + 3).is_some_and(|c| c.is_ascii_hexdigit()) => {
                let mut end = i + 3;
                while end < s.len() && s[end].is_ascii_hexdigit() {
                    end += 1;
                }
                push(&mut out, Tok::Int(String::from_utf8_lossy(&s[i..end]).into_owned()));
                i = end;
            }
            b'0' if s.get(i + 1) == Some(&b'x') => {
                // With the point of one that is not whole, refused later.
                let mut end = i + 2;
                while end < s.len() && (s[end].is_ascii_alphanumeric() || s[end] == b'.') {
                    end += 1;
                }
                push(&mut out, Tok::HexFloat(String::from_utf8_lossy(&s[i..end]).into_owned()));
                i = end;
            }
            b'-' | b'+' if s.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) => {
                let mut end = i + 1;
                while end < s.len() && s[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                if s[end..].starts_with(b"(0x") {
                    end += 3;
                    while end < s.len() && s[end].is_ascii_hexdigit() {
                        end += 1;
                    }
                    end += usize::from(s.get(end) == Some(&b')'));
                }
                push(&mut out, Tok::HexFloat(String::from_utf8_lossy(&s[i..end]).into_owned()));
                i = end;
            }
            b'-' | b'+' | b'0'..=b'9' => {
                let mut end = i + 1;
                while end < s.len() && s[end].is_ascii_digit() {
                    end += 1;
                }
                if c.is_ascii_digit() && s.get(end) == Some(&b':') {
                    push(&mut out, Tok::Label(String::from_utf8_lossy(&s[i..end]).into_owned()));
                    i = end + 1;
                    continue;
                }
                if c.is_ascii_digit() && end < s.len() && is_ident_char(s[end]) && s[end] != b'.' {
                    // A label or name made of digits and letters: `1abc:`.
                    let (n, e) = name(s, i, line)?;
                    if s.get(e) == Some(&b':') {
                        push(&mut out, Tok::Label(n));
                        i = e + 1;
                    } else {
                        push(&mut out, Tok::Ident(n));
                        i = e;
                    }
                    continue;
                }
                let mut float = false;
                if s.get(end) == Some(&b'.') && s.get(end + 1).is_some_and(|c| c.is_ascii_digit() || *c == b'e') {
                    float = true;
                    end += 1;
                    while end < s.len() && s[end].is_ascii_digit() {
                        end += 1;
                    }
                }
                if matches!(s.get(end), Some(b'e' | b'E'))
                    && (s.get(end + 1).is_some_and(|c| c.is_ascii_digit())
                        || (matches!(s.get(end + 1), Some(b'+' | b'-'))
                            && s.get(end + 2).is_some_and(|c| c.is_ascii_digit())))
                {
                    float = true;
                    end += 2;
                    while end < s.len() && s[end].is_ascii_digit() {
                        end += 1;
                    }
                }
                let text = String::from_utf8_lossy(&s[i..end]).into_owned();
                if text == "-" || text == "+" {
                    return Err(Error::new(line, format!("unexpected `{text}`")));
                }
                push(&mut out, if float { Tok::Float(text) } else { Tok::Int(text) });
                i = end;
            }
            b'=' | b',' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'<' | b'>' | b'*' | b':' | b'|' => {
                push(&mut out, Tok::Punct(c as char));
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' || c == b'.' => {
                let (n, end) = name(s, i, line)?;
                if s.get(end) == Some(&b':') {
                    push(&mut out, Tok::Label(n));
                    i = end + 1;
                } else {
                    push(&mut out, Tok::Ident(n));
                    i = end;
                }
            }
            // Anything else (`^` of summaries, `&`...) only appears on lines
            // the parser skips; it is kept as punctuation.
            _ => {
                push(&mut out, Tok::Punct(c as char));
                i += 1;
            }
        }
    }
    Ok(out)
}
