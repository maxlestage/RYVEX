//! The tokens of the preprocessor: identifiers, numbers (pp-numbers, with
//! the separators of digits of C23: `0b1010'1010`),
//! character constants, string literals and punctuators, each with its place
//! and the white space before it.
//!
//! Lines joined by a backslash are joined before anything else; comments are
//! white space. The digraphs (`<:` for `[`) keep their spelling, which `#`
//! shows, up to the parser ([`undigraph`]); the trigraphs (`??=` for `#`)
//! are replaced first, where the edition of C has them ([`Syntax`]). The lexer never fails: a stray character, or a quote that is
//! not closed, becomes a token of its own, which the parser rejects if it
//! ever sees it (a skipped `#if 0` block may hold anything).

use crate::diag::Loc;
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ident,
    /// An identifier for the parser whatever its text: a word that is a
    /// keyword in other editions of C only (`inline` with `-std=c89`,
    /// [`crate::Dialect::plain_words`]).
    Name,
    Number,
    /// A character constant, quotes and prefix included.
    Char,
    /// A string literal, quotes and prefix included.
    Str,
    Punct,
    /// Anything else: a stray character, an unclosed quote.
    Other,
    /// A comment, where the lexer keeps them ([`Syntax::comments`]).
    Comment,
    /// The end of a file, as a marker in the stream of the preprocessor.
    Eof,
}

/// A set of macro names (by number), kept sorted: the macros a token was
/// produced by, which must not expand again inside it.
pub type HideSet = Option<Rc<Vec<u32>>>;

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: Kind,
    pub text: Rc<str>,
    pub loc: Loc,
    /// The first token of a line.
    pub bol: bool,
    /// White space comes before it.
    pub space: bool,
    pub hide: HideSet,
}

impl Token {
    pub fn is(&self, s: &str) -> bool {
        &*self.text == s && matches!(self.kind, Kind::Punct | Kind::Ident)
    }

    /// The line it ends on: a comment may have several.
    pub fn last_line(&self) -> u32 {
        let more = if self.kind == Kind::Comment { self.text.matches('\n').count() } else { 0 };
        self.loc.line + more as u32
    }

    /// The `#` of a directive or of a macro, or its digraph `%:`.
    pub fn is_hash(&self) -> bool {
        self.is("#") || self.is("%:")
    }

    /// The `##` of a macro, or its digraph `%:%:`.
    pub fn is_paste(&self) -> bool {
        self.is("##") || self.is("%:%:")
    }

    pub fn eof(loc: Loc) -> Token {
        Token { kind: Kind::Eof, text: "".into(), loc, bol: true, space: false, hide: None }
    }
}

const PUNCTS: [&str; 23] = [
    "<<=", ">>=", "...", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*=", "/=", "%=", "+=",
    "-=", "&=", "^=", "|=", "##",
];

/// The digraphs, the longest first, and what each stands for.
const DIGRAPHS: [(&str, &str); 6] = [("%:%:", "##"), ("%:", "#"), ("<:", "["), (":>", "]"), ("<%", "{"), ("%>", "}")];

/// What the lexer reads otherwise in some editions of C, as clang does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syntax {
    /// `??=`, `??(`, `??/`... stand for `#`, `[`, `\\`... everywhere, in
    /// strings too: in the editions of ISO before C23.
    pub trigraphs: bool,
    /// `<:`, `:>`, `<%`, `%>`, `%:` and `%:%:` stand for `[`, `]`, `{`, `}`,
    /// `#` and `##`: in all but the C89 of ISO.
    pub digraphs: bool,
    /// `//` starts a comment whatever follows. In the C89 and C94 of ISO,
    /// which have no such comment, it starts one but before a `*`, so that
    /// `a //* b */ c` divides, as there.
    pub line_comments: bool,
    /// The text is assembly (`FILE.S`): `$` is a character apart, not one of
    /// a name, and there is no separator of digits.
    pub assembler: bool,
    /// The comments are tokens (`cc -E -C`).
    pub comments: bool,
}

impl Default for Syntax {
    fn default() -> Syntax {
        Syntax { trigraphs: false, digraphs: true, line_comments: true, assembler: false, comments: false }
    }
}

/// The byte the trigraph `text` starts with stands for.
fn trigraph(text: &[u8]) -> Option<u8> {
    let [b'?', b'?', c, ..] = text else { return None };
    let at = b"=/'()!<>-".iter().position(|x| x == c)?;
    Some(b"#\\^[]|{}~"[at])
}

/// The tokens the preprocessor gives, as the parser reads them: the
/// digraphs as what they stand for.
pub fn undigraph(tokens: &mut [Token]) {
    for t in tokens.iter_mut().filter(|t| t.kind == Kind::Punct && t.text.len() > 1) {
        if let Some((_, plain)) = DIGRAPHS.iter().find(|(d, _)| **d == *t.text) {
            t.text = (*plain).into();
        }
    }
}

pub fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80
}

/// The text of a source file. A byte that is not of UTF-8 (a file in Latin-1)
/// becomes its octal escape, which a literal reads as the byte it was, as
/// clang and GCC keep it; elsewhere such a byte is in a comment, or an error.
pub fn source_text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for b in chunk.invalid() {
            text.push_str(&format!("\\{b:03o}"));
        }
    }
    text
}

pub fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

/// Splits a text into tokens. `file` is the index of the file in the source
/// map; every token gets its line and column.
pub fn tokenize(text: &str, file: u32, syntax: Syntax) -> Vec<Token> {
    // Join the lines ended by a backslash, keeping the place of each byte.
    let raw = text.as_bytes();
    let mut src = Vec::with_capacity(raw.len());
    let mut lines = Vec::with_capacity(raw.len());
    let mut cols = Vec::with_capacity(raw.len());
    let (mut line, mut col) = (1u32, 1u32);
    let mut i = 0;
    while i < raw.len() {
        let three = if syntax.trigraphs { trigraph(&raw[i..]) } else { None };
        let (c, len) = three.map_or((raw[i], 1), |c| (c, 3));
        if c == b'\\' {
            let mut j = i + len;
            while j < raw.len() && (raw[j] == b' ' || raw[j] == b'\t') {
                j += 1;
            }
            if j < raw.len() && raw[j] == b'\r' {
                j += 1;
            }
            if j < raw.len() && raw[j] == b'\n' {
                i = j + 1;
                line += 1;
                col = 1;
                continue;
            }
        }
        if c == b'\r' {
            i += 1;
            continue;
        }
        src.push(c);
        lines.push(line);
        cols.push(col);
        if c == b'\n' {
            line += 1;
            col = 1;
        } else {
            col += len as u32;
        }
        i += len;
    }
    lines.push(line);
    cols.push(col);

    let starts_name = |c: u8| is_ident_start(c) && !(syntax.assembler && c == b'$');
    let in_name = |c: u8| starts_name(c) || c.is_ascii_digit();
    let mut out = vec![];
    let mut bol = true;
    // The line that the tokens are on: that of the first of those joined, in
    // assembly, where a line is a statement.
    let mut first = 0;
    let mut space = false;
    let mut i = 0;
    let n = src.len();
    let comment = |out: &mut Vec<Token>, from: usize, to: usize, bol, space| {
        if syntax.comments {
            let text: Rc<str> = String::from_utf8_lossy(&src[from..to]).into();
            let loc = Loc { file, line: lines[from], col: cols[from] };
            out.push(Token { kind: Kind::Comment, text, loc, bol, space, hide: None });
        }
    };
    while i < n {
        let c = src[i];
        if c == b'\n' {
            bol = true;
            space = false;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == 0x0b || c == 0x0c {
            space = true;
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < n && src[i + 1] == b'/' && (syntax.line_comments || src.get(i + 2) != Some(&b'*')) {
            let from = i;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            comment(&mut out, from, i, bol, space);
            space = true;
            continue;
        }
        if c == b'/' && i + 1 < n && src[i + 1] == b'*' {
            let from = i;
            i += 2;
            while i < n && !(src[i] == b'*' && i + 1 < n && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            comment(&mut out, from, i, bol, space);
            space = true;
            continue;
        }
        let start = i;
        let kind;
        // Prefixes of string and character literals.
        let prefix = if src[i..].starts_with(b"u8\"") || src[i..].starts_with(b"u8'") {
            2
        } else if matches!(c, b'L' | b'u' | b'U') && i + 1 < n && matches!(src[i + 1], b'"' | b'\'') {
            1
        } else {
            0
        };
        if c.is_ascii_digit() || (c == b'.' && i + 1 < n && src[i + 1].is_ascii_digit()) {
            i += 1;
            while i < n {
                let d = src[i];
                if matches!(d, b'e' | b'E' | b'p' | b'P') && i + 1 < n && matches!(src[i + 1], b'+' | b'-') {
                    i += 2;
                } else if d == b'\'' && i + 1 < n && in_name(src[i + 1]) && !syntax.assembler {
                    // A separator of digits, as C23 has it: `1'000'000`.
                    i += 2;
                } else if in_name(d) || d == b'.' {
                    i += 1;
                } else {
                    break;
                }
            }
            kind = Kind::Number;
        } else if src[i + prefix] == b'"' || src[i + prefix] == b'\'' {
            let q = src[i + prefix];
            let mut j = i + prefix + 1;
            let mut closed = false;
            while j < n && src[j] != b'\n' {
                if src[j] == b'\\' && j + 1 < n {
                    j += 2;
                    continue;
                }
                if src[j] == q {
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                i = j + 1;
                kind = if q == b'"' { Kind::Str } else { Kind::Char };
            } else {
                // In assembly the rest of the line is one token: an
                // apostrophe in a comment hides what is after it.
                i = if syntax.assembler { j } else { i + prefix + 1 };
                kind = Kind::Other;
            }
        } else if starts_name(c) {
            while i < n && in_name(src[i]) {
                i += 1;
            }
            kind = Kind::Ident;
        } else if let Some((d, _)) =
            DIGRAPHS.iter().find(|(d, _)| syntax.digraphs && src[i..].starts_with(d.as_bytes()))
        {
            i += d.len();
            kind = Kind::Punct;
        } else if let Some(p) = PUNCTS.iter().find(|p| src[i..].starts_with(p.as_bytes())) {
            i += p.len();
            kind = Kind::Punct;
        } else if b"[](){}.&*+-~!/%<>^|?:;=,#".contains(&c) {
            i += 1;
            kind = Kind::Punct;
        } else {
            // One character, whole if it is beyond ASCII.
            i += 1;
            while i < n && (src[i] & 0xc0) == 0x80 {
                i += 1;
            }
            kind = Kind::Other;
        }
        let text: Rc<str> = String::from_utf8_lossy(&src[start..i]).into();
        if bol || !syntax.assembler {
            first = lines[start];
        }
        out.push(Token { kind, text, loc: Loc { file, line: first, col: cols[start] }, bol, space, hide: None });
        bol = false;
        space = false;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(s: &str) -> Vec<String> {
        tokenize(s, 0, Syntax::default()).iter().map(|t| t.text.to_string()).collect()
    }

    #[test]
    fn tokens_and_places() {
        assert_eq!(
            texts("a+=b->c...1.5e+3f 'x' L\"s\\\"t\""),
            ["a", "+=", "b", "->", "c", "...", "1.5e+3f", "'x'", "L\"s\\\"t\""]
        );
        let t = tokenize("int\n  x; /* c\n */ y // z\n", 0, Syntax::default());
        assert_eq!((t[1].loc.line, t[1].loc.col, t[1].bol), (2, 3, true));
        assert_eq!((t[3].text.as_ref(), t[3].loc.line, t[3].bol, t[3].space), ("y", 3, false, true));
    }

    #[test]
    fn spliced_lines() {
        let t = tokenize("#define A 1 \\\n + 2\nA", 0, Syntax::default());
        assert_eq!(t.iter().map(|t| t.text.to_string()).collect::<Vec<_>>(), ["#", "define", "A", "1", "+", "2", "A"]);
        assert!(!t[4].bol);
        assert!(t[6].bol);
        assert_eq!(t[6].loc.line, 3);
    }

    #[test]
    fn separators_of_digits() {
        assert_eq!(texts("1'000'000 0x7f'ff 'a' x'"), ["1'000'000", "0x7f'ff", "'a'", "x", "'"]);
    }

    #[test]
    fn digraphs_and_trigraphs() {
        let with = |s: &str, syntax| -> Vec<String> {
            let mut t = tokenize(s, 0, syntax);
            undigraph(&mut t);
            t.iter().map(|t| t.text.to_string()).collect()
        };
        let gnu = Syntax::default();
        assert_eq!(with("a<:1:> <%%> %:%: %:%d", gnu), ["a", "[", "1", "]", "{", "}", "##", "#", "%", "d"]);
        assert_eq!(tokenize("%:%:", 0, gnu)[0].text.as_ref(), "%:%:");
        assert_eq!(with("a<:1", Syntax { digraphs: false, ..gnu }), ["a", "<", ":", "1"]);
        assert_eq!(with("\"??=\" ??(", gnu), ["\"??=\"", "?", "?", "("]);
        let iso = Syntax { trigraphs: true, ..gnu };
        assert_eq!(with("\"??=??/n???)\" ??(", iso), ["\"#\\n?]\"", "["]);
        // `??/` joins two lines, in a comment too; the places are those of
        // the source.
        let t = tokenize("a ??/\nb // c ??/\nd\n??( e", 0, iso);
        assert_eq!(t.iter().map(|t| &*t.text).collect::<Vec<_>>(), ["a", "b", "[", "e"]);
        assert_eq!((t[3].loc.line, t[3].loc.col), (4, 5));
    }

    #[test]
    fn line_comments_of_c89() {
        assert_eq!(texts("8 //* a */ 2\n; // b"), ["8", ";"]);
        let old = Syntax { line_comments: false, ..Syntax::default() };
        let t = tokenize("8 //* a */ 2\n; // b", 0, old);
        assert_eq!(t.iter().map(|t| &*t.text).collect::<Vec<_>>(), ["8", "/", "2", ";"]);
    }

    #[test]
    fn unclosed_quote_is_a_token() {
        assert_eq!(tokenize("it's", 0, Syntax::default())[1].kind, Kind::Other);
    }
}
