//! The statements to read: those of the files, of the macros and of the
//! repetitions, without what the conditions leave out.

use super::directives::name_of;
use super::{Assembler, Spot, is_name};
use crate::source::{Result, Statement, label_of, split_operands, statements, string};
use std::collections::HashMap;
use std::rc::Rc;

/// A macro of `.macro`.
#[derive(Debug)]
pub struct Macro {
    args: Vec<Argument>,
    body: String,
}

/// An argument of a macro: its name, its value when a call does not give
/// one.
#[derive(Debug)]
struct Argument {
    name: String,
    default: Option<String>,
    required: bool,
    /// The last one, that takes all that is left.
    rest: bool,
}

/// A text being read.
pub struct Level {
    statements: Vec<Statement>,
    next: usize,
    /// The file and what to add to the lines; a macro has the place of the
    /// statement that calls it.
    file: u32,
    shift: i64,
    fixed: Option<Spot>,
    is_macro: bool,
    /// The conditions open when it was entered.
    conditions: usize,
}

impl Level {
    pub fn file(statements: Vec<Statement>, file: u32) -> Level {
        Level { statements, next: 0, file, shift: 0, fixed: None, is_macro: false, conditions: 0 }
    }
}

/// An `.if` that is not closed.
struct Condition {
    /// Whether its statements are read, and whether a part of it was.
    taking: bool,
    taken: bool,
    /// Whether what it is in is read.
    outer: bool,
    last: bool,
}

#[derive(Default)]
pub struct Input {
    levels: Vec<Level>,
    conditions: Vec<Condition>,
    pub macros: HashMap<String, Rc<Macro>>,
    /// How many macros were called: `\@`.
    calls: u64,
}

impl Input {
    pub fn push(&mut self, mut level: Level) -> Result<()> {
        if self.levels.len() > 200 {
            return Err("macros or files too deep in each other".into());
        }
        level.conditions = self.conditions.len();
        self.levels.push(level);
        Ok(())
    }

    fn skipping(&self) -> bool {
        self.conditions.last().is_some_and(|c| !c.taking)
    }
}

/// The word a statement starts with, in small letters, and what follows.
fn first_word(text: &str) -> (String, &str) {
    let end = text.find(|c: char| c.is_whitespace() || c == ',').unwrap_or(text.len());
    (text[..end].to_ascii_lowercase(), text[end..].trim())
}

/// Where a directive of a condition starts after the labels of a statement.
fn after_labels(text: &str) -> Option<usize> {
    let mut rest = text;
    while let Ok(Some((_, after))) = label_of(rest) {
        rest = after.trim_start();
    }
    let word = first_word(rest).0;
    let of_condition =
        word.starts_with(".if") || matches!(&word[..], ".else" | ".elseif" | ".elsif" | ".endif" | ".endc");
    (rest.len() < text.len() && of_condition).then_some(text.len() - rest.len())
}

impl Assembler<'_> {
    /// The next statement of the text, whatever the conditions say.
    fn raw(&mut self) -> Result<Option<String>> {
        loop {
            let Some(level) = self.input.levels.last_mut() else { return Ok(None) };
            let Some(s) = level.statements.get_mut(level.next) else {
                let open = level.conditions;
                self.input.levels.pop();
                if self.input.conditions.len() > open {
                    self.input.conditions.truncate(open);
                    return Err("an .if without its .endif".into());
                }
                continue;
            };
            level.next += 1;
            let text = std::mem::take(&mut s.text);
            let line = (i64::from(s.line) + level.shift) as u32;
            // `# 12 "file"`, what a preprocessor writes.
            if let Some(marker) = text.strip_prefix('#') {
                if level.fixed.is_none() {
                    let marker = marker.trim_start();
                    let (number, name) = marker.split_at(marker.find(|c: char| !c.is_ascii_digit()).unwrap_or(0));
                    level.shift =
                        number.parse::<i64>().map_err(|_| format!("{text:?} is no statement"))? - i64::from(s.line) - 1;
                    let name = name.trim_start();
                    if !name.starts_with('"') {
                        return Err(format!("{text:?} is no statement"));
                    }
                    let end = name[1..].find('"').map_or(name.len(), |e| e + 2);
                    let name = String::from_utf8_lossy(&string(&name[..end])?).into_owned();
                    let file = self.file(&name);
                    self.input.levels.last_mut().expect("this one").file = file;
                }
                continue;
            }
            self.spot = level.fixed.unwrap_or(Spot { file: level.file, line });
            return Ok(Some(text));
        }
    }

    /// The next statement to assemble: the conditions, the macros and the
    /// repetitions are dealt with here.
    pub fn next_statement(&mut self) -> Result<Option<String>> {
        while let Some(mut text) = self.raw()? {
            // `1: .if ...`: the label is outside the condition. (Where
            // nothing is read, GNU as looks after no label.)
            if let Some(at) = after_labels(&text).filter(|_| !self.input.skipping()) {
                let level = self.input.levels.last_mut().expect("that of the statement");
                level.next -= 1;
                level.statements[level.next].text = text.split_off(at);
                return Ok(Some(text));
            }
            let (word, args) = first_word(&text);
            if self.condition(&word, args)? || self.input.skipping() {
                continue;
            }
            return Ok(Some(text));
        }
        Ok(None)
    }

    /// Whether a statement is one of a condition, which is then done.
    fn condition(&mut self, word: &str, args: &str) -> Result<bool> {
        let outer = !self.input.skipping();
        if word.starts_with(".if") {
            // What it asks is not read where nothing is.
            let taking = outer && self.asks(word, args).map_err(|e| format!("{word} {args}: {e}"))?;
            self.input.conditions.push(Condition { taking, taken: taking, outer, last: false });
            return Ok(true);
        }
        if !matches!(word, ".else" | ".elseif" | ".elsif" | ".endif" | ".endc") {
            return Ok(false);
        }
        let open = self.input.levels.last().map_or(0, |l| l.conditions);
        if self.input.conditions.len() <= open {
            return Err(format!("{word} without its .if"));
        }
        let mut c = self.input.conditions.pop().expect("one is open");
        match word {
            ".endif" | ".endc" => return Ok(true),
            _ if c.last => return Err(format!("{word} after .else")),
            ".else" => {
                c.taking = c.outer && !c.taken;
                c.last = true;
            }
            _ => {
                c.taking = c.outer && !c.taken && self.asks(".if", args).map_err(|e| format!("{word} {args}: {e}"))?;
                c.taken |= c.taking;
            }
        }
        self.input.conditions.push(c);
        Ok(true)
    }

    /// What a condition says.
    fn asks(&mut self, word: &str, args: &str) -> Result<bool> {
        // Whether two registers are the same one.
        let named = self.with_registers(args);
        if matches!(word, ".if" | ".ifeq" | ".ifne")
            && let Some((a, b, same)) = (named.split_once("==").map(|(a, b)| (a, b, true)))
                .or_else(|| named.split_once("!=").map(|(a, b)| (a, b, false)))
            && a.trim_start().starts_with('%')
        {
            return Ok(((a.trim() == b.trim()) == same) == (word != ".ifeq"));
        }
        let number = |a: &mut Self| {
            let mut n = 0;
            a.piece(false, |a| {
                n = a.src.number(args)?;
                Ok(())
            })?;
            Ok::<i64, String>(n)
        };
        let two = |strings: bool| -> Result<bool> {
            let parts = split_operands(args);
            let [a, b] = parts[..] else { return Err("two texts are wanted".into()) };
            Ok(if strings { string(a)? == string(b)? } else { plain(a) == plain(b) })
        };
        Ok(match word {
            ".if" | ".ifne" => number(self)? != 0,
            ".ifeq" => number(self)? == 0,
            ".ifgt" => number(self)? > 0,
            ".ifge" => number(self)? >= 0,
            ".iflt" => number(self)? < 0,
            ".ifle" => number(self)? <= 0,
            ".ifdef" | ".ifndef" | ".ifnotdef" => self.is_defined(&name_of(args)?) == (word == ".ifdef"),
            ".ifb" => args.is_empty(),
            ".ifnb" => !args.is_empty(),
            ".ifc" => two(false)?,
            ".ifnc" => !two(false)?,
            ".ifeqs" => two(true)?,
            ".ifnes" => !two(true)?,
            _ => return Err("this condition is not known to the assembler of RYVEX".into()),
        })
    }

    /// The statements up to the directive that closes the one just read.
    fn body(&mut self, open: &[&str], close: &str) -> Result<String> {
        let (mut text, mut depth) = (String::new(), 0);
        let start = self.spot;
        while let Some(s) = self.raw()? {
            let (word, _) = first_word(&s);
            if word == close {
                if depth == 0 {
                    self.spot = start;
                    return Ok(text);
                }
                depth -= 1;
            } else if open.contains(&word.as_str()) {
                depth += 1;
            }
            text.push_str(&s);
            text.push('\n');
        }
        self.spot = start;
        Err(format!("{close} is missing"))
    }

    fn enter_expansion(&mut self, text: &str, is_macro: bool) -> Result<()> {
        let statements = statements(text, &*self.syntax, false)?;
        let mut level = Level::file(statements, self.spot.file);
        level.fixed = Some(self.spot);
        level.is_macro = is_macro;
        self.input.push(level)
    }

    /// `.macro name args`, up to `.endm`.
    pub fn define_macro(&mut self, args: &str) -> Result<()> {
        let body = self.body(&[".macro"], ".endm")?;
        let end = args.find(|c: char| c.is_whitespace() || c == ',').unwrap_or(args.len());
        let name = args[..end].to_ascii_lowercase();
        if !is_name(&name) {
            return Err("a macro without a name".into());
        }
        let mut list = vec![];
        for word in words(args[end..].trim_start_matches([',', ' ', '\t']))? {
            let (before, default) = match word.split_once('=') {
                Some((b, d)) => (b, Some(unquoted(d)?)),
                None => (&word[..], None),
            };
            let (name, kind) = before.split_once(':').unwrap_or((before, ""));
            if !is_name(name) || !matches!(kind, "" | "req" | "vararg") {
                return Err(format!("{word:?} is no argument of a macro"));
            }
            list.push(Argument { name: name.to_string(), default, required: kind == "req", rest: kind == "vararg" });
        }
        if list.iter().rev().skip(1).any(|a| a.rest) {
            return Err("only the last argument takes all that is left".into());
        }
        if self.input.macros.insert(name.clone(), Rc::new(Macro { args: list, body })).is_some() {
            return Err(format!("the macro {name} is defined twice"));
        }
        Ok(())
    }

    /// Reads the text of a macro in the place of its call.
    pub fn call(&mut self, name: &str, args: &str) -> Result<()> {
        let known = Rc::clone(&self.input.macros[name]);
        let mut values: Vec<Option<String>> = vec![None; known.args.len()];
        let (mut position, mut rest, mut named) = (0, args, false);
        while !rest.is_empty() {
            // `name=value`, or the value of the next argument.
            let by_name = rest.split_once('=').and_then(|(n, v)| {
                let i = known.args.iter().position(|a| a.name == n.trim_end())?;
                (!v.starts_with('=')).then(|| (i, v.trim_start()))
            });
            let i = match by_name {
                Some((i, after)) => {
                    (named, rest) = (true, after);
                    i
                }
                None if named => return Err("an argument without its name after one with it".into()),
                None => position,
            };
            let Some(arg) = known.args.get(i) else {
                return Err(format!("the macro {name} takes {} arguments", known.args.len()));
            };
            if arg.rest {
                values[i] = Some(rest.to_string());
                break;
            }
            let (value, after) = word(rest)?;
            if !value.is_empty() {
                values[i] = Some(unquoted(&value)?);
            }
            rest = after;
            position = i + 1;
        }
        let mut list = vec![];
        for (arg, value) in known.args.iter().zip(values) {
            if arg.required && value.is_none() {
                return Err(format!("the macro {name} wants its argument {}", arg.name));
            }
            list.push((&arg.name[..], value.or_else(|| arg.default.clone()).unwrap_or_default()));
        }
        let text = fill(&known.body, &list, self.input.calls);
        self.input.calls += 1;
        self.enter_expansion(&text, true)
    }

    /// `.rept n`, `.irp name, values`, `.irpc name, letters`, up to
    /// `.endr`.
    pub fn repeat(&mut self, word: &str, args: &str) -> Result<()> {
        let body = self.body(&[".rept", ".irp", ".irpc", ".rep"], ".endr")?;
        let mut text = String::new();
        let calls = self.input.calls;
        if word == ".rept" || word == ".rep" {
            let count = self.src.number(args)?;
            if !(0..=1 << 24).contains(&count) || count as usize * body.len() > 1 << 28 {
                return Err("a bad number of repetitions".into());
            }
            for _ in 0..count {
                text.push_str(&fill(&body, &[], calls));
            }
            return self.enter_expansion(&text, false);
        }
        let end = args.find(|c: char| c.is_whitespace() || c == ',').unwrap_or(args.len());
        let (name, list) = (&args[..end], args[end..].trim_start());
        let list = list.strip_prefix(',').unwrap_or(list).trim();
        if !is_name(name) {
            return Err("a name is wanted".into());
        }
        let mut values = vec![];
        if word == ".irpc" {
            values.extend(unquoted(list)?.chars().filter(|c| !c.is_whitespace()).map(String::from));
        } else {
            for v in words(list)? {
                values.push(unquoted(&v)?);
            }
        }
        if values.is_empty() {
            values.push(String::new());
        }
        for v in values {
            text.push_str(&fill(&body, &[(name, v)], calls));
        }
        self.enter_expansion(&text, false)
    }

    /// `.exitm`: leaves the macro being read.
    pub fn leave_macro(&mut self) -> Result<()> {
        let Some(at) = self.input.levels.iter().rposition(|l| l.is_macro) else {
            return Err("this is not in a macro".into());
        };
        self.input.conditions.truncate(self.input.levels[at].conditions);
        self.input.levels.truncate(at);
        Ok(())
    }

    /// `.end`: nothing after it is read.
    pub fn leave_all(&mut self) {
        self.input.conditions.clear();
        self.input.levels.clear();
    }
}

/// What `.ifc` compares: a text without the quotes of one kind around it.
fn plain(text: &str) -> &str {
    let t = text.trim();
    t.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')).unwrap_or(t)
}

/// The value of an argument, without its quotes.
fn unquoted(text: &str) -> Result<String> {
    match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        // `\"` is a quote, the other escapes stay for who reads the text.
        Some(inner) => Ok(inner.replace("\\\"", "\"")),
        None if text.starts_with('"') => Err("a string is not closed".into()),
        None => Ok(text.to_string()),
    }
}

/// The arguments of a list.
fn words(text: &str) -> Result<Vec<String>> {
    let (mut list, mut rest) = (vec![], text);
    while !rest.is_empty() {
        let (w, after) = word(rest)?;
        list.push(w);
        rest = after;
    }
    Ok(list)
}

/// One argument, and what follows it. A comma ends it, even in
/// parentheses; so does a space out of them, unless an operator is around.
fn word(text: &str) -> Result<(String, &str)> {
    const OPERATORS: &str = "+-*/|&^<>=%!~";
    let (mut out, mut depth) = (String::new(), 0i32);
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            ',' => return Ok((out, text[at + 1..].trim_start())),
            '"' => {
                // A string alone is the whole argument.
                let alone = out.is_empty();
                out.push(c);
                while let Some((_, c)) = chars.next() {
                    out.push(c);
                    if c == '\\' {
                        out.extend(chars.next().map(|e| e.1));
                    } else if c == '"' {
                        break;
                    }
                }
                if alone && let Some(&(at, c)) = chars.peek() {
                    let rest = text[at..].trim_start();
                    if c != ',' && !c.is_whitespace() {
                        return Err("a string next to something else in an argument".into());
                    }
                    return Ok((out, rest.strip_prefix(',').unwrap_or(rest).trim_start()));
                }
            }
            '\'' => {
                // A character, which another quote may follow.
                out.push(c);
                let one = chars.next().map(|e| e.1);
                out.extend(one);
                if one == Some('\\') {
                    out.extend(chars.next().map(|e| e.1));
                }
                out.extend(chars.next_if(|e| e.1 == '\'').map(|e| e.1));
            }
            c if c.is_whitespace() => {
                let rest = text[at..].trim_start();
                let next = rest.chars().next().unwrap_or(',');
                if depth > 0 {
                    out.push(' ');
                } else if next == ',' {
                    return Ok((out, rest[usize::from(!rest.is_empty())..].trim_start()));
                } else {
                    // `a + b` is one; `a -b` could be one or two.
                    let before = out.ends_with(|c| OPERATORS.contains(c));
                    let after =
                        OPERATORS.contains(next) && !(next == '%' && rest[1..].starts_with(char::is_alphabetic));
                    let apart = rest[next.len_utf8()..].starts_with(char::is_whitespace);
                    if !(before || after && apart) {
                        if after {
                            return Err("an argument with spaces around an operator: put it in quotes".into());
                        }
                        return Ok((out, rest));
                    }
                }
                while chars.next_if(|c| c.1.is_whitespace()).is_some() {}
            }
            _ => {
                depth += i32::from(matches!(c, '(' | '[')) - i32::from(matches!(c, ')' | ']'));
                out.push(c);
            }
        }
    }
    Ok((out, ""))
}

/// A text with the values of its arguments in the place of `\name`.
fn fill(body: &str, args: &[(&str, String)], calls: u64) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix("()") {
            rest = after;
        } else if let Some(after) = rest.strip_prefix('@') {
            out.push_str(&calls.to_string());
            rest = after;
        } else {
            let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            match args.iter().find(|a| a.0 == &rest[..end]) {
                Some((_, value)) => {
                    out.push_str(value);
                    rest = &rest[end..];
                }
                None => {
                    // Not one of them: an escape of a string, or the
                    // argument of a macro inside.
                    out.push('\\');
                    if let Some(c) = rest.chars().next().filter(|c| *c == '\\') {
                        out.push(c);
                        rest = &rest[1..];
                    }
                }
            }
        }
    }
    out.push_str(rest);
    out
}
