//! The assembler of whole files, in the syntax of GNU as: from their text
//! to an [`Object`] of ELF.
//!
//! - this module reads the statements and says to whom each one goes: a
//!   label, a directive, a macro, an instruction;
//! - [`input`] has the text to read: files, macros, repetitions, and what
//!   the conditions leave out;
//! - [`directives`] has each directive;
//! - [`frames`] makes `.eh_frame` of the directives `.cfi_...`;
//! - [`layout`] gives a place to each label, and resolves what names one.
//!
//! What is not known is refused, with its place and its name.

mod directives;
mod frames;
mod input;
mod layout;

use crate::object::{self, Object};
use crate::source::{
    Expr, FixKind, Item, LabelName, Literal, Names, Place, Result, Source, Syntax, Tree, end_of_string, label_of,
    quoted_name, statements,
};
use crate::{Machine, syntax_of};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// What a command line says of a file to assemble.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Where `.include` and `.incbin` look, after the place of the file.
    pub include: Vec<PathBuf>,
    /// Symbols that are numbers (`--defsym`).
    pub symbols: Vec<(String, i64)>,
    /// The stack is no code, though the file does not say so
    /// (`--noexecstack`).
    pub noexecstack: bool,
    /// The text is the part in assembly of a unit in another language: its
    /// object is then joined to that of the rest ([`Object::join`]), and
    /// finished after that ([`Object::finish`]).
    pub part: bool,
}

/// A mistake, or something that RYVEX does not know, and where it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    pub file: String,
    pub line: u32,
    pub text: String,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.text)
    }
}

/// The text of a file. A byte that is not of UTF-8 becomes its octal escape,
/// which a string reads as the byte it was.
pub fn text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for b in chunk.invalid() {
            text.push_str(&format!("\\{b:03o}"));
        }
    }
    text
}

/// The object of a text, `name` its file. All the mistakes of the text are
/// told, but not those that follow from the first ones.
pub fn assemble(
    machine: Machine,
    text: &str,
    name: &str,
    options: &Options,
) -> std::result::Result<Object, Vec<Fault>> {
    let mut a = Assembler::new(machine, options);
    if let Err(e) = a.enter_text(text, name) {
        return Err(vec![a.fault(e)]);
    }
    a.read();
    if !a.faults.is_empty() {
        return Err(a.faults);
    }
    let mut object = a.finish()?;
    if !options.part {
        object.finish().map_err(|e| vec![Fault { file: name.into(), line: 0, text: e }])?;
    }
    Ok(object)
}

/// The object of a statement in a function, whose code is what its first
/// section, `.text`, has. `outside` are the names its operands give it.
pub(crate) fn assemble_inside(
    machine: Machine,
    text: &str,
    options: &Options,
    outside: HashSet<String>,
) -> std::result::Result<Object, Vec<Fault>> {
    let mut a = Assembler::new(machine, options);
    a.outside = outside;
    a.after = Some(None);
    a.sections[0].align = 1;
    if let Err(e) = a.enter_text(text, "") {
        return Err(vec![a.fault(e)]);
    }
    a.read();
    if a.faults.is_empty() && a.now != (0, 0) {
        let e = format!("the assembly ends in the section {}", a.sections[a.now.0].name);
        a.faults.push(a.fault(e));
    }
    if !a.faults.is_empty() {
        return Err(a.faults);
    }
    a.finish()
}

/// Where a piece was written: its file among those read, its line.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Spot {
    file: u32,
    line: u32,
}

/// Where an item comes from, and whether it is an instruction.
#[derive(Clone, Copy, Debug)]
struct Origin {
    spot: Spot,
    code: bool,
}

/// The pieces of a section, or of one of its subsections.
#[derive(Default)]
struct Part {
    number: i64,
    items: Vec<Item>,
    origins: Vec<Origin>,
    place: Place,
    /// What the place of the start of this run is a multiple of.
    aligned: u32,
    /// What `ldr x0, =value` reads, not written yet.
    literals: Vec<Literal>,
}

/// A section being written.
struct Draft {
    name: String,
    kind: u32,
    flags: u64,
    entry: u64,
    /// The name of its group, and whether it is one of COMDAT.
    group: Option<(String, bool)>,
    follows: Option<String>,
    /// What tells sections of one name apart (`unique, 3`).
    unique: Option<u32>,
    align: u64,
    parts: Vec<Part>,
    /// The last bytes are of a directive, not of an instruction.
    data: bool,
    /// The relocations of `.reloc`: where, their type, and to what.
    asked: Vec<(Tree, u32, Option<Expr>, Spot)>,
}

/// What the directives say of a symbol.
#[derive(Clone, Debug, Default)]
struct Traits {
    binding: Option<u8>,
    kind: u8,
    /// The loader keeps one for the whole process.
    unique: bool,
    /// `st_other`: the visibility, and what a machine adds.
    other: u8,
    size: Option<(Tree, Spot)>,
    /// `.comm`: the size and the alignment.
    common: Option<(u64, u64)>,
    /// The names with a version `.symver` gives it.
    versions: Vec<String>,
    /// A directive names it, so that it is in the table though nothing
    /// uses it.
    listed: bool,
}

/// The section being written and its subsection: indices.
type Cursor = (usize, usize);

struct Assembler<'a> {
    machine: Machine,
    options: &'a Options,
    syntax: Box<dyn Syntax>,
    /// Its items are those of the current part.
    src: Source,
    sections: Vec<Draft>,
    now: Cursor,
    before: Option<Cursor>,
    stack: Vec<(Cursor, Option<Cursor>)>,
    runs: u32,
    /// The symbols, as they are first named.
    order: Vec<String>,
    traits: HashMap<String, Traits>,
    labels: HashSet<String>,
    /// Names that stand for an address.
    equal: HashMap<String, Expr>,
    /// Names that stand for a register: `state = %rdi`.
    registers: HashMap<String, String>,
    /// Names given two values: what named them before the first one could
    /// mean either.
    changed: HashSet<String>,
    input: input::Input,
    files: Vec<String>,
    frames: frames::Frames,
    faults: Vec<Fault>,
    spot: Spot,
    source_names: Vec<String>,
    /// Labels as those of a file alone (`.L.str.0`) that are of the rest of
    /// the unit.
    outside: HashSet<String>,
    /// In a statement of a function: the section [`AFTER`], once there.
    after: Option<Option<usize>>,
}

/// The section of what a statement of a function writes in the subsections
/// of the code but the first (`.subsection 1`): the object of the statement
/// has it until it is at the end of the section of the function
/// ([`Object::join_with`]).
pub(crate) const AFTER: &str = ".text, after the functions";

impl<'a> Assembler<'a> {
    fn new(machine: Machine, options: &'a Options) -> Assembler<'a> {
        let mut a = Assembler {
            machine,
            options,
            syntax: syntax_of(machine, false, true, options.part),
            src: Source::of_file(),
            sections: vec![],
            now: (0, 0),
            before: None,
            stack: vec![],
            runs: 0,
            order: vec![],
            traits: HashMap::new(),
            labels: HashSet::new(),
            equal: HashMap::new(),
            registers: HashMap::new(),
            changed: HashSet::new(),
            input: input::Input::default(),
            files: vec![],
            frames: frames::Frames::default(),
            faults: vec![],
            spot: Spot::default(),
            source_names: vec![],
            outside: HashSet::new(),
            after: None,
        };
        for name in [".text", ".data", ".bss"] {
            a.section(directives::by_name(machine, name));
        }
        if machine.is_riscv() {
            // The first one, with code in it or not.
            a.sections[0].align = 2;
        }
        let names = a.names();
        for (name, value) in &options.symbols {
            names.numbers.insert(name.clone(), *value);
        }
        a
    }

    fn names(&mut self) -> &mut Names {
        self.src.names.as_mut().expect("those of a file")
    }

    fn fault(&self, text: String) -> Fault {
        self.fault_at(self.spot, text)
    }

    fn fault_at(&self, spot: Spot, text: String) -> Fault {
        let file = self.files.get(spot.file as usize).cloned().unwrap_or_default();
        Fault { file, line: spot.line, text }
    }

    /// The number of a file among those read.
    fn file(&mut self, name: &str) -> u32 {
        if let Some(i) = self.files.iter().position(|f| f == name) {
            return i as u32;
        }
        self.files.push(name.to_string());
        self.files.len() as u32 - 1
    }

    fn enter_text(&mut self, text: &str, name: &str) -> Result<()> {
        let file = self.file(name);
        let statements = statements(text, &*self.syntax, true)?;
        self.input.push(input::Level::file(statements, file))
    }

    /// Reads all the statements. After too many mistakes, no more.
    fn read(&mut self) {
        while self.faults.len() < 100 {
            match self.next_statement() {
                Ok(Some(text)) => {
                    if let Err(e) = self.statement(&text) {
                        let short: String = text.chars().take(80).collect();
                        self.faults.push(self.fault(format!("{short:?}: {e}")));
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    self.faults.push(self.fault(e));
                    break;
                }
            }
        }
        if self.faults.is_empty()
            && let Err(e) = self.syntax.instruction("", &mut self.src).and(self.frames.check())
        {
            self.faults.push(self.fault(format!("at the end: {e}")));
        }
    }

    /// Does one part of a statement with what it adds to the current
    /// section: `.` is where that starts.
    fn piece(&mut self, code: bool, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let from = self.src.items.len();
        let cursor = self.now;
        let place = self.part().place;
        let names = self.names();
        names.here = place;
        names.statement += 1;
        names.dot.set(false);
        let done = f(self);
        let dot = self.names().dot.replace(false);
        let name = format!(".#{}", self.names().statement);
        if dot {
            // The statement may have gone to another section.
            if cursor == self.now {
                self.src.items.insert(from, Item::Label(name));
            } else {
                let part = &mut self.sections[cursor.0].parts[cursor.1];
                part.items.push(Item::Label(name));
                part.origins.push(Origin { spot: self.spot, code });
            }
        }
        self.settle(code);
        done
    }

    fn part(&mut self) -> &mut Part {
        &mut self.sections[self.now.0].parts[self.now.1]
    }

    /// Counts the items just written.
    fn settle(&mut self, code: bool) {
        let origin = Origin { spot: self.spot, code };
        let part = &mut self.sections[self.now.0].parts[self.now.1];
        for item in &self.src.items[part.origins.len()..] {
            let fixed = match item {
                // What the linker may make shorter: the distances over it
                // are not known.
                Item::Bytes(_, f) if f.iter().any(|f| matches!(f.kind, FixKind::Riscv(_, true))) => None,
                Item::Bytes(b, _) => Some(b.len() as i64),
                Item::Space { count: Tree::Number(n), fill } => Some(n * fill.len() as i64),
                Item::Label(_) => Some(0),
                // From a place that is a multiple of as much, a known number
                // of bytes.
                Item::Align { to, max, .. } if *to <= part.aligned => {
                    let n = (-part.place.offset).rem_euclid((*to).into());
                    Some(if n > (*max).into() { 0 } else { n })
                }
                // `.org . - (664b - 663b) + (662b - 661b)`: from this run.
                Item::Org { to, .. } => self.src.linear(to).ok().and_then(|e| self.src.place_of(&e)).and_then(|p| {
                    let n = p.offset - part.place.offset;
                    (p.run == part.place.run && n >= 0).then_some(n)
                }),
                _ => None,
            };
            match fixed {
                Some(n) => part.place.offset += n,
                None => {
                    self.runs += 1;
                    part.aligned = match item {
                        Item::Align { to, max, .. } if *max >= to - 1 => *to,
                        _ => 1,
                    };
                    part.place = Place { run: self.runs, offset: 0 };
                }
            }
            part.origins.push(origin);
        }
    }

    /// Puts back the items of the current part in it.
    fn flush(&mut self) {
        self.part().items = std::mem::take(&mut self.src.items);
        self.part().literals = std::mem::take(&mut self.names().literals);
    }

    /// Goes to a part of a section.
    fn go(&mut self, to: Cursor) {
        self.flush();
        self.before = Some(self.now);
        self.now = to;
        self.src.items = std::mem::take(&mut self.part().items);
        self.names().literals = std::mem::take(&mut self.part().literals);
    }

    /// The part `number` of a section, made if it is new. In a statement of
    /// a function, what a subsection of the code has is not between the
    /// instructions around the statement: it is in a section apart
    /// ([`AFTER`]).
    fn subsection(&mut self, section: usize, number: i64) -> Cursor {
        let section = match self.after {
            Some(after) if section == 0 && number != 0 => after.unwrap_or_else(|| {
                let mut draft = directives::by_name(self.machine, ".text");
                draft.name = AFTER.into();
                draft.align = 1;
                self.sections.push(draft);
                self.after = Some(Some(self.sections.len() - 1));
                self.sections.len() - 1
            }),
            Some(after) if after == Some(section) && number == 0 => 0,
            _ => section,
        };
        let parts = &mut self.sections[section].parts;
        if let Some(i) = parts.iter().position(|p| p.number == number) {
            return (section, i);
        }
        self.runs += 1;
        parts.push(Part { number, place: Place { run: self.runs, offset: 0 }, ..Part::default() });
        (section, parts.len() - 1)
    }

    /// Adds a section, and gives its index.
    fn section(&mut self, draft: Draft) -> usize {
        self.sections.push(draft);
        let last = self.sections.len() - 1;
        self.subsection(last, 0);
        last
    }

    /// What is known of a symbol, which the table then has.
    fn symbol(&mut self, name: &str) -> &mut Traits {
        if !self.traits.contains_key(name) {
            self.order.push(name.to_string());
            self.traits.insert(name.to_string(), Traits::default());
        }
        self.traits.get_mut(name).expect("just added")
    }

    fn bss(&self) -> usize {
        self.sections.iter().position(|s| s.name == ".bss").expect("always there")
    }

    fn is_defined(&self, name: &str) -> bool {
        self.labels.contains(name)
            || self.equal.contains_key(name)
            || self.src.names.as_ref().is_some_and(|n| n.numbers.contains_key(name))
            || self.traits.get(name).is_some_and(|t| t.common.is_some())
    }

    fn label(&mut self, name: LabelName) -> Result<()> {
        let name = match name {
            LabelName::Number(n) => self.src.define_number(n),
            LabelName::Name(name) => {
                if self.is_defined(&name) {
                    return Err(format!("the symbol {name} is defined twice"));
                }
                self.labels.insert(name.clone());
                if !Source::is_local(&name) {
                    self.symbol(&name);
                }
                name
            }
        };
        let place = self.part().place;
        self.names().places.insert(name.clone(), place);
        self.src.items.push(Item::Label(name));
        self.settle(false);
        Ok(())
    }

    /// `name = value`, `.set name, value`: the name, without quotes.
    fn equate(&mut self, name: &str, value: &str) -> Result<()> {
        if name == "." {
            let to = self.src.tree(value)?;
            self.src.items.push(Item::Org { to, fill: 0 });
            return Ok(());
        }
        if self.labels.contains(name) || self.traits.get(name).is_some_and(|t| t.common.is_some()) {
            return Err(format!("the symbol {name} is defined twice"));
        }
        if self.machine.is_x86() {
            let value = self.with_registers(value);
            if value.starts_with('%') && self.syntax.is_register(&value) {
                self.registers.insert(name.to_string(), value.into_owned());
                return Ok(());
            }
            self.registers.remove(name);
        }
        let value = self.src.expr(value)?;
        let old = match self.names().numbers.remove(name) {
            Some(n) => Some(Expr::number(n)),
            None => self.equal.remove(name),
        };
        if old.is_some_and(|old| old != value) {
            self.changed.insert(name.to_string());
        }
        match value.constant() {
            Some(n) => {
                self.names().numbers.insert(name.to_string(), n);
            }
            None => {
                self.equal.insert(name.to_string(), value);
            }
        }
        if !Source::is_local(name) {
            self.symbol(name);
        }
        Ok(())
    }

    /// A text with the registers in the place of the names that stand for
    /// them, but its first word.
    fn with_registers<'t>(&self, text: &'t str) -> Cow<'t, str> {
        if self.registers.is_empty() {
            return Cow::Borrowed(text);
        }
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@');
        let (mut out, mut rest, mut before) = (String::new(), text, ' ');
        while let Some(c) = rest.chars().next() {
            let end = if c == '"' {
                end_of_string(rest).unwrap_or(rest.len())
            } else if part(c) {
                rest.find(|c| !part(c)).unwrap_or(rest.len())
            } else {
                c.len_utf8()
            };
            let word = &rest[..end];
            match self.registers.get(word) {
                Some(register) if before != '%' => out.push_str(register),
                _ => out.push_str(word),
            }
            before = c;
            rest = &rest[end..];
        }
        Cow::Owned(out)
    }

    fn statement(&mut self, text: &str) -> Result<()> {
        let mut rest = text;
        while let Some((name, after)) = label_of(rest)? {
            self.label(name)?;
            rest = after.trim_start();
        }
        if rest.is_empty() {
            return Ok(());
        }
        if let Some((name, value)) = assignment(rest)? {
            return self.piece(false, |a| a.equate(&name, value));
        }
        let directive = rest.starts_with('.');
        let past = |c: char| c.is_whitespace() || c == ',' || c == '(' && directive;
        let end = rest.find(past).unwrap_or(rest.len());
        let (word, args) = (rest[..end].to_ascii_lowercase(), rest[end..].trim());
        if self.input.macros.contains_key(&word) {
            return self.call(&word, args);
        }
        // `NAME(argument)`: the name ends there.
        if !self.input.macros.is_empty()
            && let Some(end) = rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')))
            && self.input.macros.contains_key(&rest[..end].to_ascii_lowercase())
        {
            return self.call(&rest[..end].to_ascii_lowercase(), rest[end..].trim());
        }
        if word.starts_with('.') {
            return self.directive(&word, args);
        }
        // The arguments of a macro are texts: it may give another register
        // to a name.
        let named = self.with_registers(rest);
        let rest = &*named;
        self.piece(true, |a| {
            if a.sections[a.now.0].kind == object::NOBITS {
                return Err("an instruction in a section without bytes".into());
            }
            let section = &mut a.sections[a.now.0];
            section.data = false;
            section.align = section.align.max(a.syntax.code_align().into());
            a.syntax.instruction(rest, &mut a.src)
        })
    }
}

/// A name a symbol may have.
fn is_name(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with(|c: char| c.is_ascii_digit())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$') || !c.is_ascii())
}

/// The two sides of `name = value`.
fn assignment(text: &str) -> Result<Option<(String, &str)>> {
    let (name, value) = if text.starts_with('"') {
        let (name, after) = text.split_at(end_of_string(text)?);
        let Some(value) = after.trim_start().strip_prefix('=') else { return Ok(None) };
        (quoted_name(name)?, value)
    } else {
        match text.split_once('=') {
            Some((name, value)) if is_name(name.trim_end()) => (name.trim_end().to_string(), value),
            _ => return Ok(None),
        }
    };
    Ok(Some((name, value.strip_prefix('=').unwrap_or(value).trim())))
}
