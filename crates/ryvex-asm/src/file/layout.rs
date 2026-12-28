//! The end of the assembly of a file: a place for each label, the length
//! of each jump, the values of the expressions and the relocations of what
//! only the linker knows.

mod riscv_relocs;

use super::{Assembler, Fault, Options, Origin, Spot, Traits};
use crate::object::*;
use crate::source::{Expr, Fix, FixKind, Item, Result, Source, Tree, compute, fits, write_known};
use crate::x86::TABLE_OF_OFFSETS;
use crate::{Machine, a64, riscv};
use std::collections::{HashMap, HashSet};

type Faults = Vec<Fault>;

/// What an expression counts from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Base<'a> {
    Section(usize),
    /// A symbol whose place the linker knows.
    Symbol(&'a str),
}

/// The bytes of an item whose size depends on the others, as they are so
/// far.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Size {
    bytes: u64,
    long: bool,
    /// Which of the forms of a branch it has.
    form: usize,
}

/// The place of a label.
#[derive(Clone, Copy, Debug)]
struct Mark {
    section: usize,
    at: i64,
    /// Its rank among the items of the section.
    item: usize,
    /// How many alignments are before it in the section.
    region: u32,
    /// How many pieces before it the linker may make shorter: only two
    /// labels with as many are at a distance that is known.
    loose: u32,
}

struct Layout<'a> {
    asm: &'a Assembler<'a>,
    labels: HashMap<&'a str, Mark>,
    /// For each section, its items in the order of the file.
    items: Vec<Vec<(&'a Item, Origin)>>,
    sizes: Vec<Vec<Size>>,
    /// The size of each section.
    ends: Vec<u64>,
    /// The alignment that the common symbols of this unit alone ask of
    /// `.bss`.
    bss_align: u64,
}

/// What a relocation is to: a symbol, a section, or a number.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Target {
    Symbol(String),
    Section(usize),
    None,
}

/// The bytes of a section and its relocations.
#[derive(Default)]
struct Content {
    bytes: Vec<u8>,
    relocs: Vec<(u64, u32, Target, i64)>,
    /// Where instructions and data start (AArch64): `$x`, `$d`.
    marks: Vec<(u64, bool)>,
}

impl<'a> Assembler<'a> {
    pub fn finish(mut self) -> std::result::Result<Object, Faults> {
        let faults = self.write_literals();
        if !faults.is_empty() {
            return Err(faults);
        }
        self.flush();
        let Options { noexecstack, .. } = self.options;
        if *noexecstack && !self.sections.iter().any(|s| s.name == ".note.GNU-stack") {
            self.section(super::directives::by_name(self.machine, ".note.GNU-stack"));
        }
        // The frames name places of the code: it is laid out first.
        let marks: HashMap<String, (i64, u32)> = {
            let layout = Layout::new(&self)?;
            let own = layout.labels.iter().filter(|l| l.0.starts_with(".#c"));
            own.map(|(n, p)| (n.to_string(), (p.at, p.loose))).collect()
        };
        self.src.items = std::mem::take(&mut self.part().items);
        self.write_frames(&|name| marks[name].0, &|name| marks[name].1)
            .map_err(|(spot, e)| vec![self.fault_at(spot, e)])?;
        self.flush();
        let layout = Layout::new(&self)?;
        layout.object()
    }
}

impl<'a> Layout<'a> {
    fn new(asm: &'a Assembler<'a>) -> std::result::Result<Layout<'a>, Faults> {
        let mut items = vec![];
        for s in &asm.sections {
            let mut parts: Vec<_> = s.parts.iter().collect();
            parts.sort_by_key(|p| p.number);
            items.push(parts.iter().flat_map(|p| p.items.iter().zip(p.origins.iter().copied())).collect::<Vec<_>>());
        }
        let sizes = items.iter().map(|s| vec![Size::default(); s.len()]).collect();
        let ends = vec![0; asm.sections.len()];
        let mut layout = Layout { asm, labels: HashMap::new(), items, sizes, ends, bss_align: 1 };
        // The jumps are short at first, but those that only the linker
        // knows; then what does not reach grows, until all is right.
        layout.turn(true)?;
        layout.lengthen()?;
        layout.turn(true)?;
        for _ in 0..500 {
            if !layout.turn(false)? {
                layout.commons();
                return Ok(layout);
            }
        }
        Err(vec![Fault { file: String::new(), line: 0, text: "the sizes of the file depend on each other".into() }])
    }

    /// Gives the common symbols of this unit alone their place at the end of
    /// `.bss`.
    fn commons(&mut self) {
        let asm = self.asm;
        let section = asm.bss();
        for name in &asm.order {
            let t = &asm.traits[name];
            if let (Some((size, align)), Some(LOCAL)) = (t.common, t.binding) {
                let at = self.ends[section].next_multiple_of(align);
                self.labels.insert(
                    name,
                    Mark { section, at: at as i64, item: self.items[section].len(), region: 0, loose: 0 },
                );
                self.ends[section] = at + size;
                self.bss_align = self.bss_align.max(align);
            }
        }
    }

    /// Makes long the jumps whose distance is not known here.
    fn lengthen(&mut self) -> std::result::Result<(), Faults> {
        let mut sizes = std::mem::take(&mut self.sizes);
        for (section, items) in self.items.iter().enumerate() {
            for ((item, origin), size) in items.iter().zip(&mut sizes[section]) {
                if let Item::Jump { to, .. } = item {
                    let near = self.near(to, section).map_err(|e| vec![self.asm.fault_at(origin.spot, e)])?;
                    size.long = near.is_none();
                } else if let Item::Branch { forms, to } = item {
                    let near = self.near(to, section).map_err(|e| vec![self.asm.fault_at(origin.spot, e)])?;
                    size.form = if near.is_none() { forms.len() - 1 } else { 0 };
                }
            }
        }
        self.sizes = sizes;
        Ok(())
    }

    /// Goes once through the items: the size of each one with the places as
    /// they are so far, and its new place. Tells whether something moved.
    /// The `first` time, there is no place yet to compute a size from.
    fn turn(&mut self, first: bool) -> std::result::Result<bool, Faults> {
        let mut changed = false;
        // The branches of RISC-V look at the places of the turn before, of
        // both ends, as clang does.
        let mut before = if self.asm.machine.is_riscv() { self.labels.clone() } else { HashMap::new() };
        for section in 0..self.items.len() {
            // The place in this turn, and the one before it.
            let (mut at, mut was) = (0u64, 0u64);
            let (mut region, mut loose) = (0, 0);
            for i in 0..self.items[section].len() {
                let (item, origin) = self.items[section][i];
                let old = self.sizes[section][i];
                let mut new = old;
                let fail = |e: String| vec![self.asm.fault_at(origin.spot, e)];
                match item {
                    Item::Bytes(b, fixes) => {
                        new.bytes = b.len() as u64;
                        loose += u32::from(is_loose(fixes));
                    }
                    Item::Label(name) => {
                        let mark = Mark { section, at: at as i64, item: i, region, loose };
                        self.labels.insert(name, mark);
                    }
                    Item::Align { to, max, .. } => {
                        let pad = at.next_multiple_of((*to).into()) - at;
                        new.bytes = if pad > (*max).into() { 0 } else { pad };
                        region += 1;
                    }
                    Item::Branch { forms, to } => {
                        if old.form + 1 < forms.len() && !first {
                            std::mem::swap(&mut self.labels, &mut before);
                            let to = self.near(to, section).map_err(fail)?;
                            std::mem::swap(&mut self.labels, &mut before);
                            let form = &forms[old.form];
                            new.form += usize::from(!to.is_some_and(|(l, _)| form.reaches(was as i64, l)));
                        }
                        new.bytes = forms[new.form].bytes.len() as u64;
                    }
                    Item::Jump { to, short, long, half } => {
                        if !old.long && !first {
                            let to = self.near(to, section).map_err(fail)?;
                            // A label not reached in this turn is taken to
                            // move as this jump did, if no alignment may
                            // take that back.
                            let reaches = to.is_some_and(|(l, label)| {
                                let moves = label.is_some_and(|m| m.item > i && (at < was || m.region == region));
                                let l = if moves { l + at as i64 - was as i64 } else { l };
                                // Behind this one: it moves in the next turn.
                                let late = label.is_some_and(|m| m.item > i) && l < at as i64;
                                late || i8::try_from(l - (at as i64 + short.len() as i64 + 1)).is_ok()
                            });
                            new.long = !reaches;
                        }
                        new.bytes =
                            if new.long { long.len() + if *half { 2 } else { 4 } } else { short.len() + 1 } as u64;
                    }
                    _ if first => {}
                    Item::Space { count, fill } => {
                        let n = self.settled(count).map_err(fail)?;
                        if n > 1 << 40 {
                            return Err(fail("too many bytes".into()));
                        }
                        new.bytes = n.max(0) as u64 * fill.len() as u64;
                    }
                    Item::Leb { value, signed } => {
                        let n = self.number(value).map_err(fail)?;
                        // It never gets shorter, so that this ends.
                        new.bytes = old.bytes.max(leb(n, *signed, 0).len() as u64);
                    }
                    Item::Number { size, .. } => new.bytes = u64::from(*size),
                    Item::Org { to, .. } => {
                        let to = match self.value(to).map_err(fail)? {
                            (Some(Base::Section(s)), n) if s == section => n,
                            (None, n) => n,
                            _ => return Err(fail("a place that is not in this section".into())),
                        };
                        // Before all the rest has its place, it may be too
                        // small.
                        new.bytes = to.saturating_sub_unsigned(at).max(0) as u64;
                        if to < at as i64 && at == was && new.bytes == old.bytes {
                            return Err(fail(format!("the place {to:#x} is before this one, {at:#x}")));
                        }
                        region += 1;
                    }
                }
                changed |= at != was || old != new;
                was += old.bytes;
                at += new.bytes;
                self.sizes[section][i] = new;
            }
            self.ends[section] = at;
        }
        Ok(changed)
    }

    /// The place a jump goes to, when the assembler may choose it: in the
    /// same section, and not what another module may replace. With it, the
    /// label it counts from.
    fn near(&self, to: &Expr, section: usize) -> Result<Option<(i64, Option<Mark>)>> {
        let (Some(name), None) = (&to.plus, &to.minus) else { return Ok(None) };
        if !matches!(to.how, None | Some("PLT")) {
            return Ok(None);
        }
        if self.is_replaced(name) || self.asm.machine.is_riscv() && self.is_global(name) {
            return Ok(None);
        }
        Ok(match self.symbol(name)? {
            (Some(Base::Section(s)), n) if s == section => Some((n + to.number, self.mark(name))),
            _ => None,
        })
    }

    /// The label a symbol is, or stands for.
    fn mark(&self, name: &str) -> Option<Mark> {
        let mut name = name;
        for _ in 0..100 {
            if let Some(mark) = self.labels.get(name) {
                return Some(*mark);
            }
            name = self.asm.equal.get(name)?.plus.as_deref()?;
        }
        None
    }

    /// Whether the linker or the loader may choose another definition of a
    /// symbol, whoever uses it.
    fn is_replaced(&self, name: &str) -> bool {
        self.asm.traits.get(name).is_some_and(|t| t.binding == Some(WEAK) || t.kind == KIND_IFUNC)
    }

    /// Whether other modules see a symbol.
    fn is_global(&self, name: &str) -> bool {
        self.asm.traits.get(name).is_some_and(|t| matches!(t.binding, Some(WEAK | GLOBAL)))
    }

    /// What a symbol is: a place of a section, a number, or a symbol that
    /// is elsewhere.
    fn symbol<'b>(&'b self, name: &'b str) -> Result<(Option<Base<'b>>, i64)> {
        self.follow(name, false)
    }

    /// The same; `last` takes the last value of a name given several ones,
    /// which is refused otherwise.
    fn follow<'b>(&'b self, name: &'b str, last: bool) -> Result<(Option<Base<'b>>, i64)> {
        let mut name = name;
        let mut number = 0i64;
        for _ in 0..100 {
            if let Some(&Mark { section, at, .. }) = self.labels.get(name) {
                return Ok((Some(Base::Section(section)), at + number));
            }
            if !last && self.asm.changed.contains(name) {
                return Err(format!("the symbol {name} is given several values after it is used"));
            }
            if let Some(n) = self.asm.src.names.as_ref().and_then(|n| n.numbers.get(name)) {
                return Ok((None, n.wrapping_add(number)));
            }
            let Some(e) = self.asm.equal.get(name) else {
                // A common symbol gets its place at the end.
                if Source::is_local(name)
                    && !self.asm.outside.contains(name)
                    && self.asm.traits.get(name).is_none_or(|t| t.common.is_none())
                {
                    let name = name.split('#').next().unwrap_or(name);
                    return Err(format!("the label {name} is not defined"));
                }
                // A section is known by its name.
                let mut named = (self.asm.sections.iter().enumerate()).filter(|(_, s)| s.name == name).map(|s| s.0);
                if let Some(section) = named.next() {
                    if named.next().is_some() {
                        return Err(format!("{name} is the name of several sections"));
                    }
                    return Ok((Some(Base::Section(section)), number));
                }
                return Ok((Some(Base::Symbol(name)), number));
            };
            if e.minus.is_some() || e.how.is_some() || e.plus.is_none() {
                let (base, n) = self.sum(e)?;
                return Ok((base, n.wrapping_add(number)));
            }
            number = number.wrapping_add(e.number);
            name = e.plus.as_deref().expect("just seen");
        }
        Err(format!("the symbol {name} is defined by itself"))
    }

    /// The value of an expression that is not a relocation.
    fn sum<'b>(&'b self, e: &'b Expr) -> Result<(Option<Base<'b>>, i64)> {
        if let Some(how) = e.how {
            return Err(format!("{how} of a symbol cannot be used there"));
        }
        let mut out = (None, e.number);
        if let Some(p) = &e.plus {
            let (base, n) = self.symbol(p)?;
            out = (base, n.wrapping_add(out.1));
        }
        if let Some(m) = &e.minus {
            let (base, n) = self.symbol(m)?;
            let left = out.1.wrapping_sub(n);
            out = match base {
                None => (out.0, left),
                b if b == out.0 => (None, left),
                _ => return Err("the distance between two symbols that are not in one section".into()),
            };
        }
        Ok(out)
    }

    fn value<'b>(&'b self, tree: &'b Tree) -> Result<(Option<Base<'b>>, i64)> {
        Ok(match tree {
            Tree::Number(n) => (None, *n),
            Tree::Symbol(_, Some(how)) => return Err(format!("{how} of a symbol cannot be used there")),
            Tree::Symbol(name, None) => self.symbol(name)?,
            Tree::Unary(op, a) => {
                let n = self.number(a)?;
                (
                    None,
                    match op {
                        '-' => n.wrapping_neg(),
                        '~' => !n,
                        _ => i64::from(n == 0),
                    },
                )
            }
            Tree::Binary(op, a, b) => {
                let (a, b) = (self.value(a)?, self.value(b)?);
                match (*op, a.0, b.0) {
                    ("+", base, None) | ("+", None, base) => (base, a.1.wrapping_add(b.1)),
                    ("-", base, None) => (base, a.1.wrapping_sub(b.1)),
                    (_, x, y) if x == y => (None, compute(op, a.1, b.1)?),
                    _ => return Err("addresses that are not in one section".into()),
                }
            }
        })
    }

    fn number(&self, tree: &Tree) -> Result<i64> {
        match self.value(tree)? {
            (None, n) => Ok(n),
            (Some(Base::Symbol(name)), _) => Err(format!("the symbol {name} is not defined, a number is wanted")),
            _ => Err("an address where a number is wanted".into()),
        }
    }

    /// The marks of the labels an expression names.
    fn marks_of(&self, tree: &Tree, out: &mut Vec<Mark>) {
        match tree {
            Tree::Number(_) => {}
            Tree::Symbol(name, _) => out.extend(self.mark(name)),
            Tree::Unary(_, a) => self.marks_of(a, out),
            Tree::Binary(_, a, b) => {
                self.marks_of(a, out);
                self.marks_of(b, out);
            }
        }
    }

    /// Whether the linker may change a number: a distance over what it may
    /// make shorter.
    fn may_change(&self, tree: &Tree) -> bool {
        let mut marks = vec![];
        if self.asm.machine.is_riscv() {
            self.marks_of(tree, &mut marks);
        }
        marks.iter().any(|m| marks.iter().any(|n| m.section == n.section && m.loose != n.loose))
    }

    /// A number that the linker does not change.
    fn settled(&self, tree: &Tree) -> Result<i64> {
        if self.may_change(tree) {
            return Err("a distance that the linker may change (.option norelax keeps it)".into());
        }
        self.number(tree)
    }

    /// The bytes and the relocations of a section.
    fn content(&self, section: usize) -> std::result::Result<Content, Faults> {
        let mut faults = vec![];
        let mut out = Content::default();
        let riscv = self.asm.machine.is_riscv();
        // How many pieces the linker may make shorter are before this one.
        let mut loose = 0;
        let marked = !self.asm.machine.is_x86() && self.asm.sections[section].flags & EXEC != 0;
        for ((item, origin), size) in self.items[section].iter().zip(&self.sizes[section]) {
            let from = out.bytes.len();
            let mut code = origin.code;
            let done = match item {
                Item::Bytes(bytes, fixes) => {
                    out.bytes.extend_from_slice(bytes);
                    let done = fixes.iter().try_for_each(|f| {
                        if riscv {
                            self.fix_riscv(section, &mut out, from + f.at, f.kind, &f.value, loose)
                        } else {
                            self.fix(section, &mut out, from + f.at, f.kind, &f.value)
                        }
                    });
                    loose += u32::from(is_loose(fixes));
                    done
                }
                Item::Branch { forms, to } => {
                    let form = &forms[size.form];
                    out.bytes.extend_from_slice(&form.bytes);
                    let kind = FixKind::Riscv(form.field, false);
                    self.fix_riscv(section, &mut out, from + form.at, kind, to, loose)
                }
                Item::Jump { short, long, half, to } => {
                    let (bytes, kind, n) = if size.long && *half {
                        (long, FixKind::Rel16, 2)
                    } else if size.long {
                        (long, FixKind::Rel32 { after: 0, call: true }, 4)
                    } else {
                        (short, FixKind::Rel8, 1)
                    };
                    out.bytes.extend_from_slice(bytes);
                    let at = out.bytes.len();
                    out.bytes.resize(at + n, 0);
                    match self.near(to, section) {
                        Ok(Some((l, _))) => write_known(&mut out.bytes, at, kind, l, at as i64),
                        Ok(None) => self.fix(section, &mut out, at, kind, to),
                        Err(e) => Err(e),
                    }
                }
                Item::Label(_) => Ok(()),
                Item::Align { to, fill, max, apart } => {
                    let pad = from.next_multiple_of(*to as usize) - from;
                    code = fill.is_none();
                    match fill {
                        _ if pad > *max as usize => Ok(()),
                        Some(f) if pad % f.len() == 0 => {
                            out.bytes.extend(f.iter().cycle().take(pad));
                            Ok(())
                        }
                        Some(f) => Err(format!("{pad} bytes to fill with {} at a time", f.len())),
                        None => {
                            out.bytes.extend(self.asm.syntax.padding(pad, *apart));
                            Ok(())
                        }
                    }
                }
                Item::Space { fill, .. } => {
                    out.bytes.extend(fill.iter().cycle().take(size.bytes as usize));
                    Ok(())
                }
                Item::Org { fill, .. } => {
                    out.bytes.resize(from + size.bytes as usize, *fill);
                    Ok(())
                }
                Item::Leb { value, signed } if self.may_change(value) => {
                    self.leb_riscv(&mut out, value, *signed, size.bytes as usize)
                }
                Item::Leb { value, signed } => {
                    self.number(value).map(|n| out.bytes.extend(leb(n, *signed, size.bytes as usize)))
                }
                Item::Number { value, size } => self.settled(value).and_then(|n| {
                    out.bytes.extend(&n.to_le_bytes()[..usize::from(*size)]);
                    if fits(n, *size) { Ok(()) } else { Err(format!("{n} does not fit {size} bytes")) }
                }),
            };
            if marked && out.bytes.len() > from {
                // The zeros before the first `nop` are data.
                let whole = if riscv { 2 } else { 4 };
                let zeros =
                    if let Item::Align { fill: None, .. } = item { (out.bytes.len() - from) % whole } else { 0 };
                for (at, code) in [(from, false)].into_iter().filter(|_| zeros > 0).chain([(from + zeros, code)]) {
                    if at < out.bytes.len() && out.marks.last().is_none_or(|m| m.1 != code) {
                        out.marks.push((at as u64, code));
                    }
                }
            }
            if let Err(e) = done {
                faults.push(self.asm.fault_at(origin.spot, e));
                if faults.len() == 100 {
                    break;
                }
            }
        }
        for (at, kind, to, spot) in &self.asm.sections[section].asked {
            if let Err(e) = self.asked(section, &mut out, at, *kind, to.as_ref()) {
                faults.push(self.asm.fault_at(*spot, e));
            }
        }
        out.relocs.sort_by_key(|r| r.0);
        if faults.is_empty() { Ok(out) } else { Err(faults) }
    }

    /// Writes a value at a place of a section, or its relocation.
    fn fix(&self, section: usize, out: &mut Content, at: usize, kind: FixKind, e: &Expr) -> Result<()> {
        let machine = self.asm.machine;
        let relative = kind.is_relative();
        let mut number = e.number;
        // What is taken away: a place of this section, which makes a
        // distance from here of the rest.
        let mut from_here = false;
        if let Some(minus) = &e.minus {
            if minus == ".#here" {
                from_here = true;
            } else {
                match self.symbol(minus)? {
                    (None, n) => number = number.wrapping_sub(n),
                    (Some(Base::Section(s)), n) => {
                        let plus = match &e.plus {
                            Some(p) if e.how.is_none() && !relative => self.symbol(p)?,
                            _ => (None, 0),
                        };
                        if plus.0 == Some(Base::Section(s)) {
                            let value = plus.1.wrapping_sub(n).wrapping_add(number);
                            return write_known(&mut out.bytes, at, kind, value, at as i64);
                        }
                        if s != section || relative || e.plus.is_none() {
                            return Err("the distance between two symbols that are not in one section".into());
                        }
                        from_here = true;
                        number = number.wrapping_add(at as i64 - n);
                    }
                    (Some(Base::Symbol(name)), _) => {
                        return Err(format!("the symbol {name} is taken away and is not defined"));
                    }
                }
            }
        }
        let target = match &e.plus {
            None if !relative && !from_here && e.how.is_none() => {
                return write_known(&mut out.bytes, at, kind, number, at as i64);
            }
            None => (Target::None, number),
            Some(name) => {
                let place = self.symbol(name)?;
                let kept = self.is_global(name) || self.is_replaced(name);
                match place {
                    // A number, though `.globl` may name it.
                    (None, n) if e.how.is_none() && !from_here => {
                        let n = n.wrapping_add(number);
                        if !relative {
                            return write_known(&mut out.bytes, at, kind, n, at as i64);
                        }
                        (Target::None, n)
                    }
                    (Some(Base::Section(s)), n)
                        if s == section
                            && relative
                            && !kept
                            && matches!(e.how, None | Some("PLT"))
                            && kind.reaches_known() =>
                    {
                        return write_known(&mut out.bytes, at, kind, n.wrapping_add(number), at as i64);
                    }
                    // The distance of an instruction of AArch64 counts from
                    // the instruction itself: it has no number added.
                    (Some(Base::Section(s)), n)
                        if !kept
                            && !self.keeps(
                                name,
                                s,
                                e.how,
                                relative && machine != Machine::Aarch64 || from_here,
                                number,
                            ) =>
                    {
                        (Target::Section(s), n.wrapping_add(number))
                    }
                    (Some(Base::Symbol(other)), n) => (Target::Symbol(other.to_string()), n.wrapping_add(number)),
                    _ => (Target::Symbol(name.clone()), number),
                }
            }
        };
        let (target, addend) = target;
        // What is not of this unit alone may be reached through a table.
        let named = matches!(&target, Target::Symbol(name) if self.mark(name).is_none() || self.is_global(name));
        let (elf, more) = relocation(machine, kind, e.how, from_here, named, e.plus.as_deref())
            .ok_or_else(|| self.no_relocation(kind, e))?;
        let mut addend = addend.wrapping_add(more);
        if machine == Machine::I686 {
            // The bytes hold it.
            let size = if let FixKind::Abs(n) = kind {
                n.into()
            } else if kind == FixKind::Rel8 {
                1
            } else if kind == FixKind::Rel16 {
                2
            } else {
                4
            };
            out.bytes[at..at + size].copy_from_slice(&addend.to_le_bytes()[..size]);
            addend = 0;
        }
        out.relocs.push((at as u64, elf, target, addend));
        Ok(())
    }

    /// A relocation of `.reloc`.
    fn asked(&self, section: usize, out: &mut Content, at: &Tree, kind: u32, to: Option<&Expr>) -> Result<()> {
        let at = match self.value(at)? {
            (None, n) => n,
            (Some(Base::Section(s)), n) if s == section => n,
            _ => return Err("the place of a relocation is not in this section".into()),
        };
        let (target, addend) = match to {
            None => (Target::None, 0),
            Some(Expr { plus: None, number, .. }) => (Target::None, *number),
            Some(Expr { plus: Some(name), number, .. }) => match self.symbol(name)? {
                (None, n) => (Target::None, n.wrapping_add(*number)),
                // RISC-V keeps the names: the lower half of a distance is to
                // the label of its upper half.
                (Some(Base::Section(s)), n)
                    if Source::is_local(name) && !self.asm.machine.is_riscv()
                        || !self.labels.contains_key(&name[..]) =>
                {
                    (Target::Section(s), n.wrapping_add(*number))
                }
                (Some(Base::Symbol(other)), n) => (Target::Symbol(other.into()), n.wrapping_add(*number)),
                _ => (Target::Symbol(name.clone()), *number),
            },
        };
        if at < 0 || at as usize > out.bytes.len() {
            return Err("a relocation out of its section".into());
        }
        if self.asm.machine == Machine::I686 && addend != 0 {
            // GNU as and clang do not agree on what they become then.
            return Err("a number beside the symbol of .reloc: the bytes there hold it on i686".into());
        }
        out.relocs.push((at as u64, kind, target, addend));
        Ok(())
    }

    fn no_relocation(&self, kind: FixKind, e: &Expr) -> String {
        let name = e.plus.as_deref().unwrap_or("a number");
        match e.how {
            Some(how) => format!("{how} of {name} cannot be written there"),
            None => format!("the address of {name} cannot be written there ({kind:?})"),
        }
    }

    /// Whether a relocation is to a symbol of the unit itself and not to
    /// its section: where the linker moves pieces of a section, and where
    /// the symbol is what counts.
    fn keeps(&self, name: &str, section: usize, how: Option<&str>, relative: bool, number: i64) -> bool {
        let flags = self.asm.sections[section].flags;
        let direct = matches!(how, None | Some("PLT" | "lo12" | "pg_hi21" | "pg_hi21_nc"));
        !direct
            || flags & TLS != 0
            || flags & MERGE != 0 && (relative || number != 0)
            || self.asm.traits.get(name).is_some_and(|t| t.kind == KIND_IFUNC)
    }

    /// The whole object.
    fn object(self) -> std::result::Result<Object, Faults> {
        let asm = self.asm;
        let mut faults = vec![];
        let mut contents = vec![];
        for (i, s) in asm.sections.iter().enumerate() {
            if s.kind == NOBITS {
                contents.push(Content::default());
                continue;
            }
            match self.content(i) {
                Ok(c) => contents.push(c),
                Err(f) => faults.extend(f),
            }
        }
        if !faults.is_empty() {
            return Err(faults);
        }
        let mut object = Object::new(asm.machine);
        if asm.machine.is_riscv() {
            // The numbers with a point of 8 bytes go in their registers.
            object.flags = 4 | u32::from(asm.syntax.has_short());
        }
        let mut table = Table::default();
        for name in &asm.source_names {
            object.symbols.push(Symbol {
                name: name.clone(),
                place: Place::Absolute,
                kind: KIND_FILE,
                ..Symbol::default()
            });
        }
        // What the relocations use.
        let mut used: HashSet<&str> = HashSet::new();
        let mut of_threads: HashSet<&str> = HashSet::new();
        let mut names: Vec<&str> = asm.order.iter().map(String::as_str).collect();
        let listed: HashSet<&str> = names.iter().copied().collect();
        for c in &contents {
            for (_, kind, target, _) in &c.relocs {
                if let Target::Symbol(name) = target {
                    if used.insert(name) && !listed.contains(&name[..]) {
                        names.push(name);
                    }
                    if is_of_threads(asm.machine, *kind) {
                        of_threads.insert(name);
                    }
                }
            }
        }
        for s in asm.sections.iter() {
            if let Some((name, _)) = &s.group
                && !names.contains(&&name[..])
            {
                names.push(name);
            }
        }
        let is_group = |name: &str| asm.sections.iter().any(|s| s.group.as_ref().is_some_and(|g| g.0 == name));
        for name in names {
            // `.L` names are for the file alone.
            if Source::is_local(name) && !used.contains(name) && self.labels.contains_key(name) && !is_group(name) {
                continue;
            }
            let default = Traits::default();
            let t = asm.traits.get(name).unwrap_or(&default);
            let fail = |spot: Spot, e: String| vec![asm.fault_at(spot, e)];
            let mut symbol = Symbol {
                name: shown(name),
                kind: t.kind,
                other: t.other,
                binding: t.binding.unwrap_or(LOCAL),
                ..Symbol::default()
            };
            // Another name of a symbol is what that one is, but for what is
            // said of it.
            let base = asm.equal.get(name).and_then(|e| asm.traits.get(e.plus.as_ref()?));
            if symbol.kind == 0 {
                symbol.kind = base.map_or(0, |b| if b.common.is_some() { b.kind.max(1) } else { b.kind });
            }
            if let Some((size, spot)) = t.size.as_ref().or(base.and_then(|b| b.size.as_ref())) {
                symbol.size = self.number(size).map_err(|e| fail(*spot, e))? as u64;
            } else if let Some((size, _)) = base.and_then(|b| b.common) {
                symbol.size = size;
            }
            let group = is_group(name);
            let plus = |s: usize| if asm.sections[s].flags & TLS != 0 { KIND_TLS } else { 0 };
            match (t.common, self.follow(name, true).map_err(|e| fail(asm.spot, e))?) {
                (Some((size, align)), (base, n)) => {
                    symbol.size = size;
                    if symbol.kind == 0 {
                        symbol.kind = 1;
                    }
                    if let Some(Base::Section(bss)) = base {
                        (symbol.place, symbol.value) = (Place::Section(bss), n as u64);
                    } else {
                        (symbol.place, symbol.value) = (Place::Common, align);
                        symbol.binding = t.binding.unwrap_or(GLOBAL);
                    }
                }
                (_, (Some(Base::Section(s)), n)) => {
                    (symbol.place, symbol.value) = (Place::Section(s), n as u64);
                    if symbol.kind == 0 || symbol.kind == 1 {
                        symbol.kind = symbol.kind.max(plus(s));
                    }
                }
                (_, (None, n)) => (symbol.place, symbol.value) = (Place::Absolute, n as u64),
                (_, (Some(Base::Symbol(other)), n)) => {
                    if asm.options.part && other != name {
                        object.equal.push(Equal { symbol: symbol.clone(), of: other.into(), number: n });
                    }
                    // Another name of what is elsewhere is not one here.
                    if other != name && !used.contains(name) {
                        continue;
                    }
                    if !(used.contains(name) || t.listed || group) {
                        object.said.push(symbol);
                        continue;
                    }
                    if t.binding == Some(LOCAL) && !group {
                        return Err(fail(asm.spot, format!("the symbol {name} is local and is not defined")));
                    }
                    symbol.binding = if t.binding == Some(WEAK) { WEAK } else { GLOBAL };
                    if group && t.binding.is_none() {
                        // The name of a group alone: its place is the group,
                        // which is numbered below.
                        symbol.binding = LOCAL;
                    }
                    if of_threads.contains(name) {
                        symbol.kind = KIND_TLS;
                    }
                }
            }
            if t.unique && matches!(symbol.place, Place::Section(_) | Place::Common) {
                symbol.binding = UNIQUE;
            }
            table.names.insert(name.to_string(), object.symbols.len());
            object.symbols.push(symbol);
        }
        for (name, t) in &asm.traits {
            object.versions.extend(t.versions.iter().map(|v| (name.to_string(), v.clone())));
        }
        object.versions.sort();
        let mut groups: Vec<&(String, bool)> = vec![];
        for (i, (s, c)) in asm.sections.iter().zip(contents).enumerate() {
            for &(at, code) in &c.marks {
                let name = if code { "$x" } else { "$d" };
                object.symbols.push(Symbol {
                    name: name.into(),
                    place: Place::Section(i),
                    value: at,
                    ..Symbol::default()
                });
            }
            let group = s.group.as_ref().map(|g| {
                groups.iter().position(|x| x.0 == g.0).unwrap_or_else(|| {
                    let symbol = table.names[&g.0];
                    let named = &mut object.symbols[symbol];
                    if (named.place, named.binding) == (Place::Undefined, LOCAL) {
                        named.place = Place::Group(groups.len());
                    }
                    groups.push(g);
                    object.groups.push(Group { symbol, comdat: g.1 });
                    groups.len() - 1
                })
            });
            let follows = match &s.follows {
                Some(name) => {
                    let of_symbol = self.labels.get(&name[..]).map(|l| l.section);
                    let found = of_symbol.or_else(|| asm.sections.iter().position(|s| s.name == *name));
                    let e =
                        || {
                            vec![asm.fault_at(
                                asm.spot,
                                format!("the section {} follows {name}, which is not known", s.name),
                            )]
                        };
                    Some(found.ok_or_else(e)?)
                }
                None => None,
            };
            let mut relocs = vec![];
            for (offset, kind, target, addend) in c.relocs {
                let symbol = match target {
                    Target::None => None,
                    Target::Symbol(name) => Some(table.names[&name]),
                    Target::Section(n) => Some(*table.sections.entry(n).or_insert_with(|| {
                        object.symbols.push(Symbol {
                            place: Place::Section(n),
                            kind: KIND_SECTION,
                            ..Symbol::default()
                        });
                        object.symbols.len() - 1
                    })),
                };
                relocs.push(Reloc { offset, kind, symbol, addend });
            }
            object.sections.push(Section {
                name: s.name.clone(),
                kind: s.kind,
                flags: s.flags,
                entry: s.entry,
                align: if i == asm.bss() { s.align.max(self.bss_align) } else { s.align },
                size: self.ends[i],
                bytes: c.bytes,
                relocs,
                group,
                follows,
            });
        }
        if let Some(bytes) = asm.syntax.attributes() {
            object.sections.push(Section {
                name: ".riscv.attributes".into(),
                kind: riscv::ATTRIBUTES,
                align: 1,
                size: bytes.len() as u64,
                bytes,
                ..Section::default()
            });
        }
        Ok(object)
    }
}

/// The name in the table of a label that the text gives none of its own.
fn shown(name: &str) -> String {
    match name.split_once('#') {
        None => name.to_string(),
        Some(("pcrel", n)) => format!(".Lasm_pcrel_hi{n}"),
        Some((".", _)) => PLACE.to_string(),
        Some((n, k)) => format!(".Lasm_{n}_{k}"),
    }
}

/// Whether the linker may make a piece shorter.
fn is_loose(fixes: &[Fix]) -> bool {
    fixes.iter().any(|f| matches!(f.kind, FixKind::Riscv(_, true)))
}

/// The numbers of the symbols of the object.
#[derive(Default)]
struct Table {
    names: HashMap<String, usize>,
    sections: HashMap<usize, usize>,
}

/// A number of LEB128, of `size` bytes or more.
fn leb(mut n: i64, signed: bool, size: usize) -> Vec<u8> {
    let mut out = vec![];
    loop {
        let byte = n as u8 & 0x7f;
        n = if signed { n >> 7 } else { ((n as u64) >> 7) as i64 };
        let done = if signed { n == if byte & 0x40 != 0 { -1 } else { 0 } } else { n == 0 };
        if done && out.len() + 1 >= size {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

impl FixKind {
    /// Whether the value is a distance from the place itself.
    fn is_relative(self) -> bool {
        !matches!(
            self,
            FixKind::Abs(_)
                | FixKind::Signed32
                | FixKind::AddLo12
                | FixKind::LoadLo12(_)
                | FixKind::Move16
                | FixKind::Step(_)
        )
    }

    /// Whether a distance in the section is enough to write it: not for a
    /// page, which the linker chooses.
    fn reaches_known(self) -> bool {
        self != FixKind::AdrPage
    }
}

/// The relocation of ELF for a value the linker knows, and what to add to
/// it. `here`: a distance from the place itself is wanted of a plain value;
/// `named`: it is to a symbol.
fn relocation(
    machine: Machine,
    kind: FixKind,
    how: Option<&str>,
    here: bool,
    named: bool,
    symbol: Option<&str>,
) -> Option<(u32, i64)> {
    match machine {
        Machine::X86_64 => x86_64(kind, how, here, named, symbol),
        Machine::I686 => i686(kind, how, here, named, symbol),
        Machine::Aarch64 => aarch64(kind, how, here),
        Machine::Riscv64 | Machine::Riscv32 => unreachable!("they have their own"),
    }
}

fn x86_64(kind: FixKind, how: Option<&str>, here: bool, named: bool, symbol: Option<&str>) -> Option<(u32, i64)> {
    let rel32 = |after: u8| -4 - i64::from(after);
    let table = symbol == TABLE_OF_OFFSETS && how.is_none();
    Some(match (kind, how) {
        (FixKind::Rel8, None) => (15, -1),
        (FixKind::Rel16, None) => (13, -2),
        (FixKind::Rel32 { after, .. }, None) if table => (26, rel32(after)),
        (FixKind::Rel32 { after, call }, None | Some("PLT")) => {
            (if named && (call || how.is_some()) { 4 } else { 2 }, rel32(after))
        }
        (FixKind::Rel32 { after, .. }, Some(how)) => {
            let kind = match how {
                "GOTPCREL" => 9,
                "GOTPCRELX" => 41,
                "REX_GOTPCRELX" => 42,
                "GOTTPOFF" => 22,
                "TLSGD" => 19,
                "TLSLD" => 20,
                "TLSDESC" => 34,
                _ => return None,
            };
            (kind, rel32(after))
        }
        (FixKind::Abs(size), None) if here => match size {
            1 => (15, 0),
            2 => (13, 0),
            4 => (if table { 26 } else { 2 }, 0),
            _ => (if table { 29 } else { 24 }, 0),
        },
        (FixKind::Signed32, None) if here => (2, 0),
        (_, _) if here => return None,
        (FixKind::Abs(4) | FixKind::Signed32, None) if table => (26, 0),
        (FixKind::Abs(8), None) if table => (29, 0),
        (FixKind::Signed32, None) => (11, 0),
        (FixKind::Abs(size), None) => (
            match size {
                1 => 14,
                2 => 12,
                4 => 10,
                _ => 1,
            },
            0,
        ),
        // The mark of a call through a descriptor has no bytes.
        (FixKind::Abs(0), Some("TLSCALL")) => (35, 0),
        (FixKind::Abs(8), Some(how)) => {
            let kind = match how {
                "GOT" => 27,
                "GOTPCREL" => 28,
                "GOTOFF" => 25,
                "GOTPLT" => 30,
                "PLTOFF" => 31,
                "TPOFF" => 18,
                "DTPOFF" => 17,
                "SIZE" => 33,
                _ => return None,
            };
            (kind, 0)
        }
        (FixKind::Abs(4) | FixKind::Signed32, Some(how)) => {
            let kind = match how {
                "GOT" => 3,
                "GOTPCREL" => 9,
                "PLT" => 4,
                "TPOFF" => 23,
                "DTPOFF" => 21,
                "SIZE" => 32,
                _ => return None,
            };
            (kind, 0)
        }
        _ => return None,
    })
}

fn i686(kind: FixKind, how: Option<&str>, here: bool, named: bool, symbol: Option<&str>) -> Option<(u32, i64)> {
    let table = symbol == TABLE_OF_OFFSETS && how.is_none();
    Some(match (kind, how) {
        (FixKind::Rel8, None) => (23, -1),
        (FixKind::Rel16, None) => (21, -2),
        (FixKind::Rel32 { after, .. }, None | Some("PLT")) => {
            (if named && how.is_some() { 4 } else { 2 }, -4 - i64::from(after))
        }
        (FixKind::Abs(size), None) if here => match size {
            1 => (23, 0),
            2 => (21, 0),
            4 => (if table { 10 } else { 2 }, 0),
            _ => return None,
        },
        (_, _) if here => return None,
        (FixKind::Abs(4) | FixKind::Signed32, None) if table => (10, 0),
        (FixKind::Abs(size), None) => match size {
            1 => (22, 0),
            2 => (20, 0),
            4 => (1, 0),
            _ => return None,
        },
        (FixKind::Abs(4) | FixKind::Signed32, Some(how)) => {
            let kind = match how {
                "GOT" => 3,
                "GOTX" => 43,
                "PLT" => 4,
                "GOTOFF" => 9,
                "TLSDESC" => 39,
                "TLSGD" => 18,
                "TLSLDM" => 19,
                "GOTTPOFF" => 33,
                "INDNTPOFF" => 15,
                "NTPOFF" => 17,
                "GOTNTPOFF" => 16,
                "TPOFF" => 34,
                "DTPOFF" => 32,
                "SIZE" => 38,
                _ => return None,
            };
            (kind, 0)
        }
        (FixKind::Abs(0), Some("TLSCALL")) => (40, 0),
        _ => return None,
    })
}

fn aarch64(kind: FixKind, how: Option<&str>, here: bool) -> Option<(u32, i64)> {
    let number = match (kind, how) {
        (FixKind::Abs(size), None) if here => match size {
            2 => 262,
            4 => 261,
            8 => 260,
            _ => return None,
        },
        _ if here => return None,
        _ => a64::relocations::number(kind, how)?,
    };
    Some((number, 0))
}

/// Whether a relocation is to a variable of a thread.
fn is_of_threads(machine: Machine, kind: u32) -> bool {
    match machine {
        Machine::X86_64 => matches!(kind, 16..=23 | 34..=36),
        Machine::I686 => matches!(kind, 14..=19 | 32..=34 | 39..=41),
        Machine::Aarch64 => matches!(kind, 512..=573),
        Machine::Riscv64 | Machine::Riscv32 => matches!(kind, 21 | 22 | 29..=32 | 62),
    }
}
