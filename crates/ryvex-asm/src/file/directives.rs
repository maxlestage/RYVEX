//! The directives of a file, each in one place.

use super::{Assembler, Draft, Fault, is_name};
use crate::Machine;
use crate::object::*;
use crate::riscv::Field;
use crate::source::{
    Expr, Fix, FixKind, Item, Result, Tree, data, data_size, end_of_string, quoted_name, split_operands, string,
};
use ryvex_codegen::listing::reloc_name;
use std::path::{Path, PathBuf};

/// A section without what a directive says of it: a name has a kind and
/// flags of its own.
pub fn by_name(machine: Machine, name: &str) -> Draft {
    const NAMES: [(&str, u32, u64); 23] = [
        (".text", PROGBITS, ALLOC | EXEC),
        (".init", PROGBITS, ALLOC | EXEC),
        (".fini", PROGBITS, ALLOC | EXEC),
        (".plt", PROGBITS, ALLOC | EXEC),
        (".data", PROGBITS, ALLOC | WRITE),
        (".data1", PROGBITS, ALLOC | WRITE),
        (".got", PROGBITS, ALLOC | WRITE),
        (".bss", NOBITS, ALLOC | WRITE),
        (".rodata", PROGBITS, ALLOC),
        (".rodata1", PROGBITS, ALLOC),
        (".eh_frame", PROGBITS, ALLOC),
        (".gcc_except_table", PROGBITS, ALLOC),
        (".tdata", PROGBITS, ALLOC | WRITE | TLS),
        (".tbss", NOBITS, ALLOC | WRITE | TLS),
        (".init_array", INIT_ARRAY, ALLOC | WRITE),
        (".fini_array", FINI_ARRAY, ALLOC | WRITE),
        (".preinit_array", PREINIT_ARRAY, ALLOC | WRITE),
        (".ctors", PROGBITS, ALLOC | WRITE),
        (".dtors", PROGBITS, ALLOC | WRITE),
        (".note", NOTE, 0),
        (".ldata", PROGBITS, ALLOC | WRITE | LARGE),
        (".lbss", NOBITS, ALLOC | WRITE | LARGE),
        (".lrodata", PROGBITS, ALLOC | LARGE),
    ];
    // Those whose name is theirs alone: `.init.data` is another section.
    let alone = |known: &str| [".init", ".fini", ".plt", ".got", ".data1", ".rodata1", ".eh_frame"].contains(&known);
    let of_name =
        |known: &str| name == known || !alone(known) && name.strip_prefix(known).is_some_and(|r| r.starts_with('.'));
    let known = NAMES
        .iter()
        .find(|n| of_name(n.0) && name != ".note.GNU-stack" && (n.2 & LARGE == 0 || machine == Machine::X86_64));
    let (kind, flags) = known.map_or((PROGBITS, 0), |n| (n.1, n.2));
    let entry = if matches!(kind, INIT_ARRAY | FINI_ARRAY | PREINIT_ARRAY) { pointer(machine) } else { 0 };
    Draft {
        name: name.to_string(),
        kind,
        flags,
        entry,
        group: None,
        follows: None,
        unique: None,
        align: 1,
        parts: vec![],
        data: false,
        asked: vec![],
    }
}

/// The bytes of an address.
fn pointer(machine: Machine) -> u64 {
    machine.word().into()
}

/// A name of a list of a directive, that may be in quotes.
pub fn name_of(text: &str) -> Result<String> {
    if text.starts_with('"') {
        return quoted_name(text);
    }
    if is_name(text) { Ok(text.to_string()) } else { Err(format!("{text:?} is no name of a symbol")) }
}

impl Assembler<'_> {
    pub fn directive(&mut self, word: &str, args: &str) -> Result<()> {
        // Those that read more statements, or that go to another section.
        match word {
            ".macro" => return self.define_macro(args),
            ".rept" | ".rep" | ".irp" | ".irpc" => return self.repeat(word, args),
            ".exitm" => return self.leave_macro(),
            ".end" => {
                self.leave_all();
                return Ok(());
            }
            ".purgem" => {
                let known = self.input.macros.remove(&args.to_ascii_lowercase());
                return known.map(|_| ()).ok_or(format!("the macro {args} is not defined"));
            }
            ".include" => return self.include(args),
            ".err" => return Err("the file says that this is a mistake".into()),
            ".error" => return Err(format!("the file says: {args}")),
            _ => {}
        }
        if let Some(size) = data_size(word, &*self.syntax).filter(|_| word != ".inst") {
            // A `.` in the list is the place of its own number.
            for o in split_operands(args) {
                self.piece(false, |a| a.with_bytes(|a| data(&[o], size, &mut a.src)))?;
            }
            return Ok(());
        }
        if word.starts_with(".cfi_") {
            return self.piece(false, |a| a.frame_directive(word, args));
        }
        let mut known = true;
        self.piece(false, |a| {
            known = a.plain_directive(word, args)?;
            Ok(())
        })?;
        if known {
            return Ok(());
        }
        // Those of one machine.
        let mut known = true;
        let code = matches!(word, ".inst" | ".insn");
        self.piece(code, |a| {
            if word == ".insn" {
                let section = &mut a.sections[a.now.0];
                section.align = section.align.max(a.syntax.code_align().into());
            }
            known = a.syntax.directive(word, args, &mut a.src)?;
            Ok(())
        })?;
        if known { Ok(()) } else { Err(format!("the directive {word} is not known to the assembler of RYVEX")) }
    }

    /// Does what writes bytes, where a section may have some.
    fn with_bytes(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let from = self.src.items.len();
        f(self)?;
        let section = &mut self.sections[self.now.0];
        section.data = true;
        let empty = |i: &Item| matches!(i, Item::Bytes(b, f) if f.is_empty() && b.iter().all(|b| *b == 0));
        if section.kind == NOBITS && !self.src.items[from..].iter().all(empty) {
            return Err(format!("bytes in the section {}, which has none", section.name));
        }
        Ok(())
    }

    fn plain_directive(&mut self, word: &str, args: &str) -> Result<bool> {
        let operands = split_operands(args);
        let one = || match operands[..] {
            [o] if !o.is_empty() => Ok(o),
            _ => Err("one operand is wanted".to_string()),
        };
        match word {
            // The sections.
            ".text" | ".data" | ".bss" => {
                let number = if args.is_empty() { 0 } else { self.src.number(args)? };
                let to = self.sections.iter().position(|s| s.name == word && s.group.is_none()).expect("always there");
                let to = self.subsection(to, number);
                self.go(to);
            }
            ".section" => {
                let to = self.section_of(&operands)?;
                let to = self.subsection(to, 0);
                self.go(to);
            }
            ".pushsection" => {
                // A subsection may come after the name.
                let (mut operands, mut number) = (operands.clone(), 0);
                if let Some(n) = operands.get(1).filter(|o| !o.starts_with(['"', '@', '%'])) {
                    number = self.src.number(n)?;
                    operands.remove(1);
                }
                let to = self.section_of(&operands)?;
                let to = self.subsection(to, number);
                self.stack.push((self.now, self.before));
                self.go(to);
            }
            ".popsection" => {
                let (now, before) = self.stack.pop().ok_or("no .pushsection before it")?;
                self.go(now);
                self.before = before;
            }
            ".previous" => {
                let to = self.before.ok_or("no section before this one")?;
                self.go(to);
            }
            ".subsection" => {
                let number = self.src.number(one()?)?;
                let to = self.subsection(self.now.0, number);
                self.go(to);
            }
            // The symbols.
            ".globl" | ".global" | ".weak" | ".local" => {
                for o in &operands {
                    let name = name_of(o)?;
                    let binding = match word {
                        ".weak" => WEAK,
                        ".local" => LOCAL,
                        _ => GLOBAL,
                    };
                    let symbol = self.symbol(&name);
                    symbol.listed |= word.starts_with(".gl");
                    // `.globl` leaves a weak symbol as it is.
                    if !(binding == GLOBAL && symbol.binding == Some(WEAK)) {
                        symbol.binding = Some(binding);
                    }
                }
            }
            // Every symbol that is not defined is looked for elsewhere.
            ".extern" => {}
            ".hidden" | ".internal" | ".protected" => {
                for o in &operands {
                    let symbol = self.symbol(&name_of(o)?);
                    symbol.listed = true;
                    symbol.other = symbol.other & !3
                        | match word {
                            ".internal" => 1,
                            ".hidden" => 2,
                            _ => 3,
                        };
                }
            }
            // Its calls do not keep the registers the others keep.
            ".variant_pcs" | ".variant_cc"
                if (word == ".variant_cc") == self.machine.is_riscv() && !self.machine.is_x86() =>
            {
                let symbol = self.symbol(&name_of(one()?)?);
                symbol.listed = true;
                symbol.other |= 0x80;
            }
            ".type" => {
                // The comma before the kind may be left out.
                let (name, kind) = match operands[..] {
                    [name, kind] => (name, kind),
                    [both] => both.split_once(char::is_whitespace).ok_or("the kind of the symbol is missing")?,
                    _ => return Err("a name and a kind are wanted".into()),
                };
                let kind = kind.trim().trim_matches('"').trim_start_matches(['@', '%', '#']).to_ascii_lowercase();
                // One in the whole process, whatever the modules it is in.
                if matches!(kind.as_str(), "gnu_unique_object" | "stb_gnu_unique") {
                    if self.options.part {
                        return Err(format!("{kind} is known in files of assembly alone"));
                    }
                    self.symbol(&name_of(name)?).unique = true;
                }
                let kind = match kind.as_str() {
                    "notype" | "stt_notype" => 0,
                    "object" | "stt_object" | "gnu_unique_object" | "stb_gnu_unique" => 1,
                    "function" | "stt_func" => KIND_FUNC,
                    "tls_object" | "stt_tls" => KIND_TLS,
                    "common" | "stt_common" => 5,
                    "gnu_indirect_function" | "stt_gnu_ifunc" => KIND_IFUNC,
                    _ => return Err(format!("the kind {kind:?} of a symbol is not known")),
                };
                let symbol = self.symbol(&name_of(name.trim())?);
                symbol.kind = kind;
                symbol.listed = true;
            }
            ".reloc" => {
                let [at, name, ref to @ ..] = operands[..] else {
                    return Err("a place and a relocation are wanted".into());
                };
                let machine = elf_machine(self.machine);
                let kind = (0..2048).find(|&kind| reloc_name(machine, kind) == Some(name));
                let kind = kind.ok_or_else(|| format!("the relocation {name} is not known"))?;
                let to = match to {
                    [] => None,
                    [to] => Some(self.src.expr(to)?),
                    _ => return Err("too many operands".into()),
                };
                if to.as_ref().is_some_and(|to| to.minus.is_some() || to.how.is_some()) {
                    return Err("a relocation of .reloc is to a symbol and a number".into());
                }
                let asked = (self.src.tree(at)?, kind, to, self.spot);
                let now = self.now.0;
                self.sections[now].asked.push(asked);
            }
            ".size" => {
                let [name, size] = operands[..] else { return Err("a name and a size are wanted".into()) };
                let size = self.src.tree(size)?;
                let spot = self.spot;
                let symbol = self.symbol(&name_of(name)?);
                symbol.size = Some((size, spot));
                symbol.listed = true;
            }
            ".set" | ".equ" | ".equiv" | ".eqv" => {
                let [name, value] = operands[..] else { return Err("a name and a value are wanted".into()) };
                let name = if name == "." { name.to_string() } else { name_of(name)? };
                if (word == ".equiv" || word == ".eqv") && self.is_defined(&name) {
                    return Err(format!("the symbol {name} is defined twice"));
                }
                self.equate(&name, value)?;
            }
            ".comm" | ".common" | ".lcomm" => {
                let [name, size, ref align @ ..] = operands[..] else {
                    return Err("a name and a size are wanted".into());
                };
                let name = name_of(name)?;
                let size = u64::try_from(self.src.number(size)?).map_err(|_| "a size below zero")?;
                let limit = if word == ".lcomm" { 8 } else { 16 };
                let align = match align {
                    [] => (size + 1).next_power_of_two().min(limit * 2) / 2,
                    [n] => u64::try_from(self.src.number(n)?).map_err(|_| "a bad alignment")?,
                    _ => return Err("too many operands".into()),
                }
                .max(1);
                if !align.is_power_of_two() {
                    return Err("an alignment that is not a power of two".into());
                }
                let old = self.traits.get(&name).and_then(|t| t.common);
                if old.is_none() && self.is_defined(&name) {
                    return Err(format!("the symbol {name} is defined twice"));
                }
                let symbol = self.symbol(&name);
                if word == ".lcomm" {
                    symbol.binding = Some(LOCAL);
                }
                let (before, wider) = old.unwrap_or((size, align));
                symbol.common = Some((size.max(before), align.max(wider)));
            }
            ".symver" => {
                let [ref names @ .., last] = operands[..] else { return Err("a name is missing".into()) };
                let (name, version) = match names {
                    [name] => (*name, last),
                    [name, version] if last == "local" || last == "hidden" || last == "remove" => {
                        return Err(format!("{name}, {version}: {last} is not known to the assembler of RYVEX"));
                    }
                    _ => return Err("a name and its version are wanted".into()),
                };
                let (base, node) = version.split_once('@').ok_or("a version is missing: name@VERSION")?;
                if !is_name(base) || node.trim_start_matches('@').is_empty() {
                    return Err(format!("{version:?} is no name with a version"));
                }
                self.symbol(&name_of(name)?).versions.push(version.to_string());
            }
            // The data.
            ".ascii" | ".asciz" | ".string" | ".string8" => {
                self.with_bytes(|a| {
                    for o in &operands {
                        // Strings one after the other are one.
                        let mut bytes = vec![];
                        let mut rest = *o;
                        while !rest.is_empty() {
                            let end = end_of_string(rest)?;
                            bytes.extend(string(&rest[..end])?);
                            rest = rest[end..].trim_start();
                        }
                        if word != ".ascii" {
                            bytes.push(0);
                        }
                        ryvex_codegen::listing::string(&bytes);
                        a.src.bytes(bytes, vec![]);
                    }
                    Ok(())
                })?;
            }
            ".octa" => {
                self.with_bytes(|a| {
                    for o in &operands {
                        a.src.bytes(octa(o)?.to_le_bytes().to_vec(), vec![]);
                    }
                    Ok(())
                })?;
            }
            ".float" | ".single" | ".double" => {
                self.with_bytes(|a| {
                    for o in &operands {
                        // `0f1.5`, `0d1.5`: a mark the older files have.
                        let digits = match o.get(..2) {
                            Some("0f" | "0F" | "0d" | "0D" | "0e" | "0E") => &o[2..],
                            _ => o,
                        };
                        let bad = |_| format!("{o:?} is no number with a point");
                        let bytes = if word == ".double" {
                            digits.parse::<f64>().map_err(bad)?.to_le_bytes().to_vec()
                        } else {
                            digits.parse::<f32>().map_err(bad)?.to_le_bytes().to_vec()
                        };
                        a.src.bytes(bytes, vec![]);
                    }
                    Ok(())
                })?;
            }
            ".uleb128" | ".sleb128" => {
                self.with_bytes(|a| {
                    for o in &operands {
                        let value = a.src.tree(o)?;
                        a.src.items.push(Item::Leb { value, signed: word == ".sleb128" });
                    }
                    Ok(())
                })?;
            }
            ".skip" | ".space" | ".zero" => {
                let (count, fill) = match operands[..] {
                    [count] => (count, 0),
                    [count, fill] => (count, self.src.number(fill)?),
                    _ => return Err("a number of bytes is wanted".into()),
                };
                self.space(count, vec![fill as u8])?;
            }
            ".fill" => {
                let number = |a: &Self, i: usize, or: i64| match operands.get(i) {
                    Some(o) if !o.is_empty() => a.src.number(o),
                    _ => Ok(or),
                };
                let (size, value) = (number(self, 1, 1)?, number(self, 2, 0)?);
                if operands.len() > 3 || size < 0 {
                    return Err("a count, a size and a value are wanted".into());
                }
                // Of a pattern wider than 4 bytes, the others are zero.
                let mut pattern = (value as u64 & 0xffff_ffff).to_le_bytes().to_vec();
                pattern.truncate(size.min(8) as usize);
                self.space(operands.first().copied().unwrap_or(""), pattern)?;
            }
            ".org" => {
                let (to, fill) = match operands[..] {
                    [to] => (to, 0),
                    [to, fill] => (to, self.src.number(fill)? as u8),
                    _ => return Err("a place is wanted".into()),
                };
                let to = self.src.tree(to)?;
                self.src.items.push(Item::Org { to, fill });
            }
            ".align" | ".balign" | ".balignw" | ".balignl" | ".p2align" | ".p2alignw" | ".p2alignl" => {
                self.align(word, &operands)?;
            }
            ".ltorg" | ".pool" if self.machine == Machine::Aarch64 => self.literals()?,
            ".incbin" => {
                let [path, ref range @ ..] = operands[..] else { return Err("a file is wanted".into()) };
                let bytes = self.bytes_of(path)?;
                let mut range = range.iter().map(|o| self.src.number(o));
                let skip = range.next().transpose()?.unwrap_or(0) as usize;
                let rest = bytes.get(skip..).ok_or("the file is shorter")?;
                let count = range.next().transpose()?.map_or(rest.len(), |n| n as usize);
                let rest = rest.get(..count).ok_or("the file is shorter")?.to_vec();
                self.with_bytes(|a| {
                    a.src.bytes(rest, vec![]);
                    Ok(())
                })?;
            }
            // What the file says of itself.
            ".ident" => {
                let mut bytes = string(one()?)?;
                bytes.push(0);
                let to = match self.sections.iter().position(|s| s.name == ".comment") {
                    Some(i) => i,
                    None => {
                        let draft = by_name(self.machine, ".comment");
                        let i = self.section(Draft { flags: MERGE | STRINGS, entry: 1, ..draft });
                        bytes.insert(0, 0);
                        i
                    }
                };
                let (now, before) = (self.now, self.before);
                self.go((to, 0));
                self.src.bytes(bytes, vec![]);
                self.settle(false);
                self.go(now);
                self.before = before;
            }
            ".file" => {
                // `.file 1 "name"` is for `.loc`.
                if let [name] = operands[..]
                    && name.starts_with('"')
                    && end_of_string(name)? == name.len()
                {
                    let name = String::from_utf8_lossy(&string(name)?).into_owned();
                    self.source_names.push(name);
                }
            }
            // For a debugger, a listing, or an older linker: nothing that
            // the program needs.
            ".loc" | ".loc_mark_labels" | ".title" | ".sbttl" | ".list" | ".nolist" | ".psize" | ".eject"
            | ".print" | ".warning" => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Writes what the loads of `ldr x0, =value` read, so far, the shorter
    /// ones first.
    fn literals(&mut self) -> Result<()> {
        let mut all = std::mem::take(&mut self.names().literals);
        all.sort_by_key(|l| l.size);
        let mut size = 0;
        for l in all {
            if l.size != size {
                size = l.size;
                let section = &mut self.sections[self.now.0];
                section.align = section.align.max(size.into());
                let to = u32::from(size);
                self.src.items.push(Item::Align { to, fill: Some(vec![0]), max: u32::MAX, apart: false });
            }
            self.src.items.push(Item::Label(l.label));
            let fixes = vec![Fix { at: 0, kind: FixKind::Abs(size), value: l.value }];
            self.src.bytes(vec![0; usize::from(size)], fixes);
        }
        Ok(())
    }

    /// The same, at the end of the file, for all the sections.
    pub fn write_literals(&mut self) -> Vec<Fault> {
        let mut faults = vec![];
        for section in 0..self.sections.len() {
            for part in 0..self.sections[section].parts.len() {
                self.go((section, part));
                if let Err(e) = self.piece(false, |a| a.literals()) {
                    faults.push(self.fault(e));
                }
            }
        }
        faults
    }

    /// `count` times a pattern.
    fn space(&mut self, count: &str, fill: Vec<u8>) -> Result<()> {
        let tree = self.src.tree(count)?;
        let count = match self.src.linear(&tree).ok().and_then(|e| e.constant()) {
            // GNU as writes nothing for a count below zero.
            Some(n) if n > 1 << 40 => return Err("too many bytes".into()),
            Some(n) => Tree::Number(n.max(0)),
            None => tree,
        };
        let section = &mut self.sections[self.now.0];
        section.data = true;
        if section.kind == NOBITS && fill.iter().any(|b| *b != 0) {
            return Err(format!("bytes in the section {}, which has none", section.name));
        }
        self.src.items.push(Item::Space { count, fill });
        Ok(())
    }

    fn align(&mut self, word: &str, operands: &[&str]) -> Result<()> {
        let given = |i: usize| operands.get(i).filter(|o| !o.is_empty());
        let n = given(0).map_or(Ok(0), |o| self.src.number(o))?;
        let power = word.starts_with(".p2") || word == ".align" && self.syntax.align_is_power();
        let to = match (power, n) {
            (true, 0..=31) => 1u32 << n,
            (false, 0) => 1,
            (false, n) if (1..=1 << 31).contains(&n) && (n as u64).is_power_of_two() => n as u32,
            _ => return Err("an alignment that is not a power of two".into()),
        };
        let wide = match word.chars().last() {
            Some('w') => 2,
            Some('l') => 4,
            _ => 1,
        };
        let section = &mut self.sections[self.now.0];
        let fill = match given(1) {
            Some(f) => match self.src.number(f)?.to_le_bytes()[..wide] {
                // `nop` of x86 stands for longer ones.
                [0x90] if section.flags & EXEC != 0 && self.machine.is_x86() => None,
                ref bytes => Some(bytes.to_vec()),
            },
            // What does nothing in code, zeros elsewhere.
            None if section.flags & EXEC != 0 => None,
            None => Some(vec![0]),
        };
        if section.kind == NOBITS && fill.as_ref().is_some_and(|f| f.iter().any(|b| *b != 0)) {
            return Err(format!("bytes in the section {}, which has none", section.name));
        }
        let max = given(2).map_or(Ok(0), |o| self.src.number(o))?;
        let max = if max <= 0 { u32::MAX } else { u32::try_from(max).unwrap_or(u32::MAX) };
        section.align = section.align.max(to.into());
        let apart =
            if self.machine.is_riscv() { self.syntax.code_align() == 4 } else { section.data && self.machine.is_x86() };
        if fill.is_none()
            && let Some(most) = self.syntax.loose_align(to)
        {
            // The linker takes away those it does not need.
            let e = Expr::number(most.into());
            let bytes = self.syntax.nops(most as usize);
            self.src.bytes(bytes, vec![Fix { at: 0, kind: FixKind::Riscv(Field::Align, true), value: e }]);
            return Ok(());
        }
        self.src.items.push(Item::Align { to, fill, max, apart });
        Ok(())
    }

    /// The section `.section` names: its name, its flags, its kind, and
    /// what those ask for after them.
    fn section_of(&mut self, operands: &[&str]) -> Result<usize> {
        let name = operands.first().filter(|o| !o.is_empty()).ok_or("a name is missing")?;
        let name = if name.starts_with('"') {
            String::from_utf8(string(name)?).map_err(|_| "a name that is not text")?
        } else if name.contains(|c: char| c.is_whitespace() || c == '"') {
            return Err(format!("{name:?} is no name of a section"));
        } else {
            name.to_string()
        };
        let mut draft = by_name(self.machine, &name);
        // `.section NAME, #alloc`: the rest is a comment on x86, and GNU as
        // reads the name alone.
        let mut rest = if let [_, ""] = operands { [].iter() } else { operands[1..].iter() };
        let said = rest.next();
        let (mut entry, mut group, mut follows) = (false, false, false);
        if let Some(flags) = said {
            let own = draft.flags;
            draft.flags = 0;
            for c in string(flags)? {
                draft.flags |= match c {
                    b'a' => ALLOC,
                    b'w' => WRITE,
                    b'x' => EXEC,
                    b'M' => MERGE,
                    b'S' => STRINGS,
                    b'T' => TLS,
                    b'e' => EXCLUDE,
                    b'R' => RETAIN,
                    b'l' if self.machine == Machine::X86_64 => LARGE,
                    b'G' => 0,
                    b'o' => LINK_ORDER,
                    b'?' => {
                        draft.group = self.sections[self.now.0].group.clone();
                        0
                    }
                    c => return Err(format!("the flag {:?} of a section is not known", char::from(c))),
                };
                entry |= c == b'M';
                group |= c == b'G';
                follows |= c == b'o';
            }
            // The flags a name has by itself are added, unless there are
            // others: `.section .data.x,"a"` is written to.
            if draft.flags & !own == 0 && name != ".ctors" && name != ".dtors" {
                draft.flags = own;
            }
            let kind = rest.next();
            if let Some(kind) = kind {
                let own = draft.kind;
                draft.kind = match kind.trim_matches('"').trim_start_matches(['@', '%', '#']) {
                    "progbits" => PROGBITS,
                    "nobits" => NOBITS,
                    "note" => NOTE,
                    "init_array" => INIT_ARRAY,
                    "fini_array" => FINI_ARRAY,
                    "preinit_array" => PREINIT_ARRAY,
                    "unwind" if self.machine == Machine::X86_64 => X86_UNWIND,
                    other => match self.src.number(other) {
                        Ok(n) if n > 0 => n as u32,
                        _ => return Err(format!("the kind {other:?} of a section is not known")),
                    },
                };
                // Older files say `.init_array,"aw",@progbits`.
                if matches!(own, INIT_ARRAY | FINI_ARRAY | PREINIT_ARRAY) && draft.kind == PROGBITS {
                    draft.kind = own;
                }
            }
            if entry {
                let size = rest.next().ok_or("the size of the entries is missing")?;
                draft.entry = self.src.number(size)? as u64;
            }
            if follows {
                draft.follows = Some(name_of(rest.next().ok_or("the section it follows is missing")?)?);
            }
            if group {
                let group = name_of(rest.next().ok_or("the name of the group is missing")?)?;
                let comdat = rest.as_slice().first().is_some_and(|o| *o == "comdat");
                if comdat {
                    rest.next();
                }
                draft.group = Some((group, comdat));
            }
            if rest.as_slice().first().is_some_and(|o| *o == "unique") {
                rest.next();
                let n = self.src.number(rest.next().ok_or("a number is missing")?)?;
                draft.unique = Some(u32::try_from(n).map_err(|_| "a bad number")?);
            }
        }
        if let Some(left) = rest.next() {
            return Err(format!("{left:?} after what a section takes"));
        }
        let same = self.sections.iter().position(|s| {
            s.name == draft.name
                && s.unique == draft.unique
                && s.follows == draft.follows
                && (s.group == draft.group || said.is_none())
        });
        match same {
            Some(i) => {
                let s = &mut self.sections[i];
                let new = s.parts.iter().all(|p| p.items.is_empty()) && self.now.0 != i;
                if said.is_some() && new && s.group.is_none() && !matches!(&name[..], ".text" | ".data" | ".bss") {
                    (s.flags, s.kind, s.entry) = (draft.flags, draft.kind, draft.entry);
                } else if said.is_some_and(|f| f.len() > 2)
                    && (s.flags, s.kind, s.entry) != (draft.flags, draft.kind, draft.entry)
                {
                    return Err(format!("the section {name} had other flags before"));
                }
                Ok(i)
            }
            None => Ok(self.section(draft)),
        }
    }

    /// Where a file of `.include` or `.incbin` is.
    fn find(&self, name: &str) -> Result<PathBuf> {
        let name = String::from_utf8_lossy(&string(name)?).into_owned();
        let here = Path::new(&self.files[self.spot.file as usize]).parent().map(Path::to_path_buf);
        let places = [PathBuf::new()].into_iter().chain(self.options.include.iter().cloned()).chain(here);
        places.map(|p| p.join(&name)).find(|p| p.is_file()).ok_or_else(|| format!("the file {name} is not found"))
    }

    fn bytes_of(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.find(name)?;
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn include(&mut self, args: &str) -> Result<()> {
        let path = self.find(args)?;
        let text = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.enter_text(&super::text(&text), &path.display().to_string())
    }
}

/// A number of 16 bytes.
fn octa(text: &str) -> Result<u128> {
    let (digits, minus) = text.strip_prefix('-').map_or((text, false), |t| (t.trim_start(), true));
    let n = match digits.get(..2) {
        Some("0x" | "0X") => u128::from_str_radix(&digits[2..], 16),
        Some("0b" | "0B") => u128::from_str_radix(&digits[2..], 2),
        Some(two) if two.starts_with('0') => u128::from_str_radix(digits, 8),
        _ => digits.parse(),
    };
    let n = n.map_err(|_| format!("{text:?} is no number of 16 bytes"))?;
    Ok(if minus { n.wrapping_neg() } else { n })
}
