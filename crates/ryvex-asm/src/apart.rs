//! The statements of a function that a table of instructions does not
//! suffice for: those that write in other sections (`.pushsection`), that
//! have macros, conditions or repetitions, or that compute with their own
//! labels (`.skip -((2f - 1f) > (4f - 3f)) * ...`). They are read as a file
//! is ([`crate::file`]): the bytes of their `.text` are the code of the
//! function, and the object they make is joined to that of the unit once
//! the code has a place ([`ryvex_codegen::apart`]).

use crate::object::{Object, Place, Symbol};
use crate::{Code, Machine, file};
use ryvex_codegen::apart::{Part, joined_by, reloc};
use std::collections::HashSet;

/// Lets the objects of units have such statements: a backend says it, whose
/// functions may come from another process.
pub fn allow() {
    joined_by(join);
}

/// The directives that say that a text is for a file, and not only wrong.
const OF_FILES: [&str; 14] = [
    ".pushsection",
    ".popsection",
    ".section",
    ".previous",
    ".subsection",
    ".macro",
    ".altmacro",
    ".rept",
    ".irp",
    ".if",
    ".set",
    ".equ",
    ".skip",
    ".org",
];

pub(crate) fn is_for_file(text: &str) -> bool {
    // `pushq $1f`: the address of a label in the 4 bytes of an immediate.
    let pushes = |s: &str| {
        s.trim_start()
            .strip_prefix("push")
            .and_then(|s| s.trim_start_matches('q').trim_start().strip_prefix('$'))
            .is_some()
    };
    // The place of the instruction itself: `cbnz x0, .`.
    let here = |s: &str| {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '"' | '\\');
        s.split(|c| !part(c)).any(|word| word == ".")
    };
    OF_FILES.iter().any(|d| text.contains(d)) || text.split(['\n', ';']).any(|s| pushes(s) || here(s))
}

/// The code of such a text, at the offset `base` of its function; `known`:
/// the names that its operands give it.
pub(crate) fn inside(
    machine: Machine,
    intel: bool,
    text: &str,
    base: u32,
    known: &HashSet<String>,
) -> Result<Code, String> {
    allow();
    let options = file::Options { part: true, ..Default::default() };
    // The alignments count from the start of the function.
    let before = if text.contains("align") { base % 4096 } else { 0 };
    let intel = if intel { "\t.intel_syntax noprefix\n" } else { "" };
    let whole = if before > 0 { format!("\t.zero {before}\n{intel}{text}\n") } else { format!("{intel}{text}\n") };
    let mut object = file::assemble_inside(machine, &whole, &options, known.clone()).map_err(|faults| {
        let faults: Vec<String> = faults.into_iter().map(|f| f.text).collect();
        faults.join("; ")
    })?;
    if let Some(e) = object.equal.first() {
        return Err(format!("{} is another name of {}, which the statement does not define", e.symbol.name, e.of));
    }
    let align = if text.contains("align") { object.sections[0].align as u32 } else { 1 };
    let mut code = Code { align: align.max(1), ..Code::default() };
    code.bytes = object.sections[0].bytes[before as usize..].to_vec();
    keep_used(&mut object);
    // The mark that instructions start there, which those around say too.
    let mark = |s: &Symbol| s.name == "$x" && s.place == Place::Section(0) && s.value == u64::from(before);
    if object.sections.len() > 1 || !object.sections[0].relocs.is_empty() || !object.symbols.iter().all(mark) {
        code.relocs.push(reloc(&object.write()?, before));
    }
    Ok(code)
}

/// Leaves out the sections that nothing is in, but the first one.
fn keep_used(object: &mut Object) {
    let named = |i: usize| object.symbols.iter().any(|s: &Symbol| s.place == Place::Section(i));
    let kept: Vec<bool> = (0..object.sections.len())
        .map(|i| i == 0 || object.sections[i].size > 0 || object.sections[i].group.is_some() || named(i))
        .collect();
    let place = |i: usize| kept[..i].iter().filter(|k| **k).count();
    for s in &mut object.symbols {
        if let Place::Section(i) = &mut s.place {
            *i = place(*i);
        }
    }
    for s in &mut object.sections {
        s.follows = s.follows.map(place);
    }
    let mut at = 0..;
    object.sections.retain(|_| kept[at.next().expect("without end")]);
}

/// Joins what statements wrote apart to the object of their unit.
fn join(object: &[u8], parts: &[Part]) -> Result<Vec<u8>, String> {
    let machine = u16::from_le_bytes([object[18], object[19]]);
    let long = object[4] == 2;
    let machine = match (machine, long) {
        (62, _) => Machine::X86_64,
        (3, _) => Machine::I686,
        (183, _) => Machine::Aarch64,
        (243, true) => Machine::Riscv64,
        (243, false) => Machine::Riscv32,
        _ => return Err("inline assembly that writes in other sections is not supported on this target".into()),
    };
    let mut object = Object::read(object, machine)?;
    let mut known = object.names();
    for part in parts {
        let in_function = |e: String| format!("@{}: inline assembly: {e}", part.function);
        let own = Object::read(&part.object, machine).map_err(in_function)?;
        let function = known.get(&part.function).map(|&i| &object.symbols[i]);
        let Some(&Symbol { place: Place::Section(section), value, .. }) = function else {
            return Err(in_function("the function is not in the object".into()));
        };
        let at = (section, value + u64::from(part.offset - part.before), part.before);
        object.join_with(own, &mut known, Some(at)).map_err(in_function)?;
    }
    for s in &mut object.sections {
        s.relocs.sort_by_key(|r| r.offset);
    }
    object.finish()?;
    object.write()
}
