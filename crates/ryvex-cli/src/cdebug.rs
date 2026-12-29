//! `ryvex cc -g`: the debugging information of a C unit, in its object.
//!
//! The front-end gives the line of each instruction of the IR as it lowered
//! the unit, and the variables of each function with their C types and the
//! slots of the frame that hold them ([`ryvex_c::debug`]); the backend
//! gives, while it compiles, where the code of each instruction starts and
//! where each slot is ([`ryvex_codegen::srcmap`]). The object gets the DWARF
//! of both ([`ryvex_debug::object`]), for the linker of the system to put in
//! the executable.
//!
//! Without the optimizer (`-O0`, the default), every statement has its
//! code on its line and every variable its place in the frame; a variable
//! aligned beyond what the frame guarantees (`_Alignas(64)`), whose address
//! the code rounds when the program runs, has an expression that rounds it
//! the same way (`DW_OP_constu`, `DW_OP_not`, `DW_OP_and`). With it, a
//! function no longer has the instructions of its source: its code starts
//! on the line of its name and each call is on the line of a call of the
//! source to the same function (the n-th on the n-th). Its parameters that
//! keep the value they were received with (never assigned, their address
//! not taken) are found where the backend put the values of the parameters
//! of the IR, which the optimizer keeps. Its other variables follow the
//! marks for a debugger the front-end puts in the IR ([`Inst::Debug`]) and
//! the passes keep up to date: from each mark on, the variable is the value
//! it names, in the register or the spill slot the backend gave that value
//! while it is there, a constant (`DW_OP_constu`, `DW_OP_stack_value`), or
//! the slot of the frame it stays in; where two ways bring different values
//! it is not known. All of it over ranges of the code (`.debug_loclists`),
//! and optimized out elsewhere, as a debugger says. The marks are taken out
//! before the backend compiles the function, so that its code is the same
//! with `-g` and without.
//!
//! The variables declared in a compound statement are in a lexical block
//! (`DW_TAG_lexical_block`): over the code of its instructions without the
//! optimizer, over the code where one of its variables is in scope (as the
//! marks say) with it, in several ranges (`.debug_rnglists`) when that code
//! is not in one piece. A debugger then lists the variables in scope and
//! finds the inner one of two of the same name. Their types keep `const`,
//! `volatile` and `restrict`, at each level of pointer.
//!
//! Every ELF target of Linux: x86-64, AArch64, RISC-V 64, LoongArch64,
//! PowerPC64 (ELFv2, both byte orders), MIPS64 (both), s390x, SPARC64,
//! i686, RISC-V 32 and ARMv7. The sections follow the class and the byte
//! order of the target. The call frame information a debugger unwinds with
//! is the `.eh_frame` of the object, or, where the object has none (RISC-V
//! 32, and ARMv7 whose unwinding tables are those of ARM), a `.debug_frame`
//! made of the rules each backend tells ([`srcmap::FrameRules`]).

use ryvex_c::debug::{FunctionDebug, Place, UnitDebug};
use ryvex_c::types::{IntKind, Qualifiers, Type as CType, Types};
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin, Word};
use ryvex_codegen::{Arch, CompiledFunction, Os, Target};
use ryvex_debug::object::{self as dw, TypeId};
use ryvex_ir::{DebugValue, Function, Inst, Site};
use std::cell::RefCell;
use std::collections::HashMap;

/// Whether `ryvex cc -g` writes debugging information for a target: the
/// ELF targets of Linux and FreeBSD, but big-endian PowerPC64 in ELFv1,
/// whose symbols of functions name their descriptors.
pub fn supported(target: Target) -> bool {
    (target.os == Os::Linux || target.is_freebsd() && ryvex_codegen::freebsd::supported(target.arch))
        && target.abi == ryvex_codegen::Abi::Standard
        && matches!(
            target.arch,
            Arch::X86_64
                | Arch::Aarch64
                | Arch::Riscv64
                | Arch::Loongarch64
                | Arch::Ppc64le
                | Arch::Ppc64
                | Arch::Mips64el
                | Arch::Mips64
                | Arch::S390x
                | Arch::Sparc64
                | Arch::I686
                | Arch::Riscv32
                | Arch::Armv7
        )
}

thread_local! {
    static DIRECTORY: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The directory where the names of the files of a unit start.
pub fn directory() -> String {
    std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default()
}

/// On this thread, the debugging information names `dir`, that of a build on
/// another machine, until the value returned is dropped.
#[must_use]
pub fn in_directory(dir: Option<String>) -> InDirectory {
    InDirectory(DIRECTORY.replace(dir))
}

/// What [`in_directory`] gives: what to restore.
pub struct InDirectory(Option<String>);

impl Drop for InDirectory {
    fn drop(&mut self) {
        DIRECTORY.set(self.0.take());
    }
}

/// The shape of the numbers of the debugging information of a target.
pub(crate) fn format(target: Target) -> ryvex_debug::dwarf::Format {
    ryvex_debug::dwarf::Format {
        address_size: (target.arch.pointer_bits() / 8) as u8,
        big_endian: target.arch.byte_order() == ryvex_ir::ByteOrder::Big,
    }
}

/// The object of a unit compiled for `target`, with its debugging
/// information. `optimized`: the module went through the optimizer.
pub fn object(c: &ryvex_c::Compiled, info: &UnitDebug, target: Target, optimized: bool) -> Result<Vec<u8>, String> {
    object_with(&c.module, target, |obj, maps| {
        unit(info, &c.module, obj, maps, target, optimized).write(format(target))
    })
}

/// The object of a module compiled for `target`, with the sections `write`
/// makes from its code and the map of each of its functions, in the numbers
/// of the values of the module.
pub(crate) fn object_with(
    module: &ryvex_ir::Module,
    target: Target,
    write: impl FnOnce(&ryvex_codegen::Object, &[FunctionMap]) -> Vec<dw::Section>,
) -> Result<Vec<u8>, String> {
    // The backend compiles the module without the marks for the debugger:
    // the code is that of the module without `-g`. The values of its map
    // are given back their numbers in the module.
    let mut bare = module.clone();
    let mut numbers: HashMap<String, Vec<ryvex_ir::Value>> = HashMap::new();
    for f in &mut bare.functions {
        if f.has_debug() {
            let (g, old) = f.without_debug();
            numbers.insert(f.name.clone(), old);
            *f = g;
        }
    }
    // The map of the code is made while it is compiled; no code is reused
    // from a cache then.
    let (obj, maps) = srcmap::collect(|| crate::targets::compile_functions(&bare, target));
    let maps: Vec<FunctionMap> = maps
        .into_iter()
        .map(|m| {
            let old = numbers.get(&m.name);
            renumbered(m, old)
        })
        .collect();
    let mut obj = obj.map_err(|e| e.0)?;
    let left_out = ryvex_codegen::unwind::left_out();
    let mut sections = write(&obj, &maps);
    if matches!(target.arch, Arch::Riscv32 | Arch::Armv7) {
        let rules = |f: &ryvex_codegen::CompiledFunction| {
            let size = f.code.len() as u64;
            let found = maps.iter().rev().find(|m| m.name == f.name && m.size as u64 == size);
            Some(&*found?.frame.as_ref()?.rules)
        };
        sections.extend(frames(&obj, &rules, format(target))?);
    } else if !left_out.is_empty() {
        let left_out: HashMap<&str, &[_]> = left_out.iter().map(|(name, rules)| (&**name, &**rules)).collect();
        sections.extend(frames(&obj, &|f| left_out.get(&*f.name).copied(), format(target))?);
    }
    obj.data.extend(dw::data(&sections));
    ryvex_codegen::write_object(&obj).map_err(|e| e.0)
}

/// The code of a unit: the functions of its one section, one after the
/// other, each aligned; or each function, when one is in another section
/// (its own, or that of what the linker keeps).
pub(crate) fn pieces(obj: &ryvex_codegen::Object) -> Vec<(String, u64)> {
    if obj.functions.iter().any(|f| in_its_section(obj, f)) {
        obj.functions.iter().map(|f| (f.name.clone(), f.code.len() as u64)).collect()
    } else {
        let mut end = 0u64;
        for f in &obj.functions {
            end = end.next_multiple_of(f.align.max(1) as u64) + f.code.len() as u64;
        }
        obj.functions.first().map(|f| (f.name.clone(), end)).into_iter().collect()
    }
}

/// Whether a function is not among the others of the object, one after the
/// other in one section.
fn in_its_section(obj: &ryvex_codegen::Object, f: &CompiledFunction) -> bool {
    f.linkage == ryvex_ir::Linkage::Once || obj.section_of(&f.name).is_some() || obj.retains(&f.name)
}

/// The functions of an object that are parts of the one before them
/// ([`ryvex_ir::PartOf`]): that one, and where the code of the part starts
/// from the start of its code. A debugger is told of one function.
pub(crate) fn parts<'a>(
    module: &'a ryvex_ir::Module,
    obj: &'a ryvex_codegen::Object,
) -> HashMap<&'a str, (&'a str, u64)> {
    let part_of: HashMap<&str, &str> =
        module.functions.iter().filter_map(|f| Some((f.name.as_str(), f.part.as_ref()?.whole.as_str()))).collect();
    let mut out = HashMap::new();
    let mut end = 0u64;
    // The last function that is no part, and where it starts.
    let mut whole: Option<(&str, u64)> = None;
    for f in &obj.functions {
        if in_its_section(obj, f) {
            // Of no part, and between none and its function.
            whole = whole.filter(|w| !part_of.contains_key(f.name.as_str()) && w.0 != f.name);
            continue;
        }
        let start = end.next_multiple_of(f.align.max(1) as u64);
        end = start + f.code.len() as u64;
        match (part_of.get(f.name.as_str()), whole) {
            (Some(of), Some((name, from))) if *of == name => {
                out.insert(f.name.as_str(), (name, start - from));
            }
            (Some(_), _) => whole = None,
            (None, _) => whole = Some((&f.name, start)),
        }
    }
    out
}

/// Makes the code of `part` that of `f`, `by` after its start: its rows,
/// its blocks and the calls inlined in it with those of `f`. The variables
/// are left to the caller.
pub(crate) fn join(f: &mut dw::Function, mut part: dw::Function, by: u64) {
    move_scopes(&mut part.scopes, &mut part.inlined, by);
    f.scopes.append(&mut part.scopes);
    f.inlined.append(&mut part.inlined);
    if !f.files.is_empty() || !part.files.is_empty() || f.file != part.file {
        f.files.push((by, part.file));
        f.files.extend(part.files.iter().map(|r| (r.0 + by, r.1)));
    }
    f.rows.extend(part.rows.iter().map(|r| (r.0 + by, r.1)));
    f.size = by + part.size;
}

fn move_scopes(scopes: &mut [dw::Scope], inlined: &mut [dw::Inlined], by: u64) {
    let ranges = |list: &mut [(u64, u64)]| list.iter_mut().for_each(|r| *r = (r.0 + by, r.1 + by));
    let variables = |list: &mut [dw::Variable]| list.iter_mut().for_each(|v| move_location(&mut v.location, by));
    for s in scopes {
        ranges(&mut s.ranges);
        variables(&mut s.locals);
        move_scopes(&mut s.scopes, &mut s.inlined, by);
    }
    for c in inlined {
        ranges(&mut c.ranges);
        variables(&mut c.params);
        variables(&mut c.locals);
        move_scopes(&mut c.scopes, &mut c.inlined, by);
    }
}

pub(crate) fn move_location(location: &mut dw::Location, by: u64) {
    if let dw::Location::List(list) = location {
        list.iter_mut().for_each(|r| (r.0, r.1) = (r.0 + by, r.1 + by));
    }
}

/// Where a variable of a function of `size` bytes is, with where it is in
/// a part of it: `by` after its start, of `more` bytes.
pub(crate) fn join_location(f: &mut dw::Location, size: u64, part: dw::Location, by: u64, more: u64) {
    if *f == part && !matches!(part, dw::Location::List(_)) {
        return;
    }
    let list = |l: dw::Location, size: u64| match l {
        dw::Location::Expr(e) => vec![(0, size, e)],
        dw::Location::List(l) => l,
        dw::Location::Symbol(_) | dw::Location::None => vec![],
    };
    let mut all = list(std::mem::replace(f, dw::Location::None), size);
    all.extend(list(part, more).into_iter().map(|(from, to, e)| (from + by, to + by, e)));
    *f = dw::Location::List(all);
}

/// The map of a function compiled without its marks for the debugger, in
/// the numbers of its values with them (`old`: the value each value of the
/// function compiled was). A value the backend added has none: it is left
/// out.
fn renumbered(mut m: FunctionMap, old: Option<&Vec<ryvex_ir::Value>>) -> FunctionMap {
    let Some(old) = old else { return m };
    let back = |v: ryvex_ir::Value| old.get(v.index()).copied();
    for p in &mut m.places {
        if let Origin::Inst(v) = &mut p.1 {
            *v = back(*v).unwrap_or(ryvex_ir::Value(u32::MAX));
        }
    }
    m.values.retain_mut(|r| back(r.value).map(|v| r.value = v).is_some());
    m.slots.retain_mut(|s| back(s.value).map(|v| s.value = v).is_some());
    m
}

/// The expression of the place of a slot of the frame: its register plus
/// its offset, rounded down to its alignment for a slot aligned beyond what
/// the frame guarantees, as the code computes its address.
pub(crate) fn in_slot(slot: &srcmap::Slot) -> Vec<u8> {
    ryvex_debug::dwarf::in_memory_rounded(slot.reg, slot.offset, slot.round)
}

/// `.debug_frame` of an object: an entry for each function whose rules are
/// known, where the tables of the unwinder have none.
fn frames<'a>(
    obj: &'a ryvex_codegen::Object,
    known: &dyn Fn(&'a ryvex_codegen::CompiledFunction) -> Option<&'a [(u32, ryvex_codegen::unwind::Cfi)]>,
    format: ryvex_debug::dwarf::Format,
) -> Result<Option<dw::Section>, String> {
    use ryvex_codegen::unwind::{self, Cfi};
    let order = if format.big_endian { ryvex_ir::ByteOrder::Big } else { ryvex_ir::ByteOrder::Little };
    let Some(e) = unwind::entry(obj.arch) else { return Ok(None) };
    let rules: Vec<(u32, Cfi)> = e.rules.iter().map(|&r| (0, r)).collect();
    let initial = unwind::instructions(order, &rules, e.factor, "").map_err(|e| e.0)?;
    let common = ryvex_debug::dwarf::FrameCommon { factor: e.factor, return_register: e.return_register, initial };
    let mut out = vec![];
    for f in &obj.functions {
        let size = f.code.len() as u64;
        let Some(rules) = known(f) else { continue };
        let instructions = unwind::instructions(order, rules, e.factor, &f.name).map_err(|e| e.0)?;
        out.push(dw::Frame { symbol: f.name.clone(), size, instructions });
    }
    Ok(dw::debug_frame(format, &common, &out))
}

/// The DWARF unit of a compiled unit.
fn unit(
    info: &UnitDebug,
    module: &ryvex_ir::Module,
    obj: &ryvex_codegen::Object,
    maps: &[FunctionMap],
    target: Target,
    optimized: bool,
) -> dw::Unit {
    let mut types = TypeTable {
        c: &info.types,
        out: vec![],
        records: HashMap::new(),
        others: vec![],
        qualified: vec![],
        typedefs: HashMap::new(),
    };
    let mut abstracts = Abstracts::default();
    let dir = DIRECTORY.with_borrow(Clone::clone).unwrap_or_else(directory);
    let mut functions: Vec<dw::Function> = vec![];
    let parts = parts(module, obj);
    for compiled in &obj.functions {
        let Some(f) = module.function(&compiled.name) else { continue };
        // A part of a function is described as it.
        let source = f.part.as_ref().map_or(&f.name, |p| &p.whole);
        let Some(fd) = info.functions.iter().find(|f| f.name == *source) else { continue };
        let size = compiled.code.len() as u64;
        let Some(map) = maps.iter().rev().find(|m| m.name == compiled.name && m.size as u64 == size) else { continue };
        // The function of each scope of the marks: the function itself,
        // then the callee of each inlined call.
        let scope_fds: Vec<Option<&FunctionDebug>> = std::iter::once(Some(fd))
            .chain(f.inlined.iter().map(|c| info.functions.iter().find(|g| g.name == c.callee)))
            .collect();
        let file_of = |s: u32| scope_fds.get(s as usize).copied().flatten().map(|g| g.file);
        let mut rows = if optimized {
            approximate_rows(f, fd, map, file_of)
        } else {
            rows(f, fd, map).into_iter().map(|(at, line)| (at, 0, fd.file, line)).collect()
        };
        let prologue_end = prologue_end(f, &mut rows, fd, map, optimized);
        // With the optimizer, where the marks for the debugger say each
        // variable is, over the code.
        let tracked = if optimized { tracks(f, map, prologue_end) } else { HashMap::new() };
        if optimized {
            rows.extend(kept_rows(f, map, prologue_end, &tracked, file_of));
        }
        let place = Places { f, map, format: format(target), pointer: (target.arch.pointer_bits() / 8) as u64 };
        let mut params = vec![];
        // The variables of each scope, with their code in scope.
        let mut in_scope: Vec<ScopedVar> = vec![];
        for v in &fd.vars {
            let size = info.types.size(&v.ty);
            let track = v.local.and_then(|l| tracked.get(&l));
            let location = match &v.place {
                // The slots are those of the function as lowered: not
                // after the optimizer.
                Place::Slot(s) if !optimized => match map.slots.iter().find(|slot| slot.value == *s) {
                    Some(slot) => dw::Location::Expr(in_slot(slot)),
                    None => dw::Location::None,
                },
                // A parameter that keeps the value it was received with,
                // where the backend put that value, after the optimizer.
                Place::Slot(_) if v.steady.is_some() => {
                    let k = v.steady.expect("checked");
                    let place = match &f.part {
                        Some(part) => part.params.iter().position(|p| *p == Some(k)).map(|p| p as u32),
                        None => Some(k),
                    };
                    place.map_or(dw::Location::None, |k| received(f, k, size, map, info.types.big_endian))
                }
                // Another variable: where the marks put it.
                Place::Slot(_) => match track {
                    Some(track) => dw::Location::List(place.list(track, size, v.ty.is_integer())),
                    None => dw::Location::None,
                },
                Place::Symbol(s) if module.data.iter().any(|d| d.name == *s) => dw::Location::Symbol(s.clone()),
                _ => dw::Location::None,
            };
            let var = dw::Variable {
                name: v.name.clone(),
                ty: types.with(&v.ty, v.quals).unwrap_or_else(|| types.plain(&v.ty)),
                file: fd.file,
                line: v.line,
                location,
                external: false,
                origin: None,
            };
            if v.param {
                params.push(var);
            } else {
                let code = track.map(|t| t.iter().map(|s| (s.0, s.1)).collect()).unwrap_or_default();
                in_scope.push((v.scope, var, code));
            }
        }
        let (locals, mut scopes) = scopes(f, fd, map, in_scope, optimized, None);
        // The calls inlined in it, and the rows of their code.
        let inlined = if optimized && !f.inlined.is_empty() {
            let cx = Inlining { info, module, f, map, place: &place, tracked: &tracked, scope_fds: &scope_fds };
            let calls = cx.calls(0, None, 0, &mut types, &mut abstracts, &mut rows);
            nested(&mut scopes, calls)
        } else {
            vec![]
        };
        let (rows, files) = settled_rows(rows, fd.file);
        let ret = types.with(&fd.ret, fd.ret_quals);
        let function = dw::Function {
            name: fd.source_name().to_string(),
            symbol: compiled.name.clone(),
            external: fd.external,
            file: fd.file,
            line: fd.line,
            ret,
            size,
            rows,
            prologue_end,
            params,
            locals,
            scopes,
            inlined,
            files,
        };
        // Its variables are the same, in the same order.
        if let Some(&(whole, by)) = parts.get(compiled.name.as_str())
            && let Some(f) = functions.last_mut().filter(|f| f.symbol == whole)
            && f.params.len() == function.params.len()
            && f.locals.iter().map(|v| (&v.name, v.line)).eq(function.locals.iter().map(|v| (&v.name, v.line)))
        {
            let mut part = function;
            let (from, more) = (f.size, part.size);
            for (v, w) in f.params.iter_mut().zip(std::mem::take(&mut part.params)) {
                join_location(&mut v.location, from, w.location, by, more);
            }
            for (v, w) in f.locals.iter_mut().zip(std::mem::take(&mut part.locals)) {
                join_location(&mut v.location, from, w.location, by, more);
            }
            join(f, part, by);
        } else {
            functions.push(function);
        }
    }
    let globals = info
        .globals
        .iter()
        .filter(|g| module.data.iter().any(|d| d.name == g.name))
        .map(|g| dw::Variable {
            name: g.name.clone(),
            ty: types.with(&g.ty, g.quals).unwrap_or_else(|| types.plain(&g.ty)),
            file: g.file,
            line: g.line,
            location: dw::Location::Symbol(g.name.clone()),
            external: g.external,
            origin: None,
        })
        .collect();
    let mut out = dw::Unit {
        files: info.files.iter().map(|(name, _)| name.clone()).collect(),
        dir,
        producer: format!("RYVEX ryvex cc {}", env!("CARGO_PKG_VERSION")),
        types: types.out,
        functions,
        globals,
        code: pieces(obj),
        abstracts: abstracts.list,
    };
    if !info.lines.is_empty() {
        said_places(&mut out, &info.lines);
    }
    out
}

/// Puts what a unit tells a debugger at the files and the lines that the
/// `#line` of its sources say.
fn said_places(unit: &mut dw::Unit, lines: &ryvex_c::diag::Lines) {
    let place = |file: &mut u32, line: &mut u32| {
        let at = lines.place(ryvex_c::diag::Loc { file: *file, line: *line, col: 0 });
        (*file, *line) = (at.file, at.line);
    };
    let variables = |list: &mut [dw::Variable]| list.iter_mut().for_each(|v| place(&mut v.file, &mut v.line));
    fn inside(
        scopes: &mut [dw::Scope],
        inlined: &mut [dw::Inlined],
        place: &dyn Fn(&mut u32, &mut u32),
        variables: &dyn Fn(&mut [dw::Variable]),
    ) {
        for s in scopes {
            variables(&mut s.locals);
            inside(&mut s.scopes, &mut s.inlined, place, variables);
        }
        for c in inlined {
            place(&mut c.call_file, &mut c.call_line);
            variables(&mut c.params);
            variables(&mut c.locals);
            inside(&mut c.scopes, &mut c.inlined, place, variables);
        }
    }
    for f in &mut unit.functions {
        let file = f.file;
        let mut files = vec![];
        for (at, line) in &mut f.rows {
            let mut of = f.files.iter().rev().find(|r| r.0 <= *at).map_or(file, |r| r.1);
            place(&mut of, line);
            files.push((*at, of));
        }
        place(&mut f.file, &mut f.line);
        f.files = if files.iter().all(|r| r.1 == f.file) { vec![] } else { files };
        variables(&mut f.params);
        variables(&mut f.locals);
        inside(&mut f.scopes, &mut f.inlined, &place, &variables);
    }
    for a in &mut unit.abstracts {
        place(&mut a.file, &mut a.line);
        variables(&mut a.params);
        a.locals.iter_mut().for_each(|(_, v)| place(&mut v.file, &mut v.line));
    }
    variables(&mut unit.globals);
    for t in &mut unit.types {
        if let dw::Type::Typedef { file, line, .. } = t {
            place(file, line);
        }
    }
}

/// A row of the lines of a function: from an offset of its code on, the
/// code is that of a line of a file; of several rows at one offset, that
/// of the highest priority counts (the last given of the same).
pub(crate) type Row = (u64, i32, u32, u32);

/// The priorities of the rows: the end of an inlined call (the deepest
/// first), its start (the deepest last), an instruction, a call.
pub(crate) const ROW_END: i32 = 0;
pub(crate) const ROW_START: i32 = 1 << 12;
const ROW_LINE: i32 = 1 << 20;
pub(crate) const ROW_CALL: i32 = 1 << 24;

/// The rows of a function for its entry: (offset, line) in order, one at
/// an offset, and the offsets where the file of the rows changes, if any
/// is not `file`.
pub(crate) fn settled_rows(mut rows: Vec<Row>, file: u32) -> (Vec<Settled>, Vec<Settled>) {
    rows.sort_by_key(|r| (r.0, r.1));
    let mut out: Vec<(u64, u32, u32)> = vec![];
    for (at, _, f, line) in rows {
        match out.last_mut() {
            Some(last) if last.0 == at => *last = (at, f, line),
            _ => out.push((at, f, line)),
        }
    }
    let files = if out.iter().all(|r| r.1 == file) { vec![] } else { out.iter().map(|r| (r.0, r.1)).collect() };
    (out.into_iter().map(|r| (r.0, r.2)).collect(), files)
}

/// An offset of the code and a line, or the index of a file.
pub(crate) type Settled = (u64, u32);

/// The functions inlined in the unit, each written once.
#[derive(Default)]
struct Abstracts {
    list: Vec<dw::Abstract>,
    of: HashMap<String, usize>,
}

impl Abstracts {
    /// The abstract entry of a function: its name, its type, its
    /// variables (parameters, then the others, as [`FunctionDebug::vars`]).
    fn of(&mut self, fd: &FunctionDebug, types: &mut TypeTable) -> usize {
        if let Some(&i) = self.of.get(&fd.name) {
            return i;
        }
        let mut a = dw::Abstract {
            name: fd.source_name().to_string(),
            external: fd.external,
            file: fd.file,
            line: fd.line,
            ret: types.with(&fd.ret, fd.ret_quals),
            ..Default::default()
        };
        // The scopes, as those of its inlined calls ([`scopes`]).
        let written = written_scopes(fd, fd.vars.iter().filter(|v| !v.param).map(|v| v.scope));
        let parent = |s: usize| fd.lines.parents.get(s).map_or(0, |&p| p as usize);
        for (s, &w) in written.iter().enumerate().skip(1) {
            if w == s {
                a.scopes.push((s as u32, written[parent(s)] as u32));
            }
        }
        for v in &fd.vars {
            let var = dw::Variable {
                name: v.name.clone(),
                ty: types.with(&v.ty, v.quals).unwrap_or_else(|| types.plain(&v.ty)),
                file: fd.file,
                line: v.line,
                location: dw::Location::None,
                external: false,
                origin: None,
            };
            if v.param {
                a.params.push(var)
            } else {
                let scope = written.get(v.scope as usize).copied().unwrap_or(0);
                a.locals.push((scope as u32, var))
            }
        }
        self.list.push(a);
        self.of.insert(fd.name.clone(), self.list.len() - 1);
        self.list.len() - 1
    }
}

/// What the entries of the calls inlined in a compiled function are made
/// of ([`Function::inlined`]).
struct Inlining<'a> {
    info: &'a UnitDebug,
    module: &'a ryvex_ir::Module,
    f: &'a Function,
    map: &'a FunctionMap,
    place: &'a Places<'a>,
    tracked: &'a HashMap<u32, Track>,
    /// The function of each scope of the marks.
    scope_fds: &'a [Option<&'a FunctionDebug>],
}

impl Inlining<'_> {
    /// The calls inlined in scope `parent` (over `within`, the code of an
    /// inlined call), at a depth of `depth` calls, with the rows of their
    /// code: on the line of the callee from the start of each range, on
    /// that of the call after it. A call without code is left out.
    fn calls(
        &self,
        parent: u32,
        within: Option<&[(u64, u64)]>,
        depth: i32,
        types: &mut TypeTable,
        abstracts: &mut Abstracts,
        rows: &mut Vec<Row>,
    ) -> Vec<dw::Inlined> {
        let mut out = vec![];
        for (k, call) in self.f.inlined.iter().enumerate() {
            let scope = k as u32 + 1;
            if call.parent != parent {
                continue;
            }
            let (Some(callee), Some(around)) =
                (self.scope_fds.get(scope as usize).copied().flatten(), self.scope_fds[parent as usize])
            else {
                continue;
            };
            let mark = ryvex_ir::debug_var(scope, ryvex_ir::DEBUG_SCOPE_MARK).expect("a scope of the function");
            let mut ranges: Vec<(u64, u64)> =
                self.tracked.get(&mark).map(|t| t.iter().map(|s| (s.0, s.1)).collect()).unwrap_or_default();
            if let Some(within) = within {
                ranges = intersect(&ranges, within);
            }
            let ranges = merged(ranges);
            if ranges.is_empty() {
                continue;
            }
            for &(from, to) in &ranges {
                rows.push((from, ROW_START + depth, callee.file, callee.line));
                if to < self.map.size as u64 && call.line > 0 {
                    rows.push((to, ROW_END - depth, around.file, call.line));
                }
            }
            let origin = abstracts.of(callee, types);
            let mut params = vec![];
            let mut in_scope: Vec<ScopedVar> = vec![];
            for (j, v) in callee.vars.iter().enumerate() {
                let size = self.info.types.size(&v.ty);
                let track = v
                    .local
                    .and_then(|l| ryvex_ir::debug_var(scope, l))
                    .and_then(|var| self.tracked.get(&var))
                    .map(|t| clipped(t, &ranges));
                let location = match &v.place {
                    Place::Slot(_) => match &track {
                        Some(track) => dw::Location::List(self.place.list(track, size, v.ty.is_integer())),
                        None => dw::Location::None,
                    },
                    Place::Symbol(s) if self.module.data.iter().any(|d| d.name == *s) => {
                        dw::Location::Symbol(s.clone())
                    }
                    _ => dw::Location::None,
                };
                let var = dw::Variable {
                    name: v.name.clone(),
                    ty: 0,
                    file: callee.file,
                    line: v.line,
                    location,
                    external: false,
                    origin: Some((origin, j)),
                };
                if v.param {
                    params.push(var);
                } else {
                    let code = track.map(|t| t.iter().map(|s| (s.0, s.1)).collect()).unwrap_or_default();
                    in_scope.push((v.scope, var, code));
                }
            }
            let (locals, mut scopes) = scopes(self.f, callee, self.map, in_scope, true, Some(origin));
            for s in &mut scopes {
                cut_scope(s, &ranges);
            }
            let calls = self.calls(scope, Some(&ranges), depth + 1, types, abstracts, rows);
            let inlined = nested(&mut scopes, calls);
            out.push(dw::Inlined {
                origin,
                ranges,
                call_file: around.file,
                call_line: call.line,
                call_column: call.column,
                params,
                locals,
                scopes,
                inlined,
            });
        }
        out
    }
}

/// The calls inlined in a function or in a call, each put in the scope of
/// it, the deepest, that has the most of its code, cut to the code of that
/// scope, and cut not to overlap those before it there: the entries of the
/// code of a function make a tree, as debuggers read them.
pub(crate) fn nested(scopes: &mut [dw::Scope], calls: Vec<dw::Inlined>) -> Vec<dw::Inlined> {
    let mut out = vec![];
    for call in calls {
        if let Some(call) = placed(scopes, call) {
            add_call(&mut out, call);
        }
    }
    out
}

/// A call put in the deepest of scopes that has the most of its code;
/// the call, if none has any.
fn placed(scopes: &mut [dw::Scope], mut call: dw::Inlined) -> Option<dw::Inlined> {
    let size = |r: &[(u64, u64)]| r.iter().map(|x| x.1 - x.0).sum::<u64>();
    let best = scopes
        .iter()
        .enumerate()
        .map(|(i, s)| (size(&intersect(&call.ranges, &s.ranges)), std::cmp::Reverse(i)))
        .max()
        .filter(|b| b.0 > 0);
    let Some(best) = best else {
        return Some(call);
    };
    let scope = &mut scopes[best.1.0];
    cut_call(&mut call, &scope.ranges);
    if let Some(call) = placed(&mut scope.scopes, call) {
        add_call(&mut scope.inlined, call);
    }
    None
}

/// A call added to those of a scope, without the code of those.
fn add_call(calls: &mut Vec<dw::Inlined>, mut call: dw::Inlined) {
    for other in calls.iter() {
        let rest = without_ranges(&call.ranges, &other.ranges);
        cut_call(&mut call, &rest);
    }
    if !call.ranges.is_empty() {
        calls.push(call);
    }
}

/// A call inlined, its scopes and the calls inside it, cut to ranges.
fn cut_call(call: &mut dw::Inlined, within: &[(u64, u64)]) {
    call.ranges = merged(intersect(&call.ranges, within));
    for s in &mut call.scopes {
        cut_scope(s, within);
    }
    for c in &mut call.inlined {
        cut_call(c, within);
    }
}

/// A scope, the scopes and the calls inside it, cut to ranges.
pub(crate) fn cut_scope(scope: &mut dw::Scope, within: &[(u64, u64)]) {
    scope.ranges = merged(intersect(&scope.ranges, within));
    for s in &mut scope.scopes {
        cut_scope(s, within);
    }
    for c in &mut scope.inlined {
        cut_call(c, within);
    }
}

/// The parts of ranges outside others (both in order).
fn without_ranges(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = vec![];
    for &(mut x, y) in a {
        for &(u, v) in &b[b.partition_point(|r| r.1 <= x)..] {
            if u >= y {
                break;
            }
            if u > x {
                out.push((x, u));
            }
            x = x.max(v);
            if x >= y {
                break;
            }
        }
        if x < y {
            out.push((x, y));
        }
    }
    out
}

/// The parts of ranges inside others (both in order).
pub(crate) fn intersect(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = vec![];
    for &(x, y) in a {
        for &(u, v) in b[b.partition_point(|r| r.1 <= x)..].iter().take_while(|r| r.0 < y) {
            out.push((x.max(u), y.min(v)));
        }
    }
    out
}

/// Ranges in order, those that touch or overlap made one.
pub(crate) fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort();
    let mut out: Vec<(u64, u64)> = vec![];
    for (a, z) in ranges {
        match out.last_mut() {
            Some(m) if a <= m.1 => m.1 = m.1.max(z),
            _ => out.push((a, z)),
        }
    }
    out
}

/// The parts of a track inside ranges.
fn clipped(track: &Track, ranges: &[(u64, u64)]) -> Track {
    let mut out = vec![];
    for &(x, y, what) in track {
        for &(from, to) in intersect(&[(x, y)], ranges).iter() {
            out.push((from, to, what));
        }
    }
    out
}

/// Where the variable of the `size` low bytes of the value of parameter
/// `k` of `f` is over the code: wherever the backend put that value, or a
/// value that has the same low bytes (a cast of it: truncated, extended, a
/// pointer of its bits, as the optimizer keeps an `int` received in 64
/// bits), in a register or a spill slot, over the ranges the backend told
/// ([`FunctionMap::values`]); a list of places, empty when it is nowhere (a
/// parameter the function does not read). The low bytes of a register are
/// those of a variable smaller than it, as debuggers read them; in memory
/// they are the last on a big-endian target.
fn received(f: &Function, k: u32, size: u64, map: &FunctionMap, big_endian: bool) -> dw::Location {
    use ryvex_debug::dwarf::{in_memory, in_pieces, in_register};
    // The size of a value; 0 for an instruction without one (a store).
    let bytes = |v: ryvex_ir::Value| f.ty(v).map_or(0, |t| t.bytes() as u64);
    let all: Vec<ryvex_ir::Value> = f.blocks.iter().flat_map(|b| &b.insts).copied().collect();
    let mut same: Vec<ryvex_ir::Value> =
        all.iter().copied().filter(|&v| matches!(f.inst(v), Inst::Param(i) if *i == k) && bytes(v) >= size).collect();
    if same.is_empty() {
        return dw::Location::None;
    }
    // The casts that keep the low bytes, until none is added.
    loop {
        let more: Vec<ryvex_ir::Value> = all
            .iter()
            .copied()
            .filter(|&v| !same.contains(&v) && bytes(v) >= size && f.ty(v).is_some_and(|t| !t.is_float()))
            .filter(|&v| match f.inst(v) {
                Inst::Cast(ryvex_ir::CastOp::Trunc | ryvex_ir::CastOp::Bitcast, x)
                | Inst::Cast(ryvex_ir::CastOp::Sext | ryvex_ir::CastOp::Zext, x)
                | Inst::Copy(x) => same.contains(x),
                _ => false,
            })
            .collect();
        if more.is_empty() {
            break;
        }
        same.extend(more);
    }
    let word = |w: Word| match w {
        Word::Reg(n) => in_register(n),
        Word::Mem(n, offset) => in_memory(n, offset),
    };
    let mut ranges: Vec<(u64, u64, Vec<u8>)> = map
        .values
        .iter()
        .filter(|r| same.contains(&r.value) && r.from < r.to)
        .filter_map(|r| {
            let wide = bytes(r.value);
            let after = if big_endian { (wide - size) as i32 } else { 0 };
            let expr = match r.loc {
                Loc::Reg(n) => in_register(n),
                Loc::Mem(n, offset) => in_memory(n, offset + after),
                Loc::Pair(low, high) if wide == size => in_pieces(&[(word(low), size / 2), (word(high), size / 2)]),
                // The low half of a value in two registers of a 32-bit
                // target: the variable when it is no larger.
                Loc::Pair(low, _) if !big_endian && size <= wide / 2 => word(low),
                Loc::Pair(..) => return None,
            };
            Some((r.from as u64, r.to as u64, expr))
        })
        .collect();
    ranges.sort_by_key(|r| r.0);
    dw::Location::List(ranges)
}

/// What a variable is, from one offset of the code to another, while it
/// is in scope: a value not known (`None`), or what a mark says.
pub(crate) type Track = Vec<(u64, u64, Option<DebugValue>)>;

/// The most states of variables at the start of blocks that are computed
/// for a function: the variables of one that has more are not known.
const MOST_STATES: usize = 1 << 28;

/// What the marks for the debugger say of a variable at a point of the
/// code: whether it is in scope, and what it holds (`None`: not known);
/// `None` for both before anything is known (a block not reached yet).
#[derive(Clone, Copy, Debug, PartialEq)]
struct State {
    scope: Option<bool>,
    value: Option<Option<DebugValue>>,
}

impl State {
    const TOP: State = State { scope: None, value: None };
    /// At the start of the function.
    const OUT: State = State { scope: Some(false), value: Some(None) };

    /// What holds after a mark.
    fn after(self, what: DebugValue) -> State {
        match what {
            DebugValue::Addr(_) => State { scope: Some(true), value: Some(Some(what)) },
            DebugValue::Declared => State { scope: Some(true), value: Some(None) },
            DebugValue::Out => State::OUT,
            DebugValue::Unknown => State { value: Some(None), ..self },
            DebugValue::Value(_) | DebugValue::Const(..) => State { value: Some(Some(what)), ..self },
            // The place of a call: no variable.
            DebugValue::Line(..) => self,
        }
    }

    /// What is known where two ways meet: in scope when both say so, the
    /// value both say, else not known.
    fn meet(self, other: State) -> State {
        let scope = match (self.scope, other.scope) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(a && b),
        };
        let value = match (self.value, other.value) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(if a == b { a } else { None }),
        };
        State { scope, value }
    }
}

/// Where the marks for the debugger of a function put each variable they
/// name (by its number), over the code: what holds at the start of each
/// block is what holds at the end of all its predecessors (a variable of
/// different values on two ways is not known), and each mark changes it
/// from the code of the instruction after it. The code of the blocks of
/// copies the backend adds on edges, and that before `body` (the prologue
/// and the code that receives the parameters), is in none.
pub(crate) fn tracks(f: &Function, map: &FunctionMap, body: Option<u64>) -> HashMap<u32, Track> {
    use ryvex_ir::analysis::Cfg;
    // The marks of each variable, by block, in order.
    let mut marked: std::collections::BTreeMap<u32, HashMap<ryvex_ir::Block, Vec<DebugValue>>> = Default::default();
    for b in f.block_ids() {
        for &v in &f.block(b).insts {
            if let Inst::Debug(var, what) = *f.inst(v)
                && !matches!(what, DebugValue::Line(..))
            {
                marked.entry(var).or_default().entry(b).or_default().push(what);
            }
        }
    }
    let n = marked.len();
    if n == 0 || n.saturating_mul(f.blocks.len()) > MOST_STATES {
        return HashMap::new();
    }
    let vars: Vec<u32> = marked.keys().copied().collect();
    let index = |var: u32| vars.binary_search(&var).expect("a variable of the marks");
    // What holds at the start of each block, to a fixed point: of each
    // variable alone, but where it is what holds at the start of the
    // function.
    let cfg = Cfg::new(f);
    let entry = f.entry();
    let preds: Vec<Vec<ryvex_ir::Block>> =
        f.block_ids().map(|b| if cfg.reachable(b) { cfg.live_preds(b) } else { vec![] }).collect();
    let mut start: Vec<Vec<(usize, State)>> = vec![vec![]; f.blocks.len()];
    for (k, blocks) in marked.values().enumerate() {
        let mut at_start = vec![State::TOP; f.blocks.len()];
        at_start[entry.index()] = State::OUT;
        let mut at_end = vec![State::TOP; f.blocks.len()];
        let end = |b: ryvex_ir::Block, start: State| match blocks.get(&b) {
            Some(marks) => marks.iter().fold(start, |s, &what| s.after(what)),
            None => start,
        };
        at_end[entry.index()] = end(entry, State::OUT);
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &cfg.rpo {
                if b == entry {
                    continue;
                }
                let s = preds[b.index()].iter().fold(State::TOP, |s, p| s.meet(at_end[p.index()]));
                let e = end(b, s);
                if s != at_start[b.index()] || e != at_end[b.index()] {
                    (at_start[b.index()], at_end[b.index()]) = (s, e);
                    changed = true;
                }
            }
        }
        for &b in &cfg.rpo {
            let s = at_start[b.index()];
            if s != State::OUT || blocks.contains_key(&b) {
                start[b.index()].push((k, s));
            }
        }
    }
    // The code of each block, and where the code of each instruction and
    // terminator starts.
    let size = map.size as u64;
    let mut code: HashMap<ryvex_ir::Block, (u64, u64)> = HashMap::new();
    let mut inst_at: HashMap<ryvex_ir::Value, u64> = HashMap::new();
    let mut term_at: HashMap<ryvex_ir::Block, u64> = HashMap::new();
    let mut open: Option<(ryvex_ir::Block, u64)> = None;
    for &(at, origin) in &map.places {
        let at = at as u64;
        match origin {
            Origin::Block(b) => {
                if let Some((p, from)) = open.take() {
                    code.insert(p, (from, at));
                }
                open = Some((b, at));
            }
            Origin::Inst(v) => {
                inst_at.entry(v).or_insert(at);
            }
            Origin::Term(b) => {
                term_at.entry(b).or_insert(at);
            }
        }
    }
    if let Some((p, from)) = open {
        code.insert(p, (from, size));
    }
    let body = body.unwrap_or(0);
    let mut out: HashMap<u32, Track> = HashMap::new();
    for &b in &cfg.rpo {
        let Some(&(from, to)) = code.get(&b) else { continue };
        let insts = &f.block(b).insts;
        let in_order = in_order(f, insts, &inst_at, (from, to));
        // Where each mark holds from: the code of the next instruction
        // that has some, at its place, or of the terminator.
        let mut marks: Vec<(u64, usize, DebugValue)> = vec![];
        let mut last = from;
        for (i, &v) in insts.iter().enumerate() {
            let Inst::Debug(var, what) = *f.inst(v) else { continue };
            if matches!(what, DebugValue::Line(..)) {
                continue;
            }
            let next = in_order.get(in_order.partition_point(|o| o.0 <= i)).map(|o| o.1);
            let at = next.or_else(|| term_at.get(&b).copied()).unwrap_or(to).clamp(last, to);
            last = at;
            marks.push((at, index(var), what));
        }
        let mut state: HashMap<usize, (State, u64)> = start[b.index()].iter().map(|&(k, s)| (k, (s, from))).collect();
        let mut add = |k: usize, a: u64, z: u64, s: State| {
            let a = a.max(body);
            if s.scope == Some(true) && a < z {
                out.entry(vars[k]).or_default().push((a, z, s.value.flatten()));
            }
        };
        for (at, k, what) in marks {
            let (s, since) = state[&k];
            add(k, since, at, s);
            state.insert(k, (s.after(what), at));
        }
        for (k, (s, since)) in state {
            add(k, since, to, s);
        }
    }
    for track in out.values_mut() {
        track.sort_by_key(|t| t.0);
        let mut merged: Track = vec![];
        for t in track.drain(..) {
            match merged.last_mut() {
                Some(m) if m.1 == t.0 && m.2 == t.2 => m.1 = t.1,
                _ => merged.push(t),
            }
        }
        *track = merged;
    }
    out
}

/// The instructions of a block whose code is in the order of the block,
/// each with its index and its offset. The backend may write the code of an
/// instruction far after its place (the next value of the counter of a loop,
/// at the end of it) or before: it says nothing of where the marks around it
/// are, and one that is late would delay all the marks after it, which would
/// show a value or an inlined call that is over. What has an effect, a call
/// first of all, stays in order; of the others between two of them, the most
/// that are in order count.
fn in_order(
    f: &Function,
    insts: &[ryvex_ir::Value],
    inst_at: &HashMap<ryvex_ir::Value, u64>,
    (from, to): (u64, u64),
) -> Vec<(usize, u64)> {
    let all: Vec<(usize, u64, bool)> = insts
        .iter()
        .enumerate()
        .filter(|(_, v)| !f.inst(**v).is_debug())
        .filter_map(|(i, v)| {
            let at = *inst_at.get(v).filter(|&&at| from <= at && at <= to)?;
            Some((i, at, f.inst(*v).has_side_effects()))
        })
        .collect();
    let mut out: Vec<(usize, u64)> = vec![];
    let mut k = 0;
    while k < all.len() {
        let fixed = all[k..].iter().position(|a| a.2).map_or(all.len(), |n| k + n);
        let low = out.last().map_or(from, |o| o.1);
        let high = all.get(fixed).map_or(to, |a| a.1);
        let between = all[k..fixed].iter().map(|a| (a.0, a.1)).filter(|a| low <= a.1 && a.1 <= high);
        out.extend(longest_in_order(&between.collect::<Vec<_>>()));
        if let Some(&(i, at, _)) = all.get(fixed)
            && at >= low
        {
            out.push((i, at));
        }
        k = fixed + 1;
    }
    out
}

/// The longest part of a list whose offsets never go down.
fn longest_in_order(list: &[(usize, u64)]) -> Vec<(usize, u64)> {
    // For each length, the last of the part of that length that ends the
    // lowest; and the one before each in its part.
    let mut ends: Vec<usize> = vec![];
    let mut before: Vec<Option<usize>> = vec![];
    for (i, x) in list.iter().enumerate() {
        let n = ends.partition_point(|&e| list[e].1 <= x.1);
        before.push(n.checked_sub(1).map(|n| ends[n]));
        if n == ends.len() {
            ends.push(i);
        } else {
            ends[n] = i;
        }
    }
    let mut out = vec![];
    let mut next = ends.last().copied();
    while let Some(i) = next {
        out.push(list[i]);
        next = before[i];
    }
    out.reverse();
    out
}

/// What gives the places of the values of a compiled function.
pub(crate) struct Places<'a> {
    pub f: &'a Function,
    pub map: &'a FunctionMap,
    pub format: ryvex_debug::dwarf::Format,
    /// The bytes of a pointer of the target.
    pub pointer: u64,
}

impl Places<'_> {
    /// The bytes of a value of type `t`.
    pub(crate) fn bytes(&self, t: ryvex_ir::Type) -> u64 {
        if t == ryvex_ir::Type::Ptr { self.pointer } else { t.bytes() as u64 }
    }

    /// The list of places of a variable of `size` bytes over its track:
    /// where the backend put the value the marks name, while it is there;
    /// its constant; the slot of the frame it is in. Only a value of the
    /// size of the variable is shown (a part of a structure is not), and the
    /// low bytes of a wider integer when the variable is one.
    pub(crate) fn list(&self, track: &Track, size: u64, integer: bool) -> Vec<(u64, u64, Vec<u8>)> {
        use ryvex_debug::dwarf::{in_memory, in_pieces, in_register};
        let mut out = vec![];
        for &(from, to, what) in track {
            // A constant has its value wherever the backend put it.
            let what = match what {
                Some(DebugValue::Value(v)) if v.index() < self.f.insts.len() => self.f.debug_constant(v).or(what),
                _ => what,
            };
            match what {
                Some(DebugValue::Value(v)) => {
                    let Some(ty) = self.f.ty(v) else { continue };
                    let bytes = self.bytes(ty);
                    if bytes != size && !(integer && ty.is_int() && bytes > size) {
                        continue;
                    }
                    // Where the low bytes start in memory.
                    let low = if self.format.big_endian { (bytes - size) as i32 } else { 0 };
                    let word = |w: Word| match w {
                        Word::Reg(n) => in_register(n),
                        Word::Mem(n, offset) => in_memory(n, offset),
                    };
                    for (a, z, loc) in self.of_value(v, from, to) {
                        let expr = match loc {
                            Loc::Reg(n) => in_register(n),
                            Loc::Mem(n, offset) => in_memory(n, offset + low),
                            Loc::Pair(..) if bytes != size => continue,
                            Loc::Pair(low, high) => in_pieces(&[(word(low), size / 2), (word(high), size / 2)]),
                        };
                        out.push((a, z, expr));
                    }
                }
                Some(DebugValue::Const(t, bits)) if self.bytes(t) == size => {
                    if let Some(expr) = self.constant(t, bits) {
                        out.push((from, to, expr));
                    }
                }
                Some(DebugValue::Addr(slot)) => {
                    if let Some(slot) = self.map.slots.iter().find(|s| s.value == slot) {
                        out.push((from, to, in_slot(slot)));
                    }
                }
                _ => {}
            }
        }
        out.sort_by_key(|r| r.0);
        out
    }

    /// Where the backend put a value, over the parts of a range of code
    /// where it is there.
    pub(crate) fn of_value(&self, v: ryvex_ir::Value, from: u64, to: u64) -> Vec<(u64, u64, Loc)> {
        let mut out = vec![];
        let tails = self.phi_tails(v);
        for r in self.map.values.iter().filter(|r| r.value == v) {
            let (a, z) = ((r.from as u64).max(from), (r.to as u64).min(to));
            out.extend(without(a, z, &tails).into_iter().map(|(a, z)| (a, z, r.loc)));
        }
        out
    }

    /// For a phi: the code of the terminators of the blocks before its own
    /// (to the next block), where the backend gives its place the value of
    /// the next turn of a loop already.
    fn phi_tails(&self, v: ryvex_ir::Value) -> Vec<(u64, u64)> {
        if !matches!(self.f.inst(v), Inst::Phi(_)) {
            return vec![];
        }
        let Some(home) = self.f.block_ids().find(|&b| self.f.block(b).insts.contains(&v)) else { return vec![] };
        let mut out = vec![];
        for p in self.f.block_ids().filter(|&p| self.f.block(p).term.successors().contains(&home)) {
            let Some(at) = self.map.places.iter().find(|q| q.1 == Origin::Term(p)).map(|q| q.0) else { continue };
            let end = self
                .map
                .places
                .iter()
                .filter(|q| matches!(q.1, Origin::Block(_)) && q.0 > at)
                .map(|q| q.0)
                .min()
                .unwrap_or(self.map.size);
            out.push((at as u64, end as u64));
        }
        out
    }

    /// The expression of a constant: on the stack of the expression an
    /// integer no wider than an address, else its bytes in memory.
    pub(crate) fn constant(&self, t: ryvex_ir::Type, bits: u64) -> Option<Vec<u8>> {
        const DW_OP_CONSTU: u8 = 0x10;
        const DW_OP_STACK_VALUE: u8 = 0x9f;
        const DW_OP_IMPLICIT_VALUE: u8 = 0x9e;
        let size = self.bytes(t);
        let mut e = vec![];
        if !t.is_float() && size <= self.format.address_size as u64 {
            e.push(DW_OP_CONSTU);
            ryvex_debug::dwarf::uleb(&mut e, bits);
            e.push(DW_OP_STACK_VALUE);
            return Some(e);
        }
        e.push(DW_OP_IMPLICIT_VALUE);
        ryvex_debug::dwarf::uleb(&mut e, size);
        let le = bits.to_le_bytes();
        let low = &le[..size as usize];
        if self.format.big_endian {
            e.extend(low.iter().rev());
        } else {
            e.extend_from_slice(low);
        }
        Some(e)
    }
}

/// A variable of a function: the scope it is declared in, its entry, and
/// the code where it is in scope (with the optimizer).
type ScopedVar = (u32, dw::Variable, Vec<(u64, u64)>);

/// The parts of the range from `a` to `z` outside the ranges `cut`: none
/// when it is empty (a place of the value outside the part of the track).
fn without(a: u64, z: u64, cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut parts = if a < z { vec![(a, z)] } else { vec![] };
    for &(x, y) in cut {
        parts = parts.into_iter().flat_map(|(a, z)| [(a, z.min(x)), (a.max(y), z)]).filter(|(a, z)| a < z).collect();
    }
    parts
}

/// For each scope of a function, the nearest scope around it (itself
/// included) that is written: the body, or one that declares variables
/// (`declared`: the scopes of its variables). A scope that declares none
/// is part of the scope around it.
fn written_scopes(fd: &FunctionDebug, declared: impl Iterator<Item = u32>) -> Vec<usize> {
    let parents = &fd.lines.parents;
    let n = parents.len().max(1);
    let parent = |s: usize| parents.get(s).map_or(0, |&p| p as usize);
    let mut kept = vec![false; n];
    kept[0] = true;
    for s in declared {
        if (s as usize) < n {
            kept[s as usize] = true;
        }
    }
    (0..n)
        .map(|mut s| {
            while !kept[s] {
                s = parent(s);
            }
            s
        })
        .collect()
}

/// The variables of the body of a function (or of an inlined call, whose
/// scopes name those of the abstract entry `origin`), and as lexical
/// blocks of the variables given (with the scope each is declared in, and
/// the code where it is in scope, with the optimizer), and the variables
/// of its body. The code of a scope: without the optimizer, that of its
/// instructions (and of the scopes inside it); with it, where one of its
/// variables (or of the scopes inside it) is in scope, as the marks for the
/// debugger say.
fn scopes(
    f: &Function,
    fd: &FunctionDebug,
    map: &FunctionMap,
    vars: Vec<ScopedVar>,
    optimized: bool,
    origin: Option<usize>,
) -> (Vec<dw::Variable>, Vec<dw::Scope>) {
    let parents = &fd.lines.parents;
    let n = parents.len().max(1);
    let parent = |s: usize| parents.get(s).map_or(0, |&p| p as usize);
    let written_scope = written_scopes(fd, vars.iter().map(|v| v.0));
    // The scopes written: those with variables, and the body.
    let kept: Vec<bool> = (0..n).map(|s| written_scope[s] == s).collect();
    // The nearest scope written around a scope (itself included).
    let written = |s: usize| written_scope.get(s).copied().unwrap_or(0);
    let mut ranges: Vec<Vec<(u64, u64)>> = vec![vec![]; n];
    // A range of code in scope `s` is in each scope written around it.
    let add = |ranges: &mut Vec<Vec<(u64, u64)>>, s: usize, from: u64, to: u64| {
        let mut s = written(s);
        while s != 0 && from < to {
            ranges[s].push((from, to));
            s = written(parent(s));
        }
    };
    if optimized {
        for (s, _, code) in &vars {
            for &(from, to) in code {
                add(&mut ranges, *s as usize, from, to);
            }
        }
    } else {
        let lines = &fd.lines;
        let inst_scope = |v: ryvex_ir::Value| lines.inst_scopes.get(v.index()).copied();
        let term_scope = |b: ryvex_ir::Block| lines.term_scopes.get(b.index()).copied();
        let mut last = 0usize;
        for (k, &(at, origin)) in map.places.iter().enumerate() {
            let scope = match origin {
                Origin::Inst(v) => inst_scope(v),
                Origin::Term(b) => term_scope(b),
                Origin::Block(b) if b.index() < f.blocks.len() => {
                    f.block(b).insts.first().map_or_else(|| term_scope(b), |&v| inst_scope(v))
                }
                // The copies on an edge: as the code before them.
                Origin::Block(_) => None,
            };
            let scope = scope.map_or(last, |s| s as usize);
            last = scope;
            let end = map.places.get(k + 1).map_or(map.size, |p| p.0);
            add(&mut ranges, scope, at as u64, end as u64);
        }
    }
    for r in &mut ranges {
        r.sort();
        let mut merged: Vec<(u64, u64)> = vec![];
        for &(a, z) in r.iter() {
            match merged.last_mut() {
                Some(m) if a <= m.1 => m.1 = m.1.max(z),
                _ => merged.push((a, z)),
            }
        }
        *r = merged;
    }
    // The tree of the scopes written, from the innermost up.
    let mut locals: Vec<Vec<dw::Variable>> = vec![vec![]; n];
    for (s, var, _) in vars {
        locals[written(s as usize)].push(var);
    }
    let mut built: Vec<Option<dw::Scope>> = vec![None; n];
    for s in (1..n).rev() {
        if !kept[s] {
            continue;
        }
        let mut inner: Vec<(usize, dw::Scope)> = vec![];
        for c in s + 1..n {
            if kept[c]
                && written(parent(c)) == s
                && let Some(scope) = built[c].take()
            {
                inner.push((c, scope));
            }
        }
        let scope = dw::Scope {
            ranges: std::mem::take(&mut ranges[s]),
            locals: std::mem::take(&mut locals[s]),
            scopes: inner.into_iter().map(|x| x.1).collect(),
            origin: origin.map(|a| (a, s as u32)),
            inlined: vec![],
        };
        built[s] = Some(scope);
    }
    let outer: Vec<dw::Scope> = (1..n)
        .filter(|&c| kept[c] && written(parent(c)) == 0)
        .filter_map(|c| built[c].take())
        .filter(|s| !s.ranges.is_empty())
        .collect();
    (std::mem::take(&mut locals[0]), outer)
}

/// The rows of a function the optimizer did not change: its line from its
/// start (the prologue and the parameters), then the line of each
/// instruction and terminator where its code starts.
fn rows(f: &Function, fd: &FunctionDebug, map: &FunctionMap) -> Vec<(u64, u32)> {
    let lines = &fd.lines;
    let inst_line = |v: ryvex_ir::Value| lines.insts.get(v.index()).copied().filter(|&l| l > 0);
    let term_line = |b: ryvex_ir::Block| lines.terms.get(b.index()).copied().filter(|&l| l > 0);
    let mut out = vec![(0, fd.line)];
    for &(at, origin) in &map.places {
        let line = match origin {
            Origin::Inst(v) if v.index() < f.insts.len() => match f.inst(v) {
                Inst::Phi(_) | Inst::Param(_) => None,
                _ => inst_line(v),
            },
            Origin::Term(b) if b.index() < f.blocks.len() => term_line(b),
            // The code before the first instruction of a block is that of
            // the block.
            Origin::Block(b) if b.index() < f.blocks.len() => {
                f.block(b).insts.iter().find_map(|&v| inst_line(v)).or_else(|| term_line(b))
            }
            // The blocks of copies the backend adds on edges.
            _ => None,
        };
        if let Some(line) = line {
            out.push((at as u64, line));
        }
    }
    out
}

/// Where a breakpoint on a function goes: without the optimizer, its
/// first statement, after the code that stores its parameters in their
/// slots (on the line of its name), as other compilers put it; with it,
/// after the prologue and the code that receives the parameters (where
/// their values are in the places the backend gave them, and the constants
/// the optimizer put before the marks of the parameters), which gets a row
/// on the line of the function when it has none of its own. Without the
/// optimizer, a function without a prologue (its code from offset 0 that of
/// its body: a leaf of ARMv7 that saves nothing) has it at its start, as
/// clang has it; with it, that code can start at offset 0 too.
fn prologue_end(
    f: &Function,
    rows: &mut Vec<Row>,
    fd: &FunctionDebug,
    map: &FunctionMap,
    optimized: bool,
) -> Option<u64> {
    if !optimized {
        // The front-end receives the parameters in the entry block, and the
        // body starts in another one: its first statement can be on the
        // line of the name of the function (one written on one line), and
        // its row stays then.
        if let Some(at) = first_statement(f, map)
            && let Some(row) = rows.iter().map(|r| r.0).filter(|&r| r >= at).min()
        {
            return Some(row);
        }
        if map.places.first().is_some_and(|p| p.0 == 0) {
            return Some(0);
        }
        let rows = rows.iter().map(|r| (r.0, r.3)).collect();
        let f = dw::Function { rows, size: map.size as u64, ..Default::default() };
        return dw::rows(&f).iter().map(|r| r.0).find(|&at| at > 0);
    }
    let body = body_start(f, map)?;
    if !rows.iter().any(|r| r.0 == body) {
        rows.push((body, i32::MIN, fd.file, fd.line));
    }
    Some(body)
}

/// Where the code of the first block after the entry block starts, in a
/// function as the front-end lowered it.
fn first_statement(f: &Function, map: &FunctionMap) -> Option<u64> {
    let entry = f.blocks.first()?;
    let in_entry = |o: Origin| match o {
        Origin::Block(b) | Origin::Term(b) => b.index() == 0 || b.index() >= f.blocks.len(),
        Origin::Inst(v) => v.index() >= f.insts.len() || entry.insts.contains(&v),
    };
    map.places.iter().find(|p| !in_entry(p.1)).map(|p| p.0 as u64)
}

/// Where the body of a function the optimizer changed starts, after its
/// prologue and the code that receives its parameters.
pub(crate) fn body_start(f: &Function, map: &FunctionMap) -> Option<u64> {
    let received = |o: Origin| match o {
        Origin::Block(_) => true,
        Origin::Inst(v) => {
            v.index() < f.insts.len()
                && matches!(f.inst(v), Inst::Param(_) | Inst::Phi(_) | Inst::Iconst(_) | Inst::Fconst(_))
        }
        Origin::Term(_) => false,
    };
    let body = map.places.iter().find(|p| !received(p.1)).or(map.places.first()).map(|p| p.0 as u64);
    body.filter(|&at| at < map.size as u64)
}

/// The rows of a function the optimizer changed: its line from its start,
/// then each call on the line the mark of its place gives
/// ([`ryvex_ir::DEBUG_CALL_MARK`]), in the file of the function of its scope
/// (`file_of`: that of each scope of the marks). A call without such a mark
/// is on the line of a call of the source to the same function (the n-th
/// in the order of the blocks of the IR on the n-th, the last when the
/// optimizer added some), so that a backtrace shows the line of the call.
/// The blocks of the IR keep the order of the source better than the code,
/// where the backend may put the body of a loop after its exit.
fn approximate_rows(
    f: &Function,
    fd: &FunctionDebug,
    map: &FunctionMap,
    file_of: impl Fn(u32) -> Option<u32>,
) -> Vec<Row> {
    let callee = |v: ryvex_ir::Value| match f.inst(v) {
        Inst::Call(name, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(name), ..) => Some(Some(name.as_str())),
        Inst::CallInd(..) | Inst::CallAs(..) => Some(None),
        _ => None,
    };
    let order: HashMap<ryvex_ir::Value, usize> =
        f.blocks.iter().flat_map(|b| &b.insts).enumerate().map(|(i, &v)| (v, i)).collect();
    // The place each call has from the mark before it in its block, no
    // other call between.
    let mut sites: HashMap<ryvex_ir::Value, (u32, u32)> = HashMap::new();
    for b in &f.blocks {
        let mut last = None;
        for &v in &b.insts {
            match f.inst(v) {
                Inst::Debug(var, DebugValue::Line(line, _)) => {
                    last = Some((ryvex_ir::debug_var_parts(*var).0, *line));
                }
                inst if inst.is_call() => {
                    if let Some(site) = last.take() {
                        sites.insert(v, site);
                    }
                }
                _ => {}
            }
        }
    }
    // Where the code of each call starts.
    let mut first: HashMap<ryvex_ir::Value, u32> = HashMap::new();
    for &(at, origin) in &map.places {
        if let Origin::Inst(v) = origin
            && v.index() < f.insts.len()
            && callee(v).is_some()
        {
            first.entry(v).or_insert(at);
        }
    }
    let mut calls: Vec<(usize, u32, ryvex_ir::Value)> =
        first.into_iter().filter_map(|(v, at)| Some((*order.get(&v)?, at, v))).collect();
    calls.sort();
    let mut out = vec![(0, i32::MIN, fd.file, fd.line)];
    let mut seen: HashMap<Option<&str>, usize> = HashMap::new();
    for (_, at, v) in calls {
        let Some(c) = callee(v) else { continue };
        let n = seen.entry(c).or_insert(0);
        let site = sites.get(&v).and_then(|&(scope, line)| Some((file_of(scope)?, line)));
        if let Some((file, line)) = site {
            out.push((at as u64, ROW_CALL, file, line));
        } else {
            let same: Vec<u32> = fd.calls.iter().filter(|(name, _)| name.as_deref() == c).map(|(_, l)| *l).collect();
            if let Some(&line) = same.get(*n).or(same.last()) {
                out.push((at as u64, ROW_CALL, fd.file, line));
            }
        }
        *n += 1;
    }
    out
}

/// The rows of the instructions of a function the optimizer changed, from
/// `body` on: each on the line it kept ([`ryvex_ir::Site`]). One that is no
/// longer among the code of its inlined call is on the line of the call,
/// and one among the code of a call that is not its own has no row, for the
/// line and the function a debugger shows to go together. Constants and
/// addresses, made anywhere, have none either. `file_of`: the file of the
/// function of each scope of the marks.
pub(crate) fn kept_rows(
    f: &Function,
    map: &FunctionMap,
    body: Option<u64>,
    tracked: &HashMap<u32, Track>,
    mut file_of: impl FnMut(u32) -> Option<u32>,
) -> Vec<Row> {
    let none = Track::new();
    let codes: Vec<&Track> = (0..=f.inlined.len() as u32)
        .map(|s| ryvex_ir::debug_var(s, ryvex_ir::DEBUG_SCOPE_MARK).and_then(|v| tracked.get(&v)).unwrap_or(&none))
        .collect();
    let parent = |s: u32| f.inlined[s as usize - 1].parent;
    let within = |s: u32, at: u64| codes[s as usize].iter().any(|&(from, to, _)| from <= at && at < to);
    // In an inlined call when in all those it is in.
    let inside = |mut s: u32, at: u64| {
        while s != 0 && within(s, at) {
            s = parent(s);
        }
        s == 0
    };
    let inst_site = |v: ryvex_ir::Value| match f.inst(v) {
        Inst::Phi(_) | Inst::Param(_) | Inst::Iconst(_) | Inst::Fconst(_) | Inst::VConst(_) => Site::NONE,
        Inst::Slot { .. } | Inst::Addr(..) | Inst::Debug(..) => Site::NONE,
        _ => f.insts[v.index()].site,
    };
    let mut out = vec![];
    for &(at, origin) in &map.places {
        let at = at as u64;
        if body.is_some_and(|b| at < b) {
            continue;
        }
        let site = match origin {
            Origin::Inst(v) if v.index() < f.insts.len() => inst_site(v),
            Origin::Term(b) if b.index() < f.blocks.len() => f.block(b).site,
            Origin::Block(b) if b.index() < f.blocks.len() => {
                f.block(b).insts.iter().map(|&v| inst_site(v)).find(|s| s.line > 0).unwrap_or(f.block(b).site)
            }
            _ => Site::NONE,
        };
        let Site { mut line, mut scope } = site;
        while scope != 0 && !inside(scope, at) {
            line = f.inlined[scope as usize - 1].line;
            scope = parent(scope);
        }
        let deeper = |s: u32| s != scope && f.inlined[s as usize - 1].parent == scope && inside(s, at);
        if line == 0 || (1..=f.inlined.len() as u32).any(deeper) {
            continue;
        }
        if let Some(file) = file_of(scope) {
            out.push((at, ROW_LINE, file, line));
        }
    }
    out
}

/// The DWARF types of the C types of a unit, each written once.
struct TypeTable<'a> {
    c: &'a Types,
    out: Vec<dw::Type>,
    /// The structures and unions, by their index in the unit.
    records: HashMap<u32, TypeId>,
    /// The other types already written.
    others: Vec<(CType, TypeId)>,
    /// The types with qualifiers already written.
    qualified: Vec<((CType, Qualifiers), TypeId)>,
    /// The names of types (`typedef`), by their index in the unit.
    typedefs: HashMap<u32, TypeId>,
}

impl TypeTable<'_> {
    fn add(&mut self, t: dw::Type) -> TypeId {
        self.out.push(t);
        self.out.len() - 1
    }

    fn of(&mut self, t: &CType) -> TypeId {
        self.with(t, Qualifiers::default()).unwrap_or_else(|| self.plain(t))
    }

    /// A type with the qualifiers of an object of it and of what it points
    /// to ([`Qualifiers`]), with those [`CType::Const`] and
    /// [`CType::Volatile`] mark; none for `void` without qualifiers.
    fn with(&mut self, t: &CType, q: Qualifiers) -> Option<TypeId> {
        let cv = t.cv();
        let mut t = t;
        while let CType::Const(inner) | CType::Volatile(inner) = t {
            t = inner;
        }
        // An `_Atomic` object is described as one of the type inside.
        let t = t.value();
        let q =
            Qualifiers { constant: q.constant | cv.constant as u32, volatile: q.volatile | cv.volatile as u32, ..q };
        if q.is_empty() {
            return (!t.is_void()).then(|| self.plain(t));
        }
        let key = (t.clone(), q);
        if let Some((_, id)) = self.qualified.iter().find(|((c, k), _)| c.identical(&key.0) && *k == key.1) {
            return Some(*id);
        }
        // The name of a type, where the type it stands for is, with the
        // qualifiers written with it.
        if let Some(name) = q.name
            && self.c.typedefs.get(name.id as usize).is_some_and(|d| d.ty.depth() == t.depth())
        {
            let mut id = self.typedef(name.id);
            for (bit, qualifier) in
                [(2, dw::Qualifier::Volatile), (1, dw::Qualifier::Const), (4, dw::Qualifier::Restrict)]
            {
                if name.quals & bit != 0 {
                    id = self.add(dw::Type::Qualified { qualifier, of: Some(id) });
                }
            }
            self.qualified.push((key, id));
            return Some(id);
        }
        let mut id = match t {
            CType::Ptr(to) => {
                let to = self.with(to, q.below());
                Some(self.add(dw::Type::Pointer { size: self.c.pointer_size() as u8, to }))
            }
            // The elements have the qualifiers of the array.
            CType::Array(of, count) => {
                let of = self.with(of, q).expect("not void");
                Some(self.add(dw::Type::Array { of, count: *count }))
            }
            CType::Vla(of, _) => {
                let of = self.with(of, q).expect("not void");
                Some(self.add(dw::Type::Array { of, count: None }))
            }
            t => (!t.is_void()).then(|| self.plain(t)),
        };
        if !t.is_array() && !t.is_vla() && !t.is_func() {
            for (mask, qualifier) in [
                (q.volatile, dw::Qualifier::Volatile),
                (q.constant, dw::Qualifier::Const),
                (q.restrict, dw::Qualifier::Restrict),
            ] {
                if mask & 1 != 0 {
                    id = Some(self.add(dw::Type::Qualified { qualifier, of: id }));
                }
            }
        }
        self.qualified.push((key, id?));
        id
    }

    /// The entry of the name of a type (`typedef`): what it stands for,
    /// with its qualifiers and the name it was written with.
    fn typedef(&mut self, id: u32) -> TypeId {
        if let Some(&t) = self.typedefs.get(&id) {
            return t;
        }
        let d = self.c.typedefs[id as usize].clone();
        let name = d.name.to_string();
        // Its place first: what it stands for may point to it.
        let at = self.add(dw::Type::Typedef { name: name.clone(), of: None, file: d.file, line: d.line });
        self.typedefs.insert(id, at);
        let of = self.with(&d.ty, d.quals);
        self.out[at] = dw::Type::Typedef { name, of, file: d.file, line: d.line };
        at
    }

    /// A type without qualifiers.
    fn plain(&mut self, t: &CType) -> TypeId {
        let t = t.unqualified().value();
        if let (CType::Record(id), false) = (t, t.is_complex()) {
            return self.record(*id);
        }
        if let Some((_, id)) = self.others.iter().find(|(c, _)| c.identical(t)) {
            return *id;
        }
        let pointer = self.c.pointer_size() as u8;
        let made = match t {
            CType::Ptr(to) => {
                let to = self.with(to, Qualifiers::default());
                dw::Type::Pointer { size: pointer, to }
            }
            CType::Array(of, count) => dw::Type::Array { of: self.of(of), count: *count },
            // An array of variable length: its length is not described.
            CType::Vla(of, _) => dw::Type::Array { of: self.of(of), count: None },
            // A vector: the array of its elements.
            CType::Vector(of, count, _) => dw::Type::Array { of: self.of(of), count: Some(u64::from(*count)) },
            CType::Func(f) => {
                let ret = (!f.ret.is_void()).then(|| self.of(&f.ret));
                let params = f.params.iter().map(|p| self.of(p)).collect();
                dw::Type::Function { ret, params, variadic: f.variadic }
            }
            // `void` as a type of its own: a byte, which no variable has.
            CType::Void => dw::Type::Base { name: "void".into(), size: 1, encoding: dw::DW_ATE_SIGNED },
            t => self.base(t),
        };
        let id = self.add(made);
        self.others.push((t.clone(), id));
        id
    }

    fn base(&self, t: &CType) -> dw::Type {
        let size = self.c.size(t);
        let (name, encoding) = match t {
            CType::Int(IntKind::Bool, _, _) => ("_Bool".to_string(), dw::DW_ATE_BOOLEAN),
            CType::Int(IntKind::Char, signed, _) => {
                (self.c.name(t), if *signed { dw::DW_ATE_SIGNED_CHAR } else { dw::DW_ATE_UNSIGNED_CHAR })
            }
            CType::Int(_, signed, _) => {
                let name = self.c.name(t);
                (name, if *signed { dw::DW_ATE_SIGNED } else { dw::DW_ATE_UNSIGNED })
            }
            // A `_Complex` number of integers is one of GNU C, for which the
            // format has no code: that of GCC and clang.
            t => match t.complex_part() {
                Some(part) if part.is_float() => (self.c.name(t), dw::DW_ATE_COMPLEX_FLOAT),
                Some(_) => (self.c.name(t), dw::DW_ATE_LO_USER),
                None => (self.c.name(t), dw::DW_ATE_FLOAT),
            },
        };
        dw::Type::Base { name, size, encoding }
    }

    fn record(&mut self, id: u32) -> TypeId {
        if let Some(&t) = self.records.get(&id) {
            return t;
        }
        let r = self.c.record(id).clone();
        let name = r.tag.as_ref().map(|t| t.to_string());
        // Its place first: its members may point to it.
        let at = self.add(dw::Type::Record {
            name: name.clone(),
            union: r.union,
            size: r.size,
            members: vec![],
            declaration: !r.complete,
        });
        self.records.insert(id, at);
        if !r.complete {
            return at;
        }
        let mut members = vec![];
        for field in &r.fields {
            let ty = self.with(&field.ty, field.quals).unwrap_or_else(|| self.plain(&field.ty));
            let bits = field.bits.map(|(low, width)| {
                let unit = self.c.size(&field.ty) * 8;
                let from_start = if self.c.big_endian { unit - low as u64 - width as u64 } else { low as u64 };
                (field.offset * 8 + from_start, width)
            });
            members.push(dw::Member {
                name: field.name.as_ref().map(|n| n.to_string()),
                ty,
                offset: field.offset,
                bits,
            });
        }
        self.out[at] = dw::Type::Record { name, union: r.union, size: r.size, members, declaration: false };
        at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The object of a unit for an architecture, at a level of the optimizer.
    fn compiled(src: &str, arch: Arch, opt: ryvex_c::Level) -> Vec<u8> {
        let options = ryvex_c::Options::new(arch, opt);
        let p = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap();
        let (mut c, info) = ryvex_c::lower_debug(p).unwrap();
        ryvex_c::optimize_unit(&mut c, &options).unwrap();
        object(&c, &info, Target::new(arch, Os::Linux), opt != ryvex_c::Level::O0).unwrap()
    }

    /// The lines of the object of a unit, at a level of the optimizer.
    fn lines(src: &str, opt: ryvex_c::Level) -> Vec<u32> {
        lines_of(&compiled(src, Arch::X86_64, opt))
    }

    fn lines_of(object: &[u8]) -> Vec<u32> {
        let line = ryvex_codegen::elf::section(object, ".debug_line").unwrap().unwrap();
        let mut lines: Vec<u32> = ryvex_debug::dwarf::decode_lines(line).unwrap().iter().map(|r| r.1).collect();
        lines.sort();
        lines.dedup();
        lines
    }

    const SRC: &str = "int g(int);\nint f(int n)\n{\n    int s = 0;\n    while (n > 0)\n        s += g(n--);\n    \
                       if (s > 10)\n        s = g(s);\n    return s;\n}\n";

    #[test]
    fn every_statement_without_the_optimizer() {
        assert!(supported(Target::new(Arch::X86_64, Os::Linux)) && supported(Target::new(Arch::Aarch64, Os::Linux)));
        assert!(!supported(Target::new(Arch::X86_64, Os::Windows)) && !supported(Target::PPC64_ELFV1));
        assert_eq!(lines(SRC, ryvex_c::Level::O0), [2, 4, 5, 6, 7, 8, 9]);
    }

    /// `#line` moves the rows, the functions, and the names of the files.
    #[test]
    fn lines_of_another_file() {
        let src = "#line 3 \"calc.y\"\nstatic int twice(int x) { return x * 2; }\n#line 60 \"t.c\"\nint g(int);\n\
                   int f(int n)\n{\n#line 30 \"calc.y\"\n    n = twice(g(n));\n    n = g(n + 1);\n\
                   #line 65 \"t.c\"\n    return n;\n}\n";
        assert_eq!(lines(src, ryvex_c::Level::O0), [3, 30, 31, 61, 65]);
        for opt in [ryvex_c::Level::O0, ryvex_c::Level::O2] {
            let object = compiled(src, Arch::X86_64, opt);
            let names = ryvex_codegen::elf::section(&object, ".debug_line_str").unwrap().unwrap();
            assert_eq!(names.windows(7).filter(|w| w == b"calc.y\0").count(), 1);
            let of = lines_of(&object);
            assert!(of.iter().all(|l| [3, 30, 31, 61, 65].contains(l)), "{of:?}");
        }
    }

    /// An instruction whose code comes far after its place (`v2`, the next
    /// value of a counter, after the call) does not delay the marks after
    /// it: the call is not in the block that ends before it, and the
    /// variable has its new value there.
    #[test]
    fn an_instruction_moved_does_not_delay_the_marks() {
        let text = "export fn @f(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  debug 0, declared\n  debug 1, declared\n  \
                    debug 1, v0\n  v4:i32 = add v0, v0\n  debug 0, out\n  v6:i32 = mul v0, v0\n  debug 1, v6\n  \
                    call @g(v6)\n  v9:i32 = xor v4, v6\n  ret v9\n}\n";
        let module = ryvex_ir::parse::module(text).unwrap();
        let f = module.function("f").unwrap();
        let value = |test: &dyn Fn(&Inst) -> bool| *f.blocks[0].insts.iter().find(|&&v| test(f.inst(v))).unwrap();
        let bin = |f: &Function, at: usize| {
            *f.blocks[0].insts.iter().filter(|&&v| matches!(f.inst(v), Inst::Bin(..))).nth(at).unwrap()
        };
        let (add, mul, xor) = (bin(f, 0), bin(f, 1), bin(f, 2));
        let call = value(&|i| matches!(i, Inst::Call(..)));
        let b = f.entry();
        let places = vec![
            (0, Origin::Block(b)),
            (4, Origin::Inst(mul)),
            (8, Origin::Inst(call)),
            (16, Origin::Inst(add)),
            (20, Origin::Inst(xor)),
            (24, Origin::Term(b)),
        ];
        let map = FunctionMap { name: "f".into(), size: 25, places, values: vec![], frame: None, slots: vec![] };
        let tracks = tracks(f, &map, None);
        assert!(tracks.get(&0).is_none_or(|t| t.iter().all(|t| t.1 <= 4)), "{tracks:?}");
        let at_call = tracks[&1].iter().find(|t| t.0 <= 8 && 8 < t.1).unwrap();
        assert_eq!(at_call.2, Some(DebugValue::Value(mul)), "{tracks:?}");
        assert_eq!(longest_in_order(&[(0, 9), (1, 2), (2, 3), (3, 1), (4, 3)]), [(1, 2), (2, 3), (4, 3)]);
    }

    /// The other ELF targets: the same lines, the sections in the class and
    /// the byte order of the target, the call frame information of RISC-V
    /// 32 and ARMv7 in `.debug_frame`, an entry for each function.
    #[test]
    fn every_elf_target() {
        let targets = [
            (Arch::Aarch64, false, false),
            (Arch::Riscv64, false, false),
            (Arch::Loongarch64, false, false),
            (Arch::Ppc64le, false, false),
            (Arch::Ppc64, true, false),
            (Arch::Mips64el, false, false),
            (Arch::Mips64, true, false),
            (Arch::S390x, true, false),
            (Arch::Sparc64, true, false),
            (Arch::I686, false, false),
            (Arch::Riscv32, false, true),
            (Arch::Armv7, false, true),
        ];
        for (arch, big, frames) in targets {
            assert!(supported(Target::new(arch, Os::Linux)), "{}", arch.name());
            let object = compiled(SRC, arch, ryvex_c::Level::O0);
            assert_eq!(lines_of(&object), [2, 4, 5, 6, 7, 8, 9], "{}", arch.name());
            let id = ryvex_debug::elf::ident(&object).unwrap();
            assert_eq!((id.class64, id.big_endian), (arch.pointer_bits() == 64, big), "{}", arch.name());
            let frame = ryvex_codegen::elf::section(&object, ".debug_frame").unwrap();
            assert_eq!(frame.is_some(), frames, "{}", arch.name());
            if let Some(frame) = frame {
                // The common entry, then the entry of f (whose length is not
                // 0xffffffff, the mark of a common entry).
                let word = |at: usize| u32::from_le_bytes(frame[at..at + 4].try_into().unwrap());
                assert_eq!(word(4), 0xffff_ffff, "{}", arch.name());
                let fde = 4 + word(0) as usize;
                assert!(fde + 8 < frame.len() && word(fde + 4) == 0, "{}", arch.name());
            }
        }
    }

    /// With the optimizer, a parameter that keeps its value is in the
    /// registers the backend gave it: a list of places, one range at least.
    #[test]
    fn parameters_in_registers_with_the_optimizer() {
        let src = "int g(int);\nint f(int n, int m)\n{\n    int s = g(n);\n    return s + g(m) + n;\n}\n";
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::S390x, Arch::I686] {
            let object = compiled(src, arch, ryvex_c::Level::O2);
            let lists = ryvex_codegen::elf::section(&object, ".debug_loclists").unwrap();
            // The header of 12 bytes, then a list: an entry of a start and
            // a length (8), and its end (0).
            assert!(lists.is_some_and(|l| l.len() > 12 && l[12] == 8 && l.ends_with(&[0])), "{}", arch.name());
            assert!(
                ryvex_codegen::elf::section(&compiled(src, arch, ryvex_c::Level::O0), ".debug_loclists")
                    .unwrap()
                    .is_none()
            );
        }
        // Among instructions without a value: a store, a call of a void
        // function.
        let src = "void g(int *p);\nint h;\nvoid f(int n)\n{\n    h = n;\n    g(&h);\n}\n";
        let object = compiled(src, Arch::X86_64, ryvex_c::Level::O2);
        assert!(ryvex_codegen::elf::section(&object, ".debug_loclists").unwrap().is_some());
    }

    /// The marks for a debugger change no code: the module optimized with
    /// them, once they are taken out, is the module optimized without.
    #[test]
    fn the_marks_change_no_code() {
        let blocks = "struct s { int a; short b[3]; };\nint g(int);\n\
                      int f(int n, int *p)\n{\n    int t = 0;\n    struct s v = {1, {2, 3, 4}};\n    \
                      for (int i = 0; i < n; i++) {\n        int x = g(i) + v.b[i % 3];\n        \
                      if (x > 3) { int y = x * 2; t += y; continue; }\n        \
                      switch (x) { case 1: t++; break; default: { int z = -x; t ^= z; } }\n    }\n    \
                      while (t > 100) t /= 3;\n    int *q = p ? p : &t;\n    *q += v.a;\n    \
                      double d = t * 0.5;\n    return (int)d + t;\n}\n\
                      static inline int h(int a) { int b = a + 1; return b * b; }\n\
                      int k(int a) { int r = h(a); { int r2 = h(r); r += r2; } return r; }\n";
        for src in [SRC, blocks] {
            for opt in [ryvex_c::Level::O1, ryvex_c::Level::O2] {
                for arch in [Arch::X86_64, Arch::Aarch64, Arch::I686] {
                    let options = ryvex_c::Options::new(arch, opt);
                    let p = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap();
                    let mut plain = ryvex_c::lower(p).unwrap();
                    ryvex_c::optimize_unit(&mut plain, &options).unwrap();
                    let p = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap();
                    let (mut marked, _) = ryvex_c::lower_debug(p).unwrap();
                    ryvex_c::optimize_unit(&mut marked, &options).unwrap();
                    assert!(marked.module.functions.iter().any(|f| f.has_debug()));
                    assert_eq!(plain.module.functions.len(), marked.module.functions.len());
                    for (a, b) in plain.module.functions.iter().zip(&marked.module.functions) {
                        assert_eq!(a.to_string(), b.without_debug().0.to_string(), "{opt:?} {}", arch.name());
                    }
                }
            }
        }
    }

    #[test]
    fn every_statement_with_the_optimizer() {
        // Nothing is left of `int s = 0`, a constant.
        for opt in [ryvex_c::Level::O1, ryvex_c::Level::O2] {
            assert_eq!(lines(SRC, opt), [2, 5, 6, 7, 8, 9], "{opt:?}");
        }
        // A loop made of vectors is on its line, and what an inlined call
        // does on that of the function called.
        let src = "static int twice(int x)\n{\n    return x * 2;\n}\n\
                   void f(int *p, int n)\n{\n    for (int i = 0; i < n; i++)\n        p[i] += 5;\n    \
                   p[0] = twice(p[1]);\n}\n";
        assert_eq!(lines(src, ryvex_c::Level::O1), [1, 3, 5, 7, 8, 9, 10]);
        // Without a function left for the inlined call, nor a prologue.
        assert_eq!(lines(src, ryvex_c::Level::O2), [3, 7, 8, 9, 10]);
    }

    /// The calls inlined make a tree with the blocks: each in the deepest
    /// block with the most of its code, cut to it, the calls of a block
    /// without the code of those before them.
    #[test]
    fn inlined_calls_in_blocks() {
        assert_eq!(
            without_ranges(&[(0, 10), (20, 30)], &[(2, 4), (8, 22), (25, 26)]),
            [(0, 2), (4, 8), (22, 25), (26, 30)]
        );
        let call = |ranges: Vec<(u64, u64)>| dw::Inlined { ranges, ..Default::default() };
        let block = |ranges: Vec<(u64, u64)>, scopes| dw::Scope { ranges, scopes, ..Default::default() };
        let mut scopes = vec![block(vec![(0, 40)], vec![block(vec![(10, 20)], vec![])]), block(vec![(50, 60)], vec![])];
        let calls = vec![call(vec![(12, 25)]), call(vec![(14, 18)]), call(vec![(45, 48)]), call(vec![(30, 52)])];
        let out = nested(&mut scopes, calls);
        let ranges = |calls: &[dw::Inlined]| calls.iter().map(|c| c.ranges.clone()).collect::<Vec<_>>();
        assert_eq!(ranges(&out), [vec![(45, 48)]]);
        assert_eq!(ranges(&scopes[0].scopes[0].inlined), [vec![(12, 20)]]);
        assert_eq!(ranges(&scopes[0].inlined), [vec![(30, 40)]]);
        assert!(scopes[1].inlined.is_empty());
        // Inside the first, the second, cut out of it.
        let mut scopes = vec![block(vec![(10, 20)], vec![])];
        let out = nested(&mut scopes, vec![call(vec![(12, 18)]), call(vec![(14, 19)])]);
        assert!(out.is_empty());
        assert_eq!(ranges(&scopes[0].inlined), [vec![(12, 18)], vec![(18, 19)]]);
    }
}
