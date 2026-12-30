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
use ryvex_codegen::Target;
use ryvex_codegen::srcmap::{FunctionMap, Loc, Origin, Word};
use ryvex_debug::marks::*;
use ryvex_debug::object::{self as dw, TypeId};
use ryvex_ir::{DebugValue, Function, Inst};
use std::cell::RefCell;
use std::collections::HashMap;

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

/// The object of a unit compiled for `target`, with its debugging
/// information. `optimized`: the module went through the optimizer.
pub fn object(c: &ryvex_c::Compiled, info: &UnitDebug, target: Target, optimized: bool) -> Result<Vec<u8>, String> {
    object_with(&c.module, target, &|m| crate::targets::compile_functions(m, target), |obj, maps| {
        unit(info, &c.module, obj, maps, target, optimized).write(format(target))
    })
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
            rows(f, fd, map).into_iter().map(|(at, line)| (at, 0, fd.file, line, 0)).collect()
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
        let Settled { rows, columns, files } = settled_rows(rows, fd.file);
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
            columns,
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
                rows.push((from, ROW_START + depth, callee.file, callee.line, 0));
                if to < self.map.size as u64 && call.line > 0 {
                    rows.push((to, ROW_END - depth, around.file, call.line, 0));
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

/// A variable of a function: the scope it is declared in, its entry, and
/// the code where it is in scope (with the optimizer).
type ScopedVar = (u32, dw::Variable, Vec<(u64, u64)>);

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
        rows.push((body, i32::MIN, fd.file, fd.line, 0));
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
    let mut out = vec![(0, i32::MIN, fd.file, fd.line, 0)];
    let mut seen: HashMap<Option<&str>, usize> = HashMap::new();
    for (_, at, v) in calls {
        let Some(c) = callee(v) else { continue };
        let n = seen.entry(c).or_insert(0);
        let site = sites.get(&v).and_then(|&(scope, line)| Some((file_of(scope)?, line)));
        if let Some((file, line)) = site {
            out.push((at as u64, ROW_CALL, file, line, 0));
        } else {
            let same: Vec<u32> = fd.calls.iter().filter(|(name, _)| name.as_deref() == c).map(|(_, l)| *l).collect();
            if let Some(&line) = same.get(*n).or(same.last()) {
                out.push((at as u64, ROW_CALL, fd.file, line, 0));
            }
        }
        *n += 1;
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
    use ryvex_codegen::{Arch, Os};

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
