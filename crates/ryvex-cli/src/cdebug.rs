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
//! code on its line and every variable its place in the frame. With it, a
//! function no longer has the instructions of its source: its code starts
//! on the line of its name and each call is on the line of a call of the
//! source to the same function (the n-th on the n-th), and its variables
//! are optimized out, as a debugger says.
//!
//! x86-64 Linux only: the other backends do not tell where the slots of the
//! frame are, and their objects are written without this information.

use ryvex_c::debug::{FunctionDebug, Place, UnitDebug};
use ryvex_c::types::{IntKind, Type as CType, Types};
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin};
use ryvex_codegen::{Arch, Os, Target};
use ryvex_debug::object::{self as dw, TypeId};
use ryvex_ir::{Function, Inst};
use std::collections::HashMap;

/// Whether `ryvex cc -g` writes debugging information for a target.
pub fn supported(target: Target) -> bool {
    target == Target::new(Arch::X86_64, Os::Linux)
}

/// The object of a unit compiled for `target`, with its debugging
/// information. `optimized`: the module went through the optimizer.
pub fn object(c: &ryvex_c::Compiled, info: &UnitDebug, target: Target, optimized: bool) -> Result<Vec<u8>, String> {
    let module = &c.module;
    // The map of the code is made while it is compiled; no code is reused
    // from a cache then.
    let (obj, maps) = srcmap::collect(|| crate::targets::compile_functions(module, target));
    let mut obj = obj.map_err(|e| e.0)?;
    let unit = unit(info, module, &obj, &maps, target, optimized);
    let format = ryvex_debug::dwarf::Format::LE64;
    obj.data.extend(dw::data(&unit.write(format)));
    ryvex_codegen::write_object(&obj).map_err(|e| e.0)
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
    let mut types = TypeTable { c: &info.types, target, out: vec![], records: HashMap::new(), others: vec![] };
    let dir = std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default();
    let mut functions = vec![];
    for compiled in &obj.functions {
        let Some(fd) = info.functions.iter().find(|f| f.name == compiled.name) else { continue };
        let size = compiled.code.len() as u64;
        let Some(map) = maps.iter().rev().find(|m| m.name == compiled.name && m.size as u64 == size) else { continue };
        let Some(f) = module.function(&compiled.name) else { continue };
        let rows = if optimized { approximate_rows(f, fd, map) } else { rows(f, fd, map) };
        let mut params = vec![];
        let mut locals = vec![];
        for v in &fd.vars {
            let location = match &v.place {
                // The slots are those of the function as lowered: not
                // after the optimizer.
                Place::Slot(s) if !optimized => match map.slots.iter().find(|(value, _)| value == s) {
                    Some((_, Loc::Mem(reg, offset))) => {
                        dw::Location::Expr(ryvex_debug::dwarf::in_memory(*reg, *offset))
                    }
                    _ => dw::Location::None,
                },
                Place::Symbol(s) if module.data.iter().any(|d| d.name == *s) => dw::Location::Symbol(s.clone()),
                _ => dw::Location::None,
            };
            let var = dw::Variable {
                name: v.name.clone(),
                ty: types.of(&v.ty),
                file: fd.file,
                line: v.line,
                location,
                external: false,
            };
            if v.param { params.push(var) } else { locals.push(var) }
        }
        let ret = (!fd.ret.is_void()).then(|| types.of(&fd.ret));
        functions.push(dw::Function {
            name: fd.name.clone(),
            symbol: compiled.name.clone(),
            external: fd.external,
            file: fd.file,
            line: fd.line,
            ret,
            size,
            rows,
            params,
            locals,
        });
    }
    let globals = info
        .globals
        .iter()
        .filter(|g| module.data.iter().any(|d| d.name == g.name))
        .map(|g| dw::Variable {
            name: g.name.clone(),
            ty: types.of(&g.ty),
            file: g.file,
            line: g.line,
            location: dw::Location::Symbol(g.name.clone()),
            external: g.external,
        })
        .collect();
    // The code of the unit: its functions one after the other, each aligned.
    let mut end = 0u64;
    for f in &obj.functions {
        end = end.next_multiple_of(f.align.max(1) as u64) + f.code.len() as u64;
    }
    let code = obj.functions.first().map(|f| (f.name.clone(), end));
    dw::Unit {
        files: info.files.iter().map(|(name, _)| name.clone()).collect(),
        dir,
        producer: format!("RYVEX ryvex cc {}", env!("CARGO_PKG_VERSION")),
        types: types.out,
        functions,
        globals,
        code,
    }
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

/// The rows of a function the optimizer changed: its line from its start,
/// then each call on the line of a call of the source to the same function
/// (the n-th on the n-th, the last when the optimizer added some), so that
/// a backtrace shows the line of the call.
fn approximate_rows(f: &Function, fd: &FunctionDebug, map: &FunctionMap) -> Vec<(u64, u32)> {
    let callee = |v: ryvex_ir::Value| match f.inst(v) {
        Inst::Call(name, ..) => Some(Some(name.as_str())),
        Inst::CallInd(..) => Some(None),
        _ => None,
    };
    let mut out = vec![(0, fd.line)];
    let mut seen: HashMap<Option<&str>, usize> = HashMap::new();
    for &(at, origin) in &map.places {
        let Origin::Inst(v) = origin else { continue };
        let Some(c) = (v.index() < f.insts.len()).then(|| callee(v)).flatten() else { continue };
        let n = seen.entry(c).or_insert(0);
        let same: Vec<u32> = fd.calls.iter().filter(|(name, _)| name.as_deref() == c).map(|(_, l)| *l).collect();
        if let Some(&line) = same.get(*n).or(same.last()) {
            out.push((at as u64, line));
        }
        *n += 1;
    }
    out
}

/// The DWARF types of the C types of a unit, each written once.
struct TypeTable<'a> {
    c: &'a Types,
    target: Target,
    out: Vec<dw::Type>,
    /// The structures and unions, by their index in the unit.
    records: HashMap<u32, TypeId>,
    /// The other types already written.
    others: Vec<(CType, TypeId)>,
}

impl TypeTable<'_> {
    fn add(&mut self, t: dw::Type) -> TypeId {
        self.out.push(t);
        self.out.len() - 1
    }

    fn of(&mut self, t: &CType) -> TypeId {
        let t = t.unqualified();
        if let CType::Record(id) = t {
            return self.record(*id);
        }
        if let Some((_, id)) = self.others.iter().find(|(c, _)| c == t) {
            return *id;
        }
        let pointer = self.c.pointer_size() as u8;
        let made = match t {
            CType::Ptr(to) => {
                let to = match to.unqualified() {
                    CType::Void => None,
                    to => Some(self.of(to)),
                };
                dw::Type::Pointer { size: pointer, to }
            }
            CType::Array(of, count) => dw::Type::Array { of: self.of(of), count: *count },
            CType::Func(f) => {
                let ret = (!f.ret.is_void()).then(|| self.of(&f.ret));
                dw::Type::Function { ret }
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
            CType::Int(IntKind::Bool, _) => ("_Bool".to_string(), dw::DW_ATE_BOOLEAN),
            CType::Int(IntKind::Char, signed) => {
                let plain = *signed == ryvex_c::parse::char_is_signed(self.target);
                let name = match (plain, signed) {
                    (true, _) => "char",
                    (false, true) => "signed char",
                    (false, false) => "unsigned char",
                };
                (name.to_string(), if *signed { dw::DW_ATE_SIGNED_CHAR } else { dw::DW_ATE_UNSIGNED_CHAR })
            }
            CType::Int(_, signed) => {
                let name = self.c.name(t);
                (name, if *signed { dw::DW_ATE_SIGNED } else { dw::DW_ATE_UNSIGNED })
            }
            _ => (self.c.name(t), dw::DW_ATE_FLOAT),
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
            let ty = self.of(&field.ty);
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

    /// The lines of the object of a unit, at a level of the optimizer.
    fn lines(src: &str, opt: ryvex_c::Level) -> Vec<u32> {
        let options = ryvex_c::Options::new(ryvex_c::Arch::X86_64, opt);
        let p = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap();
        let (mut c, info) = ryvex_c::lower_debug(p).unwrap();
        ryvex_c::optimize_unit(&mut c, &options);
        let target = Target::new(Arch::X86_64, Os::Linux);
        let object = object(&c, &info, target, opt != ryvex_c::Level::O0).unwrap();
        let line = ryvex_codegen::elf::section(&object, ".debug_line").unwrap().unwrap();
        let mut lines: Vec<u32> = ryvex_debug::dwarf::decode_lines(line).unwrap().iter().map(|r| r.1).collect();
        lines.sort();
        lines.dedup();
        lines
    }

    const SRC: &str = "int g(int);\nint f(int n)\n{\n    int s = 0;\n    while (n > 0)\n        s += g(n--);\n    \
                       if (s > 10)\n        s = g(s);\n    return s;\n}\n";

    #[test]
    fn every_statement_without_the_optimizer() {
        assert!(supported(Target::new(Arch::X86_64, Os::Linux)) && !supported(Target::new(Arch::Aarch64, Os::Linux)));
        assert_eq!(lines(SRC, ryvex_c::Level::O0), [2, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn the_calls_with_the_optimizer() {
        // The start of the function and its calls, on the lines of the
        // source that call the same function, in their order.
        assert_eq!(lines(SRC, ryvex_c::Level::O2), [2, 6, 8]);
    }
}
