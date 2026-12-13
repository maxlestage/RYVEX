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
//! source to the same function (the n-th on the n-th). Its parameters that
//! keep the value they were received with (never assigned, their address
//! not taken) are found where the backend put the values of the parameters
//! of the IR, which the optimizer keeps: in a register or a spill slot over
//! ranges of the code (`.debug_loclists`), and optimized out elsewhere, as
//! a debugger says; its other variables are optimized out.
//!
//! Every ELF target of Linux: x86-64, AArch64, RISC-V 64, LoongArch64,
//! PowerPC64 (ELFv2, both byte orders), MIPS64 (both), s390x, SPARC64,
//! i686, RISC-V 32 and ARMv7. The sections follow the class and the byte
//! order of the target. The call frame information a debugger unwinds with
//! is the `.eh_frame` of the object, or, where the object has none (RISC-V
//! 32, and ARMv7 whose unwinding tables are those of ARM), a `.debug_frame`
//! made of the rules each backend tells ([`srcmap::FrameRules`]).

use ryvex_c::debug::{FunctionDebug, Place, UnitDebug};
use ryvex_c::types::{IntKind, Type as CType, Types};
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin, Word};
use ryvex_codegen::{Arch, Os, Target};
use ryvex_debug::object::{self as dw, TypeId};
use ryvex_ir::{Function, Inst};
use std::collections::HashMap;

/// Whether `ryvex cc -g` writes debugging information for a target: the
/// ELF targets of Linux, but big-endian PowerPC64 in ELFv1, whose symbols
/// of functions name their descriptors.
pub fn supported(target: Target) -> bool {
    target.os == Os::Linux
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

/// The shape of the numbers of the debugging information of a target.
fn format(target: Target) -> ryvex_debug::dwarf::Format {
    ryvex_debug::dwarf::Format {
        address_size: (target.arch.pointer_bits() / 8) as u8,
        big_endian: target.arch.byte_order() == ryvex_ir::ByteOrder::Big,
    }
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
    let format = format(target);
    let mut sections = unit.write(format);
    if matches!(target.arch, Arch::Riscv32 | Arch::Armv7) {
        sections.extend(frames(&obj, &maps, format)?);
    }
    obj.data.extend(dw::data(&sections));
    ryvex_codegen::write_object(&obj).map_err(|e| e.0)
}

/// `.debug_frame` of an object: an entry for each function whose backend
/// told how it makes its frame, in a map of its size.
fn frames(
    obj: &ryvex_codegen::Object,
    maps: &[FunctionMap],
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
        let found = maps.iter().rev().find(|m| m.name == f.name && m.size as u64 == size);
        let Some(frame) = found.and_then(|m| m.frame.as_ref()) else { continue };
        let instructions = unwind::instructions(order, &frame.rules, e.factor, &f.name).map_err(|e| e.0)?;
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
    let mut types = TypeTable { c: &info.types, target, out: vec![], records: HashMap::new(), others: vec![] };
    let dir = std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default();
    let mut functions = vec![];
    for compiled in &obj.functions {
        let Some(fd) = info.functions.iter().find(|f| f.name == compiled.name) else { continue };
        let size = compiled.code.len() as u64;
        let Some(map) = maps.iter().rev().find(|m| m.name == compiled.name && m.size as u64 == size) else { continue };
        let Some(f) = module.function(&compiled.name) else { continue };
        let mut rows = if optimized { approximate_rows(f, fd, map) } else { rows(f, fd, map) };
        let prologue_end = prologue_end(f, &mut rows, fd, map, optimized);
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
                // A parameter that keeps the value it was received with,
                // where the backend put that value, after the optimizer.
                Place::Slot(_) => match v.steady {
                    Some(k) => received(f, k, info.types.size(&v.ty), map, info.types.big_endian),
                    None => dw::Location::None,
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
            prologue_end,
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
/// their values are in the places the backend gave them), which gets a row
/// on the line of the function when it has none of its own.
fn prologue_end(
    f: &Function,
    rows: &mut Vec<(u64, u32)>,
    fd: &FunctionDebug,
    map: &FunctionMap,
    optimized: bool,
) -> Option<u64> {
    if !optimized {
        let f = dw::Function { rows: rows.clone(), size: map.size as u64, ..Default::default() };
        return dw::rows(&f).iter().map(|r| r.0).find(|&at| at > 0);
    }
    let received = |o: Origin| match o {
        Origin::Block(_) => true,
        Origin::Inst(v) => v.index() < f.insts.len() && matches!(f.inst(v), Inst::Param(_) | Inst::Phi(_)),
        Origin::Term(_) => false,
    };
    let body = map.places.iter().find(|p| !received(p.1)).or(map.places.first()).map(|p| p.0 as u64);
    let body = body.filter(|&at| at > 0 && at < map.size as u64)?;
    if !rows.iter().any(|r| r.0 == body) {
        rows.push((body, fd.line));
    }
    Some(body)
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
            // An array of variable length: its length is not described.
            CType::Vla(of, _) => dw::Type::Array { of: self.of(of), count: None },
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

    /// The object of a unit for an architecture, at a level of the optimizer.
    fn compiled(src: &str, arch: Arch, opt: ryvex_c::Level) -> Vec<u8> {
        let options = ryvex_c::Options::new(arch, opt);
        let p = ryvex_c::preprocess_unit_str("t.c", src, &options).unwrap();
        let (mut c, info) = ryvex_c::lower_debug(p).unwrap();
        ryvex_c::optimize_unit(&mut c, &options);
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

    #[test]
    fn the_calls_with_the_optimizer() {
        // The start of the function and its calls, on the lines of the
        // source that call the same function, in their order.
        assert_eq!(lines(SRC, ryvex_c::Level::O2), [2, 6, 8]);
    }
}
