//! Native executables with DWARF line information, for every ELF target.
//!
//! The backends tell where the code of each instruction of the IR starts
//! ([`ryvex_codegen::srcmap`]): the executable is compiled while their maps
//! are collected, and each map is placed at the address of its function in
//! the symbol table of the executable. A map whose size is not that of the
//! symbol is refused rather than written wrong. Between two marks, the code
//! belongs to the line of the first; of marks at one address, the last
//! (the instruction whose code is there) wins.
//!
//! Where a backend also tells where the values of the IR are (every backend
//! does), each value becomes a variable of its function, named as in the
//! text. And where it tells how each function makes its frame (every
//! backend does), the executable gets the call frame information a
//! debugger unwinds the stack with (`.debug_frame`, [`frames`]).
//!
//! A function the optimizer changed no longer matches its text: it gets
//! approximate lines ([`approximate_rows`]) and no variables.
//!
//! The sections follow the class and the byte order of the executable:
//! x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 (both byte orders),
//! MIPS64 (both), s390x, SPARC64, i686, RISC-V 32 and ARMv7 get the same
//! information.

use crate::dwarf::{self, BaseType, FrameCommon, FrameEntry, Row, Subprogram, Unit, Variable};
use crate::elf;
use crate::lines::{FunctionLines, LineMap, Place};
use ryvex_codegen::Arch;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin, Word};
use ryvex_codegen::unwind::{self, Cfi};
use ryvex_ir::{Block, ByteOrder, Function, Inst as I, Module, Term, Type, Value};

/// What turns the origins of the code of a function into places of its text.
struct Places<'f> {
    f: &'f Function,
    /// The block of each instruction.
    block_of: Vec<Option<Block>>,
    /// The function as prepared for the backends, for the blocks the
    /// preparation adds; made when one is met (most functions have none).
    prepared: Option<Prepared>,
    /// The architecture of the code, where its backend told it.
    arch: Option<Arch>,
}

impl Places<'_> {
    fn place(&mut self, origin: Origin) -> Option<Place> {
        let f = self.f;
        match origin {
            Origin::Block(b) if b.index() < f.blocks.len() => {
                // The first instruction with code of its own: phis are
                // copies made at the end of the predecessors, and the code
                // that reads the arguments is the start of the body.
                match f.block(b).insts.iter().find(|&&v| !matches!(f.inst(v), I::Phi(_) | I::Param(_))) {
                    Some(&v) => Some(Place::Inst(b, v)),
                    None => Some(Place::Term(b)),
                }
            }
            // A block of copies on an edge, added by the preparation: the
            // label it jumps to.
            Origin::Block(b) | Origin::Term(b) if b.index() >= f.blocks.len() => {
                let p = self.prepared.get_or_insert_with(|| match self.arch {
                    Some(arch) => Prepared::for_arch(f, arch),
                    None => Prepared::new(f),
                });
                match p.func.blocks.get(b.index()).map(|d| &d.term) {
                    Some(Term::Jump(target)) => Some(Place::Label(*target)),
                    _ => None,
                }
            }
            Origin::Block(_) => None,
            Origin::Term(b) => Some(Place::Term(b)),
            // The arguments are read at the start of the entry block, and
            // phis are copied in the predecessors: neither has code of its own.
            // An instruction the backend added (the lanes of an operation on
            // vectors it made one by one) has no line of its own.
            Origin::Inst(v) if v.index() >= f.insts.len() => None,
            Origin::Inst(v) if matches!(f.inst(v), I::Phi(_) | I::Param(_)) => None,
            Origin::Inst(v) => Some(Place::Inst(self.block_of.get(v.index()).copied().flatten()?, v)),
        }
    }
}

/// The line of a place of a function.
fn place_line(fl: &FunctionLines, p: Place) -> Option<u32> {
    match p {
        Place::Header => Some(fl.line),
        Place::Label(b) => fl.label_line(b),
        Place::Inst(_, v) => fl.value_line(v),
        Place::Term(b) => fl.term_line(b),
        Place::End => Some(fl.end),
    }
}

/// The places of the code of `f`, by offset, from the map its backend gave:
/// the `fn` line at offset 0 (the prologue), then the marks.
pub fn places(f: &Function, map: &FunctionMap) -> Vec<(u32, Place)> {
    let mut block_of = vec![None; f.insts.len()];
    for (b, data) in f.blocks.iter().enumerate() {
        for &v in &data.insts {
            block_of[v.index()] = Some(Block(b as u32));
        }
    }
    let mut p = Places { f, block_of, prepared: None, arch: map.frame.as_ref().map(|r| r.arch) };
    let mut out = vec![(0, Place::Header)];
    out.extend(map.places.iter().filter_map(|&(at, o)| p.place(o).map(|place| (at, place))));
    out
}

/// What a call calls, to find it again in the text: a symbol, or a pointer.
fn callee(f: &Function, v: ryvex_ir::Value) -> Option<Option<&str>> {
    match f.inst(v) {
        I::Call(s, ..) => Some(Some(s.as_str())),
        I::CallInd(..) => Some(None),
        _ => None,
    }
}

/// The rows of a function whose code is no longer that of its text (the
/// optimizer changed it), from `map`: its `fn` line from its start, then
/// each call on the line of a call of `text` (the function as written) to
/// the same callee, the n-th on the n-th (the last of the text when the
/// optimizer added some), until the next one. Approximate, but every row is
/// on a line of the function, and a backtrace shows a line of the caller
/// that calls the callee.
pub fn approximate_rows(f: &Function, text: &Function, fl: &FunctionLines, map: &FunctionMap, base: u64) -> Vec<Row> {
    let mut rows = vec![Row { address: base, line: fl.line }];
    let calls_in_text: Vec<(Option<&str>, u32)> = text
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|&v| Some((callee(text, v)?, fl.value_line(v)?)))
        .collect();
    let mut seen: Vec<(Option<&str>, usize)> = vec![];
    for &(at, origin) in &map.places {
        let Origin::Inst(v) = origin else { continue };
        let Some(c) = (v.index() < f.insts.len()).then(|| callee(f, v)).flatten() else { continue };
        let n = match seen.iter_mut().find(|s| s.0 == c) {
            Some(s) => {
                s.1 += 1;
                s.1
            }
            None => {
                seen.push((c, 0));
                0
            }
        };
        let same: Vec<u32> = calls_in_text.iter().filter(|t| t.0 == c).map(|t| t.1).collect();
        if let Some(&line) = same.get(n).or(same.last()) {
            rows.push(Row { address: base + at as u64, line });
        }
    }
    rows
}

/// The type of a value of the IR, for a target of addresses of
/// `address_size` bytes.
fn base_type(ty: Type, address_size: u8) -> BaseType {
    let (size, encoding) = match ty {
        Type::I8 => (1, dwarf::DW_ATE_SIGNED),
        Type::I16 => (2, dwarf::DW_ATE_SIGNED),
        Type::I32 => (4, dwarf::DW_ATE_SIGNED),
        Type::I64 => (8, dwarf::DW_ATE_SIGNED),
        Type::F32 => (4, dwarf::DW_ATE_FLOAT),
        Type::F64 => (8, dwarf::DW_ATE_FLOAT),
        Type::Ptr => (address_size, dwarf::DW_ATE_UNSIGNED),
        // The bytes of a vector, as a debugger shows an integer of 16.
        Type::Vector(_) => (16, dwarf::DW_ATE_UNSIGNED),
        Type::Wide(_) => (32, dwarf::DW_ATE_UNSIGNED),
    };
    BaseType { name: ty.to_string(), size, encoding }
}

/// The bytes of a constant, in the order of the memory of the target.
fn constant(f: &Function, v: Value, format: dwarf::Format) -> Option<Vec<u8>> {
    let ty = f.ty(v)?;
    let (bits, size) = match *f.inst(v) {
        I::Iconst(k) if ty.is_int() => (k, ty.bytes() as usize),
        I::Fconst(k) if ty == Type::F32 => ((k as f32).to_bits() as u64, 4),
        I::Fconst(k) if ty == Type::F64 => (k.to_bits(), 8),
        _ => return None,
    };
    Some(match format.big_endian {
        true => bits.to_be_bytes()[8 - size..].to_vec(),
        false => bits.to_le_bytes()[..size].to_vec(),
    })
}

/// The variables of a function at `base`: its values the backend told the
/// places of, named as in the text (`v5`), in the order of their numbers;
/// and its constants by their value, whatever place they have for a while:
/// one may be part of the instructions that read it, or read from memory by
/// these, and be nowhere else.
pub fn variables(
    f: &Function,
    fl: &FunctionLines,
    map: &FunctionMap,
    base: u64,
    format: dwarf::Format,
) -> Vec<Variable> {
    let address_size = format.address_size;
    let mut out: Vec<(Value, Variable)> = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Some(line) = fl.value_line(v)
            && let Some(bytes) = constant(f, v, format)
        {
            let ty = base_type(f.value_type(v), address_size);
            let locations = vec![(base, base + map.size as u64, dwarf::constant(&bytes))];
            out.push((v, Variable { name: v.to_string(), line, ty, locations }));
        }
    }
    let mut ranges = map.values.clone();
    ranges.retain(|r| constant(f, r.value, format).is_none());
    ranges.sort_by_key(|r| (r.value, r.from));
    for r in ranges {
        let Some(line) = fl.value_line(r.value) else { continue };
        let ty = base_type(f.value_type(r.value), address_size);
        let word = |w: Word| match w {
            Word::Reg(n) => dwarf::in_register(n),
            Word::Mem(n, offset) => dwarf::in_memory(n, offset),
        };
        let expr = match r.loc {
            Loc::Reg(n) => dwarf::in_register(n),
            Loc::Mem(n, offset) => dwarf::in_memory(n, offset),
            // The pieces in the order of the bytes in memory, as the
            // backend gives them.
            Loc::Pair(first, second) => {
                let half = ty.size as u64 / 2;
                dwarf::in_pieces(&[(word(first), half), (word(second), half)])
            }
        };
        if out.last().is_none_or(|v| v.0 != r.value) {
            out.push((r.value, Variable { name: r.value.to_string(), line, ty, locations: vec![] }));
        }
        out.last_mut().expect("pushed").1.locations.push((base + r.from as u64, base + r.to as u64, expr));
    }
    out.sort_by_key(|v| v.0);
    out.into_iter().map(|v| v.1).collect()
}

/// The debugging information of an executable built from `module`: the
/// addresses come from its symbol table, the places of the code from `maps`
/// (as [`srcmap::collect`] gives them while it is compiled), the lines from
/// `source`.
pub fn unit(
    module: &Module,
    source: &str,
    exe: &[u8],
    maps: &[FunctionMap],
    file: &str,
    dir: &str,
) -> Result<Unit, String> {
    let symbols = elf::symbols(exe)?;
    let format = elf::ident(exe)?.format();
    let lines = LineMap::scan(source)?;
    // The module as written, for the functions the optimizer changed.
    let text = ryvex_ir::parse::module(source).ok();
    let mut functions = vec![];
    for f in &module.functions {
        let Some(sym) = symbols.iter().find(|s| s.is_func && s.name == f.name) else { continue };
        let Some(fl) = lines.function(&f.name) else { continue };
        let mut rows = vec![Row { address: sym.value, line: fl.line }];
        let mut vars = vec![];
        // A function whose text differs from the module (optimized) gets
        // approximate lines, or only its first one.
        if lines.check_function(fl, f).is_err() {
            let map = maps.iter().rev().find(|m| m.name == f.name && m.size as u64 == sym.size);
            if let (Some(map), Some(t)) = (map, text.as_ref().and_then(|t| t.function(&f.name))) {
                rows = approximate_rows(f, t, fl, map, sym.value);
            }
        } else {
            // The last compiled, if the function was compiled more than once.
            let named: Vec<&FunctionMap> = maps.iter().filter(|m| m.name == f.name).collect();
            let Some(map) = named.iter().rev().find(|m| m.size as u64 == sym.size) else {
                return Err(match named.last() {
                    Some(m) => format!("@{}: {} bytes in the executable, {} in the map", f.name, sym.size, m.size),
                    None => format!("@{}: the backend gave no map of its code", f.name),
                });
            };
            rows = places(f, map)
                .into_iter()
                .filter_map(|(at, p)| place_line(fl, p).map(|line| Row { address: sym.value + at as u64, line }))
                .collect();
            vars = variables(f, fl, map, sym.value, format);
        }
        functions.push(Subprogram {
            name: f.name.clone(),
            external: !f.linkage.is_local(),
            line: fl.line,
            low_pc: sym.value,
            high_pc: sym.value + sym.size,
            rows,
            variables: vars,
        });
    }
    functions.sort_by_key(|f| f.low_pc);
    Ok(Unit { file: file.into(), dir: dir.into(), producer: format!("RYVEX {}", env!("CARGO_PKG_VERSION")), functions })
}

/// The call frame information of an executable (`.debug_frame`): an entry
/// for each function of its symbol table whose backend told how it makes
/// its frame ([`srcmap::FrameRules`]) in a map of its size, with the rules
/// of the backend. Empty when no backend told.
pub fn frames(exe: &[u8], maps: &[FunctionMap]) -> Result<Vec<u8>, String> {
    let format = elf::ident(exe)?.format();
    let order = if format.big_endian { ByteOrder::Big } else { ByteOrder::Little };
    let mut common: Option<(Arch, FrameCommon)> = None;
    let mut entries = vec![];
    for sym in elf::symbols(exe)?.iter().filter(|s| s.is_func && s.size > 0) {
        let found = maps.iter().rev().find(|m| m.name == sym.name && m.size as u64 == sym.size);
        let Some(frame) = found.and_then(|m| m.frame.as_ref()) else { continue };
        let (arch, c) = match &common {
            Some(c) => (c.0, &c.1),
            None => {
                let e = unwind::entry(frame.arch).ok_or_else(|| format!("no frames on {}", frame.arch.name()))?;
                let rules: Vec<(u32, Cfi)> = e.rules.iter().map(|&r| (0, r)).collect();
                let initial = unwind::instructions(order, &rules, e.factor, "").map_err(|e| e.0)?;
                let c = FrameCommon { factor: e.factor, return_register: e.return_register, initial };
                let c = common.insert((frame.arch, c));
                (c.0, &c.1)
            }
        };
        if arch != frame.arch {
            return Err(format!("@{}: frames of {} among those of {}", sym.name, frame.arch.name(), arch.name()));
        }
        let instructions = unwind::instructions(order, &frame.rules, c.factor, &sym.name).map_err(|e| e.0)?;
        entries.push(FrameEntry { low_pc: sym.value, high_pc: sym.value + sym.size, instructions });
    }
    entries.sort_by_key(|e| e.low_pc);
    Ok(common.map(|c| dwarf::debug_frame(format, &c.1, &entries)).unwrap_or_default())
}

/// Compiles a module into an executable with `compile` (the static ELF
/// executable of any backend of RYVEX), and adds the DWARF line information
/// of `source`, the text of the module, in the class and byte order of the
/// executable. `file` is the name of the text as the debugger will look for
/// it, `dir` the directory it is relative to.
///
/// The lines follow the module as given: compile it without optimizing for
/// the lines of every instruction and the values; the functions an
/// optimizer changed get approximate lines ([`approximate_rows`]). Compile
/// it outside of a cache of machine code ([`ryvex_ir::reuse`]): a function
/// taken from one comes without its map, and is refused.
pub fn executable_with(
    module: &Module,
    source: &str,
    file: &str,
    dir: &str,
    compile: &mut dyn FnMut(&Module) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let (exe, maps) = srcmap::collect(|| compile(module));
    let exe = exe?;
    let unit = unit(module, source, &exe, &maps, file, dir)?;
    let format = elf::ident(&exe)?.format();
    let sections = unit.write_as(format);
    let mut named = sections.named();
    let frames = frames(&exe, &maps)?;
    if !frames.is_empty() {
        named.push((".debug_frame", &frames));
    }
    elf::add_sections(&exe, &named)
}

/// [`executable_with`] the x86-64 backend: a static x86-64 executable, as
/// `ryvex_x64::compile_executable` makes it.
pub fn executable(module: &Module, source: &str, file: &str, dir: &str) -> Result<Vec<u8>, String> {
    executable_with(module, source, file, dir, &mut |m| ryvex_x64::compile_executable(m).map_err(|e| e.0))
}
