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
//! Where a backend also tells where the values of the IR are (x86-64 does),
//! each value becomes a variable of its function, named as in the text.
//!
//! The sections follow the class and the byte order of the executable:
//! x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 (both byte orders),
//! MIPS64 (both), s390x, SPARC64 and i686 get the same information.

use crate::dwarf::{self, BaseType, Row, Subprogram, Unit, Variable};
use crate::elf;
use crate::lines::{FunctionLines, LineMap, Place};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin};
use ryvex_ir::{Block, Function, Inst as I, Linkage, Module, Term, Type};

/// What turns the origins of the code of a function into places of its text.
struct Places<'f> {
    f: &'f Function,
    /// The block of each instruction.
    block_of: Vec<Option<Block>>,
    /// The function as prepared for the backends, for the blocks the
    /// preparation adds; made when one is met (most functions have none).
    prepared: Option<Prepared>,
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
                let p = self.prepared.get_or_insert_with(|| Prepared::new(f));
                match p.func.blocks.get(b.index()).map(|d| &d.term) {
                    Some(Term::Jump(target)) => Some(Place::Label(*target)),
                    _ => None,
                }
            }
            Origin::Block(_) => None,
            Origin::Term(b) => Some(Place::Term(b)),
            // The arguments are read at the start of the entry block, and
            // phis are copied in the predecessors: neither has code of its own.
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
    let mut p = Places { f, block_of, prepared: None };
    let mut out = vec![(0, Place::Header)];
    out.extend(map.places.iter().filter_map(|&(at, o)| p.place(o).map(|place| (at, place))));
    out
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
    };
    BaseType { name: ty.to_string(), size, encoding }
}

/// The variables of a function at `base`: its values the backend told the
/// places of, named as in the text (`v5`), in the order of their numbers.
pub fn variables(f: &Function, fl: &FunctionLines, map: &FunctionMap, base: u64, address_size: u8) -> Vec<Variable> {
    let mut out: Vec<Variable> = vec![];
    let mut ranges = map.values.clone();
    ranges.sort_by_key(|r| (r.value, r.from));
    for r in ranges {
        let Some(line) = fl.value_line(r.value) else { continue };
        let expr = match r.loc {
            Loc::Reg(n) => dwarf::in_register(n),
            Loc::Mem(n, offset) => dwarf::in_memory(n, offset),
        };
        let name = r.value.to_string();
        if out.last().is_none_or(|v| v.name != name) {
            let ty = base_type(f.value_type(r.value), address_size);
            out.push(Variable { name, line, ty, locations: vec![] });
        }
        out.last_mut().expect("pushed").locations.push((base + r.from as u64, base + r.to as u64, expr));
    }
    out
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
    let address_size = elf::ident(exe)?.format().address_size;
    let lines = LineMap::scan(source)?;
    let mut functions = vec![];
    for f in &module.functions {
        let Some(sym) = symbols.iter().find(|s| s.is_func && s.name == f.name) else { continue };
        let Some(fl) = lines.function(&f.name) else { continue };
        let mut rows = vec![Row { address: sym.value, line: fl.line }];
        let mut vars = vec![];
        // A function whose text differs from the module gets only its first line.
        if lines.check_function(fl, f).is_ok() {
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
            vars = variables(f, fl, map, sym.value, address_size);
        }
        functions.push(Subprogram {
            name: f.name.clone(),
            external: f.linkage == Linkage::Export,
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

/// Compiles a module into an executable with `compile` (the static ELF
/// executable of any backend of RYVEX), and adds the DWARF line information
/// of `source`, the text of the module, in the class and byte order of the
/// executable. `file` is the name of the text as the debugger will look for
/// it, `dir` the directory it is relative to.
///
/// The lines follow the module as given: compile it without optimizing, or
/// the code no longer matches the text. Compile it outside of a cache of
/// machine code ([`ryvex_ir::reuse`]): a function taken from one comes
/// without its map, and is refused.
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
    elf::add_sections(&exe, &unit.write_as(format).named())
}

/// [`executable_with`] the x86-64 backend: a static x86-64 executable, as
/// `ryvex_x64::compile_executable` makes it.
pub fn executable(module: &Module, source: &str, file: &str, dir: &str) -> Result<Vec<u8>, String> {
    executable_with(module, source, file, dir, &mut |m| ryvex_x64::compile_executable(m).map_err(|e| e.0))
}
