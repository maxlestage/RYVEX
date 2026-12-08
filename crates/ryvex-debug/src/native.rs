//! Native x86-64 executables with DWARF line information.
//!
//! The backend does not tell where the code of each instruction of the IR
//! starts. [`code_map`] compiles a function again with the public pieces of
//! `ryvex-x64` and `ryvex-codegen`, as `ryvex_x64::compile_function` does, and
//! notes on the way where each block starts, where each call and system call
//! is, and where each terminator starts. The code it gives is checked against
//! the one of the backend: if they ever differ, the map is refused rather
//! than wrong. Inside a block, the code between two of those points belongs to
//! the line of the first.

use crate::dwarf::{Row, Subprogram, Unit};
use crate::elf;
use crate::lines::{LineMap, Place};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_ir::{Function, Inst as I, Linkage, Module, Term};
use ryvex_x64::inst::*;

/// Where the code of a function comes from: (offset, place in the IR), by offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeMap {
    pub code: Vec<u8>,
    pub places: Vec<(u32, Place)>,
}

/// The registers of `ryvex_x64`, which keeps its own description private.
struct Regs;

const INT_REGS: [u8; 12] = [RAX, RCX, RDX, RSI, RDI, R8, R9, RBX, R12, R13, R14, R15];
const FLOAT_REGS: [u8; 14] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29];

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int => &INT_REGS,
            Class::Float => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [R10, R11],
            Class::Float => [30, 31],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::StoreFrame { float: class == Class::Float, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        Inst::LoadFrame { float: class == Class::Float, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles a function as the x86-64 backend does, and notes where its code
/// comes from. `defined` tells which symbols the module of the function
/// defines, as for `ryvex_x64::compile_function_in`.
pub fn code_map(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<CodeMap, String> {
    let prepared = Prepared::new(f);
    let mut lowered = ryvex_x64::lower::lower(&prepared, defined);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0).collect();
    let mut off = -8 * saved.len() as i32;
    let mut slot_offsets = vec![];
    for &(size, align) in &lowered.slots {
        off -= size as i32;
        off &= !(align.clamp(1, 16) as i32 - 1);
        slot_offsets.push(off);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    let size = ((-off) as u32 + lowered.outgoing).next_multiple_of(16);
    let frame = Frame { slot_offsets, spill_base, saved, size };

    let mut places = vec![(0u32, Place::Header)];
    let mut asm = Asm::new(lowered.code.blocks.len());
    asm.code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    if frame.size > 0 {
        let sub = Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: regalloc::Reg::phys(RSP), imm: frame.size as i32 };
        asm.emit(&sub, &frame, None);
    }
    for (i, &r) in frame.saved.iter().enumerate() {
        let store = Inst::Store {
            s: Size::Q,
            src: regalloc::Reg::phys(r),
            base: regalloc::Reg::phys(RBP),
            off: -8 * (i as i32 + 1),
        };
        asm.emit(&store, &frame, None);
    }
    let func = &prepared.func;
    for (bi, block) in lowered.code.blocks.iter().enumerate() {
        asm.block_at[bi] = asm.code.len();
        let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
        let b = prepared.order[bi];
        let at = asm.code.len() as u32;
        if b.index() < f.blocks.len() {
            // The first instruction that is not a phi: phis are copies made
            // at the end of the predecessors.
            let data = f.block(b);
            match data.insts.iter().find(|&&v| !matches!(f.inst(v), I::Phi(_))) {
                Some(&v) => places.push((at, Place::Inst(b, v))),
                None => places.push((at, Place::Term(b))),
            }
        } else if let Term::Jump(target) = func.block(b).term {
            // A block of copies on an edge, added by the preparation.
            places.push((at, Place::Label(target)));
        }
        let calls: Vec<_> = if b.index() < f.blocks.len() {
            f.block(b)
                .insts
                .iter()
                .copied()
                .filter(|&v| matches!(f.inst(v), I::Call(..) | I::CallInd(..) | I::Sys(..)))
                .collect()
        } else {
            vec![]
        };
        let trap = b.index() < f.blocks.len() && f.block(b).term == Term::Trap;
        let mut call_places = vec![];
        let mut term_at = None;
        for inst in &block.insts {
            let at = asm.code.len() as u32;
            match inst {
                Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::Syscall { .. } => call_places.push(at),
                Inst::Jmp { .. } | Inst::Jcc { .. } | Inst::Ret { .. } if term_at.is_none() => term_at = Some(at),
                Inst::Ud2 if trap && term_at.is_none() => term_at = Some(at),
                _ => {}
            }
            asm.emit(inst, &frame, next);
        }
        if b.index() < f.blocks.len() {
            if call_places.len() == calls.len() {
                places.extend(call_places.into_iter().zip(calls).map(|(at, v)| (at, Place::Inst(b, v))));
            }
            if let Some(at) = term_at {
                places.push((at, Place::Term(b)));
            }
        }
    }
    asm.finish();
    let compiled = ryvex_x64::compile_function_in(f, defined).map_err(|e| e.0)?;
    if compiled.code != asm.code {
        return Err(format!("@{}: the code map does not follow the x86-64 backend any more", f.name));
    }
    places.sort_by_key(|p| p.0);
    Ok(CodeMap { code: asm.code, places })
}

/// The line of a place of a function.
fn place_line(fl: &crate::lines::FunctionLines, p: Place) -> Option<u32> {
    match p {
        Place::Header => Some(fl.line),
        Place::Label(b) => fl.label_line(b),
        Place::Inst(_, v) => fl.value_line(v),
        Place::Term(b) => fl.term_line(b),
        Place::End => Some(fl.end),
    }
}

/// The debugging information of an executable built from `module`: the
/// addresses come from its symbol table, the lines from `source`.
pub fn unit(module: &Module, source: &str, exe: &[u8], file: &str, dir: &str) -> Result<Unit, String> {
    let symbols = elf::symbols(exe)?;
    let map = LineMap::scan(source)?;
    // The executable holds the runtime functions the module calls.
    let mut linked = module.clone();
    ryvex_codegen::runtime::link_into(&mut linked).map_err(|e| e.0)?;
    let defined = ryvex_x64::defined_symbols(&linked);
    let mut functions = vec![];
    for f in &module.functions {
        let Some(sym) = symbols.iter().find(|s| s.is_func && s.name == f.name) else { continue };
        let Some(fl) = map.function(&f.name) else { continue };
        let mut rows = vec![Row { address: sym.value, line: fl.line }];
        // A function whose text differs from the module gets only its first line.
        if map.check_function(fl, f).is_ok() {
            let cm = code_map(f, &|name| defined.contains(name))?;
            if cm.code.len() as u64 != sym.size {
                return Err(format!("@{}: {} bytes in the executable, {} in the map", f.name, sym.size, cm.code.len()));
            }
            rows = cm
                .places
                .iter()
                .filter_map(|&(at, p)| place_line(fl, p).map(|line| Row { address: sym.value + at as u64, line }))
                .collect();
        }
        functions.push(Subprogram {
            name: f.name.clone(),
            external: f.linkage == Linkage::Export,
            line: fl.line,
            low_pc: sym.value,
            high_pc: sym.value + sym.size,
            rows,
        });
    }
    functions.sort_by_key(|f| f.low_pc);
    Ok(Unit { file: file.into(), dir: dir.into(), producer: format!("RYVEX {}", env!("CARGO_PKG_VERSION")), functions })
}

/// Compiles a module into a static x86-64 executable, as
/// `ryvex_x64::compile_executable` does, with the DWARF line information of
/// `source`, the text of the module. `file` is the name of the text as the
/// debugger will look for it, `dir` the directory it is relative to.
///
/// The lines follow the module as given: compile it without optimizing, or
/// the code no longer matches the text.
pub fn executable(module: &Module, source: &str, file: &str, dir: &str) -> Result<Vec<u8>, String> {
    let exe = ryvex_x64::compile_executable(module).map_err(|e| e.0)?;
    let unit = unit(module, source, &exe, file, dir)?;
    elf::add_sections(&exe, &unit.write().named())
}
