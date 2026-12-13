//! The x86-64 backend of RYVEX: the System V calling convention, machine code
//! written byte by byte, ELF objects and executables without any other tool;
//! and what macOS changes to it (see [`darwin`]).

pub mod darwin;
pub mod helpers;
pub mod inst;
pub mod lower;
pub mod win64;

use inst::*;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder};
use ryvex_codegen::unwind::{Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Os, Result};
use ryvex_ir::{Function, Linkage, Module};
use std::collections::HashSet;

pub struct X64;

/// What the allocator may use: values that live across calls go to rbx and
/// r12 to r15; r10 and r11, xmm14 and xmm15 are kept for values in memory.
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

/// Compiles one function alone: every symbol but its own is taken to be
/// defined by another module (see [`compile_function_in`]).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_in(f, &|name| name == f.name)
}

/// Compiles one function of a module that defines the symbols for which
/// `defined` is true. Calls to the other symbols, which may take variable
/// arguments, set `al` as the System V convention wants.
pub fn compile_function_in(f: &Function, defined: &dyn Fn(&str) -> bool) -> Result<CompiledFunction> {
    compile_function_with(f, defined, &|_| {})
}

/// As [`compile_function_in`]; `rewrite` changes the instructions selected
/// before registers are allocated, for what another system wants.
fn compile_function_with(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    rewrite: &dyn Fn(&mut lower::Lowered),
) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, defined, rewrite)?.0)
}

/// As [`compile_function_with`]; also gives what the unwinder of Linux
/// needs to know of the function: the rules that find the frame of its
/// caller at each instruction of the prologue and of the epilogues, its
/// calls and its landing blocks.
///
/// The frame address (CFA) is rsp + 8 on entry, rsp + 16 after `push rbp`,
/// then rbp + 16 until `leave`: the body may move rsp as it likes. rbp is
/// saved at CFA - 16, the other registers below it, from the instruction
/// after the one that writes each.
fn compile_function_unwind(
    f: &Function,
    defined: &dyn Fn(&str) -> bool,
    rewrite: &dyn Fn(&mut lower::Lowered),
) -> Result<(CompiledFunction, Unwind)> {
    ryvex_codegen::results::refuse(f, "x86-64", |types, conv| {
        lower::result_regs_for(conv, lower::Conv::SysV, types).is_some()
    })?;
    let prepared = Prepared::new(f);
    let mut lowered = lower::lower(&prepared, defined);
    rewrite(&mut lowered);
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    three_operand_adds(&mut lowered.code.blocks);
    // The frame, below rbp: saved registers, slots, spills; the outgoing
    // arguments at the bottom.
    // A function of the Swift convention gives its error back in r12.
    let saved: Vec<u8> = CALLEE_SAVED
        .iter()
        .copied()
        .filter(|&r| alloc.written & (1 << r) != 0 && !(f.conv == ryvex_ir::Conv::Swift && r == R12))
        .collect();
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

    let mut asm = Asm::new(lowered.code.blocks.len());
    asm.unwind = Unwind::of(&prepared.func);
    // Prologue: push rbp; mov rbp, rsp; sub rsp, size; save registers.
    asm.code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    let rbp = dwarf(RBP);
    asm.unwind.cfi.extend([(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(rbp, 16)), (4, Cfi::DefCfaRegister(rbp))]);
    if frame.size > 0 {
        asm.emit(
            &Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: regalloc::Reg::phys(RSP), imm: frame.size as i32 },
            &frame,
            None,
        );
    }
    for (i, &r) in frame.saved.iter().enumerate() {
        asm.emit(
            &Inst::Store {
                s: Size::Q,
                src: regalloc::Reg::phys(r),
                base: regalloc::Reg::phys(RBP),
                off: -8 * (i as i32 + 1),
            },
            &frame,
            None,
        );
        asm.unwind.cfi.push((asm.code.len() as u32, Cfi::Saved(dwarf(r), 16 + 8 * (i as u32 + 1))));
    }
    let mut map = Recorder::new();
    for (bi, block) in lowered.code.blocks.iter().enumerate() {
        asm.block_at[bi] = asm.code.len();
        let next = (bi + 1 < lowered.code.blocks.len()).then_some(bi + 1);
        for (i, inst) in block.insts.iter().enumerate() {
            map.at(block, i, asm.code.len());
            asm.emit(inst, &frame, next);
        }
        map.at(block, block.insts.len(), asm.code.len());
    }
    asm.finish();
    // The values are in their registers, or in their spill slots below rbp.
    map.values(&lowered.values, &alloc, |_, at| match at {
        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
        regalloc::Location::Slot(k) => Some(Loc::Mem(dwarf(RBP) as u16, frame.offset(FrameRef::Spill(k)))),
    });
    map.frame(Arch::X86_64, &asm.unwind.cfi);
    // The slots, at their place below rbp.
    map.slots(
        lowered
            .slot_values
            .iter()
            .enumerate()
            .map(|(k, &v)| (v, Loc::Mem(dwarf(RBP) as u16, frame.offset(FrameRef::Slot(k as u32))))),
    );
    map.report(&f.name, asm.code.len());
    // The landing blocks, now that they have their place.
    let mut unwind = std::mem::take(&mut asm.unwind);
    unwind.finish(asm.code.len());
    for (bi, &b) in prepared.order.iter().enumerate() {
        let func = &prepared.func;
        let Some(ryvex_ir::Inst::LandingPad { cleanup, clauses }) = func.block(b).insts.first().map(|&v| func.inst(v))
        else {
            continue;
        };
        for c in unwind.calls.iter_mut().filter(|c| c.pad == Some(bi)) {
            c.pad = Some(unwind.pads.len());
        }
        unwind.pads.push(Pad { at: asm.block_at[bi] as u32, cleanup: *cleanup, clauses: clauses.clone() });
    }
    let compiled =
        CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: asm.code, relocs: asm.relocs, align: 16 };
    Ok((compiled, unwind))
}

/// The symbols a module defines, functions and data.
pub fn defined_symbols(module: &Module) -> HashSet<&str> {
    module.functions.iter().map(|f| f.name.as_str()).chain(module.data.iter().map(|d| d.name.as_str())).collect()
}

impl Backend for X64 {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    fn compile(&self, module: &Module) -> Result<Object> {
        let defined = defined_symbols(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "x86_64-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = module
            .functions
            .iter()
            .map(|f| reuse.unwinding(f, || compile_function_unwind(f, &|name| defined.contains(name), &|_| {})))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::X86_64, &functions, &unwind)?);
        Ok(Object { arch: Arch::X86_64, os: ryvex_codegen::Os::Linux, functions, data })
    }

    fn compile_for(&self, module: &Module, os: Os) -> Result<Object> {
        match os {
            Os::Linux => self.compile(module),
            Os::Windows => win64::compile(module),
            Os::Macos => darwin::compile(module),
        }
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut code = vec![
        0x31, 0xed, // xor ebp, ebp
        0x48, 0x8b, 0x3c, 0x24, // mov rdi, [rsp]
        0x48, 0x8d, 0x74, 0x24, 0x08, // lea rsi, [rsp + 8]
        0x48, 0x83, 0xe4, 0xf0, // and rsp, -16
        0xe8, 0, 0, 0, 0, // call main
    ];
    let call_at = code.len() as u32 - 4;
    if main_returns {
        code.extend_from_slice(&[0x89, 0xc7]); // mov edi, eax
    } else {
        code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    }
    code.extend_from_slice(&[0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05]); // mov eax, 231; syscall (exit_group)
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code,
        relocs: vec![ryvex_codegen::CodeReloc {
            offset: call_at,
            kind: ryvex_codegen::RelocKind::Call32,
            symbol: "main".into(),
            addend: -4,
        }],
        align: 16,
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = X64.compile(&module)?;
    obj.functions.insert(0, start(returns));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::CallSite;

    const GUARDED: &str = "fn @guarded(i64, i64, i64) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = param 2
  v3:i64 = call @first(v0)
  invoke b1, b2
b1:
  v4:i64 = add v3, v1
  v5:i64 = add v4, v2
  ret v5
b2:
  v6:ptr = landingpad cleanup, catch null
  v7:i64 = call @second(v1, v2)
  v8:i8 = icmp eq v7, v1
  br v8, b3, b4
b3:
  ret v2
b4:
  resume v6
}";

    /// What the unwinder is told of a function, checked against its code:
    /// each rule holds from the instruction after the one it describes, each
    /// call has its bytes, the call that may unwind has its landing block.
    #[test]
    fn the_rules_follow_the_code() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile_function_unwind(&f, &|_| false, &|_| {}).unwrap();
        let code = &compiled.code;
        // push rbp; mov rbp, rsp.
        assert_eq!(code[..4], [0x55, 0x48, 0x89, 0xe5]);
        assert_eq!(u.cfi[..3], [(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(6, 16)), (4, Cfi::DefCfaRegister(6))]);
        // v1 and v2 live across the calls: in registers the callee keeps
        // (rbx, r12 to r15), each saved by `mov [rbp - 8 n], reg` (REX.W 89
        // /r disp8) just before its rule.
        let saved: Vec<(u32, u8, u32)> = u.cfi[3..]
            .iter()
            .map_while(|&(at, c)| match c {
                Cfi::Saved(r, below) => Some((at, r, below)),
                _ => None,
            })
            .collect();
        assert!(saved.len() >= 2, "{:?}", u.cfi);
        for (n, &(at, r, below)) in saved.iter().enumerate() {
            assert!([3, 12, 13, 14, 15].contains(&r), "{r}");
            assert_eq!(below, 24 + 8 * n as u32);
            let at = at as usize;
            assert_eq!((code[at - 3], code[at - 1]), (0x89, (-8 * (n as i32 + 1)) as u8), "{:x?}", &code[..at]);
        }
        // The two epilogues: after `leave`, the frame address is rsp + 8
        // and every register is back; the rules of before come back after
        // `ret`, unless the function ends there.
        let mut rest = &u.cfi[3 + saved.len()..];
        let mut epilogues = 0;
        while !rest.is_empty() {
            let at = rest.iter().find(|c| c.1 != Cfi::Remember).unwrap().0;
            assert_eq!((code[at as usize - 1], code[at as usize]), (0xc9, 0xc3), "leave; ret");
            let last = at as usize + 1 == code.len();
            let mut want = if last { vec![] } else { vec![(at, Cfi::Remember)] };
            want.push((at, Cfi::DefCfa(7, 8)));
            want.extend(saved.iter().map(|s| (at, Cfi::Restored(s.1))));
            want.push((at, Cfi::Restored(6)));
            if !last {
                want.push((at + 1, Cfi::Restore));
            }
            assert_eq!(rest[..want.len()], want);
            rest = &rest[want.len()..];
            epilogues += 1;
        }
        assert_eq!(epilogues, 2);
        // The calls, in the order of the code: @first, which unwinds to the
        // landing block, then @second and _Unwind_Resume, which unwind out.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((code[c.start as usize], c.end), (0xe8, c.start + 5));
        }
        let symbols: Vec<&str> = compiled.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(symbols, ["first", "second", "_Unwind_Resume"]);
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        let pad = &u.pads[0];
        assert!(pad.cleanup && pad.clauses == [ryvex_ir::Clause::Catch(None)]);
        // The landing block starts between the two calls it separates.
        assert!(pad.at >= u.calls[0].end && pad.at < u.calls[1].start, "{pad:?}");
        assert_eq!(u.calls[0], CallSite { start: u.calls[0].start, end: u.calls[0].start + 5, pad: Some(0) });
        assert_eq!(u.personality.as_deref(), Some("__gxx_personality_v0"));
        assert_eq!(u.types, [None]);
    }

    /// Every function of an object for Linux has its entry in `.eh_frame`;
    /// only those with landing blocks have a table of them.
    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = X64.compile(&m).unwrap();
        let names: Vec<(&str, Option<&str>)> =
            obj.data.iter().map(|d| (d.name.as_str(), d.section.as_deref())).collect();
        assert_eq!(
            names,
            [
                ("__ryvex_eh_frame", Some(".eh_frame")),
                ("GCC_except_table1", Some(".gcc_except_table")),
                ("DW.ref.__gxx_personality_v0", None)
            ]
        );
        let frames = &obj.data[0];
        let targets: Vec<&str> = frames.relocs.iter().map(|r| r.symbol.as_str()).collect();
        assert_eq!(targets, ["plain", "DW.ref.__gxx_personality_v0", "guarded", "GCC_except_table1"]);
        // Nothing of this for macOS; Windows has handlers of its own.
        assert!(darwin::compile(&m).unwrap_err().0.contains("@guarded: unwinding is compiled for"));
        let f = &m.functions[1];
        let e = win64::compile_function(f, &|_| false).unwrap_err().0;
        assert!(e.contains("@guarded: the personality @__gxx_personality_v0 is not a handler"), "{e}");
    }
}
