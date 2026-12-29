//! The PowerPC64 backend of RYVEX (the instructions of POWER8): the ELFv2
//! calling convention, machine code written word by word, ELF objects and
//! executables without any other tool.
//!
//! Both byte orders of the architecture are targets: `ppc64le` ([`Ppc64`],
//! and every function here that takes no byte order) and `ppc64`
//! ([`Ppc64be`], the functions that end in `_in`). The big-endian target
//! follows the ELFv2 convention too, as the distributions built on musl do,
//! not the older one with function descriptors: the two targets share
//! everything but the order of the bytes of an instruction word and the
//! half of its doubleword where an `f32` passed on the stack lies.
//! [`Ppc64Elfv1`] writes objects of the older convention, that of glibc on
//! big-endian PowerPC64, for the linker of the system ([`inst::Abi`]).
//!
//! The code does not rely on a TOC: the address of a symbol is computed from
//! the address of the instruction that asks for it, so that a function has
//! one entry point and nothing to expect in `r2` or `r12`. It leaves `r2` as
//! it found it, as the convention asks of such functions, and its calls say
//! so to the linker (`R_PPC64_REL24_NOTOC`), which gives a callee that wants
//! a TOC pointer what it needs to compute its own. Position-independent
//! code ([`ryvex_codegen::pic`]) reads the address of a symbol that another
//! module may define from the global offset table: the TOC pointer of the
//! module computed from the address of the instruction (`.TOC.`, in
//! `R_PPC64_REL16_HA` and `R_PPC64_REL16_LO`) into `r2`, which the function
//! then saves and gives back, then the entry, relative to it
//! (`R_PPC64_GOT16_HA`, `R_PPC64_GOT16_LO_DS`): six instructions, for a GOT
//! of up to 2 GiB. Nothing is expected in `r2` at the entry. The `r2` of the
//! caller is kept with the other registers saved, and not in the doubleword
//! the header of a frame has for it: that one is for the stubs of the
//! linker, and the unwinder of libgcc writes its own TOC pointer in that of
//! the frame that calls `_Unwind_Resume`.
//!
//! In ELFv1, `r2` holds the TOC pointer of the module in every function, as
//! its descriptor gives it: the code leaves it there, its calls say so to
//! the linker (`R_PPC64_REL24`, whose stubs to another module save it, and
//! the `nop` after the call gets it back), and an address is read from the
//! global offset table from `r2` directly. The unwinder finds the TOC
//! pointer of a frame that called another module by the instruction after
//! the call, `ld r2, 40(r1)`: no table says anything of `r2`.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, counted from the address `bcl 20,31` leaves in the link
//! register: at the start of the function when the `switch` is in a loop. It
//! is the same in ELFv1 and in ELFv2, and does not read `r2`.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Signatures;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, MachInst, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{ByteOrder, Data, Function, Linkage, Module, Reloc, RelocForm};

/// The backend for little-endian PowerPC64.
pub struct Ppc64;

/// The backend for big-endian PowerPC64.
pub struct Ppc64be;

/// The backend for big-endian PowerPC64 with the ELFv1 conventions, those
/// of glibc there (Debian's `ppc64`): objects for the linker of the system
/// (GNU ld; ld.lld does not link ELFv1). The symbol of a function names its
/// descriptor in `.opd`, which the address of the function is, in the
/// data and in the code; the code has a local symbol, `.L.` and the name,
/// which the descriptor and the unwinding tables point to. The linker sends
/// a `bl` to a descriptor to its code. The IR clang writes for that target
/// (its data layout says `Fi64`) is imported as for ELFv2: the two lower
/// the arguments of C alike, but for the structures of floats, which only
/// ELFv2 passes in float registers.
pub struct Ppc64Elfv1;

/// What the allocator may use: values that live across calls go to r14 to
/// r30 and f14 to f29; r11 and r12, f30 and f31 are kept for values in
/// memory, r0 and f0 for pseudo-instructions.
struct Regs;

const INT_REGS: [u8; 25] = {
    let mut r = [0u8; 25];
    let mut i = 0;
    // r3 to r10, then r14 to r30: the saved ones last.
    while i < 8 {
        r[i] = R3 + i as u8;
        i += 1;
    }
    while i < 25 {
        r[i] = R14 + (i - 8) as u8;
        i += 1;
    }
    r
};

const FLOAT_REGS: [u8; 29] = {
    let mut r = [0u8; 29];
    let mut i = 0;
    // f1 to f13, then f14 to f29: the saved ones last.
    while i < 29 {
        r[i] = F1 + i as u8;
        i += 1;
    }
    r
};

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int => &INT_REGS,
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [R11, R12],
            Class::Float | Class::Vector | Class::Wide => [F30, F31],
        }
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::StoreFrame { w, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::LoadFrame { w, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}

/// Compiles one function on its own: its calls read the results they name,
/// taken to be all those of the callee.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_in(ByteOrder::Little, f)
}

/// [`compile_function`], for the target of the byte order given.
pub fn compile_function_in(order: ByteOrder, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &Signatures::new(), 0, order, Abi::Elfv2, &|_| false)?.0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile_function_of_in(ByteOrder::Little, module, f)
}

/// [`compile_function_of`], for the target of the byte order given.
pub fn compile_function_of_in(order: ByteOrder, module: &Module, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &signatures(module), 0, order, Abi::Elfv2, &|_| false)?.0)
}

fn signatures(module: &Module) -> Signatures<'_> {
    module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect()
}

/// Compiles one function, every jump between blocks starting in the form
/// `first_form` rather than in the shortest: 1 for an inverted branch over a
/// `b`, 2 for a jump through the count register, the form of functions
/// beyond 32 MiB. For tests of the long forms on functions of an ordinary
/// size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    compile_function_with_jumps_in(ByteOrder::Little, f, first_form)
}

/// [`compile_function_with_jumps`], for the target of the byte order given.
#[doc(hidden)]
pub fn compile_function_with_jumps_in(order: ByteOrder, f: &Function, first_form: u8) -> Result<CompiledFunction> {
    Ok(compile(f, &Signatures::new(), first_form, order, Abi::Elfv2, &|_| false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules that find the frame of its caller at each instruction of the
/// prologue and of the epilogues ([`Asm::prologue`]), its calls and its
/// landing blocks.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile(
    f: &Function,
    signatures: &Signatures,
    first_form: u8,
    order: ByteOrder,
    abi: Abi,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "PowerPC64", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The operations on bits the processor has no instruction for (all but `clz`).
    let f = &*ryvex_codegen::bits::expand(f, false, &|op, _| op == ryvex_ir::UnOp::Clz);
    // The roundings of floats the processor has no instruction for (`frim`, `frip`, `friz`, `frin`; none to the nearest even).
    let f = &*ryvex_codegen::rounding::expand(f, &|op, _| inst::frint(op).is_some());
    ryvex_codegen::results::refuse_convs(f, "PowerPC", &[])?;
    ryvex_codegen::results::refuse(f, "PowerPC64", |types, _| lower::result_regs(types).is_some())?;
    ryvex_codegen::prepare::refuse_stack_args(f, "PowerPC64", 64)?;
    let prepared = Prepared::for_arch(f, if order == ByteOrder::Big { Arch::Ppc64 } else { Arch::Ppc64le });
    let mut lowered = lower::lower(&prepared, signatures);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let reads_got = lowered.code.blocks.iter().flat_map(|b| &b.insts).any(|i| matches!(i, Inst::LoadGot { .. }));
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The registers the code names, read or written: among those to give
    // back, the two for values in memory are only read after a reload.
    let mut named = alloc.written;
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        inst.regs(&mut |r, _| named |= 1 << r.num());
    }
    // The frame, below r31 (the stack pointer at the entry): the caller's
    // r31, saved registers, slots, spills; at the bottom, the parameters of
    // the calls above the header.
    let saved: Vec<u8> = CALLEE_SAVED.iter().copied().filter(|&r| named & (1 << r) != 0).collect();
    overalign::check_frame(
        "PowerPC64",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -8 - 8 * saved.len() as i32;
    // Below the saved registers, the r2 of the caller of a function that
    // calls others or sets r2 to read the global offset table (ELFv2).
    let dynamic = f.uses_dynamic_stack();
    let toc_slot = (abi == Abi::Elfv2 && (lowered.outgoing != 0 || reads_got)).then(|| {
        off -= 8;
        off
    });
    // r31 is aligned to 16: a slot aligned beyond has its address rounded
    // in the bytes it keeps.
    let mut slot_offsets = vec![];
    let mut slot_places = vec![];
    for &(size, align) in &lowered.slots {
        let place = overalign::place(size, slot_align(size, align), 16);
        off -= place.bytes as i32;
        off &= !(place.align as i32 - 1);
        slot_offsets.push(off);
        slot_places.push(place);
    }
    off &= !7;
    let spill_base = off;
    off -= 8 * alloc.spill_slots as i32;
    let outgoing = if dynamic { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let size = ((-off) as u32 + abi.header() + outgoing).next_multiple_of(16);
    let bare = regalloc::bare(&lowered.code, f, Inst::framed) && saved.is_empty() && lowered.slots.is_empty();
    let mut frame = Frame { slot_offsets, slot_places, spill_base, saved, size, abi, toc_slot, outgoing, bare };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        // The longest jumps write the link register, as does the second form
        // of one without a condition.
        frame.bare &= first_form == 0 && forms.iter().all(|&form| form == 0);
        let mut asm = Asm::with_first_form(order, lowered.code.blocks.len(), forms, first_form.min(2));
        asm.abi = abi;
        asm.unwind = Unwind::of(&prepared.func);
        if !frame.bare {
            asm.prologue(&frame);
        }
        let mut map = Recorder::new();
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1..skipped.len()).find(|&b| !skipped[b]);
            if skipped[bi] {
                continue;
            }
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        match asm.finish() {
            Ok(()) => {
                // The values are in their registers (the numbers of DWARF:
                // r0 to r31, then f0 to f31), or in their spill slots below
                // r31, 8 bytes each: a smaller integer is in the last bytes
                // of its slot on big-endian. A `f32` is held in the format
                // of a `f64` in its register: not described.
                map.values(&lowered.values, &alloc, |v, at| {
                    let ty = prepared.func.value_type(v);
                    match at {
                        _ if ty == ryvex_ir::Type::F32 => None,
                        regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                        regalloc::Location::Slot(k) => {
                            let after = if order == ByteOrder::Big { 8 - ty.bytes() as i32 } else { 0 };
                            Some(Loc::Mem(FP as u16, frame.offset(FrameRef::Spill(k)) + after))
                        }
                    }
                });
                // The slots of the IR, at their place from the frame pointer,
                // rounded for those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, FP as u16, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                let arch = if order == ByteOrder::Big { Arch::Ppc64 } else { Arch::Ppc64le };
                map.frame(arch, &asm.unwind.cfi);
                map.report(&f.name, asm.code.len());
                // The landing blocks, now that they have their place.
                let mut unwind = std::mem::take(&mut asm.unwind);
                unwind.finish(asm.code.len());
                for (bi, &b) in prepared.order.iter().enumerate() {
                    let func = &prepared.func;
                    let first = func.block(b).insts.first().map(|&v| func.inst(v));
                    let Some(ryvex_ir::Inst::LandingPad { cleanup, clauses }) = first else {
                        continue;
                    };
                    for c in unwind.calls.iter_mut().filter(|c| c.pad == Some(bi)) {
                        c.pad = Some(unwind.pads.len());
                    }
                    unwind.pads.push(Pad { at: asm.block_at[bi] as u32, cleanup: *cleanup, clauses: clauses.clone() });
                }
                let compiled = CompiledFunction {
                    name: f.name.clone(),
                    linkage: f.linkage,
                    code: asm.code,
                    relocs: asm.relocs,
                    align: 4,
                    thumb: false,
                };
                return Ok((compiled, unwind));
            }
            Err(longer) => forms = longer,
        }
    }
}

/// The object of a module for one of the targets: after the data of the
/// module, the descriptors of its functions in ELFv1, then the unwinding
/// tables of its functions (see [`ryvex_codegen::unwind`]).
fn object(arch: Arch, abi: Abi, module: &Module) -> Result<Object> {
    let lowered = ryvex_codegen::weak::uses_in_memory(module);
    let module = &*lowered;
    let signatures = signatures(module);
    let backend = match (arch, abi) {
        (Arch::Ppc64, Abi::Elfv1) => "ppc64-elfv1-linux",
        (Arch::Ppc64, Abi::Elfv2) => "ppc64-linux",
        _ => "ppc64le-linux",
    };
    // In ELFv1, the address of a symbol the module does not define is read
    // from the TOC in code of a fixed address too: it may be a variable of
    // a shared library, which the linker does not copy into the program for
    // the relocations of an address by its distance (`stdout`).
    let through = ryvex_codegen::pic::through_got_of(module);
    let defined = ryvex_codegen::weak::defined(module);
    let got = |s: &str| {
        let atomic = ryvex_codegen::threads::atomic_of_name(s).is_some();
        let added = atomic || ryvex_codegen::tls::variable_of(s).is_some();
        through(s) || abi == Abi::Elfv1 && !defined.contains(s) && !added
    };
    let reuse = ryvex_codegen::reuse::Reuse::new(module, backend);
    let (mut functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, arch)
        .map(|f| reuse.unwinding(f, || compile(f, &signatures, 0, arch.byte_order(), abi, &got)))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let mut data = module.data.clone();
    if abi == Abi::Elfv1 {
        data.extend(descriptors(&mut functions));
    }
    data.extend(ryvex_codegen::unwind::tables(arch, &functions, &unwind)?);
    // The atomic operations it calls.
    let mut added = helpers::atomics(arch.byte_order(), module);
    // And the addresses of the thread-local variables it reaches.
    added.extend(helpers::tls_functions(arch.byte_order(), abi, module));
    if abi == Abi::Elfv1 {
        data.extend(descriptors(&mut added));
    }
    functions.extend(added);
    Ok(Object::of(module, arch, ryvex_codegen::Os::Linux, functions, data))
}

/// The descriptors of ELFv1, one per function, in `.opd`: the address of
/// its code, the TOC pointer (`.TOC.`, written as `R_PPC64_TOC`) and an
/// environment, zero. Each takes the symbol and the linkage of its
/// function, whose code is renamed `.L.` and its name, a local symbol.
fn descriptors(functions: &mut [CompiledFunction]) -> Vec<Data> {
    functions
        .iter_mut()
        .map(|f| {
            let code = format!(".L.{}", f.name);
            let name = std::mem::replace(&mut f.name, code.clone());
            let linkage = std::mem::replace(&mut f.linkage, Linkage::Local);
            let field =
                |offset, symbol: &str| Reloc { offset, symbol: symbol.into(), addend: 0, form: RelocForm::Abs64 };
            Data {
                name,
                linkage,
                writable: true,
                align: 8,
                bytes: vec![0; 24],
                zeros: 0,
                section: Some(ryvex_codegen::elf::OPD.into()),
                relocs: vec![field(0, &code), field(8, ryvex_codegen::elf::TOC_BASE)],
            }
        })
        .collect()
}

impl Backend for Ppc64 {
    fn arch(&self) -> Arch {
        Arch::Ppc64le
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Ppc64le, Abi::Elfv2, module)
    }
}

impl Backend for Ppc64be {
    fn arch(&self) -> Arch {
        Arch::Ppc64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Ppc64, Abi::Elfv2, module)
    }
}

impl Backend for Ppc64Elfv1 {
    fn arch(&self) -> Arch {
        Arch::Ppc64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Ppc64, Abi::Elfv1, module)
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    start_in(ByteOrder::Little, main_returns)
}

/// [`start`], for the target of the byte order given.
pub fn start_in(order: ByteOrder, main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(order, 0, vec![]);
    asm.load_w(Width::X, R3, SP, 0); // argc
    asm.addi(R4, SP, 8); // argv
    // The stack pointer on a multiple of 16, then a first frame, which no
    // other precedes.
    asm.word(rldicr(SP, SP, 0, 59));
    asm.push_frame(FRAME_HEADER + 8 * INT_ARGS.len() as u32);
    asm.li(R0, 0);
    asm.store_w(Width::X, R0, SP, 0);
    asm.call("main");
    if !main_returns {
        asm.li(R3, 0);
    }
    asm.li(R0, SYS_EXIT_GROUP as i64);
    asm.word(SC);
    asm.word(TRAP);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: asm.relocs,
        align: 4,
        thumb: false,
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    compile_executable_in(ByteOrder::Little, module)
}

/// [`compile_executable`], for the target of the byte order given.
pub fn compile_executable_in(order: ByteOrder, module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let arch = if order == ByteOrder::Big { Arch::Ppc64 } else { Arch::Ppc64le };
    let mut obj = object(arch, Abi::Elfv2, &module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start_in(order, returns), entry));
    helpers::add_needed(order, &module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::Cfi;
    use ryvex_ir::Clause;

    const GUARDED: &str = "fn @guarded(i64, i64, f64) -> f64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:f64 = param 2
  v3:i64 = call @first(v0)
  invoke b1, b2
b1:
  v4:i64 = add v3, v1
  v5:f64 = sitofp v4
  v6:f64 = fadd v5, v2
  ret v6
b2:
  v7:ptr = landingpad cleanup, catch null
  v8:i64 = call @second(v1)
  v9:i8 = icmp eq v8, v1
  br v9, b3, b4
b3:
  ret v2
b4:
  resume v7
}";

    /// What the unwinder is told of a function: the rules of the prologue
    /// after each of its instructions, every call (`bl`) in the order of the
    /// code, the one that may unwind with its landing block, which lies
    /// between it and the next call. A function with a landing block saves
    /// every float register the convention asks to keep, and keeps none of
    /// its values there ([`LANDING_CLOBBERED`]). `tests/unwind.rs` checks
    /// the rules of every instruction against the code. In ELFv1 a `nop`
    /// follows each call.
    #[test]
    fn calls_and_landing_blocks() {
        for (order, abi) in
            [(ByteOrder::Little, Abi::Elfv2), (ByteOrder::Big, Abi::Elfv2), (ByteOrder::Big, Abi::Elfv1)]
        {
            let f = ryvex_ir::parse::function(GUARDED).unwrap();
            ryvex_ir::verify::function(&f).unwrap();
            let (compiled, u) = compile(&f, &Signatures::new(), 0, order, abi, &|_| false).unwrap();
            let word = |at: u32| order.read(&compiled.code[at as usize..at as usize + 4]) as u32;
            let prologue = [(8, Cfi::SavedAbove(LR, 16)), (12, Cfi::Saved(FP, 8)), (16, Cfi::DefCfaRegister(FP))];
            assert_eq!(u.cfi[..3], prologue);
            let saved: Vec<u8> = u
                .cfi
                .iter()
                .filter_map(|&(_, c)| match c {
                    Cfi::Saved(r, _) if r >= F0 => Some(r),
                    _ => None,
                })
                .collect();
            assert_eq!(saved, (F14..=F31).collect::<Vec<_>>());
            assert_eq!(u.cfi.iter().any(|&(_, c)| matches!(c, Cfi::Saved(TOC, _))), abi == Abi::Elfv2);
            assert_eq!(u.calls.len(), 3);
            for c in &u.calls {
                assert_eq!((word(c.start) & 0xfc00_0003, c.end), (0x4800_0001, c.start + 4));
                assert_eq!(word(c.end) == 0x6000_0000, abi == Abi::Elfv1);
            }
            assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
            assert_eq!(u.pads.len(), 1);
            assert_eq!((u.pads[0].cleanup, &u.pads[0].clauses[..]), (true, &[Clause::Catch(None)][..]));
            assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at < u.calls[1].start, "{:?}", u.pads);
        }
    }

    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        for backend in [&Ppc64 as &dyn Backend, &Ppc64be] {
            let obj = backend.compile(&m).unwrap();
            let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
        }
        // ELFv1: a descriptor per function, which the symbol of the
        // function names; the code and the tables keep a local symbol.
        let obj = Ppc64Elfv1.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        let tables = ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"];
        assert_eq!(names, [&["plain", "guarded"][..], &tables].concat());
        let code: Vec<(&str, Linkage)> = obj.functions.iter().map(|f| (f.name.as_str(), f.linkage)).collect();
        assert_eq!(code, [(".L.plain", Linkage::Local), (".L.guarded", Linkage::Local)]);
        for d in &obj.data[..2] {
            assert_eq!(
                (d.section.as_deref(), d.bytes.len(), d.linkage),
                (Some(".opd"), 24, m.function(&d.name).unwrap().linkage)
            );
            let fields: Vec<(u32, &str)> = d.relocs.iter().map(|r| (r.offset, r.symbol.as_str())).collect();
            assert_eq!(fields, [(0, format!(".L.{}", d.name).as_str()), (8, ".TOC.")]);
        }
        let elf = ryvex_codegen::elf::write_object(&obj).unwrap();
        // e_flags: objects of ELFv1, which RYVEX does not link itself.
        assert_eq!(u32::from_be_bytes(elf[48..52].try_into().unwrap()), 1);
        assert!(ryvex_codegen::elf::link_executable(&[obj], "plain").is_err());
    }
}
