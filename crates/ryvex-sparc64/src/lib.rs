//! The SPARC64 backend of RYVEX (SPARC V9, 64 bits, big-endian): the
//! calling convention of its ELF ABI, machine code written byte by byte,
//! ELF objects and executables without any other tool.
//!
//! The instructions are those of SPARC V9 (see [`inst`]). The address of a
//! symbol is written in the code in 44 bits (`sethi`, `or`, `sllx`, `or`),
//! and a call reaches 2 GiB around it: the code and the data of a program
//! are below 16 TiB. Position-independent code ([`ryvex_codegen::pic`]),
//! for shared libraries and executables of position, keeps the address of
//! the global offset table in `%l7`, as the conventions of SPARC have it,
//! computed after the `save` from a `call` to the instruction after its
//! delay slot (`R_SPARC_PC22`, `R_SPARC_PC10`), and reads the address of
//! each symbol from the table (`R_SPARC_GOT22`, `R_SPARC_GOT10`); calls go
//! through the PLT (`R_SPARC_WPLT30`).
//!
//! The convention: every function opens a register window, where it finds
//! in `%i0` to `%i5` what its caller left in `%o0` to `%o5`, and has `%l0`
//! to `%l7` of its own. Each argument has a doubleword among the parameters,
//! which start 128 bytes above the stack pointer of the caller: those bytes
//! are where the system saves a window. The first six doublewords are those
//! of the integer registers; a float among the first sixteen is in the float
//! register of its position (`%d0`, `%d2`... for a double, `%f1`, `%f3`...
//! for a single), and the other arguments are in their doublewords, an `f32`
//! in the last four bytes. The result is in `%o0` (`%i0` for who returns
//! it) or `%d0` (`%f0` for a single); several results are each in the
//! register of their position, as C returns a structure of up to four
//! doublewords. No float register is kept by a call.
//! The stack and frame pointers are 2047 less than the addresses they stand
//! for, which are multiples of 16.
//!
//! This target is big-endian: a module must be optimized with
//! [`ryvex_opt::optimize_for`](../ryvex_opt/fn.optimize_for.html) and
//! `ByteOrder::Big`, and what it does is what
//! [`ryvex_ir::interp::run_in`] gives with that order.
//!
//! An object has the tables of [`ryvex_codegen::unwind`]: the frame address
//! is `%sp` plus the bias at the entry, then `%fp` plus the bias once the
//! `save` opened the window, which also makes the registers of the caller
//! those of the window before and puts the return address in `%i7`. A call
//! covers its delay slot, and a landing block finds the exception in `%i0`
//! and the selector in `%i1`, as libgcc writes them into its window.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, counted from the address `rd %pc` gives: at the start of the
//! function when the `switch` is in a loop, for it takes many cycles on some
//! processors.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Known;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, MachInst, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot, Word};
use ryvex_codegen::unwind::{Cfi, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

/// The backend for SPARC64.
pub struct Sparc64;

/// What the allocator may use: values that live across calls go to `%l0` to
/// `%l7` and `%i0` to `%i5`, which the window keeps; no float register
/// does. `%g4` and `%g5`, `%d28` and `%d30` are kept for values in memory,
/// `%g1` to `%g3`, `%d32` and `%d34` for the instructions themselves.
struct Regs {
    /// The function keeps the address of the global offset table in `%l7`.
    got: bool,
}

const INT_REGS: [u8; 20] = [
    O5,
    O0 + 4,
    O0 + 3,
    O2,
    O1,
    O0,
    L0,
    L0 + 1,
    L0 + 2,
    L0 + 3,
    L0 + 4,
    L0 + 5,
    L0 + 6,
    L0 + 7,
    I5,
    I0 + 4,
    I0 + 3,
    I0 + 2,
    I1,
    I0,
];

const FLOAT_REGS: [u8; 14] =
    [D0, D0 + 1, D0 + 2, D0 + 3, D0 + 4, D0 + 5, D0 + 6, D0 + 7, D0 + 8, D0 + 9, D0 + 10, D0 + 11, D0 + 12, D0 + 13];

/// [`INT_REGS`] without `%l7`, for a function that keeps the address of the
/// global offset table there.
const INT_REGS_GOT: [u8; INT_REGS.len() - 1] = {
    let mut r = [0u8; INT_REGS.len() - 1];
    let (mut i, mut k) = (0, 0);
    while i < INT_REGS.len() {
        if INT_REGS[i] != GOT_POINTER {
            r[k] = INT_REGS[i];
            k += 1;
        }
        i += 1;
    }
    r
};

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.got => &INT_REGS_GOT,
            Class::Int => &INT_REGS,
            Class::Float | Class::Vector | Class::Wide => &FLOAT_REGS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [G4, G5],
            Class::Float | Class::Vector | Class::Wide => [D0 + LATE_FLOAT_ARG as u8, D0 + LATE_FLOAT_ARG as u8 + 1],
        }
    }

    // A float register is kept in memory whole, whatever its format.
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
    Ok(compile(f, &Known::default(), 0, false)?.0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &known(module), 0, false)?.0)
}

fn known(module: &Module) -> Known<'_> {
    Known {
        signatures: module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect(),
        // That of another definition may be less.
        data_align: module.data.iter().filter(|d| d.linkage.is_final()).map(|d| (d.name.as_str(), d.align)).collect(),
    }
}

/// Compiles one function, every jump between blocks starting in the form
/// `first_form`: 1 for an inverted branch over a `ba`, the form of functions
/// beyond 1 MiB, 2 for a jump to an address computed from that of the
/// instruction, the form beyond 8 MiB. For tests of the long forms on
/// functions of an ordinary size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    Ok(compile(f, &Known::default(), first_form, false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules after its `save` (the same for the debugger), its calls and
/// its landing blocks.
///
/// Position-independent code (`pic`, see [`ryvex_codegen::pic`]) reads the
/// address of every symbol from the global offset table, whose address
/// the function keeps in `%l7`, computed after the `save`
/// ([`Asm::got_pointer`]); calls go through the PLT (`R_SPARC_WPLT30`).
fn compile(f: &Function, known: &Known, first_form: u8, pic: bool) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "SPARC64", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The accesses the IR knows to be misaligned, in pieces of the
    // alignment known, as clang writes them; those that hint their
    // alignment test their address, the others are taken to be aligned on
    // their size (see [`inst`]).
    let f = &*ryvex_codegen::unaligned::expand(
        f,
        ryvex_codegen::unaligned::Target {
            order: ryvex_ir::ByteOrder::Big,
            ptr: 8,
            int_most: 8,
            float_most: 8,
            hints: false,
        },
    );
    // The high half of a product of two `i64`, which has no instruction.
    let f = &*ryvex_codegen::products::expand(f, &|_| false);
    // The operations on bits, which the processor has no instruction for.
    let f = &*ryvex_codegen::bits::expand(f, false, &|_, _| false);
    // The roundings of floats the processor has no instruction for (none).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| false);
    // No fused multiplication-addition in SPARC V9: `fma` is called.
    let f = &*ryvex_codegen::fma::expand(f, &|_| false);
    ryvex_codegen::results::refuse_convs(f, "SPARC64", &[])?;
    ryvex_codegen::prepare::refuse_stack_args(f, "SPARC64", 48)?;
    let prepared = Prepared::for_arch(f, Arch::Sparc64);
    let mut lowered = lower::lower(&prepared, known);
    if let Some(why) = lowered.refused {
        return Err(Error(format!("sparc64: @{}: {why}", f.name)));
    }
    let reads_got = pic && lowered.code.blocks.iter().flat_map(|b| &b.insts).any(|i| matches!(i, Inst::LeaSym { .. }));
    let alloc = regalloc::allocate(&Regs { got: reads_got }, &mut lowered.code);
    let names = (!reads_got && lowered.slots.is_empty() && regalloc::bare(&lowered.code, f, Inst::framed))
        .then(|| window_of_caller(&mut lowered.code))
        .flatten();
    let named = |r: u8| names.map_or(r, |names| names[r as usize]);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The frame (see [`Frame`]). From the address of the frame, down: the
    // doubleword of the transfers, the spills, the slots. From the stack
    // pointer, up: the window, then the parameters of the callees.
    let spill_base = TRANSFER;
    let mut below = (-TRANSFER) as u64 + 8 * alloc.spill_slots as u64;
    // The address of the frame (%fp + the bias) is aligned to 16: a slot
    // aligned beyond has its address rounded in the bytes it keeps.
    let mut slot_offsets = vec![];
    let mut slot_places = vec![];
    for &(size, align) in &lowered.slots {
        let place = overalign::place(size, slot_align(size, align), 16);
        below = (below + place.bytes as u64).next_multiple_of(place.align as u64);
        slot_offsets.push(-(below as i64));
        slot_places.push(place);
    }
    let mut callees = WINDOW as u64 + 8 * (lowered.outgoing as u64).max(INT_ARGS.len() as u64);
    if f.uses_dynamic_stack() {
        // Memory taken from the stack goes above them, at a multiple of 16.
        callees = callees.next_multiple_of(16);
    }
    let size = i32::try_from((callees + below).next_multiple_of(16))
        .map_err(|_| Error(format!("sparc64: @{}: a frame of more than 2 GiB", f.name)))?;
    let slot_offsets = slot_offsets.into_iter().map(|o| o as i32).collect();
    let frame = Frame {
        slot_offsets,
        slot_places,
        spill_base,
        size: size as u32,
        callees: callees as u32,
        pic,
        bare: names.is_some(),
    };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(lowered.code.blocks.len(), forms, first_form.min(2));
        if !frame.bare {
            asm.prologue(&frame);
        }
        // After the `save`, the frame address (CFA) is %fp plus the bias,
        // the registers of the caller are those of the window before, and
        // the return address of %o7 is in %i7. `ret` and the `restore` of
        // its delay slot leave together: no other rule.
        let after = asm.code.len() as u32;
        let rules = match frame.bare {
            true => vec![],
            false => [Cfi::DefCfaRegister(FP), Cfi::WindowSave, Cfi::InRegister(O7, I7)].map(|r| (after, r)).to_vec(),
        };
        if reads_got {
            asm.got_pointer();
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
                // The integer values are in their registers (the numbers of
                // DWARF are those of the instructions), or in their spill
                // slots below %fp + the bias, 8 bytes each: a smaller one is
                // in the last bytes of its slot. DWARF numbers the single
                // float registers, 32 + m for `%f(m)`: an `f32` is in the
                // first half of its register `%d(2n)`, the single `%f(2n)`,
                // and an `f64` is the pair `%f(2n)` (its high word, first
                // in memory) and `%f(2n + 1)`. A float register is spilled
                // whole, the `f32` in the first four bytes of its slot.
                map.values(&lowered.values, &alloc, |v, at| {
                    let ty = prepared.func.value_type(v);
                    match at {
                        regalloc::Location::Reg(r) if ty.is_float() => {
                            let single = 32 + 2 * (r - D0) as u16;
                            Some(match ty {
                                ryvex_ir::Type::F32 => Loc::Reg(single),
                                _ => Loc::Pair(Word::Reg(single), Word::Reg(single + 1)),
                            })
                        }
                        regalloc::Location::Reg(r) => Some(Loc::Reg(named(r) as u16)),
                        regalloc::Location::Slot(k) if ty.is_float() => {
                            Some(Loc::Mem(FP as u16, BIAS + frame.offset(FrameRef::Spill(k))))
                        }
                        regalloc::Location::Slot(k) => {
                            let off = BIAS + frame.offset(FrameRef::Spill(k)) + 8 - ty.bytes() as i32;
                            Some(Loc::Mem(FP as u16, off))
                        }
                    }
                });
                // The slots of the IR, at their place below %fp + the bias,
                // rounded for those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, FP as u16, BIAS + frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                map.frame(Arch::Sparc64, &rules);
                map.report(&f.name, asm.code.len());
                let mut unwind = Unwind { cfi: rules, ..Unwind::of(&prepared.func) };
                unwind.calls = std::mem::take(&mut asm.calls);
                unwind.finish(asm.code.len());
                unwind.place_pads(&prepared.func, &prepared.order, &asm.block_at);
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

/// The registers of a function that opens no window, when those of its
/// caller are enough: what it holds in `%i0` to `%i5`, its parameters and
/// its results, is in `%o0` to `%o5` there, and the other values take those
/// of them that are left, then `%g4` and `%g5`, which only a value in memory
/// would need. Gives the new name of each register.
fn window_of_caller(code: &mut regalloc::VCode<Inst>) -> Option<[u8; 128]> {
    let mut used = 0u128;
    for inst in code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        inst.regs(&mut |r, _| used |= 1 << r.num());
    }
    let outs = (O0..=O5).fold(0, |all, r| all | 1u128 << r);
    let mut names = std::array::from_fn(|r| r as u8);
    let mut taken = used & ((1 << G4) | (1 << G5));
    for k in 0..6 {
        if used & 1 << (I0 + k) != 0 {
            names[(I0 + k) as usize] = O0 + k;
            taken |= 1 << (O0 + k);
        }
    }
    let locals = L0..L0 + 8;
    for r in (O0..=O5).rev().chain(locals).filter(|r| used & 1 << r != 0) {
        let own = Some(r).filter(|r| (O0..=O5).contains(r) && taken & 1 << r == 0);
        let to = own.or_else(|| (O0..=O5).rev().chain([G4, G5]).find(|to| (taken | used & outs) & 1 << to == 0))?;
        names[r as usize] = to;
        taken |= 1 << to;
    }
    for inst in code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        inst.regs(&mut |r, _| *r = regalloc::Reg::phys(names[r.num() as usize]));
    }
    Some(names)
}

impl Backend for Sparc64 {
    fn arch(&self) -> Arch {
        Arch::Sparc64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let known = known(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "sparc64-linux");
        let pic = ryvex_codegen::pic::current().model.is_relocatable();
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::Sparc64)
            .map(|f| reuse.unwinding(f, || compile(f, &known, 0, pic)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::Sparc64, &functions, &unwind)?);
        // The atomic operations it calls.
        let mut functions = functions;
        functions.extend(helpers::atomics(module));
        // And the addresses of the thread-local variables it reaches.
        functions.extend(helpers::tls_functions(module));
        Ok(Object::of(module, Arch::Sparc64, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    // The system leaves a window of its own below the arguments.
    asm.load_w(Width::X, O0, SP, BIAS + WINDOW as i32); // argc
    asm.alu_imm(AluOp::Add, O1, SP, BIAS + WINDOW as i32 + 8); // argv
    // The window and the parameters of `main`, on a multiple of 16; no
    // frame above.
    asm.alu_imm(AluOp::Add, AT, SP, BIAS);
    asm.alu_imm(AluOp::And, AT, AT, -16);
    asm.alu_imm(AluOp::Add, SP, AT, -(BIAS + MIN_FRAME as i32));
    asm.mv(FP, G0);
    asm.call("main");
    if !main_returns {
        asm.li(O0, 0);
    }
    asm.li(AT, SYS_EXIT_GROUP as i64);
    asm.word(SYSCALL);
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

/// Compiles a module that defines `main` into a static Linux executable,
/// with the functions of [`helpers`] it calls (those of threads).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = Sparc64.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    /// the rules after the `save`; each call is a `call` and the `nop` of
    /// its delay slot, the first one unwinds to the landing block.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, &Known::default(), 0, false).unwrap();
        let word = |at: u32| u32::from_be_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        // save %sp, -size, %sp
        assert_eq!(word(0) >> 19 & 0x183f, 0x103c);
        assert_eq!(u.cfi, [(4, Cfi::DefCfaRegister(FP)), (4, Cfi::WindowSave), (4, Cfi::InRegister(O7, I7))]);
        // @first, @second, _Unwind_Resume.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((word(c.start) >> 30, word(c.start + 4), c.end - c.start), (1, NOP, 8));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].cleanup && u.pads[0].clauses == [ryvex_ir::Clause::Catch(None)]);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at <= u.calls[1].start);
        assert_eq!(u.personality.as_deref(), Some("__gxx_personality_v0"));
    }

    /// The unwinder writes the selector into `%i1` of the window of the
    /// landing block: a value that lives into that block is never there,
    /// even when the registers the window keeps are all taken (14 values
    /// across the call, as many as `%l0` to `%l7` and `%i0` to `%i5`).
    #[test]
    fn values_of_a_landing_block_avoid_the_registers_of_the_unwinder() {
        let mut text =
            String::from("fn @many(i64) -> i64 personality @__gxx_personality_v0 {\nb0:\n  v0:i64 = param 0\n");
        for k in 1..=14 {
            text += &format!("  v{k}:i64 = call @value(v0)\n");
        }
        text += "  v15:i64 = call @risky(v0)\n  invoke b1, b2\nb1:\n  ret v15\nb2:\n";
        text += "  v16:ptr = landingpad cleanup\n  v17:i64 = add v1, v2\n";
        for k in 3..=14 {
            text += &format!("  v{}:i64 = add v{}, v{k}\n", k + 15, k + 14);
        }
        text += "  ret v29\n}";
        let f = ryvex_ir::parse::function(&text).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, &Known::default(), 0, false).unwrap();
        let word = |at: usize| u32::from_be_bytes(compiled.code[at..at + 4].try_into().unwrap());
        assert_eq!(u.pads.len(), 1);
        // A read of %i1 as the first or the second operand of an
        // instruction of format 3.
        let reads_i1 =
            |w: u32| w >> 30 == 2 && ((w >> 14 & 31) as u8 == I1 || (w & 0x2000 == 0 && (w & 31) as u8 == I1));
        let reads = (u.pads[0].at as usize..compiled.code.len()).step_by(4).filter(|&at| reads_i1(word(at))).count();
        assert_eq!(reads, 0);
    }
}
