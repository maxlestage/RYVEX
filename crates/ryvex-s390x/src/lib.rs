//! The s390x backend of RYVEX (z/Architecture, 64 bits, big-endian): the
//! calling convention of its ELF ABI, machine code written byte by byte,
//! ELF objects and executables without any other tool.
//!
//! The instructions are those of a z196 (see [`inst`]). The address of a
//! symbol is taken from that of the instruction (`larl`) and a call is a
//! `brasl`, both of 32 bits of halfwords: the code reaches 4 GiB around it
//! and has no absolute address, but it does not go through a global offset
//! table either, so its objects link into executables, not into shared
//! libraries that others may interpose.
//!
//! The convention: the first five integer arguments in `%r2` to `%r6`, the
//! first four floats in `%f0`, `%f2`, `%f4` and `%f6`, the others on the
//! stack, 8 bytes each, above the 160 bytes every caller keeps at the
//! bottom of its frame for its callees to save registers in. The result
//! is in `%r2` or `%f0`. `%r6` to `%r13`, `%r15` and `%f8` to `%f15` are
//! given back as they were found. The stack pointer is a multiple of 8.
//! A structure is passed and returned through a pointer, unless it is of 1,
//! 2, 4 or 8 bytes, which C passes as an integer.
//!
//! This is the one big-endian target: a module must be optimized with
//! [`ryvex_opt::optimize_for`](../ryvex_opt/fn.optimize_for.html) and
//! `ByteOrder::Big`, and what it does is what
//! [`ryvex_ir::interp::run_in`] gives with that order.
//!
//! An object has the tables of [`ryvex_codegen::unwind`]: the frame address
//! is `%r15 + 160` at the entry, then `%r11 + 160`; `%r15` is described as
//! saved, since the unwinder takes the stack pointer of the caller from
//! there; a landing block finds the exception in `%r6` and the selector in
//! `%r7`, which the function saves.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, whose address `larl` gives.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Signatures;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::Unwind;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Error, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

/// The backend for s390x.
pub struct S390x;

/// What the allocator may use: values that live across calls go to `%r7`
/// to `%r10` (and `%r6`, the last, as it is also the fifth argument) and
/// `%f8` to `%f15`; `%r12` and `%r13`, `%f5` and `%f7` are kept for values
/// in memory, `%r0`, `%r1`, `%f1` and `%f3` for the instructions
/// themselves.
struct Regs;

const INT_REGS: [u8; 9] = [R5, R4, R3, R2, 7, 8, 9, R10, R6];

const FLOAT_REGS: [u8; 12] = [F0, F0 + 2, F0 + 4, F0 + 6, F8, F8 + 1, F8 + 2, F8 + 3, F8 + 4, F8 + 5, F8 + 6, F8 + 7];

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
            Class::Int => [R12, R13],
            Class::Float | Class::Vector | Class::Wide => [F0 + 5, F0 + 7],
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
    Ok(compile(f, &Signatures::new(), 0, &|_| false)?.0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &signatures(module), 0, &|_| false)?.0)
}

fn signatures(module: &Module) -> Signatures<'_> {
    module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect()
}

/// Compiles one function, every jump between blocks in its long form (a
/// comparison and `jg` rather than one instruction that compares and
/// branches) when `first_form` is 1: the form of functions beyond 64 KiB.
/// For tests of the long form on functions of an ordinary size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    Ok(compile(f, &Signatures::new(), first_form, &|_| false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules of its prologue and of its epilogues ([`Asm::prologue`]), its
/// calls and its landing blocks.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile(
    f: &Function,
    signatures: &Signatures,
    first_form: u8,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "s390x", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The high half of a signed product, from the unsigned one.
    let f = &*ryvex_codegen::products::expand(f, &|op| op == ryvex_ir::BinOp::UMulH);
    // The operations on bits the processor has no instruction for (all but the swap of bytes).
    let f = &*ryvex_codegen::bits::expand(f, false, &|op, _| op == ryvex_ir::UnOp::Bswap);
    // The roundings of floats the processor has no instruction for (`fidbr` and `fiebr`, of every mode).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| true);
    ryvex_codegen::results::refuse_convs(f, "s390x", &[])?;
    ryvex_codegen::prepare::refuse_stack_args(f, "s390x", 0)?;
    let prepared = Prepared::for_arch(f, Arch::S390x);
    let mut lowered = lower::lower(&prepared, signatures);
    if let Some(why) = lowered.refused {
        return Err(Error(format!("s390x: @{}: {why}", f.name)));
    }
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The frame (see [`Frame`]). From the frame pointer, down: the float
    // registers saved, then the spills.
    let wrote = |r: &u8| alloc.written & (1 << *r) != 0;
    let saved_floats: Vec<u8> = CALLEE_SAVED_FLOAT.iter().copied().filter(wrote).collect();
    let first_saved = CALLEE_SAVED_INT.iter().copied().find(wrote).unwrap_or(FP);
    let spill_base = -8 * saved_floats.len() as i32;
    let above = 8 * (saved_floats.len() as u32 + alloc.spill_slots);
    // From the stack pointer, up: the area of the callees, the arguments
    // on the stack, the slots.
    let mut off = SAVE_AREA as u64 + lowered.outgoing as u64;
    let mut slot_offsets = vec![];
    let mut slot_places = vec![];
    let mut realign = false;
    let dynamic = f.uses_dynamic_stack();
    if dynamic {
        // Below the spills, from the frame pointer, which is a multiple of 8.
        let mut below = above as u64;
        for &(size, align) in &lowered.slots {
            let place = overalign::place(size, align, 8);
            below = (below + place.bytes as u64).next_multiple_of(8);
            slot_offsets.push(-(below.min(i32::MAX as u64) as i32));
            slot_places.push(place);
        }
        off += below;
    } else {
        // From the stack pointer, brought down to a multiple of 16 for a
        // slot that asks for more than 8 bytes.
        for &(size, align) in &lowered.slots {
            let place = overalign::place(size, align, 16);
            realign |= align > 8;
            off = off.next_multiple_of(place.align as u64);
            slot_offsets.push(off.min(i32::MAX as u64) as i32);
            slot_places.push(place);
            off += place.bytes as u64;
        }
        off = off.next_multiple_of(8) + above as u64;
    }
    let size = i32::try_from(off.next_multiple_of(8))
        .map_err(|_| Error(format!("s390x: @{}: a frame of more than 2 GiB", f.name)))?;
    let outgoing = lowered.outgoing;
    let bare = regalloc::bare(&lowered.code, f, Inst::framed)
        && saved_floats.is_empty()
        && first_saved == FP
        && lowered.slots.is_empty();
    let frame = Frame {
        slot_offsets,
        slot_places,
        dynamic,
        outgoing,
        spill_base,
        saved_floats,
        first_saved,
        size: size as u32,
        realign,
        bare,
    };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        let mut asm = Asm::with_first_form(lowered.code.blocks.len(), forms, first_form.min(1));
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
                // The values are in their registers, or in their spill
                // slots below %r11, 8 bytes each: a smaller integer is in
                // the last bytes of its slot; a `f32`, in the left half of
                // its register, in the first ones (and is not described in
                // the register, which a debugger reads whole).
                map.values(&lowered.values, &alloc, |v, at| {
                    let ty = prepared.func.value_type(v);
                    match at {
                        regalloc::Location::Reg(_) if ty == ryvex_ir::Type::F32 => None,
                        regalloc::Location::Reg(r) => Some(Loc::Reg(dwarf(r) as u16)),
                        regalloc::Location::Slot(k) => {
                            let after = if ty.is_float() { 0 } else { 8 - ty.bytes() as i32 };
                            let (base, off) = frame.place(FrameRef::Spill(k));
                            Some(Loc::Mem(base as u16, off + after))
                        }
                    }
                });
                // The slots of the IR, at their place above the stack pointer,
                // rounded for those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    let (base, off) = frame.place(FrameRef::Slot(k));
                    Slot::new(v, base as u16, off, &frame.slot_places[k as usize])
                }));
                map.frame(Arch::S390x, &asm.cfi);
                map.report(&f.name, asm.code.len());
                let mut unwind = Unwind { cfi: std::mem::take(&mut asm.cfi), ..Unwind::of(&prepared.func) };
                unwind.calls = std::mem::take(&mut asm.calls);
                unwind.finish(asm.code.len());
                unwind.place_pads(&prepared.func, &prepared.order, &asm.block_at);
                let compiled = CompiledFunction {
                    name: f.name.clone(),
                    linkage: f.linkage,
                    code: asm.code,
                    relocs: asm.relocs,
                    align: 8,
                    thumb: false,
                };
                return Ok((compiled, unwind));
            }
            Err(longer) => forms = longer,
        }
    }
}

impl Backend for S390x {
    fn arch(&self) -> Arch {
        Arch::S390x
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]), and after its
    /// functions those of [`ryvex_codegen::s390x_quad`] it calls, for the
    /// `long double` of C.
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table, by an `lgrl` (`R_390_GOTENT`). Calls are `brasl`
    /// (`R_390_PLT32DBL`) in every model.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let signatures = signatures(module);
        let got = ryvex_codegen::pic::through_got_of(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "s390x-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::S390x)
            .map(|f| reuse.unwinding(f, || compile(f, &signatures, 0, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::S390x, &functions, &unwind)?);
        // The functions of the binary128 `long double` the module calls.
        let mut functions = functions;
        functions.extend(ryvex_codegen::s390x_quad::functions(module));
        // The atomic operations it calls.
        functions.extend(helpers::atomics(module));
        // And the addresses of the thread-local variables it reaches.
        functions.extend(helpers::tls_functions(module));
        Ok(Object::of(module, Arch::S390x, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    asm.load_w(Width::X, R2, SP, 0); // argc
    asm.add_imm(R3, SP, 8); // argv
    // The area `main` saves registers in, on a multiple of 16.
    asm.add_imm(SP, SP, -SAVE_AREA);
    asm.and_low(SP, 0xfff0);
    asm.call("main");
    if !main_returns {
        asm.li(R2, 0);
    }
    asm.svc(248); // exit_group
    asm.emit(&Inst::Trap, &NO_FRAME, None);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: asm.relocs,
        align: 8,
        thumb: false,
    }
}

const NO_FRAME: Frame = Frame {
    slot_offsets: vec![],
    slot_places: vec![],
    dynamic: false,
    outgoing: 0,
    spill_base: 0,
    saved_floats: vec![],
    first_saved: FP,
    size: 0,
    realign: false,
    bare: false,
};

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = S390x.compile(&module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start(returns), entry));
    helpers::add_needed(&module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], "_start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::unwind::Cfi;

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
    /// the registers `stmg` saves, `%r15` included; each call is a `brasl`,
    /// the first one unwinds to the landing block, whose code reads the
    /// exception from `%r6`.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile(&f, &Signatures::new(), 0, &|_| false).unwrap();
        let code = &compiled.code;
        // stmg %rN, %r15, 8N(%r15)
        assert_eq!((code[0], code[5], code[1] & 15), (0xeb, 0x24, 15));
        let first = code[1] >> 4;
        let saved: Vec<Cfi> = u.cfi.iter().take_while(|c| c.0 == 6).map(|c| c.1).collect();
        let want: Vec<Cfi> = (first..=SP).map(|r| Cfi::Saved(r, (SAVE_AREA - 8 * r as i32) as u32)).collect();
        assert_eq!(saved, want);
        assert!(first <= 7, "the exception and the selector come in %r6 and %r7");
        // @first, @second, _Unwind_Resume.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((code[c.start as usize], code[c.start as usize + 1] & 15, c.end - c.start), (0xc0, 5, 6));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].cleanup && u.pads[0].clauses == [ryvex_ir::Clause::Catch(None)]);
        assert!(u.pads[0].at > u.calls[0].end && u.pads[0].at <= u.calls[1].start);
        assert_eq!(u.personality.as_deref(), Some("__gxx_personality_v0"));
    }
}
