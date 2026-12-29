//! The MIPS64 backend of RYVEX (the instructions of release 2 with the
//! double-float unit): the n64 calling convention, machine code written
//! word by word, ELF objects and executables without any other tool.
//!
//! Both byte orders of the architecture are targets: `mips64el`
//! ([`Mips64el`], and every function here that takes no byte order) and
//! `mips64` ([`Mips64`], the functions that end in `_in`). They share
//! everything but the order of the bytes of an instruction word and the two
//! instructions that read or write the ends of a misaligned value, which
//! trade places. A 32-bit float passed on the stack lies in the first four
//! bytes of its doubleword in both, an integer fills the doubleword.
//!
//! The code of fixed address (the default) uses no global offset table and
//! no `$gp`. The address of a symbol is written in full in the
//! instructions (`lui`, `daddiu` and shifts, 64 bits) and a call is a `jal`,
//! which reaches the 256 MiB around it. It still follows what
//! position-independent code expects of its callers, and says so in its
//! objects (`EF_MIPS_CPIC` without `EF_MIPS_PIC`): a call through a
//! register leaves the address of the callee in `$t9`, from which such a
//! callee computes its `$gp`; for a `jal` to one, the linker goes through a
//! stub that sets `$t9`; `$gp` is left as it was found, as the n64
//! convention asks. A function of the backend expects nothing in `$t9` or
//! `$gp`. Such objects link with position-independent C code into an
//! executable loaded at a fixed address.
//!
//! Position-independent code ([`ryvex_codegen::pic`], `EF_MIPS_PIC`), for
//! shared libraries and executables of position, is that of n64: a function
//! that reaches a symbol computes `$gp` from its own address, which its
//! caller left in `$t9` (`R_MIPS_GPREL16`, `R_MIPS_SUB` and `R_MIPS_HI16`
//! or `R_MIPS_LO16`, in one record of n64), after saving the caller's; it
//! reads from the global offset table, from `$gp`, the address of a symbol
//! another module may define (`R_MIPS_GOT_DISP`) and the page of the others
//! (`R_MIPS_GOT_PAGE`, `R_MIPS_GOT_OFST`), and calls with `jalr $t9` the
//! address it reads there (`R_MIPS_CALL16`, which the dynamic linker may
//! bind at the first call, or `R_MIPS_GOT_DISP` for a function of the
//! module).
//!
//! Floats follow the encoding of NaN the processors of release 2 have (the
//! legacy one, where the first bit of the fraction of a quiet NaN is 0),
//! which is what a file without `EF_MIPS_NAN2008` announces: the code never
//! depends on it, conversions to integers test for NaN and for the range
//! themselves.
//!
//! An object has the tables of [`ryvex_codegen::unwind`]: the frame address
//! is `$sp` at the entry, then `$fp`; a call covers its delay slot, and a
//! landing block finds the exception in a0 and the selector in a1.
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, counted from the address `bal` gives: at the start of the
//! function when the `switch` is in a loop, for each `bal` takes a place of
//! the processor that guesses where the functions return.

pub mod helpers;
pub mod inst;
pub mod lower;

use inst::*;
use lower::Known;
use ryvex_codegen::overalign;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, RegInfo};
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Cfi, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{ByteOrder, Function, Linkage, Module};

/// The backend for little-endian MIPS64.
pub struct Mips64el;

/// The backend for big-endian MIPS64.
pub struct Mips64;

/// What the allocator may use: values that live across calls go to s0 to s7
/// and f24 to f31; t2 and t3, f20 and f21 are kept for values in memory,
/// at, t8, t9, f22 and f23 for pseudo-instructions, far addresses and calls
/// through a register.
struct Regs;

const INT_REGS: [u8; 20] = {
    let mut r = [0u8; 20];
    r[0] = T0;
    r[1] = T1;
    r[2] = V0;
    r[3] = V1;
    let mut i = 4;
    // a0 to a7, then s0 to s7: the saved ones last.
    while i < 12 {
        r[i] = A0 + (i - 4) as u8;
        i += 1;
    }
    while i < 20 {
        r[i] = S0 + (i - 12) as u8;
        i += 1;
    }
    r
};

const FLOAT_REGS: [u8; 28] = {
    let mut r = [0u8; 28];
    let mut i = 0;
    // f0 to f19, then f24 to f31: the saved ones last.
    while i < 20 {
        r[i] = F0 + i as u8;
        i += 1;
    }
    while i < 28 {
        r[i] = F24 + (i - 20) as u8;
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
            Class::Int => [T2, T3],
            Class::Float | Class::Vector | Class::Wide => [F0 + 20, F0 + 21],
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
/// taken to be all those of the callee, and nothing is known of the
/// alignment of the data it reaches (but what its accesses say).
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    compile_function_in(ByteOrder::Little, f)
}

/// [`compile_function`], for the target of the byte order given.
pub fn compile_function_in(order: ByteOrder, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &Known::default(), 0, order, false, &|_| false)?.0)
}

/// Compiles one function of a module, whose other functions it may call.
pub fn compile_function_of(module: &Module, f: &Function) -> Result<CompiledFunction> {
    compile_function_of_in(ByteOrder::Little, module, f)
}

/// [`compile_function_of`], for the target of the byte order given.
pub fn compile_function_of_in(order: ByteOrder, module: &Module, f: &Function) -> Result<CompiledFunction> {
    Ok(compile(f, &known(module), 0, order, false, &|_| false)?.0)
}

fn known(module: &Module) -> Known<'_> {
    Known {
        signatures: module.functions.iter().map(|f| (f.name.as_str(), f.extra_rets.as_slice())).collect(),
        // That of another definition may be less.
        data_align: module.data.iter().filter(|d| d.linkage.is_final()).map(|d| (d.name.as_str(), d.align)).collect(),
    }
}

/// Compiles one function, every jump between blocks in its long form (the
/// address computed from that of the instruction, an inverted branch over
/// it for a conditional one) rather than in the short one when
/// `first_form` is 1: the form of functions beyond 128 KiB. For tests of
/// the long form on functions of an ordinary size.
#[doc(hidden)]
pub fn compile_function_with_jumps(f: &Function, first_form: u8) -> Result<CompiledFunction> {
    compile_function_with_jumps_in(ByteOrder::Little, f, first_form)
}

/// [`compile_function_with_jumps`], for the target of the byte order given.
#[doc(hidden)]
pub fn compile_function_with_jumps_in(order: ByteOrder, f: &Function, first_form: u8) -> Result<CompiledFunction> {
    Ok(compile(f, &Known::default(), first_form, order, false, &|_| false)?.0)
}

/// Compiles one function; also gives what the unwinder needs to know of it:
/// the rules of its prologue and of its epilogues, its calls and its
/// landing blocks.
///
/// Position-independent code (`pic`, see [`ryvex_codegen::pic`]) follows
/// the conventions of n64 for it: the prologue computes `$gp` from the
/// address of the function, which every caller leaves in `$t9`
/// (`R_MIPS_GPREL16`, `R_MIPS_SUB` and `R_MIPS_HI16` or `R_MIPS_LO16`,
/// against the function), and saves the caller's; the address of a symbol
/// for which `got` is true is read from the global offset table
/// (`R_MIPS_GOT_DISP`), the others are their page and their offset in it
/// (`R_MIPS_GOT_PAGE`, `R_MIPS_GOT_OFST`); calls are `jalr $t9`, the
/// address read from the table (`R_MIPS_CALL16` for a function another
/// module may define, `R_MIPS_GOT_DISP` for the others).
fn compile(
    f: &Function,
    known: &Known,
    first_form: u8,
    order: ByteOrder,
    pic: bool,
    got: &dyn Fn(&str) -> bool,
) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "MIPS64", false)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The operations on bits the processor has no instruction for (`ctz`).
    let f = &*ryvex_codegen::bits::expand(f, false, &|op, _| op != ryvex_ir::UnOp::Ctz);
    // The roundings of floats the processor has no instruction for (none).
    let f = &*ryvex_codegen::rounding::expand(f, &|_, _| false);
    // `madd.d` of MIPS64 Release 2 rounds the product: `fma` is called.
    let f = &*ryvex_codegen::fma::expand(f, &|_| false);
    ryvex_codegen::results::refuse_convs(f, "MIPS64", &[])?;
    ryvex_codegen::results::refuse(f, "MIPS64", |types, _| lower::result_regs(types).is_some())?;
    let prepared = Prepared::for_arch(f, if order == ByteOrder::Big { Arch::Mips64 } else { Arch::Mips64el });
    let mut lowered = lower::lower(&prepared, known);
    // Position-independent code: what reads the global offset table.
    let mut reads_got = false;
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        match inst {
            Inst::LeaSym { dst, sym } if pic && got(sym) => {
                *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
            }
            Inst::CallSym { sym, args, rets } if pic && got(sym) => {
                let (sym, args, rets) = (std::mem::take(sym), std::mem::take(args), std::mem::take(rets));
                *inst = Inst::CallGot { sym, args, rets };
            }
            _ => {}
        }
        reads_got |= pic
            && matches!(inst, Inst::LeaSym { .. } | Inst::LoadGot { .. } | Inst::CallSym { .. } | Inst::CallGot { .. });
    }
    let alloc = regalloc::allocate(&Regs, &mut lowered.code);
    let skipped = inst::repeat_heads(&mut lowered.code.blocks);
    // The frame, below fp (the stack pointer at the entry): ra, the caller's
    // fp, saved registers ($gp first when the function sets it), slots,
    // spills; the outgoing arguments at the bottom.
    let saved: Vec<u8> = reads_got
        .then_some(GP)
        .into_iter()
        .chain(CALLEE_SAVED.iter().copied().filter(|&r| alloc.written & (1 << r) != 0))
        .collect();
    // fp is aligned to 16 (the stack pointer of the entry, less the home of
    // the variable arguments, a multiple of 16): a slot aligned beyond has
    // its address rounded in the bytes it keeps.
    overalign::check_frame(
        "MIPS64",
        &f.name,
        &lowered.slots,
        alloc.spill_slots,
        lowered.outgoing,
        overalign::FRAME_LIMIT,
    )?;
    let mut off = -16 - 8 * saved.len() as i32;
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
    // Memory taken from the stack is above the outgoing arguments, which
    // keep $sp aligned to 16.
    let outgoing = if f.uses_dynamic_stack() { lowered.outgoing.next_multiple_of(16) } else { lowered.outgoing };
    let size = ((-off) as u32 + outgoing).next_multiple_of(16);
    let home = f.stack_args().unwrap_or(0).next_multiple_of(16);
    let bare = regalloc::bare(&lowered.code, f, Inst::framed) && saved.is_empty() && lowered.slots.is_empty();
    let mut frame = Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home, pic, bare };

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    loop {
        // The longest jumps write $ra.
        frame.bare &= first_form == 0 && forms.iter().all(|&form| form == 0);
        let mut asm = Asm::with_first_form(order, lowered.code.blocks.len(), forms, first_form.min(1));
        if !frame.bare {
            // Prologue. The frame address (CFA) is $sp at the entry, $sp + 16
            // after the first instruction, then $fp: $ra and $fp are saved at
            // CFA - 8 and CFA - 16, the other registers below. In a variadic
            // function, the CFA is above the home of its register arguments,
            // and each of these places as many bytes further below it.
            let (home, top) = (frame.home, 16 + frame.home);
            asm.addi(SP, SP, -(top as i32));
            asm.rule(Cfi::DefCfaOffset(top));
            asm.store_w(Width::X, RA, SP, 8);
            asm.rule(Cfi::Saved(RA, 8 + home));
            asm.store_w(Width::X, FP, SP, 0);
            asm.rule(Cfi::Saved(FP, top));
            asm.addi(FP, SP, 16);
            asm.rule(Cfi::DefCfa(FP, home));
            asm.sub_sp(frame.size as i64 - 16);
            for (i, &r) in frame.saved.iter().enumerate() {
                let w = if r >= F0 { Width::D } else { Width::X };
                asm.store_w(w, r, FP, Frame::saved_offset(i));
                asm.rule(Cfi::Saved(r, home + (-Frame::saved_offset(i)) as u32));
            }
        }
        if reads_got {
            asm.gp_from_t9(&f.name);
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
                // $0 to $31, then $f0 to $f31), or in their spill slots
                // below $fp, 8 bytes each: a smaller value is in the last
                // bytes of its slot on big-endian. An `f32` is in the low
                // half of its register (the FPU of n64 has registers of 64
                // bits, FR=1), which a debugger reads for a value of 4 bytes
                // in it, and which a float register spilled whole puts
                // where a smaller integer is.
                map.values(&lowered.values, &alloc, |v, at| {
                    let ty = prepared.func.value_type(v);
                    match at {
                        regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                        regalloc::Location::Slot(k) => {
                            let after = if order == ByteOrder::Big { 8 - ty.bytes() as i32 } else { 0 };
                            Some(Loc::Mem(FP as u16, frame.offset(FrameRef::Spill(k)) + after))
                        }
                    }
                });
                // The slots of the IR, at their place below fp, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(v, FP as u16, frame.offset(FrameRef::Slot(k)), &frame.slot_places[k as usize])
                }));
                map.frame(if order == ByteOrder::Big { Arch::Mips64 } else { Arch::Mips64el }, &asm.cfi);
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
                    align: 4,
                    thumb: false,
                };
                return Ok((compiled, unwind));
            }
            Err(longer) => forms = longer,
        }
    }
}

/// The object of a module for one of the two targets: after the data of
/// the module, the unwinding tables of its functions (see
/// [`ryvex_codegen::unwind`]).
fn object(arch: Arch, module: &Module) -> Result<Object> {
    let lowered = ryvex_codegen::weak::addresses_in_memory(module);
    let module = &*lowered;
    let known = known(module);
    let backend = if arch == Arch::Mips64 { "mips64-linux" } else { "mips64el-linux" };
    let reuse = ryvex_codegen::reuse::Reuse::new(module, backend);
    let pic = ryvex_codegen::pic::current().model.is_relocatable();
    let got = ryvex_codegen::pic::through_got_of(module);
    let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, arch)
        .map(|f| reuse.unwinding(f, || compile(f, &known, 0, arch.byte_order(), pic, &got)))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let mut data = module.data.clone();
    data.extend(ryvex_codegen::unwind::tables(arch, &functions, &unwind)?);
    // The atomic operations it calls.
    let mut functions = functions;
    functions.extend(helpers::atomics(arch.byte_order(), module));
    // And the addresses of the thread-local variables it reaches.
    functions.extend(helpers::tls_functions(arch.byte_order(), module));
    Ok(Object::of(module, arch, ryvex_codegen::Os::Linux, functions, data))
}

impl Backend for Mips64el {
    fn arch(&self) -> Arch {
        Arch::Mips64el
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Mips64el, module)
    }
}

impl Backend for Mips64 {
    fn arch(&self) -> Arch {
        Arch::Mips64
    }

    fn compile(&self, module: &Module) -> Result<Object> {
        object(Arch::Mips64, module)
    }
}

/// The name of the entry of an executable, as the linkers of the
/// architecture look for it.
pub const START: &str = "__start";

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    start_in(ByteOrder::Little, main_returns)
}

/// [`start`], for the target of the byte order given.
pub fn start_in(order: ByteOrder, main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(order, 0, vec![]);
    asm.load_w(Width::X, A0, SP, 0); // argc
    asm.addi(A1, SP, 8); // argv
    // The stack pointer on a multiple of 16.
    asm.alu_imm(ImmOp::Dsrl, SP, SP, 4);
    asm.alu_imm(ImmOp::Dsll, SP, SP, 4);
    asm.mv(FP, ZERO); // no caller frame
    asm.call("main");
    asm.mv(A0, if main_returns { V0 } else { ZERO });
    asm.li(V0, 5205); // exit_group
    asm.word(SYSCALL);
    asm.word(BREAK);
    CompiledFunction {
        name: START.into(),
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
    compile_executable_in(ByteOrder::Little, module)
}

/// [`compile_executable`], for the target of the byte order given.
pub fn compile_executable_in(order: ByteOrder, module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let arch = if order == ByteOrder::Big { Arch::Mips64 } else { Arch::Mips64el };
    let mut obj = object(arch, &module)?;
    obj.functions.insert(0, ryvex_codegen::runtime::start_calling(start_in(order, returns), entry));
    helpers::add_needed(order, &module, &mut obj)?;
    ryvex_codegen::elf::link_executable(&[obj], START)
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

    /// A variadic function: the 64 bytes at the bottom of its frame hold
    /// its register arguments, below those of the stack. Two of its values
    /// live across a call, in saved registers.
    const VARIADIC: &str = "fn @variadic(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = stackargs 64
  store v1, v2
  v3:i64 = call @first(v0)
  v4:i64 = add v3, v0
  v5:i64 = add v4, v1
  ret v5
}";

    /// The rule of each register the prologue of a variadic function saves
    /// is where its store puts it: the frame address (CFA) is 64 bytes above
    /// $fp there.
    #[test]
    fn the_saved_registers_of_a_variadic_function() {
        let f = ryvex_ir::parse::function(VARIADIC).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let (compiled, u) = compile(&f, &Known::default(), 0, order, false, &|_| false).unwrap();
            assert_eq!(u.cfi[3], (16, Cfi::DefCfa(FP, 64)));
            let mut saved = 0;
            for &(at, rule) in &u.cfi[4..] {
                let Cfi::Saved(r, below) = rule else { break };
                // `sd r, offset($fp)`, just before the rule.
                let w = order.read(&compiled.code[at as usize - 4..at as usize]) as u32;
                assert_eq!((w >> 26, (w >> 21) & 31, (w >> 16) & 31), (0x3f, FP as u32, r as u32));
                assert_eq!(w as u16 as i16 as i32, 64 - below as i32, "register {r}");
                saved += 1;
            }
            assert!(saved >= 2, "{:?}", u.cfi);
        }
    }

    /// What the unwinder is told of a function, checked against its code,
    /// in both byte orders: each call is a `jal` and the `nop` of its delay
    /// slot, the first one unwinds to the landing block.
    #[test]
    fn calls_and_landing_blocks() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let (compiled, u) = compile(&f, &Known::default(), 0, order, false, &|_| false).unwrap();
            let word = |at: u32| order.read(&compiled.code[at as usize..at as usize + 4]) as u32;
            // @first, @second, _Unwind_Resume.
            assert_eq!(u.calls.len(), 3);
            for c in &u.calls {
                assert_eq!((word(c.start) >> 26, word(c.start + 4), c.end - c.start), (3, 0, 8));
            }
            assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
            assert_eq!(u.pads.len(), 1);
            assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at <= u.calls[1].start);
            assert_eq!(
                u.cfi[..4],
                [
                    (4, Cfi::DefCfaOffset(16)),
                    (8, Cfi::Saved(RA, 8)),
                    (12, Cfi::Saved(FP, 16)),
                    (16, Cfi::DefCfa(FP, 0))
                ]
            );
        }
    }

    /// The `i32` of C come extended, those of the others are extended here.
    #[test]
    fn words_of_c_are_extended_already() {
        use ryvex_codegen::cpu::{Features, with};
        let alone = "fn @f(i32) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:i64 = sext v0\n  ret v1\n}";
        let result = "fn @f() -> i64 {\nb0:\n  v0:i32 = call @g()\n  v1:i64 = sext v0\n  ret v1\n}";
        let apart = alone.replace("i64 {", "i64 cpu \"baseline\" {");
        let extended = |text: &str| {
            let code = compile_function(&ryvex_ir::parse::function(text).unwrap()).unwrap().code;
            let words = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
            // sll rd, rt, 0
            words.filter(|&w| w != 0 && w & 0xffe0_07ff == 0).count()
        };
        assert_eq!([alone, result, &apart].map(extended), [1, 1, 1]);
        with(Features::EXTENDED_WORDS, || assert_eq!([alone, result, &apart].map(extended), [0, 0, 1]));
    }
}
