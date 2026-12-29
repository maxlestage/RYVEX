//! The RISC-V 64 backend of RYVEX (RV64GC): the LP64D calling convention,
//! machine code written instruction by instruction, ELF objects and
//! executables without any other tool.
//!
//! An instruction that has a form of 16 bits takes it, as clang writes the
//! code of Linux, but for a processor without them (`-march=rv64g`,
//! [`ryvex_codegen::cpu::compressed`]).
//!
//! A `switch` of many cases close to each other jumps through a table of
//! distances after the code ([`ryvex_codegen::switches`]), without a
//! relocation, whose address is that of an `auipc` plus an offset.

pub mod asm;
pub mod frame;
pub mod helpers;
pub mod inst;
pub mod lower;
pub mod regs;

use inst::*;
use regs::Regs;
use ryvex_codegen::frame::Moves;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc;
use ryvex_codegen::srcmap::{Loc, Recorder, Slot};
use ryvex_codegen::unwind::{Pad, Unwind};
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Result};
use ryvex_ir::{Function, Linkage, Module};

pub struct Rv64;

/// What RISC-V wants of its accesses: each aligned on its size. One that
/// only hints its alignment (the `memarg` of WebAssembly) is taken whole:
/// Linux takes a misaligned access, slowly, and an aligned one is the
/// rule, as Cranelift has it.
const UNALIGNED: ryvex_codegen::unaligned::Target = ryvex_codegen::unaligned::Target {
    order: ryvex_ir::ByteOrder::Little,
    ptr: 8,
    int_most: 8,
    float_most: 8,
    hints: false,
};

/// Compiles one function.
pub fn compile_function(f: &Function) -> Result<CompiledFunction> {
    Ok(compile_function_unwind(f, &|_| false)?.0)
}

/// As [`compile_function`]; also gives what the unwinder needs to know of
/// the function: the rules that find the frame of its caller at each
/// instruction of the prologue and of the epilogues, its calls and its
/// landing blocks.
///
/// The frame ([`frame`]) is reached from sp, but from s0 where the body
/// moves sp.
///
/// The address of a symbol for which `got` is true is read from the global
/// offset table (position-independent code, see [`ryvex_codegen::pic`]).
fn compile_function_unwind(f: &Function, got: &dyn Fn(&str) -> bool) -> Result<(CompiledFunction, Unwind)> {
    let f = &*ryvex_codegen::asm::barriers(f, "RISC-V 64", true)?;
    let f = &*ryvex_codegen::prepare::without_vectors(f)?;
    // The accesses the IR knows to be misaligned, split as clang splits
    // them without `+unaligned-scalar-mem` (Linux emulates them, slowly).
    let f = &*ryvex_codegen::unaligned::expand(f, UNALIGNED);
    // The operations on bits, which the base processor has no instruction for.
    let f = &*ryvex_codegen::bits::expand(f, false, &|_, _| false);
    ryvex_codegen::results::refuse_convs(f, "RISC-V", &[])?;
    ryvex_codegen::results::refuse(f, "RISC-V 64", |types, _| lower::result_regs(types).is_some())?;
    let prepared = Prepared::for_arch(f, Arch::Riscv64);
    asm::check(&prepared.func, false)?;
    let mut lowered = lower::lower(&prepared);
    for inst in lowered.code.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && got(sym)
        {
            *inst = Inst::LoadGot { dst: *dst, sym: std::mem::take(sym) };
        }
    }
    let alloc = regalloc::allocate(&Regs::of(&prepared.func), &mut lowered.code);
    let mut skipped = inst::repeat_heads(&mut lowered.code.blocks);
    inst::straighten(&mut lowered.code.blocks, &mut skipped);
    let frame =
        frame::of(&prepared.func, "RISC-V 64", &lowered.slots, &lowered.slot_values, lowered.outgoing, &alloc, false)?;

    // Written again with longer jumps while some do not reach.
    let mut forms = vec![];
    let mut gotos = Default::default();
    loop {
        let mut asm = Asm::new(lowered.code.blocks.len(), forms);
        asm.gotos = gotos;
        asm.unwind = Unwind::of(&prepared.func);
        asm.enter(&frame);
        let mut map = Recorder::new();
        for (bi, block) in lowered.code.blocks.iter().enumerate() {
            asm.block_at[bi] = asm.code.len();
            let next = (bi + 1..skipped.len()).find(|&b| !skipped[b]);
            if skipped[bi] {
                (0..=block.insts.len()).for_each(|i| map.at(block, i, asm.code.len()));
                continue;
            }
            for (i, inst) in block.insts.iter().enumerate() {
                map.at(block, i, asm.code.len());
                asm.emit(inst, &frame, next);
            }
            map.at(block, block.insts.len(), asm.code.len());
        }
        let finished = asm.finish();
        let settled = asm.gotos.settled(&asm.block_at);
        match finished {
            Ok(()) if settled => {
                // The values are in their registers (the numbers of DWARF:
                // x0 to x31, then f0 to f31), or in their spill slots.
                map.values(&lowered.values, &alloc, |_, at| match at {
                    regalloc::Location::Reg(r) => Some(Loc::Reg(r as u16)),
                    regalloc::Location::Slot(k) => {
                        Some(Loc::Mem(frame.base(SP, S0) as u16, frame.offset(FrameRef::Spill(k))))
                    }
                });
                // The slots of the IR, at their place in the frame, rounded for
                // those aligned beyond the frame.
                map.slots(lowered.slot_values.iter().map(|&(k, v)| {
                    Slot::new(
                        v,
                        frame.base(SP, S0) as u16,
                        frame.offset(FrameRef::Slot(k)),
                        &frame.slot_places[k as usize],
                    )
                }));
                map.frame(Arch::Riscv64, &asm.unwind.cfi);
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
                    align: asm.align,
                    thumb: false,
                };
                return Ok((compiled, unwind));
            }
            Ok(()) => forms = asm.forms(),
            Err(longer) => forms = longer,
        }
        gotos = asm.gotos;
    }
}

impl Backend for Rv64 {
    fn arch(&self) -> Arch {
        Arch::Riscv64
    }

    /// The object has, after the data of the module, the unwinding tables
    /// of its functions (see [`ryvex_codegen::unwind`]).
    ///
    /// Position-independent code ([`ryvex_codegen::pic`]) reads the address
    /// of each symbol that another module may define from the global offset
    /// table: an `auipc` to its entry (`R_RISCV_GOT_HI20`) and an `ld`.
    /// Calls are `R_RISCV_CALL_PLT` in every model.
    fn compile(&self, module: &Module) -> Result<Object> {
        let lowered = ryvex_codegen::weak::addresses_in_memory(module);
        let module = &*lowered;
        let got = ryvex_codegen::pic::through_got_of(module);
        let reuse = ryvex_codegen::reuse::Reuse::new(module, "riscv64-linux");
        let (functions, unwind): (Vec<_>, Vec<_>) = ryvex_codegen::prepare::compiled(module, Arch::Riscv64)
            .map(|f| reuse.unwinding(f, || compile_function_unwind(f, &got)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let mut data = module.data.clone();
        data.extend(ryvex_codegen::unwind::tables(Arch::Riscv64, &functions, &unwind)?);
        // The addresses of the thread-local variables it reaches.
        let mut functions = functions;
        functions.extend(helpers::tls_functions(module));
        // The atomic operations it calls.
        functions.extend(helpers::atomics(module));
        // The canary of the stack protector, if it is read.
        if ryvex_codegen::stack_protector::needs_guard_function(module) {
            functions.push(helpers::stack_guard());
        }
        Ok(Object::of(module, Arch::Riscv64, ryvex_codegen::Os::Linux, functions, data))
    }
}

/// The entry of an executable: calls `main(argc, argv)`, then exits with
/// what it returned.
pub fn start(main_returns: bool) -> CompiledFunction {
    let mut asm = Asm::new(0, vec![]);
    asm.load_w(Width::X, A0, SP, 0); // ld a0, 0(sp): argc
    asm.addi(A1, SP, 8); // argv
    asm.word(enc_i(0x13, SP, 7, SP, -16)); // andi sp, sp, -16
    asm.addi(S0, ZERO, 0); // no caller frame
    let call_at = asm.code.len() as u32;
    asm.far(RA, RA); // auipc ra, 0; jalr ra, 0(ra)
    if !main_returns {
        asm.addi(A0, ZERO, 0);
    }
    asm.addi(A7, ZERO, 94); // exit_group
    asm.word(ECALL);
    asm.word(UNIMP);
    CompiledFunction {
        name: "_start".into(),
        linkage: Linkage::Export,
        code: asm.code,
        relocs: vec![ryvex_codegen::CodeReloc {
            offset: call_at,
            kind: ryvex_codegen::RelocKind::RvCall,
            symbol: "main".into(),
            addend: 0,
        }],
        align: 4,
        thumb: false,
    }
}

/// Compiles a module that defines `main` into a static Linux executable.
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    let mut module = module.clone();
    ryvex_codegen::runtime::link_into(&mut module)?;
    let entry = ryvex_codegen::runtime::add_startup(&mut module, 8)?;
    let main = module.function("main").ok_or_else(|| ryvex_codegen::Error("no main function".into()))?;
    let returns = main.ret.is_some();
    let mut obj = Rv64.compile(&module)?;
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

    /// What the unwinder is told of a function besides its frame
    /// ([`frame`]): each call has its instructions, the one that may unwind
    /// has its landing block, and each return has its rules.
    #[test]
    fn the_calls_of_the_unwinder() {
        let f = ryvex_ir::parse::function(GUARDED).unwrap();
        ryvex_ir::verify::function(&f).unwrap();
        let (compiled, u) = compile_function_unwind(&f, &|_| false).unwrap();
        let word = |at: u32| u32::from_le_bytes(compiled.code[at as usize..at as usize + 4].try_into().unwrap());
        // The two returns are one, in the middle of the function.
        let count = |what: &dyn Fn(&Cfi) -> bool| u.cfi.iter().filter(|c| what(&c.1)).count();
        assert_eq!(count(&|c| matches!(c, Cfi::DefCfaOffset(0))), 1, "{:?}", u.cfi);
        assert_eq!(count(&|c| matches!(c, Cfi::Remember)), 1);
        assert_eq!(count(&|c| matches!(c, Cfi::Restore)), 1);
        // The calls, in the order of the code: auipc ra; jalr ra.
        assert_eq!(u.calls.len(), 3);
        for c in &u.calls {
            assert_eq!((word(c.start), word(c.start + 4), c.end), (0x0000_0097, 0x0000_80e7, c.start + 8));
        }
        assert_eq!(u.calls.iter().map(|c| c.pad).collect::<Vec<_>>(), [Some(0), None, None]);
        assert_eq!(u.pads.len(), 1);
        assert!(u.pads[0].at >= u.calls[0].end && u.pads[0].at < u.calls[1].start, "{:?}", u.pads);
    }

    /// A function has the frame it needs: none, one for what it saves and
    /// its slots, and the frame pointer only where the stack moves or the
    /// code keeps it.
    #[test]
    fn frames_have_what_they_need() {
        let add = "fn @f(i64, i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
                   v2:i64 = add v0, v1\n  ret v2\n}";
        let call = "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = call @g(v0)\n  \
                    v2:i64 = add v1, v1\n  ret v2\n}";
        let alloca = "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = alloca v0, 16\n  \
                      v2:i64 = load v1\n  ret v2\n}";
        let saved = |text: &str, keep: bool| {
            let _scope = ryvex_codegen::frame_pointer::scoped(keep);
            let f = ryvex_ir::parse::function(text).unwrap();
            let (c, unwind) = compile_function_unwind(&f, &|_| false).unwrap();
            let register = |rule: &Cfi| if let Cfi::Saved(r, _) = *rule { Some(r) } else { None };
            let saved: Vec<u8> = unwind.cfi.iter().filter_map(|(_, rule)| register(rule)).collect();
            (saved, unwind.cfi.is_empty(), c.code.len())
        };
        let (none, no_rule, len) = saved(add, false);
        assert!(none.is_empty() && no_rule && len <= 8, "{len}");
        assert_eq!(saved(call, false).0, [RA]);
        assert_eq!(saved(alloca, false).0, [RA, S0]);
        for f in [add, call, alloca] {
            assert_eq!(saved(f, true).0, [RA, S0]);
        }
    }

    /// The instructions of a function of 16 bits (or the first half of the
    /// others), compiled alone.
    fn code(text: &str) -> Vec<u16> {
        let code = compile_function(&ryvex_ir::parse::function(text).unwrap()).unwrap().code;
        let (mut out, mut at) = (vec![], 0);
        while at < code.len() {
            out.push(u16::from_le_bytes([code[at], code[at + 1]]));
            at += if code[at] & 3 == 3 { 4 } else { 2 };
        }
        out
    }

    /// The branch of a choice goes over the copy, without a jump: the block
    /// of an edge whose copies are of a register to itself is not written.
    #[test]
    fn edges_without_copies_have_no_jump() {
        let max = "fn @f(i64, i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
                   v2:i8 = icmp sgt v0, v1\n  br v2, b1, b2\nb1:\n  jump b2\nb2:\n  \
                   v3:i64 = phi [b1: v0], [b0: v1]\n  ret v3\n}";
        let chosen = "fn @f(i64, i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
                      v2:i8 = icmp sgt v0, v1\n  v3:i64 = select v2, v0, v1\n  ret v3\n}";
        for text in [max, chosen] {
            let code = code(text);
            assert!(code.len() <= 4, "{code:x?}");
            assert_eq!(code[0] & 0x7f, 0x63, "a branch: {code:x?}");
        }
    }

    /// The returns of a function that restores several registers jump to the
    /// first one.
    #[test]
    fn returns_share_what_they_restore() {
        let returns = |kept: i32| {
            let mut text = String::from("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n");
            (1..=kept).for_each(|i| text += &format!("  v{i}:i64 = call @g(v0)\n"));
            text += "  v20:i64 = call @g(v0)\n";
            for b in 0..3 {
                text += &format!("  v{}:i8 = icmp eq v20, v{}\n  br v{0}, b{}, b{}\n", 30 + b, b % 2, 4 + b, b + 1);
                text += &format!("b{}:\n", b + 1);
            }
            text += "  ret v0\n";
            for b in 0..3 {
                text += &format!("b{}:\n  v{}:i64 = call @g(v20)\n", 4 + b, 40 + 10 * b);
                (1..=kept).for_each(|i| {
                    let v = 40 + 10 * b + i;
                    text += &format!("  v{v}:i64 = add v{}, v{i}\n", v - 1)
                });
                text += &format!("  ret v{}\n", 40 + 10 * b + kept);
            }
            text += "}";
            code(&text).iter().filter(|&&i| i == 0x8082).count()
        };
        assert_eq!(returns(4), 1);
        // Two for one that restores ra alone.
        let small = "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  br v0, b1, b2\nb1:\n  \
                     v1:i64 = call @g(v0)\n  ret v1\nb2:\n  ret v0\n}";
        assert_eq!(code(small).iter().filter(|&&i| i == 0x8082).count(), 2);
    }

    /// The `i32` of C come extended, those of the others are extended here.
    #[test]
    fn words_of_c_are_extended_already() {
        use ryvex_codegen::cpu::{Features, with};
        let alone = "fn @f(i32) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:i64 = sext v0\n  ret v1\n}";
        let result = "fn @f() -> i64 {\nb0:\n  v0:i32 = call @g()\n  v1:i64 = sext v0\n  ret v1\n}";
        let pair =
            "fn @f() -> i64 {\nb0:\n  v0:f32 = call @g()\n  v2:i32 = result v0, 1\n  v1:i64 = sext v2\n  ret v1\n}";
        let apart = alone.replace("i64 {", "i64 cpu \"baseline\" {");
        let extended = |text: &str| code(text).iter().filter(|&&i| i & 0xe003 == 0x2001).count();
        for text in [alone, result, pair, &apart] {
            assert_eq!(extended(text), 1, "{text}");
        }
        with(Features::EXTENDED_WORDS, || {
            assert_eq!([alone, result, pair, &apart].map(extended), [0, 0, 1, 1]);
        });
    }

    #[test]
    fn the_tables_of_an_object() {
        let mut m = ryvex_ir::parse::module("fn @plain() {\nb0:\n  ret\n}").unwrap();
        m.functions.push(ryvex_ir::parse::function(GUARDED).unwrap());
        let obj = Rv64.compile(&m).unwrap();
        let names: Vec<&str> = obj.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["__ryvex_eh_frame", "GCC_except_table1", "DW.ref.__gxx_personality_v0"]);
    }
}
