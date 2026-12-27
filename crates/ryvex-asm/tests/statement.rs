//! The statements of the IR made ready for a backend: the constraints read,
//! the registers given, the operands written in the text, and what is
//! refused.

use ryvex_asm::Machine::{self, Aarch64, I686, Riscv32, Riscv64, X86_64};
use ryvex_asm::assign::{Clobber, Pool, Reg, clobber};
use ryvex_asm::statement::{Statement, Target, prepare};
use ryvex_asm::template::{Operand, dialect, expand};
use ryvex_asm::{assemble, constraints};
use ryvex_codegen::cpu::{Features, with};
use ryvex_ir::{AsmClass, AsmConstant, AsmPlace, Inst, parse, verify};

/// Four registers of each kind, so that the tests run out of them.
fn target(machine: Machine) -> Target<'static> {
    let (ints, reserved): (&[u8], &[u8]) = match machine {
        X86_64 | I686 => (&[0, 1, 2, 3], &[5]),
        Aarch64 => (&[8, 9, 10, 11], &[29]),
        Riscv64 | Riscv32 => (&[5, 6, 10, 11], &[0, 3, 4, 8]),
    };
    Target { machine, pool: Pool { ints, vectors: &[0, 1, 2, 3] }, reserved, frame: !machine.is_riscv(), symbols: true }
}

/// Reads the statement of a function of three integers, whose slot is `v4`.
fn read(machine: Machine, asm: &str) -> Result<Statement, String> {
    let text = format!(
        "data mut @word align 4 = zeroes 4
fn @f(ptr, i32, i32) {{
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = param 2
  v3:i32 = iconst -7
  v4:ptr = slot 16, 8
  v5:ptr = addr @word
  v6:f64 = fconst 1.5
  {asm}
  ret
}}
"
    );
    let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let f = &m.functions[0];
    let found = f.blocks[0].insts.iter().find_map(|&v| match f.inst(v) {
        Inst::Asm(asm) => Some(asm),
        _ => None,
    });
    prepare(&target(machine), f, found.expect("a statement"))
}

/// The bytes of a statement, a slot being at 32 from the stack pointer, and
/// those of the text it must be.
fn same(machine: Machine, asm: &str, text: &str) {
    let base = match machine {
        X86_64 | I686 => 4,
        Aarch64 => 31,
        Riscv64 | Riscv32 => 2,
    };
    let code = read(machine, asm).unwrap_or_else(|e| panic!("{asm}: {e}")).encode(0, &|_| (base, 32)).unwrap();
    let wanted = assemble(machine, false, text, 0).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(code.bytes, wanted.bytes, "{asm}\nis not\n{text}");
    let names = |c: &ryvex_asm::Code| c.relocs.iter().map(|r| r.symbol.clone()).collect::<Vec<_>>();
    assert_eq!(names(&code), names(&wanted), "{asm}");
}

fn refused(machine: Machine, asm: &str, why: &str) {
    let e = read(machine, asm).expect_err(asm);
    assert!(e.contains(why), "{asm}: {e}");
}

#[test]
fn operands_are_written_in_the_text() {
    // An input may have the register of an output, but of one written early.
    same(X86_64, "v7:i32 = asm \"addl %1, %0\" [out i32 r, in r v1]", "addl %eax, %eax");
    same(X86_64, "v7:i32 = asm \"addl %1, %0\" [out early i32 r, in r v1]", "addl %ecx, %eax");
    // A tied output is read, and shares its register with no other input.
    same(X86_64, "v7:i32 = asm \"addl %1, %0\" [out i32 r, in r v1, tied 0 v2]", "addl %ecx, %eax");
    // The registers clobbered go to no operand.
    same(X86_64, "v7:i32 = asm \"movl %1, %0\" [out i32 r, in r v1] clobber [\"eax\", \"rcx\"]", "movl %edx, %edx");
    // Named registers, the names of the parts of one.
    same(
        X86_64,
        "asm volatile \"movb %b0, %h0; movw %w0, %w1; movq %q1, %q0\" [in \"rax\" v1, in r v2]",
        "movb %al, %ah; movw %ax, %cx; movq %rcx, %rax",
    );
}

#[test]
fn memory_and_constants_are_written_in_the_text() {
    // The slots of the frame, at their place; another address, in a register
    // of no output; a symbol.
    same(X86_64, "v7:i32 = asm \"movl %1, %0\" [out i32 r, mem v4+4]", "movl 36(%rsp), %eax");
    same(X86_64, "v7:i32 = asm \"movl %1, %0\" [out i32 r, mem v0+4]", "movl 4(%rcx), %eax");
    same(X86_64, "asm volatile \"movl %0, %1\" [in constant v3, mem v4]", "movl $-7, 32(%rsp)");
    same(X86_64, "asm volatile \"addl $%n0, %1; push $%c0\" [in constant v3, mem v4]", "addl $7, 32(%rsp); push $-7");
    same(X86_64, "asm volatile \"incl %a0\" [in constant v5]", "incl word(%rip)");
    same(I686, "asm volatile \"incl %a0\" [in constant v5]", "incl word");
    same(Aarch64, "v7:i32 = asm \"ldr %w0, %1\" [out i32 r, mem v4+4]", "ldr w8, [sp, #36]");
    same(Aarch64, "v7:i32 = asm \"ldr %w0, %1\" [out i32 r, mem v0]", "ldr w8, [x9]");
    same(Aarch64, "v7:i32 = asm \"mov %w0, %1\" [out i32 r, in constant v3]", "mov w8, #-7");
    same(Aarch64, "v7:f64 = asm \"fneg %d0, %d1\" [out f64 x, in x v6]", "fneg d0, d0");
}

#[test]
fn operands_of_risc_v() {
    for m in [Riscv64, Riscv32] {
        same(m, "v7:i32 = asm \"add %0, %1, %2\" [out early i32 r, in r v1, in r v2]", "add t0, t1, a0");
        same(m, "asm volatile \"add%i1 %0, %0, %1\" [in r v1, in constant v3]", "addi t0, t0, -7");
        same(m, "asm volatile \"add%i1 %0, %z0, %1\" [in r v1, in r v2]", "add t0, t0, t1");
        same(m, "v7:i32 = iconst 0\n  asm volatile \"sw %z1, %0\" [mem v4+4, in constant v7]", "sw zero, 4(t0)");
        same(m, "asm volatile \"sw %z1, %0\" [mem v0+8, in r v1]", "sw t1, 8(t0)");
        same(
            m,
            "asm volatile \".insn r 0x33, 0, 0, x%N0, x%N1, x0\" [in \"a0\" v1, in \"x17\" v2]",
            ".option norvc\nadd a0, a7, zero",
        );
        same(m, "asm volatile \"la t2, %0; call %1\" [in constant v5, in constant v5]", "la t2, word; call word");
        same(m, "v7:f64 = asm \"fneg.d %0, %1\" [out f64 x, in x v6]", "fneg.d ft0, ft0");
        // In a function of instructions of 16 bits, and in one of 32, where
        // one of 16 is followed by one that does nothing.
        same(m, "v7:i32 = asm \"add %0, %0, 3\" [out i32 q]", "c.addi a0, 3");
        same(m, "v7:i32 = asm \"c.li %0, 3\" [out i32 q]", "c.li a0, 3");
        with(Features::NO_C, || {
            let whole = ".option rvc\nli a0, 3\nc.nop";
            same(m, "v7:i32 = asm \".option rvc; c.li %0, 3\" [out i32 q]", whole);
            same(m, "v7:i32 = asm \"add %0, %0, 3\" [out i32 q]", ".option norvc\naddi a0, a0, 3");
            refused(m, "asm volatile \"c.nop\" []", "zca");
        });
        refused(m, "asm volatile \"nop\" [in \"zero\" v1]", "zero");
        refused(m, "v7:i32 = asm \"nop\" [out i32 \"x8\"]", "s0");
        refused(m, "asm volatile \"nop\" [] clobber [\"tp\"]", "tp");
        refused(m, "asm volatile \"mv t0, %b0\" [in r v1]", "%b0");
        refused(m, "asm volatile \"mv t0, %1\" [in r v1]", "operand 1");
        refused(m, "asm volatile \"here: nop\" []", "label here");
    }
    let bytes = |text: &str| {
        let s = read(Riscv64, &format!("asm volatile \"{text}\" []"))?;
        s.encode(0, &|_| (2, 0))
    };
    assert_eq!(
        bytes(".byte 1, 2, 3").err().as_deref(),
        Some("the bytes of the assembly are no whole number of instructions")
    );
}

#[test]
fn what_cannot_be_done_is_refused() {
    let many = "in r v1, in r v2, in r v1, in r v2, in r v1";
    refused(X86_64, &format!("asm volatile \"nop\" [{many}]"), "more operands than there are registers");
    refused(X86_64, "asm volatile \"nop\" [in \"rax\" v1, in \"eax\" v2]", "two operands");
    refused(X86_64, "v7:i32 = asm \"nop\" [out i32 \"rax\"] clobber [\"rax\"]", "clobbers the register rax");
    refused(X86_64, "asm volatile \"nop\" [] clobber [\"r77\"]", "\"r77\"");
    refused(X86_64, "asm volatile \"nop\" [] clobber [\"rbp\"]", "rbp");
    refused(Aarch64, "asm volatile \"nop\" [] clobber [\"x29\"]", "x29");
    refused(X86_64, "v7:i32 = asm \"nop\" [out i32 \"rsp\"]", "rsp");
    refused(X86_64, "asm volatile \"nop\" [in constant v1]", "must be a constant");
    refused(X86_64, "asm volatile \"nop\" [in constant (0 to 31) v1]", "must be a constant");
    refused(X86_64, "asm volatile \"nop\" [in constant (0 to 31, symbol) v3]", "the number -7 is not one");
    refused(X86_64, "asm volatile \"nop\" [in constant (0 to 31) v5]", "the address of word is not one");
    refused(X86_64, "asm volatile \"incl %1\" [in r v1]", "operand 1");
    refused(X86_64, "asm volatile \"incl %Z0\" [in r v1]", "%Z0");
    refused(X86_64, "asm volatile \"frob %0\" [in r v1]", "frob");
    refused(X86_64, "asm volatile \"here: nop\" []", "label here");
    refused(I686, "asm volatile \"incb %b0\" [in \"esi\" v1]", "sil");
    let mut windows = target(X86_64);
    windows.symbols = false;
    let m = parse::module("fn @f() {\nb0:\n  asm volatile \"call g\" []\n  ret\n}\n").unwrap();
    let Inst::Asm(asm) = m.functions[0].inst(m.functions[0].blocks[0].insts[0]) else { panic!() };
    assert!(prepare(&target(X86_64), &m.functions[0], asm).is_ok());
    assert!(prepare(&windows, &m.functions[0], asm).unwrap_err().contains("symbol"));
}

#[test]
fn constraints_of_gnu_c_and_of_llvm() {
    let c = constraints::gnu(X86_64, "=&r,m").unwrap();
    assert!(c.output && c.early && !c.read && c.choices.len() == 2 && c.choices[1].memory);
    let c = constraints::gnu(X86_64, "+a").unwrap();
    assert!(c.output && c.read);
    assert_eq!(c.choices[0].register, Some(AsmPlace::Fixed("eax".into())));
    let c = constraints::gnu(X86_64, "cN").unwrap();
    assert_eq!(c.choices[0].constants, [AsmConstant::Range(0, 255)]);
    assert_eq!(constraints::gnu(X86_64, "%12").unwrap().choices[0].tied, Some(12));
    assert_eq!(constraints::gnu(Aarch64, "=@cceq").unwrap().choices[0].flag.as_deref(), Some("eq"));
    assert_eq!(constraints::gnu(I686, "q").unwrap().choices[0].register, Some(AsmPlace::Class(AsmClass::Byte)));
    let c = constraints::llvm(X86_64, "=*m").unwrap();
    assert!(c.output && c.indirect && c.choices[0].memory);
    let c = constraints::llvm(X86_64, "imr").unwrap();
    assert!(c.choices[0].memory && c.choices[0].register.is_some() && c.choices[0].constants == AsmConstant::ANY);
    assert_eq!(constraints::llvm(Aarch64, "{x3}").unwrap().choices[0].register, Some(AsmPlace::Fixed("x3".into())));
    let c = constraints::gnu(Riscv64, "+A").unwrap();
    assert!(c.output && c.read && c.choices[0].memory && c.choices[0].alone);
    assert_eq!(constraints::gnu(Riscv64, "cr").unwrap().choices[0].register, Some(AsmPlace::Class(AsmClass::Byte)));
    assert_eq!(constraints::llvm(Riscv64, "={x17}").unwrap().choices[0].register, Some(AsmPlace::Fixed("x17".into())));
    for bad in ["vr", "vm", "c", "R", "x", "{x32}"] {
        assert!(constraints::gnu(Riscv64, bad).is_err(), "{bad:?}");
    }
    for bad in ["", "=", "=t", "=u", "f", "y", "{r99}", "r,", "é"] {
        assert!(constraints::gnu(X86_64, bad).is_err(), "{bad:?}");
    }
}

/// The numbers each letter for a constant takes, as clang 21 has them, with
/// what is written for them, and the nearest that it does not.
#[test]
fn constraints_take_their_constants_only() {
    const HALF: i64 = i32::MIN as i64;
    const WORD: i64 = u32::MAX as i64;
    let takes = |machine, letter: &str, n: i64, bits: u32| {
        let c = constraints::gnu(machine, letter).unwrap();
        c.choices[0].constants.iter().find_map(|c| constraints::takes(c, n, bits))
    };
    // The letter, the bits of the type, the numbers taken, those that are not.
    type Case<'a> = (Machine, &'a str, u32, &'a [i64], &'a [i64]);
    let cases: [Case; 24] = [
        (X86_64, "I", 32, &[0, 31], &[-1, 32]),
        (X86_64, "J", 32, &[0, 63], &[-1, 64]),
        (X86_64, "K", 32, &[-128, 127], &[-129, 128]),
        (X86_64, "L", 64, &[0xff, 0xffff, WORD], &[0, 0xfe, -1]),
        (I686, "L", 32, &[0xff, 0xffff], &[0, -1]),
        (X86_64, "M", 32, &[0, 3], &[-1, 4]),
        (X86_64, "N", 32, &[0, 255], &[-1, 256]),
        (X86_64, "O", 32, &[0, 127], &[-1, 128]),
        (X86_64, "e", 64, &[HALF, -HALF - 1], &[HALF - 1, -HALF]),
        (X86_64, "Z", 64, &[0, WORD], &[-1, WORD + 1]),
        (X86_64, "IN", 32, &[0, 255], &[-1, 256]),
        (X86_64, "n", 64, &[i64::MIN, 0, i64::MAX], &[]),
        (Aarch64, "I", 32, &[0, 4095, 4096, 0xff_f000], &[-1, 4097, 0x100_0000]),
        (Aarch64, "J", 32, &[0, -1, -4095, -4096, -0xff_f000], &[1, -4097, -0x100_0000, HALF]),
        (Aarch64, "K", 64, &[0xff, 0xf000_000f, 0x5555_5555], &[0, WORD, 5, -2]),
        (Aarch64, "L", 64, &[0xff, -2, WORD], &[0, -1, 5, 0x5555_5555]),
        (Aarch64, "M", 64, &[0, 0x1234_0000, 0xffff_1234, 0x5555_5555, WORD], &[-1, 0x12345]),
        (Aarch64, "N", 64, &[0, -1, 0x1234 << 48, !0x1234_0000, 0xf_ffff], &[0x12345, 0x1_0000_0001 * 5]),
        (Aarch64, "Z", 32, &[0], &[1, -1]),
        (Aarch64, "S", 64, &[], &[0, 1]),
        (Riscv64, "I", 64, &[-2048, 2047], &[-2049, 2048]),
        (Riscv64, "J", 32, &[0], &[1, -1]),
        (Riscv32, "K", 32, &[0, 31], &[-1, 32]),
        (Riscv64, "S", 64, &[], &[0, 1]),
    ];
    for (machine, letter, bits, good, bad) in cases {
        for &n in good {
            assert_eq!(takes(machine, letter, n, bits), Some(n), "{machine:?} {letter} {n}");
        }
        for &n in bad {
            assert_eq!(takes(machine, letter, n, bits), None, "{machine:?} {letter} {n}");
        }
    }
    // 32 bits all set, of a type that may have no sign.
    assert_eq!(takes(X86_64, "Z", -1, 32), Some(WORD));
    assert_eq!(takes(X86_64, "K", -1, 32), Some(-1));
    assert_eq!(takes(Aarch64, "K", -2, 32), Some(WORD - 1));
    assert_eq!(takes(X86_64, "i", -1, 32), Some(-1));
}

#[test]
fn clobbers_are_known_by_their_names() {
    assert_eq!(clobber(X86_64, "memory"), Some(Clobber::Memory));
    assert_eq!(clobber(X86_64, "%rbx"), Some(Clobber::Reg(Reg::Int(3))));
    assert_eq!(clobber(X86_64, "zmm3"), Some(Clobber::Reg(Reg::Vector(3))));
    for name in ["cc", "st(7)", "mm0", "k1", "xmm20"] {
        assert_eq!(clobber(X86_64, name), Some(Clobber::Nothing), "{name}");
    }
    assert_eq!(clobber(Aarch64, "w19"), Some(Clobber::Reg(Reg::Int(19))));
    assert_eq!(clobber(Aarch64, "z8"), Some(Clobber::Reg(Reg::Vector(8))));
    for name in ["cc", "fflags", "vtype", "v31"] {
        assert_eq!(clobber(Riscv64, name), Some(Clobber::Nothing), "{name}");
    }
    assert_eq!(clobber(Riscv64, "x17"), Some(Clobber::Reg(Reg::Int(17))));
    assert_eq!(clobber(Riscv64, "fs11"), Some(Clobber::Reg(Reg::Vector(27))));
    assert_eq!(clobber(Riscv64, "x32"), None);
    for (machine, name) in [(X86_64, "x0"), (X86_64, "r16"), (I686, "r8"), (Aarch64, "rax"), (Aarch64, "x31")] {
        assert_eq!(clobber(machine, name), None, "{name}");
    }
}

#[test]
fn templates_have_the_escapes_of_gnu_c() {
    let a = Operand::Int { n: 0, size: 4 };
    let text = |t: &str| expand(X86_64, false, t, std::slice::from_ref(&a));
    assert_eq!(text("%0 %%eax 1%{%|%} l%=").unwrap(), "%eax %eax 1{|} l0");
    assert_eq!(text("%q0,%w0,%b0,%h0,%a0,mov%z0").unwrap(), "%rax,%ax,%al,%ah,(%rax),movl");
    assert!(text("%").is_err() && text("%x").is_err() && text("%1").is_err());
    assert_eq!(dialect("{movl %1, %0|mov %0, %1}; a%{b", false).unwrap(), "movl %1, %0; a%{b");
    assert_eq!(dialect("{movl %1, %0|mov %0, %1}{|x}", true).unwrap(), "mov %0, %1x");
    assert!(dialect("{a|b", false).is_err() && dialect("{a{b}}", false).is_err());
}
