//! The instructions the backend writes, each compared with what `llvm-mc`
//! assembles from its text. Skipped, with a message, when `llvm-mc` cannot
//! be found.

use ryvex_codegen::regalloc::Reg;
use ryvex_sparc64::inst::*;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-sparc64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `.text` of a big-endian ELF object of 64 bits.
fn text_of(obj: &[u8]) -> Vec<u8> {
    let u16_at = |o: usize| u16::from_be_bytes(obj[o..o + 2].try_into().unwrap()) as usize;
    let u32_at = |o: usize| u32::from_be_bytes(obj[o..o + 4].try_into().unwrap()) as usize;
    let u64_at = |o: usize| u64::from_be_bytes(obj[o..o + 8].try_into().unwrap()) as usize;
    let (shoff, shnum, shstrndx) = (u64_at(0x28), u16_at(0x3c), u16_at(0x3e));
    let header = |i: usize| shoff + 64 * i;
    let names = u64_at(header(shstrndx) + 24);
    let text = (0..shnum)
        .find(|&i| obj[names + u32_at(header(i))..].starts_with(b".text\0"))
        .expect("an object has a .text section");
    obj[u64_at(header(text) + 24)..][..u64_at(header(text) + 32)].to_vec()
}

/// What `llvm-mc` assembles from `text` for SPARC V9; `None` without
/// `llvm-mc`, or with one that does not know SPARC.
fn assemble(dir: &TempDir, text: &str) -> Option<Vec<u8>> {
    let source = dir.0.join("code.s");
    std::fs::write(&source, format!(".text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args(["-triple=sparcv9-linux-gnu", "-filetype=obj", "code.s", "-o", "code.o"])
        .output()
        .ok()?;
    let errors = String::from_utf8_lossy(&out.stderr);
    if errors.contains("unable to get target") || errors.contains("No available targets") {
        return None;
    }
    assert!(out.status.success(), "llvm-mc:\n{text}\n{errors}");
    Some(text_of(&std::fs::read(dir.0.join("code.o")).unwrap()))
}

fn r(n: u8) -> Reg {
    Reg::phys(n)
}

/// A frame with slots of 12, 2000, 7 and 0 bytes, the last two far from
/// the frame pointer, and one of 20 bytes aligned to 64.
fn frame() -> Frame {
    Frame {
        slot_offsets: vec![-32, -2032, -7000, -7008, -96],
        slot_places: [(12, 8), (2000, 8), (7, 4), (0, 1), (20, 64)]
            .map(|(size, align)| ryvex_codegen::overalign::place(size, align, 16))
            .to_vec(),
        spill_base: -8,
        size: 7200,
        callees: 176,
        pic: false,
    }
}

/// The code of instructions that follow the block 0, with every jump
/// between blocks in the form `form`.
fn code(insts: &[Inst], form: u8) -> Vec<u8> {
    let mut asm = Asm::with_first_form(1, vec![], form);
    asm.block_at[0] = 0;
    for i in insts {
        asm.emit(i, &frame(), None);
    }
    asm.finish().expect("the jumps reach");
    asm.code
}

/// The text of a jump to an address computed from that of the instruction,
/// `distance` bytes from it.
fn far(distance: i32) -> String {
    let d = distance as u32;
    format!("rd %pc, %g1\nsethi {}, %g2\nor %g2, {}, %g2\nsra %g2, 0, %g2\njmp %g1+%g2\nnop", d >> 10, d & 0x3ff)
}

#[test]
fn instructions_as_llvm_mc_assembles_them() {
    let (o0, o1, o2) = (r(O0), r(O1), r(O2));
    let (f0, f2, f4) = (r(D0), r(D0 + 1), r(D0 + 2));
    let alu = |op| Inst::Alu { op, dst: o0, a: o1, b: o2 };
    let imm = |op, imm| Inst::AluImm { op, dst: o0, src: o1, imm };
    let li = |imm: i64| Inst::LoadImm { dst: o0, imm: imm as u64 };
    let load = |op, off| Inst::Load { op, dst: o0, base: o1, off, aligned: true };
    let store = |op, off| Inst::Store { op, src: o0, base: o1, off, aligned: true };
    let fload = |op, off| Inst::Load { op, dst: f0, base: o1, off, aligned: true };
    let fstore = |op, off| Inst::Store { op, src: f0, base: o1, off, aligned: true };
    // At any address: the instruction itself after the branch, which runs
    // only when the address is aligned, else the bytes.
    let any = |address: &str, bytes: u32, aligned: &str, slow: String| {
        format!("{address}\nandcc %g1, {}, %g0\nbe,a,pt %xcc, 1f\n{aligned}\n{slow}\n1:", bytes - 1)
    };
    let bytes_in = |bytes: u32, value: &str, byte: &str| {
        (1..bytes).fold(format!("ldub [%g1+0], {value}"), |text, i| {
            format!("{text}\nldub [%g1+{i}], {byte}\nsllx {value}, 8, {value}\nor {value}, {byte}, {value}")
        })
    };
    let bytes_out = |bytes: u32, value: &str| {
        let text = (0..bytes - 1).fold(String::new(), |text, i| {
            format!("{text}srlx {value}, {}, %g2\nstb %g2, [%g1+{i}]\n", 8 * (bytes - 1 - i))
        });
        format!("{text}stb {value}, [%g1+{}]", bytes - 1)
    };
    let div = |signed, rem, min| Inst::Div { signed, rem, dst: o0, a: o1, b: o2, min };
    let set = |cond, b| Inst::SetCond { cond, dst: o0, a: o1, b };
    let branch = |cond, b| Inst::Branch { cond, a: o1, b, target: 0 };
    let falu = |op, double| Inst::FAlu { op, double, dst: f0, a: f2, b: f4 };
    let fcmp = |cond, double| Inst::FCmp { cond, double, dst: o0, a: f2, b: f4 };
    let ftoi = |double, signed, bits| Inst::FToI { double, signed, bits, dst: o0, src: f2 };
    let flag = |name: &str| format!("cmp %o1, %o2\nmov 0, %o0\nmov{name} %xcc, 1, %o0");
    let fflag = |compare: &str, name: &str| format!("{compare} %f2, %f4\nmov 0, %o0\nmov{name} %fcc0, 1, %o0");
    // The checks of `min / -1` before a signed division.
    let overflow = |min: &str| format!("xnor %o2, %g0, %g1\n{min}\nxor %o1, %g2, %g2\norcc %g1, %g2, %g0\nte %xcc, 5");
    // Through the doubleword of the transfers.
    let to_float = |from: &str, to: &str| format!("stx {from}, [%fp+2039]\nldd [%fp+2039], {to}");
    let to_int = |from: &str, to: &str| format!("std {from}, [%fp+2039]\nldx [%fp+2039], {to}");
    let unsigned = |convert: &str, double: &str| {
        format!(
            "brlz %o1, 1f\nnop\n{}\n{convert} %f32, %f0\nba 2f\nnop\n1: srlx %o1, 1, %g1\nand %o1, 1, %g2\nor %g1, %g2, %g1\n{}\n{convert} %f32, %f0\n{double} %f0, %f0, %f0\n2:",
            to_float("%o1", "%f32"),
            to_float("%g1", "%f32"),
        )
    };
    let nan = "fcmpd %f2, %f2\nmovu %fcc0, %g0, %o0";
    let single_nan = "fcmpd %f32, %f32\nmovu %fcc0, %g0, %o0";
    // From 2^63 up, for an unsigned result of 64 bits.
    let above = |s: &str| {
        format!(
            "mov 543, %g1\nsllx %g1, 53, %g1\n{}\nfcmpd {s}, %f34\nfsubd {s}, %f34, %f34\nfdtox %f34, %f34\n{}\nmov -1, %g2\nsllx %g2, 63, %g2\nxor %g1, %g2, %g1\nmovge %fcc0, %g1, %o0\nmovu %fcc0, %g0, %o0",
            to_float("%g1", "%f34"),
            to_int("%f34", "%g1"),
        )
    };
    let cases: Vec<(Inst, String)> = vec![
        (alu(AluOp::Add), "add %o1, %o2, %o0".into()),
        (alu(AluOp::Sub), "sub %o1, %o2, %o0".into()),
        (alu(AluOp::Mul), "mulx %o1, %o2, %o0".into()),
        (alu(AluOp::And), "and %o1, %o2, %o0".into()),
        (alu(AluOp::Or), "or %o1, %o2, %o0".into()),
        (alu(AluOp::Xor), "xor %o1, %o2, %o0".into()),
        (alu(AluOp::Sllx), "sllx %o1, %o2, %o0".into()),
        (alu(AluOp::Srlx), "srlx %o1, %o2, %o0".into()),
        (alu(AluOp::Srax), "srax %o1, %o2, %o0".into()),
        (alu(AluOp::Sll), "sll %o1, %o2, %o0".into()),
        (alu(AluOp::Srl), "srl %o1, %o2, %o0".into()),
        (alu(AluOp::Sra), "sra %o1, %o2, %o0".into()),
        (Inst::Alu { op: AluOp::Add, dst: r(L0 + 7), a: r(I5), b: r(G5) }, "add %i5, %g5, %l7".into()),
        (imm(AluOp::Add, -4096), "add %o1, -4096, %o0".into()),
        (imm(AluOp::Add, 4095), "add %o1, 4095, %o0".into()),
        (imm(AluOp::Sub, 5), "sub %o1, 5, %o0".into()),
        (imm(AluOp::Mul, -10), "mulx %o1, -10, %o0".into()),
        (imm(AluOp::And, 255), "and %o1, 255, %o0".into()),
        (imm(AluOp::Or, 4095), "or %o1, 4095, %o0".into()),
        (imm(AluOp::Xor, -1), "xor %o1, -1, %o0".into()),
        (imm(AluOp::Sllx, 63), "sllx %o1, 63, %o0".into()),
        (imm(AluOp::Srlx, 1), "srlx %o1, 1, %o0".into()),
        (imm(AluOp::Srax, 32), "srax %o1, 32, %o0".into()),
        (imm(AluOp::Sll, 31), "sll %o1, 31, %o0".into()),
        (imm(AluOp::Srl, 0), "srl %o1, 0, %o0".into()),
        (imm(AluOp::Sra, 5), "sra %o1, 5, %o0".into()),
        (Inst::Neg { dst: o0, src: o1 }, "sub %g0, %o1, %o0".into()),
        (Inst::Not { dst: o0, src: o1 }, "xnor %o1, %g0, %o0".into()),
        (Inst::Mov { dst: o0, src: o1 }, "mov %o1, %o0".into()),
        (Inst::Mov { dst: o0, src: o0 }, "".into()),
        (Inst::Mov { dst: o0, src: r(I0) }, "mov %i0, %o0".into()),
        (Inst::Zext { dst: o0, src: o1, bits: 1 }, "and %o1, 1, %o0".into()),
        (Inst::Zext { dst: o0, src: o1, bits: 8 }, "and %o1, 255, %o0".into()),
        (Inst::Zext { dst: o0, src: o1, bits: 16 }, "sllx %o1, 48, %o0\nsrlx %o0, 48, %o0".into()),
        (Inst::Zext { dst: o0, src: o1, bits: 32 }, "srl %o1, 0, %o0".into()),
        (Inst::Sext { dst: o0, src: o1, bits: 8 }, "sllx %o1, 56, %o0\nsrax %o0, 56, %o0".into()),
        (Inst::Sext { dst: o0, src: o1, bits: 16 }, "sllx %o1, 48, %o0\nsrax %o0, 48, %o0".into()),
        (Inst::Sext { dst: o0, src: o1, bits: 32 }, "sra %o1, 0, %o0".into()),
        (Inst::ZeroIfZero { dst: o0, cond: o1 }, "movrz %o1, %g0, %o0".into()),
        (li(0), "mov 0, %o0".into()),
        (li(4095), "mov 4095, %o0".into()),
        (li(-4096), "mov -4096, %o0".into()),
        (li(4096), "sethi 4, %o0".into()),
        (li(0x1234_5678), "sethi 0x48d15, %o0\nor %o0, 0x278, %o0".into()),
        (li(0xffff_ffff), "sethi 0x3fffff, %o0\nor %o0, 0x3ff, %o0".into()),
        (li(-4097), "sethi 4, %o0\nxor %o0, -1, %o0".into()),
        (li(-0x8000_0000), "sethi 0x1fffff, %o0\nxor %o0, -1024, %o0".into()),
        (li(1 << 40), "mov 1, %o0\nsllx %o0, 40, %o0".into()),
        (li(i64::MIN), "mov -1, %o0\nsllx %o0, 63, %o0".into()),
        (li(0x1_0000_0001), "mov 1, %o0\nsllx %o0, 32, %o0\nor %o0, 1, %o0".into()),
        (
            li(0x0123_4567_89ab_cdef),
            "sethi 0x48d1, %o0\nor %o0, 0x167, %o0\nsllx %o0, 12, %o0\nor %o0, 0x89a, %o0\nsllx %o0, 12, %o0\nor %o0, 0xbcd, %o0\nsllx %o0, 8, %o0\nor %o0, 0xef, %o0".into(),
        ),
        (
            li(-0x1_0000_0001),
            "mov -2, %o0\nsllx %o0, 12, %o0\nor %o0, 0xfff, %o0\nsllx %o0, 12, %o0\nor %o0, 0xfff, %o0\nsllx %o0, 8, %o0\nor %o0, 0xff, %o0".into(),
        ),
        (load(LDUB, 5), "ldub [%o1+5], %o0".into()),
        (load(LDUH, -6), "lduh [%o1-6], %o0".into()),
        (load(LDSW, 4095), "ldsw [%o1+4095], %o0".into()),
        (load(LDX, 0), "ldx [%o1+0], %o0".into()),
        (load(LDX, -4096), "ldx [%o1-4096], %o0".into()),
        (load(LDX, 600000), "sethi 585, %g1\nor %g1, 960, %g1\nldx [%o1+%g1], %o0".into()),
        (load(LDSW, -4097), "sethi 4, %g1\nxor %g1, -1, %g1\nldsw [%o1+%g1], %o0".into()),
        (store(STB, 4095), "stb %o0, [%o1+4095]".into()),
        (store(STH, 4096), "sethi 4, %g1\nsth %o0, [%o1+%g1]".into()),
        (store(STW, -1), "stw %o0, [%o1-1]".into()),
        (store(STX, 8), "stx %o0, [%o1+8]".into()),
        (store(STX, 1 << 20), "sethi 1024, %g1\nstx %o0, [%o1+%g1]".into()),
        (fload(LDF, 8), "ld [%o1+8], %f0".into()),
        (fload(LDDF, -8), "ldd [%o1-8], %f0".into()),
        (Inst::Load { op: LDDF, dst: r(D0 + 15), base: o1, off: 16, aligned: true }, "ldd [%o1+16], %f30".into()),
        (Inst::Load { op: LDUB, dst: o0, base: o1, off: 3, aligned: false }, "ldub [%o1+3], %o0".into()),
        (Inst::Store { op: STB, src: o0, base: o1, off: 3, aligned: false }, "stb %o0, [%o1+3]".into()),
        (
            Inst::Load { op: LDUH, dst: o0, base: o1, off: 6, aligned: false },
            any("add %o1, 6, %g1", 2, "lduh [%g1+0], %o0", bytes_in(2, "%o0", "%g2")),
        ),
        (
            Inst::Load { op: LDSW, dst: o0, base: o1, off: -4097, aligned: false },
            any(
                "sethi 4, %g1\nxor %g1, -1, %g1\nadd %o1, %g1, %g1",
                4,
                "ldsw [%g1+0], %o0",
                format!("{}\nsra %o0, 0, %o0", bytes_in(4, "%o0", "%g2")),
            ),
        ),
        (
            Inst::Load { op: LDX, dst: o1, base: o1, off: 0, aligned: false },
            any("add %o1, 0, %g1", 8, "ldx [%g1+0], %o1", bytes_in(8, "%o1", "%g2")),
        ),
        (
            Inst::Load { op: LDF, dst: f0, base: o1, off: 8, aligned: false },
            any(
                "add %o1, 8, %g1",
                4,
                "ld [%g1+0], %f0",
                format!("{}\nstw %g2, [%fp+2039]\nld [%fp+2039], %f0", bytes_in(4, "%g2", "%g3")),
            ),
        ),
        (
            Inst::Load { op: LDDF, dst: f0, base: o1, off: -8, aligned: false },
            any(
                "add %o1, -8, %g1",
                8,
                "ldd [%g1+0], %f0",
                format!("{}\nstx %g2, [%fp+2039]\nldd [%fp+2039], %f0", bytes_in(8, "%g2", "%g3")),
            ),
        ),
        (
            Inst::Store { op: STH, src: o0, base: o1, off: 2, aligned: false },
            any("add %o1, 2, %g1", 2, "sth %o0, [%g1+0]", bytes_out(2, "%o0")),
        ),
        (
            Inst::Store { op: STW, src: o0, base: o1, off: 4096, aligned: false },
            any("sethi 4, %g1\nadd %o1, %g1, %g1", 4, "stw %o0, [%g1+0]", bytes_out(4, "%o0")),
        ),
        (
            Inst::Store { op: STX, src: o0, base: o1, off: 1, aligned: false },
            any("add %o1, 1, %g1", 8, "stx %o0, [%g1+0]", bytes_out(8, "%o0")),
        ),
        (
            Inst::Store { op: STF, src: f0, base: o1, off: 3, aligned: false },
            any(
                "add %o1, 3, %g1",
                4,
                "st %f0, [%g1+0]",
                format!("st %f0, [%fp+2039]\nldsw [%fp+2039], %g3\n{}", bytes_out(4, "%g3")),
            ),
        ),
        (
            Inst::Store { op: STDF, src: f0, base: o1, off: 0, aligned: false },
            any(
                "add %o1, 0, %g1",
                8,
                "std %f0, [%g1+0]",
                format!("std %f0, [%fp+2039]\nldx [%fp+2039], %g3\n{}", bytes_out(8, "%g3")),
            ),
        ),
        (fstore(STF, 3), "st %f0, [%o1+3]".into()),
        (fstore(STDF, 70000), "sethi 68, %g1\nor %g1, 368, %g1\nstd %f0, [%o1+%g1]".into()),
        (
            Inst::Slot { dst: o0, slot: 0, size: 12 },
            "add %fp, 2015, %o0\nstx %g0, [%o0+0]\nstw %g0, [%o0+8]".into(),
        ),
        (
            Inst::Slot { dst: o0, slot: 1, size: 2000 },
            "add %fp, 15, %o0\nmov 2000, %g1\n1: subcc %g1, 8, %g1\nstx %g0, [%o0+%g1]\nbne %xcc, 1b\nnop".into(),
        ),
        (
            Inst::Slot { dst: o0, slot: 2, size: 7 },
            "sethi 4, %g1\nxor %g1, -857, %g1\nadd %fp, %g1, %o0\nstw %g0, [%o0+0]\nsth %g0, [%o0+4]\nstb %g0, [%o0+6]".into(),
        ),
        (Inst::Slot { dst: o0, slot: 3, size: 0 }, "sethi 4, %g1\nxor %g1, -865, %g1\nadd %fp, %g1, %o0".into()),
        // Aligned to 64 in the 68 bytes from the frame address - 96.
        (
            Inst::Slot { dst: o0, slot: 4, size: 20 },
            (0..8).fold("add %fp, 1951, %o0".to_string(), |text, i| format!("{text}\nstx %g0, [%o0+{}]", 8 * i))
                + "\nstw %g0, [%o0+64]\nadd %o0, 48, %o0\nmov -64, %g1\nand %o0, %g1, %o0",
        ),
        (
            Inst::Slot { dst: o0, slot: 0, size: 64 },
            (0..8).fold("add %fp, 2015, %o0".to_string(), |text, i| format!("{text}\nstx %g0, [%o0+{}]", 8 * i)),
        ),
        (Inst::LoadFrame { w: Width::X, dst: o0, at: FrameRef::Spill(1) }, "ldx [%fp+2023], %o0".into()),
        (Inst::LoadFrame { w: Width::D, dst: f0, at: FrameRef::Spill(0) }, "ldd [%fp+2031], %f0".into()),
        (Inst::LoadFrame { w: Width::D, dst: f0, at: FrameRef::Slot(2) }, "sethi 4, %g1\nxor %g1, -857, %g1\nldd [%fp+%g1], %f0".into()),
        (Inst::LoadFrame { w: Width::S, dst: f0, at: FrameRef::InArg(7) }, "ld [%fp+2235], %f0".into()),
        (Inst::LoadFrame { w: Width::X, dst: o0, at: FrameRef::InArg(6) }, "ldx [%fp+2223], %o0".into()),
        (Inst::LoadFrame { w: Width::D, dst: f0, at: FrameRef::InArg(20) }, "ldd [%fp+2335], %f0".into()),
        (Inst::StoreFrame { w: Width::X, src: o0, at: FrameRef::Spill(0) }, "stx %o0, [%fp+2031]".into()),
        (Inst::StoreFrame { w: Width::D, src: f0, at: FrameRef::Spill(1) }, "std %f0, [%fp+2023]".into()),
        (Inst::StoreArg { w: Width::X, src: o0, at: 6 }, "stx %o0, [%sp+2223]".into()),
        (Inst::StoreArg { w: Width::S, src: f0, at: 7 }, "st %f0, [%sp+2235]".into()),
        (Inst::StoreArg { w: Width::D, src: f0, at: 8 }, "std %f0, [%sp+2239]".into()),
        (
            Inst::HomeArgs { floats: vec![(14, Width::D), (15, Width::S)] },
            "std %f28, [%fp+2287]\nst %f31, [%fp+2299]".into(),
        ),
        (
            Inst::LeaSym { dst: o0, sym: "sym".into() },
            "sethi %h44(sym), %o0\nor %o0, %m44(sym), %o0\nsllx %o0, 12, %o0\nor %o0, %l44(sym), %o0".into(),
        ),
        (Inst::CallSym { sym: "f".into(), args: vec![], rets: vec![], late: vec![] }, "call f\nnop".into()),
        (
            Inst::CallSym { sym: "f".into(), args: vec![], rets: vec![], late: vec![(14, Width::S), (15, Width::D)] },
            "ld [%sp+2291], %f29\nldd [%sp+2295], %f30\ncall f\nnop".into(),
        ),
        (Inst::CallReg { target: o1, args: vec![], rets: vec![], late: vec![] }, "call %o1\nnop".into()),
        (
            Inst::CallReg { target: o1, args: vec![], rets: vec![], late: vec![(14, Width::D)] },
            "ldd [%sp+2287], %f28\njmpl %o1, %o7\nnop".into(),
        ),
        (
            Inst::Syscall { nr: 4, args: vec![], rets: vec![] },
            "mov 4, %g1\nta 0x6d\nsub %g0, %o0, %g1\nmovcs %xcc, %g1, %o0".into(),
        ),
        (Inst::Ret { rets: vec![] }, "ret\nrestore".into()),
        (Inst::Trap, "ta 5".into()),
        (div(true, false, None), "sdivx %o1, %o2, %o0".into()),
        (div(false, false, None), "udivx %o1, %o2, %o0".into()),
        (div(true, true, None), "sdivx %o1, %o2, %g1\nmulx %g1, %o2, %g1\nsub %o1, %g1, %o0".into()),
        (div(false, true, None), "udivx %o1, %o2, %g1\nmulx %g1, %o2, %g1\nsub %o1, %g1, %o0".into()),
        (
            div(true, false, Some(i64::MIN)),
            format!("{}\nsdivx %o1, %o2, %o0", overflow("mov -1, %g2\nsllx %g2, 63, %g2")),
        ),
        (
            div(true, false, Some(-0x8000_0000)),
            format!("{}\nsdivx %o1, %o2, %o0", overflow("sethi 0x1fffff, %g2\nxor %g2, -1024, %g2")),
        ),
        (
            div(true, true, Some(-128)),
            format!("{}\nsdivx %o1, %o2, %g1\nmulx %g1, %o2, %g1\nsub %o1, %g1, %o0", overflow("mov -128, %g2")),
        ),
        (set(Cond::Eq, Rhs::Reg(o2)), flag("e")),
        (set(Cond::Ne, Rhs::Reg(o2)), flag("ne")),
        (set(Cond::Lt, Rhs::Reg(o2)), flag("l")),
        (set(Cond::Ge, Rhs::Reg(o2)), flag("ge")),
        (set(Cond::Gt, Rhs::Reg(o2)), flag("g")),
        (set(Cond::Le, Rhs::Reg(o2)), flag("le")),
        (set(Cond::Ltu, Rhs::Reg(o2)), flag("cs")),
        (set(Cond::Geu, Rhs::Reg(o2)), flag("cc")),
        (set(Cond::Gtu, Rhs::Reg(o2)), flag("gu")),
        (set(Cond::Leu, Rhs::Reg(o2)), flag("leu")),
        (set(Cond::Eq, Rhs::Imm(5)), "cmp %o1, 5\nmov 0, %o0\nmove %xcc, 1, %o0".into()),
        (set(Cond::Lt, Rhs::Imm(-4096)), "cmp %o1, -4096\nmov 0, %o0\nmovl %xcc, 1, %o0".into()),
        (set(Cond::Gtu, Rhs::Imm(4095)), "cmp %o1, 4095\nmov 0, %o0\nmovgu %xcc, 1, %o0".into()),
        (
            Inst::SetCond { cond: Cond::Ne, dst: o1, a: o1, b: Rhs::Imm(0) },
            "cmp %o1, 0\nmov 0, %o1\nmovne %xcc, 1, %o1".into(),
        ),
        (Inst::Jump { target: 0 }, "1: ba 1b\nnop".into()),
        (branch(Cond::Eq, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbe %xcc, 1b\nnop".into()),
        (branch(Cond::Ne, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbne %xcc, 1b\nnop".into()),
        (branch(Cond::Lt, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbl %xcc, 1b\nnop".into()),
        (branch(Cond::Ge, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbge %xcc, 1b\nnop".into()),
        (branch(Cond::Gt, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbg %xcc, 1b\nnop".into()),
        (branch(Cond::Le, Rhs::Reg(o2)), "1: cmp %o1, %o2\nble %xcc, 1b\nnop".into()),
        (branch(Cond::Ltu, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbcs %xcc, 1b\nnop".into()),
        (branch(Cond::Geu, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbcc %xcc, 1b\nnop".into()),
        (branch(Cond::Gtu, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbgu %xcc, 1b\nnop".into()),
        (branch(Cond::Leu, Rhs::Reg(o2)), "1: cmp %o1, %o2\nbleu %xcc, 1b\nnop".into()),
        (branch(Cond::Ne, Rhs::Imm(-5)), "1: cmp %o1, -5\nbne %xcc, 1b\nnop".into()),
        (branch(Cond::Gtu, Rhs::Imm(200)), "1: cmp %o1, 200\nbgu %xcc, 1b\nnop".into()),
        (falu(FOp::Add, true), "faddd %f2, %f4, %f0".into()),
        (falu(FOp::Sub, true), "fsubd %f2, %f4, %f0".into()),
        (falu(FOp::Mul, true), "fmuld %f2, %f4, %f0".into()),
        (falu(FOp::Div, true), "fdivd %f2, %f4, %f0".into()),
        (falu(FOp::Add, false), "fadds %f2, %f4, %f0".into()),
        (falu(FOp::Sub, false), "fsubs %f2, %f4, %f0".into()),
        (falu(FOp::Mul, false), "fmuls %f2, %f4, %f0".into()),
        (falu(FOp::Div, false), "fdivs %f2, %f4, %f0".into()),
        (
            Inst::FAlu { op: FOp::Sub, double: true, dst: r(D0 + 13), a: r(D0 + 14), b: r(D0 + 15) },
            "fsubd %f28, %f30, %f26".into(),
        ),
        (Inst::FNeg { double: true, dst: f0, src: f2 }, "fnegd %f2, %f0".into()),
        (Inst::FNeg { double: false, dst: f0, src: f2 }, "fnegs %f2, %f0".into()),
        (Inst::FSqrt { double: true, dst: f0, src: f2 }, "fsqrtd %f2, %f0".into()),
        (Inst::FSqrt { double: false, dst: f0, src: f2 }, "fsqrts %f2, %f0".into()),
        (Inst::FMov { dst: f0, src: f2 }, "fmovd %f2, %f0".into()),
        (Inst::FMov { dst: f0, src: f0 }, "".into()),
        (Inst::SingleToArg { dst: f2, src: f0 }, "fmovs %f0, %f3".into()),
        (Inst::SingleToArg { dst: f0, src: f0 }, "fmovs %f0, %f1".into()),
        (Inst::SingleFromArg { dst: f0, src: f2 }, "fmovs %f3, %f0".into()),
        (Inst::SingleFromArg { dst: f4, src: r(D0 + 13) }, "fmovs %f27, %f4".into()),
        (Inst::CvtFF { to_double: true, dst: f0, src: f2 }, "fstod %f2, %f0".into()),
        (Inst::CvtFF { to_double: false, dst: f0, src: f2 }, "fdtos %f2, %f0".into()),
        (fcmp(FloatCond::Eq, true), fflag("fcmpd", "e")),
        (fcmp(FloatCond::Ne, true), fflag("fcmpd", "ne")),
        (fcmp(FloatCond::Lt, true), fflag("fcmpd", "l")),
        (fcmp(FloatCond::Le, true), fflag("fcmpd", "le")),
        (fcmp(FloatCond::Gt, true), fflag("fcmpd", "g")),
        (fcmp(FloatCond::Ge, true), fflag("fcmpd", "ge")),
        (fcmp(FloatCond::Lt, false), fflag("fcmps", "l")),
        (fcmp(FloatCond::Ne, false), fflag("fcmps", "ne")),
        (
            Inst::CvtIF { double: true, unsigned: false, dst: f0, src: o1 },
            format!("{}\nfxtod %f32, %f0", to_float("%o1", "%f32")),
        ),
        (
            Inst::CvtIF { double: false, unsigned: false, dst: f0, src: o1 },
            format!("{}\nfxtos %f32, %f0", to_float("%o1", "%f32")),
        ),
        (Inst::CvtIF { double: true, unsigned: true, dst: f0, src: o1 }, unsigned("fxtod", "faddd")),
        (Inst::CvtIF { double: false, unsigned: true, dst: f0, src: o1 }, unsigned("fxtos", "fadds")),
        (Inst::MovIF { double: true, dst: f0, src: o1 }, to_float("%o1", "%f0")),
        (Inst::MovIF { double: false, dst: f0, src: o1 }, "stw %o1, [%fp+2039]\nld [%fp+2039], %f0".into()),
        (Inst::MovFI { double: true, dst: o0, src: f2 }, to_int("%f2", "%o0")),
        (Inst::MovFI { double: false, dst: o0, src: f2 }, "st %f2, [%fp+2039]\nldsw [%fp+2039], %o0".into()),
        (ftoi(true, true, 64), format!("fdtox %f2, %f34\n{}\n{nan}", to_int("%f34", "%o0"))),
        (
            ftoi(false, true, 64),
            format!("fstod %f2, %f32\nfdtox %f32, %f34\n{}\n{single_nan}", to_int("%f34", "%o0")),
        ),
        (
            ftoi(true, false, 64),
            format!("fdtox %f2, %f34\n{}\nmovrlz %o0, %g0, %o0\n{}", to_int("%f34", "%o0"), above("%f2")),
        ),
        (
            ftoi(false, false, 64),
            format!(
                "fstod %f2, %f32\nfdtox %f32, %f34\n{}\nmovrlz %o0, %g0, %o0\n{}",
                to_int("%f34", "%o0"),
                above("%f32")
            ),
        ),
        (
            ftoi(true, true, 32),
            format!(
                "fdtox %f2, %f34\n{}\n{nan}\nsethi 0x1fffff, %g1\nor %g1, 0x3ff, %g1\ncmp %o0, %g1\nmovg %xcc, %g1, %o0\nsethi 0x1fffff, %g1\nxor %g1, -1024, %g1\ncmp %o0, %g1\nmovl %xcc, %g1, %o0",
                to_int("%f34", "%o0")
            ),
        ),
        (
            ftoi(false, false, 32),
            format!(
                "fstod %f2, %f32\nfdtox %f32, %f34\n{}\nmovrlz %o0, %g0, %o0\n{single_nan}\nsethi 0x3fffff, %g1\nor %g1, 0x3ff, %g1\ncmp %o0, %g1\nmovgu %xcc, %g1, %o0\nsra %o0, 0, %o0",
                to_int("%f34", "%o0")
            ),
        ),
        (
            ftoi(false, true, 8),
            format!(
                "fstod %f2, %f32\nfdtox %f32, %f34\n{}\n{single_nan}\nmov 127, %g1\ncmp %o0, %g1\nmovg %xcc, %g1, %o0\nmov -128, %g1\ncmp %o0, %g1\nmovl %xcc, %g1, %o0\nand %o0, 255, %o0",
                to_int("%f34", "%o0")
            ),
        ),
        (
            ftoi(true, false, 16),
            format!(
                "fdtox %f2, %f34\n{}\nmovrlz %o0, %g0, %o0\n{nan}\nsethi 63, %g1\nor %g1, 0x3ff, %g1\ncmp %o0, %g1\nmovgu %xcc, %g1, %o0",
                to_int("%f34", "%o0")
            ),
        ),
        (Inst::FSelect { dst: f0, cond: o1, a: f2, b: f4 }, "fmovd %f4, %f0\nfmovrdnz %o1, %f2, %f0".into()),
        (Inst::FSelect { dst: f2, cond: o1, a: f2, b: f4 }, "fmovrdz %o1, %f4, %f2".into()),
        (Inst::FSelect { dst: f4, cond: o1, a: f2, b: f4 }, "fmovrdnz %o1, %f2, %f4".into()),
    ];
    let dir = TempDir::new("encodings");
    for (inst, text) in &cases {
        let Some(want) = assemble(&dir, text) else {
            eprintln!("no llvm-mc for SPARC: skipped");
            return;
        };
        assert_eq!(code(std::slice::from_ref(inst), 0), want, "{inst:?}\n{text}");
    }
    // The long forms of the jumps between blocks, after one instruction.
    let after = |inst: Inst, form: u8| code(&[Inst::Trap, inst], form)[4..].to_vec();
    let long = [
        (Inst::Jump { target: 0 }, 1, far(-4)),
        (Inst::Jump { target: 0 }, 2, far(-4)),
        (branch(Cond::Eq, Rhs::Reg(o2)), 1, "cmp %o1, %o2\nbne %xcc, 1f\nnop\nba start\nnop\n1:".to_string()),
        (branch(Cond::Leu, Rhs::Imm(7)), 1, "cmp %o1, 7\nbgu %xcc, 1f\nnop\nba start\nnop\n1:".to_string()),
        (branch(Cond::Lt, Rhs::Reg(o2)), 2, format!("cmp %o1, %o2\nbge %xcc, 1f\nnop\n{}\n1:", far(-16))),
        (branch(Cond::Geu, Rhs::Imm(-1)), 2, format!("cmp %o1, -1\nbcs %xcc, 1f\nnop\n{}\n1:", far(-16))),
    ];
    for (inst, form, text) in long {
        let want = assemble(&dir, &format!("ta 5\n{text}")).expect("found above");
        assert_eq!(after(inst.clone(), form), want[4..], "{inst:?} in the form {form}\n{text}");
    }
    // The entry of an executable.
    let entry = "ldx [%sp+2175], %o0\nadd %sp, 2183, %o1\nadd %sp, 2047, %g1\nand %g1, -16, %g1\nadd %g1, -2223, %sp\nmov %g0, %fp\ncall main\nnop";
    let exit = "mov 188, %g1\nta 0x6d\nta 5";
    let want = assemble(&dir, &format!("{entry}\n{exit}"));
    assert_eq!(ryvex_sparc64::start(true).code, want.expect("found above"));
    let want = assemble(&dir, &format!("{entry}\nmov 0, %o0\n{exit}"));
    assert_eq!(ryvex_sparc64::start(false).code, want.expect("found above"));
    // A function: a window and a frame with the doublewords of its own
    // callees, the slot and the doubleword of the transfers.
    let f = ryvex_ir::parse::function("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = slot 24, 16\n  store v0, v1\n  v2:i64 = load v1+8\n  ret v2\n}\n").unwrap();
    let c = ryvex_sparc64::compile_function(&f).unwrap();
    let head = assemble(&dir, "save %sp, -208, %sp").unwrap();
    let tail = assemble(&dir, "ret\nrestore").unwrap();
    assert!(c.code.starts_with(&head) && c.code.ends_with(&tail), "{:02x?}", c.code);
    // A frame beyond what `save` takes as an immediate.
    let f = ryvex_ir::parse::function("fn @f() -> ptr {\nb0:\n  v0:ptr = slot 8000, 8\n  ret v0\n}\n").unwrap();
    let c = ryvex_sparc64::compile_function(&f).unwrap();
    let head = assemble(&dir, "sethi 7, %g1\nxor %g1, -1024, %g1\nsave %sp, %g1, %sp").unwrap();
    assert!(c.code.starts_with(&head), "{:02x?}", &c.code[..16]);
}
