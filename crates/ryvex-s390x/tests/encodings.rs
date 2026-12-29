//! The instructions the backend writes, each compared with what `llvm-mc`
//! assembles from its text. Skipped, with a message, when `llvm-mc` cannot
//! be found.

use ryvex_codegen::overalign;
use ryvex_codegen::regalloc::Reg;
use ryvex_s390x::inst::*;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-s390x-{name}-{}", std::process::id()));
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

/// What `llvm-mc` assembles from `text` for a z196; `None` without
/// `llvm-mc`.
fn assemble(dir: &TempDir, text: &str) -> Option<Vec<u8>> {
    let source = dir.0.join("code.s");
    std::fs::write(&source, format!(".text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args(["-triple=s390x-linux-gnu", "-mcpu=z196", "-filetype=obj", "code.s", "-o", "code.o"])
        .output()
        .ok()?;
    assert!(out.status.success(), "llvm-mc:\n{text}\n{}", String::from_utf8_lossy(&out.stderr));
    Some(text_of(&std::fs::read(dir.0.join("code.o")).unwrap()))
}

fn r(n: u8) -> Reg {
    Reg::phys(n)
}

/// A frame with slots of 12 and 2000 bytes, `%r6` and up and `%f8` saved.
fn frame() -> Frame {
    Frame {
        slot_offsets: vec![176, 192],
        slot_places: vec![overalign::place(12, 8, 16), overalign::place(2000, 8, 16)],
        dynamic: false,
        outgoing: 0,
        spill_base: -8,
        saved_floats: vec![F8],
        first_saved: R6,
        size: 2208,
        realign: false,
        bare: false,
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

#[test]
fn instructions_as_llvm_mc_assembles_them() {
    let (r2, r3, r4) = (r(R2), r(R3), r(R4));
    let (f0, f2, f4) = (r(F0), r(F0 + 2), r(F0 + 4));
    let alu = |op| Inst::Alu { op, dst: r2, a: r3, b: r4 };
    let add = |dst, imm| Inst::AddImm { dst, src: r3, imm };
    let shift = |op, amount| Inst::ShiftImm { op, dst: r2, src: r3, amount };
    let li = |imm: i64| Inst::LoadImm { dst: r2, imm: imm as u64 };
    let load = |op, off| Inst::Load { op, dst: r2, base: r3, off };
    let store = |op, off| Inst::Store { op, src: r2, base: r3, off };
    let div = |signed, rem, limit| Inst::Div { signed, rem, dst: r2, a: r3, b: r4, limit };
    let falu = |op, double| Inst::FAlu { op, double, dst: f0, a: f2, b: f4 };
    let ftoi = |double, signed, bits| Inst::FToI { double, signed, bits, dst: r2, src: f2 };
    let flag = |mask: u8| format!("lghi %r2, 0\nlghi %r1, 1\nlocgr %r2, %r1, {mask}");
    let nan = |compare: &str| format!("{compare} %f2, %f2\nlghi %r1, 0\nlocgr %r2, %r1, 1");
    let cases: Vec<(Inst, String)> = vec![
        (alu(AluOp::Add), "agrk %r2, %r3, %r4".into()),
        (alu(AluOp::Sub), "sgrk %r2, %r3, %r4".into()),
        (alu(AluOp::And), "ngrk %r2, %r3, %r4".into()),
        (alu(AluOp::Or), "ogrk %r2, %r3, %r4".into()),
        (alu(AluOp::Xor), "xgrk %r2, %r3, %r4".into()),
        (alu(AluOp::Mul), "lgr %r2, %r3\nmsgr %r2, %r4".into()),
        (Inst::Alu { op: AluOp::Mul, dst: r4, a: r3, b: r4 }, "msgr %r4, %r3".into()),
        (Inst::Alu { op: AluOp::Mul, dst: r3, a: r3, b: r4 }, "msgr %r3, %r4".into()),
        (alu(AluOp::Shl), "sllg %r2, %r3, 0(%r4)".into()),
        (alu(AluOp::Shr), "srlg %r2, %r3, 0(%r4)".into()),
        (alu(AluOp::Sar), "srag %r2, %r3, 0(%r4)".into()),
        (add(r2, 5), "lay %r2, 5(%r3)".into()),
        (add(r2, -524288), "lay %r2, -524288(%r3)".into()),
        (add(r2, 524288), "lgr %r2, %r3\nagfi %r2, 524288".into()),
        (add(r3, -7), "aghi %r3, -7".into()),
        (add(r3, 100000), "agfi %r3, 100000".into()),
        (add(r3, 0), "".into()),
        (shift(AluOp::Shl, 13), "sllg %r2, %r3, 13".into()),
        (shift(AluOp::Shr, 63), "srlg %r2, %r3, 63".into()),
        (shift(AluOp::Sar, 1), "srag %r2, %r3, 1".into()),
        (Inst::XorImm { dst: r2, src: r3, imm: 0xffff }, "lgr %r2, %r3\nxilf %r2, 65535".into()),
        (Inst::Not { dst: r2, src: r3 }, "lcgr %r2, %r3\naghi %r2, -1".into()),
        (Inst::Neg { dst: r2, src: r3 }, "lcgr %r2, %r3".into()),
        (Inst::Mov { dst: r2, src: r3 }, "lgr %r2, %r3".into()),
        (Inst::Mov { dst: r2, src: r2 }, "".into()),
        (Inst::Zext { dst: r2, src: r3, bits: 8 }, "llgcr %r2, %r3".into()),
        (Inst::Zext { dst: r2, src: r3, bits: 16 }, "llghr %r2, %r3".into()),
        (Inst::Zext { dst: r2, src: r3, bits: 32 }, "llgfr %r2, %r3".into()),
        (Inst::Field { dst: r2, src: r3, low: 12, bits: 9 }, "risbg %r2, %r3, 55, 191, 52".into()),
        (Inst::Field { dst: r2, src: r3, low: 0, bits: 63 }, "risbg %r2, %r3, 1, 191, 0".into()),
        (Inst::Clear { dst: r2, src: r3, bits: 12 }, "risbg %r2, %r3, 0, 179, 0".into()),
        (Inst::Clear { dst: r2, src: r3, bits: 63 }, "risbg %r2, %r3, 0, 128, 0".into()),
        (Inst::Sext { dst: r2, src: r3, bits: 8 }, "lgbr %r2, %r3".into()),
        (Inst::Sext { dst: r2, src: r3, bits: 16 }, "lghr %r2, %r3".into()),
        (Inst::Sext { dst: r2, src: r3, bits: 32 }, "lgfr %r2, %r3".into()),
        (Inst::ZeroIfZero { dst: r2, cond: r3 }, "cghi %r3, 0\nlghi %r0, 0\nlocgr %r2, %r0, 8".into()),
        (li(0), "lghi %r2, 0".into()),
        (li(-32768), "lghi %r2, -32768".into()),
        (li(32768), "lgfi %r2, 32768".into()),
        (li(-2147483648), "lgfi %r2, -2147483648".into()),
        (li(0xffff_ffff), "llilf %r2, 4294967295".into()),
        (li(1 << 40), "llihf %r2, 256".into()),
        (li(0x0123_4567_89ab_cdef), "llihf %r2, 0x01234567\noilf %r2, 0x89abcdef".into()),
        (li(-0x1_0000_0001), "llihf %r2, 0xfffffffe\noilf %r2, 0xffffffff".into()),
        (load(LoadOp::Bu, 5), "llgc %r2, 5(%r3)".into()),
        (load(LoadOp::Hu, -6), "llgh %r2, -6(%r3)".into()),
        (load(LoadOp::W, 524287), "lgf %r2, 524287(%r3)".into()),
        (load(LoadOp::D, 0), "lg %r2, 0(%r3)".into()),
        (load(LoadOp::D, 600000), "lgfi %r1, 600000\nlg %r2, 0(%r1,%r3)".into()),
        (load(LoadOp::W, -524289), "lgfi %r1, -524289\nlgf %r2, 0(%r1,%r3)".into()),
        (store(StoreOp::B, 4095), "stcy %r2, 4095(%r3)".into()),
        (store(StoreOp::H, 4096), "sthy %r2, 4096(%r3)".into()),
        (store(StoreOp::W, -1), "sty %r2, -1(%r3)".into()),
        (store(StoreOp::D, 8), "stg %r2, 8(%r3)".into()),
        (store(StoreOp::D, 1 << 20), "lgfi %r1, 1048576\nstg %r2, 0(%r1,%r3)".into()),
        (Inst::FLoad { double: false, dst: f0, base: r3, off: 8 }, "ley %f0, 8(%r3)".into()),
        (Inst::FLoad { double: true, dst: f0, base: r3, off: -8 }, "ldy %f0, -8(%r3)".into()),
        (Inst::FStore { double: false, src: f0, base: r3, off: 3 }, "stey %f0, 3(%r3)".into()),
        (Inst::FStore { double: true, src: f0, base: r3, off: 70000 }, "stdy %f0, 70000(%r3)".into()),
        (Inst::LeaFrame { dst: r2, at: FrameRef::Slot(0) }, "lay %r2, 176(%r15)".into()),
        (Inst::LeaFrame { dst: r2, at: FrameRef::Spill(2) }, "lay %r2, -32(%r11)".into()),
        (Inst::ZeroSlot { slot: 0, size: 12 }, "xc 176(12,%r15), 176(%r15)".into()),
        (Inst::ZeroSlot { slot: 0, size: 0 }, "".into()),
        (
            Inst::ZeroSlot { slot: 1, size: 600 },
            "lay %r1, 192(%r15)\nxc 0(256,%r1), 0(%r1)\nla %r1, 256(%r1)\nxc 0(256,%r1), 0(%r1)\nla %r1, 256(%r1)\nxc 0(88,%r1), 0(%r1)".into(),
        ),
        (
            Inst::ZeroSlot { slot: 1, size: 2000 },
            "lay %r1, 192(%r15)\nlghi %r0, 7\n1: xc 0(256,%r1), 0(%r1)\nla %r1, 256(%r1)\nbrctg %r0, 1b\nxc 0(208,%r1), 0(%r1)".into(),
        ),
        (Inst::LoadFrame { w: Width::X, dst: r2, at: FrameRef::Spill(1) }, "lg %r2, -24(%r11)".into()),
        (Inst::LoadFrame { w: Width::D, dst: f0, at: FrameRef::Spill(0) }, "ldy %f0, -16(%r11)".into()),
        (Inst::LoadFrame { w: Width::S, dst: f0, at: FrameRef::InArg(12) }, "ley %f0, 172(%r11)".into()),
        (Inst::LoadFrame { w: Width::X, dst: r2, at: FrameRef::InArg(16) }, "lg %r2, 176(%r11)".into()),
        (Inst::StoreFrame { w: Width::X, src: r2, at: FrameRef::Spill(0) }, "stg %r2, -16(%r11)".into()),
        (Inst::StoreFrame { w: Width::D, src: f0, at: FrameRef::Spill(1) }, "stdy %f0, -24(%r11)".into()),
        (Inst::StoreArg { w: Width::X, src: r2, off: 8 }, "stg %r2, 168(%r15)".into()),
        (Inst::StoreArg { w: Width::S, src: f0, off: 20 }, "stey %f0, 180(%r15)".into()),
        (Inst::StoreArg { w: Width::D, src: f0, off: 24 }, "stdy %f0, 184(%r15)".into()),
        (Inst::LeaSym { dst: r2, sym: "sym".into() }, "larl %r2, sym".into()),
        (Inst::CallSym { sym: "f".into(), args: vec![], rets: vec![] }, "brasl %r14, f@PLT".into()),
        (Inst::CallReg { target: r3, args: vec![], rets: vec![] }, "basr %r14, %r3".into()),
        (Inst::Syscall { nr: 4, args: vec![], rets: vec![] }, "svc 4".into()),
        (Inst::Syscall { nr: 248, args: vec![], rets: vec![] }, "svc 248".into()),
        (Inst::Syscall { nr: 349, args: vec![], rets: vec![] }, "lghi %r1, 349\nsvc 0".into()),
        (Inst::Ret { rets: vec![], to: None }, "ldy %f8, -8(%r11)\nlmg %r6, %r15, 48(%r11)\nbr %r14".into()),
        (Inst::Trap, ".short 0".into()),
        (div(true, false, None), "lgr %r1, %r3\ndsgr %r0, %r4\nlgr %r2, %r1".into()),
        (Inst::MulHigh { dst: r2, a: r3, b: r4 }, "lgr %r1, %r3\nmlgr %r0, %r4\nlgr %r2, %r0".into()),
        (div(true, true, None), "lgr %r1, %r3\ndsgr %r0, %r4\nlgr %r2, %r0".into()),
        (div(false, false, None), "lgr %r1, %r3\nlghi %r0, 0\ndlgr %r0, %r4\nlgr %r2, %r1".into()),
        (div(false, true, None), "lgr %r1, %r3\nlghi %r0, 0\ndlgr %r0, %r4\nlgr %r2, %r0".into()),
        (
            div(true, false, Some(1 << 31)),
            "lgr %r1, %r3\ndsgr %r0, %r4\nclgfi %r1, 2147483648\njlh 1f\n.short 0\n1: lgr %r2, %r1".into(),
        ),
        (
            div(true, true, Some(128)),
            "lgr %r1, %r3\ndsgr %r0, %r4\nclgfi %r1, 128\njlh 1f\n.short 0\n1: lgr %r2, %r0".into(),
        ),
        (Inst::Cmp { cond: Cond::Eq, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(8))),
        (Inst::Cmp { cond: Cond::Ne, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(6))),
        (Inst::Cmp { cond: Cond::Lt, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(4))),
        (Inst::Cmp { cond: Cond::Le, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(12))),
        (Inst::Cmp { cond: Cond::Gt, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(2))),
        (Inst::Cmp { cond: Cond::Ge, dst: r2, a: r3, b: r4 }, format!("cgr %r3, %r4\n{}", flag(10))),
        (Inst::Cmp { cond: Cond::Ltu, dst: r2, a: r3, b: r4 }, format!("clgr %r3, %r4\n{}", flag(4))),
        (Inst::Cmp { cond: Cond::Leu, dst: r2, a: r3, b: r4 }, format!("clgr %r3, %r4\n{}", flag(12))),
        (Inst::Cmp { cond: Cond::Gtu, dst: r2, a: r3, b: r4 }, format!("clgr %r3, %r4\n{}", flag(2))),
        (Inst::Cmp { cond: Cond::Geu, dst: r2, a: r3, b: r4 }, format!("clgr %r3, %r4\n{}", flag(10))),
        (Inst::CmpImm { cond: Cond::Eq, dst: r2, a: r3, imm: 5 }, format!("cghi %r3, 5\n{}", flag(8))),
        (Inst::CmpImm { cond: Cond::Lt, dst: r2, a: r3, imm: -100000 }, format!("cgfi %r3, -100000\n{}", flag(4))),
        (Inst::CmpImm { cond: Cond::Gtu, dst: r2, a: r3, imm: 200 }, format!("clgfi %r3, 200\n{}", flag(2))),
        (Inst::Jump { target: 0 }, "1: j 1b".into()),
        (Inst::Branch { cond: Cond::Eq, a: r3, b: r4, target: 0 }, "1: cgrj %r3, %r4, 8, 1b".into()),
        (Inst::Branch { cond: Cond::Ge, a: r3, b: r4, target: 0 }, "1: cgrj %r3, %r4, 10, 1b".into()),
        (Inst::Branch { cond: Cond::Ltu, a: r3, b: r4, target: 0 }, "1: clgrj %r3, %r4, 4, 1b".into()),
        (Inst::BranchImm { cond: Cond::Ne, a: r3, imm: -5, target: 0 }, "1: cgij %r3, -5, 6, 1b".into()),
        (Inst::BranchImm { cond: Cond::Gtu, a: r3, imm: 200, target: 0 }, "1: clgij %r3, 200, 2, 1b".into()),
        (falu(FOp::Add, true), "ldr %f0, %f2\nadbr %f0, %f4".into()),
        (falu(FOp::Sub, true), "ldr %f0, %f2\nsdbr %f0, %f4".into()),
        (falu(FOp::Mul, true), "ldr %f0, %f2\nmdbr %f0, %f4".into()),
        (falu(FOp::Div, true), "ldr %f0, %f2\nddbr %f0, %f4".into()),
        (falu(FOp::Add, false), "ldr %f0, %f2\naebr %f0, %f4".into()),
        (falu(FOp::Sub, false), "ldr %f0, %f2\nsebr %f0, %f4".into()),
        (falu(FOp::Mul, false), "ldr %f0, %f2\nmeebr %f0, %f4".into()),
        (falu(FOp::Div, false), "ldr %f0, %f2\ndebr %f0, %f4".into()),
        (
            Inst::FAlu { op: FOp::Sub, double: false, dst: f4, a: f2, b: f4 },
            "ldr %f1, %f2\nsebr %f1, %f4\nldr %f4, %f1".into(),
        ),
        (Inst::FAlu { op: FOp::Div, double: true, dst: f2, a: f2, b: f4 }, "ddbr %f2, %f4".into()),
        (Inst::FAlu { op: FOp::Mul, double: true, dst: f2, a: f2, b: f2 }, "mdbr %f2, %f2".into()),
        (Inst::FNeg { double: true, dst: f0, src: f2 }, "lcdbr %f0, %f2".into()),
        (Inst::FNeg { double: false, dst: f0, src: f2 }, "lcebr %f0, %f2".into()),
        (Inst::FSqrt { double: true, dst: f0, src: f2 }, "sqdbr %f0, %f2".into()),
        (Inst::FSqrt { double: false, dst: f0, src: f2 }, "sqebr %f0, %f2".into()),
        (Inst::FMov { dst: f0, src: f2 }, "ldr %f0, %f2".into()),
        (Inst::FZero { dst: f0 }, "lzdr %f0".into()),
        (Inst::FCmp { mask: 8, double: true, dst: r2, a: f2, b: f4 }, format!("cdbr %f2, %f4\n{}", flag(8))),
        (Inst::FCmp { mask: 7, double: false, dst: r2, a: f2, b: f4 }, format!("cebr %f2, %f4\n{}", flag(7))),
        (Inst::CvtIF { double: true, unsigned: false, dst: f0, src: r3 }, "cdgbr %f0, %r3".into()),
        (Inst::CvtIF { double: false, unsigned: false, dst: f0, src: r3 }, "cegbr %f0, %r3".into()),
        (Inst::CvtIF { double: true, unsigned: true, dst: f0, src: r3 }, "cdlgbr %f0, 0, %r3, 0".into()),
        (Inst::CvtIF { double: false, unsigned: true, dst: f0, src: r3 }, "celgbr %f0, 0, %r3, 0".into()),
        (Inst::CvtFF { to_double: true, dst: f0, src: f2 }, "ldebr %f0, %f2".into()),
        (Inst::CvtFF { to_double: false, dst: f0, src: f2 }, "ledbr %f0, %f2".into()),
        (Inst::MovIF { double: true, dst: f0, src: r3 }, "ldgr %f0, %r3".into()),
        (Inst::MovIF { double: false, dst: f0, src: r3 }, "sllg %r1, %r3, 32\nldgr %f0, %r1".into()),
        (Inst::MovFI { double: true, dst: r2, src: f2 }, "lgdr %r2, %f2".into()),
        (Inst::MovFI { double: false, dst: r2, src: f2 }, "lgdr %r2, %f2\nsrag %r2, %r2, 32".into()),
        (ftoi(true, true, 64), format!("cgdbr %r2, 5, %f2\n{}", nan("cdbr"))),
        (ftoi(false, true, 64), format!("cgebr %r2, 5, %f2\n{}", nan("cebr"))),
        (ftoi(true, false, 64), format!("clgdbr %r2, 5, %f2, 0\n{}", nan("cdbr"))),
        (ftoi(false, false, 64), format!("clgebr %r2, 5, %f2, 0\n{}", nan("cebr"))),
        (ftoi(true, true, 32), format!("cfdbr %r2, 5, %f2\n{}\nlgfr %r2, %r2", nan("cdbr"))),
        (ftoi(false, false, 32), format!("clfebr %r2, 5, %f2, 0\n{}\nlgfr %r2, %r2", nan("cebr"))),
        (
            ftoi(false, true, 8),
            format!(
                "cfebr %r2, 5, %f2\n{}\nlgfr %r2, %r2\ncghi %r2, 127\nlghi %r1, 127\nlocgr %r2, %r1, 2\ncghi %r2, -128\nlghi %r1, -128\nlocgr %r2, %r1, 4\nllgcr %r2, %r2",
                nan("cebr")
            ),
        ),
        (
            ftoi(true, false, 16),
            format!(
                "clfdbr %r2, 5, %f2, 0\n{}\nllgfr %r2, %r2\ncgfi %r2, 65535\nlgfi %r1, 65535\nlocgr %r2, %r1, 2",
                nan("cdbr")
            ),
        ),
        (
            Inst::FSelect { dst: f0, cond: r3, a: f2, b: f4 },
            "cghi %r3, 0\nldr %f1, %f2\njlh 1f\nldr %f1, %f4\n1: ldr %f0, %f1".into(),
        ),
    ];
    let dir = TempDir::new("encodings");
    for (inst, text) in &cases {
        let Some(want) = assemble(&dir, text) else {
            eprintln!("no llvm-mc: skipped");
            return;
        };
        assert_eq!(code(std::slice::from_ref(inst), 0), want, "{inst:?}\n{text}");
    }
    // The long forms of the jumps between blocks.
    let long = [
        (Inst::Jump { target: 0 }, "1: jg 1b"),
        (Inst::Branch { cond: Cond::Eq, a: r3, b: r4, target: 0 }, "1: cgr %r3, %r4\nbrcl 8, 1b"),
        (Inst::Branch { cond: Cond::Leu, a: r3, b: r4, target: 0 }, "1: clgr %r3, %r4\nbrcl 12, 1b"),
        (Inst::BranchImm { cond: Cond::Ne, a: r3, imm: -5, target: 0 }, "1: cghi %r3, -5\nbrcl 6, 1b"),
        (Inst::BranchImm { cond: Cond::Gtu, a: r3, imm: 200, target: 0 }, "1: clgfi %r3, 200\nbrcl 2, 1b"),
    ];
    for (inst, text) in &long {
        let want = assemble(&dir, text).expect("found above");
        assert_eq!(code(std::slice::from_ref(inst), 1), want, "{inst:?}\n{text}");
    }
    // The entry of an executable.
    let want = assemble(
        &dir,
        "lg %r2, 0(%r15)\nlay %r3, 8(%r15)\naghi %r15, -160\nnill %r15, 65520\nbrasl %r14, main@PLT\nsvc 248\n.short 0",
    );
    assert_eq!(ryvex_s390x::start(true).code, want.expect("found above"));
    // A function: registers saved in the area of the caller, the frame
    // pointer, a frame with the area of its own callees.
    let f = ryvex_ir::parse::function("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:ptr = slot 24, 16\n  store v0, v1\n  v2:i64 = load v1+8\n  ret v2\n}\n").unwrap();
    let c = ryvex_s390x::compile_function(&f).unwrap();
    let head = assemble(&dir, "stmg %r11, %r15, 88(%r15)\nlgr %r11, %r15\naghi %r15, -184\nnill %r15, 65520").unwrap();
    let tail = assemble(&dir, "lmg %r11, %r15, 88(%r11)\nbr %r14").unwrap();
    assert!(c.code.starts_with(&head) && c.code.ends_with(&tail), "{:02x?}", c.code);
}
