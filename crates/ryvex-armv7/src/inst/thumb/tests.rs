//! The encodings of Thumb-2, as `llvm-mc -triple=thumbv7a-linux-gnueabihf
//! -mattr=+vfp3d16 -show-encoding` gives them (and `llvm-objdump` for the
//! branches), halfword by halfword.

use super::*;
use ryvex_codegen::overalign;

fn reg(n: u8) -> Reg {
    Reg::phys(n)
}

fn frame() -> Frame {
    Frame {
        slot_offsets: vec![-16, -5000],
        slot_places: vec![overalign::place(8, 8, 8), overalign::place(8, 8, 8)],
        spill_base: -16,
        spill_at: vec![],
        saved: vec![],
        size: 5016,
        dynamic: false,
        outgoing: 0,
        home: 0,
        pic: false,
        leaf: None,
    }
}

fn halfwords(code: &[u8]) -> Vec<u16> {
    code.chunks(2).map(|c| u16::from_le_bytes(c.try_into().unwrap())).collect()
}

/// The halfwords of an instruction; `live`: the flags it leaves are read.
fn emit(inst: Inst, live: bool) -> Vec<u16> {
    let mut asm = Asm::thumb(1, vec![]);
    asm.flags_live = live;
    asm.emit(&inst, &frame(), None);
    halfwords(&asm.code)
}

fn one(inst: Inst) -> Vec<u16> {
    emit(inst, false)
}

fn live(inst: Inst) -> Vec<u16> {
    emit(inst, true)
}

#[test]
fn modified_immediates() {
    assert_eq!(thumb_imm(0xff), Some(0xff));
    assert_eq!(thumb_imm(0x00ab_00ab), Some(0x1ab));
    assert_eq!(thumb_imm(0xab00_ab00), Some(0x2ab));
    assert_eq!(thumb_imm(0xabab_abab), Some(0x3ab));
    assert_eq!(thumb_imm(0xff00_0000), Some(0x47f)); // adc r0, r1, #0xff000000: i=0 imm3=4 imm8=0x7f
    assert_eq!(thumb_imm(0x0003_fc00), Some(0xb7f)); // 0xff << 10
    // A32 holds some that Thumb-2 does not, and the other way round.
    assert_eq!(thumb_imm(0x0000_0101), None);
    assert_eq!(thumb_imm(0xf000_000f), None);
    assert!(imm_fits(0xf000_000f).is_some());
    assert_eq!(thumb_imm(0x0001_fe00), Some(0xbff)); // 0xff << 9: an odd rotation A32 has not
    assert!(imm_fits(0x0001_fe00).is_none());
}

#[test]
fn data_processing() {
    let alu = |op, s, d, a, b| Inst::Alu { op, s, dst: reg(d), a: reg(a), b };
    let r = |n| Op2::Reg(reg(n));
    assert_eq!(one(alu(AluOp::Add, false, 0, 1, r(2))), [0x1888]); // adds r0, r1, r2
    assert_eq!(live(alu(AluOp::Add, false, 0, 1, r(2))), [0xeb01, 0x0002]); // add.w r0, r1, r2
    assert_eq!(live(alu(AluOp::Add, false, 8, 8, r(1))), [0x4488]); // add r8, r1
    assert_eq!(live(alu(AluOp::Sub, true, 0, 1, Op2::Imm(255))), [0xf1b1, 0x00ff]); // subs.w r0, r1, #255
    let shifted = Op2::Shifted(reg(2), Shift::Lsl, 3);
    assert_eq!(one(alu(AluOp::Orr, false, 0, 1, shifted)), [0xea41, 0x00c2]); // orr.w r0, r1, r2, lsl #3
    assert_eq!(one(alu(AluOp::Adc, false, 0, 1, Op2::Imm(0xff00_0000))), [0xf141, 0x407f]); // adc r0, r1, #0xff000000
    assert_eq!(one(alu(AluOp::And, false, 0, 0, r(1))), [0x4008]); // ands r0, r1
    assert_eq!(one(alu(AluOp::Add, false, 9, 1, Op2::Imm(4001))), [0xf601, 0x79a1]); // addw r9, r1, #4001
    // 4000 is a modified immediate: add.w r9, r1, #4000
    assert_eq!(one(alu(AluOp::Add, false, 9, 1, Op2::Imm(4000))), [0xf501, 0x697a]);
    assert_eq!(one(alu(AluOp::Sub, false, 9, 1, Op2::Imm(4001))), [0xf6a1, 0x79a1]); // subw r9, r1, #4001
    assert_eq!(one(alu(AluOp::Rsc, false, 0, 1, r(2))), [0xeb62, 0x0001]); // sbc.w r0, r2, r1
    // mvn.w r0, r1; adc r0, r0, #0
    assert_eq!(one(alu(AluOp::Rsc, false, 0, 1, Op2::Imm(0))), [0xea6f, 0x0001, 0xf140, 0x0000]);
    assert_eq!(one(alu(AluOp::Rsb, false, 0, 1, Op2::Imm(0))), [0x4248]); // rsbs r0, r1, #0
    assert_eq!(live(alu(AluOp::Add, false, 0, 1, Op2::Imm(0x00ab_00ab))), [0xf101, 0x10ab]); // add.w r0, r1, #0xab00ab
    assert_eq!(live(alu(AluOp::Add, false, 0, 1, Op2::Imm(0x0003_fc00))), [0xf501, 0x307f]); // add.w r0, r1, #0x3fc00
    assert_eq!(one(alu(AluOp::Sub, false, SP, SP, r(4))), [0xebad, 0x0d04]); // sub.w sp, sp, r4
}

#[test]
fn comparisons_and_it_blocks() {
    let cmp = |cond, neg, a, b| Inst::Cmp { cond, neg, a: reg(a), b };
    assert_eq!(one(cmp(Cond::Al, false, 3, Op2::Imm(0))), [0x2b00]); // cmp r3, #0
    assert_eq!(one(cmp(Cond::Eq, true, 3, Op2::Imm(1))), [0xbf08, 0xf113, 0x0f01]); // it eq; cmneq.w r3, #1
    assert_eq!(one(cmp(Cond::Al, false, 8, Op2::Reg(reg(1)))), [0x4588]); // cmp r8, r1
    assert_eq!(one(cmp(Cond::Al, true, 1, Op2::Reg(reg(2)))), [0x42d1]); // cmn r1, r2
    let movc = |cond, d, src| Inst::MovCond { cond, dst: reg(d), src };
    assert_eq!(live(movc(Cond::Lt, 0, Op2::Imm(1))), [0xbfb8, 0x2001]); // it lt; movlt r0, #1
    assert_eq!(live(movc(Cond::Ne, 9, Op2::Reg(reg(1)))), [0xbf18, 0x4689]); // it ne; movne r9, r1
    // it gt; vmovgt.f64 d8, d1
    assert_eq!(live(Inst::FMovCond { cond: Cond::Gt, dst: reg(D0 + 8), src: reg(D0 + 1) }), [0xbfc8, 0xeeb0, 0x8b41]);
    // vmrs APSR_nzcv, fpscr after the comparison
    let fcmp = one(Inst::FCmp { double: true, a: reg(D0), b: reg(D0 + 1) });
    assert_eq!(&fcmp[2..], [0xeef1, 0xfa10]);
}

#[test]
fn multiplications_extensions_shifts() {
    let (a, b, c, d) = (reg(0), reg(1), reg(2), reg(3));
    assert_eq!(live(Inst::Mul { dst: a, a: b, b: c }), [0xfb01, 0xf002]); // mul r0, r1, r2
    assert_eq!(one(Inst::Mul { dst: a, a, b }), [0x4348]); // muls r0, r1, r0
    assert_eq!(one(Inst::Umull { lo: a, hi: b, a: c, b: d }), [0xfba2, 0x0103]); // umull r0, r1, r2, r3
    assert_eq!(one(Inst::Smull { lo: a, hi: b, a: c, b: d }), [0xfb82, 0x0103]); // smull r0, r1, r2, r3
    assert_eq!(one(Inst::Ext { op: Ext::Uxtb, dst: a, src: b }), [0xb2c8]); // uxtb r0, r1
    assert_eq!(one(Inst::Ext { op: Ext::Sxth, dst: reg(9), src: b }), [0xfa0f, 0xf981]); // sxth.w r9, r1
    assert_eq!(one(Inst::Sat { signed: true, bits: 8, dst: a, src: b }), [0xf301, 0x0007]); // ssat r0, #8, r1
    assert_eq!(one(Inst::Sat { signed: false, bits: 16, dst: a, src: b }), [0xf381, 0x0010]); // usat r0, #16, r1
    assert_eq!(one(Inst::ShiftReg { op: Shift::Lsl, dst: a, src: a, amount: b }), [0x4088]); // lsls r0, r1
    assert_eq!(one(Inst::ShiftReg { op: Shift::Asr, dst: c, src: d, amount: reg(4) }), [0xfa43, 0xf204]); // asr.w r2, r3, r4
    let movop = |not, d, src| Inst::MovOp { not, dst: reg(d), src };
    assert_eq!(one(movop(true, 0, Op2::Reg(b))), [0x43c8]); // mvns r0, r1
    assert_eq!(one(movop(false, 0, Op2::Shifted(b, Shift::Lsl, 3))), [0x00c8]); // lsls r0, r1, #3
    assert_eq!(one(movop(false, 9, Op2::Shifted(b, Shift::Lsr, 3))), [0xea4f, 0x09d1]); // lsr.w r9, r1, #3
}

#[test]
fn constants_loads_and_stores() {
    let li = |k| Inst::LoadImm { dst: reg(0), imm: k };
    assert_eq!(one(li(5)), [0x2005]); // movs r0, #5
    assert_eq!(live(li(5)), [0xf04f, 0x0005]); // mov.w r0, #5
    assert_eq!(one(li(0x1234_5678)), [0xf245, 0x6078, 0xf2c1, 0x2034]); // movw r0, #0x5678; movt r0, #0x1234
    assert_eq!(one(li(0xffff_ff00)), [0xf06f, 0x00ff]); // mvn r0, #255
    let load = |op, d, b, off| Inst::Load { op, dst: reg(d), base: reg(b), off };
    assert_eq!(one(load(MemOp::Word, 0, 1, 4)), [0x6848]); // ldr r0, [r1, #4]
    assert_eq!(one(load(MemOp::Byte, 9, 1, -4)), [0xf811, 0x9c04]); // ldrb r9, [r1, #-4]
    assert_eq!(one(load(MemOp::Word, 0, SP, 8)), [0x9802]); // ldr r0, [sp, #8]
    // strh.w r0, [r1, #4094]
    assert_eq!(one(Inst::Store { op: MemOp::Half, src: reg(0), base: reg(1), off: 4094 }), [0xf8a1, 0x0ffe]);
    // A slot of the frame, from sp: ldr.w r0, [sp, #5000] is too far for
    // 2 bytes, not for 4 (5016 - 16 = 5000 is beyond 4095: from fp).
    // ldr r0, [r11, #-16]
    let near = one(Inst::LoadFrame { w: Width::W, dst: reg(0), at: FrameRef::Slot(0) });
    assert_eq!(near, [0xf85b, 0x0c10]);
}

#[test]
fn calls_returns_and_the_frame() {
    let mut asm = Asm::thumb(1, vec![]);
    let f = Frame { size: 16, ..frame() };
    asm.prologue(&f);
    // push {r11, lr}; mov r11, sp; sub sp, #16
    assert_eq!(halfwords(&asm.code), [0xe92d, 0x4800, 0x46eb, 0xb084]);
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::Ret { rets: vec![] }, &f, None);
    // mov sp, r11; pop {r11, pc}
    assert_eq!(halfwords(&asm.code), [0x46dd, 0xe8bd, 0x8800]);
    assert_eq!(one(Inst::CallReg { target: reg(3), args: vec![], rets: vec![] }), [0x4798]); // blx r3
    assert_eq!(one(Inst::Svc { args: vec![], rets: vec![] }), [0xdf00]); // svc #0
    assert_eq!(one(Inst::Trap), [0xde00]); // udf #0
    // bne.n over the udf (to its own address plus 4); udf #0
    assert_eq!(one(Inst::TrapIf { cond: Cond::Eq }), [0xd100, 0xde00]);
    // vadd.f64 d0, d1, d2, the bits of A32 in halfwords
    assert_eq!(
        one(Inst::FAlu { op: FOp::Add, double: true, dst: reg(D0), a: reg(D0 + 1), b: reg(D0 + 2) }),
        [0xee31, 0x0b02]
    );
    // A slot rounded to 64 bytes: add, then bfc r0, #0, #6
    let f = Frame { slot_places: vec![overalign::place(8, 8, 8), overalign::place(40, 64, 8)], ..frame() };
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::LeaFrame { dst: reg(0), at: FrameRef::Slot(1) }, &f, None);
    let h = halfwords(&asm.code);
    assert_eq!(h[h.len() - 2..], [0xf36f, 0x0005]);
}

#[test]
fn symbols_and_the_global_offset_table() {
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::LeaSym { dst: reg(0), sym: "x".into() }, &frame(), None);
    assert_eq!(halfwords(&asm.code), [0xf240, 0x0000, 0xf2c0, 0x0000]); // movw r0, #0; movt r0, #0
    let kinds: Vec<_> = asm.relocs.iter().map(|r| (r.offset, r.kind, r.addend)).collect();
    assert_eq!(kinds, [(0, RelocKind::ThmMovwAbs, 0), (4, RelocKind::ThmMovtAbs, 0)]);
    let pic = Frame { pic: true, ..frame() };
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::LeaSym { dst: reg(0), sym: "x".into() }, &pic, None);
    // movw; movt; add r0, pc
    assert_eq!(halfwords(&asm.code), [0xf240, 0x0000, 0xf2c0, 0x0000, 0x4478]);
    let kinds: Vec<_> = asm.relocs.iter().map(|r| (r.offset, r.kind, r.addend)).collect();
    assert_eq!(kinds, [(0, RelocKind::ThmMovwPrel, -12), (4, RelocKind::ThmMovtPrel, -8)]);
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::LoadGot { dst: reg(0), sym: "x".into() }, &pic, None);
    // mov r0, pc; ldr.w r0, [r0, #4]; b.n over the word; the word; add r0,
    // pc; ldr r0, [r0]
    assert_eq!(halfwords(&asm.code), [0x4678, 0xf8d0, 0x0004, 0xe001, 0, 0, 0x4478, 0x6800]);
    assert_eq!((asm.relocs[0].offset, asm.relocs[0].kind, asm.relocs[0].addend), (8, RelocKind::ArmGotPrel, -8));
    let mut asm = Asm::thumb(1, vec![]);
    asm.emit(&Inst::CallSym { sym: "f".into(), args: vec![], rets: vec![] }, &frame(), None);
    assert_eq!(halfwords(&asm.code), [0xf7ff, 0xfffe]);
    assert_eq!((asm.relocs[0].kind, asm.relocs[0].addend), (RelocKind::ThmCall, -4));
    assert_eq!(asm.calls[0].start..asm.calls[0].end, 0..4);
}

/// `beq.w` over 600 bytes, `b.n` back; `bne.n` over a `b.w` of more than 1
/// MiB (a conditional branch does not reach it), `b.w` back.
#[test]
fn branches_near_and_far() {
    let write = |sizes: Vec<u8>| {
        let mut asm = Asm::thumb(4, sizes);
        let f = frame();
        asm.emit(&Inst::Branch { cond: Cond::Eq, target: 1 }, &f, None);
        for _ in 0..300 {
            asm.emit(&Inst::Trap, &f, None);
        }
        asm.block_at[1] = asm.code.len();
        asm.emit(&Inst::Jump { target: 0 }, &f, None);
        asm.block_at[2] = asm.code.len();
        asm.emit(&Inst::Branch { cond: Cond::Eq, target: 3 }, &f, None);
        for _ in 0..600_000 {
            asm.emit(&Inst::Trap, &f, None);
        }
        asm.block_at[3] = asm.code.len();
        asm.emit(&Inst::Jump { target: 2 }, &f, None);
        asm
    };
    let sizes = write(vec![]).shortened();
    assert_eq!(sizes, [4, 2, 6, 4]);
    let mut asm = write(sizes);
    asm.finish().unwrap();
    let h = halfwords(&asm.code);
    assert_eq!(h[..2], [0xf000, 0x812c]); // beq.w
    assert_eq!(h[302..307], [0xe6d0, 0xd101, 0xf124, 0xbfc0, 0xde00]); // b.n; bne.n; b.w
    assert_eq!(h[h.len() - 2..], [0xf6db, 0xb83b]); // b.w
}

#[test]
fn flags_read_later() {
    let cmp = Inst::Cmp { cond: Cond::Al, neg: false, a: reg(0), b: Op2::Imm(0) };
    let add = Inst::Alu { op: AluOp::Add, s: false, dst: reg(1), a: reg(1), b: Op2::Imm(1) };
    let mov = Inst::MovCond { cond: Cond::Eq, dst: reg(2), src: Op2::Imm(1) };
    let live = flags_live_after(&[add.clone(), cmp.clone(), add.clone(), mov, add]);
    assert_eq!(live, [false, true, true, false, false]);
}

/// The jump written again goes to the table of the first one, however far
/// behind it is.
#[test]
fn table_jumps_written_again() {
    for far in [0, 2000, 4070, 4080, 4082, 70_000, 1_048_600, 15_000_002] {
        let mut asm = Asm::thumb(1, vec![]);
        asm.t_table_jump(R0, 0, &[0, 0, 0]);
        // lsl.w ip, r0, #2; add pc, ip; udf; three b.w
        assert_eq!(asm.code[..8], [0x4f, 0xea, 0x80, 0x0c, 0xe7, 0x44, 0x00, 0xde]);
        assert_eq!(asm.code.len(), 20);
        asm.code.resize(20 + far, 0);
        asm.t_table_jump(R0, 0, &[0, 0, 0]);
        let again: Vec<u32> = asm.code[20 + far..].chunks(2).map(|h| u16::from_le_bytes([h[0], h[1]]) as u32).collect();
        assert_eq!(again[again.len() - 1], 0x44e7);
        let mut behind = 0;
        for h in again[2..again.len() - 1].chunks(2) {
            let imm = (h[0] >> 10 & 1) << 11 | (h[1] >> 12 & 7) << 8 | h[1] & 0xff;
            assert_eq!(h[1] & 0x8f00, 0x0c00);
            behind += match h[0] & 0xfbff {
                0xf2ac => imm,
                0xf1ac if imm < 0x100 => imm,
                0xf1ac => (0x80 | imm & 0x7f).rotate_right(imm >> 7),
                _ => panic!("{:#x}", h[0]),
            };
        }
        // The `add` reads its address plus 4.
        assert_eq!(asm.code.len() - 2 + 4 - behind as usize, 8, "{far}");
        asm.finish().unwrap();
    }
}
