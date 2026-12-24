//! The instructions of [`super`] in the Thumb-2 encoding
//! ([`ryvex_codegen::thumb`]): halfwords, an instruction of 2 bytes or of 4
//! (two halfwords, the first one first), as `clang -mthumb` and GNU as
//! write them.
//!
//! The encoding of 2 bytes is chosen where one holds the instruction: low
//! registers (r0 to r7), small constants, an offset from sp; one that sets
//! the flags (outside an IT block, `adds`, `movs`, `lsls`...) only where
//! the instruction asks for them or where no instruction reads those it
//! leaves ([`Asm::flags_live`]). A constant of an instruction of 4 bytes
//! is the "modified immediate" of Thumb-2 ([`thumb_imm`]), whose values
//! are not all those of A32: the selection asks for those
//! ([`crate::lower`]), or for the 12 bits of `addw` and `subw`.
//!
//! What A32 makes conditional is in an IT block of one instruction
//! (`it lt; movlt r0, #1`), or under a branch over it (`udf` of a trap).
//! The branches to blocks are of 4 bytes, or of 2 where the block is
//! near ([`Asm::shortened`]); a conditional one reaches 1 MiB either way
//! (beyond, it branches over a `b.w` of the other condition), another 16
//! MiB.
//!
//! A word of data among the instructions (an address of the GOT) is read
//! from the address of an instruction (`mov rX, pc`), not from pc rounded
//! down to 4 bytes as `ldr rX, [pc, #k]` does: a function of Thumb code is
//! aligned to 2 bytes only ([`ryvex_codegen::CompiledFunction::is_thumb`]),
//! and ARMv7 loads a word at any address.
//!
//! The instructions of VFP have the bits of A32 with the condition `al`,
//! in two halfwords.

use super::*;

/// The constant as an instruction of Thumb-2 of 4 bytes holds it, if it
/// can: its 12 bits `i:imm3:imm8` (a byte, a byte repeated in the halves
/// or the four bytes of the word, or a byte of top bit 1 rotated right by
/// 8 to 31).
pub fn thumb_imm(x: u32) -> Option<u32> {
    let b = x & 0xff;
    if x < 256 {
        return Some(x);
    }
    if x == b * 0x0001_0001 {
        return Some(0x100 | b);
    }
    if x == ((x >> 8) & 0xff) * 0x0100_0100 {
        return Some(0x200 | ((x >> 8) & 0xff));
    }
    if x == b * 0x0101_0101 {
        return Some(0x300 | b);
    }
    (8..32).find_map(|rot| {
        let v = x.rotate_left(rot);
        (v < 256 && v & 0x80 != 0).then_some((rot << 7) | (v & 0x7f))
    })
}

/// The fields of the 12 bits of [`thumb_imm`] in an instruction, as a
/// word (the first halfword high): `i` in bit 26, `imm3` in 12 to 14,
/// `imm8` in 0 to 7.
fn imm_fields(e: u32) -> u32 {
    (((e >> 11) & 1) << 26) | (((e >> 8) & 7) << 12) | (e & 0xff)
}

/// The number of a data-processing operation of Thumb-2 (bits 21 to 24 of
/// the word).
fn t_op(op: AluOp) -> u32 {
    match op {
        AluOp::And => 0,
        AluOp::Bic => 1,
        AluOp::Orr => 2,
        AluOp::Eor => 4,
        AluOp::Add => 8,
        AluOp::Adc => 10,
        AluOp::Sbc => 11,
        AluOp::Sub => 13,
        AluOp::Rsb => 14,
        AluOp::Rsc => unreachable!("Thumb-2 has no rsc"),
    }
}

/// `orr` with no first operand: `mov`.
const T_ORR: u32 = 2;
/// `orn` with no first operand: `mvn`.
const T_ORN: u32 = 3;

/// The operations of 2 bytes on two low registers (`ands r0, r1`...), by
/// their number, which set the flags.
fn alu16(op: AluOp) -> Option<u32> {
    match op {
        AluOp::And => Some(0),
        AluOp::Eor => Some(1),
        AluOp::Adc => Some(5),
        AluOp::Sbc => Some(6),
        AluOp::Orr => Some(12),
        AluOp::Bic => Some(14),
        _ => None,
    }
}

fn low(r: u8) -> bool {
    r < 8
}

/// The instructions whose encoding is that of A32 in both sets (VFP, and
/// those without code): [`Asm::emit`] writes them for both.
pub fn same_in_both(inst: &Inst) -> bool {
    matches!(
        inst,
        Inst::FAlu { .. }
            | Inst::FMulAcc { .. }
            | Inst::FLoad { .. }
            | Inst::FStore { .. }
            | Inst::FUn { .. }
            | Inst::FMov { .. }
            | Inst::FConst { .. }
            | Inst::FCmp { .. }
            | Inst::CvtFF { .. }
            | Inst::CvtIF { .. }
            | Inst::CvtFI { .. }
            | Inst::MovIF { .. }
            | Inst::MovFI { .. }
            | Inst::MovIF64 { .. }
            | Inst::FInsertHigh { .. }
            | Inst::FExtractHigh { .. }
            | Inst::Landing
            | Inst::UnwindTo { .. }
    )
}

/// Whether the instruction reads the flags; whether it writes them all
/// (a comparison, an operation with `s`).
fn flags_of(inst: &Inst) -> (bool, bool) {
    match inst {
        Inst::Branch { .. }
        | Inst::MovCond { .. }
        | Inst::SetCond { .. }
        | Inst::FMovCond { .. }
        | Inst::TrapIf { .. } => (true, false),
        Inst::Cmp { cond, .. } => (*cond != Cond::Al, true),
        Inst::Alu { op, s, .. } => (matches!(op, AluOp::Adc | AluOp::Sbc | AluOp::Rsc), *s),
        Inst::FCmp { .. } => (false, true),
        _ => (false, false),
    }
}

/// A comparison of a low register with 0 and a branch on `eq` or `ne`
/// after it, whose flags nothing reads after the branch: the register,
/// the condition and the block, for [`Asm::t_branch_zero`].
pub fn zero_branch(insts: &[Inst], flags_live_after_branch: bool) -> Option<(u8, Cond, usize)> {
    match insts {
        [
            Inst::Cmp { cond: Cond::Al, a, b: Op2::Imm(0), .. },
            Inst::Branch { cond: cond @ (Cond::Eq | Cond::Ne), target },
            ..,
        ] if low(a.num()) && !flags_live_after_branch => Some((a.num(), *cond, *target)),
        _ => None,
    }
}

/// For each instruction of a block, whether an instruction after it reads
/// the flags it leaves before another writes them all. Flags never pass
/// from a block to another: a comparison is read in its block.
pub fn flags_live_after(insts: &[Inst]) -> Vec<bool> {
    let mut live = false;
    let mut after = vec![false; insts.len()];
    for (i, inst) in insts.iter().enumerate().rev() {
        after[i] = live;
        let (reads, writes) = flags_of(inst);
        if reads {
            live = true;
        } else if writes {
            live = false;
        }
    }
    after
}

/// `push {fp, lr}` in Thumb-2 (`stmdb sp!, {r11, lr}`).
pub const T_PUSH_FP_LR: u32 = 0xe92d_4800;
/// `pop {fp, pc}` (`ldmia sp!, {r11, pc}`), which returns to Thumb or A32
/// code as the bit 0 of the address says.
pub const T_POP_FP_PC: u32 = 0xe8bd_8800;
/// `bx lr`.
pub const T_BX_LR: u32 = 0x4770;
/// `udf #0`.
pub const T_UDF: u32 = 0xde00;
/// `svc #0`.
pub const T_SVC0: u32 = 0xdf00;
/// `bl` to itself plus 4: the field a relocation fills, with the addend
/// -4 of the address the processor reads for pc.
pub const T_BL: u32 = 0xf7ff_fffe;
/// `mrc p15, 0, r1, c13, c0, 3`: the thread pointer, from `TPIDRURO`.
pub const T_MRC_TP_R1: u32 = 0xee1d_1f70;

impl Asm {
    /// An instruction of 2 bytes.
    pub fn t16(&mut self, h: u32) {
        debug_assert!(h <= 0xffff, "{h:#x} in a halfword");
        self.code.extend_from_slice(&(h as u16).to_le_bytes())
    }

    /// An instruction of 4 bytes: the first halfword is the high one of
    /// `w`.
    pub fn t32(&mut self, w: u32) {
        self.t16(w >> 16);
        self.t16(w & 0xffff)
    }

    fn patch16(&mut self, at: usize, h: u32) {
        self.code[at..at + 2].copy_from_slice(&(h as u16).to_le_bytes())
    }

    fn patch32(&mut self, at: usize, w: u32) {
        self.patch16(at, w >> 16);
        self.patch16(at + 2, w & 0xffff)
    }

    /// `it cond`: the next instruction runs when the condition holds.
    fn it(&mut self, cond: Cond) {
        debug_assert!(cond != Cond::Al, "an IT block of `al`");
        self.t16(0xbf08 | ((cond as u32) << 4))
    }

    /// `mov rd, rm` (2 bytes for any registers; the flags left).
    pub fn t_mov(&mut self, rd: u8, rm: u8) {
        if rd != rm {
            self.t16(0x4600 | ((rd as u32 & 8) << 4) | (n(rm) << 3) | (rd as u32 & 7))
        }
    }

    /// A data-processing instruction of 4 bytes with a constant of
    /// [`thumb_imm`].
    fn t_dp_imm(&mut self, op: u32, s: bool, rd: u8, rn: u8, e: u32) {
        self.t32(0xf000_0000 | (op << 21) | ((s as u32) << 20) | (n(rn) << 16) | (n(rd) << 8) | imm_fields(e))
    }

    /// A data-processing instruction of 4 bytes on a register shifted by a
    /// constant (0 to 31).
    #[allow(clippy::too_many_arguments)]
    fn t_dp_reg(&mut self, op: u32, s: bool, rd: u8, rn: u8, rm: u8, sh: Shift, amount: u8) {
        let k = amount as u32;
        self.t32(
            0xea00_0000
                | (op << 21)
                | ((s as u32) << 20)
                | (n(rn) << 16)
                | ((k >> 2) << 12)
                | (n(rd) << 8)
                | ((k & 3) << 6)
                | ((sh as u32) << 4)
                | n(rm),
        )
    }

    /// `addw` or `subw`: a constant of 12 bits, the flags left.
    fn t_addw(&mut self, sub: bool, rd: u8, rn: u8, k: u32) {
        debug_assert!(k < 4096);
        let base = if sub { 0xf2a0_0000 } else { 0xf200_0000 };
        self.t32(base | (((k >> 11) & 1) << 26) | (n(rn) << 16) | (((k >> 8) & 7) << 12) | (n(rd) << 8) | (k & 0xff))
    }

    /// `rd = rn op b`, setting the flags when `s`.
    pub fn t_alu(&mut self, op: AluOp, s: bool, rd: u8, rn: u8, b: Op2) {
        // An encoding of 2 bytes that sets the flags may be chosen.
        let flags = s || !self.flags_live;
        match b {
            Op2::Reg(rm) => {
                let rm = rm.num();
                if op == AluOp::Rsc {
                    // b - a - !carry: `sbc` of the operands swapped.
                    return self.t_dp_reg(t_op(AluOp::Sbc), s, rd, rm, rn, Shift::Lsl, 0);
                }
                if flags && low(rd) && low(rn) && low(rm) {
                    let (rd, rn, rm) = (rd as u32, rn as u32, rm as u32);
                    match op {
                        AluOp::Add => return self.t16(0x1800 | (rm << 6) | (rn << 3) | rd),
                        AluOp::Sub => return self.t16(0x1a00 | (rm << 6) | (rn << 3) | rd),
                        _ => {
                            let commutes = matches!(op, AluOp::And | AluOp::Eor | AluOp::Orr | AluOp::Adc);
                            match alu16(op) {
                                Some(code) if rd == rn => return self.t16(0x4000 | (code << 6) | (rm << 3) | rd),
                                Some(code) if rd == rm && commutes => {
                                    return self.t16(0x4000 | (code << 6) | (rn << 3) | rd);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                // `add rdn, rm`: 2 bytes for any registers, the flags left.
                let plain = |r: u8| r != SP && r != PC;
                if op == AluOp::Add && !s && (rd == rn || rd == rm) && plain(rd) && plain(rn) && plain(rm) {
                    let other = if rd == rn { rm } else { rn };
                    return self.t16(0x4400 | ((rd as u32 & 8) << 4) | (n(other) << 3) | (rd as u32 & 7));
                }
                self.t_dp_reg(t_op(op), s, rd, rn, rm, Shift::Lsl, 0)
            }
            Op2::Shifted(rm, sh, k) => {
                debug_assert!((1..32).contains(&k), "a shift by {k}");
                self.t_dp_reg(t_op(op), s, rd, rn, rm.num(), sh, k)
            }
            Op2::Imm(k) => {
                if op == AluOp::Rsc {
                    // k - a - !carry = k + !a + carry: `mvn` then `adc`.
                    self.t_dp_reg(T_ORN, false, rd, PC, rn, Shift::Lsl, 0);
                    let e = thumb_imm(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction"));
                    return self.t_dp_imm(t_op(AluOp::Adc), s, rd, rd, e);
                }
                if flags && low(rd) && low(rn) {
                    let (rd, rn) = (rd as u32, rn as u32);
                    match op {
                        AluOp::Add | AluOp::Sub if k < 8 => {
                            let base = if op == AluOp::Add { 0x1c00 } else { 0x1e00 };
                            return self.t16(base | (k << 6) | (rn << 3) | rd);
                        }
                        AluOp::Add | AluOp::Sub if rd == rn && k < 256 => {
                            let base = if op == AluOp::Add { 0x3000 } else { 0x3800 };
                            return self.t16(base | (rd << 8) | k);
                        }
                        AluOp::Rsb if k == 0 => return self.t16(0x4240 | (rn << 3) | rd),
                        _ => {}
                    }
                }
                if let Some(e) = thumb_imm(k) {
                    return self.t_dp_imm(t_op(op), s, rd, rn, e);
                }
                assert!(
                    !s && k < 4096 && matches!(op, AluOp::Add | AluOp::Sub),
                    "the constant {k:#x} in a Thumb-2 instruction"
                );
                self.t_addw(op == AluOp::Sub, rd, rn, k)
            }
        }
    }

    /// `rd = rn + k`, in as few instructions as it takes; the flags are
    /// left as they are, unless no instruction reads them.
    pub fn t_add_imm(&mut self, rd: u8, rn: u8, k: i64) {
        if k == 0 {
            return self.t_mov(rd, rn);
        }
        let sub = k < 0;
        let mut m = k.unsigned_abs() as u32;
        if rn == SP && low(rd) && !sub && m <= 1020 && m.is_multiple_of(4) {
            // add rd, sp, #k
            return self.t16(0xa800 | ((rd as u32) << 8) | (m >> 2));
        }
        if rd == SP && rn == SP && m <= 508 && m.is_multiple_of(4) {
            // add sp, #k; sub sp, #k
            return self.t16(if sub { 0xb080 } else { 0xb000 } | (m >> 2));
        }
        if !self.flags_live && low(rd) && low(rn) && (m < 8 || (rd == rn && m < 256)) {
            let op = if sub { AluOp::Sub } else { AluOp::Add };
            return self.t_alu(op, false, rd, rn, Op2::Imm(m));
        }
        let op = if sub { t_op(AluOp::Sub) } else { t_op(AluOp::Add) };
        if let Some(e) = thumb_imm(m) {
            return self.t_dp_imm(op, false, rd, rn, e);
        }
        if m < 4096 {
            return self.t_addw(sub, rd, rn, m);
        }
        // The low 12 bits, then bytes.
        let mut src = rn;
        if m & 0xfff != 0 {
            self.t_addw(sub, rd, src, m & 0xfff);
            m &= !0xfff;
            src = rd;
        }
        while m != 0 {
            let chunk = m & (0xff << m.trailing_zeros());
            self.t_dp_imm(op, false, rd, src, thumb_imm(chunk).expect("a byte"));
            m &= !chunk;
            src = rd;
        }
    }

    /// `movw` (or `movt`, `top`): 16 bits.
    fn t_movw(&mut self, top: bool, rd: u8, k: u32) {
        let base = if top { 0xf2c0_0000 } else { 0xf240_0000 };
        self.t32(
            base | (((k >> 11) & 1) << 26) | ((k >> 12) << 16) | (((k >> 8) & 7) << 12) | (n(rd) << 8) | (k & 0xff),
        )
    }

    /// Any constant of 32 bits; the flags left, unless no instruction
    /// reads them.
    pub fn t_li(&mut self, rd: u8, k: u32) {
        if low(rd) && k < 256 && !self.flags_live {
            return self.t16(0x2000 | ((rd as u32) << 8) | k);
        }
        if let Some(e) = thumb_imm(k) {
            return self.t_dp_imm(T_ORR, false, rd, PC, e);
        }
        if let Some(e) = thumb_imm(!k) {
            return self.t_dp_imm(T_ORN, false, rd, PC, e);
        }
        self.t_movw(false, rd, k & 0xffff);
        if k >> 16 != 0 {
            self.t_movw(true, rd, k >> 16);
        }
    }

    /// A load or a store of an integer at `rn + off`, `off` from -255 to
    /// 4095.
    pub fn t_mem(&mut self, op: MemOp, load: bool, rt: u8, rn: u8, off: i32) {
        let (scale, short) = match (op, load) {
            (MemOp::Word, true) => (4, 0x6800),
            (MemOp::Word, false) => (4, 0x6000),
            (MemOp::Byte, true) => (1, 0x7800),
            (MemOp::Byte, false) => (1, 0x7000),
            (MemOp::Half, true) => (2, 0x8800),
            (MemOp::Half, false) => (2, 0x8000),
        };
        if low(rt) && low(rn) && off >= 0 && off % scale == 0 && off / scale < 32 {
            return self.t16(short | (((off / scale) as u32) << 6) | ((rn as u32) << 3) | rt as u32);
        }
        if op == MemOp::Word && rn == SP && low(rt) && (0..=1020).contains(&off) && off % 4 == 0 {
            let base = if load { 0x9800 } else { 0x9000 };
            return self.t16(base | ((rt as u32) << 8) | (off as u32 >> 2));
        }
        let base: u32 = match (op, load) {
            (MemOp::Word, true) => 0xf850,
            (MemOp::Word, false) => 0xf840,
            (MemOp::Byte, true) => 0xf810,
            (MemOp::Byte, false) => 0xf800,
            (MemOp::Half, true) => 0xf830,
            (MemOp::Half, false) => 0xf820,
        };
        let w = ((base | n(rn)) << 16) | (n(rt) << 12);
        if off >= 0 {
            debug_assert!(off <= 4095, "offset {off}");
            self.t32(w | (0x80 << 16) | off as u32)
        } else {
            debug_assert!(off >= -255, "offset {off}");
            self.t32(w | 0xc00 | off.unsigned_abs())
        }
    }

    /// Whether [`Asm::t_frame`] reaches `fp + off` without moving fp.
    fn t_frame_near(frame: &Frame, w: Width, off: i32) -> bool {
        let from_sp = (!frame.dynamic).then_some(frame.size as i32 + off);
        match w.mem_op() {
            Some(_) => (-255..=4095).contains(&off) || from_sp.is_some_and(|s| (0..=4095).contains(&s)),
            None => (-1020..=1020).contains(&off) || from_sp.is_some_and(|s| (0..=1020).contains(&s)),
        }
    }

    /// A value of the frame at `fp + off`, read or written: from sp, which
    /// stays where the prologue put it in a function that does not move
    /// it, where that takes 2 bytes or fp does not reach it; else from fp.
    /// Where neither reaches it, fp moves there and back (by `add` and
    /// `sub`, which leave the flags as they are).
    pub fn t_frame(&mut self, frame: &Frame, w: Width, load: bool, reg: u8, off: i32) {
        let from_sp = (!frame.dynamic).then_some(frame.size as i32 + off);
        match w.mem_op() {
            Some(op) => {
                if let Some(s) = from_sp
                    && op == MemOp::Word
                    && low(reg)
                    && (0..=1020).contains(&s)
                    && s % 4 == 0
                {
                    return self.t_mem(op, load, reg, SP, s);
                }
                if (-255..=4095).contains(&off) {
                    return self.t_mem(op, load, reg, FP, off);
                }
                if let Some(s) = from_sp.filter(|s| (0..=4095).contains(s)) {
                    return self.t_mem(op, load, reg, SP, s);
                }
            }
            None => {
                if (-1020..=1020).contains(&off) {
                    return self.vmem(w == Width::D, load, reg, FP, off);
                }
                if let Some(s) = from_sp.filter(|s| (0..=1020).contains(s)) {
                    return self.vmem(w == Width::D, load, reg, SP, s);
                }
            }
        }
        let rest = if w.mem_op().is_some() { off.rem_euclid(4096) } else { off % 1024 };
        let delta = off - rest;
        let flags = std::mem::replace(&mut self.flags_live, true);
        self.t_add_imm(FP, FP, delta as i64);
        self.frame_mem(w, load, reg, FP, rest);
        self.t_add_imm(FP, FP, -delta as i64);
        self.flags_live = flags;
    }

    /// [`Asm::t_frame`] with the rules of call frame information of an
    /// access that moves fp: the frame address is found from sp meanwhile,
    /// or, in a function that moves sp, from fp and how far it moved.
    fn t_frame_ruled(&mut self, frame: &Frame, w: Width, load: bool, reg: u8, off: i32) {
        let cfa = 8 + frame.home;
        if Asm::t_frame_near(frame, w, off) {
            return self.t_frame(frame, w, load, reg, off);
        }
        let rest = if w.mem_op().is_some() { off.rem_euclid(4096) } else { off % 1024 };
        let delta = off - rest;
        if frame.dynamic {
            self.rule(Cfi::DefCfa(FP, (cfa as i32 - delta) as u32));
        } else {
            self.rule(Cfi::DefCfa(SP, frame.size + cfa));
        }
        self.t_frame(frame, w, load, reg, off);
        self.rule(Cfi::DefCfa(FP, cfa));
    }

    /// `b` (`b<cond>`) to a block, of the size [`Asm::shortened`] gave it
    /// (the largest without); its offset written by [`Asm::finish`].
    fn t_branch_to(&mut self, cond: Cond, target: usize) {
        let largest = if cond == Cond::Al { 4 } else { 6 };
        let size = self.sizes.get(self.fixups.len()).copied().unwrap_or(largest);
        self.fixups.push(Fixup { at: self.code.len(), target, cond, size, zero: None, entry: false });
        for _ in 0..size / 2 {
            self.t16(0);
        }
    }

    /// `lsl.w ip, index, #2` and `add pc, ip`, then the table: pc is the
    /// address of the `add` plus 4, over 2 bytes nothing runs, and each
    /// entry is a `b.w`. A jump written again goes to the same table, behind
    /// it, by one subtraction before when it is less than 4 KiB away, else
    /// by three: no more bytes when the code before is shorter
    /// ([`Asm::shortened`]).
    fn t_table_jump(&mut self, index: u8, table: usize, targets: &[usize]) {
        // lsl.w ip, index, #2
        self.t32(0xea4f_0080 | (IP as u32) << 8 | index as u32);
        if let Some(&start) = self.tables.get(&table) {
            let near = self.code.len() + 4 + 4 - start;
            // sub.w ip, ip, #k: 12 bits as they are, or 8 bits shifted.
            let wide = 0xf2a0_0000 | (IP as u32) << 16 | (IP as u32) << 8;
            let plain = |k: u32| wide | (k & 0x800) << 15 | (k & 0x700) << 4 | (k & 0xff);
            if near < 1 << 12 {
                self.t32(plain(near as u32));
            } else {
                let far = near as u32 + 8;
                assert!(far < 1 << 28, "a table 16 MiB away at most");
                for shift in [20, 12] {
                    let k = thumb_imm(far & (0xff << shift)).expect("8 bits shifted");
                    self.t32(0xf1a0_0000 | (IP as u32) << 16 | (IP as u32) << 8 | imm_fields(k));
                }
                self.t32(plain(far & 0xfff));
            }
        }
        // add pc, ip
        self.t16(0x4487 | (IP as u32) << 3);
        if let std::collections::btree_map::Entry::Vacant(e) = self.tables.entry(table) {
            e.insert(self.code.len() + 2);
            self.t16(T_UDF);
            for &target in targets {
                self.fixups.push(Fixup {
                    at: self.code.len(),
                    target,
                    cond: Cond::Al,
                    size: 4,
                    zero: None,
                    entry: true,
                });
                self.t32(0);
            }
        }
    }

    /// `cmp reg, #0` and `beq` (or `bne`) to a block, or `cbz` (`cbnz`)
    /// when [`Asm::shortened`] found the block ahead and near; written by
    /// [`Asm::finish`].
    pub fn t_branch_zero(&mut self, reg: u8, cond: Cond, target: usize) {
        debug_assert!(low(reg) && matches!(cond, Cond::Eq | Cond::Ne));
        let size = self.sizes.get(self.fixups.len()).copied().unwrap_or(8);
        self.fixups.push(Fixup { at: self.code.len(), target, cond, size, zero: Some(reg), entry: false });
        for _ in 0..size / 2 {
            self.t16(0);
        }
    }

    /// For each branch to a block, in their order, the smallest size that
    /// reaches its block from where it is: 2 bytes, 4, or 6 for a
    /// conditional one beyond 1 MiB; a `cbz` or a `cbnz` of 2 bytes, or
    /// the `cmp` and the branch (2 bytes more). Asked of the code written
    /// with branches of the largest size: once some are smaller, the others
    /// are as near to their blocks or nearer (nothing in a function is
    /// aligned), so the code written again with these sizes is right. A
    /// `cbz` reaches 4 to 130 bytes ahead of its address: so from the end of
    /// it to its block there are 2 to 128 bytes, at most those there are
    /// now (`ahead` below, from the end of the largest form) and at least
    /// those left if every branch in between took 2 bytes.
    pub fn shortened(&self) -> Vec<u8> {
        self.fixups
            .iter()
            .map(|f| {
                if f.entry {
                    return 4;
                }
                let branch = |at: usize| {
                    let rel = self.block_at[f.target] as i64 - (at as i64 + 4);
                    match f.cond {
                        Cond::Al if (-2048..=2046).contains(&rel) => 2,
                        Cond::Al => 4,
                        _ if (-256..=254).contains(&rel) => 2,
                        _ if (-(1 << 20)..(1 << 20)).contains(&rel) => 4,
                        _ => 6,
                    }
                };
                if f.zero.is_none() {
                    return branch(f.at);
                }
                let end = f.at + f.size as usize;
                let to = self.block_at[f.target];
                let ahead = to as i64 - end as i64;
                let shrinks: i64 =
                    (self.fixups.iter()).filter(|g| g.at >= end && g.at < to).map(|g| i64::from(g.size) - 2).sum();
                if ahead - shrinks >= 2 && ahead <= 128 { 2 } else { 2 + branch(f.at + 2) }
            })
            .collect()
    }

    /// `b.w` (or `b<cond>.w`) of `rel` bytes from its address plus 4.
    fn t_branch_w(cond: Cond, rel: i64) -> u32 {
        let imm = (rel >> 1) as u32;
        if cond == Cond::Al {
            let (s, i1, i2) = ((imm >> 23) & 1, (imm >> 22) & 1, (imm >> 21) & 1);
            let (j1, j2) = (!(i1 ^ s) & 1, !(i2 ^ s) & 1);
            let first = 0xf000 | (s << 10) | ((imm >> 11) & 0x3ff);
            let second = 0x9000 | (j1 << 13) | (j2 << 11) | (imm & 0x7ff);
            (first << 16) | second
        } else {
            let (s, j2, j1) = ((imm >> 19) & 1, (imm >> 18) & 1, (imm >> 17) & 1);
            let first = 0xf000 | (s << 10) | ((cond as u32) << 6) | ((imm >> 11) & 0x3f);
            let second = 0x8000 | (j1 << 13) | (j2 << 11) | (imm & 0x7ff);
            (first << 16) | second
        }
    }

    /// The offsets of the branches to blocks: 16 MiB either way at most, a
    /// function larger than that is refused.
    pub(super) fn t_finish(&mut self) -> Result<(), String> {
        for i in 0..self.fixups.len() {
            let Fixup { at, target, cond, size, zero, .. } = self.fixups[i];
            let (at, size) = match zero {
                // cbz, cbnz: 4 to 130 bytes ahead.
                Some(reg) if size == 2 => {
                    let rel = self.block_at[target] as i64 - (at as i64 + 4);
                    if !(0..=126).contains(&rel) {
                        return Err(format!("a cbz of {rel} bytes in Thumb-2"));
                    }
                    let (i, imm5) = ((rel >> 6) as u32 & 1, (rel >> 1) as u32 & 0x1f);
                    let nonzero = u32::from(cond == Cond::Ne);
                    self.patch16(at, 0xb100 | (nonzero << 11) | (i << 9) | (imm5 << 3) | reg as u32);
                    continue;
                }
                // cmp reg, #0
                Some(reg) => {
                    self.patch16(at, 0x2800 | ((reg as u32) << 8));
                    (at + 2, size - 2)
                }
                None => (at, size),
            };
            // A branch of 6 bytes: `b<!cond>.n` over the `b.w` after it (to
            // its own address plus 4, plus 2).
            let (at, cond) = if size == 6 {
                self.patch16(at, 0xd001 | ((cond.invert() as u32) << 8));
                (at + 2, Cond::Al)
            } else {
                (at, cond)
            };
            let rel = self.block_at[target] as i64 - (at as i64 + 4);
            let range = match (size, cond) {
                (2, Cond::Al) => -2048..2048,
                (2, _) => -256..256,
                (_, Cond::Al) => -(1 << 24)..(1 << 24),
                _ => -(1 << 20)..(1 << 20),
            };
            if !range.contains(&rel) {
                return Err(format!("a branch of {rel} bytes in Thumb-2: the function is too large"));
            }
            let imm = (rel >> 1) as u32;
            match (size, cond) {
                (2, Cond::Al) => self.patch16(at, 0xe000 | (imm & 0x7ff)),
                (2, c) => self.patch16(at, 0xd000 | ((c as u32) << 8) | (imm & 0xff)),
                (_, c) => self.patch32(at, Asm::t_branch_w(c, rel)),
            }
        }
        Ok(())
    }

    /// The instructions of [`Asm::emit`] in Thumb-2, but those of
    /// [`same_in_both`].
    pub(super) fn t_emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        let r = |x: &Reg| x.num();
        let flags = !self.flags_live;
        match inst {
            Inst::Alu { op, s, dst, a, b } => self.t_alu(*op, *s, r(dst), r(a), *b),
            Inst::Mov { dst, src } => self.t_mov(r(dst), r(src)),
            Inst::MovOp { not, dst, src } => {
                let d = r(dst);
                match *src {
                    Op2::Imm(k) if !*not => self.t_li_exact(d, k),
                    Op2::Imm(k) => {
                        let e = thumb_imm(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction"));
                        self.t_dp_imm(T_ORN, false, d, PC, e)
                    }
                    Op2::Reg(m) if !*not => self.t_mov(d, m.num()),
                    Op2::Reg(m) if flags && low(d) && low(m.num()) => {
                        self.t16(0x43c0 | ((m.num() as u32) << 3) | d as u32)
                    }
                    Op2::Reg(m) => self.t_dp_reg(T_ORN, false, d, PC, m.num(), Shift::Lsl, 0),
                    Op2::Shifted(m, sh, k) if !*not && flags && low(d) && low(m.num()) => {
                        self.t16(((sh as u32) << 11) | ((k as u32) << 6) | ((m.num() as u32) << 3) | d as u32)
                    }
                    Op2::Shifted(m, sh, k) => {
                        self.t_dp_reg(if *not { T_ORN } else { T_ORR }, false, d, PC, m.num(), sh, k)
                    }
                }
            }
            Inst::MovCond { cond, dst, src } => {
                let d = r(dst);
                if matches!(src, Op2::Reg(m) if m.num() == d) {
                    return;
                }
                self.it(*cond);
                match *src {
                    // In an IT block, `mov rd, #k` of 2 bytes leaves the
                    // flags.
                    Op2::Imm(k) if low(d) && k < 256 => self.t16(0x2000 | ((d as u32) << 8) | k),
                    Op2::Imm(k) => {
                        let e = thumb_imm(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction"));
                        self.t_dp_imm(T_ORR, false, d, PC, e)
                    }
                    Op2::Reg(m) => self.t_mov(d, m.num()),
                    Op2::Shifted(m, sh, k) => self.t_dp_reg(T_ORR, false, d, PC, m.num(), sh, k),
                }
            }
            Inst::LoadImm { dst, imm } => self.t_li(r(dst), *imm),
            Inst::SetCond { cond, dst } => {
                // ite cond; mov<cond> rd, #1; mov<!cond> rd, #0 (of 2 bytes
                // in the block for a low register: they leave the flags).
                let d = r(dst);
                let (c, mask) = (*cond as u32, if (*cond as u32) & 1 == 0 { 0xc } else { 0x4 });
                self.t16(0xbf00 | (c << 4) | mask);
                for k in [1, 0] {
                    if low(d) {
                        self.t16(0x2000 | ((d as u32) << 8) | k);
                    } else {
                        self.t_dp_imm(T_ORR, false, d, PC, k);
                    }
                }
            }
            Inst::Cmp { cond, neg, a, b } => {
                if *cond != Cond::Al {
                    self.it(*cond);
                }
                let a = r(a);
                let op = if *neg { t_op(AluOp::Add) } else { t_op(AluOp::Sub) };
                match *b {
                    Op2::Imm(k) if !*neg && low(a) && k < 256 => self.t16(0x2800 | ((a as u32) << 8) | k),
                    Op2::Imm(k) => {
                        let e = thumb_imm(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction"));
                        self.t_dp_imm(op, true, PC, a, e)
                    }
                    Op2::Reg(m) => {
                        let m = m.num();
                        match (*neg, low(a) && low(m)) {
                            (false, true) => self.t16(0x4280 | ((m as u32) << 3) | a as u32),
                            (false, false) => self.t16(0x4500 | ((a as u32 & 8) << 4) | (n(m) << 3) | (a as u32 & 7)),
                            (true, true) => self.t16(0x42c0 | ((m as u32) << 3) | a as u32),
                            (true, false) => self.t_dp_reg(op, true, PC, a, m, Shift::Lsl, 0),
                        }
                    }
                    Op2::Shifted(m, sh, k) => self.t_dp_reg(op, true, PC, a, m.num(), sh, k),
                }
            }
            Inst::Bits { op, dst, src } => {
                let word = match op {
                    BitOp::Clz => 0xfab0_f080,
                    BitOp::Rbit => 0xfa90_f0a0,
                    BitOp::Rev => 0xfa90_f080,
                };
                let m = n(r(src));
                self.t32(word | (m << 16) | (n(r(dst)) << 8) | m)
            }
            Inst::Mul { dst, a, b } => {
                let (d, a, b) = (r(dst), r(a), r(b));
                if flags && low(d) && low(a) && low(b) && (d == a || d == b) {
                    // muls rdm, rn
                    let other = if d == b { a } else { b };
                    return self.t16(0x4340 | ((other as u32) << 3) | d as u32);
                }
                self.t32(0xfb00_f000 | (n(a) << 16) | (n(d) << 8) | n(b))
            }
            Inst::Umull { lo, hi, a, b } | Inst::Smull { lo, hi, a, b } => {
                let (lo, hi) = (r(lo), r(hi));
                assert_ne!(lo, hi, "umull into one register");
                let base = if matches!(inst, Inst::Smull { .. }) { 0xfb80_0000 } else { 0xfba0_0000 };
                self.t32(base | (n(r(a)) << 16) | (n(lo) << 12) | (n(hi) << 8) | n(r(b)))
            }
            Inst::Ext { op, dst, src } => {
                let (d, m) = (r(dst), r(src));
                if low(d) && low(m) {
                    let base = match op {
                        Ext::Sxth => 0xb200,
                        Ext::Sxtb => 0xb240,
                        Ext::Uxth => 0xb280,
                        Ext::Uxtb => 0xb2c0,
                    };
                    return self.t16(base | ((m as u32) << 3) | d as u32);
                }
                let base = match op {
                    Ext::Sxth => 0xfa0f_f080,
                    Ext::Sxtb => 0xfa4f_f080,
                    Ext::Uxth => 0xfa1f_f080,
                    Ext::Uxtb => 0xfa5f_f080,
                };
                self.t32(base | (n(d) << 8) | n(m))
            }
            Inst::Sat { signed, bits, dst, src } => {
                let (base, k) = if *signed { (0xf300_0000, *bits as u32 - 1) } else { (0xf380_0000, *bits as u32) };
                self.t32(base | (n(r(src)) << 16) | (n(r(dst)) << 8) | k)
            }
            Inst::ShiftReg { op, dst, src, amount } => {
                let (d, m, k) = (r(dst), r(src), r(amount));
                if flags && d == m && low(d) && low(k) {
                    let base = match op {
                        Shift::Lsl => 0x4080,
                        Shift::Lsr => 0x40c0,
                        Shift::Asr => 0x4100,
                    };
                    return self.t16(base | ((k as u32) << 3) | d as u32);
                }
                self.t32(0xfa00_f000 | ((*op as u32) << 21) | (n(m) << 16) | (n(d) << 8) | n(k))
            }
            Inst::Load { op, dst, base, off } => self.t_mem(*op, true, r(dst), r(base), *off),
            Inst::Store { op, src, base, off } => self.t_mem(*op, false, r(src), r(base), *off),
            Inst::LeaFrame { dst, at } => {
                let d = r(dst);
                let (off, round) = match *at {
                    FrameRef::Slot(i) if frame.slot_places[i as usize].round != 0 => {
                        let Place { round, bias, .. } = frame.slot_places[i as usize];
                        (frame.offset(*at) as i64 + bias as i64, round)
                    }
                    _ => (frame.offset(*at) as i64, 0),
                };
                let from_sp = frame.size as i64 + off;
                if !frame.dynamic && (0..4096).contains(&from_sp) {
                    self.t_add_imm(d, SP, from_sp);
                } else {
                    self.t_add_imm(d, FP, off);
                }
                if round != 0 {
                    // Rounded in what the frame keeps for it: `bfc`.
                    self.t32(0xf36f_0000 | (n(d) << 8) | (round.trailing_zeros() - 1));
                }
            }
            Inst::LoadFrame { w, dst, at } => self.t_frame_ruled(frame, *w, true, r(dst), frame.offset(*at)),
            Inst::StoreFrame { w, src, at: FrameRef::OutArg(b) } if frame.dynamic => {
                // From sp, which moves: through a scratch register the
                // value is not in when the offset is too far.
                let (src, off) = (r(src), *b as i32);
                let near = if w.mem_op().is_some() { off <= 4095 } else { off <= 1020 };
                let (base, off) = if near {
                    (SP, off)
                } else {
                    let tmp = if src == IP { LR } else { IP };
                    self.t_add_imm(tmp, SP, off as i64);
                    (tmp, 0)
                };
                self.frame_mem(*w, false, src, base, off)
            }
            Inst::StoreFrame { w, src, at } => self.t_frame_ruled(frame, *w, false, r(src), frame.offset(*at)),
            Inst::StackAlloc { size, align, dst } => {
                // sp stays a multiple of 8.
                let (n, d) = (r(size), r(dst));
                let extra = align.saturating_sub(8);
                self.t_add_imm(n, n, 7 + extra as i64);
                self.t_alu(AluOp::Bic, false, n, n, Op2::Imm(7));
                self.t_alu(AluOp::Sub, false, SP, SP, Op2::Reg(Reg::phys(n)));
                self.t_add_imm(d, SP, frame.outgoing as i64);
                if *align > 8 {
                    self.t_add_imm(d, d, *align as i64 - 1);
                    self.t_li(n, *align - 1);
                    self.t_alu(AluOp::Bic, false, d, d, Op2::Reg(Reg::phys(n)));
                }
            }
            Inst::ReadSp { dst } => self.t_mov(r(dst), SP),
            Inst::WriteSp { src } => self.t_mov(SP, r(src)),
            Inst::LeaSym { dst, sym } if frame.pic => {
                // The `add` reads its own address plus 4: 12 bytes after
                // the `movw`, 8 after the `movt`.
                let (at, d) = (self.code.len() as u32, r(dst));
                for (i, kind) in [RelocKind::ThmMovwPrel, RelocKind::ThmMovtPrel].into_iter().enumerate() {
                    let addend = 4 * i as i64 - 12;
                    self.relocs.push(CodeReloc { offset: at + 4 * i as u32, kind, symbol: sym.clone(), addend });
                }
                self.t_movw(false, d, 0);
                self.t_movw(true, d, 0);
                // add rd, pc
                self.t16(0x4478 | ((d as u32 & 8) << 4) | (d as u32 & 7));
            }
            Inst::LoadGot { dst, sym } => {
                // mov rd, pc (rd = A + 4); ldr.w rd, [rd, #4]; b over the
                // word at A + 8; add rd, pc (rd + A + 16); ldr rd, [rd].
                let (at, d) = (self.code.len() as u32, r(dst));
                self.t16(0x4678 | ((d as u32 & 8) << 4) | (d as u32 & 7));
                self.t32(0xf8d0_0004 | (n(d) << 16) | (n(d) << 12));
                self.t16(0xe001);
                let symbol = sym.clone();
                self.relocs.push(CodeReloc { offset: at + 8, kind: RelocKind::ArmGotPrel, symbol, addend: -8 });
                self.word(0);
                self.t16(0x4478 | ((d as u32 & 8) << 4) | (d as u32 & 7));
                self.t_mem(MemOp::Word, true, d, d, 0);
            }
            Inst::LeaSym { dst, sym } => {
                let at = self.code.len() as u32;
                for (i, kind) in [RelocKind::ThmMovwAbs, RelocKind::ThmMovtAbs].into_iter().enumerate() {
                    self.relocs.push(CodeReloc { offset: at + 4 * i as u32, kind, symbol: sym.clone(), addend: 0 });
                }
                self.t_movw(false, r(dst), 0);
                self.t_movw(true, r(dst), 0);
            }
            Inst::CallSym { sym, .. } => {
                let at = self.code.len() as u32;
                // The processor reads the address of the `bl` plus 4.
                self.relocs.push(CodeReloc { offset: at, kind: RelocKind::ThmCall, symbol: sym.clone(), addend: -4 });
                self.t32(T_BL);
                self.call_site(4);
            }
            Inst::CallReg { target, .. } => {
                // blx rm
                self.t16(0x4780 | (n(r(target)) << 3));
                self.call_site(2);
            }
            Inst::Svc { .. } => self.t16(T_SVC0),
            Inst::TableJump { index, table, targets } => self.t_table_jump(r(index), *table, targets),
            Inst::Jump { target } => {
                if next_block != Some(*target) {
                    self.t_branch_to(Cond::Al, *target)
                }
            }
            Inst::Branch { cond, target } => self.t_branch_to(*cond, *target),
            Inst::Ret { .. } => self.epilogue(frame),
            Inst::Trap => self.t16(T_UDF),
            Inst::TrapIf { cond } => {
                // Over the `udf` unless the condition holds: `b<!cond>` to
                // its own address plus 4.
                self.t16(0xd000 | ((cond.invert() as u32) << 8));
                self.t16(T_UDF);
            }
            Inst::FMovCond { cond, dst, src } => {
                if dst != src {
                    self.it(*cond);
                    self.fmov(Cond::Al, r(dst), r(src));
                }
            }
            _ => unreachable!("{inst:?} is written as in A32"),
        }
    }

    /// `mov rd, #k`, a constant [`thumb_imm`] holds (or of 8 bits).
    fn t_li_exact(&mut self, rd: u8, k: u32) {
        if low(rd) && k < 256 && !self.flags_live {
            return self.t16(0x2000 | ((rd as u32) << 8) | k);
        }
        let e = thumb_imm(k).unwrap_or_else(|| panic!("the constant {k:#x} in an instruction"));
        self.t_dp_imm(T_ORR, false, rd, PC, e)
    }
}

#[cfg(test)]
mod tests;
