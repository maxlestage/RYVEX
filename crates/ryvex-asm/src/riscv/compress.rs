//! The instructions of 16 bits: each one does what an instruction of 32 bits
//! does, for the operands that programs have most often.

use super::names::*;

/// Bits `from..from + n` of `x`, put at `to`.
fn part(x: u32, from: u32, n: u32, to: u32) -> u32 {
    (x >> from & ((1 << n) - 1)) << to
}

/// The registers x8 to x15, which three bits name.
fn small(r: u32) -> bool {
    (8..16).contains(&r)
}

/// The forms of 16 bits of an instruction, the one to choose first. The
/// names tell apart those that a text may ask for.
pub fn forms(word: u32, set: Set, rv32: bool) -> Vec<(&'static str, u16)> {
    let mut out = vec![];
    if set & ZCA == 0 {
        return out;
    }
    let field = |at: u32| word >> at & 31;
    let (rd, rs1, rs2) = (field(7), field(15), field(20));
    let f3 = word >> 12 & 7;
    let f7 = word >> 25;
    let (d, s, t) = (rd & 7, rs1 & 7, rs2 & 7);
    let imm = word as i32 >> 20;
    let short = (-32..32).contains(&imm);
    // The six bits of a number: the highest one at 12, the others at 2.
    let six = |n: u32| part(n, 5, 1, 12) | part(n, 0, 5, 2);
    let i = imm as u32;
    let mut add = |name, bits: u32| out.push((name, bits as u16));
    let zcb = set & ZCB != 0;
    match (word & 0x7f, f3) {
        (0x13, 0) => {
            if word == 0x13 {
                add("nop", 0x0001);
            }
            if rd == rs1 && rd != 0 && imm != 0 && short {
                add("addi", 0x0001 | rd << 7 | six(i));
            }
            if rd == 2 && rs1 == 2 && imm != 0 && imm % 16 == 0 && (-512..512).contains(&imm) {
                let bits =
                    part(i, 9, 1, 12) | part(i, 4, 1, 6) | part(i, 6, 1, 5) | part(i, 7, 2, 3) | part(i, 5, 1, 2);
                add("addi16sp", 0x6101 | bits);
            }
            if small(rd) && rs1 == 2 && imm > 0 && imm % 4 == 0 && imm < 1024 {
                let bits = part(i, 4, 2, 11) | part(i, 6, 4, 7) | part(i, 2, 1, 6) | part(i, 3, 1, 5);
                add("addi4spn", bits | d << 2);
            }
            if rs1 == 0 && rd != 0 && short {
                add("li", 0x4001 | rd << 7 | six(i));
            }
            if imm == 0 && rd != 0 && rs1 != 0 {
                add("mv", 0x8002 | rd << 7 | rs1 << 2);
            }
        }
        (0x13, 1) if f7 >> 1 == 0 && rd == rs1 && rd != 0 && i & 63 != 0 => add("slli", 0x0002 | rd << 7 | six(i)),
        (0x13, 5) if small(rd) && rd == rs1 && i & 63 != 0 && f7 >> 1 == 0 => add("srli", 0x8001 | d << 7 | six(i)),
        (0x13, 5) if small(rd) && rd == rs1 && i & 63 != 0 && f7 >> 1 == 0x10 => add("srai", 0x8401 | d << 7 | six(i)),
        (0x13, 7) if small(rd) && rd == rs1 => {
            if short {
                add("andi", 0x8801 | d << 7 | six(i));
            }
            if zcb && imm == 255 {
                add("zext.b", 0x9c61 | d << 7);
            }
        }
        (0x13, 4) if zcb && small(rd) && rd == rs1 && imm == -1 => add("not", 0x9c75 | d << 7),
        (0x13, 1) if zcb && set & ZBB != 0 && small(rd) && rd == rs1 && i == 0x604 => add("sext.b", 0x9c65 | d << 7),
        (0x13, 1) if zcb && set & ZBB != 0 && small(rd) && rd == rs1 && i == 0x605 => add("sext.h", 0x9c6d | d << 7),
        (0x3b, 4) if zcb && set & ZBB != 0 && small(rd) && rd == rs1 && i == 0x080 => add("zext.h", 0x9c69 | d << 7),
        (0x33, 4) if zcb && rv32 && set & ZBB != 0 && small(rd) && rd == rs1 && i == 0x080 => {
            add("zext.h", 0x9c69 | d << 7);
        }
        (0x3b, 0) if zcb && set & ZBA != 0 && small(rd) && rd == rs1 && i == 0x080 => add("zext.w", 0x9c71 | d << 7),
        (0x1b, 0) => {
            if rd == rs1 && rd != 0 && short {
                add("addiw", 0x2001 | rd << 7 | six(i));
            }
            if rs1 == 0 && rd != 0 && short {
                add("li", 0x4001 | rd << 7 | six(i));
            }
        }
        (0x37, _) => {
            let n = word >> 12;
            if rd != 0 && rd != 2 && (n != 0 && n < 32 || n >= 0xf_ffe0) {
                add("lui", 0x6001 | rd << 7 | six(n));
            }
        }
        (0x33 | 0x3b, _) if f7 == 0x20 || f7 == 0 || f7 == 1 => {
            // Those whose two operands may change places.
            let pair = if small(rd) && rd == rs1 && small(rs2) {
                Some(t)
            } else if small(rd) && rd == rs2 && small(rs1) {
                Some(s)
            } else {
                None
            };
            let in_order = pair.filter(|_| rd == rs1);
            let both = |bits: u32, t: u32| 0x8c01 | bits << 5 | d << 7 | t << 2;
            match (word & 0x7f, f7, f3) {
                (0x33, 0, 0) if rd != 0 => {
                    if rs1 == 0 && rs2 != 0 {
                        add("mv", 0x8002 | rd << 7 | rs2 << 2);
                    } else if rs2 == 0 && rs1 != 0 {
                        add("mv", 0x8002 | rd << 7 | rs1 << 2);
                    } else if rd == rs1 && rs2 != 0 {
                        add("add", 0x9002 | rd << 7 | rs2 << 2);
                    } else if rd == rs2 && rs1 != 0 {
                        add("add", 0x9002 | rd << 7 | rs1 << 2);
                    }
                }
                (0x33, 0x20, 0) => in_order.iter().for_each(|&t| add("sub", both(0, t))),
                (0x33, 0, 4) => pair.iter().for_each(|&t| add("xor", both(1, t))),
                (0x33, 0, 6) => pair.iter().for_each(|&t| add("or", both(2, t))),
                (0x33, 0, 7) => pair.iter().for_each(|&t| add("and", both(3, t))),
                (0x3b, 0x20, 0) => in_order.iter().for_each(|&t| add("subw", 0x1000 | both(0, t))),
                (0x3b, 0, 0) => pair.iter().for_each(|&t| add("addw", 0x1000 | both(1, t))),
                (0x33, 1, 0) if zcb && set & ZMMUL != 0 => {
                    pair.iter().for_each(|&t| add("mul", 0x1000 | both(2, t)));
                }
                _ => {}
            }
        }
        (0x03 | 0x07 | 0x23 | 0x27, _) => {
            let load = word & 0x20 == 0;
            let point = word & 4 != 0;
            // The register of the value, and the offset.
            let (r, off) = if load { (rd, imm) } else { (rs2, (word as i32 >> 25) << 5 | rd as i32) };
            if off < 0 {
                return out;
            }
            let o = off as u32;
            let double = f3 == 3;
            let known = match (f3, point) {
                (2, false) => true,
                (3, false) => !rv32,
                (2, true) => rv32 && set & ZCF != 0,
                (3, true) => set & ZCD != 0,
                _ => false,
            };
            // Bits 13 and 14: the size and the kind of the register.
            let kind = match (double, point) {
                (false, false) => 0x4000,
                (false, true) | (true, false) => 0x6000,
                (true, true) => 0x2000,
            };
            if known {
                let names: [&'static str; 4] = match (load, point, double) {
                    (true, false, false) => ["lwsp", "lw", "", ""],
                    (true, false, true) => ["ldsp", "ld", "", ""],
                    (true, true, false) => ["flwsp", "flw", "", ""],
                    (true, true, true) => ["fldsp", "fld", "", ""],
                    (false, false, false) => ["", "", "swsp", "sw"],
                    (false, false, true) => ["", "", "sdsp", "sd"],
                    (false, true, false) => ["", "", "fswsp", "fsw"],
                    (false, true, true) => ["", "", "fsdsp", "fsd"],
                };
                if rs1 == 2 && load && (r != 0 || point) {
                    if double && o.is_multiple_of(8) && o < 512 {
                        add(names[0], 0x0002 | kind | r << 7 | part(o, 5, 1, 12) | part(o, 3, 2, 5) | part(o, 6, 3, 2));
                    } else if !double && o.is_multiple_of(4) && o < 256 {
                        add(names[0], 0x0002 | kind | r << 7 | part(o, 5, 1, 12) | part(o, 2, 3, 4) | part(o, 6, 2, 2));
                    }
                }
                if rs1 == 2 && !load {
                    if double && o.is_multiple_of(8) && o < 512 {
                        add(names[2], 0x8002 | kind | r << 2 | part(o, 3, 3, 10) | part(o, 6, 3, 7));
                    } else if !double && o.is_multiple_of(4) && o < 256 {
                        add(names[2], 0x8002 | kind | r << 2 | part(o, 2, 4, 9) | part(o, 6, 2, 7));
                    }
                }
                if small(rs1) && small(r) {
                    let bits = kind | if load { 0 } else { 0x8000 } | s << 7 | (r & 7) << 2 | part(o, 3, 3, 10);
                    let name = if load { names[1] } else { names[3] };
                    if double && o.is_multiple_of(8) && o < 256 {
                        add(name, bits | part(o, 6, 2, 5));
                    } else if !double && o.is_multiple_of(4) && o < 128 {
                        add(name, bits | part(o, 2, 1, 6) | part(o, 6, 1, 5));
                    }
                }
            } else if zcb && !point && small(rs1) && small(r) {
                let r = (r & 7) << 2;
                // The two bits of the offset are not in their order.
                let byte = part(o, 0, 1, 6) | part(o, 1, 1, 5);
                match (load, f3) {
                    (true, 4) if o < 4 => add("lbu", 0x8000 | s << 7 | r | byte),
                    (true, 5) if o < 4 && o.is_multiple_of(2) => add("lhu", 0x8400 | s << 7 | r | byte),
                    (true, 1) if o < 4 && o.is_multiple_of(2) => add("lh", 0x8440 | s << 7 | r | byte),
                    (false, 0) if o < 4 => add("sb", 0x8800 | s << 7 | r | byte),
                    (false, 1) if o < 4 && o.is_multiple_of(2) => add("sh", 0x8c00 | s << 7 | r | byte),
                    _ => {}
                }
            }
        }
        (0x67, 0) if imm == 0 && rs1 != 0 => match rd {
            0 => add("jr", 0x8002 | rs1 << 7),
            1 => add("jalr", 0x9002 | rs1 << 7),
            _ => {}
        },
        (0x73, _) if word == 0x0010_0073 => add("ebreak", 0x9002),
        _ => {}
    }
    out
}

/// The short form of a branch, the distance left out: of `beqz` and `bnez`
/// of a register that three bits name, zero on either side.
pub fn branch(word: u32, set: Set) -> Option<u16> {
    let (a, b) = (word >> 15 & 31, word >> 20 & 31);
    let r = if b == 0 { a } else { b };
    let bits = match word >> 12 & 7 {
        0 => 0xc001,
        1 => 0xe001,
        _ => return None,
    };
    (set & ZCA != 0 && small(r) && (a == 0 || b == 0)).then_some((bits | (r & 7) << 7) as u16)
}
