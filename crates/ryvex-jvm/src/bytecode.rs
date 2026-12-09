//! The decoder of bytecode (JVMS chapter 6): instructions with their
//! operands, branch targets as absolute offsets, `wide` forms folded into
//! the instruction they modify.

/// One instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    /// The offset of the instruction in the code.
    pub pc: u32,
    pub op: u8,
    /// The first operand: a constant, a local variable, an index in the
    /// constant pool, or the offset a branch goes to (the default one for
    /// a switch).
    pub a: i32,
    /// The second operand: the increment of `iinc`, the dimensions of
    /// `multianewarray`.
    pub b: i32,
    /// The cases of a switch: the value and the offset it goes to.
    pub cases: Vec<(i32, u32)>,
}

pub(crate) const BIPUSH: u8 = 0x10;
pub(crate) const SIPUSH: u8 = 0x11;
pub(crate) const LDC: u8 = 0x12;
pub(crate) const LDC_W: u8 = 0x13;
pub(crate) const LDC2_W: u8 = 0x14;
pub(crate) const ILOAD: u8 = 0x15;
pub(crate) const ALOAD: u8 = 0x19;
pub(crate) const ISTORE: u8 = 0x36;
pub(crate) const ASTORE: u8 = 0x3a;
pub(crate) const IINC: u8 = 0x84;
pub(crate) const IFEQ: u8 = 0x99;
pub(crate) const GOTO: u8 = 0xa7;
pub(crate) const JSR: u8 = 0xa8;
pub(crate) const RET: u8 = 0xa9;
pub(crate) const TABLESWITCH: u8 = 0xaa;
pub(crate) const LOOKUPSWITCH: u8 = 0xab;
pub(crate) const RETURN: u8 = 0xb1;
pub(crate) const GETSTATIC: u8 = 0xb2;
pub(crate) const INVOKEVIRTUAL: u8 = 0xb6;
pub(crate) const INVOKESTATIC: u8 = 0xb8;
pub(crate) const INVOKEINTERFACE: u8 = 0xb9;
pub(crate) const INVOKEDYNAMIC: u8 = 0xba;
pub(crate) const NEW: u8 = 0xbb;
pub(crate) const NEWARRAY: u8 = 0xbc;
pub(crate) const ANEWARRAY: u8 = 0xbd;
pub(crate) const ATHROW: u8 = 0xbf;
pub(crate) const CHECKCAST: u8 = 0xc0;
pub(crate) const INSTANCEOF: u8 = 0xc1;
pub(crate) const WIDE: u8 = 0xc4;
pub(crate) const MULTIANEWARRAY: u8 = 0xc5;
pub(crate) const IFNULL: u8 = 0xc6;
pub(crate) const IFNONNULL: u8 = 0xc7;
pub(crate) const GOTO_W: u8 = 0xc8;
pub(crate) const JSR_W: u8 = 0xc9;

impl Insn {
    /// Whether the instruction is a branch with one target, conditional or
    /// not.
    pub fn is_branch(&self) -> bool {
        matches!(self.op, IFEQ..=GOTO | IFNULL | IFNONNULL | GOTO_W)
    }
}

/// Decodes the code of a method. The error says what is wrong and where.
pub(crate) fn decode(code: &[u8]) -> Result<Vec<Insn>, (u32, String)> {
    let mut out = vec![];
    let mut pc = 0usize;
    while pc < code.len() {
        let start = pc as u32;
        let bad = |what: &str| (start, what.to_string());
        let u8_at =
            |at: usize| code.get(at).copied().ok_or_else(|| bad("the instruction runs past the end of the code"));
        let u16_at = |at: usize| Ok::<_, (u32, String)>((u8_at(at)? as u16) << 8 | u8_at(at + 1)? as u16);
        let i32_at = |at: usize| Ok::<_, (u32, String)>(((u16_at(at)? as u32) << 16 | u16_at(at + 2)? as u32) as i32);
        let target = |offset: i32| {
            let t = start as i64 + offset as i64;
            if t < 0 || t >= code.len() as i64 { Err(bad("a branch leaves the code")) } else { Ok(t as u32) }
        };
        let op = code[pc];
        let mut insn = Insn { pc: start, op, a: 0, b: 0, cases: vec![] };
        pc += 1;
        match op {
            BIPUSH => {
                insn.a = u8_at(pc)? as i8 as i32;
                pc += 1;
            }
            SIPUSH => {
                insn.a = u16_at(pc)? as i16 as i32;
                pc += 2;
            }
            LDC | ILOAD..=ALOAD | ISTORE..=ASTORE | RET | NEWARRAY => {
                insn.a = u8_at(pc)? as i32;
                pc += 1;
            }
            LDC_W | LDC2_W | GETSTATIC..=0xb8 | NEW | ANEWARRAY | CHECKCAST | INSTANCEOF => {
                insn.a = u16_at(pc)? as i32;
                pc += 2;
            }
            IINC => {
                insn.a = u8_at(pc)? as i32;
                insn.b = u8_at(pc + 1)? as i8 as i32;
                pc += 2;
            }
            IFEQ..=JSR | IFNULL | IFNONNULL => {
                insn.a = target(u16_at(pc)? as i16 as i32)? as i32;
                pc += 2;
            }
            GOTO_W | JSR_W => {
                insn.a = target(i32_at(pc)?)? as i32;
                insn.op = if op == GOTO_W { GOTO } else { JSR };
                pc += 4;
            }
            TABLESWITCH | LOOKUPSWITCH => {
                pc = pc.next_multiple_of(4);
                insn.a = target(i32_at(pc)?)? as i32;
                if op == TABLESWITCH {
                    let (low, high) = (i32_at(pc + 4)?, i32_at(pc + 8)?);
                    if low > high {
                        return Err(bad("a tableswitch has no case"));
                    }
                    pc += 12;
                    for value in low..=high {
                        insn.cases.push((value, target(i32_at(pc)?)?));
                        pc += 4;
                    }
                } else {
                    let n = i32_at(pc + 4)?;
                    if n < 0 {
                        return Err(bad("a lookupswitch has a negative number of cases"));
                    }
                    pc += 8;
                    for _ in 0..n {
                        insn.cases.push((i32_at(pc)?, target(i32_at(pc + 4)?)?));
                        pc += 8;
                    }
                }
            }
            INVOKEINTERFACE | INVOKEDYNAMIC => {
                insn.a = u16_at(pc)? as i32;
                u16_at(pc + 2)?;
                pc += 4;
            }
            MULTIANEWARRAY => {
                insn.a = u16_at(pc)? as i32;
                insn.b = u8_at(pc + 2)? as i32;
                pc += 3;
            }
            WIDE => {
                insn.op = u8_at(pc)?;
                insn.a = u16_at(pc + 1)? as i32;
                pc += 3;
                match insn.op {
                    ILOAD..=ALOAD | ISTORE..=ASTORE | RET => {}
                    IINC => {
                        insn.b = u16_at(pc)? as i16 as i32;
                        pc += 2;
                    }
                    _ => return Err(bad("wide before an instruction it does not apply to")),
                }
            }
            0xca.. => return Err((start, format!("unknown instruction {op:#04x}"))),
            _ => {}
        }
        if pc > code.len() {
            return Err(bad("the instruction runs past the end of the code"));
        }
        out.push(insn);
    }
    Ok(out)
}
