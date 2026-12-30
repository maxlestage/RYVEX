//! x86-64 machine instructions, and their encoding.

use ryvex_codegen::asm::Hint;
use ryvex_codegen::flags::{Flagged, Flags};
use ryvex_codegen::layout;
use ryvex_codegen::overalign::Place;
use ryvex_codegen::regalloc::{Access, MachInst, Reg, Sibling, VBlock};
use ryvex_codegen::unwind::{CallSite, Cfi, Unwind};
use ryvex_codegen::{CodeReloc, RelocKind, speculation};
use std::collections::BTreeMap;

// General registers 0 to 15 in the order of the encoding, XMM registers 16 to 31.
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const R10: u8 = 10;
pub const R11: u8 = 11;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
pub const R14: u8 = 14;
pub const R15: u8 = 15;
pub const XMM0: u8 = 16;
/// Not a register: the base of the memory operand of an instruction in
/// [`Inst::Rip`], whose address is a symbol's, reached from rip.
pub const RIP: u8 = 64;

pub const INT_ARGS: [u8; 6] = [RDI, RSI, RDX, RCX, R8, R9];
pub const CALLEE_SAVED: [u8; 5] = [RBX, R12, R13, R14, R15];

/// Registers a call may overwrite: rax, rcx, rdx, rsi, rdi, r8 to r11, all XMM.
pub const CALLER_SAVED: u128 = (1 << RAX)
    | (1 << RCX)
    | (1 << RDX)
    | (1 << RSI)
    | (1 << RDI)
    | (1 << R8)
    | (1 << R9)
    | (1 << R10)
    | (1 << R11)
    | (0xffff << XMM0);

/// The integer registers of the first four arguments of the Windows
/// convention, by position; floats go to xmm0 to xmm3, by position too.
pub const WIN64_INT_ARGS: [u8; 4] = [RCX, RDX, R8, R9];
/// What a function of the Windows convention gives back as it found it:
/// rbx, rsi, rdi, r12 to r15 (and rbp, the frame pointer), xmm6 to xmm15.
pub const WIN64_CALLEE_SAVED: [u8; 17] = [RBX, RSI, RDI, R12, R13, R14, R15, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

/// Registers a call of the Windows convention may overwrite: rax, rcx, rdx,
/// r8 to r11, xmm0 to xmm5.
pub const WIN64_CALLER_SAVED: u128 =
    (1 << RAX) | (1 << RCX) | (1 << RDX) | (1 << R8) | (1 << R9) | (1 << R10) | (1 << R11) | (0x3f << XMM0);

/// Operand size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Size {
    B,
    W,
    D,
    Q,
}

impl Size {
    pub fn bytes(self) -> u32 {
        match self {
            Size::B => 1,
            Size::W => 2,
            Size::D => 4,
            Size::Q => 8,
        }
    }
}

/// Condition codes, numbered as in the encoding of `jcc`, `setcc`, `cmovcc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cc {
    O = 0,
    No = 1,
    B = 2,
    Ae = 3,
    E = 4,
    Ne = 5,
    Be = 6,
    A = 7,
    S = 8,
    Ns = 9,
    P = 10,
    Np = 11,
    L = 12,
    Ge = 13,
    Le = 14,
    G = 15,
}

impl Cc {
    pub fn invert(self) -> Cc {
        let n = self as u8 ^ 1;
        [
            Cc::O,
            Cc::No,
            Cc::B,
            Cc::Ae,
            Cc::E,
            Cc::Ne,
            Cc::Be,
            Cc::A,
            Cc::S,
            Cc::Ns,
            Cc::P,
            Cc::Np,
            Cc::L,
            Cc::Ge,
            Cc::Le,
            Cc::G,
        ][n as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add = 0,
    Or = 1,
    And = 4,
    Sub = 5,
    Xor = 6,
    Cmp = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// A rotation to the left.
    Rol = 0,
    /// A rotation to the right.
    Ror = 1,
    Shl = 4,
    Shr = 5,
    Sar = 7,
}

/// See [`Inst::LowestBit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowestBit {
    /// `blsr`, `x & (x - 1)`.
    Clear = 1,
    /// `blsmsk`, `x ^ (x - 1)`.
    Mask = 2,
    /// `blsi`, `x & -x`.
    Keep = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FOp {
    Add = 0x58,
    Mul = 0x59,
    Sub = 0x5c,
    Div = 0x5e,
    /// The square root of the source.
    Sqrt = 0x51,
    /// `maxsd a, b`: `a > b ? a : b` (`b` for a NaN, or for two zeros);
    /// `minsd a, b`: `a < b ? a : b`.
    Max = 0x5f,
    Min = 0x5d,
}

/// An instruction of SSE on whole XMM registers: its mandatory prefix (0
/// for none), its map of opcodes and its opcode. Those of SSSE3 and SSE4.1
/// are in the maps `0F 38` and `0F 3A`; each has an encoding of VEX too,
/// of three operands, that AVX adds ([`Inst::Vex`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sse {
    pub prefix: u8,
    /// 1 for `0F`, 2 for `0F 38`, 3 for `0F 3A` (the field `mmmmm` of VEX).
    pub map: u8,
    pub op: u8,
    /// REX.W, or VEX.W: `pextrq`, `pinsrq`.
    pub w: bool,
    /// `dst` is only written: the others read it too.
    pub writes: bool,
    /// `dst` is in the field r/m, `src` in the field reg (`pextrb`,
    /// `pextrd`, `pextrq`, which write a general register).
    pub rm_dst: bool,
}

impl Sse {
    /// `prefix 0F op`.
    const fn of(prefix: u8, op: u8) -> Sse {
        Sse { prefix, map: 1, op, w: false, writes: false, rm_dst: false }
    }

    /// `66 0F 38 op`: SSSE3 and SSE4.1.
    const fn m38(op: u8) -> Sse {
        Sse { map: 2, ..Sse::of(0x66, op) }
    }

    /// `66 0F 3A op ib`: SSSE3 and SSE4.1.
    const fn m3a(op: u8) -> Sse {
        Sse { map: 3, ..Sse::of(0x66, op) }
    }

    const fn writing(self) -> Sse {
        Sse { writes: true, ..self }
    }

    pub const PADDB: Sse = Sse::of(0x66, 0xfc);
    pub const PADDW: Sse = Sse::of(0x66, 0xfd);
    pub const PADDD: Sse = Sse::of(0x66, 0xfe);
    pub const PADDQ: Sse = Sse::of(0x66, 0xd4);
    pub const PSUBB: Sse = Sse::of(0x66, 0xf8);
    pub const PSUBW: Sse = Sse::of(0x66, 0xf9);
    pub const PSUBD: Sse = Sse::of(0x66, 0xfa);
    pub const PSUBQ: Sse = Sse::of(0x66, 0xfb);
    pub const PAVGB: Sse = Sse::of(0x66, 0xe0);
    pub const PAVGW: Sse = Sse::of(0x66, 0xe3);
    pub const PMADDWD: Sse = Sse::of(0x66, 0xf5);
    pub const PSADBW: Sse = Sse::of(0x66, 0xf6);
    pub const PSUBUSB: Sse = Sse::of(0x66, 0xd8);
    pub const PSUBUSW: Sse = Sse::of(0x66, 0xd9);
    pub const PMULLW: Sse = Sse::of(0x66, 0xd5);
    pub const PMULUDQ: Sse = Sse::of(0x66, 0xf4);
    pub const PAND: Sse = Sse::of(0x66, 0xdb);
    pub const POR: Sse = Sse::of(0x66, 0xeb);
    pub const PXOR: Sse = Sse::of(0x66, 0xef);
    pub const PCMPEQB: Sse = Sse::of(0x66, 0x74);
    pub const PCMPEQW: Sse = Sse::of(0x66, 0x75);
    pub const PCMPEQD: Sse = Sse::of(0x66, 0x76);
    pub const PCMPGTB: Sse = Sse::of(0x66, 0x64);
    pub const PCMPGTW: Sse = Sse::of(0x66, 0x65);
    pub const PCMPGTD: Sse = Sse::of(0x66, 0x66);
    pub const PSLLW: Sse = Sse::of(0x66, 0xf1);
    pub const PSLLD: Sse = Sse::of(0x66, 0xf2);
    pub const PSLLQ: Sse = Sse::of(0x66, 0xf3);
    pub const PSRLW: Sse = Sse::of(0x66, 0xd1);
    pub const PSRLD: Sse = Sse::of(0x66, 0xd2);
    pub const PSRLQ: Sse = Sse::of(0x66, 0xd3);
    pub const PSRAW: Sse = Sse::of(0x66, 0xe1);
    pub const PSRAD: Sse = Sse::of(0x66, 0xe2);
    /// The words of `dst` then those of `src` as bytes, unsigned (0 to 255
    /// kept, the others brought to the nearest); the doublewords as words,
    /// signed.
    pub const PACKUSWB: Sse = Sse::of(0x66, 0x67);
    pub const PACKSSDW: Sse = Sse::of(0x66, 0x6b);
    pub const PUNPCKLBW: Sse = Sse::of(0x66, 0x60);
    pub const PUNPCKLWD: Sse = Sse::of(0x66, 0x61);
    pub const PUNPCKLDQ: Sse = Sse::of(0x66, 0x62);
    pub const PUNPCKLQDQ: Sse = Sse::of(0x66, 0x6c);
    pub const PUNPCKHBW: Sse = Sse::of(0x66, 0x68);
    pub const PUNPCKHWD: Sse = Sse::of(0x66, 0x69);
    pub const PUNPCKHDQ: Sse = Sse::of(0x66, 0x6a);
    pub const PUNPCKHQDQ: Sse = Sse::of(0x66, 0x6d);
    /// `pshufd`, `pshuflw`, `pshufhw`: `dst` from `src` alone.
    pub const PSHUFD: Sse = Sse::of(0x66, 0x70).writing();
    pub const PSHUFLW: Sse = Sse::of(0xf2, 0x70).writing();
    pub const PSHUFHW: Sse = Sse::of(0xf3, 0x70).writing();
    /// `pinsrw xmm, r32, imm`; `pextrw r32, xmm, imm` (zero-extended).
    pub const PINSRW: Sse = Sse::of(0x66, 0xc4);
    pub const PEXTRW: Sse = Sse::of(0x66, 0xc5).writing();
    pub const ADDPS: Sse = Sse::of(0, 0x58);
    pub const SUBPS: Sse = Sse::of(0, 0x5c);
    pub const MULPS: Sse = Sse::of(0, 0x59);
    pub const DIVPS: Sse = Sse::of(0, 0x5e);
    pub const ADDPD: Sse = Sse::of(0x66, 0x58);
    pub const SUBPD: Sse = Sse::of(0x66, 0x5c);
    pub const MULPD: Sse = Sse::of(0x66, 0x59);
    pub const DIVPD: Sse = Sse::of(0x66, 0x5e);
    /// `cmpps`, `cmppd`: the predicate as the immediate.
    pub const CMPPS: Sse = Sse::of(0, 0xc2);
    pub const CMPPD: Sse = Sse::of(0x66, 0xc2);
    pub const SHUFPS: Sse = Sse::of(0, 0xc6);
    pub const SHUFPD: Sse = Sse::of(0x66, 0xc6);
    pub const UNPCKLPD: Sse = Sse::of(0x66, 0x14);
    /// `movss`, `movsd` between registers: the low lane of `src`, the
    /// others of `dst` kept.
    pub const MOVSS: Sse = Sse::of(0xf3, 0x10);
    pub const MOVSD: Sse = Sse::of(0xf2, 0x10);
    pub const CVTDQ2PS: Sse = Sse::of(0, 0x5b).writing();
    pub const CVTTPS2DQ: Sse = Sse::of(0xf3, 0x5b).writing();

    /// The minimum and maximum of bytes (unsigned) and of words (signed)
    /// of SSE2.
    pub const PMINUB: Sse = Sse::of(0x66, 0xda);
    pub const PMAXUB: Sse = Sse::of(0x66, 0xde);
    pub const PMINSW: Sse = Sse::of(0x66, 0xea);
    pub const PMAXSW: Sse = Sse::of(0x66, 0xee);
    /// SSSE3: the bytes of `dst` chosen by those of `src` (0 where the
    /// high bit of a byte of `src` is set); `palignr dst, src, n`: the bytes
    /// `n` to `n + 15` of `dst:src`.
    pub const PSHUFB: Sse = Sse::m38(0x00);
    pub const PALIGNR: Sse = Sse::m3a(0x0f);
    /// SSE4.1.
    pub const PMULLD: Sse = Sse::m38(0x40);
    pub const PCMPEQQ: Sse = Sse::m38(0x29);
    pub const PMINSB: Sse = Sse::m38(0x38);
    pub const PMINSD: Sse = Sse::m38(0x39);
    pub const PMINUW: Sse = Sse::m38(0x3a);
    pub const PMINUD: Sse = Sse::m38(0x3b);
    pub const PMAXSB: Sse = Sse::m38(0x3c);
    pub const PMAXSD: Sse = Sse::m38(0x3d);
    pub const PMAXUW: Sse = Sse::m38(0x3e);
    pub const PMAXUD: Sse = Sse::m38(0x3f);
    /// The words or floats of `src` where the bits of the
    /// immediate are set, those of `dst` elsewhere.
    pub const PBLENDW: Sse = Sse::m3a(0x0e);
    pub const BLENDPS: Sse = Sse::m3a(0x0c);
    /// `pextrb r32, xmm, imm` (zero-extended), `pextrd r32`, `pextrq r64`.
    pub const PEXTRB: Sse = Sse::m3a(0x14).writing().to_rm();
    pub const PEXTRD: Sse = Sse::m3a(0x16).writing().to_rm();
    pub const PEXTRQ: Sse = Sse { w: true, ..Sse::PEXTRD };
    /// `pinsrb xmm, r32, imm`, `pinsrd`, `pinsrq xmm, r64, imm`.
    pub const PINSRB: Sse = Sse::m3a(0x20);
    pub const PINSRD: Sse = Sse::m3a(0x22);
    pub const PINSRQ: Sse = Sse { w: true, ..Sse::PINSRD };
    /// `insertps dst, src, imm`: the float `imm >> 6` of `src` in lane
    /// `imm >> 4 & 3` of `dst`.
    pub const INSERTPS: Sse = Sse::m3a(0x21);
    /// SSE4.2.
    pub const PCMPGTQ: Sse = Sse::m38(0x37);
    /// AVX2, in the encoding of VEX alone: lane 0 of `src` in every lane.
    pub const VPBROADCASTB: Sse = Sse::m38(0x78).writing();
    pub const VPBROADCASTW: Sse = Sse::m38(0x79).writing();
    pub const VPBROADCASTD: Sse = Sse::m38(0x58).writing();
    pub const VPBROADCASTQ: Sse = Sse::m38(0x59).writing();
    /// AVX2: `vbroadcastss ymm, xmm`, `vbroadcastsd ymm, xmm`.
    pub const VBROADCASTSS: Sse = Sse::m38(0x18).writing();
    pub const VBROADCASTSD: Sse = Sse::m38(0x19).writing();
    /// AVX: `vinsertf128 dst, a, src, n`: `a` with its half `n` replaced
    /// by `src`; `vextractf128 dst, src, n`: the half `n` of `src` (in the
    /// field r/m); `vperm2f128 dst, a, src, imm`: two halves of `a` and
    /// `src`, each chosen by four bits of the immediate (zero with the
    /// fourth). Those of AVX2 (`vinserti128`...) are the same on the
    /// integer side.
    pub const VINSERTF128: Sse = Sse::m3a(0x18);
    pub const VINSERTI128: Sse = Sse::m3a(0x38);
    pub const VEXTRACTF128: Sse = Sse::m3a(0x19).writing().to_rm();
    pub const VEXTRACTI128: Sse = Sse::m3a(0x39).writing().to_rm();
    pub const VPERM2F128: Sse = Sse::m3a(0x06);
    pub const VPERM2I128: Sse = Sse::m3a(0x46);
    /// AVX2: the quadwords of `src` chosen by the immediate, across the
    /// halves; `vpermd dst, idx, src`: its doublewords by those of `idx`.
    pub const VPERMQ: Sse = Sse { w: true, ..Sse::m3a(0x00).writing() };
    pub const VPERMPD: Sse = Sse { w: true, ..Sse::m3a(0x01).writing() };
    pub const VPERMD: Sse = Sse::m38(0x36);
    pub const VPERMPS: Sse = Sse::m38(0x16);
    /// AVX: the floats (doubles) of each half of `src`, by the immediate.
    pub const VPERMILPS: Sse = Sse::m3a(0x04).writing();
    pub const VPERMILPD: Sse = Sse::m3a(0x05).writing();
    /// AVX2: the doublewords of `src` where the bits of the immediate are
    /// set, those of the first source elsewhere.
    pub const VPBLENDD: Sse = Sse::m3a(0x02);
    pub const BLENDPD: Sse = Sse::m3a(0x0d);
    /// SSE4.1: the floats (doubles) of `src` rounded to integers as the
    /// immediate says (0 to the nearest, the even one between two, 1
    /// toward minus infinity, 2 toward plus infinity, 3 toward zero; 8
    /// added keeps the flag of inexact results clear); `roundss`, `roundsd`
    /// the low one alone, the others of `dst` kept (whose value they are
    /// not read for).
    pub const ROUNDPS: Sse = Sse::m3a(0x08).writing();
    pub const ROUNDPD: Sse = Sse::m3a(0x09).writing();
    pub const ROUNDSS: Sse = Sse::m3a(0x0a).writing();
    pub const ROUNDSD: Sse = Sse::m3a(0x0b).writing();
    /// The logic of floats, for the integers of 32 bytes on AVX alone.
    pub const ANDPS: Sse = Sse::of(0, 0x54);
    pub const ORPS: Sse = Sse::of(0, 0x56);
    pub const XORPS: Sse = Sse::of(0, 0x57);
    pub const UNPCKLPS: Sse = Sse::of(0, 0x14);
    pub const UNPCKHPS: Sse = Sse::of(0, 0x15);
    pub const UNPCKHPD: Sse = Sse::of(0x66, 0x15);

    const fn to_rm(self) -> Sse {
        Sse { rm_dst: true, ..self }
    }

    /// Whether `dst` is only written: the others read it too.
    pub fn defines(self) -> bool {
        self.writes
    }

    /// The field `pp` of VEX: the mandatory prefix.
    fn pp(self) -> u8 {
        match self.prefix {
            0x66 => 1,
            0xf3 => 2,
            0xf2 => 3,
            _ => 0,
        }
    }
}

/// Where a value of the frame is: a slot of the IR, or a spill slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    Slot(u32),
    Spill(u32),
    /// The n-th 8-byte argument passed on the stack to this function.
    InArg(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Inst {
    Mov {
        s: Size,
        dst: Reg,
        src: Reg,
    },
    MovImm {
        dst: Reg,
        imm: u64,
    },
    /// As `MovImm`, but never by `xor`: the flags are kept. The allocator
    /// emits it again before an instruction that reads a constant
    /// ([`MachInst::remat`]), which may be one that reads the flags.
    MovImmKeepFlags {
        dst: Reg,
        imm: u64,
    },
    Alu {
        op: Alu,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    AluImm {
        op: Alu,
        s: Size,
        dst: Reg,
        imm: i32,
    },
    /// `op dst, [base + index * scale + off]`: an operation of integers
    /// whose second operand is a load read once (`add eax, [rdi + 8]`);
    /// `cmp` only reads `dst`. Of 32 or 64 bits.
    AluMem {
        op: Alu,
        s: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `imul dst, [base + index * scale + off]`, as [`Inst::AluMem`].
    ImulMem {
        s: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `op [base + index * scale + off], src`: a load, an operation and a
    /// store back to the same bytes in one instruction (`or [rax + rcx *
    /// 8], rdx`); `cmp [mem], src` writes nothing.
    AluToMem {
        op: Alu,
        s: Size,
        src: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `op [base + index * scale + off], imm`, as [`Inst::AluToMem`] (the
    /// immediate of 8 bytes is sign-extended).
    AluImmToMem {
        op: Alu,
        s: Size,
        imm: i32,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `test [base + index * scale + off], imm`: the bits of memory tested.
    TestImmMem {
        s: Size,
        imm: i32,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    Cmp {
        s: Size,
        a: Reg,
        b: Reg,
    },
    CmpImm {
        s: Size,
        a: Reg,
        imm: i32,
    },
    Test {
        s: Size,
        a: Reg,
        b: Reg,
    },
    /// `test a, imm`: the flags of `a & imm` (the immediate of 8 bytes is
    /// sign-extended; there is no form of 2 bytes).
    TestImm {
        s: Size,
        a: Reg,
        imm: i32,
    },
    /// `bt a, bit` of 8 bytes: the carry is that bit, the other flags stay
    /// or mean nothing.
    Bt {
        a: Reg,
        bit: u8,
    },
    /// The same of the bit whose number is in a register.
    BtReg {
        s: Size,
        a: Reg,
        bit: Reg,
    },
    Imul {
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// `imul dst, src, imm`: the three-operand form.
    ImulImm {
        s: Size,
        dst: Reg,
        src: Reg,
        imm: i32,
    },
    /// `imul dst, [base + index * scale + off], imm`: the product of memory
    /// and of a constant.
    ImulImmMem {
        s: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
        imm: i32,
    },
    /// `mul` / `imul` of one operand: rdx:rax = rax * src, the high half of
    /// the product in rdx.
    MulWide {
        signed: bool,
        s: Size,
        src: Reg,
    },
    /// `lea dst, [base + index * scale + disp]` (`scale` a power of two up
    /// to 8): an addition of three operands that leaves the flags. Of 32
    /// bits (`s` is `D`), the sum is zero-extended.
    Lea {
        s: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        disp: i32,
    },
    /// `setcc` then, `clear`, `movzx`: 0 or 1 in the whole register, or
    /// else in its low byte, the others being as before.
    Setcc {
        cc: Cc,
        dst: Reg,
        clear: bool,
    },
    Cmov {
        cc: Cc,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// The count is in `cl`.
    Shift {
        op: Shift,
        s: Size,
        dst: Reg,
    },
    ShiftImm {
        op: Shift,
        s: Size,
        dst: Reg,
        imm: u8,
    },
    /// `andn` of the processors that have BMI, of 32 or 64 bits: `src & !not`.
    Andn {
        s: Size,
        dst: Reg,
        not: Reg,
        src: Reg,
    },
    /// What BMI does to the lowest bit set of a value.
    LowestBit {
        op: LowestBit,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// `rorx` of the processors that have BMI2, of 32 or 64 bits: a rotation
    /// to the right to another register, and the flags stay.
    RorX {
        s: Size,
        dst: Reg,
        src: Reg,
        imm: u8,
    },
    /// `shlx`, `shrx` or `sarx` of the processors that have BMI2, of 32 or
    /// 64 bits: the count is in any register, and the flags stay.
    ShiftX {
        op: Shift,
        s: Size,
        dst: Reg,
        src: Reg,
        count: Reg,
    },
    Neg {
        s: Size,
        dst: Reg,
    },
    Not {
        s: Size,
        dst: Reg,
    },
    /// `bsf` written as `tzcnt` (`bsr` when `high`): the number of the
    /// lowest (highest) bit set of `src`. For 0, `dst` stays as it was, or
    /// is the number of bits where the processor has BMI, and runs `tzcnt`.
    BitScan {
        high: bool,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// `bsr` of a value that is not 0: `dst` is written whatever it was.
    HighBit {
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// `prefetcht0 [base + index * scale + off]` and the like.
    Prefetch {
        hint: Hint,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `tzcnt` (`lzcnt` when `high`) of the processors that have BMI
    /// (LZCNT): the number of bits for 0.
    CountZeros {
        high: bool,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    Bswap {
        s: Size,
        dst: Reg,
    },
    /// `movzx` / `movsx` from `from` to 64 bits (32 for a zero extension).
    Ext {
        signed: bool,
        from: Size,
        dst: Reg,
        src: Reg,
    },
    /// `movsx` from `from`, 8 or 16 bits, to 32 bits, with zeros above.
    ExtD {
        from: Size,
        dst: Reg,
        src: Reg,
    },
    /// `cdq` / `cqo`: rdx from the sign of rax.
    SignRax {
        s: Size,
    },
    /// `div` / `idiv`: rdx:rax by `src`.
    Div {
        signed: bool,
        s: Size,
        src: Reg,
    },
    /// The memory operands below are `[base + index * scale + off]`, the
    /// index optional (`scale` a power of two up to 8).
    Load {
        s: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `movsx` from memory: `from` bytes, less than those of `to`, 32 or 64
    /// bits.
    LoadS {
        from: Size,
        to: Size,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    Store {
        s: Size,
        src: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    LoadF {
        double: bool,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    StoreF {
        double: bool,
        src: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `mov [base + off], imm`: a constant stored without a register (of 8
    /// bytes, the immediate is sign-extended).
    StoreImm {
        s: Size,
        imm: i32,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// An address in the frame.
    LeaFrame {
        dst: Reg,
        at: FrameRef,
    },
    /// The address of a slot aligned to more than the stack, rounded when
    /// the program runs: `lea` and `and`, which writes the flags. It is not
    /// computed again where it is read, as [`Inst::LeaFrame`] may be, between
    /// a comparison and what reads its flags.
    LeaRounded {
        dst: Reg,
        slot: u32,
    },
    /// A value in the frame: spills, reloads, parameters on the stack.
    LoadFrame {
        float: bool,
        dst: Reg,
        at: FrameRef,
    },
    StoreFrame {
        float: bool,
        src: Reg,
        at: FrameRef,
    },
    /// An outgoing argument, at `rsp + off`.
    StoreArg {
        float: bool,
        src: Reg,
        off: i32,
    },
    LeaSym {
        dst: Reg,
        sym: String,
    },
    /// `mov dst, [rip + sym@GOT]`: the address of a symbol of another image,
    /// read from the entry of the global offset table the linker makes for
    /// it (macOS, position-independent code, and [`addresses_by_got`]).
    LoadGot {
        dst: Reg,
        sym: String,
    },
    /// A load, a store, an operation that reads memory or a `lea` whose
    /// address is that of `sym` plus its offset: its base is [`RIP`], and
    /// its memory operand `[rip + sym + off]`, as clang reaches a global,
    /// rather than the address first in a register (see [`rip_operands`]).
    Rip {
        sym: String,
        inst: Box<Inst>,
    },
    /// The same whose address is that of a place of the frame plus its
    /// offset, `[rsp + n + index * scale + off]`: a variable of the
    /// function (see [`frame_operands`]) or a value in memory (see
    /// [`in_slot`]), without its address or its value in a register first.
    /// Its base is [`RIP`] too, until the frame is known.
    AtFrame {
        at: FrameRef,
        inst: Box<Inst>,
    },
    /// The same whose address is that of a constant, a float of 8 or 4
    /// bytes, written after the code of the function: `movsd xmm0, [rip +
    /// c]`, `mulsd xmm0, [rip + c]` (see [`Asm::floats`]).
    AtConst {
        bits: u64,
        inst: Box<Inst>,
    },
    /// `clobbers`: the registers the calling convention lets the callee
    /// overwrite.
    /// `ymm`: what the call does with the high halves of the ymm registers.
    CallSym {
        sym: String,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        clobbers: u128,
        ymm: Ymm,
    },
    CallReg {
        target: Reg,
        args: Vec<Reg>,
        rets: Vec<Reg>,
        clobbers: u128,
        ymm: Ymm,
    },
    Syscall {
        args: Vec<Reg>,
    },
    Jmp {
        target: usize,
    },
    Jcc {
        cc: Cc,
        target: usize,
    },
    /// `lea dst, [rip + table]`: the address of a table of jumps, after the
    /// code of the function ([`Asm::finish`]): for each value the distance of
    /// its block from the table, 4 bytes.
    TableAddr {
        dst: Reg,
        table: usize,
    },
    /// `movsxd dst, dword [base + index * 4]`: a distance of the table.
    TableLoad {
        dst: Reg,
        base: Reg,
        index: Reg,
    },
    /// `jmp to`: to one of the blocks `targets` of the table, in the order
    /// of its values.
    TableJmp {
        to: Reg,
        table: usize,
        targets: std::sync::Arc<[usize]>,
    },
    /// The epilogue, then `ret`, or a jump to a function that returns to
    /// the caller. `ymm`: what it does with the high halves of the ymm
    /// registers.
    Ret {
        rets: Vec<Reg>,
        ymm: Ymm,
        to: Option<Box<Sibling>>,
    },
    Ud2,
    /// After a call that never returns: no code. (Windows, which looks for
    /// the function an address of return is in, wants an instruction there.)
    End,
    /// The start of a landing block: no code. The unwinder comes here with
    /// the exception in rax and the selector in rdx.
    Landing,
    /// The start of a landing block of Windows, where the function goes on
    /// after a catch: no register but rsp has what it had, so that every
    /// value that lives across the call is in the frame.
    Resumed,
    /// [`ryvex_ir::SETJMP`], the buffer in rcx: writes rbp there, the address
    /// after the first return, and rsp; eax is 0, and 1 where a jump to that
    /// address goes on. Of the other registers none has then what it had:
    /// a value that lives across it is in memory, and those the function
    /// keeps for its caller are saved.
    SetJmp,
    /// [`ryvex_ir::LONGJMP`], the buffer in rcx: takes rbp and rsp from it and
    /// jumps where it says.
    LongJmp,
    /// Before a call that may throw, in a function that goes on after a
    /// catch at more than one place: writes which one, `site`, in the frame.
    Site {
        slot: u32,
        site: u32,
    },
    /// rax is where the parent of a catch goes on: a displacement from rip
    /// that the backend of Windows writes, relocated against [`RESUME`].
    ResumeAt,
    /// The code of the exception a `__except` stopped (rax) and the number of
    /// the `__except`, written at the start of the record of the function.
    Caught {
        slot: u32,
        way: u32,
    },
    /// After a call that may unwind, and the copies of its results: no
    /// code. An exception thrown through the call goes to this block.
    UnwindTo {
        block: usize,
    },
    MovF {
        dst: Reg,
        src: Reg,
    },
    /// `j!cc` over a `movaps`.
    CmovF {
        cc: Cc,
        dst: Reg,
        src: Reg,
    },
    FAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        src: Reg,
    },
    /// [`Inst::FAlu`] in the encoding of VEX (AVX), of three operands:
    /// `dst = a op src`, without the copy of `a` to `dst` that the form of
    /// SSE wants. The bits of `dst` above the result are those of `a`: for
    /// `vsqrtsd`, `a` is the source itself.
    VFAlu {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        src: Reg,
    },
    /// A fused multiplication-addition of FMA, in the encoding of VEX:
    /// `op` is the opcode in the map `0F 38` (`vfmadd231sd`: B9, `dst = a *
    /// src + dst`; `vfmadd213sd`: A9, `dst = a * dst + src`; then `+ 2` for
    /// `vfmsub`, the sum less the addend, `+ 4` for `vfnmadd`, the product
    /// negated, `+ 6` for `vfnmsub`, both), rounded once. `dst` is read.
    /// `vector`: on every lane of a vector, of 16 bytes or (`Some(true)`)
    /// of 32 (`vfmadd231pd`, the opcode less one), else on the low float.
    Fma {
        op: u8,
        double: bool,
        vector: Option<bool>,
        dst: Reg,
        a: Reg,
        src: Reg,
    },
    /// [`Inst::Fma`] whose `src` is in memory, at `[base + index * scale +
    /// off]`: `vfmadd231sd dst, a, [mem]` (`dst = a * [mem] + dst`),
    /// `vfmadd213sd` (`a * dst + [mem]`), or `vfmadd132sd` (99: `dst *
    /// [mem] + a`), and their negations.
    FmaMem {
        op: u8,
        double: bool,
        vector: Option<bool>,
        dst: Reg,
        a: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// [`Inst::VFAlu`] whose second source is in memory, at
    /// `[base + index * scale + off]`: `vaddsd dst, a, [mem]`, a load read
    /// once folded into the operation that reads it.
    VFAluMem {
        op: FOp,
        double: bool,
        dst: Reg,
        a: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// [`Inst::FAlu`] whose source is in memory, at `[base + index * scale +
    /// off]`: `addsd dst, [mem]`, the form of SSE of [`Inst::VFAluMem`]
    /// (the scalar operations of SSE do not want their operand aligned).
    FAluMem {
        op: FOp,
        double: bool,
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// `vcmpsd dst, a, b, pred` (AVX): every bit of the low lane of `dst`
    /// set where the comparison `pred` of `a` and `b` holds (0 `eq`, 1
    /// `lt`, 2 `le`, 4 `neq`, unordered for this one alone), clear where
    /// not.
    VCmpF {
        double: bool,
        dst: Reg,
        a: Reg,
        b: Reg,
        pred: u8,
    },
    /// `vblendvpd dst, f, t, mask` (AVX): `t` where the sign bit of
    /// `mask` is set, `f` where it is clear; a choice of floats without a
    /// jump.
    VBlend {
        double: bool,
        dst: Reg,
        f: Reg,
        t: Reg,
        mask: Reg,
    },
    Ucomi {
        double: bool,
        a: Reg,
        b: Reg,
    },
    /// [`Inst::Ucomi`] whose `b` is in memory, at `[base + index * scale +
    /// off]`: `ucomisd a, [mem]` (a scalar, which wants no alignment).
    UcomiMem {
        double: bool,
        a: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// Flips the sign bit: `xorps dst, [mask]`, the mask a constant of 16
    /// bytes after the code of the function ([`Asm::pool`]), as clang
    /// xors with one of its pool of constants. With `src`, the form of VEX
    /// of three operands (`vxorps dst, src, [mask]`), without the copy of
    /// `src` to `dst`.
    FNeg {
        double: bool,
        dst: Reg,
        src: Option<Reg>,
    },
    /// Clears the sign bit, as [`Inst::FNeg`] flips it: `andps dst,
    /// [mask]`, `vandps dst, src, [mask]` with `src`.
    FAbs {
        double: bool,
        dst: Reg,
        src: Option<Reg>,
    },
    /// An operation of floats (`andps`, `orps`, `subsd`...) of `dst` and
    /// a constant of 16 bytes of the pool ([`Asm::pool`]), as
    /// [`Inst::FAbs`] with another mask: `andps dst, [mask]`, `vandps dst,
    /// src, [mask]` with `src`. The bits of floats put together without a
    /// general register (`copysign`).
    FPool {
        op: Sse,
        dst: Reg,
        src: Option<Reg>,
        mask: [u8; 16],
    },
    /// A rounding of a float to an integer without SSE4.1 (see
    /// [`Asm::round_sse2`]). t1: general; t2, t3: XMM.
    RoundSse2 {
        op: ryvex_ir::UnOp,
        double: bool,
        dst: Reg,
        src: Reg,
        t1: Reg,
        t2: Reg,
        t3: Reg,
    },
    CvtIF {
        double: bool,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    CvtFI {
        double: bool,
        s: Size,
        dst: Reg,
        src: Reg,
    },
    CvtFF {
        to_double: bool,
        dst: Reg,
        src: Reg,
    },
    /// `movd` / `movq` between a general register and an XMM one.
    MovIF {
        s: Size,
        dst: Reg,
        src: Reg,
    },
    MovFI {
        s: Size,
        dst: Reg,
        src: Reg,
    },
    /// `movhlps`: the high quadword of `src` to the low one of `dst`, whose
    /// high one is left as it was (and is not counted as a value).
    MovHigh {
        dst: Reg,
        src: Reg,
    },
    /// `movlhps`: the low quadword of `src` to the high one of `dst`, whose
    /// low one is kept.
    MovToHigh {
        dst: Reg,
        src: Reg,
    },
    /// Memory of the stack of `size` bytes (a register the instruction
    /// overwrites), aligned to `align`: rsp goes down by the size rounded to
    /// 16 bytes (and more for an alignment above 16), and `dst` is the
    /// address above the outgoing arguments, which stay at rsp. The frame
    /// of the function is reached through rbp, which does not move. On
    /// Windows, every page is read on the way down
    /// ([`Asm::probe_down`]).
    StackAlloc {
        size: Reg,
        align: u32,
        dst: Reg,
    },
    /// `mov dst, rsp`: the level of the stack.
    ReadSp {
        dst: Reg,
    },
    /// `mov rsp, src`: the stack back to a level read before.
    WriteSp {
        src: Reg,
    },
    /// Unsigned 64-bit integer to float. `src` is kept (read and written).
    CvtU64F {
        double: bool,
        dst: Reg,
        src: Reg,
        tmp: Reg,
    },
    /// Float to integer as Rust's `as`: saturating, NaN gives 0.
    FToISat {
        double: bool,
        signed: bool,
        bits: u32,
        dst: Reg,
        src: Reg,
        t2: Reg,
    },
    /// `op dst, src` of SSE2 on whole registers ([`Sse::defines`] says
    /// whether `dst` is read); `imm`, the byte of those that take one.
    /// `pinsrw` reads a general register, `pextrw` writes one.
    Sse {
        op: Sse,
        dst: Reg,
        src: Reg,
        imm: Option<u8>,
    },
    /// The lanes of `dst` shifted by a constant: `/ext` of `66 0F op ib`
    /// (`op` 71 for words, 72 for doublewords, 73 for quadwords).
    SseShift {
        op: u8,
        ext: u8,
        dst: Reg,
        imm: u8,
    },
    /// The encoding of VEX of an instruction of [`Inst::Sse`] (AVX), with
    /// a first source of its own: `dst = a op src`. Without `a`, `dst` is
    /// the first source (read and written) for the instructions that read
    /// it, and only written by the others (`vpshufd`, `vpextrd`...).
    /// `wide`: on the 32 bytes of ymm registers (VEX.L), else on 16, the
    /// bits above them cleared.
    Vex {
        op: Sse,
        dst: Reg,
        a: Option<Reg>,
        src: Reg,
        imm: Option<u8>,
        wide: bool,
    },
    /// [`Inst::Vex`] whose second source is in memory, at `[base + index *
    /// scale + off]`: `vaddpd dst, a, [mem]`, a load of a vector read once
    /// folded into the operation that reads it (the encoding of VEX asks no
    /// alignment of it, unlike the forms of SSE).
    VexMem {
        op: Sse,
        dst: Reg,
        a: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
        wide: bool,
    },
    /// [`Inst::SseShift`] in the encoding of VEX: `dst = src` shifted.
    VexShift {
        op: u8,
        ext: u8,
        dst: Reg,
        src: Reg,
        imm: u8,
        wide: bool,
    },
    /// `movups` (a byte shorter than `movdqu`, which does the same): 16 bytes from memory, or to it.
    LoadV {
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    StoreV {
        src: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// A vector in the frame: two spill slots, the 16 bytes of a parameter
    /// on the stack; an outgoing argument at `rsp + off`.
    LoadFrameV {
        dst: Reg,
        at: FrameRef,
    },
    StoreFrameV {
        src: Reg,
        at: FrameRef,
    },
    StoreArgV {
        src: Reg,
        off: i32,
    },
    /// `pxor dst, dst`, `pcmpeqd dst, dst`: every bit 0, or 1. `wide`: the
    /// 32 bytes of the ymm register, by `vpxor` of 16 bytes (which clears
    /// the others) and `vpcmpeqd` of 32 bytes (AVX2).
    VZero {
        dst: Reg,
        wide: bool,
    },
    VOnes {
        dst: Reg,
        wide: bool,
    },
    /// `vmovaps ymm, ymm`: a vector of 32 bytes.
    MovY {
        dst: Reg,
        src: Reg,
    },
    /// `j!cc` over a `vmovaps` of 32 bytes.
    CmovY {
        cc: Cc,
        dst: Reg,
        src: Reg,
    },
    /// `vmovups`: 32 bytes from memory, or to it.
    LoadY {
        dst: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    StoreY {
        src: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    },
    /// A vector of 32 bytes in four spill slots, `vmovups` (the frame is
    /// aligned to 16 only: see [`ryvex_codegen::regalloc::Class::Wide`]).
    LoadFrameY {
        dst: Reg,
        at: FrameRef,
    },
    StoreFrameY {
        src: Reg,
        at: FrameRef,
    },
    /// A statement of inline assembly: its operands are in the registers it
    /// names, and in the slots of the frame it reaches.
    Asm(Box<Inline>),
}

/// What [`Inst::Asm`] holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Inline {
    pub statement: ryvex_asm::statement::Statement,
    /// The numbers of the slots of the frame its text reaches.
    pub slots: Vec<(ryvex_ir::Value, u32)>,
    pub uses: Vec<Reg>,
    pub defs: Vec<Reg>,
    /// The operands whose registers the allocator chooses, by their numbers
    /// (see [`ryvex_asm::statement::is_free`]); `uses` and `defs` are empty
    /// then.
    pub free: Option<Vec<(usize, Reg, Access)>>,
    /// It needs no frame ([`ryvex_asm::statement::keeps_leaf`]).
    pub calm: bool,
    pub clobbers: u128,
    /// It has a vector of 32 bytes.
    pub wide: bool,
    /// The blocks its labels are, when it may leave its own
    /// ([`ryvex_asm::gotos`]).
    pub labels: Vec<usize>,
}

/// The register of the allocator a register of inline assembly is.
pub fn asm_reg(r: ryvex_asm::assign::Reg) -> Reg {
    match r {
        ryvex_asm::assign::Reg::Int(n) => Reg::phys(n),
        ryvex_asm::assign::Reg::Vector(n) => Reg::phys(XMM0 + n),
    }
}

/// What a call, or a return, does with the high halves of the ymm
/// registers. Code that uses the instructions of SSE (not of VEX) while
/// they are not all zero runs slower: each of those instructions keeps
/// them, merged with its result, or the processor saves and restores them
/// around the code of SSE. A function that wrote a ymm register clears
/// them by `vzeroupper` before it calls a function or returns, as GCC and
/// LLVM do, but where a vector of 32 bytes is passed (to a function that
/// uses AVX: the convention of System V passes it in a ymm register only
/// to one built for AVX).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Ymm {
    /// As the code before leaves them.
    #[default]
    Kept,
    /// A vector of 32 bytes among the arguments or the results, in a ymm
    /// register.
    Passed,
    /// Cleared first, by `vzeroupper` (see [`vzeroupper`]).
    Cleared,
}

impl Inst {
    /// Whether the frame must be complete at the instruction, rsp below all
    /// of it: a call, inline assembly, which may be one or push, or the
    /// place `__builtin_longjmp` comes back to.
    pub fn needs_frame(&self) -> bool {
        match self {
            Inst::CallSym { .. } | Inst::CallReg { .. } | Inst::SetJmp => true,
            Inst::Asm(a) => a.free.is_none() && !a.calm,
            _ => false,
        }
    }

    /// Whether the instruction writes a ymm register whole, which may leave
    /// its high half not zero.
    pub fn writes_ymm(&self) -> bool {
        if let Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } = self {
            return inst.writes_ymm();
        }
        if let Inst::Asm(a) = self {
            return a.wide;
        }
        matches!(
            self,
            Inst::Vex { wide: true, .. }
                | Inst::VexMem { wide: true, .. }
                | Inst::Fma { vector: Some(true), .. }
                | Inst::FmaMem { vector: Some(true), .. }
                | Inst::VexShift { wide: true, .. }
                | Inst::VOnes { wide: true, .. }
                | Inst::MovY { .. }
                | Inst::CmovY { .. }
                | Inst::LoadY { .. }
                | Inst::LoadFrameY { .. }
        )
    }

    /// Whether the code of the instruction uses ymm registers: the function
    /// is written in the encoding of VEX alone (see [`Asm::vex`]).
    pub fn uses_ymm(&self) -> bool {
        if let Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } = self {
            return inst.uses_ymm();
        }
        self.writes_ymm()
            || matches!(
                self,
                Inst::VZero { wide: true, .. }
                    | Inst::StoreY { .. }
                    | Inst::StoreFrameY { .. }
                    | Inst::CallSym { ymm: Ymm::Passed | Ymm::Cleared, .. }
                    | Inst::CallReg { ymm: Ymm::Passed | Ymm::Cleared, .. }
                    | Inst::Ret { ymm: Ymm::Passed | Ymm::Cleared, .. }
            )
    }
}

/// Clears the high halves of the ymm registers (see [`Ymm`]) before each
/// call and each return where some may not be zero: after an instruction
/// that writes one ([`Inst::writes_ymm`]), from the entry of a function
/// that receives a vector of 32 bytes (`entry`), or after a call that
/// returns one, through the blocks. Not before a call or a return that
/// passes one.
pub fn vzeroupper(blocks: &mut [VBlock<Inst>], entry: bool) {
    let n = blocks.len();
    // Whether the high halves may be dirty where each block starts.
    let mut dirty_in = vec![false; n];
    if n > 0 {
        dirty_in[0] = entry;
    }
    let out = |b: &VBlock<Inst>, mut dirty: bool| {
        for inst in &b.insts {
            dirty = match inst {
                Inst::CallSym { ymm, .. } | Inst::CallReg { ymm, .. } => *ymm == Ymm::Passed,
                i => dirty || i.writes_ymm(),
            };
        }
        dirty
    };
    let mut changed = true;
    while changed {
        changed = false;
        for bi in 0..n {
            let d = out(&blocks[bi], dirty_in[bi]);
            for &s in &blocks[bi].succs {
                if d && !dirty_in[s] {
                    dirty_in[s] = true;
                    changed = true;
                }
            }
        }
    }
    for (b, &start) in blocks.iter_mut().zip(&dirty_in) {
        let mut dirty = start;
        for inst in &mut b.insts {
            match inst {
                Inst::CallSym { ymm, .. } | Inst::CallReg { ymm, .. } => {
                    if dirty && *ymm == Ymm::Kept {
                        *ymm = Ymm::Cleared;
                    }
                    dirty = *ymm == Ymm::Passed;
                }
                Inst::Ret { ymm, .. } => {
                    if dirty && *ymm == Ymm::Kept {
                        *ymm = Ymm::Cleared;
                    }
                }
                i => dirty |= i.writes_ymm(),
            }
        }
    }
}

impl MachInst for Inst {
    fn leaves(&self) -> bool {
        matches!(
            self,
            Inst::Jmp { .. } | Inst::Jcc { .. } | Inst::TableJmp { .. } | Inst::Ret { .. } | Inst::Ud2 | Inst::End
        ) || matches!(self, Inst::Asm(a) if !a.labels.is_empty())
    }

    fn fails(&self) -> bool {
        match self {
            Inst::Ud2 | Inst::End => true,
            Inst::CallSym { sym, .. } => ryvex_codegen::regalloc::says_a_failure(sym),
            _ => false,
        }
    }

    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
        use Access::*;
        match self {
            Inst::Mov { dst, src, .. }
            | Inst::Ext { dst, src, .. }
            | Inst::ExtD { dst, src, .. }
            | Inst::CountZeros { dst, src, .. }
            | Inst::LowestBit { dst, src, .. }
            | Inst::RorX { dst, src, .. }
            | Inst::HighBit { dst, src, .. }
            | Inst::MovF { dst, src }
            | Inst::CvtIF { dst, src, .. }
            | Inst::CvtFI { dst, src, .. }
            | Inst::CvtFF { dst, src, .. }
            | Inst::MovIF { dst, src, .. }
            | Inst::MovFI { dst, src, .. }
            | Inst::MovHigh { dst, src } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::MovToHigh { dst, src } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::MovImm { dst, .. }
            | Inst::MovImmKeepFlags { dst, .. }
            | Inst::Setcc { dst, .. }
            | Inst::LeaFrame { dst, .. }
            | Inst::LeaRounded { dst, .. }
            | Inst::LeaSym { dst, .. }
            | Inst::TableAddr { dst, .. }
            | Inst::LoadGot { dst, .. } => f(dst, Def),
            Inst::TableLoad { dst, base, index } => {
                f(base, Use);
                f(index, Use);
                f(dst, Def)
            }
            Inst::TableJmp { to, .. } => f(to, Use),
            Inst::LoadFrame { dst, .. } => f(dst, Def),
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => {
                inst.regs(&mut |r, a| {
                    if *r != Reg::phys(RIP) {
                        f(r, a)
                    }
                })
            }
            Inst::StoreFrame { src, .. } | Inst::StoreArg { src, .. } => f(src, Use),
            Inst::Alu { op: Alu::Cmp, dst, src, .. } => {
                f(dst, Use);
                f(src, Use)
            }
            Inst::Alu { dst, src, .. }
            | Inst::Imul { dst, src, .. }
            | Inst::Cmov { dst, src, .. }
            | Inst::BitScan { dst, src, .. }
            | Inst::CmovF { dst, src, .. }
            | Inst::FAlu { dst, src, .. } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::AluImm { dst, op, .. } => f(dst, if *op == Alu::Cmp { Use } else { UseDef }),
            Inst::AluMem { op, dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, if *op == Alu::Cmp { Use } else { UseDef })
            }
            Inst::ImulMem { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, UseDef)
            }
            Inst::AluToMem { src, base, index, .. } => {
                f(src, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::AluImmToMem { base, index, .. }
            | Inst::TestImmMem { base, index, .. }
            | Inst::Prefetch { base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            // One read of the value it tests, not two.
            Inst::Test { a, b, .. } if a == b => {
                f(a, Use);
                *b = *a
            }
            Inst::Cmp { a, b, .. } | Inst::Test { a, b, .. } | Inst::Ucomi { a, b, .. } => {
                f(a, Use);
                f(b, Use)
            }
            Inst::CmpImm { a, .. } | Inst::TestImm { a, .. } | Inst::Bt { a, .. } => f(a, Use),
            Inst::BtReg { a, bit, .. } => {
                f(a, Use);
                f(bit, Use)
            }
            Inst::Shift { dst, .. } => {
                f(&mut Reg::phys(RCX), Use);
                f(dst, UseDef)
            }
            Inst::ShiftX { dst, src, count, .. } | Inst::Andn { dst, src, not: count, .. } => {
                f(src, Use);
                f(count, Use);
                f(dst, Def)
            }
            Inst::ShiftImm { dst, .. } | Inst::Neg { dst, .. } | Inst::Not { dst, .. } | Inst::Bswap { dst, .. } => {
                f(dst, UseDef)
            }
            Inst::SignRax { .. } => {
                f(&mut Reg::phys(RAX), Use);
                f(&mut Reg::phys(RDX), Def)
            }
            Inst::Div { src, .. } => {
                f(src, Use);
                f(&mut Reg::phys(RAX), UseDef);
                f(&mut Reg::phys(RDX), UseDef)
            }
            Inst::Load { dst, base, index, .. }
            | Inst::LoadS { dst, base, index, .. }
            | Inst::LoadF { dst, base, index, .. }
            | Inst::ImulImmMem { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, Def)
            }
            Inst::ImulImm { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::Lea { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, Def)
            }
            Inst::MulWide { src, .. } => {
                f(src, Use);
                f(&mut Reg::phys(RAX), UseDef);
                f(&mut Reg::phys(RDX), Def)
            }
            Inst::StoreImm { base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::Store { src, base, index, .. } | Inst::StoreF { src, base, index, .. } => {
                f(src, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::CallSym { args, rets, .. } => {
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::CallReg { target, args, rets, .. } => {
                f(target, Use);
                args.iter_mut().for_each(|r| f(r, Use));
                rets.iter_mut().for_each(|r| f(r, Def))
            }
            Inst::Syscall { args } => {
                args.iter_mut().for_each(|r| f(r, Use));
                f(&mut Reg::phys(RAX), Def)
            }
            Inst::Asm(a) => {
                a.uses.iter_mut().for_each(|r| f(r, Use));
                a.defs.iter_mut().for_each(|r| f(r, Def));
                a.free.iter_mut().flatten().for_each(|(_, r, access)| f(r, *access))
            }
            Inst::Ret { rets, .. } => rets.iter_mut().for_each(|r| f(r, Use)),
            Inst::MovY { dst, src } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::CmovY { dst, src, .. } => {
                f(src, Use);
                f(dst, UseDef)
            }
            Inst::LoadY { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, Def)
            }
            Inst::StoreY { src, base, index, .. } => {
                f(src, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::LoadFrameY { dst, .. } => f(dst, Def),
            Inst::StoreFrameY { src, .. } => f(src, Use),
            Inst::Jmp { .. }
            | Inst::Jcc { .. }
            | Inst::Ud2
            | Inst::End
            | Inst::UnwindTo { .. }
            | Inst::Resumed
            | Inst::Site { .. }
            | Inst::Caught { .. } => {}
            Inst::ResumeAt => f(&mut Reg::phys(RAX), Def),
            Inst::SetJmp => {
                f(&mut Reg::phys(RCX), Use);
                f(&mut Reg::phys(RAX), Def)
            }
            Inst::LongJmp => f(&mut Reg::phys(RCX), Use),
            Inst::Landing => {
                f(&mut Reg::phys(RAX), Def);
                f(&mut Reg::phys(RDX), Def)
            }
            Inst::FNeg { dst, src: None, .. }
            | Inst::FAbs { dst, src: None, .. }
            | Inst::FPool { dst, src: None, .. } => f(dst, UseDef),
            Inst::FNeg { dst, src: Some(src), .. }
            | Inst::FAbs { dst, src: Some(src), .. }
            | Inst::FPool { dst, src: Some(src), .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::CvtU64F { dst, src, tmp, .. } => {
                f(src, UseDef);
                f(dst, Def);
                f(tmp, Def)
            }
            Inst::FToISat { dst, src, t2, .. } => {
                f(src, UseDef);
                f(dst, Def);
                f(t2, Def)
            }
            Inst::RoundSse2 { dst, src, t1, t2, t3, .. } => {
                // Read once, into t3, first.
                f(src, Use);
                f(dst, Def);
                f(t1, Def);
                f(t2, Def);
                f(t3, Def)
            }
            Inst::StackAlloc { size, dst, .. } => {
                f(size, UseDef);
                f(dst, Def)
            }
            Inst::ReadSp { dst } => f(dst, Def),
            Inst::WriteSp { src } => f(src, Use),
            Inst::Sse { op, dst, src, .. } => {
                f(src, Use);
                f(dst, if op.defines() { Def } else { UseDef })
            }
            Inst::SseShift { dst, .. } => f(dst, UseDef),
            Inst::VFAlu { dst, a, src, .. } => {
                f(src, Use);
                f(a, Use);
                f(dst, Def)
            }
            Inst::VCmpF { dst, a, b, .. } => {
                f(a, Use);
                f(b, Use);
                f(dst, Def)
            }
            Inst::Fma { dst, a, src, .. } => {
                f(src, Use);
                f(a, Use);
                f(dst, UseDef)
            }
            Inst::FmaMem { dst, a, base, index, .. } => {
                f(a, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, UseDef)
            }
            Inst::VBlend { dst, f: no, t, mask, .. } => {
                f(no, Use);
                f(t, Use);
                f(mask, Use);
                f(dst, Def)
            }
            Inst::VFAluMem { dst, a, base, index, .. } | Inst::VexMem { dst, a, base, index, .. } => {
                f(a, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, Def)
            }
            Inst::FAluMem { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, UseDef)
            }
            Inst::UcomiMem { a, base, index, .. } => {
                f(a, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::Vex { op, dst, a, src, .. } => {
                f(src, Use);
                match a {
                    Some(a) => {
                        f(a, Use);
                        f(dst, Def)
                    }
                    None => f(dst, if op.defines() { Def } else { UseDef }),
                }
            }
            Inst::VexShift { dst, src, .. } => {
                f(src, Use);
                f(dst, Def)
            }
            Inst::LoadV { dst, base, index, .. } => {
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
                f(dst, Def)
            }
            Inst::StoreV { src, base, index, .. } => {
                f(src, Use);
                f(base, Use);
                if let Some((i, _)) = index {
                    f(i, Use);
                }
            }
            Inst::LoadFrameV { dst, .. } | Inst::VZero { dst, .. } | Inst::VOnes { dst, .. } => f(dst, Def),
            Inst::StoreFrameV { src, .. } | Inst::StoreArgV { src, .. } => f(src, Use),
        }
    }

    fn lands(&self) -> bool {
        matches!(self, Inst::Landing)
    }

    fn as_move(&self) -> Option<(Reg, Reg)> {
        match self {
            Inst::Mov { s: Size::Q, dst, src } | Inst::MovF { dst, src } | Inst::MovY { dst, src } => {
                Some((*dst, *src))
            }
            _ => None,
        }
    }

    /// A constant, the address of a symbol or of the frame: emitted again
    /// where it is read rather than kept in a register or spilled.
    fn remat(&self) -> Option<Inst> {
        match self {
            Inst::MovImm { dst, imm } | Inst::MovImmKeepFlags { dst, imm } => {
                Some(Inst::MovImmKeepFlags { dst: *dst, imm: *imm })
            }
            Inst::LeaFrame { .. } | Inst::LeaSym { .. } | Inst::TableAddr { .. } => Some(self.clone()),
            Inst::VZero { .. } | Inst::VOnes { .. } => Some(self.clone()),
            Inst::AtConst { inst, .. } if matches!(**inst, Inst::LoadF { .. }) => Some(self.clone()),
            _ => None,
        }
    }

    /// Each of them: `mov`, `lea`, `xorps`, `pcmpeqd` or `movsd`.
    fn remat_single(&self) -> bool {
        self.remat().is_some()
    }

    /// `addsd`, `mulsd`, and `add`, `and`, `or`, `xor`, `imul` of 32 or 64
    /// bits (the flags do not depend on the order either): the copy before
    /// one reads the operand that dies there.
    fn commutes(&self) -> bool {
        match self {
            Inst::FAlu { op, .. } => matches!(op, FOp::Add | FOp::Mul),
            Inst::Alu { op, s, .. } => {
                matches!(op, Alu::Add | Alu::And | Alu::Or | Alu::Xor) && matches!(s, Size::D | Size::Q)
            }
            Inst::Imul { s, .. } => matches!(s, Size::D | Size::Q),
            _ => false,
        }
    }

    fn clobbers(&self) -> u128 {
        match self {
            Inst::CallSym { clobbers, .. } | Inst::CallReg { clobbers, .. } => *clobbers,
            Inst::Syscall { .. } => (1 << RCX) | (1 << R11),
            // The general registers but rsp and rbp, which come back, and
            // the XMM ones.
            Inst::SetJmp => 0xffff_ffff & !(1 << RSP | 1 << RBP),
            Inst::Asm(a) => a.clobbers,
            _ => 0,
        }
    }

    fn lost(&self) -> u128 {
        match self {
            // The general registers but rsp, and the XMM ones.
            Inst::Resumed => 0xffff_ffff & !(1 << RSP),
            _ => 0,
        }
    }
}

/// What the displacement of [`Inst::ResumeAt`] is relocated against: no
/// symbol of a program.
pub const RESUME: &str = "\u{1}resume";

impl Inst {
    /// The base of the memory operand of a load, a store, an operation
    /// that reads memory or a `lea`, when it has no index; with
    /// `immediates`, of a store of a constant too, whose immediate follows
    /// the displacement.
    fn lone_base(&mut self, immediates: bool) -> Option<&mut Reg> {
        match self {
            Inst::Load { base, index: None, .. }
            | Inst::LoadS { base, index: None, .. }
            | Inst::Store { base, index: None, .. }
            | Inst::LoadF { base, index: None, .. }
            | Inst::StoreF { base, index: None, .. }
            | Inst::VFAluMem { base, index: None, .. }
            | Inst::FmaMem { base, index: None, .. }
            | Inst::VexMem { base, index: None, .. }
            | Inst::FAluMem { base, index: None, .. }
            | Inst::UcomiMem { base, index: None, .. }
            | Inst::AluMem { base, index: None, .. }
            | Inst::ImulMem { base, index: None, .. }
            | Inst::AluToMem { base, index: None, .. }
            | Inst::LoadV { base, index: None, .. }
            | Inst::Prefetch { base, index: None, .. }
            | Inst::StoreV { base, index: None, .. }
            | Inst::LoadY { base, index: None, .. }
            | Inst::StoreY { base, index: None, .. }
            | Inst::Lea { base, index: None, .. } => Some(base),
            Inst::StoreImm { base, index: None, .. }
            | Inst::ImulImmMem { base, index: None, .. }
            | Inst::AluImmToMem { base, index: None, .. }
            | Inst::TestImmMem { base, index: None, .. }
                if immediates =>
            {
                Some(base)
            }
            _ => None,
        }
    }
}

impl Inst {
    /// The base and the offset of the memory operand of an instruction
    /// that has one, with an index or not.
    fn memory(&mut self) -> Option<(&mut Reg, &mut i32)> {
        match self {
            Inst::Load { base, off, .. }
            | Inst::LoadS { base, off, .. }
            | Inst::Store { base, off, .. }
            | Inst::StoreImm { base, off, .. }
            | Inst::LoadF { base, off, .. }
            | Inst::StoreF { base, off, .. }
            | Inst::VFAluMem { base, off, .. }
            | Inst::FmaMem { base, off, .. }
            | Inst::VexMem { base, off, .. }
            | Inst::FAluMem { base, off, .. }
            | Inst::UcomiMem { base, off, .. }
            | Inst::AluMem { base, off, .. }
            | Inst::ImulMem { base, off, .. }
            | Inst::ImulImmMem { base, off, .. }
            | Inst::AluToMem { base, off, .. }
            | Inst::AluImmToMem { base, off, .. }
            | Inst::TestImmMem { base, off, .. }
            | Inst::LoadV { base, off, .. }
            | Inst::Prefetch { base, off, .. }
            | Inst::StoreV { base, off, .. }
            | Inst::LoadY { base, off, .. }
            | Inst::StoreY { base, off, .. }
            | Inst::Lea { base, disp: off, .. } => Some((base, off)),
            _ => None,
        }
    }
}

/// Before allocation: the memory operands and the `lea`s whose base is the
/// address of a variable in the frame, which one `lea reg, [rsp + n]`
/// alone wrote, reach it from the frame ([`Inst::AtFrame`]): `mov eax, [rsp
/// + 24]`, without the address in a register, nor computed again before
/// each. The allocator takes out the `lea`s nothing reads any more.
pub fn frame_operands(blocks: &mut [VBlock<Inst>]) {
    use std::collections::HashMap;
    let mut places: HashMap<Reg, Option<FrameRef>> = HashMap::new();
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaFrame { dst, at } = *inst
            && dst.is_virt()
        {
            places.entry(dst).and_modify(|p| *p = None).or_insert(Some(at));
        }
    }
    if places.is_empty() {
        return;
    }
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if matches!(inst, Inst::LeaFrame { .. }) {
            continue;
        }
        inst.regs(&mut |r, a| {
            if a != Access::Use
                && let Some(p) = places.get_mut(r)
            {
                *p = None;
            }
        });
    }
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        // A displacement far away stays with its register.
        if let Some((base, off)) = inst.memory()
            && (-1 << 20..1 << 20).contains(off)
            && let Some(&Some(at)) = places.get(base)
        {
            *base = Reg::phys(RIP);
            let inner = std::mem::replace(inst, Inst::Ud2);
            *inst = Inst::AtFrame { at, inst: Box::new(inner) };
        }
    }
}

/// The instruction that reads, or changes, the value of the register `r` in
/// the spill slot that holds it, where `inst` names it, if there is one
/// ([`regalloc::RegInfo::in_slot`]). The slot has the 8 bytes of a register:
/// an operation of 32 bits, which clears the high ones, changes it there
/// only when they are zeros already (`low`, see [`low_only`]).
pub fn in_slot(inst: &Inst, r: Reg, slot: u32, low: bool) -> Option<Inst> {
    let (base, index, off) = (Reg::phys(RIP), None, 0);
    let wide = |s: Size| matches!(s, Size::D | Size::Q);
    let whole = |s: Size| s == Size::Q || s == Size::D && low;
    let new = match *inst {
        Inst::Alu { op, s, dst, src } if src == r && dst != r && (wide(s) || op == Alu::Cmp) => {
            Inst::AluMem { op, s, dst, base, index, off }
        }
        Inst::Alu { op, s, dst, src } if dst == r && src != r && (whole(s) || op == Alu::Cmp) => {
            Inst::AluToMem { op, s, src, base, index, off }
        }
        Inst::Cmp { s, a, b } if b == r && a != r => Inst::AluMem { op: Alu::Cmp, s, dst: a, base, index, off },
        Inst::Cmp { s, a, b } if a == r && b != r => Inst::AluToMem { op: Alu::Cmp, s, src: b, base, index, off },
        Inst::AluImm { op, s, dst, imm } if dst == r && (whole(s) || op == Alu::Cmp && s != Size::W) => {
            Inst::AluImmToMem { op, s, imm, base, index, off }
        }
        Inst::CmpImm { s, a, imm } if a == r && s != Size::W => {
            Inst::AluImmToMem { op: Alu::Cmp, s, imm, base, index, off }
        }
        Inst::Test { s, a, b } if a == r && b == r && s != Size::W => {
            Inst::AluImmToMem { op: Alu::Cmp, s, imm: 0, base, index, off }
        }
        Inst::TestImm { s, a, imm } if a == r && s != Size::W => Inst::TestImmMem { s, imm, base, index, off },
        Inst::Imul { s, dst, src } if src == r && dst != r && wide(s) => Inst::ImulMem { s, dst, base, index, off },
        Inst::ImulImm { s, dst, src, imm } if src == r && dst != r && wide(s) => {
            Inst::ImulImmMem { s, dst, base, index, off, imm }
        }
        Inst::Ext { signed: true, from, dst, src } if src == r && dst != r => {
            Inst::LoadS { from, to: Size::Q, dst, base, index, off }
        }
        Inst::Ext { signed: false, from, dst, src } if src == r && dst != r => {
            Inst::Load { s: from, dst, base, index, off }
        }
        Inst::ExtD { from, dst, src } if src == r && dst != r => {
            Inst::LoadS { from, to: Size::D, dst, base, index, off }
        }
        Inst::FAlu { op, double, dst, src } if src == r && dst != r => {
            Inst::FAluMem { op, double, dst, base, index, off }
        }
        Inst::Ucomi { double, a, b } if b == r && a != r => Inst::UcomiMem { double, a, base, index, off },
        _ => return None,
    };
    Some(Inst::AtFrame { at: FrameRef::Spill(slot), inst: Box::new(new) })
}

/// The virtual registers whose high 32 bits are zeros wherever they are
/// written, and stay so when an operation of 32 bits that changes them does
/// it in their spill slot, where it leaves these bits as they are
/// ([`in_slot`]). All are taken to be such, then those written by something
/// else are not, nor those copied from them.
pub fn low_only(blocks: &[VBlock<Inst>], n: usize) -> Vec<bool> {
    let mut low = vec![true; n];
    let mut copies: Vec<(usize, usize)> = vec![];
    for whole in blocks.iter().flat_map(|b| &b.insts) {
        // The instruction itself, where its operand is in the frame or
        // reached from rip.
        let inst = match whole {
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => &**inst,
            _ => whole,
        };
        let clears = match *inst {
            Inst::Mov { s: Size::Q, dst, src } if dst.is_virt() && src.is_virt() => {
                copies.push((dst.vindex(), src.vindex()));
                true
            }
            Inst::MovImm { imm, .. } | Inst::MovImmKeepFlags { imm, .. } => imm >> 32 == 0,
            Inst::Mov { s, .. }
            | Inst::Alu { s, .. }
            | Inst::AluImm { s, .. }
            | Inst::AluMem { s, .. }
            | Inst::Imul { s, .. }
            | Inst::ImulImm { s, .. }
            | Inst::ImulMem { s, .. }
            | Inst::ImulImmMem { s, .. }
            | Inst::Lea { s, .. }
            | Inst::Cmov { s, .. }
            | Inst::Shift { s, .. }
            | Inst::ShiftX { s, .. }
            | Inst::Andn { s, .. }
            | Inst::LowestBit { s, .. }
            | Inst::RorX { s, .. }
            | Inst::ShiftImm { s, imm: 1.., .. }
            | Inst::Neg { s, .. }
            | Inst::Not { s, .. }
            | Inst::LoadS { to: s, .. } => s == Size::D,
            Inst::Load { s, .. } => s != Size::Q,
            Inst::Ext { signed: false, .. } | Inst::ExtD { .. } => true,
            _ => false,
        };
        if !clears {
            let mut inst = inst.clone();
            inst.regs(&mut |r, a| {
                if r.is_virt() && a != Access::Use {
                    low[r.vindex()] = false;
                }
            });
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &(dst, src) in &copies {
            if low[dst] && !low[src] {
                low[dst] = false;
                changed = true;
            }
        }
    }
    low
}

/// Whether an instruction reads or writes a spill slot.
pub fn names_slot(inst: &Inst) -> bool {
    matches!(
        inst,
        Inst::AtFrame { at: FrameRef::Spill(_), .. }
            | Inst::LoadFrame { at: FrameRef::Spill(_), .. }
            | Inst::StoreFrame { at: FrameRef::Spill(_), .. }
            | Inst::LoadFrameV { at: FrameRef::Spill(_), .. }
            | Inst::StoreFrameV { at: FrameRef::Spill(_), .. }
            | Inst::LoadFrameY { at: FrameRef::Spill(_), .. }
            | Inst::StoreFrameY { at: FrameRef::Spill(_), .. }
    )
}

/// The spill slot an instruction of [`in_slot`] changes.
pub fn slot_changed(inst: &Inst) -> Option<u32> {
    let Inst::AtFrame { at: FrameRef::Spill(slot), inst } = inst else { return None };
    let changes = match &**inst {
        Inst::AluToMem { op, .. } | Inst::AluImmToMem { op, .. } => *op != Alu::Cmp,
        _ => false,
    };
    changes.then_some(*slot)
}

/// Before allocation: the loads, stores, operations on memory and `lea`s
/// whose base is the address of a symbol, which `lea reg, [rip + sym]`
/// alone wrote, reach it from rip ([`Inst::Rip`]), as clang reaches a
/// global: `mov eax, [rip + counter]`, `vaddsd xmm0, xmm1, [rip + x + 8]`,
/// without the `lea` the allocator wrote again before each (the address of
/// a symbol is not kept in a register: see [`MachInst::remat`]). The `lea`
/// goes where nothing else reads its register. A symbol read from the
/// global offset table ([`Inst::LoadGot`]) keeps its load. `immediates`:
/// the stores of a constant too, whose displacement the immediate follows
/// (not for Mach-O, whose relocation of such a displacement is another,
/// `X86_64_RELOC_SIGNED_4`).
pub fn rip_operands(blocks: &mut [VBlock<Inst>], immediates: bool) {
    use std::collections::HashMap;
    // The registers each written once, by a `lea` of a symbol.
    let mut writes: HashMap<Reg, u32> = HashMap::new();
    let mut syms: HashMap<Reg, String> = HashMap::new();
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Inst::LeaSym { dst, sym } = inst
            && dst.is_virt()
        {
            syms.insert(*dst, sym.clone());
        }
        inst.regs(&mut |r, a| {
            if r.is_virt() && a != Access::Use {
                *writes.entry(*r).or_default() += 1;
            }
        });
    }
    syms.retain(|r, _| writes.get(r) == Some(&1));
    if syms.is_empty() {
        return;
    }
    // And their copies, each written once.
    loop {
        let before = syms.len();
        for inst in blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Mov { s: Size::Q, dst, src } = inst
                && dst.is_virt()
                && writes.get(dst) == Some(&1)
                && !syms.contains_key(dst)
                && let Some(sym) = syms.get(src)
            {
                syms.insert(*dst, sym.clone());
            }
        }
        if syms.len() == before {
            break;
        }
    }
    // The memory operands.
    for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Some(base) = inst.lone_base(immediates)
            && let Some(sym) = syms.get(base)
        {
            let sym = sym.clone();
            *base = Reg::phys(RIP);
            let inner = std::mem::replace(inst, Inst::Ud2);
            *inst = Inst::Rip { sym, inst: Box::new(inner) };
        }
    }
    // The `lea`s and the copies that nothing reads any more, those that
    // only such copies read too.
    let makes = |i: &Inst| match i {
        Inst::LeaSym { dst, .. } | Inst::Mov { s: Size::Q, dst, .. } if syms.contains_key(dst) => Some(*dst),
        _ => None,
    };
    let mut unread: std::collections::HashSet<Reg> = std::collections::HashSet::new();
    loop {
        let mut reads: std::collections::HashSet<Reg> = std::collections::HashSet::new();
        for inst in blocks.iter_mut().flat_map(|b| &mut b.insts) {
            if makes(inst).is_some_and(|d| unread.contains(&d)) {
                continue;
            }
            inst.regs(&mut |r, a| {
                if a != Access::Def && syms.contains_key(r) {
                    reads.insert(*r);
                }
            });
        }
        let before = unread.len();
        unread.extend(syms.keys().filter(|r| !reads.contains(r)));
        if unread.len() == before {
            break;
        }
    }
    for b in blocks {
        let dead = |i: &Inst| makes(i).is_some_and(|d| unread.contains(&d));
        if !b.insts.iter().any(dead) {
            continue;
        }
        // The marks of the instructions of the IR follow theirs.
        let mut kept = Vec::with_capacity(b.insts.len());
        let mut place = vec![0u32; b.insts.len() + 1];
        for (k, inst) in std::mem::take(&mut b.insts).into_iter().enumerate() {
            place[k] = kept.len() as u32;
            if !dead(&inst) {
                kept.push(inst);
            }
        }
        let end = place.len() - 1;
        place[end] = kept.len() as u32;
        for (at, _) in &mut b.marks {
            *at = place[*at as usize];
        }
        b.insts = kept;
    }
}

/// After allocation: a copy followed by an addition to the copy, `mov d,
/// s; add d, x` (or of a constant, or a subtraction of one), becomes `lea
/// d, [s + x]`, an addition of three operands, when the allocator could not
/// give `d` the register of `s`. The addition is left as a copy of `d` to
/// itself, which is no code, so that the instructions keep their places. A
/// copy whose high half is then cleared, `mov d, s; mov d32, d32`, is one.
/// The flags differ: not where a jump reads those of the addition
/// ([`ryvex_codegen::overflow`]).
pub fn three_operand_adds(blocks: &mut [VBlock<Inst>]) {
    for b in blocks {
        for i in 1..b.insts.len() {
            let Inst::Mov { s: Size::Q, dst, src } = b.insts[i - 1] else { continue };
            if dst == src || jump_reads(&b.insts[i + 1..]) {
                continue;
            }
            let lea = match b.insts[i] {
                Inst::Alu { op: Alu::Add, s: s @ (Size::D | Size::Q), dst: d, src: x } if d == dst && x != dst => {
                    Inst::Lea { s, dst, base: src, index: Some((x, 1)), disp: 0 }
                }
                Inst::AluImm { op: op @ (Alu::Add | Alu::Sub), s: s @ (Size::D | Size::Q), dst: d, imm }
                    if d == dst && imm != i32::MIN =>
                {
                    let disp = if op == Alu::Add { imm } else { -imm };
                    Inst::Lea { s, dst, base: src, index: None, disp }
                }
                // The high half of the copy cleared.
                Inst::Mov { s: Size::D, dst: d, src: x } if d == dst && x == dst => Inst::Mov { s: Size::D, dst, src },
                _ => continue,
            };
            // rsp is never an index; as a base it is.
            let lea = match lea {
                Inst::Lea { s, dst, base, index: Some((x, 1)), disp } if x.num() == RSP => {
                    Inst::Lea { s, dst, base: x, index: Some((base, 1)), disp }
                }
                l => l,
            };
            b.insts[i - 1] = lea;
            b.insts[i] = Inst::Mov { s: Size::Q, dst, src: dst };
        }
    }
}

/// Whether a jump on a condition reads the flags of the instruction before
/// these.
fn jump_reads(after: &[Inst]) -> bool {
    after.iter().find(|i| !keeps_flags(i)).is_some_and(|i| matches!(i, Inst::Jcc { .. }))
}

/// After allocation: `test r, r` after the operation that computed `r` is
/// left out, when only copies, loads and stores are between them: the flags
/// are there already. All of them after an `and`, an `or` or an `xor`; after
/// an addition, a subtraction or a shift, whether the result is 0, so only
/// where nothing else is read of them.
pub fn tests_of_results(blocks: &mut [VBlock<Inst>]) {
    // The blocks that start with the flags of the one before, and read more
    // of them than an equality ([`ryvex_codegen::flags::left_by_the_jump`]).
    let more: Vec<bool> = blocks.iter().map(|b| more_than_equality(&b.insts)).collect();
    for b in blocks {
        let after = b.succs.iter().any(|&s| more[s]);
        // The register computed last, the size of the operation and whether
        // its flags are all those of `test`.
        let mut last: Option<(Reg, Size, bool)> = None;
        for i in 0..b.insts.len() {
            let inst = match &b.insts[i] {
                Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => &**inst,
                inst => inst,
            };
            let logic = |op: Alu| matches!(op, Alu::And | Alu::Or | Alu::Xor);
            last = match *inst {
                Inst::Test { s: s @ (Size::D | Size::Q), a, b: same }
                    if a == same
                        && let Some((r, of, whole)) = last
                        && r == a
                        && (of == s || of == Size::D)
                        && (whole && of == s || !after && equality_read(&b.insts[i + 1..])) =>
                {
                    b.insts[i] = Inst::Mov { s: Size::Q, dst: a, src: a };
                    last
                }
                Inst::Alu { op, s: s @ (Size::D | Size::Q), dst, .. }
                | Inst::AluImm { op, s: s @ (Size::D | Size::Q), dst, .. }
                | Inst::AluMem { op, s: s @ (Size::D | Size::Q), dst, .. }
                    if logic(op) || matches!(op, Alu::Add | Alu::Sub) =>
                {
                    Some((dst, s, logic(op)))
                }
                Inst::ShiftImm {
                    op: Shift::Shl | Shift::Shr | Shift::Sar,
                    s: s @ (Size::D | Size::Q),
                    dst,
                    imm: 1..,
                }
                | Inst::Neg { s: s @ (Size::D | Size::Q), dst } => Some((dst, s, false)),
                Inst::Mov { s: Size::Q, dst, src } if dst == src => last,
                _ if keeps_flags(inst) => {
                    let mut written = false;
                    inst.clone()
                        .regs(&mut |r, access| written |= access != Access::Use && last.is_some_and(|l| l.0 == *r));
                    if written { None } else { last }
                }
                _ => None,
            };
        }
    }
}

/// Whether an instruction leaves the flags as they were: copies, loads and
/// stores, addresses.
fn keeps_flags(inst: &Inst) -> bool {
    matches!(
        inst,
        Inst::Mov { .. }
            | Inst::MovImm { imm: 1.., .. }
            | Inst::MovImmKeepFlags { .. }
            | Inst::Lea { .. }
            | Inst::Ext { .. }
            | Inst::ExtD { .. }
            | Inst::Load { .. }
            | Inst::LoadS { .. }
            | Inst::Store { .. }
            | Inst::StoreImm { .. }
            | Inst::LoadF { .. }
            | Inst::StoreF { .. }
            | Inst::LoadV { .. }
            | Inst::StoreV { .. }
            | Inst::LeaFrame { .. }
            | Inst::LoadFrame { .. }
            | Inst::StoreFrame { .. }
            | Inst::LoadFrameV { .. }
            | Inst::StoreFrameV { .. }
            | Inst::MovF { .. }
            | Inst::Prefetch { .. }
            | Inst::Not { .. }
    )
}

/// Whether the instructions `after` one that writes the flags, to the end of
/// the block, read them for an equality at most before they are written
/// again.
fn equality_read(after: &[Inst]) -> bool {
    for inst in after {
        let inst = match inst {
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => &**inst,
            inst => inst,
        };
        match inst {
            Inst::Jcc { cc: Cc::E | Cc::Ne, .. }
            | Inst::Setcc { cc: Cc::E | Cc::Ne, .. }
            | Inst::Cmov { cc: Cc::E | Cc::Ne, .. }
            | Inst::CmovF { cc: Cc::E | Cc::Ne, .. }
            | Inst::Jmp { .. } => {}
            Inst::Cmp { .. } | Inst::CmpImm { .. } | Inst::Test { .. } | Inst::TestImm { .. } | Inst::Alu { .. } => {
                return true;
            }
            _ if keeps_flags(inst) => {}
            _ => return false,
        }
    }
    true
}

/// Whether the first instructions of a block read the flags of the block
/// before, and more than an equality.
fn more_than_equality(insts: &[Inst]) -> bool {
    for inst in insts {
        match inst {
            Inst::Jcc { cc, .. } | Inst::Setcc { cc, .. } | Inst::Cmov { cc, .. } | Inst::CmovF { cc, .. } => {
                if !matches!(cc, Cc::E | Cc::Ne) {
                    return true;
                }
            }
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } if keeps_flags(inst) => {}
            Inst::MovImm { .. } | Inst::Jmp { .. } => {}
            _ if keeps_flags(inst) => {}
            // It writes them, or the block has none that reads them first.
            _ => return false,
        }
    }
    false
}

impl Flagged for Inst {
    fn flags(&self) -> Flags {
        match self {
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => match inst.flags() {
                // The memory may be another.
                Flags::Compared => Flags::Lost,
                does => does,
            },
            Inst::Cmp { .. } | Inst::CmpImm { .. } | Inst::Test { .. } | Inst::TestImm { .. } | Inst::Ucomi { .. } => {
                Flags::Compared
            }
            Inst::MovImm { imm: 0, .. } => Flags::Avoidable,
            Inst::Jcc { .. } | Inst::Jmp { .. } | Inst::Setcc { .. } | Inst::Cmov { .. } | Inst::CmovF { .. } => {
                Flags::Kept
            }
            _ if keeps_flags(self) => Flags::Kept,
            _ => Flags::Lost,
        }
    }

    fn goes_to(&self) -> Option<usize> {
        match *self {
            Inst::Jcc { target, .. } | Inst::Jmp { target } => Some(target),
            _ => None,
        }
    }

    fn nothing() -> Inst {
        Inst::Mov { s: Size::Q, dst: Reg::phys(RAX), src: Reg::phys(RAX) }
    }

    fn keeping(&self) -> Option<Inst> {
        match *self {
            Inst::MovImm { dst, imm } => Some(Inst::MovImmKeepFlags { dst, imm }),
            _ => None,
        }
    }
}

/// After allocation: a zero the allocator computes where it is read, or
/// writes in place of a copy ([`MachInst::remat`]), is `xor r32, r32`
/// rather than `mov r32, 0` where the flags are read by nothing after it:
/// the next instruction that touches them, in its block or in those that
/// follow, writes them, or the function returns (2 or 3 bytes instead of 5
/// or 6, as clang writes it).
pub fn zeros_by_xor(blocks: &mut [VBlock<Inst>]) {
    let mut zeros = vec![];
    for (bi, b) in blocks.iter().enumerate() {
        for (i, inst) in b.insts.iter().enumerate() {
            if matches!(inst, Inst::MovImmKeepFlags { imm: 0, .. }) && flags_dead(blocks, bi, i + 1, 2) {
                zeros.push((bi, i));
            }
        }
    }
    for (bi, i) in zeros {
        if let Inst::MovImmKeepFlags { dst, imm: 0 } = blocks[bi].insts[i] {
            blocks[bi].insts[i] = Inst::MovImm { dst, imm: 0 };
        }
    }
}

/// Whether the flags are dead before instruction `from` of block `b`: the
/// first instruction after it that touches them writes them without
/// reading them, or the function returns, through the blocks that follow
/// (`depth` of them at most). Those known not to read them are passed
/// over, whether they write them or not (a shift by `cl`, a rotation, which
/// writes the carry and the overflow only); any other may
/// read them.
fn flags_dead(blocks: &[VBlock<Inst>], b: usize, from: usize, depth: u32) -> bool {
    for inst in &blocks[b].insts[from.min(blocks[b].insts.len())..] {
        let inst = match inst {
            Inst::Rip { inst, .. } | Inst::AtFrame { inst, .. } | Inst::AtConst { inst, .. } => &**inst,
            inst => inst,
        };
        match inst {
            Inst::Alu { .. }
            | Inst::AluImm { .. }
            | Inst::AluMem { .. }
            | Inst::AluToMem { .. }
            | Inst::AluImmToMem { .. }
            | Inst::TestImmMem { .. }
            | Inst::Cmp { .. }
            | Inst::CmpImm { .. }
            | Inst::Test { .. }
            | Inst::TestImm { .. }
            | Inst::Imul { .. }
            | Inst::ImulImm { .. }
            | Inst::ImulMem { .. }
            | Inst::ImulImmMem { .. }
            | Inst::Neg { .. }
            | Inst::Andn { .. }
            | Inst::LowestBit { .. }
            | Inst::MulWide { .. }
            | Inst::Div { .. }
            // Not a rotation, which leaves all but two of them.
            | Inst::ShiftImm { op: Shift::Shl | Shift::Shr | Shift::Sar, imm: 1.., .. }
            | Inst::Ucomi { .. }
            | Inst::UcomiMem { .. }
            | Inst::MovImm { imm: 0, .. }
            | Inst::LeaRounded { .. }
            | Inst::CallSym { .. }
            | Inst::CallReg { .. }
            | Inst::Asm(_)
            | Inst::Ret { .. } => return true,
            Inst::Jmp { .. } | Inst::TableJmp { .. } => break,
            Inst::TableAddr { .. }
            | Inst::TableLoad { .. }
            | Inst::Mov { .. }
            | Inst::MovImm { .. }
            | Inst::MovImmKeepFlags { .. }
            | Inst::Lea { .. }
            | Inst::Ext { .. }
            | Inst::ExtD { .. }
            | Inst::LoadS { .. }
            | Inst::Load { .. }
            | Inst::Store { .. }
            | Inst::StoreImm { .. }
            | Inst::LoadF { .. }
            | Inst::StoreF { .. }
            | Inst::LeaFrame { .. }
            | Inst::LoadFrame { .. }
            | Inst::StoreFrame { .. }
            | Inst::StoreArg { .. }
            | Inst::LeaSym { .. }
            | Inst::LoadGot { .. }
            | Inst::MovF { .. }
            | Inst::MovIF { .. }
            | Inst::MovFI { .. }
            | Inst::LoadV { .. }
            | Inst::Prefetch { .. }
            | Inst::StoreV { .. }
            | Inst::LoadFrameV { .. }
            | Inst::StoreFrameV { .. }
            | Inst::MovY { .. }
            | Inst::LoadY { .. }
            | Inst::StoreY { .. }
            | Inst::LoadFrameY { .. }
            | Inst::StoreFrameY { .. }
            | Inst::FAlu { .. }
            | Inst::FAluMem { .. }
            | Inst::VFAlu { .. }
            | Inst::VFAluMem { .. }
            | Inst::Fma { .. }
            | Inst::FmaMem { .. }
            | Inst::FNeg { .. }
            | Inst::FAbs { .. }
            | Inst::FPool { .. }
            | Inst::CvtIF { .. }
            | Inst::CvtFI { .. }
            | Inst::CvtFF { .. }
            | Inst::Sse { .. }
            | Inst::SseShift { .. }
            | Inst::Vex { .. }
            | Inst::VexMem { .. }
            | Inst::VexShift { .. }
            | Inst::VZero { .. }
            | Inst::VOnes { .. }
            | Inst::Shift { .. }
            | Inst::ShiftX { .. }
            | Inst::RorX { .. }
            | Inst::ShiftImm { .. }
            | Inst::Not { .. }
            | Inst::SignRax { .. }
            | Inst::MovHigh { .. }
            | Inst::MovToHigh { .. }
            | Inst::StoreArgV { .. } => {}
            _ => return false,
        }
    }
    let succs = &blocks[b].succs;
    depth > 0 && !succs.is_empty() && succs.iter().all(|&s| flags_dead(blocks, s, 0, depth - 1))
}

/// The frame, known once registers are allocated.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
    /// aligned beyond the 16 bytes of rbp has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    /// Where each spill slot is, when that is not one below the other from
    /// [`Frame::spill_base`] ([`near`]).
    pub spill_offsets: Vec<i32>,
    /// The registers saved in the frame: the general ones, then the XMM ones
    /// (which only the Windows convention wants saved).
    pub saved: Vec<u8>,
    pub size: u32,
    /// The bytes of the outgoing arguments at rsp, a multiple of 16 in a
    /// function that moves rsp ([`Inst::StackAlloc`]).
    pub outgoing: u32,
    /// rbp is the frame pointer: `push rbp; mov rbp, rsp` first, and the
    /// frame reached from it. Without, the offsets of the frame are counted
    /// from where rbp would be, the frame address less 16 (a multiple of
    /// 16, as rbp is), and the frame is reached from rsp, which does not
    /// move after the prologue: the general registers the function saves
    /// are pushed (the first one where rbp would be), then rsp goes down by
    /// [`Frame::adjust`], as clang does without a frame pointer.
    pub pointer: bool,
    /// Without a frame pointer: where rbp would be, from rsp.
    pub bias: i32,
    /// Without a frame pointer: the bytes rsp goes down by after the pushes.
    pub adjust: u32,
    /// Windows, without a frame pointer, in a function that moves rsp
    /// ([`Inst::StackAlloc`]): rbp is this many bytes above where rsp is
    /// after the prologue, and the frame is reached from it.
    pub fixed: Option<u32>,
}

impl Frame {
    /// Where the n-th saved register is, from rbp (or where rbp would be):
    /// the general registers right below it, 8 bytes each (pushed, the
    /// first in the place of rbp, without a frame pointer); the XMM
    /// registers below them, whole, 16 bytes each at addresses that are
    /// multiples of 16.
    pub fn saved_offset(&self, n: usize) -> i32 {
        Frame::saved_offset_of(self.pointer, &self.saved, n)
    }

    /// [`Frame::saved_offset`] of the n-th of `saved`.
    pub fn saved_offset_of(pointer: bool, saved: &[u8], n: usize) -> i32 {
        let general = saved.iter().filter(|&&r| r < XMM0).count();
        // The bytes of the general registers below rbp.
        let below = if pointer { 8 * general } else { (8 * general).saturating_sub(8) };
        if n < general {
            -8 * (n as i32 + 1) + if pointer { 0 } else { 8 }
        } else {
            -(below.next_multiple_of(16) as i32) - 16 * ((n - general) as i32 + 1)
        }
    }

    /// The bytes the saved registers of `saved` take below rbp, or where it
    /// would be.
    pub fn saved_size_of(pointer: bool, saved: &[u8]) -> u32 {
        match saved.len() {
            0 => 0,
            n => (-Frame::saved_offset_of(pointer, saved, n - 1)) as u32,
        }
    }

    /// The general registers saved: pushed without a frame pointer.
    pub fn pushed(&self) -> impl DoubleEndedIterator<Item = u8> + '_ {
        self.saved.iter().copied().filter(move |&r| !self.pointer && r < XMM0)
    }

    /// The base and the displacement of the place `off` bytes from rbp, or
    /// from where it would be.
    pub fn at(&self, off: i32) -> (Reg, i32) {
        match self.fixed {
            _ if self.pointer => (Reg::phys(RBP), off),
            Some(above) => (Reg::phys(RBP), off + self.bias - above as i32),
            None => (Reg::phys(RSP), off + self.bias),
        }
    }

    /// The bytes the saved registers take below rbp, or where it would be.
    pub fn saved_size(&self) -> u32 {
        Frame::saved_size_of(self.pointer, &self.saved)
    }

    pub fn offset(&self, at: FrameRef) -> i32 {
        match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) if i >= OF_CALLER => self.offset(FrameRef::InArg(i - OF_CALLER)),
            FrameRef::Spill(i) => match self.spill_offsets.get(i as usize) {
                Some(&off) => off,
                None => self.spill_base - 8 * (i as i32 + 1),
            },
            FrameRef::InArg(i) => 16 + 8 * i as i32,
        }
    }
}

/// What of the frame the code names the most, for its size: the slots (their
/// `places`) and the `spills` that fit in `room` bytes, to be where an
/// offset of one byte reaches, by their numbers. The others need one of
/// four, three bytes more for each instruction that names them.
pub fn near(blocks: &[VBlock<Inst>], places: &[Place], spills: u32, room: u32) -> (Vec<usize>, Vec<u32>) {
    let (mut of_slots, mut of_spills) = (vec![0u32; places.len()], vec![0u32; spills as usize]);
    // The parts of a vector are one below the other.
    let mut vectors = false;
    for inst in blocks.iter().flat_map(|b| &b.insts) {
        let at = match inst {
            Inst::LeaFrame { at, .. } | Inst::LoadFrame { at, .. } | Inst::StoreFrame { at, .. } => *at,
            Inst::AtFrame { at, .. } => *at,
            Inst::LoadFrameV { at, .. } | Inst::StoreFrameV { at, .. } => {
                vectors |= matches!(at, FrameRef::Spill(_));
                *at
            }
            Inst::LoadFrameY { .. } | Inst::StoreFrameY { .. } => {
                vectors = true;
                continue;
            }
            _ => continue,
        };
        let uses = match at {
            FrameRef::Slot(i) => of_slots.get_mut(i as usize),
            FrameRef::Spill(i) => of_spills.get_mut(i as usize),
            FrameRef::InArg(_) => None,
        };
        if let Some(uses) = uses {
            *uses += 1;
        }
    }
    let slots = places.iter().zip(&of_slots).enumerate().map(|(i, (p, &uses))| (uses, p.bytes.max(1), true, i));
    let spills = of_spills.iter().enumerate().map(|(i, &uses)| (uses, 8, false, i));
    let mut all: Vec<(u32, u32, bool, usize)> = slots.chain(spills.filter(|_| !vectors)).filter(|x| x.0 > 0).collect();
    // The most uses for each byte first.
    all.sort_by(|a, b| {
        let (x, y) = (u64::from(a.0) * u64::from(b.1), u64::from(b.0) * u64::from(a.1));
        y.cmp(&x).then((a.2, a.3).cmp(&(b.2, b.3)))
    });
    let mut left = room;
    let (mut slots, mut spills) = (vec![], vec![]);
    for (_, bytes, slot, i) in all {
        // What aligning it may lose, too.
        let bytes = if slot { bytes.next_multiple_of(places[i].align.max(8)) } else { bytes };
        if bytes > left {
            continue;
        }
        left -= bytes;
        if slot { slots.push(i) } else { spills.push(i as u32) }
    }
    // The most aligned first, for no hole between them.
    slots.sort_by_key(|&i| (std::cmp::Reverse(places[i].align), i));
    spills.sort_unstable();
    (slots, spills)
}

/// The number, among the spill slots, of the first argument the caller gave
/// on the stack ([`own_slot`]).
const OF_CALLER: u32 = 1 << 30;

/// The slot of an argument given on the stack, where it may stay
/// ([`regalloc::RegInfo::own_slot`]).
pub fn own_slot(inst: &Inst) -> Option<u32> {
    match *inst {
        Inst::LoadFrame { at: FrameRef::InArg(k), .. } => Some(OF_CALLER + k),
        _ => None,
    }
}

/// Machine code being written, with the jumps to fix once blocks are placed.
///
/// A jump to a block has a displacement of one byte (`EB`, `70+cc`) when
/// it reaches, of four (`E9`, `0F 80+cc`) when not, as an assembler
/// chooses them: the function is written with the short form everywhere,
/// then again with the long one for the jumps that did not reach, until
/// every short jump reaches ([`Asm::finish`]). A jump that grows only moves
/// the code after it: the others may then need to grow too, never to
/// shrink back, so that it ends after as many writings at most as there
/// are jumps (two or three in practice). The NOPs that align the heads of
/// loops and keep the jumps off the boundaries of 32 bytes are chosen
/// again at each writing, for the code as it is.
pub struct Asm {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub block_at: Vec<usize>,
    /// The jumps to blocks, to patch once the blocks are placed.
    pub fixups: Vec<Fixup>,
    /// The jumps to blocks that need four bytes of displacement, by their
    /// number in the order of the code; those after the end are short.
    pub long: Vec<bool>,
    /// How many jumps to blocks are written.
    jumps: usize,
    /// The statements that jump to blocks.
    pub gotos: ryvex_asm::gotos::Gotos,
    /// The code is for Windows: a function ends with `add rsp`, `pop rbp`,
    /// `ret`, the instructions Windows knows as the end of a function when
    /// it walks the stack, and not with `leave`.
    pub windows: bool,
    /// Each page of the stack is touched before the next
    /// ([`ryvex_codegen::stack_probes`]).
    pub probes: bool,
    /// The jumps by a register are checked
    /// ([`ryvex_codegen::branch_protection::Protection::branch`]).
    pub branches: bool,
    /// The function has a handler of exceptions on Windows: no call is
    /// right before an epilogue (see [`Inst::Ret`]).
    pub handler: bool,
    /// The function is for a processor with AVX, or computes in ymm
    /// registers: every instruction of SSE is in the encoding of VEX
    /// ([`Asm::emit_vex`]), as clang writes them with `-mavx`. Those clear
    /// the high halves of the ymm registers they write; those of SSE keep
    /// them, and wait for them where they are not zero (see [`Ymm`]).
    pub vex: bool,
    /// The constants of 16 bytes the code reads (the masks of
    /// [`Inst::FNeg`] and [`Inst::FAbs`]), each once, written after the code at a multiple of
    /// 16 bytes from the start of the function, which is aligned to 16, as
    /// `xorps` wants its memory operand: an instruction reads one at rip
    /// plus a displacement that [`Asm::finish`] patches, without a
    /// relocation.
    pub pool: Vec<[u8; 16]>,
    /// The displacements to patch: where each is, and the constant it reads.
    pool_refs: Vec<(usize, usize)>,
    /// The floats the code reads ([`Inst::AtConst`]), each once, 8 bytes
    /// each, written after those, and the displacements to patch.
    pub floats: Vec<u64>,
    float_refs: Vec<(usize, usize)>,
    /// The float of the memory operand of the instruction being written,
    /// from [`Inst::AtConst`].
    float: Option<u64>,
    /// The tables of jumps, by number, written after the constants: the
    /// blocks of each, and the displacements to patch with its place.
    tables: BTreeMap<usize, std::sync::Arc<[usize]>>,
    table_refs: Vec<(usize, usize)>,
    /// The symbol of the memory operand of the instruction being written,
    /// in an [`Inst::Rip`]: [`Asm::modrm_mem`] writes `[rip + sym]`.
    rip: Option<String>,
    /// What the unwinder of Linux needs: the calls (those that may unwind
    /// with the index of their landing block in place of a landing pad) and
    /// the rules of the epilogues.
    pub unwind: Unwind,
}

/// The DWARF number of a register.
pub fn dwarf(r: u8) -> u8 {
    match r {
        RAX..=RDI => [0, 2, 1, 3, 7, 6, 4, 5][r as usize],
        R8..=R15 => r,
        _ => r + 1,
    }
}

fn low(r: Reg) -> u8 {
    r.num() & 7
}

fn hi(r: Reg) -> bool {
    r.num() & 8 != 0
}

/// A jump to a block, whose displacement is patched once the blocks are
/// placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// Where its displacement is.
    pub at: usize,
    /// The block it goes to.
    pub block: usize,
    /// Its displacement has four bytes, not one.
    pub long: bool,
    /// Its number among the jumps to blocks, in the order of the code.
    pub jump: usize,
}

fn xmm(r: Reg) -> Reg {
    debug_assert!(r.num() >= XMM0, "{r:?} is not an XMM register");
    Reg::phys(r.num() - XMM0)
}

/// The number of a register in the encoding, XMM or general.
fn enc(r: Reg) -> Reg {
    if r.num() >= XMM0 { xmm(r) } else { r }
}

/// A vector spilled to the slot `k` takes `k` and `k + 1`, whose address is
/// the lower.
fn vector_at(at: FrameRef) -> FrameRef {
    match at {
        FrameRef::Spill(k) => FrameRef::Spill(k + 1),
        at => at,
    }
}

/// A vector of 32 bytes spilled to the slot `k` takes `k` to `k + 3`, whose
/// address is the lowest.
fn wide_at(at: FrameRef) -> FrameRef {
    match at {
        FrameRef::Spill(k) => FrameRef::Spill(k + 3),
        at => at,
    }
}

impl Asm {
    pub fn new(blocks: usize) -> Asm {
        Asm {
            code: vec![],
            relocs: vec![],
            block_at: vec![0; blocks],
            fixups: vec![],
            long: vec![],
            jumps: 0,
            gotos: Default::default(),
            windows: false,
            probes: false,
            branches: ryvex_codegen::branch_protection::current().branch,
            handler: false,
            vex: false,
            pool: vec![],
            pool_refs: vec![],
            floats: vec![],
            float_refs: vec![],
            float: None,
            tables: BTreeMap::new(),
            table_refs: vec![],
            rip: None,
            unwind: Unwind::default(),
        }
    }

    /// Instructions of [`speculation`].
    fn with_relocs(&mut self, (code, relocs): speculation::Code) {
        let at = self.code.len() as u32;
        self.code.extend(code);
        self.relocs.extend(relocs.into_iter().map(|r| CodeReloc { offset: at + r.offset, ..r }));
    }

    /// `endbr64`, where a jump or a call by a register may come, when the
    /// processor is to check them ([`ryvex_codegen::branch_protection`]).
    pub fn landing(&mut self) {
        if self.branches {
            self.code.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa]);
        }
    }

    /// The call of `__fentry__`, which keeps every register
    /// ([`ryvex_ir::Entry::fentry`]).
    pub fn fentry(&mut self) {
        self.b(0xe8);
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind: RelocKind::Call32, symbol: "__fentry__".into(), addend: -4 });
        self.d(0);
    }

    /// The memory operand `[rip + c]` of an instruction whose field reg is
    /// `reg`, `c` a constant of the pool ([`Asm::pool`]); the displacement
    /// ends the instruction.
    fn pooled(&mut self, reg: Reg, c: [u8; 16]) {
        let k = self.pool.iter().position(|&p| p == c).unwrap_or_else(|| {
            self.pool.push(c);
            self.pool.len() - 1
        });
        self.b((low(reg) << 3) | 5);
        self.pool_refs.push((self.code.len(), k));
        self.d(0);
    }

    /// The sign bit of every lane of floats or doubles.
    fn sign_mask(double: bool) -> [u8; 16] {
        let lane: u128 = if double { 1 << 63 } else { 1 << 31 };
        let lanes = if double { lane | lane << 64 } else { lane * 0x0000_0001_0000_0001_0000_0001_0000_0001 };
        lanes.to_le_bytes()
    }

    /// Every bit but the sign bits of [`Asm::sign_mask`].
    fn abs_mask(double: bool) -> [u8; 16] {
        Asm::sign_mask(double).map(|b| !b)
    }

    fn b(&mut self, x: u8) {
        self.code.push(x)
    }

    fn d(&mut self, x: i32) {
        self.code.extend_from_slice(&x.to_le_bytes())
    }

    /// A REX prefix if one is needed. `byte_regs`: registers used as bytes,
    /// for which `spl`, `bpl`, `sil`, `dil` need an empty REX.
    fn rex(&mut self, w: bool, r: Reg, b: Reg, byte_regs: bool) {
        let mut rex = 0x40 | ((w as u8) << 3) | ((hi(r) as u8) << 2) | hi(b) as u8;
        if byte_regs && ((4..8).contains(&r.num()) || (4..8).contains(&b.num())) {
            rex |= 0x40;
        }
        if rex != 0x40 || (byte_regs && ((4..8).contains(&r.num()) || (4..8).contains(&b.num()))) {
            self.b(rex);
        }
    }

    fn modrm_rr(&mut self, reg: Reg, rm: Reg) {
        self.b(0xc0 | (low(reg) << 3) | low(rm))
    }

    fn modrm_mem(&mut self, reg: u8, base: Reg, off: i32) {
        if let Some(symbol) = self.rip.take() {
            debug_assert_eq!(base, Reg::phys(RIP));
            // [rip + disp32]: the addend, counted from the end of the
            // instruction, is made whole once it is written.
            self.b(((reg & 7) << 3) | 5);
            let offset = self.code.len() as u32;
            self.relocs.push(CodeReloc { offset, kind: RelocKind::PcRel32, symbol, addend: off as i64 });
            return self.d(0);
        }
        if let Some(bits) = self.float.take() {
            debug_assert_eq!((base, off), (Reg::phys(RIP), 0));
            let k = self.floats.iter().position(|&c| c == bits).unwrap_or_else(|| {
                self.floats.push(bits);
                self.floats.len() - 1
            });
            self.b(((reg & 7) << 3) | 5);
            self.float_refs.push((self.code.len(), k));
            return self.d(0);
        }
        let rm = low(base);
        // rbp and r13 need a displacement, even of 0.
        let md = match off {
            0 if rm != 5 => 0,
            -128..=127 => 0x40,
            _ => 0x80,
        };
        self.b(md | ((reg & 7) << 3) | rm);
        if rm == 4 {
            self.b(0x24); // SIB: base only (rsp, r12)
        }
        match md {
            0 => {}
            0x40 => self.b(off as i8 as u8),
            _ => self.d(off),
        }
    }

    /// `op reg, r/m` with registers: prefix, REX, opcode bytes, ModRM.
    fn rr(&mut self, prefix: Option<u8>, w: bool, op: &[u8], reg: Reg, rm: Reg, byte_regs: bool) {
        if let Some(p) = prefix {
            self.b(p);
        }
        self.rex(w, reg, rm, byte_regs);
        self.code.extend_from_slice(op);
        self.modrm_rr(reg, rm);
    }

    fn rm(&mut self, prefix: Option<u8>, w: bool, op: &[u8], reg: Reg, base: Reg, off: i32, byte_regs: bool) {
        if let Some(p) = prefix {
            self.b(p);
        }
        // The base is no register of one byte.
        self.rex(w, reg, base, false);
        if byte_regs && !w && !hi(reg) && !hi(base) && (4..8).contains(&reg.num()) {
            self.b(0x40);
        }
        self.code.extend_from_slice(op);
        self.modrm_mem(reg.num(), base, off);
    }

    /// `op reg, [base + index * scale + off]`: [`Asm::rm`] when there is no
    /// index. rsp is never an index: as a base it is, when the scale is 1.
    #[allow(clippy::too_many_arguments)]
    fn rmx(
        &mut self,
        prefix: Option<u8>,
        w: bool,
        op: &[u8],
        reg: Reg,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
        byte_regs: bool,
    ) {
        let Some((mut index, scale)) = index else {
            return self.rm(prefix, w, op, reg, base, off, byte_regs);
        };
        let mut base = base;
        if index.num() == RSP {
            debug_assert!(scale == 1, "rsp is never a scaled index");
            std::mem::swap(&mut base, &mut index);
        }
        debug_assert!(matches!(scale, 1 | 2 | 4 | 8));
        if let Some(p) = prefix {
            self.b(p);
        }
        let rex = 0x40 | ((w as u8) << 3) | ((hi(reg) as u8) << 2) | ((hi(index) as u8) << 1) | hi(base) as u8;
        // spl, bpl, sil and dil need a REX prefix, even an empty one.
        if rex != 0x40 || byte_regs && (4..8).contains(&reg.num()) {
            self.b(rex);
        }
        self.code.extend_from_slice(op);
        // rbp and r13 as a base need a displacement, even of 0.
        let (md, small) = match off {
            0 if low(base) != 5 => (0x00, None),
            -128..=127 => (0x40, Some(true)),
            _ => (0x80, Some(false)),
        };
        self.b(md | (low(reg) << 3) | 4);
        self.b((scale.trailing_zeros() as u8) << 6 | (low(index) << 3) | low(base));
        match small {
            Some(true) => self.b(off as i8 as u8),
            Some(false) => self.d(off),
            None => {}
        }
    }

    /// `lea dst, [base + index * scale + disp]`, of 64 bits or of 32.
    fn lea(&mut self, s: Size, dst: Reg, base: Reg, index: Option<(Reg, u8)>, disp: i32) {
        let Some((index, scale)) = index else {
            return self.rm(None, s == Size::Q, &[0x8d], dst, base, disp, false);
        };
        debug_assert!(index.num() != RSP, "rsp is never an index");
        debug_assert!(matches!(scale, 1 | 2 | 4 | 8));
        let rex =
            0x40 | (((s == Size::Q) as u8) << 3) | ((hi(dst) as u8) << 2) | ((hi(index) as u8) << 1) | hi(base) as u8;
        if rex != 0x40 {
            self.b(rex);
        }
        self.b(0x8d);
        // rbp and r13 as a base need a displacement, even of 0.
        let (md, small) = match disp {
            0 if low(base) != 5 => (0x00, None),
            -128..=127 => (0x40, Some(true)),
            _ => (0x80, Some(false)),
        };
        self.b(md | (low(dst) << 3) | 4);
        self.b((scale.trailing_zeros() as u8) << 6 | (low(index) << 3) | low(base));
        match small {
            Some(true) => self.b(disp as i8 as u8),
            Some(false) => self.d(disp),
            None => {}
        }
    }

    fn size_prefix(s: Size) -> (Option<u8>, bool) {
        match s {
            Size::W => (Some(0x66), false),
            Size::Q => (None, true),
            _ => (None, false),
        }
    }

    pub fn mov_rr(&mut self, s: Size, dst: Reg, src: Reg) {
        if dst == src && s == Size::Q {
            return;
        }
        self.rr(None, s == Size::Q, &[0x89], src, dst, false)
    }

    pub fn mov_imm(&mut self, dst: Reg, imm: u64) {
        if imm == 0 {
            // xor r32, r32
            self.rr(None, false, &[0x31], dst, dst, false);
        } else if imm <= u32::MAX as u64 {
            self.rex(false, Reg::phys(0), dst, false);
            self.b(0xb8 + low(dst));
            self.d(imm as u32 as i32);
        } else if imm as i64 >= i32::MIN as i64 && (imm as i64) < 0 {
            self.rex(true, Reg::phys(0), dst, false);
            self.b(0xc7);
            self.modrm_rr(Reg::phys(0), dst);
            self.d(imm as i64 as i32);
        } else {
            self.rex(true, Reg::phys(0), dst, false);
            self.b(0xb8 + low(dst));
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    fn alu_imm(&mut self, op: u8, s: Size, dst: Reg, imm: i32) {
        let (p, w) = Asm::size_prefix(s);
        if s == Size::B {
            self.rr(None, false, &[0x80], Reg::phys(op), dst, true);
            self.b(imm as u8);
        } else if (-128..128).contains(&imm) {
            self.rr(p, w, &[0x83], Reg::phys(op), dst, false);
            self.b(imm as i8 as u8);
        } else {
            self.rr(p, w, &[0x81], Reg::phys(op), dst, false);
            if s == Size::W {
                self.code.extend_from_slice(&(imm as i16).to_le_bytes());
            } else {
                self.d(imm);
            }
        }
    }

    /// Whether the next jump to a block is written with four bytes of
    /// displacement.
    fn next_is_long(&self) -> bool {
        self.long.get(self.jumps).copied().unwrap_or(false)
    }

    /// A jump to block `target`: `short` with one byte of displacement,
    /// `long` with four, as [`Asm::long`] says.
    fn jump_to(&mut self, short: u8, long: &[u8], target: usize) {
        let (jump, long_form) = (self.jumps, self.next_is_long());
        self.jumps += 1;
        if long_form {
            self.code.extend_from_slice(long);
        } else {
            self.b(short);
        }
        self.fixups.push(Fixup { at: self.code.len(), block: target, long: long_form, jump });
        if long_form { self.d(0) } else { self.b(0) }
    }

    /// The length of a jump to a block, the next one written.
    fn jump_len(&self, inst: &Inst, next_block: Option<usize>) -> usize {
        match inst {
            Inst::Jmp { target } if next_block == Some(*target) => 0,
            Inst::Jmp { .. } if self.next_is_long() => 5,
            Inst::Jcc { .. } if self.next_is_long() => 6,
            _ => 2,
        }
    }

    /// A forward jump inside a pseudo-instruction, of one byte of
    /// displacement: gives where to patch it.
    fn jcc8(&mut self, cc: Cc) -> usize {
        self.code.extend_from_slice(&[0x70 + cc as u8, 0]);
        self.code.len()
    }

    fn jmp8(&mut self) -> usize {
        self.code.extend_from_slice(&[0xeb, 0]);
        self.code.len()
    }

    /// The target of a forward jump is here.
    fn here8(&mut self, after: usize) {
        let rel = i8::try_from(self.code.len() - after).expect("a short jump in a pseudo-instruction");
        self.code[after - 1] = rel as u8;
    }

    fn sse(&mut self, prefix: u8, op: u8, w: bool, reg: Reg, rm: Reg) {
        self.b(prefix);
        self.rex(w, reg, rm, false);
        self.b(0x0f);
        self.b(op);
        self.modrm_rr(reg, rm);
    }

    /// The prefix of VEX of `op`, for 16 bytes or with `wide` for 32 (L),
    /// its registers numbered as in the encoding: `reg` and `rm` those of
    /// ModRM, `v` the first source (`vvvv`), if the instruction has one. The
    /// prefix of two bytes (`C5`) where it says enough: the map `0F`, no W,
    /// `rm` below 8.
    fn vex(&mut self, op: Sse, wide: bool, reg: Reg, v: Option<Reg>, rm: Reg) {
        self.vex_x(op, wide, reg, v, rm, false)
    }

    /// [`Asm::vex`], `x` the high bit of an index register.
    fn vex_x(&mut self, op: Sse, wide: bool, reg: Reg, v: Option<Reg>, rm: Reg, x: bool) {
        let r = (!hi(reg) as u8) << 7;
        let vvvv = (!v.map_or(0, |v| v.num()) & 15) << 3;
        let l = (wide as u8) << 2;
        if op.map == 1 && !op.w && !hi(rm) && !x {
            self.b(0xc5);
            self.b(r | vvvv | l | op.pp());
        } else {
            self.b(0xc4);
            self.b(r | (!x as u8) << 6 | (!hi(rm) as u8) << 5 | op.map);
            self.b((op.w as u8) << 7 | vvvv | l | op.pp());
        }
    }

    /// `vmovaps dst, src` of 16 bytes or (`wide`) 32: in the form that
    /// stores (`29`) when the source alone is above xmm7, whose prefix of
    /// VEX then has two bytes, as llvm-mc writes it.
    fn vmovaps(&mut self, wide: bool, dst: Reg, src: Reg) {
        let (op, reg, rm) = if hi(src) && !hi(dst) { (0x29, src, dst) } else { (0x28, dst, src) };
        let op = Sse::of(0, op);
        self.vex(op, wide, reg, None, rm);
        self.b(op.op);
        self.modrm_rr(reg, rm)
    }

    /// `op reg, [base + index * scale + off]` in the encoding of VEX,
    /// without a first source: the moves of 32 bytes.
    fn vex_mem(&mut self, op: Sse, wide: bool, reg: Reg, base: Reg, index: Option<(Reg, u8)>, off: i32) {
        self.vex_mem_v(op, wide, reg, None, base, index, off)
    }

    /// [`Asm::vex_mem`], `v` the first source of the instruction, if it has
    /// one: `vaddsd reg, v, [mem]`.
    #[allow(clippy::too_many_arguments)]
    fn vex_mem_v(
        &mut self,
        op: Sse,
        wide: bool,
        reg: Reg,
        v: Option<Reg>,
        base: Reg,
        index: Option<(Reg, u8)>,
        off: i32,
    ) {
        let (mut base, mut index) = (base, index);
        if let Some((i, scale)) = index
            && i.num() == RSP
        {
            debug_assert!(scale == 1, "rsp is never a scaled index");
            index = Some((base, 1));
            base = i;
        }
        self.vex_x(op, wide, reg, v, base, index.is_some_and(|(i, _)| hi(i)));
        self.b(op.op);
        let Some((index, scale)) = index else {
            return self.modrm_mem(reg.num(), base, off);
        };
        let (md, small) = match off {
            0 if low(base) != 5 => (0x00, None),
            -128..=127 => (0x40, Some(true)),
            _ => (0x80, Some(false)),
        };
        self.b(md | (low(reg) << 3) | 4);
        self.b((scale.trailing_zeros() as u8) << 6 | (low(index) << 3) | low(base));
        match small {
            Some(true) => self.b(off as i8 as u8),
            Some(false) => self.d(off),
            None => {}
        }
    }

    /// `op reg, v, rm` of 16 bytes (or of a scalar) in the encoding of VEX,
    /// `v` the first source, if the instruction has one.
    fn vex_op(&mut self, op: Sse, reg: Reg, v: Option<Reg>, rm: Reg) {
        self.vex(op, false, reg, v, rm);
        self.b(op.op);
        self.modrm_rr(reg, rm)
    }

    /// An instruction of SSE in the encoding of VEX (see [`Asm::vex`]), as
    /// clang writes it for AVX: what each does to the low lanes is the same,
    /// and the bits above 128 are cleared, not kept. Those of two operands
    /// take the destination as their first source, but where the form of
    /// SSE only writes it (a conversion, a square root, `movhlps`): there
    /// the source is the first source too, which spares the wait for the
    /// last value of the destination. Gives false for the others.
    fn emit_vex(&mut self, inst: &Inst, frame: &Frame) -> bool {
        let rsp = Reg::phys(RSP);
        // `vmovss`, `vmovsd` from memory, or to it.
        let fmov = |double: bool, store: bool| Sse::of(Asm::fp(double), if store { 0x11 } else { 0x10 });
        // `vmovdqu`.
        let (load_v, store_v) = (Sse::of(0xf3, 0x6f), Sse::of(0xf3, 0x7f));
        match inst {
            Inst::LoadF { double, dst, base, index, off } => {
                self.vex_mem(fmov(*double, false), false, xmm(*dst), *base, *index, *off)
            }
            Inst::StoreF { double, src, base, index, off } => {
                self.vex_mem(fmov(*double, true), false, xmm(*src), *base, *index, *off)
            }
            Inst::LoadFrame { float: true, dst, at } => {
                let (base, off) = frame.at(frame.offset(*at));
                self.vex_mem(fmov(true, false), false, xmm(*dst), base, None, off)
            }
            Inst::StoreFrame { float: true, src, at } => {
                let (base, off) = frame.at(frame.offset(*at));
                self.vex_mem(fmov(true, true), false, xmm(*src), base, None, off)
            }
            Inst::StoreArg { float: true, src, off } => {
                self.vex_mem(fmov(true, true), false, xmm(*src), rsp, None, *off)
            }
            Inst::MovF { dst, src } => {
                if dst != src {
                    self.vmovaps(false, xmm(*dst), xmm(*src))
                }
            }
            Inst::CmovF { cc, dst, src } => {
                let j = self.jcc8(cc.invert());
                self.vmovaps(false, xmm(*dst), xmm(*src));
                self.here8(j);
            }
            // vmovhlps dst, src, src; vmovlhps dst, dst, src.
            Inst::MovHigh { dst, src } => self.vex_op(Sse::of(0, 0x12), xmm(*dst), Some(xmm(*src)), xmm(*src)),
            Inst::MovToHigh { dst, src } => self.vex_op(Sse::of(0, 0x16), xmm(*dst), Some(xmm(*dst)), xmm(*src)),
            Inst::FAlu { op: FOp::Sqrt, double, dst, src } => {
                self.vex_op(Sse::of(Asm::fp(*double), FOp::Sqrt as u8), xmm(*dst), Some(xmm(*src)), xmm(*src))
            }
            Inst::FAlu { op, double, dst, src } => {
                self.vex_op(Sse::of(Asm::fp(*double), *op as u8), xmm(*dst), Some(xmm(*dst)), xmm(*src))
            }
            Inst::Ucomi { double, a, b } => {
                self.vex_op(Sse::of(if *double { 0x66 } else { 0 }, 0x2e), xmm(*a), None, xmm(*b))
            }
            Inst::UcomiMem { double, a, base, index, off } => {
                let op = Sse::of(if *double { 0x66 } else { 0 }, 0x2e);
                self.vex_mem(op, false, xmm(*a), *base, *index, *off)
            }
            // vxorps dst, src, [rip + mask]
            Inst::FNeg { double, dst, src } => {
                let d = xmm(*dst);
                self.vex(Sse::XORPS, false, d, Some(xmm(src.unwrap_or(*dst))), Reg::phys(0));
                self.b(Sse::XORPS.op);
                self.pooled(d, Asm::sign_mask(*double));
            }
            // vandps dst, src, [rip + mask]
            Inst::FAbs { double, dst, src } => {
                let d = xmm(*dst);
                self.vex(Sse::ANDPS, false, d, Some(xmm(src.unwrap_or(*dst))), Reg::phys(0));
                self.b(Sse::ANDPS.op);
                self.pooled(d, Asm::abs_mask(*double));
            }
            Inst::FPool { op, dst, src, mask } => {
                let d = xmm(*dst);
                self.vex(*op, false, d, Some(xmm(src.unwrap_or(*dst))), Reg::phys(0));
                self.b(op.op);
                self.pooled(d, *mask);
            }
            Inst::CvtIF { double, s, dst, src } => {
                // vxorps first: no dependency on the old value of dst.
                let d = xmm(*dst);
                self.vex_op(Sse::XORPS, d, Some(d), d);
                self.vex_op(Sse { w: *s == Size::Q, ..Sse::of(Asm::fp(*double), 0x2a) }, d, Some(d), *src)
            }
            Inst::CvtFI { double, s, dst, src } => {
                self.vex_op(Sse { w: *s == Size::Q, ..Sse::of(Asm::fp(*double), 0x2c) }, *dst, None, xmm(*src))
            }
            Inst::CvtFF { to_double, dst, src } => {
                self.vex_op(Sse::of(Asm::fp(!*to_double), 0x5a), xmm(*dst), Some(xmm(*src)), xmm(*src))
            }
            Inst::MovIF { s, dst, src } => {
                self.vex_op(Sse { w: *s == Size::Q, ..Sse::of(0x66, 0x6e) }, xmm(*dst), None, *src)
            }
            Inst::MovFI { s, dst, src } => {
                self.vex_op(Sse { w: *s == Size::Q, ..Sse::of(0x66, 0x7e) }, xmm(*src), None, *dst)
            }
            Inst::Sse { op, dst, src, imm } => {
                let vex = Inst::Vex { op: *op, dst: *dst, a: None, src: *src, imm: *imm, wide: false };
                self.emit(&vex, frame, None)
            }
            Inst::SseShift { op, ext, dst, imm } => {
                let vex = Inst::VexShift { op: *op, ext: *ext, dst: *dst, src: *dst, imm: *imm, wide: false };
                self.emit(&vex, frame, None)
            }
            Inst::LoadV { dst, base, index, off } => self.vex_mem(load_v, false, xmm(*dst), *base, *index, *off),
            Inst::StoreV { src, base, index, off } => self.vex_mem(store_v, false, xmm(*src), *base, *index, *off),
            // The two slots `k` and `k + 1` of a spill: from the lower one.
            Inst::LoadFrameV { dst, at } => {
                let (base, off) = frame.at(frame.offset(vector_at(*at)));
                self.vex_mem(load_v, false, xmm(*dst), base, None, off)
            }
            Inst::StoreFrameV { src, at } => {
                let (base, off) = frame.at(frame.offset(vector_at(*at)));
                self.vex_mem(store_v, false, xmm(*src), base, None, off)
            }
            Inst::StoreArgV { src, off } => self.vex_mem(store_v, false, xmm(*src), rsp, None, *off),
            Inst::VZero { dst, wide: false } | Inst::VOnes { dst, wide: false } => {
                let op = if matches!(inst, Inst::VZero { .. }) { Sse::PXOR } else { Sse::PCMPEQD };
                let r = xmm(*dst);
                self.vex_op(op, r, Some(r), r)
            }
            _ => return false,
        }
        true
    }

    /// What follows the epilogue: `ret`, or the jump to a function that
    /// returns to the caller.
    fn leave(&mut self, to: Option<&Sibling>) {
        match to {
            None => self.with_relocs(speculation::ret(0, true)),
            Some(Sibling::Symbol(sym)) => {
                self.b(0xe9);
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: RelocKind::Call32,
                    symbol: sym.clone(),
                    addend: -4,
                });
                self.d(0);
            }
            Some(Sibling::Register(r)) => {
                match speculation::by_register(r.num(), false, true) {
                    Some(code) => self.with_relocs(code),
                    None => self.rr(None, false, &[0xff], Reg::phys(4), *r, false),
                }
                self.code.extend(speculation::after_jump());
            }
        }
    }

    /// `vzeroupper` where it is wanted (see [`Ymm`]).
    fn vzeroupper(&mut self, ymm: Ymm) {
        if ymm == Ymm::Cleared {
            self.code.extend_from_slice(&[0xc5, 0xf8, 0x77])
        }
    }

    fn fp(double: bool) -> u8 {
        if double { 0xf2 } else { 0xf3 }
    }

    /// Saves (or with `load`, gives back) a register the function must
    /// preserve, in its place of the frame: `mov` for a general register,
    /// `movaps` of the whole register for an XMM one (`vmovaps` with AVX).
    pub fn saved_reg(&mut self, load: bool, frame: &Frame, n: usize) {
        let r = Reg::phys(frame.saved[n]);
        let (base, off) = frame.at(frame.saved_offset(n));
        if r.num() >= XMM0 && self.vex {
            let op = Sse::of(0, if load { 0x28 } else { 0x29 });
            self.vex_mem(op, false, xmm(r), base, None, off)
        } else if r.num() >= XMM0 {
            self.rm(None, false, &[0x0f, if load { 0x28 } else { 0x29 }], xmm(r), base, off, false)
        } else {
            self.rm(None, true, &[if load { 0x8b } else { 0x89 }], r, base, off, false)
        }
    }

    /// `push r` (`load`: `pop r`) of a general register.
    pub fn push(&mut self, load: bool, r: u8) {
        if r >= R8 {
            self.b(0x41);
        }
        self.b(if load { 0x58 } else { 0x50 } + (r & 7));
    }

    /// Takes `size` bytes of stack, a page or more, as Windows wants it:
    /// the system gives a stack its memory when the page below the last one
    /// used is touched, and only then, so every page is read first, from the
    /// highest. rsp itself moves once, by one `sub`: at every instruction
    /// the size of the frame is known to who walks the stack. Uses r10 and
    /// r11, which no convention gives a meaning at the entry of a function.
    pub fn probe_stack(&mut self, size: u32) {
        let (r10, r11) = (Reg::phys(R10), Reg::phys(R11));
        self.mov_rr(Size::Q, r11, Reg::phys(RSP));
        self.mov_imm(r10, (size / 4096) as u64);
        let top = self.code.len();
        self.alu_imm(Alu::Sub as u8, Size::Q, r11, 4096);
        self.code.extend_from_slice(&[0x41, 0x85, 0x03]); // test [r11], eax
        self.alu_imm(Alu::Sub as u8, Size::Q, r10, 1);
        let back = top as i32 - (self.code.len() as i32 + 2);
        self.code.extend_from_slice(&[0x75, back as i8 as u8]); // jnz top
        self.alu_imm(Alu::Sub as u8, Size::Q, Reg::phys(RSP), size as i32);
    }

    /// Takes `size` bytes of stack, a page or more, each page touched before
    /// rsp goes below it ([`ryvex_codegen::stack_probes`]). `cfa`: how far
    /// rsp is from the CFA, for who walks the stack, `None` where rbp says
    /// it. Uses r11 beyond a few pages, which no convention gives a meaning
    /// at the entry of a function.
    ///
    /// What is left of a page is not touched: less than a page with the
    /// return address of the call that follows, which touches it.
    pub fn take_probed(&mut self, size: u32, cfa: Option<u32>) {
        const PAGE: u32 = ryvex_codegen::stack_probes::PAGE;
        const TEST: [u8; 3] = [0x85, 0x04, 0x24]; // test [rsp], eax
        let (rsp, r11) = (Reg::phys(RSP), Reg::phys(R11));
        let (pages, rest) = (size / PAGE, size % PAGE);
        let mut taken = 0;
        if pages <= 4 {
            for _ in 0..pages {
                self.alu_imm(Alu::Sub as u8, Size::Q, rsp, PAGE as i32);
                taken += PAGE;
                self.cfa(cfa.map(|c| Cfi::DefCfaOffset(c + taken)));
                self.code.extend_from_slice(&TEST);
            }
        } else {
            taken = pages * PAGE;
            self.lea(Size::Q, r11, rsp, None, -(taken as i32));
            self.cfa(cfa.map(|c| Cfi::DefCfa(dwarf(R11), c + taken)));
            let top = self.code.len();
            self.alu_imm(Alu::Sub as u8, Size::Q, rsp, PAGE as i32);
            self.code.extend_from_slice(&TEST);
            self.code.extend_from_slice(&[0x4c, 0x39, 0xdc]); // cmp rsp, r11
            let back = top as i32 - (self.code.len() as i32 + 2);
            self.code.extend_from_slice(&[0x75, back as i8 as u8]); // jne top
            self.cfa(cfa.map(|c| Cfi::DefCfa(dwarf(RSP), c + taken)));
        }
        if rest > 0 {
            self.alu_imm(Alu::Sub as u8, Size::Q, rsp, rest as i32);
            self.cfa(cfa.map(|c| Cfi::DefCfaOffset(c + size)));
        }
    }

    /// A rule for the CFA from here on, if any.
    fn cfa(&mut self, rule: Option<Cfi>) {
        let at = self.code.len() as u32;
        self.unwind.cfi.extend(rule.map(|rule| (at, rule)));
    }

    /// Takes the whole pages of `size` bytes of stack, a size known when the
    /// program runs, and leaves in `size` what is left to take, less than a
    /// page. The page below the last one read is read before rsp goes down
    /// to it, as [`Asm::probe_stack`] says; the first one is where rsp is,
    /// which nothing may have read since the prologue took it. rbp says
    /// where the frame is to who walks the stack meanwhile.
    pub fn probe_down(&mut self, size: Reg) {
        const TEST: [u8; 3] = [0x85, 0x04, 0x24]; // test [rsp], eax
        self.code.extend_from_slice(&TEST);
        let top = self.code.len();
        self.alu_imm(Alu::Cmp as u8, Size::Q, size, 4096);
        let done = self.jcc8(Cc::B);
        self.code.extend_from_slice(&[0x85, 0x84, 0x24]); // test [rsp - 4096], eax
        self.d(-4096);
        self.alu_imm(Alu::Sub as u8, Size::Q, Reg::phys(RSP), 4096);
        self.alu_imm(Alu::Sub as u8, Size::Q, size, 4096);
        let back = top as i32 - (self.code.len() as i32 + 2);
        self.code.extend_from_slice(&[0xeb, back as i8 as u8]); // jmp top
        self.here8(done);
    }

    pub fn emit(&mut self, inst: &Inst, frame: &Frame, next_block: Option<usize>) {
        if let Inst::Rip { sym, inst } = inst {
            self.rip = Some(sym.clone());
            let at = self.relocs.len();
            self.emit(inst, frame, next_block);
            debug_assert!(self.rip.is_none(), "{inst:?} has no memory operand of one register");
            // rip is the address of the next instruction: past the
            // displacement and the immediate after it, if any.
            let r = &mut self.relocs[at];
            r.addend -= (self.code.len() - r.offset as usize) as i64;
            return;
        }
        if let Inst::AtConst { bits, inst } = inst {
            // (No immediate follows the displacement of these.)
            self.float = Some(*bits);
            self.emit(inst, frame, next_block);
            debug_assert!(self.float.is_none(), "{inst:?} has no memory operand of one register");
            return;
        }
        if let Inst::AtFrame { at, inst } = inst {
            let mut inst = (**inst).clone();
            let (from, start) = frame.at(frame.offset(*at));
            let (base, off) = inst.memory().expect("an operand in memory");
            debug_assert_eq!(*base, Reg::phys(RIP));
            *base = from;
            *off = off.checked_add(start).expect("a place in the frame");
            return self.emit(&inst, frame, next_block);
        }
        if self.vex && self.emit_vex(inst, frame) {
            return;
        }
        match inst {
            Inst::Mov { s, dst, src } => self.mov_rr(*s, *dst, *src),
            Inst::MovImm { dst, imm } => self.mov_imm(*dst, *imm),
            Inst::MovImmKeepFlags { dst, imm } => {
                if *imm == 0 {
                    // mov r32, 0
                    self.rex(false, Reg::phys(0), *dst, false);
                    self.b(0xb8 + low(*dst));
                    self.d(0);
                } else {
                    self.mov_imm(*dst, *imm)
                }
            }
            Inst::Alu { op, s, dst, src } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = (*op as u8) * 8 + if *s == Size::B { 0 } else { 1 };
                self.rr(p, w, &[opc], *src, *dst, *s == Size::B)
            }
            Inst::AluImm { op, s, dst, imm } => self.alu_imm(*op as u8, *s, *dst, *imm),
            // Of a byte or 16 bits, a comparison alone.
            Inst::AluMem { op, s, dst, base, index, off } => {
                debug_assert!(matches!(s, Size::D | Size::Q) || *op == Alu::Cmp);
                let (p, w) = Asm::size_prefix(*s);
                let opc = (*op as u8) * 8 + if *s == Size::B { 2 } else { 3 };
                self.rmx(p, w, &[opc], *dst, *base, *index, *off, *s == Size::B)
            }
            Inst::ImulMem { s, dst, base, index, off } => {
                debug_assert!(matches!(s, Size::D | Size::Q));
                self.rmx(None, *s == Size::Q, &[0x0f, 0xaf], *dst, *base, *index, *off, false)
            }
            Inst::ImulImmMem { s, dst, base, index, off, imm } => {
                debug_assert!(matches!(s, Size::D | Size::Q));
                let short = (-128..128).contains(imm);
                let op = if short { 0x6b } else { 0x69 };
                self.rmx(None, *s == Size::Q, &[op], *dst, *base, *index, *off, false);
                if short { self.b(*imm as i8 as u8) } else { self.d(*imm) }
            }
            Inst::AluToMem { op, s, src, base, index, off } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = (*op as u8) * 8 + if *s == Size::B { 0 } else { 1 };
                self.rmx(p, w, &[opc], *src, *base, *index, *off, *s == Size::B)
            }
            Inst::AluImmToMem { op, s, imm, base, index, off } => {
                let (p, w) = Asm::size_prefix(*s);
                let ext = Reg::phys(*op as u8);
                if *s == Size::B {
                    self.rmx(None, false, &[0x80], ext, *base, *index, *off, false);
                    self.b(*imm as u8);
                } else if (-128..128).contains(imm) {
                    self.rmx(p, w, &[0x83], ext, *base, *index, *off, false);
                    self.b(*imm as i8 as u8);
                } else {
                    self.rmx(p, w, &[0x81], ext, *base, *index, *off, false);
                    if *s == Size::W {
                        self.code.extend_from_slice(&(*imm as i16).to_le_bytes());
                    } else {
                        self.d(*imm);
                    }
                }
            }
            Inst::TestImmMem { s, imm, base, index, off } => {
                debug_assert!(*s != Size::W, "no immediate of 16 bits");
                let byte = *s == Size::B;
                let op = if byte { 0xf6 } else { 0xf7 };
                self.rmx(None, *s == Size::Q, &[op], Reg::phys(0), *base, *index, *off, false);
                if byte { self.b(*imm as u8) } else { self.d(*imm) }
            }
            Inst::Cmp { s, a, b } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = if *s == Size::B { 0x38 } else { 0x39 };
                self.rr(p, w, &[opc], *b, *a, *s == Size::B)
            }
            Inst::CmpImm { s, a, imm } => self.alu_imm(7, *s, *a, *imm),
            Inst::Test { s, a, b } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = if *s == Size::B { 0x84 } else { 0x85 };
                self.rr(p, w, &[opc], *b, *a, *s == Size::B)
            }
            Inst::TestImm { s, a, imm } => {
                let (byte, w) = (*s == Size::B, *s == Size::Q);
                debug_assert!(*s != Size::W, "no immediate of 16 bits");
                if a.num() == RAX {
                    // The short form, of rax alone.
                    if w {
                        self.b(0x48);
                    }
                    self.b(if byte { 0xa8 } else { 0xa9 });
                } else {
                    self.rr(None, w, &[if byte { 0xf6 } else { 0xf7 }], Reg::phys(0), *a, byte);
                }
                if byte { self.b(*imm as u8) } else { self.d(*imm) }
            }
            Inst::BtReg { s, a, bit } => self.rr(None, *s == Size::Q, &[0x0f, 0xa3], *bit, *a, false),
            Inst::Bt { a, bit } => {
                self.rr(None, true, &[0x0f, 0xba], Reg::phys(4), *a, false);
                self.b(*bit)
            }
            Inst::Imul { s, dst, src } => {
                let (p, w) = Asm::size_prefix(*s);
                self.rr(p, w, &[0x0f, 0xaf], *dst, *src, false)
            }
            Inst::ImulImm { s, dst, src, imm } => {
                let (p, w) = Asm::size_prefix(*s);
                if (-128..128).contains(imm) {
                    self.rr(p, w, &[0x6b], *dst, *src, false);
                    self.b(*imm as i8 as u8);
                } else {
                    self.rr(p, w, &[0x69], *dst, *src, false);
                    self.d(*imm);
                }
            }
            Inst::MulWide { signed, s, src } => {
                let (p, w) = Asm::size_prefix(*s);
                self.rr(p, w, &[0xf7], Reg::phys(if *signed { 5 } else { 4 }), *src, false)
            }
            Inst::Lea { s, dst, base, index, disp } => self.lea(*s, *dst, *base, *index, *disp),
            Inst::Setcc { cc, dst, clear } => {
                self.rr(None, false, &[0x0f, 0x90 + *cc as u8], Reg::phys(0), *dst, true);
                // movzx r32, r8
                if *clear {
                    self.rr(None, false, &[0x0f, 0xb6], *dst, *dst, true);
                }
            }
            Inst::Cmov { cc, s, dst, src } => {
                let (p, w) = Asm::size_prefix(*s);
                self.rr(p, w, &[0x0f, 0x40 + *cc as u8], *dst, *src, false)
            }
            Inst::Shift { op, s, dst } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = if *s == Size::B { 0xd2 } else { 0xd3 };
                self.rr(p, w, &[opc], Reg::phys(*op as u8), *dst, *s == Size::B)
            }
            Inst::Andn { s, dst, not, src } => {
                self.vex_op(Sse { w: *s == Size::Q, map: 2, ..Sse::of(0, 0xf2) }, *dst, Some(*not), *src)
            }
            Inst::LowestBit { op, s, dst, src } => {
                let code = Sse { w: *s == Size::Q, map: 2, ..Sse::of(0, 0xf3) };
                self.vex_op(code, Reg::phys(*op as u8), Some(*dst), *src)
            }
            Inst::RorX { s, dst, src, imm } => {
                self.vex_op(Sse { w: *s == Size::Q, map: 3, ..Sse::of(0xf2, 0xf0) }, *dst, None, *src);
                self.b(*imm)
            }
            Inst::ShiftX { op, s, dst, src, count } => {
                let prefix = match op {
                    Shift::Shl => 0x66,
                    Shift::Shr => 0xf2,
                    Shift::Sar => 0xf3,
                    Shift::Rol | Shift::Ror => unreachable!("no rotation by a register"),
                };
                let w = *s == Size::Q;
                self.vex_op(Sse { w, map: 2, ..Sse::of(prefix, 0xf7) }, *dst, Some(*count), *src)
            }
            Inst::ShiftImm { op, s, dst, imm } => {
                let (p, w) = Asm::size_prefix(*s);
                let opc = if *s == Size::B { 0xc0 } else { 0xc1 };
                self.rr(p, w, &[opc], Reg::phys(*op as u8), *dst, *s == Size::B);
                self.b(*imm);
            }
            Inst::Neg { s, dst } | Inst::Not { s, dst } => {
                let (p, w) = Asm::size_prefix(*s);
                let ext = if matches!(inst, Inst::Neg { .. }) { 3 } else { 2 };
                self.rr(p, w, &[0xf7], Reg::phys(ext), *dst, false)
            }
            Inst::BitScan { high, s, dst, src } => {
                let (prefix, code) = if *high { (None, 0xbd) } else { (Some(0xf3), 0xbc) };
                self.rr(prefix, *s == Size::Q, &[0x0f, code], *dst, *src, false)
            }
            Inst::HighBit { s, dst, src } => self.rr(None, *s == Size::Q, &[0x0f, 0xbd], *dst, *src, false),
            Inst::Prefetch { hint, base, index, off } => {
                let (code, ext) = match hint {
                    Hint::Nta => (0x18, 0),
                    Hint::T0 => (0x18, 1),
                    Hint::T1 => (0x18, 2),
                    Hint::T2 => (0x18, 3),
                    Hint::W => (0x0d, 1),
                };
                self.rmx(None, false, &[0x0f, code], Reg::phys(ext), *base, *index, *off, false)
            }
            Inst::CountZeros { high, s, dst, src } => {
                self.rr(Some(0xf3), *s == Size::Q, &[0x0f, 0xbc + *high as u8], *dst, *src, false)
            }
            Inst::Bswap { s, dst } => {
                self.rex(*s == Size::Q, Reg::phys(0), *dst, false);
                self.code.extend_from_slice(&[0x0f, 0xc8 + (dst.num() & 7)]);
            }
            Inst::Ext { signed, from, dst, src } => match (signed, from) {
                (false, Size::B) => self.rr(None, false, &[0x0f, 0xb6], *dst, *src, true),
                (false, Size::W) => self.rr(None, false, &[0x0f, 0xb7], *dst, *src, false),
                (false, _) => self.rr(None, false, &[0x89], *src, *dst, false),
                (true, Size::B) => self.rr(None, true, &[0x0f, 0xbe], *dst, *src, true),
                (true, Size::W) => self.rr(None, true, &[0x0f, 0xbf], *dst, *src, false),
                (true, _) => self.rr(None, true, &[0x63], *dst, *src, false),
            },
            Inst::ExtD { from, dst, src } => {
                let byte = *from == Size::B;
                self.rr(None, false, &[0x0f, if byte { 0xbe } else { 0xbf }], *dst, *src, byte)
            }
            Inst::LoadS { from, to, dst, base, index, off } => {
                let op: &[u8] = match from {
                    Size::B => &[0x0f, 0xbe],
                    Size::W => &[0x0f, 0xbf],
                    _ => &[0x63],
                };
                self.rmx(None, *to == Size::Q, op, *dst, *base, *index, *off, false)
            }
            Inst::SignRax { s } => {
                if *s == Size::Q {
                    self.b(0x48);
                }
                self.b(0x99)
            }
            Inst::Div { signed, s, src } => {
                let (p, w) = Asm::size_prefix(*s);
                self.rr(p, w, &[0xf7], Reg::phys(if *signed { 7 } else { 6 }), *src, false)
            }
            Inst::Load { s, dst, base, index, off } => match s {
                Size::B => self.rmx(None, false, &[0x0f, 0xb6], *dst, *base, *index, *off, false),
                Size::W => self.rmx(None, false, &[0x0f, 0xb7], *dst, *base, *index, *off, false),
                Size::D => self.rmx(None, false, &[0x8b], *dst, *base, *index, *off, false),
                Size::Q => self.rmx(None, true, &[0x8b], *dst, *base, *index, *off, false),
            },
            Inst::Store { s, src, base, index, off } => match s {
                Size::B => self.rmx(None, false, &[0x88], *src, *base, *index, *off, true),
                Size::W => self.rmx(Some(0x66), false, &[0x89], *src, *base, *index, *off, false),
                Size::D => self.rmx(None, false, &[0x89], *src, *base, *index, *off, false),
                Size::Q => self.rmx(None, true, &[0x89], *src, *base, *index, *off, false),
            },
            Inst::StoreImm { s, imm, base, index, off } => {
                let zero = Reg::phys(0);
                match s {
                    Size::B => self.rmx(None, false, &[0xc6], zero, *base, *index, *off, false),
                    Size::W => self.rmx(Some(0x66), false, &[0xc7], zero, *base, *index, *off, false),
                    Size::D => self.rmx(None, false, &[0xc7], zero, *base, *index, *off, false),
                    Size::Q => self.rmx(None, true, &[0xc7], zero, *base, *index, *off, false),
                }
                match s {
                    Size::B => self.b(*imm as u8),
                    Size::W => self.code.extend_from_slice(&(*imm as i16).to_le_bytes()),
                    _ => self.d(*imm),
                }
            }
            Inst::LoadF { double, dst, base, index, off } => {
                self.rmx(Some(Asm::fp(*double)), false, &[0x0f, 0x10], xmm(*dst), *base, *index, *off, false)
            }
            Inst::StoreF { double, src, base, index, off } => {
                self.rmx(Some(Asm::fp(*double)), false, &[0x0f, 0x11], xmm(*src), *base, *index, *off, false)
            }
            Inst::LeaRounded { dst, slot } => {
                // Rounded in what the frame keeps for it.
                let Place { round, bias, .. } = frame.slot_places[*slot as usize];
                let (base, off) = frame.at(frame.offset(FrameRef::Slot(*slot)) + bias as i32);
                self.rm(None, true, &[0x8d], *dst, base, off, false);
                self.alu_imm(Alu::And as u8, Size::Q, *dst, -(round as i32))
            }
            Inst::LeaFrame { dst, at } => {
                let (base, off) = frame.at(frame.offset(*at));
                self.rm(None, true, &[0x8d], *dst, base, off, false)
            }
            Inst::LoadFrame { float, dst, at } => {
                let (base, off) = frame.at(frame.offset(*at));
                if *float {
                    self.rm(Some(0xf2), false, &[0x0f, 0x10], xmm(*dst), base, off, false)
                } else {
                    self.rm(None, true, &[0x8b], *dst, base, off, false)
                }
            }
            Inst::StoreFrame { float, src, at } => {
                let (base, off) = frame.at(frame.offset(*at));
                if *float {
                    self.rm(Some(0xf2), false, &[0x0f, 0x11], xmm(*src), base, off, false)
                } else {
                    self.rm(None, true, &[0x89], *src, base, off, false)
                }
            }
            Inst::StoreArg { float, src, off } => {
                if *float {
                    self.rm(Some(0xf2), false, &[0x0f, 0x11], xmm(*src), Reg::phys(RSP), *off, false)
                } else {
                    self.rm(None, true, &[0x89], *src, Reg::phys(RSP), *off, false)
                }
            }
            Inst::Rip { .. } | Inst::AtFrame { .. } | Inst::AtConst { .. } => unreachable!("written by its own"),
            Inst::LeaSym { dst, sym } => {
                self.rex(true, *dst, Reg::phys(0), false);
                self.b(0x8d);
                self.b((low(*dst) << 3) | 5);
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: RelocKind::PcRel32,
                    symbol: sym.clone(),
                    addend: -4,
                });
                self.d(0);
            }
            Inst::LoadGot { dst, sym } => {
                self.rex(true, *dst, Reg::phys(0), false);
                self.b(0x8b);
                self.b((low(*dst) << 3) | 5);
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: RelocKind::GotPcRel32,
                    symbol: sym.clone(),
                    addend: -4,
                });
                self.d(0);
            }
            Inst::CallSym { sym, ymm, .. } => {
                self.vzeroupper(*ymm);
                let start = self.code.len() as u32;
                self.b(0xe8);
                self.relocs.push(CodeReloc {
                    offset: self.code.len() as u32,
                    kind: RelocKind::Call32,
                    symbol: sym.clone(),
                    addend: -4,
                });
                self.d(0);
                self.unwind.calls.push(CallSite { start, end: self.code.len() as u32, pad: None });
                if ryvex_ir::RETURNS_TWICE.contains(&sym.as_str()) {
                    self.landing();
                }
            }
            Inst::CallReg { target, ymm, .. } => {
                self.vzeroupper(*ymm);
                let start = self.code.len() as u32;
                match speculation::by_register(target.num(), true, true) {
                    Some(code) => self.with_relocs(code),
                    None => self.rr(None, false, &[0xff], Reg::phys(2), *target, false),
                }
                self.unwind.calls.push(CallSite { start, end: self.code.len() as u32, pad: None });
            }
            Inst::Landing => self.landing(),
            // rsp is that of the end of the prologue: rbp comes from it. In
            // a function that moves rsp, rbp is what says where the frame
            // is, for the system too, which gives it back.
            Inst::Resumed => {
                if frame.pointer {
                    self.rm(None, true, &[0x8d], Reg::phys(RBP), Reg::phys(RSP), frame.size as i32, false);
                }
            }
            Inst::SetJmp => {
                #[rustfmt::skip]
                self.code.extend_from_slice(&[
                    0x48, 0x89, 0x29, // mov [rcx], rbp
                    0x48, 0x8d, 0x05, 15, 0, 0, 0, // lea rax, [rip + 15]: the last instruction
                    0x48, 0x89, 0x41, 0x08, // mov [rcx + 8], rax
                    0x48, 0x89, 0x61, 0x10, // mov [rcx + 16], rsp
                    0xb8, 0, 0, 0, 0, // mov eax, 0
                    0xeb, if self.branches { 9 } else { 5 }, // jmp, after the next
                ]);
                self.landing();
                self.code.extend_from_slice(&[0xb8, 1, 0, 0, 0]); // mov eax, 1
            }
            Inst::LongJmp => {
                #[rustfmt::skip]
                self.code.extend_from_slice(&[
                    0x48, 0x8b, 0x29, // mov rbp, [rcx]
                    0x48, 0x8b, 0x41, 0x08, // mov rax, [rcx + 8]
                    0x48, 0x8b, 0x61, 0x10, // mov rsp, [rcx + 16]
                ]);
                match speculation::by_register(RAX, false, true) {
                    Some(code) => self.with_relocs(code),
                    None => self.code.extend_from_slice(&[0xff, 0xe0]), // jmp rax
                }
                self.code.extend(speculation::after_jump());
            }
            Inst::Site { slot, site } => {
                let (base, off) = frame.at(frame.offset(FrameRef::Slot(*slot)));
                self.rm(None, false, &[0xc7], Reg::phys(0), base, off, false);
                self.d(*site as i32);
            }
            Inst::ResumeAt => {
                self.code.extend_from_slice(&[0x48, 0x8d, 0x05]);
                let offset = self.code.len() as u32;
                self.relocs.push(CodeReloc { offset, kind: RelocKind::PcRel32, symbol: RESUME.into(), addend: -4 });
                self.d(0);
            }
            Inst::Caught { slot, way } => {
                let (base, off) = frame.at(frame.offset(FrameRef::Slot(*slot)));
                self.rm(None, true, &[0x89], Reg::phys(RAX), base, off + 8, false);
                self.rm(None, true, &[0xc7], Reg::phys(0), base, off, false);
                self.d(*way as i32);
            }
            Inst::UnwindTo { block } => {
                self.unwind.calls.last_mut().expect("after a call").pad = Some(*block);
            }
            Inst::Syscall { .. } => self.code.extend_from_slice(&[0x0f, 0x05]),
            Inst::Asm(a) => {
                let start = self.code.len() as u32;
                let slot = |v| {
                    let k = a.slots.iter().find(|s| s.0 == v).expect("a slot of the statement").1;
                    let (base, off) = frame.at(frame.offset(FrameRef::Slot(k)));
                    (base.num(), i64::from(off))
                };
                // Encoded once already, before the frame was known.
                let mut statement = std::borrow::Cow::Borrowed(&a.statement);
                for &(i, r, _) in a.free.iter().flatten() {
                    statement.to_mut().set_register(i, if r.num() < XMM0 { r.num() } else { r.num() - XMM0 });
                }
                let code = if a.labels.is_empty() {
                    statement.encode(start, &slot)
                } else {
                    self.gotos.encode(&statement, &a.labels, start, &slot)
                };
                let code = code.expect("a statement that was checked");
                self.code.extend_from_slice(&code.bytes);
                self.relocs.extend(code.relocs.into_iter().map(|r| CodeReloc { offset: start + r.offset, ..r }));
            }
            Inst::Jmp { target } => {
                if next_block != Some(*target) {
                    self.jump_to(0xeb, &[0xe9], *target)
                }
            }
            Inst::TableAddr { dst, table } => {
                self.rex(true, *dst, Reg::phys(0), false);
                self.b(0x8d);
                self.b((low(*dst) << 3) | 5);
                self.table_refs.push((self.code.len(), *table));
                self.d(0)
            }
            Inst::TableLoad { dst, base, index } => {
                self.rmx(None, true, &[0x63], *dst, *base, Some((*index, 4)), 0, false)
            }
            Inst::TableJmp { to, table, targets } => {
                // `notrack`: the blocks of a table start with no `endbr64`.
                self.rr(self.branches.then_some(0x3e), false, &[0xff], Reg::phys(4), *to, false);
                self.code.extend(speculation::after_jump());
                self.tables.entry(*table).or_insert_with(|| targets.clone());
            }
            Inst::Jcc { cc, target } => self.jump_to(0x70 + *cc as u8, &[0x0f, 0x80 + *cc as u8], *target),
            Inst::Ret { ymm, to, .. } => {
                self.vzeroupper(*ymm);
                // Windows takes a return address on the first instruction of
                // an epilogue for a frame being undone, whose handler it does
                // not call: a call right before one is followed by a `nop`,
                // as clang does.
                let after_call = self.unwind.calls.last().is_some_and(|c| c.end as usize == self.code.len());
                // The registers given back by `mov` or `movaps` come before
                // the epilogue: those that are not pushed.
                let moved: Vec<usize> =
                    (0..frame.saved.len()).filter(|&n| frame.pointer || frame.saved[n] >= XMM0).collect();
                if self.handler && after_call && moved.is_empty() {
                    self.b(0x90);
                }
                for n in moved {
                    self.saved_reg(true, frame, n);
                }
                if !frame.pointer {
                    // add rsp, adjust; the pops; ret. The frame address is
                    // rsp plus what is left; the code after `ret` has the
                    // rules of before.
                    let mut cfa = 8 + 8 * frame.pushed().count() as u32 + frame.adjust;
                    let mut remembered = false;
                    let windows = self.windows;
                    let mut rule = |asm: &mut Asm, cfa: u32, reg: Option<u8>| {
                        if windows {
                            return;
                        }
                        let at = asm.code.len() as u32;
                        if !remembered {
                            asm.unwind.cfi.push((at, Cfi::Remember));
                            remembered = true;
                        }
                        asm.unwind.cfi.push((at, Cfi::DefCfaOffset(cfa)));
                        if let Some(r) = reg {
                            asm.unwind.cfi.push((at, Cfi::Restored(dwarf(r))));
                        }
                    };
                    if let Some(above) = frame.fixed {
                        // lea rsp, [rbp + n]: the other way Windows knows.
                        let (rsp, rbp) = (Reg::phys(RSP), Reg::phys(RBP));
                        self.rm(None, true, &[0x8d], rsp, rbp, (frame.adjust - above) as i32, false);
                    } else if frame.adjust > 0 {
                        self.alu_imm(Alu::Add as u8, Size::Q, Reg::phys(RSP), frame.adjust as i32);
                        cfa -= frame.adjust;
                        rule(self, cfa, None);
                    }
                    for r in frame.pushed().rev() {
                        self.push(true, r);
                        cfa -= 8;
                        rule(self, cfa, Some(r));
                    }
                    self.leave(to.as_deref());
                    if remembered {
                        self.unwind.cfi.push((self.code.len() as u32, Cfi::Restore));
                    }
                } else if self.windows {
                    if frame.size > 0 {
                        self.alu_imm(Alu::Add as u8, Size::Q, Reg::phys(RSP), frame.size as i32);
                    }
                    self.b(0x5d); // pop rbp
                    self.leave(to.as_deref());
                } else {
                    // After `leave`, the frame address is rsp + 8 again and
                    // every register is back; the code after `ret` has the
                    // rules of before.
                    self.b(0xc9); // leave
                    let at = self.code.len() as u32;
                    self.unwind.cfi.extend([(at, Cfi::Remember), (at, Cfi::DefCfa(dwarf(RSP), 8))]);
                    let general = frame.saved.iter().filter(|&&r| r < XMM0);
                    let back = general.map(|&r| dwarf(r)).chain([dwarf(RBP)]);
                    self.unwind.cfi.extend(back.map(|r| (at, Cfi::Restored(r))));
                    self.leave(to.as_deref());
                    self.unwind.cfi.push((self.code.len() as u32, Cfi::Restore));
                }
            }
            Inst::Ud2 => self.code.extend_from_slice(&[0x0f, 0x0b]),
            Inst::End => {}
            Inst::StackAlloc { size, align, dst } => {
                // The size rounded to 16, with room to align above the stack.
                let stack = ryvex_codegen::overalign::stack();
                let extra = (*align).max(stack) as i32 - stack as i32;
                self.alu_imm(Alu::Add as u8, Size::Q, *size, 15 + extra);
                self.alu_imm(Alu::And as u8, Size::Q, *size, -16);
                if self.windows || self.probes {
                    self.probe_down(*size);
                }
                // sub rsp, size
                self.rr(None, true, &[0x29], *size, Reg::phys(RSP), false);
                self.lea(Size::Q, *dst, Reg::phys(RSP), None, frame.outgoing as i32);
                if *align > stack {
                    self.alu_imm(Alu::Add as u8, Size::Q, *dst, *align as i32 - 1);
                    self.alu_imm(Alu::And as u8, Size::Q, *dst, -(*align as i32));
                }
            }
            // mov dst, rsp; mov rsp, src.
            Inst::ReadSp { dst } => self.rr(None, true, &[0x89], Reg::phys(RSP), *dst, false),
            Inst::WriteSp { src } => self.rr(None, true, &[0x89], *src, Reg::phys(RSP), false),
            Inst::MovF { dst, src } => {
                if dst != src {
                    self.rex(false, xmm(*dst), xmm(*src), false);
                    self.code.extend_from_slice(&[0x0f, 0x28]);
                    self.modrm_rr(xmm(*dst), xmm(*src));
                }
            }
            Inst::MovHigh { dst, src } | Inst::MovToHigh { dst, src } => {
                let op = if matches!(inst, Inst::MovHigh { .. }) { 0x12 } else { 0x16 };
                self.rex(false, xmm(*dst), xmm(*src), false);
                self.code.extend_from_slice(&[0x0f, op]);
                self.modrm_rr(xmm(*dst), xmm(*src));
            }
            Inst::CmovF { cc, dst, src } => {
                let j = self.jcc8(cc.invert());
                self.rex(false, xmm(*dst), xmm(*src), false);
                self.code.extend_from_slice(&[0x0f, 0x28]);
                self.modrm_rr(xmm(*dst), xmm(*src));
                self.here8(j);
            }
            Inst::FAlu { op, double, dst, src } => self.sse(Asm::fp(*double), *op as u8, false, xmm(*dst), xmm(*src)),
            Inst::VFAlu { op, double, dst, a, src } => {
                self.vex_op(Sse::of(Asm::fp(*double), *op as u8), xmm(*dst), Some(xmm(*a)), xmm(*src))
            }
            Inst::Fma { op, double, vector, dst, a, src } => {
                let op = Sse { w: *double, ..Sse::m38(*op - vector.is_some() as u8) };
                let (reg, rm) = (xmm(*dst), xmm(*src));
                self.vex(op, *vector == Some(true), reg, Some(xmm(*a)), rm);
                self.b(op.op);
                self.modrm_rr(reg, rm)
            }
            Inst::FmaMem { op, double, vector, dst, a, base, index, off } => {
                let op = Sse { w: *double, ..Sse::m38(*op - vector.is_some() as u8) };
                self.vex_mem_v(op, *vector == Some(true), xmm(*dst), Some(xmm(*a)), *base, *index, *off)
            }
            Inst::VCmpF { double, dst, a, b, pred } => {
                self.vex_op(Sse::of(Asm::fp(*double), 0xc2), xmm(*dst), Some(xmm(*a)), xmm(*b));
                self.b(*pred)
            }
            Inst::VBlend { double, dst, f, t, mask } => {
                let op = Sse::m3a(if *double { 0x4b } else { 0x4a });
                self.vex_op(op, xmm(*dst), Some(xmm(*f)), xmm(*t));
                self.b(xmm(*mask).num() << 4)
            }
            Inst::VFAluMem { op, double, dst, a, base, index, off } => {
                let op = Sse::of(Asm::fp(*double), *op as u8);
                self.vex_mem_v(op, false, xmm(*dst), Some(xmm(*a)), *base, *index, *off)
            }
            Inst::FAluMem { op, double, dst, base, index, off } => {
                self.rmx(Some(Asm::fp(*double)), false, &[0x0f, *op as u8], xmm(*dst), *base, *index, *off, false)
            }
            Inst::Ucomi { double, a, b } => {
                if *double {
                    self.b(0x66);
                }
                self.rex(false, xmm(*a), xmm(*b), false);
                self.code.extend_from_slice(&[0x0f, 0x2e]);
                self.modrm_rr(xmm(*a), xmm(*b));
            }
            Inst::UcomiMem { double, a, base, index, off } => {
                self.rmx(double.then_some(0x66), false, &[0x0f, 0x2e], xmm(*a), *base, *index, *off, false)
            }
            Inst::FNeg { double, dst, src } => {
                debug_assert!(src.is_none_or(|s| s == *dst), "xorps has two operands");
                // xorps dst, [rip + mask]
                self.rex(false, xmm(*dst), Reg::phys(0), false);
                self.code.extend_from_slice(&[0x0f, 0x57]);
                self.pooled(xmm(*dst), Asm::sign_mask(*double));
            }
            Inst::FAbs { double, dst, src } => {
                debug_assert!(src.is_none_or(|s| s == *dst), "andps has two operands");
                // andps dst, [rip + mask]
                self.rex(false, xmm(*dst), Reg::phys(0), false);
                self.code.extend_from_slice(&[0x0f, 0x54]);
                self.pooled(xmm(*dst), Asm::abs_mask(*double));
            }
            Inst::FPool { op, dst, src, mask } => {
                debug_assert!(src.is_none_or(|s| s == *dst), "the operations of SSE have two operands");
                if op.prefix != 0 {
                    self.b(op.prefix);
                }
                self.rex(false, xmm(*dst), Reg::phys(0), false);
                self.code.extend_from_slice(&[0x0f, op.op]);
                self.pooled(xmm(*dst), *mask);
            }
            Inst::CvtIF { double, s, dst, src } => {
                // xorps first: no dependency on the old value of dst.
                self.rex(false, xmm(*dst), xmm(*dst), false);
                self.code.extend_from_slice(&[0x0f, 0x57]);
                self.modrm_rr(xmm(*dst), xmm(*dst));
                self.sse(Asm::fp(*double), 0x2a, *s == Size::Q, xmm(*dst), *src)
            }
            Inst::CvtFI { double, s, dst, src } => self.sse(Asm::fp(*double), 0x2c, *s == Size::Q, *dst, xmm(*src)),
            Inst::CvtFF { to_double, dst, src } => {
                self.sse(Asm::fp(!*to_double), 0x5a, false, xmm(*dst), xmm(*src));
            }
            Inst::Sse { op, dst, src, imm } => {
                if op.prefix != 0 {
                    self.b(op.prefix);
                }
                // `dst` in the register field (a general one for `pextrw`),
                // but for `pextrb`, `pextrd` and `pextrq`.
                let (reg, rm) = if op.rm_dst { (enc(*src), enc(*dst)) } else { (enc(*dst), enc(*src)) };
                self.rex(op.w, reg, rm, false);
                self.code.extend_from_slice(&[0x0f]);
                match op.map {
                    2 => self.b(0x38),
                    3 => self.b(0x3a),
                    _ => {}
                }
                self.b(op.op);
                self.modrm_rr(reg, rm);
                if let Some(imm) = imm {
                    self.b(*imm)
                }
            }
            Inst::Vex { op, dst, a, src, imm, wide } => {
                let (reg, rm) = if op.rm_dst { (enc(*src), enc(*dst)) } else { (enc(*dst), enc(*src)) };
                let v = match a {
                    Some(a) => Some(enc(*a)),
                    None if op.defines() => None,
                    None => Some(enc(*dst)),
                };
                self.vex(*op, *wide, reg, v, rm);
                self.b(op.op);
                self.modrm_rr(reg, rm);
                if let Some(imm) = imm {
                    self.b(*imm)
                }
            }
            Inst::VexMem { op, dst, a, base, index, off, wide } => {
                self.vex_mem_v(*op, *wide, xmm(*dst), Some(xmm(*a)), *base, *index, *off)
            }
            Inst::VexShift { op, ext, dst, src, imm, wide } => {
                self.vex(Sse::of(0x66, *op), *wide, Reg::phys(*ext), Some(xmm(*dst)), xmm(*src));
                self.b(*op);
                self.modrm_rr(Reg::phys(*ext), xmm(*src));
                self.b(*imm)
            }
            Inst::SseShift { op, ext, dst, imm } => {
                self.b(0x66);
                self.rex(false, Reg::phys(0), xmm(*dst), false);
                self.code.extend_from_slice(&[0x0f, *op]);
                self.modrm_rr(Reg::phys(*ext), xmm(*dst));
                self.b(*imm)
            }
            Inst::LoadV { dst, base, index, off } => {
                self.rmx(None, false, &[0x0f, 0x10], xmm(*dst), *base, *index, *off, false)
            }
            Inst::StoreV { src, base, index, off } => {
                self.rmx(None, false, &[0x0f, 0x11], xmm(*src), *base, *index, *off, false)
            }
            // The two slots `k` and `k + 1` of a spill: from the lower one.
            Inst::LoadFrameV { dst, at } => {
                let (base, off) = frame.at(frame.offset(vector_at(*at)));
                self.rm(None, false, &[0x0f, 0x10], xmm(*dst), base, off, false)
            }
            Inst::StoreFrameV { src, at } => {
                let (base, off) = frame.at(frame.offset(vector_at(*at)));
                self.rm(None, false, &[0x0f, 0x11], xmm(*src), base, off, false)
            }
            Inst::StoreArgV { src, off } => self.rm(None, false, &[0x0f, 0x11], xmm(*src), Reg::phys(RSP), *off, false),
            Inst::VZero { dst, wide: false } | Inst::VOnes { dst, wide: false } => {
                let op = if matches!(inst, Inst::VZero { .. }) { 0xef } else { 0x76 };
                self.sse(0x66, op, false, xmm(*dst), xmm(*dst))
            }
            // vpxor of 16 bytes clears the others.
            Inst::VZero { dst, wide: true } => {
                self.vex(Sse::PXOR, false, xmm(*dst), Some(xmm(*dst)), xmm(*dst));
                self.b(Sse::PXOR.op);
                self.modrm_rr(xmm(*dst), xmm(*dst))
            }
            Inst::VOnes { dst, wide: true } => {
                let r = xmm(*dst);
                self.vex(Sse::PCMPEQD, true, r, Some(r), r);
                self.b(Sse::PCMPEQD.op);
                self.modrm_rr(r, r)
            }
            Inst::MovY { dst, src } => {
                if dst != src {
                    self.vmovaps(true, xmm(*dst), xmm(*src))
                }
            }
            Inst::CmovY { cc, dst, src } => {
                let j = self.jcc8(cc.invert());
                self.emit(&Inst::MovY { dst: *dst, src: *src }, frame, None);
                self.here8(j);
            }
            Inst::LoadY { dst, base, index, off } => {
                self.vex_mem(Sse::of(0, 0x10), true, xmm(*dst), *base, *index, *off)
            }
            Inst::StoreY { src, base, index, off } => {
                self.vex_mem(Sse::of(0, 0x11), true, xmm(*src), *base, *index, *off)
            }
            // The four slots `k` to `k + 3` of a spill: from the lowest.
            Inst::LoadFrameY { dst, at } => {
                let (base, off) = frame.at(frame.offset(wide_at(*at)));
                self.vex_mem(Sse::of(0, 0x10), true, xmm(*dst), base, None, off)
            }
            Inst::StoreFrameY { src, at } => {
                let (base, off) = frame.at(frame.offset(wide_at(*at)));
                self.vex_mem(Sse::of(0, 0x11), true, xmm(*src), base, None, off)
            }
            Inst::MovIF { s, dst, src } => {
                self.b(0x66);
                self.rex(*s == Size::Q, xmm(*dst), *src, false);
                self.code.extend_from_slice(&[0x0f, 0x6e]);
                self.modrm_rr(xmm(*dst), *src);
            }
            Inst::MovFI { s, dst, src } => {
                self.b(0x66);
                self.rex(*s == Size::Q, xmm(*src), *dst, false);
                self.code.extend_from_slice(&[0x0f, 0x7e]);
                self.modrm_rr(xmm(*src), *dst);
            }
            Inst::CvtU64F { double, dst, src, tmp } => {
                // Below 2^63, as signed. Above: halve (keeping the low bit, for
                // rounding), convert, double.
                self.emit(&Inst::Test { s: Size::Q, a: *src, b: *src }, frame, None);
                let neg = self.jcc8(Cc::S);
                self.emit(&Inst::CvtIF { double: *double, s: Size::Q, dst: *dst, src: *src }, frame, None);
                let done = self.jmp8();
                self.here8(neg);
                self.mov_rr(Size::Q, *tmp, *src);
                self.emit(&Inst::ShiftImm { op: Shift::Shr, s: Size::Q, dst: *tmp, imm: 1 }, frame, None);
                // tmp |= src & 1, through the carry: the bit shifted out.
                self.code.extend_from_slice(&[0x73, 0x00]); // jnc over the or
                let after = self.code.len();
                self.alu_imm(Alu::Or as u8, Size::Q, *tmp, 1);
                let rel = self.code.len() - after;
                self.code[after - 1] = rel as u8;
                self.emit(&Inst::CvtIF { double: *double, s: Size::Q, dst: *dst, src: *tmp }, frame, None);
                self.emit(&Inst::FAlu { op: FOp::Add, double: *double, dst: *dst, src: *dst }, frame, None);
                self.here8(done);
            }
            Inst::FToISat { double, signed, bits, dst, src, t2 } => {
                self.f_to_i_sat(*double, *signed, *bits, *dst, *src, *t2, frame)
            }
            Inst::RoundSse2 { op, double, dst, src, t1, t2, t3 } => {
                self.round_sse2(*op, *double, *dst, *src, *t1, *t2, *t3, frame)
            }
        }
    }

    /// `dst` = the rounding `op` of `src` (`ffloor`, `fceil`, `ftrunc`,
    /// `fnearest`, `fround`, `frint`) with the instructions of SSE2: a
    /// number of at least `2^52` (`2^23`) in magnitude, an infinity or a NaN
    /// (an exponent of 1075, 150, or more) is its own result; the others go
    /// through a 64-bit integer, by `cvttsd2si` (toward zero), `cvtsd2si`
    /// (in the mode of MXCSR, for `frint` and `fnearest`) or `cvttsd2si` of
    /// `x + copysign(p, x)` (`fround`, `p` the largest float below 0.5),
    /// back by `cvtsi2sd`; `ffloor` (`fceil`) takes one off (adds one) where
    /// that is above (below) `x`, and the sign of `x` is put on the result
    /// (`fceil -0.5` is `-0.0`). t1: general; t2, t3: XMM.
    #[allow(clippy::too_many_arguments)]
    fn round_sse2(
        &mut self,
        op: ryvex_ir::UnOp,
        double: bool,
        dst: Reg,
        src: Reg,
        t1: Reg,
        t2: Reg,
        t3: Reg,
        fr: &Frame,
    ) {
        use ryvex_ir::UnOp;
        let fs = if double { Size::Q } else { Size::D };
        let scalar = |x: f64| -> [u8; 16] {
            let bits = if double { x.to_bits() as u128 } else { (x as f32).to_bits() as u128 };
            bits.to_le_bytes()
        };
        // x in t3, from which it is read: `src` may share a register with
        // t2 or `dst`. `dst` is x itself unless the exponent says that a
        // fraction may be left.
        let x = t3;
        self.emit(&Inst::MovF { dst: x, src }, fr, None);
        self.emit(&Inst::MovFI { s: fs, dst: t1, src: x }, fr, None);
        self.emit(&Inst::ShiftImm { op: Shift::Shl, s: fs, dst: t1, imm: 1 }, fr, None);
        self.emit(&Inst::ShiftImm { op: Shift::Shr, s: fs, dst: t1, imm: if double { 53 } else { 24 } }, fr, None);
        self.emit(&Inst::CmpImm { s: fs, a: t1, imm: if double { 1075 } else { 150 } }, fr, None);
        self.emit(&Inst::MovF { dst, src: x }, fr, None);
        let large = self.jcc8(Cc::Ae);
        let rounded = if op == UnOp::FRound {
            let p =
                if double { f64::from_bits(0.5f64.to_bits() - 1) } else { f32::from_bits(0.5f32.to_bits() - 1) as f64 };
            self.emit(&Inst::MovF { dst: t2, src: x }, fr, None);
            self.emit(&Inst::FPool { op: Sse::ANDPS, dst: t2, src: None, mask: Asm::sign_mask(double) }, fr, None);
            self.emit(&Inst::FPool { op: Sse::ORPS, dst: t2, src: None, mask: scalar(p) }, fr, None);
            self.emit(&Inst::FAlu { op: FOp::Add, double, dst: t2, src: x }, fr, None);
            t2
        } else {
            x
        };
        if matches!(op, UnOp::FRint | UnOp::FNearest) {
            // cvtsd2si t1, x
            let cvt = Sse { w: true, ..Sse::of(Asm::fp(double), 0x2d) };
            if self.vex {
                self.vex_op(cvt, t1, None, xmm(rounded));
            } else {
                self.sse(Asm::fp(double), 0x2d, true, t1, xmm(rounded));
            }
        } else {
            self.emit(&Inst::CvtFI { double, s: Size::Q, dst: t1, src: rounded }, fr, None);
        }
        self.emit(&Inst::CvtIF { double, s: Size::Q, dst, src: t1 }, fr, None);
        if matches!(op, UnOp::FFloor | UnOp::FCeil) {
            let (a, b, step) = if op == UnOp::FFloor { (dst, x, FOp::Sub) } else { (x, dst, FOp::Add) };
            self.emit(&Inst::Ucomi { double, a, b }, fr, None);
            let exact = self.jcc8(Cc::Be);
            let op = Sse::of(Asm::fp(double), step as u8);
            self.emit(&Inst::FPool { op, dst, src: None, mask: scalar(1.0) }, fr, None);
            self.here8(exact);
        }
        // The sign of x.
        self.emit(&Inst::FPool { op: Sse::ANDPS, dst: x, src: None, mask: Asm::sign_mask(double) }, fr, None);
        self.emit(&Inst::Sse { op: Sse::ORPS, dst, src: x, imm: None }, fr, None);
        self.here8(large);
    }

    /// `dst = src as iN/uN`, as Rust defines it. t2: XMM.
    #[allow(clippy::too_many_arguments)]
    fn f_to_i_sat(&mut self, double: bool, signed: bool, bits: u32, dst: Reg, src: Reg, t2: Reg, fr: &Frame) {
        let (min, max): (i64, u64) = if signed {
            (i64::MIN >> (64 - bits), (1u64 << (bits - 1)) - 1)
        } else {
            (0, if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 })
        };
        // The bounds as floats: below `lo` gives min, at or above `hi` gives max.
        let lo = min as f64;
        let hi = if bits == 64 && !signed { 18446744073709551616.0 } else { max as f64 + 1.0 };
        let float_bits = |x: f64| if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
        // `ucomisd a, x`, x after the code.
        let compare = |asm: &mut Asm, a: Reg, x: f64| {
            let inst = Inst::UcomiMem { double, a, base: Reg::phys(RIP), index: None, off: 0 };
            asm.emit(&Inst::AtConst { bits: float_bits(x), inst: Box::new(inst) }, fr, None)
        };
        let mut ends = vec![];
        // NaN: 0.
        self.emit(&Inst::MovImm { dst, imm: 0 }, fr, None);
        self.emit(&Inst::Ucomi { double, a: src, b: src }, fr, None);
        ends.push(self.jcc8(Cc::P));
        // src < lo: min.
        self.emit(
            &Inst::MovImm { dst, imm: min as u64 & if bits == 64 { u64::MAX } else { (1 << bits) - 1 } },
            fr,
            None,
        );
        compare(self, src, lo);
        ends.push(self.jcc8(Cc::B));
        // src >= hi: max.
        self.emit(&Inst::MovImm { dst, imm: max }, fr, None);
        compare(self, src, hi);
        ends.push(self.jcc8(Cc::Ae));
        // In range: truncate.
        if !signed && bits == 64 {
            // Above 2^63: subtract 2^63 first, set the top bit after.
            const HALF: f64 = 9223372036854775808.0;
            let load = Inst::LoadF { double, dst: t2, base: Reg::phys(RIP), index: None, off: 0 };
            self.emit(&Inst::AtConst { bits: float_bits(HALF), inst: Box::new(load) }, fr, None);
            self.emit(&Inst::Ucomi { double, a: src, b: t2 }, fr, None);
            let small = self.jcc8(Cc::B);
            self.emit(&Inst::FAlu { op: FOp::Sub, double, dst: t2, src }, fr, None); // t2 = 2^63 - src
            self.emit(&Inst::CvtFI { double, s: Size::Q, dst, src: t2 }, fr, None); // dst = 2^63 - src
            self.emit(&Inst::Neg { s: Size::Q, dst }, fr, None); // src - 2^63
            self.rr(None, true, &[0x0f, 0xba], Reg::phys(5), dst, false); // bts dst, 63
            self.b(63);
            ends.push(self.jmp8());
            self.here8(small);
        }
        self.emit(&Inst::CvtFI { double, s: Size::Q, dst, src }, fr, None);
        if bits < 64 {
            self.emit(&Inst::Mov { s: Size::D, dst, src: dst }, fr, None);
            if bits < 32 {
                let from = if bits == 8 { Size::B } else { Size::W };
                self.emit(&Inst::Ext { signed: false, from, dst, src: dst }, fr, None);
            }
        }
        for e in ends {
            self.here8(e);
        }
    }

    /// `n` bytes of NOPs: the forms of 1 to 9 bytes the manuals of Intel
    /// and AMD recommend (`nop`, `66 nop`, `nop dword [...]` of 3 to 9
    /// bytes), the longest first.
    pub fn nops(&mut self, mut n: usize) {
        const NOPS: [&[u8]; 9] = [
            &[0x90],
            &[0x66, 0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x1f, 0x40, 0x00],
            &[0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        while n > 0 {
            let k = n.min(NOPS.len());
            self.code.extend_from_slice(NOPS[k - 1]);
            n -= k;
        }
    }

    /// The start of block `bi`: at a multiple of 16 bytes if it is the head
    /// of a loop (see [`ryvex_codegen::layout`]).
    pub fn start_block(&mut self, bi: usize, head: bool) {
        if head {
            self.nops(layout::padding(self.code.len(), 16));
        }
        self.block_at[bi] = self.code.len();
    }

    /// Emits `insts[i]`, an instruction of a block whose next one in the
    /// code is `next_block`. With `branches`, a jump, or a comparison that
    /// the processor fuses with the conditional jump after it, that would
    /// cross a boundary of 32 bytes or end on one starts at that boundary
    /// (the JCC erratum of Skylake), the boundaries counted from the start
    /// of the function, which is then aligned to 32 bytes. Off by default
    /// (see [`ryvex_codegen::layout`]): the NOPs are run with the block, on
    /// every turn of a loop.
    pub fn emit_in_block(
        &mut self,
        insts: &[Inst],
        i: usize,
        frame: &Frame,
        next_block: Option<usize>,
        branches: bool,
    ) {
        if branches {
            let n = match &insts[i..] {
                [
                    Inst::Cmp { .. } | Inst::CmpImm { .. } | Inst::Test { .. } | Inst::TestImm { .. },
                    Inst::Jcc { .. },
                    ..,
                ] => 2,
                [Inst::Jcc { .. } | Inst::Jmp { .. }, ..] => 1,
                _ => 0,
            };
            if n > 0 {
                // Their length, wherever they are: that of the comparison,
                // and the jump has the form this writing gives it.
                let mut probe = Asm::new(self.block_at.len());
                probe.vex = self.vex;
                for inst in &insts[i..i + n - 1] {
                    probe.emit(inst, frame, next_block);
                }
                let len = probe.code.len() + self.jump_len(&insts[i + n - 1], next_block);
                if layout::crosses(self.code.len(), len, 32) {
                    self.nops(layout::padding(self.code.len(), 32));
                }
            }
        }
        self.emit(&insts[i], frame, next_block);
    }

    /// Patches the jumps once every block has its place; if a short jump
    /// does not reach, gives [`Asm::long`] for the function to be written
    /// again, with that jump long, and patches nothing.
    pub fn finish(&mut self) -> Result<(), Vec<bool>> {
        let rel = |f: &Fixup, block_at: &[usize]| block_at[f.block] as i64 - (f.at as i64 + if f.long { 4 } else { 1 });
        let far: Vec<usize> = (self.fixups.iter())
            .filter(|f| !f.long && i8::try_from(rel(f, &self.block_at)).is_err())
            .map(|f| f.jump)
            .collect();
        if !far.is_empty() {
            let mut long = std::mem::take(&mut self.long);
            long.resize(self.jumps.max(long.len()), false);
            for j in far {
                long[j] = true;
            }
            return Err(long);
        }
        for f in &self.fixups {
            let rel = rel(f, &self.block_at);
            if f.long {
                self.code[f.at..f.at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
            } else {
                self.code[f.at] = rel as i8 as u8;
            }
        }
        // The pool after the code, past `int3`s to a multiple of 16.
        if !self.pool.is_empty() {
            let start = self.code.len().next_multiple_of(16);
            self.code.resize(start, 0xcc);
            for c in &self.pool {
                self.code.extend_from_slice(c);
            }
            for &(at, k) in &self.pool_refs {
                let rel = (start + 16 * k) as i64 - (at as i64 + 4);
                self.code[at..at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
            }
        }
        if !self.floats.is_empty() {
            let start = self.code.len().next_multiple_of(8);
            self.code.resize(start, 0xcc);
            for c in &self.floats {
                self.code.extend_from_slice(&c.to_le_bytes());
            }
            for &(at, k) in &self.float_refs {
                let rel = (start + 8 * k) as i64 - (at as i64 + 4);
                self.code[at..at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
            }
        }
        // The tables of jumps, at multiples of 4.
        for (number, blocks) in &self.tables {
            let start = self.code.len().next_multiple_of(4);
            self.code.resize(start, 0xcc);
            for &b in blocks.iter() {
                let rel = self.block_at[b] as i64 - start as i64;
                self.code.extend_from_slice(&(rel as i32).to_le_bytes());
            }
            for &(at, _) in self.table_refs.iter().filter(|r| r.1 == *number) {
                let rel = start as i64 - (at as i64 + 4);
                self.code[at..at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(inst: Inst) -> Vec<u8> {
        let mut asm = Asm::new(0);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        asm.emit(&inst, &frame, None);
        asm.code
    }

    /// The operations on a value in a spill slot, in the slot itself, are
    /// those of the same value read into a register first; and those that
    /// would leave the high half of the slot, or read more than it holds,
    /// are none.
    #[test]
    fn operations_on_spill_slots() {
        let (a, v) = (Reg::phys(0), Reg::virt(3));
        let frame = Frame {
            slot_offsets: vec![-64],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 64,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let code = |inst: &Inst| {
            let mut asm = Asm::new(0);
            asm.emit(inst, &frame, None);
            asm.code
        };
        let there = |inst: Inst| in_slot(&inst, v, 1, false).map(|i| (code(&i), slot_changed(&i)));
        let (d, q) = (Size::D, Size::Q);
        // add eax, [rbp - 16]; add [rbp - 16], rax
        assert_eq!(there(Inst::Alu { op: Alu::Add, s: d, dst: a, src: v }), Some((vec![0x03, 0x45, 0xf0], None)));
        let add = Inst::Alu { op: Alu::Add, s: q, dst: v, src: a };
        assert_eq!(there(add), Some((vec![0x48, 0x01, 0x45, 0xf0], Some(1))));
        // One of 32 bits clears the high half of a register, not of a slot.
        assert_eq!(there(Inst::Alu { op: Alu::Add, s: d, dst: v, src: a }), None);
        assert_eq!(there(Inst::AluImm { op: Alu::Add, s: d, dst: v, imm: 1 }), None);
        // But where the high half of the slot is zeros: add dword [rbp - 16],
        // eax / 1.
        let there_low = |inst: Inst| in_slot(&inst, v, 1, true).map(|i| (code(&i), slot_changed(&i)));
        let add = Inst::Alu { op: Alu::Add, s: d, dst: v, src: a };
        assert_eq!(there_low(add), Some((vec![0x01, 0x45, 0xf0], Some(1))));
        let add = Inst::AluImm { op: Alu::Add, s: d, dst: v, imm: 1 };
        assert_eq!(there_low(add), Some((vec![0x83, 0x45, 0xf0, 1], Some(1))));
        assert_eq!(there_low(Inst::AluImm { op: Alu::Add, s: Size::W, dst: v, imm: 1 }), None);
        assert_eq!(there(Inst::Alu { op: Alu::Add, s: q, dst: v, src: v }), None);
        // add qword [rbp - 16], 1
        let add = Inst::AluImm { op: Alu::Add, s: q, dst: v, imm: 1 };
        assert_eq!(there(add), Some((vec![0x48, 0x83, 0x45, 0xf0, 1], Some(1))));
        // cmp eax, [rbp - 16]; cmp [rbp - 16], eax: the order stays.
        assert_eq!(there(Inst::Cmp { s: d, a, b: v }), Some((vec![0x3b, 0x45, 0xf0], None)));
        assert_eq!(there(Inst::Cmp { s: d, a: v, b: a }), Some((vec![0x39, 0x45, 0xf0], None)));
        assert_eq!(there(Inst::Cmp { s: d, a: v, b: v }), None);
        // cmp dword [rbp - 16], 5; and with 0 for a test with itself.
        assert_eq!(there(Inst::CmpImm { s: d, a: v, imm: 5 }), Some((vec![0x83, 0x7d, 0xf0, 5], None)));
        assert_eq!(there(Inst::Test { s: d, a: v, b: v }), Some((vec![0x83, 0x7d, 0xf0, 0], None)));
        assert_eq!(there(Inst::Test { s: d, a: v, b: a }), None);
        // imul eax, [rbp - 16]
        assert_eq!(there(Inst::Imul { s: d, dst: a, src: v }), Some((vec![0x0f, 0xaf, 0x45, 0xf0], None)));
        // movslq rax, [rbp - 16] / movsx eax, byte [rbp - 16] / movzx eax,
        // word [rbp - 16]
        let ext = Inst::Ext { signed: true, from: d, dst: a, src: v };
        assert_eq!(there(ext), Some((vec![0x48, 0x63, 0x45, 0xf0], None)));
        assert_eq!(there(Inst::ExtD { from: Size::B, dst: a, src: v }), Some((vec![0x0f, 0xbe, 0x45, 0xf0], None)));
        let ext = Inst::Ext { signed: false, from: Size::W, dst: a, src: v };
        assert_eq!(there(ext), Some((vec![0x0f, 0xb7, 0x45, 0xf0], None)));
        // imul eax, [rbp - 16], 7
        let by = Inst::ImulImm { s: d, dst: a, src: v, imm: 7 };
        assert_eq!(there(by), Some((vec![0x6b, 0x45, 0xf0, 7], None)));
        assert_eq!(there(Inst::ImulImm { s: d, dst: v, src: v, imm: 7 }), None);
        // addsd xmm0, [rbp - 16]
        let x = Reg::phys(XMM0);
        let add = Inst::FAlu { op: FOp::Add, double: true, dst: x, src: v };
        assert_eq!(there(add), Some((vec![0xf2, 0x0f, 0x58, 0x45, 0xf0], None)));
        assert_eq!(there(Inst::Mov { s: q, dst: a, src: v }), None);
    }

    /// The registers whose high halves are zeros: written by operations of
    /// 32 bits, unsigned loads and copies of such registers, whichever comes
    /// first.
    #[test]
    fn registers_of_low_halves() {
        let r = |n| Reg::virt(n);
        let (d, q) = (Size::D, Size::Q);
        let insts = vec![
            // 0 and 1 copy each other; 2 copies 3, an argument.
            Inst::Mov { s: q, dst: r(0), src: r(1) },
            Inst::Mov { s: q, dst: r(2), src: r(3) },
            Inst::Mov { s: q, dst: r(3), src: Reg::phys(RDI) },
            Inst::Load { s: d, dst: r(1), base: r(3), index: None, off: 0 },
            Inst::AluImm { op: Alu::Add, s: d, dst: r(1), imm: -1 },
            Inst::Mov { s: q, dst: r(1), src: r(0) },
            // The operation clears the high half of a register, not of a slot.
            Inst::AluImm { op: Alu::Add, s: d, dst: r(2), imm: 1 },
            Inst::MovImm { dst: r(4), imm: 0xffff_ffff },
            Inst::MovImm { dst: r(5), imm: 1 << 32 },
            Inst::Ext { signed: true, from: d, dst: r(6), src: r(0) },
            Inst::Load { s: d, dst: r(7), base: r(3), index: None, off: 0 },
            Inst::AluImm { op: Alu::Add, s: q, dst: r(7), imm: 1 },
        ];
        let blocks = [VBlock { insts, succs: vec![], marks: vec![] }];
        assert_eq!(low_only(&blocks, 8), [true, true, false, false, true, false, false, false]);
    }

    /// What reads and writes a variable reaches it from the frame, with an
    /// index too; an address that something else writes, or a value that is
    /// stored, stays.
    #[test]
    fn variables_are_reached_from_the_frame() {
        let (p, w, x, y) = (Reg::virt(0), Reg::virt(1), Reg::virt(2), Reg::virt(3));
        let at = FrameRef::Slot(0);
        let load = |base| Inst::Load { s: Size::D, dst: x, base, index: None, off: 4 };
        let store = Inst::Store { s: Size::Q, src: p, base: p, index: Some((x, 8)), off: 8 };
        let insts = vec![
            Inst::LeaFrame { dst: p, at },
            Inst::LeaFrame { dst: w, at },
            Inst::AluImm { op: Alu::Add, s: Size::Q, dst: w, imm: 8 },
            load(p),
            store,
            load(w),
            // The address of one variable or of another.
            Inst::LeaFrame { dst: y, at },
            Inst::LeaFrame { dst: y, at: FrameRef::Slot(1) },
            load(y),
        ];
        let mut blocks = vec![VBlock { insts, succs: vec![], marks: vec![] }];
        frame_operands(&mut blocks);
        let insts = &mut blocks[0].insts;
        assert!(
            matches!(&insts[3], Inst::AtFrame { at: FrameRef::Slot(0), inst } if matches!(**inst, Inst::Load { off: 4, .. }))
        );
        // The address stored and the index are still read.
        assert!(matches!(&insts[4], Inst::AtFrame { .. }));
        let mut read = vec![];
        insts[4].regs(&mut |r, a| {
            assert_eq!(a, Access::Use);
            read.push(*r)
        });
        read.sort();
        assert_eq!(read, [p, x]);
        assert!(matches!(insts[5], Inst::Load { base, .. } if base == w));
        assert!(matches!(insts[8], Inst::Load { base, .. } if base == y));
    }

    /// The instructions of BMI and BMI2, as llvm-mc writes them, and the
    /// rotations by `cl`.
    #[test]
    fn operations_on_bits_of_bmi() {
        let r = Reg::phys;
        let (d, q) = (Size::D, Size::Q);
        // andnl %ecx, %r9d, %eax; andnq %r10, %rdi, %rbx
        assert_eq!(one(Inst::Andn { s: d, dst: r(RAX), not: r(R9), src: r(RCX) }), [0xc4, 0xe2, 0x30, 0xf2, 0xc1]);
        assert_eq!(one(Inst::Andn { s: q, dst: r(RBX), not: r(RDI), src: r(R10) }), [0xc4, 0xc2, 0xc0, 0xf2, 0xda]);
        // blsrl %ecx, %eax; blsmskq %r9, %rdx; blsiq %rsi, %r12
        let lowest = |op, s, dst, src| one(Inst::LowestBit { op, s, dst: r(dst), src: r(src) });
        assert_eq!(lowest(LowestBit::Clear, d, RAX, RCX), [0xc4, 0xe2, 0x78, 0xf3, 0xc9]);
        assert_eq!(lowest(LowestBit::Mask, q, RDX, R9), [0xc4, 0xc2, 0xe8, 0xf3, 0xd1]);
        assert_eq!(lowest(LowestBit::Keep, q, R12, RSI), [0xc4, 0xe2, 0x98, 0xf3, 0xde]);
        // rorxl $25, %edi, %eax; rorxq $3, %r11, %r8
        let rorx = |s, dst, src, imm| one(Inst::RorX { s, dst: r(dst), src: r(src), imm });
        assert_eq!(rorx(d, RAX, RDI, 25), [0xc4, 0xe3, 0x7b, 0xf0, 0xc7, 0x19]);
        assert_eq!(rorx(q, R8, R11, 3), [0xc4, 0x43, 0xfb, 0xf0, 0xc3, 0x03]);
        // shlxq %rsi, %rdi, %rax; shrxl %r9d, %r10d, %r11d; sarxq %rcx, %rdx, %rbx
        let by = |op, s, dst, src, count| one(Inst::ShiftX { op, s, dst: r(dst), src: r(src), count: r(count) });
        assert_eq!(by(Shift::Shl, q, RAX, RDI, RSI), [0xc4, 0xe2, 0xc9, 0xf7, 0xc7]);
        assert_eq!(by(Shift::Shr, d, R11, R10, R9), [0xc4, 0x42, 0x33, 0xf7, 0xda]);
        assert_eq!(by(Shift::Sar, q, RBX, RDX, RCX), [0xc4, 0xe2, 0xf2, 0xf7, 0xda]);
        // rorl %cl, %edx; rolq %cl, %r9
        assert_eq!(one(Inst::Shift { op: Shift::Ror, s: d, dst: r(RDX) }), [0xd3, 0xca]);
        assert_eq!(one(Inst::Shift { op: Shift::Rol, s: q, dst: r(R9) }), [0x49, 0xd3, 0xc1]);
    }

    /// A zero before a rotation keeps the flags that a jump reads after it:
    /// `rol` writes two of them only, where a shift writes all.
    #[test]
    fn a_rotation_leaves_the_flags_alive() {
        let r = Reg::phys(0);
        for (op, dies) in [(Shift::Rol, false), (Shift::Shl, true), (Shift::Shr, true), (Shift::Sar, true)] {
            let insts = vec![
                Inst::CmpImm { s: Size::D, a: r, imm: 3 },
                Inst::MovImmKeepFlags { dst: r, imm: 0 },
                Inst::ShiftImm { op, s: Size::D, dst: r, imm: 7 },
            ];
            let mut blocks = vec![VBlock { insts, succs: vec![], marks: vec![] }];
            zeros_by_xor(&mut blocks);
            assert_eq!(matches!(blocks[0].insts[1], Inst::MovImm { imm: 0, .. }), dies, "{op:?}");
        }
    }

    /// `cmp edi, esi; jl; cmp edi, esi; jg`: the second is left out where the
    /// flags of the first are there, and a zero written between keeps them.
    #[test]
    fn a_comparison_is_made_once() {
        let r = Reg::phys;
        let cmp = |a, b| Inst::Cmp { s: Size::D, a: r(a), b: r(b) };
        let jump = |cc, target| Inst::Jcc { cc, target };
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        let zero = Inst::MovImm { dst: r(RAX), imm: 0 };
        let first = || block(vec![cmp(RDI, RSI), jump(Cc::L, 2), Inst::Jmp { target: 1 }], vec![2, 1]);
        // Whether the comparison at the end of `insts`, in the block the
        // jump goes on to, is left out.
        let left_out = |insts: Vec<Inst>, from: VBlock<Inst>, more: &[usize]| {
            let at = insts.len() - 1;
            let then = block(insts, vec![2]);
            let mut all = vec![from, then, block(vec![], more.to_vec())];
            ryvex_codegen::flags::repeated_comparisons(&mut all);
            zeros_by_xor(&mut all);
            let gone = !matches!(all[1].insts[at], Inst::Cmp { .. });
            let zeros = all[1].insts.iter().any(|i| matches!(i, Inst::MovImm { imm: 0, .. }));
            (gone, zeros)
        };
        let copy = Inst::Mov { s: Size::Q, dst: r(RDX), src: r(RDI) };
        assert_eq!(left_out(vec![cmp(RDI, RSI)], first(), &[]), (true, false));
        assert_eq!(left_out(vec![copy.clone(), cmp(RDI, RSI)], first(), &[]), (true, false));
        // One of others, or after what writes one of its registers or the
        // flags, or where another block goes too.
        let other = Inst::Mov { s: Size::Q, dst: r(RDI), src: r(RDX) };
        let sum = Inst::Alu { op: Alu::Add, s: Size::D, dst: r(RDX), src: r(RDI) };
        for insts in [vec![cmp(RSI, RDI)], vec![other, cmp(RDI, RSI)], vec![sum, cmp(RDI, RSI)]] {
            assert_eq!(left_out(insts, first(), &[]), (false, false));
        }
        assert_eq!(left_out(vec![cmp(RDI, RSI)], first(), &[1]), (false, false));
        let twice = vec![cmp(RDI, RSI), jump(Cc::L, 1), cmp(RDX, RSI), jump(Cc::E, 2), Inst::Jmp { target: 1 }];
        assert_eq!(left_out(vec![cmp(RDX, RSI)], block(twice, vec![1, 2]), &[]), (false, false));
        // The zero keeps the flags, which what follows reads.
        let insts = vec![zero, cmp(RDI, RSI), Inst::Setcc { cc: Cc::G, dst: r(RAX), clear: false }];
        let mut all = vec![first(), block(insts, vec![]), block(vec![], vec![])];
        ryvex_codegen::flags::repeated_comparisons(&mut all);
        zeros_by_xor(&mut all);
        assert_eq!(all[1].insts[0], Inst::MovImmKeepFlags { dst: r(RAX), imm: 0 });
        assert!(matches!(all[1].insts[1], Inst::Mov { .. }));
    }

    /// The floats a function reads are after its code, at a multiple of 8,
    /// each once: `movsd xmm1, [rip + 28]` / `mulsd xmm9, [rip + 19]` /
    /// `ucomiss xmm1, [rip + 20]`, and `vaddsd xmm1, xmm2, [rip + c]`.
    #[test]
    fn floats_after_the_code() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let (base, index, off) = (Reg::phys(RIP), None, 0);
        let x = |n: u8| Reg::phys(XMM0 + n);
        let at = |bits: u64, inst: Inst| Inst::AtConst { bits, inst: Box::new(inst) };
        let (half, one) = (0.5f64.to_bits(), u64::from(1f32.to_bits()));
        let load = at(half, Inst::LoadF { double: true, dst: x(1), base, index, off });
        assert!(load.remat().is_some() && load.remat_single());
        let mul = at(half, Inst::FAluMem { op: FOp::Mul, double: true, dst: x(9), base, index, off });
        assert!(mul.remat().is_none());
        let mut a = Asm::new(1);
        a.emit(&load, &frame, None);
        a.emit(&mul, &frame, None);
        a.emit(&at(one, Inst::UcomiMem { double: false, a: x(1), base, index, off }), &frame, None);
        a.finish().unwrap();
        let mut code = vec![0xf2, 0x0f, 0x10, 0x0d, 16, 0, 0, 0];
        code.extend([0xf2, 0x44, 0x0f, 0x59, 0x0d, 7, 0, 0, 0]);
        code.extend([0x0f, 0x2e, 0x0d, 8, 0, 0, 0]);
        assert_eq!(a.code[..24], code);
        assert_eq!(a.code[24..], [half.to_le_bytes(), one.to_le_bytes()].concat());
        let mut a = Asm::new(1);
        a.vex = true;
        let add = Inst::VFAluMem { op: FOp::Add, double: true, dst: x(1), a: x(2), base, index, off };
        a.emit(&at(half, add), &frame, None);
        a.finish().unwrap();
        assert_eq!(a.code[..8], [0xc5, 0xeb, 0x58, 0x0d, 0, 0, 0, 0]);
        assert_eq!(a.code[8..], half.to_le_bytes());
    }

    /// A table of jumps is after the code, at a multiple of 4, each entry
    /// the distance of a block from the table.
    #[test]
    fn tables_of_jumps() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let mut a = Asm::new(2);
        let (r9, r10, r11) = (Reg::phys(9), Reg::phys(10), Reg::phys(11));
        a.emit(&Inst::TableAddr { dst: r10, table: 0 }, &frame, None);
        a.emit(&Inst::TableLoad { dst: r11, base: r10, index: r9 }, &frame, None);
        a.emit(&Inst::TableJmp { to: r11, table: 0, targets: [0, 1, 0].into() }, &frame, None);
        a.block_at[1] = a.code.len();
        a.emit(&Inst::Ud2, &frame, None);
        a.finish().unwrap();
        // lea r10, [rip + 9]; movsxd r11, [r10 + r9*4]; jmp r11; ud2
        let code = [0x4c, 0x8d, 0x15, 0x09, 0, 0, 0, 0x4f, 0x63, 0x1c, 0x8a, 0x41, 0xff, 0xe3, 0x0f, 0x0b];
        assert_eq!(a.code[..16], code);
        let entry = |i: usize| i32::from_le_bytes(a.code[16 + 4 * i..20 + 4 * i].try_into().unwrap());
        assert_eq!((entry(0), entry(1), entry(2)), (-16, -2, -16));
    }

    /// The NOPs of every length are the forms of the manuals, of 9 bytes at
    /// most each; a head of a loop starts at a multiple of 16.
    #[test]
    fn nops_and_heads_of_loops() {
        for n in 0..40 {
            let mut asm = Asm::new(1);
            asm.nops(n);
            assert_eq!(asm.code.len(), n);
            let mut at = 0;
            while at < n {
                let len = match asm.code[at..] {
                    [0x90, ..] => 1,
                    [0x66, 0x90, ..] => 2,
                    [0x0f, 0x1f, 0x00, ..] => 3,
                    [0x0f, 0x1f, 0x40, ..] => 4,
                    [0x0f, 0x1f, 0x44, ..] => 5,
                    [0x66, 0x0f, 0x1f, 0x44, ..] => 6,
                    [0x0f, 0x1f, 0x80, ..] => 7,
                    [0x0f, 0x1f, 0x84, ..] => 8,
                    [0x66, 0x0f, 0x1f, 0x84, ..] => 9,
                    _ => panic!("{n}: {:x?}", asm.code),
                };
                at += len;
            }
            assert_eq!(at, n);
            asm.start_block(0, true);
            assert_eq!(asm.block_at[0] % 16, 0);
            assert!(asm.block_at[0] - n < 16);
        }
    }

    /// With `branches`, a comparison and its conditional jump, or a jump
    /// alone, never cross a boundary of 32 bytes nor end on one; without, they
    /// are where the code before puts them.
    #[test]
    fn jumps_off_the_boundaries_of_32_bytes() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let r = Reg::phys;
        let pair = [Inst::Cmp { s: Size::Q, a: r(R8), b: r(RCX) }, Inst::Jcc { cc: Cc::B, target: 0 }];
        let jump = [Inst::Jmp { target: 0 }];
        for before in 0..64 {
            for insts in [&pair[..], &jump[..]] {
                for (branches, long) in [(false, false), (true, false), (false, true), (true, true)] {
                    let mut asm = Asm::new(1);
                    asm.long = vec![long];
                    asm.nops(before);
                    for i in 0..insts.len() {
                        asm.emit_in_block(insts, i, &frame, None, branches);
                    }
                    let len = match (insts.len(), long) {
                        (2, false) => 3 + 2,
                        (2, true) => 3 + 6,
                        (_, false) => 2,
                        (_, true) => 5,
                    };
                    let start = asm.code.len() - len;
                    if branches {
                        assert!(!layout::crosses(start, len, 32), "{before} {insts:?}");
                    } else {
                        assert_eq!(start, before);
                    }
                }
            }
        }
    }

    /// A jump to a block takes the short form when it reaches (-128 to 127
    /// bytes after its end), else the long one, after one more writing; a
    /// jump that grows may make another one grow.
    #[test]
    fn short_jumps_where_they_reach() {
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        // Block 0: `jmp` to block 2 (forward), block 1: `gap` bytes of NOPs,
        // then `jne` back to block 0; block 2: `ret`.
        let write = |gap: usize, long: Vec<bool>| {
            let mut asm = Asm::new(3);
            asm.long = long;
            asm.start_block(0, false);
            asm.emit(&Inst::Jmp { target: 2 }, &frame, None);
            asm.start_block(1, false);
            asm.nops(gap);
            asm.emit(&Inst::Jcc { cc: Cc::Ne, target: 0 }, &frame, None);
            asm.start_block(2, false);
            asm.emit(&Inst::Ud2, &frame, None);
            let done = asm.finish();
            (asm, done)
        };
        let relax = |gap: usize| {
            let mut long = vec![];
            for writings in 1.. {
                match write(gap, long) {
                    (asm, Ok(())) => return (asm.code, writings),
                    (_, Err(longer)) => long = longer,
                }
            }
            unreachable!()
        };
        // jmp +gap+2 (eb), jne -(gap+4) (75).
        let (code, writings) = relax(124);
        assert_eq!(writings, 1);
        assert_eq!((code[0], code[1], code[126], code[127]), (0xeb, 126, 0x75, (-128i8) as u8));
        // The jump back no longer reaches, nor then the one forward:
        // jne rel32 (0f 85), then jmp rel32 (e9).
        let (code, writings) = relax(125);
        assert_eq!(writings, 3, "{code:x?}");
        let jne = 5 + 125;
        assert_eq!(code[..5], [0xe9, 131, 0, 0, 0]);
        assert_eq!(code[jne..jne + 6], [0x0f, 0x85, 0x78, 0xff, 0xff, 0xff]);
        // jmp +125: short, jne -129 long.
        let (code, writings) = relax(123);
        assert_eq!((writings, code[0], code[1], code[125]), (1, 0xeb, 125, 0x75));
    }

    /// The jumps inside the pseudo-instructions are short, and reach.
    #[test]
    fn conversions_with_short_jumps() {
        let r = Reg::phys;
        for double in [false, true] {
            for signed in [false, true] {
                for bits in [8, 16, 32, 64] {
                    let code =
                        one(Inst::FToISat { double, signed, bits, dst: r(R15), src: r(XMM0 + 13), t2: r(XMM0 + 15) });
                    assert!(code.len() < 140, "{double} {signed} {bits}: {}", code.len());
                }
            }
            for op in ryvex_ir::UnOp::ROUNDINGS {
                let code = one(Inst::RoundSse2 {
                    op,
                    double,
                    dst: r(XMM0 + 12),
                    src: r(XMM0 + 13),
                    t1: r(R11),
                    t2: r(XMM0 + 14),
                    t3: r(XMM0 + 15),
                });
                assert!(code.len() < 120, "{op} {double}: {}", code.len());
            }
            let code = one(Inst::CvtU64F { double, dst: r(XMM0 + 9), src: r(R12), tmp: r(R11) });
            assert!(!code.windows(2).any(|w| w == [0x0f, 0x80 + Cc::S as u8]), "{code:x?}");
        }
    }

    /// The encodings llvm-mc gives (with a displacement of one byte where
    /// it gives none: `[rax + 0]`).
    #[test]
    fn encodings_of_lea_multiplications_and_stores_of_constants() {
        let r = Reg::phys;
        let lea = |s, dst, base, index, disp| one(Inst::Lea { s, dst: r(dst), base: r(base), index, disp });
        // lea rax, [r13 + r12 * 8]
        assert_eq!(lea(Size::Q, RAX, R13, Some((r(R12), 8)), 0), [0x4b, 0x8d, 0x44, 0xe5, 0x00]);
        // lea ecx, [rsp + rax]
        assert_eq!(lea(Size::D, RCX, RSP, Some((r(RAX), 1)), 0), [0x8d, 0x0c, 0x04]);
        // lea r10, [rbp - 300]
        assert_eq!(lea(Size::Q, R10, RBP, None, -300), [0x4c, 0x8d, 0x95, 0xd4, 0xfe, 0xff, 0xff]);
        // test, bt: as llvm-mc writes them.
        let test = |s, a, imm| one(Inst::TestImm { s, a: r(a), imm });
        assert_eq!(test(Size::B, RAX, 8), [0xa8, 8]);
        assert_eq!(test(Size::B, RDI, 8), [0x40, 0xf6, 0xc7, 8]);
        assert_eq!(test(Size::B, RBX, 0x80), [0xf6, 0xc3, 0x80]);
        assert_eq!(test(Size::B, R9, 0xff), [0x41, 0xf6, 0xc1, 0xff]);
        assert_eq!(test(Size::D, RAX, 0x100), [0xa9, 0, 1, 0, 0]);
        assert_eq!(test(Size::D, RDI, i32::MIN), [0xf7, 0xc7, 0, 0, 0, 0x80]);
        assert_eq!(test(Size::D, R12, 0x12345), [0x41, 0xf7, 0xc4, 0x45, 0x23, 1, 0]);
        assert_eq!(test(Size::Q, RAX, -4096), [0x48, 0xa9, 0, 0xf0, 0xff, 0xff]);
        assert_eq!(test(Size::Q, RSI, i32::MIN), [0x48, 0xf7, 0xc6, 0, 0, 0, 0x80]);
        assert_eq!(test(Size::Q, R8, i32::MAX), [0x49, 0xf7, 0xc0, 0xff, 0xff, 0xff, 0x7f]);
        assert_eq!(one(Inst::Bt { a: r(RAX), bit: 40 }), [0x48, 0x0f, 0xba, 0xe0, 40]);
        // bt rax, rcx / bt r9d, edx
        assert_eq!(one(Inst::BtReg { s: Size::Q, a: r(RAX), bit: r(RCX) }), [0x48, 0x0f, 0xa3, 0xc8]);
        assert_eq!(one(Inst::BtReg { s: Size::D, a: r(R9), bit: r(RDX) }), [0x41, 0x0f, 0xa3, 0xd1]);
        assert_eq!(one(Inst::Bt { a: r(R15), bit: 32 }), [0x49, 0x0f, 0xba, 0xe7, 32]);
        // imul rax, rcx, 7 / imul r11d, r9d, -1000
        assert_eq!(one(Inst::ImulImm { s: Size::Q, dst: r(RAX), src: r(RCX), imm: 7 }), [0x48, 0x6b, 0xc1, 0x07]);
        assert_eq!(
            one(Inst::ImulImm { s: Size::D, dst: r(R11), src: r(R9), imm: -1000 }),
            [0x45, 0x69, 0xd9, 0x18, 0xfc, 0xff, 0xff]
        );
        // mul r10 / imul rbx
        assert_eq!(one(Inst::MulWide { signed: false, s: Size::Q, src: r(R10) }), [0x49, 0xf7, 0xe2]);
        assert_eq!(one(Inst::MulWide { signed: true, s: Size::Q, src: r(RBX) }), [0x48, 0xf7, 0xeb]);
        // mov qword [r12 + 16], -5 / mov byte [rsi - 1], 200 / mov word [rbp + 8], 1000
        // / mov dword [rax + 0], 300000
        let store = |s, imm, base, off| one(Inst::StoreImm { s, imm, base: r(base), index: None, off });
        assert_eq!(store(Size::Q, -5, R12, 16), [0x49, 0xc7, 0x44, 0x24, 0x10, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(store(Size::B, 200, RSI, -1), [0xc6, 0x46, 0xff, 0xc8]);
        assert_eq!(store(Size::W, 1000, RBP, 8), [0x66, 0xc7, 0x45, 0x08, 0xe8, 0x03]);
        assert_eq!(store(Size::D, 300_000, RAX, 0), [0xc7, 0x00, 0xe0, 0x93, 0x04, 0x00]);
        // mov r10d, 0, which keeps the flags (not `xor`)
        assert_eq!(one(Inst::MovImmKeepFlags { dst: r(R10), imm: 0 }), [0x41, 0xba, 0, 0, 0, 0]);
    }

    /// The operations of integers with an operand in memory, as clang's
    /// assembler encodes them (with the displacement of 8 bits that this
    /// encoder gives a base without an index, also of 0): `op reg, [mem]`,
    /// `imul reg, [mem]`, `op [mem], reg` and `op [mem], imm` of every size.
    #[test]
    fn encodings_of_operations_on_memory() {
        let r = Reg::phys;
        let at = |base, index: Option<(u8, u8)>| (r(base), index.map(|(i, k)| (r(i), k)));
        let alu_mem = |op, s, dst, (base, index), off| one(Inst::AluMem { op, s, dst: r(dst), base, index, off });
        // add rax, [rcx + rdx * 8 + 16] / sub r9d, [r13] / and rsi, [rsp + 8]
        // / cmp eax, [rbx + r12 * 4 - 4]
        assert_eq!(alu_mem(Alu::Add, Size::Q, RAX, at(RCX, Some((RDX, 8))), 16), [0x48, 0x03, 0x44, 0xd1, 0x10]);
        assert_eq!(alu_mem(Alu::Sub, Size::D, R9, at(R13, None), 0), [0x45, 0x2b, 0x4d, 0x00]);
        assert_eq!(alu_mem(Alu::And, Size::Q, RSI, at(RSP, None), 8), [0x48, 0x23, 0x74, 0x24, 0x08]);
        assert_eq!(alu_mem(Alu::Cmp, Size::D, RAX, at(RBX, Some((R12, 4))), -4), [0x42, 0x3b, 0x44, 0xa3, 0xfc]);
        // imul r10, [rdi + 32] / imul ecx, [rax]
        let (base, index) = at(RDI, None);
        let inst = Inst::ImulMem { s: Size::Q, dst: r(R10), base, index, off: 32 };
        assert_eq!(one(inst), [0x4c, 0x0f, 0xaf, 0x57, 0x20]);
        let (base, index) = at(RAX, None);
        assert_eq!(one(Inst::ImulMem { s: Size::D, dst: r(RCX), base, index, off: 0 }), [0x0f, 0xaf, 0x08]);
        // imul ecx, [r12 + rdx * 4 + 8], 1000 / imul r10, [rdi], -3
        let (base, index) = at(R12, Some((RDX, 4)));
        let inst = Inst::ImulImmMem { s: Size::D, dst: r(RCX), base, index, off: 8, imm: 1000 };
        assert_eq!(one(inst), [0x41, 0x69, 0x4c, 0x94, 0x08, 0xe8, 0x03, 0x00, 0x00]);
        let (base, index) = at(RDI, None);
        let inst = Inst::ImulImmMem { s: Size::Q, dst: r(R10), base, index, off: 0, imm: -3 };
        assert_eq!(one(inst), [0x4c, 0x6b, 0x17, 0xfd]);
        let to_mem = |op, s, src, (base, index), off| one(Inst::AluToMem { op, s, src: r(src), base, index, off });
        // add [r13 + rdx * 8], rsi / or [rbp - 8], r11d / xor [rax + 2], cx
        // / sub [rdi + rsi], dl / add [rsi], sil / cmp [rax], rdi
        assert_eq!(to_mem(Alu::Add, Size::Q, RSI, at(R13, Some((RDX, 8))), 0), [0x49, 0x01, 0x74, 0xd5, 0x00]);
        assert_eq!(to_mem(Alu::Or, Size::D, R11, at(RBP, None), -8), [0x44, 0x09, 0x5d, 0xf8]);
        assert_eq!(to_mem(Alu::Xor, Size::W, RCX, at(RAX, None), 2), [0x66, 0x31, 0x48, 0x02]);
        assert_eq!(to_mem(Alu::Sub, Size::B, RDX, at(RDI, Some((RSI, 1))), 0), [0x28, 0x14, 0x37]);
        assert_eq!(to_mem(Alu::Add, Size::B, RSI, at(RSI, None), 0), [0x40, 0x00, 0x36]);
        assert_eq!(to_mem(Alu::Cmp, Size::Q, RDI, at(RAX, None), 0), [0x48, 0x39, 0x38]);
        // The same at rbp and r13, which need a displacement, and at r12.
        assert_eq!(to_mem(Alu::Cmp, Size::Q, RDI, at(RBP, None), 0), [0x48, 0x39, 0x7d, 0x00]);
        assert_eq!(to_mem(Alu::Cmp, Size::Q, RDI, at(R13, None), 0), [0x49, 0x39, 0x7d, 0x00]);
        assert_eq!(to_mem(Alu::Cmp, Size::Q, RDI, at(R12, None), 0), [0x49, 0x39, 0x3c, 0x24]);
        let imm_to = |op, s, imm, (base, index), off| one(Inst::AluImmToMem { op, s, imm, base, index, off });
        // add qword [rbx + 8], 5 / or dword [r12 + rcx * 4], 1000
        // / and word [rax], -2 / sub word [rax], 1000 / xor byte [rdi + 3], 200
        // / cmp dword [rsi + 4], 7 / cmp qword [rdi], 100000
        assert_eq!(imm_to(Alu::Add, Size::Q, 5, at(RBX, None), 8), [0x48, 0x83, 0x43, 0x08, 0x05]);
        assert_eq!(
            imm_to(Alu::Or, Size::D, 1000, at(R12, Some((RCX, 4))), 0),
            [0x41, 0x81, 0x0c, 0x8c, 0xe8, 0x03, 0x00, 0x00]
        );
        assert_eq!(imm_to(Alu::And, Size::W, -2, at(RAX, None), 0), [0x66, 0x83, 0x20, 0xfe]);
        assert_eq!(imm_to(Alu::Sub, Size::W, 1000, at(RAX, None), 0), [0x66, 0x81, 0x28, 0xe8, 0x03]);
        assert_eq!(imm_to(Alu::Xor, Size::B, 200, at(RDI, None), 3), [0x80, 0x77, 0x03, 0xc8]);
        assert_eq!(imm_to(Alu::Cmp, Size::D, 7, at(RSI, None), 4), [0x83, 0x7e, 0x04, 0x07]);
        assert_eq!(imm_to(Alu::Cmp, Size::Q, 100_000, at(RDI, None), 0), [0x48, 0x81, 0x3f, 0xa0, 0x86, 0x01, 0x00]);
        // cmp sil, [rdi + 1] / cmp cx, [r8 + rax * 2]
        let cmp = |s, dst, (base, index), off| one(Inst::AluMem { op: Alu::Cmp, s, dst: r(dst), base, index, off });
        assert_eq!(cmp(Size::B, RSI, at(RDI, None), 1), [0x40, 0x3a, 0x77, 0x01]);
        assert_eq!(cmp(Size::W, RCX, at(R8, Some((RAX, 2))), 0), [0x66, 0x41, 0x3b, 0x0c, 0x40]);
        // test byte [rsi + 3], 128 / test dword [r9 + rcx * 4], 1000
        // / test qword [rax], -4096
        let ahead = |hint, (base, index), off| one(Inst::Prefetch { hint, base, index, off });
        assert_eq!(ahead(Hint::T0, at(RAX, None), 0), [0x0f, 0x18, 0x08]);
        assert_eq!(ahead(Hint::Nta, at(R9, Some((RCX, 4))), 64), [0x41, 0x0f, 0x18, 0x44, 0x89, 0x40]);
        assert_eq!(ahead(Hint::T1, at(RSI, None), 1), [0x0f, 0x18, 0x56, 0x01]);
        assert_eq!(ahead(Hint::T2, at(RSI, None), 1), [0x0f, 0x18, 0x5e, 0x01]);
        assert_eq!(ahead(Hint::W, at(RSI, None), 1), [0x0f, 0x0d, 0x4e, 0x01]);
        let high = Inst::HighBit { s: Size::Q, dst: Reg::phys(RAX), src: Reg::phys(R9) };
        assert_eq!(one(high), [0x49, 0x0f, 0xbd, 0xc1]);
        let test = |s, imm, (base, index), off| one(Inst::TestImmMem { s, imm, base, index, off });
        assert_eq!(test(Size::B, 128, at(RSI, None), 3), [0xf6, 0x46, 0x03, 0x80]);
        assert_eq!(test(Size::D, 1000, at(R9, Some((RCX, 4))), 0), [0x41, 0xf7, 0x04, 0x89, 0xe8, 0x03, 0x00, 0x00]);
        assert_eq!(test(Size::Q, -4096, at(RAX, None), 0), [0x48, 0xf7, 0x00, 0x00, 0xf0, 0xff, 0xff]);
    }

    /// Loads and stores at `[base + index * scale + off]`, as GNU as encodes
    /// them; rsp as an index is the base.
    #[test]
    fn encodings_of_indexed_memory_operands() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        // mov byte [rcx + rsi], 1
        let inst = Inst::StoreImm { s: Size::B, imm: 1, base: r(RCX), index: Some((r(RSI), 1)), off: 0 };
        assert_eq!(one(inst), [0xc6, 0x04, 0x31, 0x01]);
        // movzx esi, byte [rcx + r15]
        let inst = Inst::Load { s: Size::B, dst: r(RSI), base: r(RCX), index: Some((r(R15), 1)), off: 0 };
        assert_eq!(one(inst), [0x42, 0x0f, 0xb6, 0x34, 0x39]);
        // movsx r9, word [rcx + rdx * 2] / movsx ecx, byte [rbp + 1]
        let (from, to, index) = (Size::W, Size::Q, Some((r(RDX), 2)));
        let inst = Inst::LoadS { from, to, dst: r(R9), base: r(RCX), index, off: 0 };
        assert_eq!(one(inst), [0x4c, 0x0f, 0xbf, 0x0c, 0x51]);
        let inst = Inst::LoadS { from: Size::B, to: Size::D, dst: r(RCX), base: r(RBP), index: None, off: 1 };
        assert_eq!(one(inst), [0x0f, 0xbe, 0x4d, 0x01]);
        // movsx ecx, sil / movsx r8d, ax
        assert_eq!(one(Inst::ExtD { from: Size::B, dst: r(RCX), src: r(RSI) }), [0x40, 0x0f, 0xbe, 0xce]);
        assert_eq!(one(Inst::ExtD { from: Size::W, dst: r(R8), src: r(RAX) }), [0x44, 0x0f, 0xbf, 0xc0]);
        // mov [r13 + rax * 8 + 0], rdx
        let inst = Inst::Store { s: Size::Q, src: r(RDX), base: r(R13), index: Some((r(RAX), 8)), off: 0 };
        assert_eq!(one(inst), [0x49, 0x89, 0x54, 0xc5, 0x00]);
        // movsd xmm1, [rax + rbx * 8 + 16]
        let inst = Inst::LoadF { double: true, dst: x(1), base: r(RAX), index: Some((r(RBX), 8)), off: 16 };
        assert_eq!(one(inst), [0xf2, 0x0f, 0x10, 0x4c, 0xd8, 0x10]);
        // mov byte [rax + rbx], sil
        let inst = Inst::Store { s: Size::B, src: r(RSI), base: r(RAX), index: Some((r(RBX), 1)), off: 0 };
        assert_eq!(one(inst), [0x40, 0x88, 0x34, 0x18]);
        // mov dword [rsp + r9 * 4 + 300], 7
        let inst = Inst::StoreImm { s: Size::D, imm: 7, base: r(RSP), index: Some((r(R9), 4)), off: 300 };
        assert_eq!(one(inst), [0x42, 0xc7, 0x84, 0x8c, 0x2c, 0x01, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00]);
        // mov word [rbp + rcx * 2 - 8], r10w
        let inst = Inst::Store { s: Size::W, src: r(R10), base: r(RBP), index: Some((r(RCX), 2)), off: -8 };
        assert_eq!(one(inst), [0x66, 0x44, 0x89, 0x54, 0x4d, 0xf8]);
        // movss [r12 + r11], xmm9
        let inst = Inst::StoreF { double: false, src: x(9), base: r(R12), index: Some((r(R11), 1)), off: 0 };
        assert_eq!(one(inst), [0xf3, 0x47, 0x0f, 0x11, 0x0c, 0x1c]);
        // mov rax, [rcx + rsp]: [rsp + rcx]
        let inst = Inst::Load { s: Size::Q, dst: r(RAX), base: r(RCX), index: Some((r(RSP), 1)), off: 0 };
        assert_eq!(one(inst), [0x48, 0x8b, 0x04, 0x0c]);
    }

    /// The instructions of SSSE3, SSE4.1 and SSE4.2, and those of VEX, as
    /// `llvm-mc --show-encoding` encodes them.
    #[test]
    fn encodings_of_sse41_and_vex() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let sse = |op, dst, src, imm| one(Inst::Sse { op, dst, src, imm });
        let vex = |op, dst, a, src, imm| one(Inst::Vex { op, dst, a, src, imm, wide: false });
        // pmulld xmm1, xmm2 / pmulld xmm9, xmm3 / pshufb xmm0, xmm15
        assert_eq!(sse(Sse::PMULLD, x(1), x(2), None), [0x66, 0x0f, 0x38, 0x40, 0xca]);
        assert_eq!(sse(Sse::PMULLD, x(9), x(3), None), [0x66, 0x44, 0x0f, 0x38, 0x40, 0xcb]);
        assert_eq!(sse(Sse::PSHUFB, x(0), x(15), None), [0x66, 0x41, 0x0f, 0x38, 0x00, 0xc7]);
        // palignr xmm2, xmm3, 4 / pcmpeqq xmm4, xmm12 / pcmpgtq xmm10, xmm11
        assert_eq!(sse(Sse::PALIGNR, x(2), x(3), Some(4)), [0x66, 0x0f, 0x3a, 0x0f, 0xd3, 0x04]);
        assert_eq!(sse(Sse::PCMPEQQ, x(4), x(12), None), [0x66, 0x41, 0x0f, 0x38, 0x29, 0xe4]);
        assert_eq!(sse(Sse::PCMPGTQ, x(10), x(11), None), [0x66, 0x45, 0x0f, 0x38, 0x37, 0xd3]);
        // pminud xmm1, xmm2 / pmaxsb xmm3, xmm4 / pminub xmm5, xmm6
        assert_eq!(sse(Sse::PMINUD, x(1), x(2), None), [0x66, 0x0f, 0x38, 0x3b, 0xca]);
        assert_eq!(sse(Sse::PMAXSB, x(3), x(4), None), [0x66, 0x0f, 0x38, 0x3c, 0xdc]);
        assert_eq!(sse(Sse::PMINUB, x(5), x(6), None), [0x66, 0x0f, 0xda, 0xee]);
        assert_eq!(sse(Sse::PACKUSWB, x(5), x(6), None), [0x66, 0x0f, 0x67, 0xee]);
        assert_eq!(sse(Sse::PACKSSDW, x(5), x(6), None), [0x66, 0x0f, 0x6b, 0xee]);
        // pblendw xmm1, xmm9, 0xcc / blendps xmm2, xmm3, 5
        assert_eq!(sse(Sse::PBLENDW, x(1), x(9), Some(0xcc)), [0x66, 0x41, 0x0f, 0x3a, 0x0e, 0xc9, 0xcc]);
        assert_eq!(sse(Sse::BLENDPS, x(2), x(3), Some(5)), [0x66, 0x0f, 0x3a, 0x0c, 0xd3, 0x05]);
        // pextrb eax, xmm1, 15 / pextrd r10d, xmm3, 2 / pextrq rcx, xmm12, 1
        assert_eq!(sse(Sse::PEXTRB, r(RAX), x(1), Some(15)), [0x66, 0x0f, 0x3a, 0x14, 0xc8, 0x0f]);
        assert_eq!(sse(Sse::PEXTRD, r(R10), x(3), Some(2)), [0x66, 0x41, 0x0f, 0x3a, 0x16, 0xda, 0x02]);
        assert_eq!(sse(Sse::PEXTRQ, r(RCX), x(12), Some(1)), [0x66, 0x4c, 0x0f, 0x3a, 0x16, 0xe1, 0x01]);
        // pinsrb xmm2, esi, 7 / pinsrd xmm11, r9d, 3 / pinsrq xmm0, r8, 1
        assert_eq!(sse(Sse::PINSRB, x(2), r(RSI), Some(7)), [0x66, 0x0f, 0x3a, 0x20, 0xd6, 0x07]);
        assert_eq!(sse(Sse::PINSRD, x(11), r(R9), Some(3)), [0x66, 0x45, 0x0f, 0x3a, 0x22, 0xd9, 0x03]);
        assert_eq!(sse(Sse::PINSRQ, x(0), r(R8), Some(1)), [0x66, 0x49, 0x0f, 0x3a, 0x22, 0xc0, 0x01]);
        // insertps xmm1, xmm2, 0x20
        assert_eq!(sse(Sse::INSERTPS, x(1), x(2), Some(0x20)), [0x66, 0x0f, 0x3a, 0x21, 0xca, 0x20]);
        // vpmulld xmm1, xmm2, xmm3 / vpaddd xmm0, xmm1, xmm2 / vpaddd xmm8, xmm9, xmm10
        assert_eq!(vex(Sse::PMULLD, x(1), Some(x(2)), x(3), None), [0xc4, 0xe2, 0x69, 0x40, 0xcb]);
        assert_eq!(vex(Sse::PADDD, x(0), Some(x(1)), x(2), None), [0xc5, 0xf1, 0xfe, 0xc2]);
        assert_eq!(vex(Sse::PADDD, x(8), Some(x(9)), x(10), None), [0xc4, 0x41, 0x31, 0xfe, 0xc2]);
        // vpaddd xmm1, xmm12, xmm2 / vpshufd xmm3, xmm9, 0x1b / vpshufb xmm1, xmm14, xmm2
        assert_eq!(vex(Sse::PADDD, x(1), Some(x(12)), x(2), None), [0xc5, 0x99, 0xfe, 0xca]);
        assert_eq!(vex(Sse::PSHUFD, x(3), None, x(9), Some(0x1b)), [0xc4, 0xc1, 0x79, 0x70, 0xd9, 0x1b]);
        assert_eq!(vex(Sse::PSHUFB, x(1), Some(x(14)), x(2), None), [0xc4, 0xe2, 0x09, 0x00, 0xca]);
        // vpextrd eax, xmm1, 3 / vpextrq r11, xmm9, 1 / vpextrb ecx, xmm2, 5 / vpextrw edx, xmm10, 7
        assert_eq!(vex(Sse::PEXTRD, r(RAX), None, x(1), Some(3)), [0xc4, 0xe3, 0x79, 0x16, 0xc8, 0x03]);
        assert_eq!(vex(Sse::PEXTRQ, r(R11), None, x(9), Some(1)), [0xc4, 0x43, 0xf9, 0x16, 0xcb, 0x01]);
        assert_eq!(vex(Sse::PEXTRB, r(RCX), None, x(2), Some(5)), [0xc4, 0xe3, 0x79, 0x14, 0xd1, 0x05]);
        assert_eq!(vex(Sse::PEXTRW, r(RDX), None, x(10), Some(7)), [0xc4, 0xc1, 0x79, 0xc5, 0xd2, 0x07]);
        // vpinsrd xmm1, xmm2, r10d, 2 / vpinsrq xmm9, xmm9, rax, 1 / vpinsrw xmm1, xmm1, ecx, 3
        assert_eq!(vex(Sse::PINSRD, x(1), Some(x(2)), r(R10), Some(2)), [0xc4, 0xc3, 0x69, 0x22, 0xca, 0x02]);
        assert_eq!(vex(Sse::PINSRQ, x(9), None, r(RAX), Some(1)), [0xc4, 0x63, 0xb1, 0x22, 0xc8, 0x01]);
        assert_eq!(vex(Sse::PINSRW, x(1), None, r(RCX), Some(3)), [0xc5, 0xf1, 0xc4, 0xc9, 0x03]);
        // vinsertps xmm1, xmm2, xmm3, 0x30 / vpcmpgtq xmm1, xmm2, xmm3 / vcmpleps xmm1, xmm2, xmm3
        assert_eq!(vex(Sse::INSERTPS, x(1), Some(x(2)), x(3), Some(0x30)), [0xc4, 0xe3, 0x69, 0x21, 0xcb, 0x30]);
        assert_eq!(vex(Sse::PCMPGTQ, x(1), Some(x(2)), x(3), None), [0xc4, 0xe2, 0x69, 0x37, 0xcb]);
        assert_eq!(vex(Sse::CMPPS, x(1), Some(x(2)), x(3), Some(2)), [0xc5, 0xe8, 0xc2, 0xcb, 0x02]);
        // vshufps xmm4, xmm5, xmm6, 0x44 / vpbroadcastb xmm1, xmm2 / vpbroadcastw xmm9, xmm10
        assert_eq!(vex(Sse::SHUFPS, x(4), Some(x(5)), x(6), Some(0x44)), [0xc5, 0xd0, 0xc6, 0xe6, 0x44]);
        assert_eq!(vex(Sse::VPBROADCASTB, x(1), None, x(2), None), [0xc4, 0xe2, 0x79, 0x78, 0xca]);
        assert_eq!(vex(Sse::VPBROADCASTW, x(9), None, x(10), None), [0xc4, 0x42, 0x79, 0x79, 0xca]);
        // vcvtdq2ps xmm1, xmm8 / vmovss xmm1, xmm2, xmm3 / vpblendw xmm1, xmm2, xmm3, 0xf0
        assert_eq!(vex(Sse::CVTDQ2PS, x(1), None, x(8), None), [0xc4, 0xc1, 0x78, 0x5b, 0xc8]);
        assert_eq!(vex(Sse::MOVSS, x(1), Some(x(2)), x(3), None), [0xc5, 0xea, 0x10, 0xcb]);
        assert_eq!(vex(Sse::PBLENDW, x(1), Some(x(2)), x(3), Some(0xf0)), [0xc4, 0xe3, 0x69, 0x0e, 0xcb, 0xf0]);
        // vpalignr xmm1, xmm2, xmm3, 12
        assert_eq!(vex(Sse::PALIGNR, x(1), Some(x(2)), x(3), Some(12)), [0xc4, 0xe3, 0x69, 0x0f, 0xcb, 0x0c]);
        // vpslld xmm1, xmm9, 5 / vpsrlq xmm10, xmm2, 63 / vpsraw xmm3, xmm3, 2
        let shift = |op, ext, dst, src, imm| one(Inst::VexShift { op, ext, dst, src, imm, wide: false });
        assert_eq!(shift(0x72, 6, x(1), x(9), 5), [0xc4, 0xc1, 0x71, 0x72, 0xf1, 0x05]);
        assert_eq!(shift(0x73, 2, x(10), x(2), 63), [0xc5, 0xa9, 0x73, 0xd2, 0x3f]);
        assert_eq!(shift(0x71, 4, x(3), x(3), 2), [0xc5, 0xe1, 0x71, 0xe3, 0x02]);
    }

    /// The instructions of 32 bytes (AVX, AVX2), the moves of 16 bytes in the
    /// encoding of VEX of a function that uses ymm registers, and
    /// `vzeroupper`, as `llvm-mc --show-encoding` encodes them.
    #[test]
    fn encodings_of_avx_on_32_bytes() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let y = |op, dst, a, src, imm| one(Inst::Vex { op, dst, a, src, imm, wide: true });
        let shift = |op, ext, dst, src, imm| one(Inst::VexShift { op, ext, dst, src, imm, wide: true });
        // vaddps ymm1, ymm2, ymm3 / vpaddd ymm8, ymm9, ymm10 / vpmulld ymm1, ymm2, ymm11
        assert_eq!(y(Sse::ADDPS, x(1), Some(x(2)), x(3), None), [0xc5, 0xec, 0x58, 0xcb]);
        assert_eq!(y(Sse::PADDD, x(8), Some(x(9)), x(10), None), [0xc4, 0x41, 0x35, 0xfe, 0xc2]);
        assert_eq!(y(Sse::PMULLD, x(1), Some(x(2)), x(11), None), [0xc4, 0xc2, 0x6d, 0x40, 0xcb]);
        // vpslld ymm1, ymm9, 5 / vpsrlq ymm10, ymm2, 63 / vpsrad ymm1, ymm2, xmm3
        assert_eq!(shift(0x72, 6, x(1), x(9), 5), [0xc4, 0xc1, 0x75, 0x72, 0xf1, 0x05]);
        assert_eq!(shift(0x73, 2, x(10), x(2), 63), [0xc5, 0xad, 0x73, 0xd2, 0x3f]);
        assert_eq!(y(Sse::PSRAD, x(1), Some(x(2)), x(3), None), [0xc5, 0xed, 0xe2, 0xcb]);
        // vcmpleps ymm1, ymm2, ymm3 / vpcmpgtq ymm1, ymm2, ymm3
        assert_eq!(y(Sse::CMPPS, x(1), Some(x(2)), x(3), Some(2)), [0xc5, 0xec, 0xc2, 0xcb, 0x02]);
        assert_eq!(y(Sse::PCMPGTQ, x(1), Some(x(2)), x(3), None), [0xc4, 0xe2, 0x6d, 0x37, 0xcb]);
        // vpbroadcastd ymm1, xmm2 / vpbroadcastq ymm9, xmm10 / vpbroadcastb ymm1, xmm2
        assert_eq!(y(Sse::VPBROADCASTD, x(1), None, x(2), None), [0xc4, 0xe2, 0x7d, 0x58, 0xca]);
        assert_eq!(y(Sse::VPBROADCASTQ, x(9), None, x(10), None), [0xc4, 0x42, 0x7d, 0x59, 0xca]);
        assert_eq!(y(Sse::VPBROADCASTB, x(1), None, x(2), None), [0xc4, 0xe2, 0x7d, 0x78, 0xca]);
        // vbroadcastss ymm1, xmm2 / vbroadcastsd ymm3, xmm4
        assert_eq!(y(Sse::VBROADCASTSS, x(1), None, x(2), None), [0xc4, 0xe2, 0x7d, 0x18, 0xca]);
        assert_eq!(y(Sse::VBROADCASTSD, x(3), None, x(4), None), [0xc4, 0xe2, 0x7d, 0x19, 0xdc]);
        // vinsertf128 ymm1, ymm2, xmm3, 1 / vextractf128 xmm1, ymm9, 1 / vperm2f128 ymm1, ymm2, ymm3, 0x21
        assert_eq!(y(Sse::VINSERTF128, x(1), Some(x(2)), x(3), Some(1)), [0xc4, 0xe3, 0x6d, 0x18, 0xcb, 0x01]);
        assert_eq!(y(Sse::VEXTRACTF128, x(1), None, x(9), Some(1)), [0xc4, 0x63, 0x7d, 0x19, 0xc9, 0x01]);
        assert_eq!(y(Sse::VPERM2F128, x(1), Some(x(2)), x(3), Some(0x21)), [0xc4, 0xe3, 0x6d, 0x06, 0xcb, 0x21]);
        // vpermq ymm1, ymm10, 0x1b / vpermpd ymm1, ymm2, 0x4e / vpermd ymm1, ymm2, ymm3 / vpermps
        assert_eq!(y(Sse::VPERMQ, x(1), None, x(10), Some(0x1b)), [0xc4, 0xc3, 0xfd, 0x00, 0xca, 0x1b]);
        assert_eq!(y(Sse::VPERMPD, x(1), None, x(2), Some(0x4e)), [0xc4, 0xe3, 0xfd, 0x01, 0xca, 0x4e]);
        assert_eq!(y(Sse::VPERMD, x(1), Some(x(2)), x(3), None), [0xc4, 0xe2, 0x6d, 0x36, 0xcb]);
        assert_eq!(y(Sse::VPERMPS, x(1), Some(x(2)), x(3), None), [0xc4, 0xe2, 0x6d, 0x16, 0xcb]);
        // vpermilps ymm1, ymm2, 0xb1 / vblendps ymm1, ymm2, ymm3, 0xaa
        assert_eq!(y(Sse::VPERMILPS, x(1), None, x(2), Some(0xb1)), [0xc4, 0xe3, 0x7d, 0x04, 0xca, 0xb1]);
        assert_eq!(y(Sse::BLENDPS, x(1), Some(x(2)), x(3), Some(0xaa)), [0xc4, 0xe3, 0x6d, 0x0c, 0xcb, 0xaa]);
        // vandps, vorps, vxorps, vunpcklps, vunpckhps ymm1, ymm2, ymm3
        for (op, code) in
            [(Sse::ANDPS, 0x54), (Sse::ORPS, 0x56), (Sse::XORPS, 0x57), (Sse::UNPCKLPS, 0x14), (Sse::UNPCKHPS, 0x15)]
        {
            assert_eq!(y(op, x(1), Some(x(2)), x(3), None), [0xc5, 0xec, code, 0xcb]);
        }
        // vcvtdq2ps ymm1, ymm8 / vcvttps2dq ymm1, ymm2 / vpshufb ymm1, ymm14, ymm2 / vpshufd ymm3, ymm9, 0x1b
        assert_eq!(y(Sse::CVTDQ2PS, x(1), None, x(8), None), [0xc4, 0xc1, 0x7c, 0x5b, 0xc8]);
        assert_eq!(y(Sse::CVTTPS2DQ, x(1), None, x(2), None), [0xc5, 0xfe, 0x5b, 0xca]);
        assert_eq!(y(Sse::PSHUFB, x(1), Some(x(14)), x(2), None), [0xc4, 0xe2, 0x0d, 0x00, 0xca]);
        assert_eq!(y(Sse::PSHUFD, x(3), None, x(9), Some(0x1b)), [0xc4, 0xc1, 0x7d, 0x70, 0xd9, 0x1b]);
        // vpxor xmm1, xmm1, xmm1 (32 bytes of zeros) / vpcmpeqd ymm9, ymm9, ymm9
        assert_eq!(one(Inst::VZero { dst: x(1), wide: true }), [0xc5, 0xf1, 0xef, 0xc9]);
        assert_eq!(one(Inst::VOnes { dst: x(9), wide: true }), [0xc4, 0x41, 0x35, 0x76, 0xc9]);
        // vmovaps ymm1, ymm9 / vmovaps ymm9, ymm1
        assert_eq!(one(Inst::MovY { dst: x(1), src: x(9) }), [0xc5, 0x7c, 0x29, 0xc9]);
        assert_eq!(one(Inst::MovY { dst: x(9), src: x(1) }), [0xc5, 0x7c, 0x28, 0xc9]);
        // vmovups ymm1, [rax + rcx*4 + 16] / vmovups ymm12, [r13] / vmovups ymm2, [rsp + 8]
        let load = |dst, base, index, off| one(Inst::LoadY { dst, base, index, off });
        assert_eq!(load(x(1), r(RAX), Some((r(RCX), 4)), 16), [0xc5, 0xfc, 0x10, 0x4c, 0x88, 0x10]);
        assert_eq!(load(x(12), r(R13), None, 0), [0xc4, 0x41, 0x7c, 0x10, 0x65, 0x00]);
        assert_eq!(load(x(2), r(RSP), None, 8), [0xc5, 0xfc, 0x10, 0x54, 0x24, 0x08]);
        // vmovups [r9 + r10*8 - 300], ymm3
        assert_eq!(
            one(Inst::StoreY { src: x(3), base: r(R9), index: Some((r(R10), 8)), off: -300 }),
            [0xc4, 0x81, 0x7c, 0x11, 0x9c, 0xd1, 0xd4, 0xfe, 0xff, 0xff]
        );
        // The spills: vmovups ymm1, [rbp - 32] / vmovups [rbp - 64], ymm10
        assert_eq!(one(Inst::LoadFrameY { dst: x(1), at: FrameRef::Spill(0) }), [0xc5, 0xfc, 0x10, 0x4d, 0xe0]);
        assert_eq!(one(Inst::StoreFrameY { src: x(10), at: FrameRef::Spill(4) }), [0xc5, 0x7c, 0x11, 0x55, 0xc0]);
        // vzeroupper before a call; none before one that passes a ymm register
        let call = |ymm| one(Inst::CallSym { sym: "f".into(), args: vec![], rets: vec![], clobbers: 0, ymm });
        assert_eq!(call(Ymm::Cleared), [0xc5, 0xf8, 0x77, 0xe8, 0, 0, 0, 0]);
        assert_eq!(call(Ymm::Passed), [0xe8, 0, 0, 0, 0]);
        // In a function that uses ymm registers, the moves of 16 bytes in the
        // encoding of VEX: vmovaps xmm1, xmm9 / vmovdqu xmm1, [rax + 16] /
        // vmovdqu [rbp - 16], xmm11 / vmovq xmm1, rax / vmovd xmm9, r10d /
        // vmovq rax, xmm1 / vmovd ecx, xmm12 / vpxor xmm3, xmm3, xmm3 /
        // vpcmpeqd xmm3, xmm3, xmm3
        let vex = |inst| {
            let mut asm = Asm::new(0);
            asm.vex = true;
            let frame = Frame {
                slot_offsets: vec![],
                slot_places: vec![],
                spill_base: 0,
                spill_offsets: vec![],
                saved: vec![],
                size: 0,
                outgoing: 0,
                pointer: true,
                bias: 0,
                adjust: 0,
                fixed: None,
            };
            asm.emit(&inst, &frame, None);
            asm.code
        };
        assert_eq!(vex(Inst::MovF { dst: x(1), src: x(9) }), [0xc5, 0x78, 0x29, 0xc9]);
        assert_eq!(vex(Inst::LoadV { dst: x(1), base: r(RAX), index: None, off: 16 }), [0xc5, 0xfa, 0x6f, 0x48, 0x10]);
        assert_eq!(vex(Inst::StoreFrameV { src: x(11), at: FrameRef::Spill(0) }), [0xc5, 0x7a, 0x7f, 0x5d, 0xf0]);
        assert_eq!(vex(Inst::MovIF { s: Size::Q, dst: x(1), src: r(RAX) }), [0xc4, 0xe1, 0xf9, 0x6e, 0xc8]);
        assert_eq!(vex(Inst::MovIF { s: Size::D, dst: x(9), src: r(R10) }), [0xc4, 0x41, 0x79, 0x6e, 0xca]);
        assert_eq!(vex(Inst::MovFI { s: Size::Q, dst: r(RAX), src: x(1) }), [0xc4, 0xe1, 0xf9, 0x7e, 0xc8]);
        assert_eq!(vex(Inst::MovFI { s: Size::D, dst: r(RCX), src: x(12) }), [0xc5, 0x79, 0x7e, 0xe1]);
        assert_eq!(vex(Inst::VZero { dst: x(3), wide: false }), [0xc5, 0xe1, 0xef, 0xdb]);
        assert_eq!(vex(Inst::VOnes { dst: x(3), wide: false }), [0xc5, 0xe1, 0x76, 0xdb]);
    }

    /// Every instruction of SSE in the encoding of VEX, in a function for a
    /// processor with AVX: the scalars of floats, their conversions and
    /// comparisons, the moves of 16 bytes and of the frame, the vectors of
    /// 16 bytes of SSE2, as `llvm-mc -mattr=+avx --show-encoding` encodes
    /// them.
    #[test]
    fn encodings_of_sse_in_vex() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![22],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let vex = |inst| {
            let mut asm = Asm::new(0);
            asm.vex = true;
            asm.emit(&inst, &frame, None);
            asm.code
        };
        let falu = |op, double, dst, a, src| vex(Inst::VFAlu { op, double, dst, a, src });
        // vaddsd xmm0, xmm1, xmm2 / vsubss xmm9, xmm10, xmm3 / vmulsd xmm1, xmm12, xmm13
        assert_eq!(falu(FOp::Add, true, x(0), x(1), x(2)), [0xc5, 0xf3, 0x58, 0xc2]);
        assert_eq!(falu(FOp::Sub, false, x(9), x(10), x(3)), [0xc5, 0x2a, 0x5c, 0xcb]);
        assert_eq!(falu(FOp::Mul, true, x(1), x(12), x(13)), [0xc4, 0xc1, 0x1b, 0x59, 0xcd]);
        // vdivss xmm2, xmm2, xmm8 / vsqrtsd xmm1, xmm9, xmm9
        assert_eq!(falu(FOp::Div, false, x(2), x(2), x(8)), [0xc4, 0xc1, 0x6a, 0x5e, 0xd0]);
        assert_eq!(falu(FOp::Sqrt, true, x(1), x(9), x(9)), [0xc4, 0xc1, 0x33, 0x51, 0xc9]);
        // The form of two operands: vaddsd xmm4, xmm4, xmm5 / vsqrtss xmm3, xmm3, xmm3
        assert_eq!(vex(Inst::FAlu { op: FOp::Add, double: true, dst: x(4), src: x(5) }), [0xc5, 0xdb, 0x58, 0xe5]);
        assert_eq!(vex(Inst::FAlu { op: FOp::Sqrt, double: false, dst: x(3), src: x(3) }), [0xc5, 0xe2, 0x51, 0xdb]);
        // vsqrtsd xmm1, xmm9, xmm9: the source is the first source too
        assert_eq!(
            vex(Inst::FAlu { op: FOp::Sqrt, double: true, dst: x(1), src: x(9) }),
            falu(FOp::Sqrt, true, x(1), x(9), x(9))
        );
        // vmovsd xmm1, [rax + rcx*8 + 16] / vmovss [r12 + r11], xmm9
        let inst = Inst::LoadF { double: true, dst: x(1), base: r(RAX), index: Some((r(RCX), 8)), off: 16 };
        assert_eq!(vex(inst), [0xc5, 0xfb, 0x10, 0x4c, 0xc8, 0x10]);
        let inst = Inst::StoreF { double: false, src: x(9), base: r(R12), index: Some((r(R11), 1)), off: 0 };
        assert_eq!(vex(inst), [0xc4, 0x01, 0x7a, 0x11, 0x0c, 0x1c]);
        // The frame: vmovsd xmm10, [rbp - 24] / vmovsd [rbp - 200], xmm3 / vmovsd [rsp + 8], xmm11 /
        // vmovsd xmm2, [rbp + 24]
        assert_eq!(
            vex(Inst::LoadFrame { float: true, dst: x(10), at: FrameRef::Spill(2) }),
            [0xc5, 0x7b, 0x10, 0x55, 0xe8]
        );
        assert_eq!(
            vex(Inst::StoreFrame { float: true, src: x(3), at: FrameRef::Spill(24) }),
            [0xc5, 0xfb, 0x11, 0x9d, 0x38, 0xff, 0xff, 0xff]
        );
        assert_eq!(vex(Inst::StoreArg { float: true, src: x(11), off: 8 }), [0xc5, 0x7b, 0x11, 0x5c, 0x24, 0x08]);
        assert_eq!(
            vex(Inst::LoadFrame { float: true, dst: x(2), at: FrameRef::InArg(1) }),
            [0xc5, 0xfb, 0x10, 0x55, 0x18]
        );
        // vmovhlps xmm1, xmm2, xmm2 / vmovlhps xmm8, xmm8, xmm3
        assert_eq!(vex(Inst::MovHigh { dst: x(1), src: x(2) }), [0xc5, 0xe8, 0x12, 0xca]);
        assert_eq!(vex(Inst::MovToHigh { dst: x(8), src: x(3) }), [0xc5, 0x38, 0x16, 0xc3]);
        // vucomisd xmm1, xmm9 / vucomiss xmm10, xmm2
        assert_eq!(vex(Inst::Ucomi { double: true, a: x(1), b: x(9) }), [0xc4, 0xc1, 0x79, 0x2e, 0xc9]);
        assert_eq!(vex(Inst::Ucomi { double: false, a: x(10), b: x(2) }), [0xc5, 0x78, 0x2e, 0xd2]);
        // vucomisd xmm9, [rax + rcx*8 + 16] / vucomiss xmm1, [r12 + 8]
        let inst = Inst::UcomiMem { double: true, a: x(9), base: r(RAX), index: Some((r(RCX), 8)), off: 16 };
        assert_eq!(vex(inst), [0xc5, 0x79, 0x2e, 0x4c, 0xc8, 0x10]);
        let inst = Inst::UcomiMem { double: false, a: x(1), base: r(R12), index: None, off: 8 };
        assert_eq!(vex(inst), [0xc4, 0xc1, 0x78, 0x2e, 0x4c, 0x24, 0x08]);
        // vxorps xmm1, xmm1, xmm1; vcvtsi2sd xmm1, xmm1, rax /
        // vxorps xmm9, xmm9, xmm9; vcvtsi2ss xmm9, xmm9, r10d
        assert_eq!(
            vex(Inst::CvtIF { double: true, s: Size::Q, dst: x(1), src: r(RAX) }),
            [0xc5, 0xf0, 0x57, 0xc9, 0xc4, 0xe1, 0xf3, 0x2a, 0xc8]
        );
        assert_eq!(
            vex(Inst::CvtIF { double: false, s: Size::D, dst: x(9), src: r(R10) }),
            [0xc4, 0x41, 0x30, 0x57, 0xc9, 0xc4, 0x41, 0x32, 0x2a, 0xca]
        );
        // vcvttsd2si rax, xmm9 / vcvttss2si r11d, xmm2
        assert_eq!(
            vex(Inst::CvtFI { double: true, s: Size::Q, dst: r(RAX), src: x(9) }),
            [0xc4, 0xc1, 0xfb, 0x2c, 0xc1]
        );
        assert_eq!(vex(Inst::CvtFI { double: false, s: Size::D, dst: r(R11), src: x(2) }), [0xc5, 0x7a, 0x2c, 0xda]);
        // vcvtss2sd xmm1, xmm2, xmm2 / vcvtsd2ss xmm10, xmm11, xmm11
        assert_eq!(vex(Inst::CvtFF { to_double: true, dst: x(1), src: x(2) }), [0xc5, 0xea, 0x5a, 0xca]);
        assert_eq!(vex(Inst::CvtFF { to_double: false, dst: x(10), src: x(11) }), [0xc4, 0x41, 0x23, 0x5a, 0xd3]);
        // vmovq r11, xmm2 / vmovdqu xmm1, [rax + rcx*4 + 16] / vmovdqu [rbp - 48], xmm10 /
        // vmovdqu [rsp + 32], xmm2
        assert_eq!(vex(Inst::MovFI { s: Size::Q, dst: r(R11), src: x(2) }), [0xc4, 0xc1, 0xf9, 0x7e, 0xd3]);
        let inst = Inst::LoadV { dst: x(1), base: r(RAX), index: Some((r(RCX), 4)), off: 16 };
        assert_eq!(vex(inst), [0xc5, 0xfa, 0x6f, 0x4c, 0x88, 0x10]);
        assert_eq!(vex(Inst::StoreFrameV { src: x(10), at: FrameRef::Spill(4) }), [0xc5, 0x7a, 0x7f, 0x55, 0xd0]);
        assert_eq!(vex(Inst::StoreArgV { src: x(2), off: 32 }), [0xc5, 0xfa, 0x7f, 0x54, 0x24, 0x20]);
        // vpcmpeqd xmm11, xmm11, xmm11 / vmovaps xmm3, xmm11 / je over vmovaps xmm1, xmm9
        assert_eq!(vex(Inst::VOnes { dst: x(11), wide: false }), [0xc4, 0x41, 0x21, 0x76, 0xdb]);
        assert_eq!(vex(Inst::MovF { dst: x(3), src: x(11) }), [0xc5, 0x78, 0x29, 0xdb]);
        assert_eq!(vex(Inst::CmovF { cc: Cc::Ne, dst: x(1), src: x(9) }), [0x74, 0x04, 0xc5, 0x78, 0x29, 0xc9]);
        // The forms of SSE of two operands: vpaddd xmm1, xmm1, xmm2 / vpshufd xmm1, xmm2, 0x44 /
        // vpinsrw xmm1, xmm1, ecx, 3 / vpsllq xmm9, xmm9, 3 / vpsrlw xmm2, xmm2, 4
        assert_eq!(vex(Inst::Sse { op: Sse::PADDD, dst: x(1), src: x(2), imm: None }), [0xc5, 0xf1, 0xfe, 0xca]);
        assert_eq!(
            vex(Inst::Sse { op: Sse::PSHUFD, dst: x(1), src: x(2), imm: Some(0x44) }),
            [0xc5, 0xf9, 0x70, 0xca, 0x44]
        );
        assert_eq!(
            vex(Inst::Sse { op: Sse::PINSRW, dst: x(1), src: r(RCX), imm: Some(3) }),
            [0xc5, 0xf1, 0xc4, 0xc9, 0x03]
        );
        assert_eq!(vex(Inst::SseShift { op: 0x73, ext: 6, dst: x(9), imm: 3 }), [0xc4, 0xc1, 0x31, 0x73, 0xf1, 0x03]);
        assert_eq!(vex(Inst::SseShift { op: 0x71, ext: 2, dst: x(2), imm: 4 }), [0xc5, 0xe9, 0x71, 0xd2, 0x04]);
        // The XMM registers a function of Windows saves: vmovaps [rbp - 16], xmm6 / vmovaps xmm6, [rbp - 16]
        let saved = |load| {
            let mut asm = Asm::new(0);
            asm.vex = true;
            asm.saved_reg(load, &frame, 0);
            asm.code
        };
        assert_eq!(saved(false), [0xc5, 0xf8, 0x29, 0x75, 0xf0]);
        assert_eq!(saved(true), [0xc5, 0xf8, 0x28, 0x75, 0xf0]);
        // Without AVX, as before: movaps [rbp - 16], xmm6
        let mut asm = Asm::new(0);
        asm.saved_reg(false, &frame, 0);
        assert_eq!(asm.code, [0x0f, 0x29, 0x75, 0xf0]);
    }

    /// The negation of a float xors it with a mask of the pool after the
    /// code, at a multiple of 16 bytes, read once per value; a load folded
    /// into an operation of floats of VEX is its second source. As
    /// `llvm-mc -mattr=+avx --show-encoding` encodes them.
    #[test]
    fn encodings_of_the_pool_and_of_folded_loads() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let code = |vex: bool, insts: &[Inst]| {
            let mut asm = Asm::new(0);
            asm.vex = vex;
            for inst in insts {
                asm.emit(inst, &frame, None);
            }
            asm.finish().unwrap();
            asm.code
        };
        // xorps xmm9, [rip + 8]; xorps xmm1, [rip + 17]; int3; the masks of
        // doubles and of floats.
        let neg = |double, dst, src| Inst::FNeg { double, dst, src };
        let sse = code(false, &[neg(true, x(9), None), neg(false, x(1), None)]);
        assert_eq!(sse[..15], [0x44, 0x0f, 0x57, 0x0d, 8, 0, 0, 0, 0x0f, 0x57, 0x0d, 17, 0, 0, 0]);
        assert_eq!(sse[15], 0xcc);
        assert_eq!(sse[16..32], (1u128 << 63 | 1 << 127).to_le_bytes());
        assert_eq!(sse[32..48], 0x8000_0000_8000_0000_8000_0000_8000_0000u128.to_le_bytes());
        // vxorps xmm3, xmm12, [rip + 8]; vxorps xmm12, xmm3, [rip]: one mask.
        let avx = code(true, &[neg(true, x(3), Some(x(12))), neg(true, x(12), Some(x(3)))]);
        assert_eq!(avx[..16], [0xc5, 0x98, 0x57, 0x1d, 8, 0, 0, 0, 0xc5, 0x60, 0x57, 0x25, 0, 0, 0, 0]);
        assert_eq!(avx.len(), 32);
        // Without a mask, no pool.
        assert_eq!(code(true, &[Inst::Ud2]), [0x0f, 0x0b]);
        // The address `__builtin_setjmp` keeps is that of `mov eax, 1`, the
        // last 5 bytes, 15 after the end of the `lea`; the jump goes past it.
        let set = code(true, &[Inst::SetJmp]);
        assert_eq!((set.len(), &set[set.len() - 5..], set[set.len() - 6]), (30, &[0xb8, 1, 0, 0, 0][..], 5));
        assert_eq!(10 + set[6] as usize, set.len() - 5);
        let mem = |op, double, dst, a, base, index, off| Inst::VFAluMem { op, double, dst, a, base, index, off };
        // vaddsd xmm1, xmm2, [rax + rcx*8 + 16] / vmulsd xmm9, xmm14, [r12 + 48] /
        // vdivss xmm3, xmm10, [r13 + r9*4 + 8] / vsubsd xmm1, xmm0, [rbp - 8] /
        // vaddss xmm2, xmm1, [rsp + rax] / vmulsd xmm2, xmm1, [rax + 200]
        let one = |inst| code(true, &[inst]);
        assert_eq!(
            one(mem(FOp::Add, true, x(1), x(2), r(RAX), Some((r(RCX), 8)), 16)),
            [0xc5, 0xeb, 0x58, 0x4c, 0xc8, 0x10]
        );
        assert_eq!(one(mem(FOp::Mul, true, x(9), x(14), r(R12), None, 48)), [0xc4, 0x41, 0x0b, 0x59, 0x4c, 0x24, 0x30]);
        assert_eq!(
            one(mem(FOp::Div, false, x(3), x(10), r(R13), Some((r(R9), 4)), 8)),
            [0xc4, 0x81, 0x2a, 0x5e, 0x5c, 0x8d, 0x08]
        );
        assert_eq!(one(mem(FOp::Sub, true, x(1), x(0), r(RBP), None, -8)), [0xc5, 0xfb, 0x5c, 0x4d, 0xf8]);
        assert_eq!(one(mem(FOp::Add, false, x(2), x(1), r(RSP), Some((r(RAX), 1)), 0)), [0xc5, 0xf2, 0x58, 0x14, 0x04]);
        assert_eq!(
            one(mem(FOp::Mul, true, x(2), x(1), r(RAX), None, 200)),
            [0xc5, 0xf3, 0x59, 0x90, 0xc8, 0x00, 0x00, 0x00]
        );
        // The same for vectors, of 16 and 32 bytes: vaddpd xmm1, xmm2, [rax
        // + rcx*8 + 16] / vmulpd ymm9, ymm14, [r12 + 48] / vpaddd xmm2, xmm1,
        // [rsp + rax].
        let vmem = |op, dst, a, base, index, off, wide| Inst::VexMem { op, dst, a, base, index, off, wide };
        assert_eq!(
            one(vmem(Sse::ADDPD, x(1), x(2), r(RAX), Some((r(RCX), 8)), 16, false)),
            [0xc5, 0xe9, 0x58, 0x4c, 0xc8, 0x10]
        );
        assert_eq!(
            one(vmem(Sse::MULPD, x(9), x(14), r(R12), None, 48, true)),
            [0xc4, 0x41, 0x0d, 0x59, 0x4c, 0x24, 0x30]
        );
        assert_eq!(
            one(vmem(Sse::PADDD, x(2), x(1), r(RSP), Some((r(RAX), 1)), 0, false)),
            [0xc5, 0xf1, 0xfe, 0x14, 0x04]
        );
        // andps xmm9, [rip + 8] / vandps xmm3, xmm12, [rip + 8]: the mask of
        // every bit but the sign bits, apart from that of xorps.
        let abs = |double, dst, src| Inst::FAbs { double, dst, src };
        let sse = code(false, &[abs(true, x(9), None)]);
        assert_eq!(sse[..8], [0x44, 0x0f, 0x54, 0x0d, 8, 0, 0, 0]);
        assert_eq!(sse[16..32], (!(1u128 << 63 | 1 << 127)).to_le_bytes());
        let avx = code(true, &[abs(true, x(3), Some(x(12))), neg(true, x(3), None)]);
        assert_eq!(avx[..8], [0xc5, 0x98, 0x54, 0x1d, 8, 0, 0, 0]);
        assert_eq!(avx[16..32], (!(1u128 << 63 | 1 << 127)).to_le_bytes());
        assert_eq!(avx[32..48], (1u128 << 63 | 1 << 127).to_le_bytes());
    }

    /// The choices of floats without a jump: `maxsd`, `minss`, in both
    /// encodings; `vcmpsd` and `vblendvpd`. As `llvm-mc -mattr=+avx
    /// --show-encoding` encodes them.
    #[test]
    fn encodings_of_choices_of_floats() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let code = |vex: bool, inst: Inst| {
            let mut asm = Asm::new(0);
            asm.vex = vex;
            asm.emit(&inst, &frame, None);
            asm.code
        };
        // maxsd xmm0, xmm1 / minss xmm2, xmm9 / vmaxsd xmm0, xmm0, xmm1 / vminss xmm9, xmm2, xmm10
        assert_eq!(
            code(false, Inst::FAlu { op: FOp::Max, double: true, dst: x(0), src: x(1) }),
            [0xf2, 0x0f, 0x5f, 0xc1]
        );
        assert_eq!(
            code(false, Inst::FAlu { op: FOp::Min, double: false, dst: x(2), src: x(9) }),
            [0xf3, 0x41, 0x0f, 0x5d, 0xd1]
        );
        let falu = |op, double, dst, a, src| code(true, Inst::VFAlu { op, double, dst, a, src });
        assert_eq!(falu(FOp::Max, true, x(0), x(0), x(1)), [0xc5, 0xfb, 0x5f, 0xc1]);
        assert_eq!(falu(FOp::Min, false, x(9), x(2), x(10)), [0xc4, 0x41, 0x6a, 0x5d, 0xca]);
        // vfmadd231sd xmm0, xmm1, xmm2 / vfmadd213ss xmm9, xmm2, xmm10 / vfnmadd231sd xmm3, xmm12, xmm1 /
        // vfmsub213sd xmm1, xmm1, xmm15
        let fma = |op, double, dst, a, src| code(true, Inst::Fma { op, double, vector: None, dst, a, src });
        assert_eq!(fma(0xb9, true, x(0), x(1), x(2)), [0xc4, 0xe2, 0xf1, 0xb9, 0xc2]);
        assert_eq!(fma(0xa9, false, x(9), x(2), x(10)), [0xc4, 0x42, 0x69, 0xa9, 0xca]);
        assert_eq!(fma(0xbd, true, x(3), x(12), x(1)), [0xc4, 0xe2, 0x99, 0xbd, 0xd9]);
        assert_eq!(fma(0xab, true, x(1), x(1), x(15)), [0xc4, 0xc2, 0xf1, 0xab, 0xcf]);
        // On vectors: vfmadd231pd ymm0, ymm1, ymm2 / vfmadd213ps xmm9, xmm2, xmm10 /
        // vfnmadd231pd xmm3, xmm12, xmm1
        let packed =
            |op, double, wide, dst, a, src| code(true, Inst::Fma { op, double, vector: Some(wide), dst, a, src });
        assert_eq!(packed(0xb9, true, true, x(0), x(1), x(2)), [0xc4, 0xe2, 0xf5, 0xb8, 0xc2]);
        assert_eq!(packed(0xa9, false, false, x(9), x(2), x(10)), [0xc4, 0x42, 0x69, 0xa8, 0xca]);
        assert_eq!(packed(0xbd, true, false, x(3), x(12), x(1)), [0xc4, 0xe2, 0x99, 0xbc, 0xd9]);
        // vfmadd213sd xmm1, xmm2, [rax + rcx*8 + 16] / vfnmadd231ss xmm9, xmm3, [r12 + 4] /
        // vfmadd132sd xmm0, xmm11, [rsp + 8]
        let r = Reg::phys;
        let mem = |op, double, dst, a, base, index, off| {
            code(true, Inst::FmaMem { op, double, vector: None, dst, a, base, index, off })
        };
        assert_eq!(
            mem(0xa9, true, x(1), x(2), r(RAX), Some((r(RCX), 8)), 16),
            [0xc4, 0xe2, 0xe9, 0xa9, 0x4c, 0xc8, 0x10]
        );
        assert_eq!(mem(0xbd, false, x(9), x(3), r(R12), None, 4), [0xc4, 0x42, 0x61, 0xbd, 0x4c, 0x24, 0x04]);
        assert_eq!(mem(0x99, true, x(0), x(11), r(RSP), None, 8), [0xc4, 0xe2, 0xa1, 0x99, 0x44, 0x24, 0x08]);
        // vfmadd213pd ymm1, ymm2, [rax + rcx*8 + 16] / vfmadd132ps ymm0, ymm11, [rsp + 8]
        let vmem = |op, double, dst, a, base, index, off| {
            code(true, Inst::FmaMem { op, double, vector: Some(true), dst, a, base, index, off })
        };
        assert_eq!(
            vmem(0xa9, true, x(1), x(2), r(RAX), Some((r(RCX), 8)), 16),
            [0xc4, 0xe2, 0xed, 0xa8, 0x4c, 0xc8, 0x10]
        );
        assert_eq!(vmem(0x99, false, x(0), x(11), r(RSP), None, 8), [0xc4, 0xe2, 0x25, 0x98, 0x44, 0x24, 0x08]);
        // vcmpltsd xmm0, xmm0, xmm1 / vcmplesd xmm3, xmm12, xmm9 / vcmpeqss xmm11, xmm10, xmm2 /
        // vcmpneqsd xmm1, xmm1, xmm2
        let cmp = |double, dst, a, b, pred| code(true, Inst::VCmpF { double, dst, a, b, pred });
        assert_eq!(cmp(true, x(0), x(0), x(1), 1), [0xc5, 0xfb, 0xc2, 0xc1, 0x01]);
        assert_eq!(cmp(true, x(3), x(12), x(9), 2), [0xc4, 0xc1, 0x1b, 0xc2, 0xd9, 0x02]);
        assert_eq!(cmp(false, x(11), x(10), x(2), 0), [0xc5, 0x2a, 0xc2, 0xda, 0x00]);
        assert_eq!(cmp(true, x(1), x(1), x(2), 4), [0xc5, 0xf3, 0xc2, 0xca, 0x04]);
        // vblendvpd xmm0, xmm3, xmm2, xmm0 / vblendvps xmm10, xmm3, xmm9, xmm12
        let blend = |double, dst, f, t, mask| code(true, Inst::VBlend { double, dst, f, t, mask });
        assert_eq!(blend(true, x(0), x(3), x(2), x(0)), [0xc4, 0xe3, 0x61, 0x4b, 0xc2, 0x00]);
        assert_eq!(blend(false, x(10), x(3), x(9), x(12)), [0xc4, 0x43, 0x61, 0x4a, 0xd1, 0xc0]);
    }

    /// `mov d, s` then `add d, x` is `lea d, [s + x]`, and the addition no
    /// code; not when `d` is `s`.
    #[test]
    fn copies_and_additions_become_lea() {
        let r = Reg::phys;
        let insts = vec![
            Inst::Mov { s: Size::Q, dst: r(RAX), src: r(RCX) },
            Inst::Alu { op: Alu::Add, s: Size::D, dst: r(RAX), src: r(RDX) },
            Inst::Mov { s: Size::Q, dst: r(RBX), src: r(RSI) },
            Inst::AluImm { op: Alu::Sub, s: Size::Q, dst: r(RBX), imm: 8 },
            Inst::Mov { s: Size::Q, dst: r(RDI), src: r(RDI) },
            Inst::Alu { op: Alu::Add, s: Size::Q, dst: r(RDI), src: r(RDX) },
        ];
        let mut blocks = vec![VBlock { insts, succs: vec![], marks: vec![] }];
        three_operand_adds(&mut blocks);
        assert_eq!(
            blocks[0].insts[..4],
            [
                Inst::Lea { s: Size::D, dst: r(RAX), base: r(RCX), index: Some((r(RDX), 1)), disp: 0 },
                Inst::Mov { s: Size::Q, dst: r(RAX), src: r(RAX) },
                Inst::Lea { s: Size::Q, dst: r(RBX), base: r(RSI), index: None, disp: -8 },
                Inst::Mov { s: Size::Q, dst: r(RBX), src: r(RBX) },
            ]
        );
        assert!(matches!(blocks[0].insts[5], Inst::Alu { op: Alu::Add, .. }));
    }

    #[test]
    fn a_test_of_what_was_just_computed_is_left_out() {
        let r = Reg::phys;
        let (d, q) = (Size::D, Size::Q);
        let test = |s, a| Inst::Test { s, a: r(a), b: r(a) };
        let gone = |insts: &[Inst]| {
            let at = insts.iter().position(|i| matches!(i, Inst::Test { .. })).unwrap();
            let mut blocks = [VBlock { insts: insts.to_vec(), succs: vec![], marks: vec![] }];
            tests_of_results(&mut blocks);
            !matches!(blocks[0].insts[at], Inst::Test { .. })
        };
        let and = |s| Inst::AluImm { op: Alu::And, s, dst: r(RAX), imm: 63 };
        let sub = Inst::AluImm { op: Alu::Sub, s: d, dst: r(RAX), imm: 1 };
        let load = |dst| Inst::Load { s: d, dst: r(dst), base: r(RDX), index: Some((r(RAX), 4)), off: 0 };
        let jump = |cc| Inst::Jcc { cc, target: 0 };
        assert!(gone(&[and(d), load(RCX), test(d, RAX), jump(Cc::S)]));
        assert!(gone(&[and(d), test(q, RAX), jump(Cc::Ne)]) && !gone(&[and(d), test(q, RAX), jump(Cc::S)]));
        assert!(gone(&[sub.clone(), load(RCX), test(d, RAX), jump(Cc::E)]));
        assert!(!gone(&[sub.clone(), test(d, RAX), jump(Cc::L)]));
        assert!(!gone(&[and(d), load(RAX), test(d, RAX), jump(Cc::E)]));
        assert!(!gone(&[and(q), test(d, RAX), jump(Cc::E)]) && !gone(&[and(d), test(d, RCX), jump(Cc::E)]));
        assert!(!gone(&[and(d), sub, test(d, RCX)]) && !gone(&[test(d, RAX), jump(Cc::E)]));
        let shift = Inst::Shift { op: Shift::Shl, s: d, dst: r(RCX) };
        assert!(!gone(&[and(d), shift, test(d, RAX), jump(Cc::E)]));
    }

    /// A symbol reached from rip: `mov eax, [rip + counter]` / `mov qword
    /// [rip + x + 8], -5` / `vaddsd xmm1, xmm2, [rip + y + 16]` / `addsd
    /// xmm9, [rip + y]` / `lea rax, [rip + s + 56]`, the addend counted from
    /// the end of the instruction (past its immediate); `mulsd xmm1, [rax +
    /// rcx*8 + 16]`; `push r12`, `pop rbx`. As `llvm-mc --show-encoding`
    /// encodes them.
    #[test]
    fn encodings_of_symbols_reached_from_rip() {
        let r = Reg::phys;
        let x = |n: u8| r(XMM0 + n);
        let rip = r(RIP);
        let frame = Frame {
            slot_offsets: vec![],
            slot_places: vec![],
            spill_base: 0,
            spill_offsets: vec![],
            saved: vec![],
            size: 0,
            outgoing: 0,
            pointer: true,
            bias: 0,
            adjust: 0,
            fixed: None,
        };
        let one = |vex: bool, sym: &str, inst: Inst| {
            let mut asm = Asm::new(0);
            asm.vex = vex;
            asm.emit(&Inst::Rip { sym: sym.into(), inst: Box::new(inst) }, &frame, None);
            let [reloc] = &asm.relocs[..] else { panic!("{:?}", asm.relocs) };
            assert_eq!((reloc.kind, reloc.symbol.as_str()), (RelocKind::PcRel32, sym));
            (asm.code, reloc.offset, reloc.addend)
        };
        let load = Inst::Load { s: Size::D, dst: r(RAX), base: rip, index: None, off: 0 };
        assert_eq!(one(false, "counter", load), (vec![0x8b, 0x05, 0, 0, 0, 0], 2, -4));
        let store = Inst::StoreImm { s: Size::Q, imm: -5, base: rip, index: None, off: 8 };
        let code = vec![0x48, 0xc7, 0x05, 0, 0, 0, 0, 0xfb, 0xff, 0xff, 0xff];
        assert_eq!(one(false, "x", store), (code, 3, 0));
        let add = Inst::VFAluMem { op: FOp::Add, double: true, dst: x(1), a: x(2), base: rip, index: None, off: 16 };
        assert_eq!(one(true, "y", add), (vec![0xc5, 0xeb, 0x58, 0x0d, 0, 0, 0, 0], 4, 12));
        let add = Inst::FAluMem { op: FOp::Add, double: true, dst: x(9), base: rip, index: None, off: 0 };
        assert_eq!(one(false, "y", add), (vec![0xf2, 0x44, 0x0f, 0x58, 0x0d, 0, 0, 0, 0], 5, -4));
        let lea = Inst::Lea { s: Size::Q, dst: r(RAX), base: rip, index: None, disp: 56 };
        assert_eq!(one(false, "s", lea), (vec![0x48, 0x8d, 0x05, 0, 0, 0, 0], 3, 52));
        let mut asm = Asm::new(0);
        let mul =
            Inst::FAluMem { op: FOp::Mul, double: true, dst: x(1), base: r(RAX), index: Some((r(RCX), 8)), off: 16 };
        asm.emit(&mul, &frame, None);
        asm.push(false, R12);
        asm.push(true, RBX);
        assert_eq!(asm.code, [0xf2, 0x0f, 0x59, 0x4c, 0xc8, 0x10, 0x41, 0x54, 0x5b]);
        // ucomisd xmm9, [rax + rcx*8 + 16] / ucomiss xmm1, [r12 + 8]
        let mut asm = Asm::new(0);
        let cmp = Inst::UcomiMem { double: true, a: x(9), base: r(RAX), index: Some((r(RCX), 8)), off: 16 };
        asm.emit(&cmp, &frame, None);
        asm.emit(&Inst::UcomiMem { double: false, a: x(1), base: r(R12), index: None, off: 8 }, &frame, None);
        assert_eq!(asm.code, [0x66, 0x44, 0x0f, 0x2e, 0x4c, 0xc8, 0x10, 0x41, 0x0f, 0x2e, 0x4c, 0x24, 0x08]);
        let cmp = Inst::UcomiMem { double: true, a: x(2), base: rip, index: None, off: 8 };
        assert_eq!(one(false, "z", cmp), (vec![0x66, 0x0f, 0x2e, 0x15, 0, 0, 0, 0], 4, 4));
    }

    /// The loads and stores whose base is the address of a symbol, or a
    /// copy of it, reach the symbol from rip; the `lea` and the copy go
    /// where nothing else reads them, the marks of the code following the
    /// instructions. An address with an index keeps its register.
    #[test]
    fn symbols_reached_from_rip() {
        let v = Reg::virt;
        let rip = Reg::phys(RIP);
        let load = |dst, base| Inst::Load { s: Size::Q, dst, base, index: None, off: 8 };
        let origin = |n| ryvex_codegen::srcmap::Origin::Inst(ryvex_ir::Value(n));
        let insts = vec![
            Inst::LeaSym { dst: v(0), sym: "a".into() },
            load(v(1), v(0)),
            Inst::LeaSym { dst: v(2), sym: "b".into() },
            Inst::Mov { s: Size::Q, dst: v(3), src: v(2) },
            Inst::StoreImm { s: Size::D, imm: 1, base: v(3), index: None, off: 0 },
            Inst::LeaSym { dst: v(4), sym: "c".into() },
            load(v(5), v(4)),
            Inst::Load { s: Size::Q, dst: v(6), base: v(4), index: Some((v(5), 8)), off: 0 },
        ];
        let marks = vec![(0, origin(0)), (2, origin(1)), (5, origin(2)), (8, origin(3))];
        let mut blocks = vec![VBlock { insts: insts.clone(), succs: vec![], marks: marks.clone() }];
        rip_operands(&mut blocks, true);
        let at = |sym: &str, inst| Inst::Rip { sym: sym.into(), inst: Box::new(inst) };
        assert_eq!(
            blocks[0].insts,
            [
                at("a", load(v(1), rip)),
                at("b", Inst::StoreImm { s: Size::D, imm: 1, base: rip, index: None, off: 0 }),
                Inst::LeaSym { dst: v(4), sym: "c".into() },
                at("c", load(v(5), rip)),
                insts[7].clone(),
            ]
        );
        assert_eq!(blocks[0].marks, [(0, origin(0)), (1, origin(1)), (2, origin(2)), (5, origin(3))]);
        // Mach-O: a store of a constant keeps its address in a register.
        let mut blocks = vec![VBlock { insts: insts.clone(), succs: vec![], marks }];
        rip_operands(&mut blocks, false);
        assert_eq!(blocks[0].insts[1..4], [insts[2].clone(), insts[3].clone(), insts[4].clone()]);
    }
}
