//! The instructions of vectors: SSE to SSE4.2 with those of AES and SHA, on
//! `xmm` registers (and the older `mm`), and their forms of AVX with a `v`
//! before the name, on `xmm` and `ymm`. AVX-512 is in [`super::evex`].

use super::{Class, Code, MAP1, MAP2, MAP3, Mem, Op, Reg, Size, Writer, byte, general, is_mem, wrong};
use crate::source::{Expr, Result};

/// What an instruction does with its operands.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// `op dst, src`: AVX has a third operand, the first source.
    Two,
    /// The same, and the form on `mm` registers without the prefix `66`.
    TwoMm,
    /// `op dst, src`, two operands with AVX too.
    One,
    OneMm,
    /// With an immediate of one byte at the end.
    TwoImm,
    TwoImmMm,
    OneImm,
    /// `op dst, src` whose lanes are wider than those of the source, an
    /// `xmm` also when the destination is a `ymm`.
    Widen,
    /// Not in AVX.
    Old,
    OldImm,
    /// Not in AVX, with `xmm0` that may be written as a third operand.
    OldXmm0,
    /// A load, whose store has the opcode of the last column.
    Move(u8),
    /// A load and a store of memory alone, the load with the first source
    /// in AVX.
    Half(u8),
    /// A store of memory alone.
    Store,
    /// A load of memory alone.
    Load,
}

use Kind::*;

const NP: u8 = 0;
const P66: u8 = 0x66;
const PF3: u8 = 0xf3;
const PF2: u8 = 0xf2;

type Row = (&'static str, u8, &'static [u8], u8, Kind);

const TABLE: &[Row] = &[
    ("sqrtps", NP, MAP1, 0x51, One),
    ("sqrtpd", P66, MAP1, 0x51, One),
    ("sqrtss", PF3, MAP1, 0x51, Two),
    ("sqrtsd", PF2, MAP1, 0x51, Two),
    ("rsqrtps", NP, MAP1, 0x52, One),
    ("rsqrtss", PF3, MAP1, 0x52, Two),
    ("rcpps", NP, MAP1, 0x53, One),
    ("rcpss", PF3, MAP1, 0x53, Two),
    ("andps", NP, MAP1, 0x54, Two),
    ("andpd", P66, MAP1, 0x54, Two),
    ("andnps", NP, MAP1, 0x55, Two),
    ("andnpd", P66, MAP1, 0x55, Two),
    ("orps", NP, MAP1, 0x56, Two),
    ("orpd", P66, MAP1, 0x56, Two),
    ("xorps", NP, MAP1, 0x57, Two),
    ("xorpd", P66, MAP1, 0x57, Two),
    ("addps", NP, MAP1, 0x58, Two),
    ("addpd", P66, MAP1, 0x58, Two),
    ("addss", PF3, MAP1, 0x58, Two),
    ("addsd", PF2, MAP1, 0x58, Two),
    ("mulps", NP, MAP1, 0x59, Two),
    ("mulpd", P66, MAP1, 0x59, Two),
    ("mulss", PF3, MAP1, 0x59, Two),
    ("mulsd", PF2, MAP1, 0x59, Two),
    ("subps", NP, MAP1, 0x5c, Two),
    ("subpd", P66, MAP1, 0x5c, Two),
    ("subss", PF3, MAP1, 0x5c, Two),
    ("subsd", PF2, MAP1, 0x5c, Two),
    ("minps", NP, MAP1, 0x5d, Two),
    ("minpd", P66, MAP1, 0x5d, Two),
    ("minss", PF3, MAP1, 0x5d, Two),
    ("minsd", PF2, MAP1, 0x5d, Two),
    ("divps", NP, MAP1, 0x5e, Two),
    ("divpd", P66, MAP1, 0x5e, Two),
    ("divss", PF3, MAP1, 0x5e, Two),
    ("divsd", PF2, MAP1, 0x5e, Two),
    ("maxps", NP, MAP1, 0x5f, Two),
    ("maxpd", P66, MAP1, 0x5f, Two),
    ("maxss", PF3, MAP1, 0x5f, Two),
    ("maxsd", PF2, MAP1, 0x5f, Two),
    ("unpcklps", NP, MAP1, 0x14, Two),
    ("unpcklpd", P66, MAP1, 0x14, Two),
    ("unpckhps", NP, MAP1, 0x15, Two),
    ("unpckhpd", P66, MAP1, 0x15, Two),
    ("addsubps", PF2, MAP1, 0xd0, Two),
    ("addsubpd", P66, MAP1, 0xd0, Two),
    ("haddps", PF2, MAP1, 0x7c, Two),
    ("haddpd", P66, MAP1, 0x7c, Two),
    ("hsubps", PF2, MAP1, 0x7d, Two),
    ("hsubpd", P66, MAP1, 0x7d, Two),
    ("ucomiss", NP, MAP1, 0x2e, One),
    ("ucomisd", P66, MAP1, 0x2e, One),
    ("comiss", NP, MAP1, 0x2f, One),
    ("comisd", P66, MAP1, 0x2f, One),
    ("cvtps2pd", NP, MAP1, 0x5a, One),
    ("cvtpd2ps", P66, MAP1, 0x5a, One),
    ("cvtss2sd", PF3, MAP1, 0x5a, Two),
    ("cvtsd2ss", PF2, MAP1, 0x5a, Two),
    ("cvtdq2ps", NP, MAP1, 0x5b, One),
    ("cvtps2dq", P66, MAP1, 0x5b, One),
    ("cvttps2dq", PF3, MAP1, 0x5b, One),
    ("cvtdq2pd", PF3, MAP1, 0xe6, One),
    ("cvttpd2dq", P66, MAP1, 0xe6, One),
    ("cvtpd2dq", PF2, MAP1, 0xe6, One),
    ("punpcklbw", P66, MAP1, 0x60, TwoMm),
    ("punpcklwd", P66, MAP1, 0x61, TwoMm),
    ("punpckldq", P66, MAP1, 0x62, TwoMm),
    ("packsswb", P66, MAP1, 0x63, TwoMm),
    ("pcmpgtb", P66, MAP1, 0x64, TwoMm),
    ("pcmpgtw", P66, MAP1, 0x65, TwoMm),
    ("pcmpgtd", P66, MAP1, 0x66, TwoMm),
    ("packuswb", P66, MAP1, 0x67, TwoMm),
    ("punpckhbw", P66, MAP1, 0x68, TwoMm),
    ("punpckhwd", P66, MAP1, 0x69, TwoMm),
    ("punpckhdq", P66, MAP1, 0x6a, TwoMm),
    ("packssdw", P66, MAP1, 0x6b, TwoMm),
    ("punpcklqdq", P66, MAP1, 0x6c, Two),
    ("punpckhqdq", P66, MAP1, 0x6d, Two),
    ("pcmpeqb", P66, MAP1, 0x74, TwoMm),
    ("pcmpeqw", P66, MAP1, 0x75, TwoMm),
    ("pcmpeqd", P66, MAP1, 0x76, TwoMm),
    ("paddq", P66, MAP1, 0xd4, TwoMm),
    ("pmullw", P66, MAP1, 0xd5, TwoMm),
    ("psubusb", P66, MAP1, 0xd8, TwoMm),
    ("psubusw", P66, MAP1, 0xd9, TwoMm),
    ("pminub", P66, MAP1, 0xda, TwoMm),
    ("pand", P66, MAP1, 0xdb, TwoMm),
    ("paddusb", P66, MAP1, 0xdc, TwoMm),
    ("paddusw", P66, MAP1, 0xdd, TwoMm),
    ("pmaxub", P66, MAP1, 0xde, TwoMm),
    ("pandn", P66, MAP1, 0xdf, TwoMm),
    ("pavgb", P66, MAP1, 0xe0, TwoMm),
    ("pavgw", P66, MAP1, 0xe3, TwoMm),
    ("pmulhuw", P66, MAP1, 0xe4, TwoMm),
    ("pmulhw", P66, MAP1, 0xe5, TwoMm),
    ("psubsb", P66, MAP1, 0xe8, TwoMm),
    ("psubsw", P66, MAP1, 0xe9, TwoMm),
    ("pminsw", P66, MAP1, 0xea, TwoMm),
    ("por", P66, MAP1, 0xeb, TwoMm),
    ("paddsb", P66, MAP1, 0xec, TwoMm),
    ("paddsw", P66, MAP1, 0xed, TwoMm),
    ("pmaxsw", P66, MAP1, 0xee, TwoMm),
    ("pxor", P66, MAP1, 0xef, TwoMm),
    ("pmuludq", P66, MAP1, 0xf4, TwoMm),
    ("pmaddwd", P66, MAP1, 0xf5, TwoMm),
    ("psadbw", P66, MAP1, 0xf6, TwoMm),
    ("psubb", P66, MAP1, 0xf8, TwoMm),
    ("psubw", P66, MAP1, 0xf9, TwoMm),
    ("psubd", P66, MAP1, 0xfa, TwoMm),
    ("psubq", P66, MAP1, 0xfb, TwoMm),
    ("paddb", P66, MAP1, 0xfc, TwoMm),
    ("paddw", P66, MAP1, 0xfd, TwoMm),
    ("paddd", P66, MAP1, 0xfe, TwoMm),
    ("pshufb", P66, MAP2, 0x00, TwoMm),
    ("phaddw", P66, MAP2, 0x01, TwoMm),
    ("phaddd", P66, MAP2, 0x02, TwoMm),
    ("phaddsw", P66, MAP2, 0x03, TwoMm),
    ("pmaddubsw", P66, MAP2, 0x04, TwoMm),
    ("phsubw", P66, MAP2, 0x05, TwoMm),
    ("phsubd", P66, MAP2, 0x06, TwoMm),
    ("phsubsw", P66, MAP2, 0x07, TwoMm),
    ("psignb", P66, MAP2, 0x08, TwoMm),
    ("psignw", P66, MAP2, 0x09, TwoMm),
    ("psignd", P66, MAP2, 0x0a, TwoMm),
    ("pmulhrsw", P66, MAP2, 0x0b, TwoMm),
    ("pabsb", P66, MAP2, 0x1c, OneMm),
    ("pabsw", P66, MAP2, 0x1d, OneMm),
    ("pabsd", P66, MAP2, 0x1e, OneMm),
    ("pblendvb", P66, MAP2, 0x10, OldXmm0),
    ("blendvps", P66, MAP2, 0x14, OldXmm0),
    ("blendvpd", P66, MAP2, 0x15, OldXmm0),
    ("ptest", P66, MAP2, 0x17, One),
    ("pmovsxbw", P66, MAP2, 0x20, Widen),
    ("pmovsxbd", P66, MAP2, 0x21, Widen),
    ("pmovsxbq", P66, MAP2, 0x22, Widen),
    ("pmovsxwd", P66, MAP2, 0x23, Widen),
    ("pmovsxwq", P66, MAP2, 0x24, Widen),
    ("pmovsxdq", P66, MAP2, 0x25, Widen),
    ("pmuldq", P66, MAP2, 0x28, Two),
    ("pcmpeqq", P66, MAP2, 0x29, Two),
    ("movntdqa", P66, MAP2, 0x2a, Load),
    ("packusdw", P66, MAP2, 0x2b, Two),
    ("pmovzxbw", P66, MAP2, 0x30, Widen),
    ("pmovzxbd", P66, MAP2, 0x31, Widen),
    ("pmovzxbq", P66, MAP2, 0x32, Widen),
    ("pmovzxwd", P66, MAP2, 0x33, Widen),
    ("pmovzxwq", P66, MAP2, 0x34, Widen),
    ("pmovzxdq", P66, MAP2, 0x35, Widen),
    ("pcmpgtq", P66, MAP2, 0x37, Two),
    ("pminsb", P66, MAP2, 0x38, Two),
    ("pminsd", P66, MAP2, 0x39, Two),
    ("pminuw", P66, MAP2, 0x3a, Two),
    ("pminud", P66, MAP2, 0x3b, Two),
    ("pmaxsb", P66, MAP2, 0x3c, Two),
    ("pmaxsd", P66, MAP2, 0x3d, Two),
    ("pmaxuw", P66, MAP2, 0x3e, Two),
    ("pmaxud", P66, MAP2, 0x3f, Two),
    ("pmulld", P66, MAP2, 0x40, Two),
    ("phminposuw", P66, MAP2, 0x41, One),
    ("aesimc", P66, MAP2, 0xdb, One),
    ("aesenc", P66, MAP2, 0xdc, Two),
    ("aesenclast", P66, MAP2, 0xdd, Two),
    ("aesdec", P66, MAP2, 0xde, Two),
    ("aesdeclast", P66, MAP2, 0xdf, Two),
    ("sha1nexte", NP, MAP2, 0xc8, Old),
    ("sha1msg1", NP, MAP2, 0xc9, Old),
    ("sha1msg2", NP, MAP2, 0xca, Old),
    ("sha256rnds2", NP, MAP2, 0xcb, OldXmm0),
    ("sha256msg1", NP, MAP2, 0xcc, Old),
    ("sha256msg2", NP, MAP2, 0xcd, Old),
    ("sha1rnds4", NP, MAP3, 0xcc, OldImm),
    ("pshufd", P66, MAP1, 0x70, OneImm),
    ("pshufhw", PF3, MAP1, 0x70, OneImm),
    ("pshuflw", PF2, MAP1, 0x70, OneImm),
    ("shufps", NP, MAP1, 0xc6, TwoImm),
    ("shufpd", P66, MAP1, 0xc6, TwoImm),
    ("cmpps", NP, MAP1, 0xc2, TwoImm),
    ("cmppd", P66, MAP1, 0xc2, TwoImm),
    ("cmpss", PF3, MAP1, 0xc2, TwoImm),
    ("cmpsd", PF2, MAP1, 0xc2, TwoImm),
    ("palignr", P66, MAP3, 0x0f, TwoImmMm),
    ("pclmulqdq", P66, MAP3, 0x44, TwoImm),
    ("roundps", P66, MAP3, 0x08, OneImm),
    ("roundpd", P66, MAP3, 0x09, OneImm),
    ("roundss", P66, MAP3, 0x0a, TwoImm),
    ("roundsd", P66, MAP3, 0x0b, TwoImm),
    ("blendps", P66, MAP3, 0x0c, TwoImm),
    ("blendpd", P66, MAP3, 0x0d, TwoImm),
    ("pblendw", P66, MAP3, 0x0e, TwoImm),
    ("insertps", P66, MAP3, 0x21, TwoImm),
    ("dpps", P66, MAP3, 0x40, TwoImm),
    ("dppd", P66, MAP3, 0x41, TwoImm),
    ("mpsadbw", P66, MAP3, 0x42, TwoImm),
    ("aeskeygenassist", P66, MAP3, 0xdf, OneImm),
    ("pcmpestrm", P66, MAP3, 0x60, OneImm),
    ("pcmpestri", P66, MAP3, 0x61, OneImm),
    ("pcmpistrm", P66, MAP3, 0x62, OneImm),
    ("pcmpistri", P66, MAP3, 0x63, OneImm),
    ("movaps", NP, MAP1, 0x28, Move(0x29)),
    ("movapd", P66, MAP1, 0x28, Move(0x29)),
    ("movups", NP, MAP1, 0x10, Move(0x11)),
    ("movupd", P66, MAP1, 0x10, Move(0x11)),
    ("movdqa", P66, MAP1, 0x6f, Move(0x7f)),
    ("movdqu", PF3, MAP1, 0x6f, Move(0x7f)),
    ("movlps", NP, MAP1, 0x12, Half(0x13)),
    ("movlpd", P66, MAP1, 0x12, Half(0x13)),
    ("movhps", NP, MAP1, 0x16, Half(0x17)),
    ("movhpd", P66, MAP1, 0x16, Half(0x17)),
    ("movntps", NP, MAP1, 0x2b, Store),
    ("movntpd", P66, MAP1, 0x2b, Store),
    ("movntdq", P66, MAP1, 0xe7, Store),
    ("lddqu", PF2, MAP1, 0xf0, Load),
    ("movddup", PF2, MAP1, 0x12, One),
    ("movsldup", PF3, MAP1, 0x12, One),
    ("movshdup", PF3, MAP1, 0x16, One),
];

/// Shifts of the lanes of a vector: the opcode with a count in a register,
/// and with an immediate, with its digit. The two of whole bytes have no
/// form with a register.
const SHIFTS: [(&str, u8, u8, u8); 10] = [
    ("psrlw", 0xd1, 0x71, 2),
    ("psrld", 0xd2, 0x72, 2),
    ("psrlq", 0xd3, 0x73, 2),
    ("psraw", 0xe1, 0x71, 4),
    ("psrad", 0xe2, 0x72, 4),
    ("psllw", 0xf1, 0x71, 6),
    ("pslld", 0xf2, 0x72, 6),
    ("psllq", 0xf3, 0x73, 6),
    ("psrldq", 0, 0x73, 3),
    ("pslldq", 0, 0x73, 7),
];

/// Those of AVX alone, `66` prefixed, of three operands of one class: the
/// opcode after `0F 38`, REX.W.
const AVX3: [(&str, u8, bool); 9] = [
    ("vpsrlvd", 0x45, false),
    ("vpsrlvq", 0x45, true),
    ("vpsravd", 0x46, false),
    ("vpsllvd", 0x47, false),
    ("vpsllvq", 0x47, true),
    ("vpermd", 0x36, false),
    ("vpermps", 0x16, false),
    ("vpermilps", 0x0c, false),
    ("vpermilpd", 0x0d, false),
];

/// Loads and stores of the lanes that a mask chooses: the opcodes after
/// `0F 38` of the load and of the store, REX.W.
const MASKED: [(&str, u8, u8, bool); 4] = [
    ("vmaskmovps", 0x2c, 0x2e, false),
    ("vmaskmovpd", 0x2d, 0x2f, false),
    ("vpmaskmovd", 0x8c, 0x8e, false),
    ("vpmaskmovq", 0x8c, 0x8e, true),
];

/// Loads of a lane for each index of a vector: the opcode after `0F 38`,
/// REX.W, and the bytes of an index and of a lane.
const GATHERS: [(&str, u8, bool, u8, u8); 8] = [
    ("vpgatherdd", 0x90, false, 4, 4),
    ("vpgatherdq", 0x90, true, 4, 8),
    ("vpgatherqd", 0x91, false, 8, 4),
    ("vpgatherqq", 0x91, true, 8, 8),
    ("vgatherdps", 0x92, false, 4, 4),
    ("vgatherdpd", 0x92, true, 4, 8),
    ("vgatherqps", 0x93, false, 8, 4),
    ("vgatherqpd", 0x93, true, 8, 8),
];

/// Choices of the lanes of two vectors by a third, of four operands: the
/// opcode after `0F 3A`.
const CHOICES: [(&str, u8); 3] = [("vblendvps", 0x4a), ("vblendvpd", 0x4b), ("vpblendvb", 0x4c)];

/// The multiplication and addition of one lane of FMA4, of some processors
/// of AMD, whose four operands are apart: the opcode after `0F 3A`.
const FMA4: [(&str, u8); 2] = [("vfmaddss", 0x6a), ("vfmaddsd", 0x6b)];

/// The other names of AVX alone, with a form of their own in [`encode`].
const AVX_ONLY: [&str; 10] = [
    "vpermq",
    "vpermpd",
    "vpblendd",
    "vbroadcasti128",
    "vbroadcastf128",
    "vbroadcastsd",
    "vtestps",
    "vtestpd",
    "vcvtph2ps",
    "vcvtps2ph",
];

/// Copies of one element to every lane.
const BROADCASTS: [(&str, u8); 5] = [
    ("vbroadcastss", 0x18),
    ("vpbroadcastd", 0x58),
    ("vpbroadcastq", 0x59),
    ("vpbroadcastb", 0x78),
    ("vpbroadcastw", 0x79),
];

/// Those with the names of comparisons in them: `cmpltps`.
const COMPARISONS: [&str; 8] = ["eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"];

/// Moves and conversions with a form of their own in [`special`].
const SPECIAL: [&str; 33] = [
    "movss",
    "movsd",
    "movhlps",
    "movlhps",
    "movd",
    "movq",
    "movmskps",
    "movmskpd",
    "pmovmskb",
    "pinsrb",
    "pinsrw",
    "pinsrd",
    "pinsrq",
    "pextrb",
    "pextrw",
    "pextrd",
    "pextrq",
    "extractps",
    "cvtsi2ss",
    "cvtsi2sd",
    "cvttss2si",
    "cvttsd2si",
    "cvtss2si",
    "cvtsd2si",
    "movntq",
    "maskmovdqu",
    "pshufw",
    "vinserti128",
    "vinsertf128",
    "vextracti128",
    "vextractf128",
    "vperm2i128",
    "vperm2f128",
];

fn row(name: &str) -> Option<&'static Row> {
    TABLE.iter().find(|r| r.0 == name)
}

fn comparison(name: &str) -> Option<(u8, String)> {
    let rest = name.strip_prefix("cmp")?;
    let (cc, kind) = rest.split_at_checked(rest.len().checked_sub(2)?)?;
    let n = COMPARISONS.iter().position(|c| *c == cc)?;
    ["ps", "pd", "ss", "sd"].contains(&kind).then(|| (n as u8, format!("cmp{kind}")))
}

/// `vfmadd231pd`: the opcode, REX.W and whether it is of one lane.
fn fused(name: &str) -> Option<(u8, bool, bool)> {
    let rest = name.strip_prefix("vf")?;
    let both = [("maddsub", 0x96), ("msubadd", 0x97)];
    let kinds = [both[0], both[1], ("madd", 0x98), ("msub", 0x9a), ("nmadd", 0x9c), ("nmsub", 0x9e)];
    let (rest, base) = kinds.iter().find_map(|(k, b)| rest.strip_prefix(k).map(|r| (r, *b)))?;
    let (order, kind) = rest.split_at_checked(3)?;
    let order = match order {
        "132" => 0,
        "213" => 0x10,
        "231" => 0x20,
        _ => return None,
    };
    let (scalar, wide) = match kind {
        "ps" => (0, false),
        "pd" => (0, true),
        "ss" => (1, false),
        "sd" => (1, true),
        _ => return None,
    };
    if scalar == 1 && both.iter().any(|b| b.1 == base) {
        return None;
    }
    Some((base + order + scalar, wide, scalar == 1))
}

pub fn known(name: &str) -> bool {
    let plain = |name: &str| {
        row(name).is_some()
            || SHIFTS.iter().any(|s| s.0 == name)
            || SPECIAL.contains(&name)
            || comparison(name).is_some()
    };
    plain(name)
        || AVX3.iter().any(|a| a.0 == name)
        || BROADCASTS.iter().any(|a| a.0 == name)
        || MASKED.iter().any(|a| a.0 == name)
        || GATHERS.iter().any(|a| a.0 == name)
        || CHOICES.iter().any(|a| a.0 == name)
        || FMA4.iter().any(|a| a.0 == name)
        || AVX_ONLY.contains(&name)
        || of_ymm(name).is_some()
        || fused(name).is_some()
        || name.strip_prefix('v').is_some_and(plain)
}

/// `vcvtpd2psy`: the conversions to lanes half as wide, whose source in
/// memory has the size that a letter says, `x` or `y`.
fn of_ymm(name: &str) -> Option<(&str, bool)> {
    let base = name.strip_suffix(['x', 'y'])?;
    ["vcvtpd2ps", "vcvtpd2dq", "vcvttpd2dq"].contains(&base).then_some((base, name.ends_with('y')))
}

/// Whether the syntax of AT&T may say the size of its general register with
/// a letter after the name.
pub fn takes_suffix(name: &str) -> bool {
    let name = name.strip_prefix('v').unwrap_or(name);
    name.starts_with("cvtsi2") || name.starts_with("cvt") && name.ends_with("2si")
}

/// The registers of an instruction are `xmm`, `ymm` or `mm`; memory says
/// nothing.
fn vector(op: &Op) -> Option<Reg> {
    match op {
        Op::Reg(r) if matches!(r.class, Class::X | Class::Y | Class::Mm) => Some(*r),
        _ => None,
    }
}

fn xmm(op: &Op) -> Result<u8> {
    match op {
        Op::Reg(Reg { class: Class::X, n }) => Ok(*n),
        _ => wrong(),
    }
}

/// The class all the vector registers have, or an error.
fn one_class(ops: &[&Op]) -> Result<Class> {
    let mut class = None;
    for op in ops {
        if let Some(r) = vector(op) {
            if class.is_some_and(|c| c != r.class) {
                return wrong();
            }
            class = Some(r.class);
        } else if !is_mem(op) {
            return wrong();
        }
    }
    class.map_or_else(wrong, Ok)
}

/// Whether AVX has the instruction for `ymm` registers too: not when it
/// works on one element, nor for a few others.
fn has_ymm(name: &str) -> bool {
    let scalar = ["ss", "sd"].iter().any(|s| name.ends_with(s)) && !["packss", "pabsd"].contains(&name)
        || matches!(name, "cvtss2sd" | "cvtsd2ss" | "insertps" | "dppd" | "phminposuw" | "aesimc" | "aeskeygenassist")
        || name.starts_with("pcmpestr")
        || name.starts_with("pcmpistr")
        // Of 256 bits they are of another extension, or their two
        // registers are of two sizes.
        || name.starts_with("aes")
        || name == "pclmulqdq"
        || matches!(name, "cvtps2pd" | "cvtpd2ps" | "cvtdq2pd" | "cvttpd2dq" | "cvtpd2dq");
    !scalar || matches!(name, "pminsd" | "pmaxsd")
}

/// The bytes of the memory an instruction reads or writes, `whole` those of
/// its registers.
fn memory_size(name: &str, whole: u8) -> u8 {
    let name = name.strip_prefix('v').unwrap_or(name);
    if ["pminsd", "pmaxsd", "pabsd"].contains(&name) {
        return whole;
    }
    match name {
        "movd" | "cvtss2sd" | "cvtss2si" | "cvttss2si" | "extractps" | "insertps" | "pbroadcastd" => 4,
        "pextrb" | "pinsrb" | "pbroadcastb" => 1,
        "pextrw" | "pinsrw" | "pbroadcastw" => 2,
        "pextrd" | "pinsrd" => 4,
        "pextrq" | "pinsrq" | "pbroadcastq" | "movq" | "movntq" | "cvtsd2si" | "cvttsd2si" => 8,
        "movlps" | "movlpd" | "movhps" | "movhpd" => 8,
        "cvtps2pd" | "cvtdq2pd" | "movddup" if whole == 16 => 8,
        "cvtps2pd" | "cvtdq2pd" => 16,
        "cvtph2ps" | "cvtps2ph" => whole / 2,
        _ if GATHERS.iter().any(|g| g.0[1..] == *name) => GATHERS.iter().find(|g| g.0[1..] == *name).map_or(0, |g| g.4),
        "inserti128" | "insertf128" | "extracti128" | "extractf128" | "broadcasti128" | "broadcastf128" => 16,
        _ if name.starts_with("pmovsx") || name.starts_with("pmovzx") => match &name[6..] {
            "bq" => whole / 8,
            "bd" | "wq" => whole / 4,
            _ => whole / 2,
        },
        _ if name.ends_with("ss") => 4,
        _ if name.ends_with("sd") => 8,
        _ => whole,
    }
}

pub fn encode(name: &str, suffix: Option<Size>, ops: &[Op], w: &mut Writer) -> Result<()> {
    let whole = ops.iter().filter_map(vector).map(|r| match r.class {
        Class::Y => 32,
        Class::X => 16,
        _ => 8,
    });
    let expected = memory_size(name, whole.max().unwrap_or(16));
    // The number of `cvtsi2sd` has the size that is said.
    if !name.contains("cvtsi2")
        && !name.contains("pd2")
        && ops.iter().any(|o| matches!(o, Op::Mem(m) if m.size.is_some_and(|s| s != expected)))
    {
        return wrong();
    }
    if let Some((op, wide, scalar)) = fused(name) {
        let [d, a, b] = ops else { return wrong() };
        let class = one_class(&[d, a, b])?;
        let (Some(d), Some(a)) = (vector(d), vector(a)) else { return wrong() };
        if class == Class::Mm || scalar && class == Class::Y {
            return wrong();
        }
        return w.vex(Code { prefix: P66, map: MAP2, op, w: wide }, class == Class::Y, d.n, Some(a.n), b, None);
    }
    if let Some(&(_, op, wide)) = AVX3.iter().find(|a| a.0 == name)
        && !matches!(ops, [_, _, Op::Imm(_)])
    {
        let [d, a, b] = ops else { return wrong() };
        let class = one_class(&[d, a, b])?;
        let (Some(d), Some(a)) = (vector(d), vector(a)) else { return wrong() };
        if class == Class::Mm || matches!(name, "vpermd" | "vpermps") && class != Class::Y {
            return wrong();
        }
        return w.vex(Code { prefix: P66, map: MAP2, op, w: wide }, class == Class::Y, d.n, Some(a.n), b, None);
    }
    let broadcast = BROADCASTS.iter().find(|a| a.0 == name).map(|b| b.1);
    let memory_only = match name {
        "vbroadcasti128" => Some(0x5a),
        "vbroadcastf128" => Some(0x1a),
        _ => None,
    };
    if let Some(op) = broadcast.or(memory_only).or((name == "vbroadcastsd").then_some(0x19)) {
        let [Op::Reg(d), src] = ops else { return wrong() };
        let source = is_mem(src) || memory_only.is_none() && xmm(src).is_ok();
        let y = d.class == Class::Y;
        if !source || !(y || d.class == Class::X && broadcast.is_some()) {
            return wrong();
        }
        return w.vex(Code { prefix: P66, map: MAP2, op, w: false }, y, d.n, None, src, None);
    }
    let avx2 = |op, w| Code { prefix: P66, map: MAP2, op, w };
    if let Some(&(_, load, store, wide)) = MASKED.iter().find(|a| a.0 == name) {
        let (op, value, mask, place) = match ops {
            [Op::Reg(d), Op::Reg(m), p @ Op::Mem(_)] => (load, d, m, p),
            [p @ Op::Mem(_), Op::Reg(m), Op::Reg(s)] => (store, s, m, p),
            _ => return wrong(),
        };
        if value.class != mask.class || !matches!(value.class, Class::X | Class::Y) {
            return wrong();
        }
        return w.vex(avx2(op, wide), value.class == Class::Y, value.n, Some(mask.n), place, None);
    }
    if let Some(&(_, op, wide, index, lane)) = GATHERS.iter().find(|a| a.0 == name) {
        let [Op::Reg(d), place @ Op::Mem(m), Op::Reg(mask)] = ops else { return wrong() };
        // As many lanes as the smaller of the two vectors has.
        let bytes = |c: Class| if c == Class::Y { 32 } else { 16 };
        let Some(lanes) = m.lanes else { return wrong() };
        let fits = match index.cmp(&lane) {
            std::cmp::Ordering::Equal => d.class == lanes,
            std::cmp::Ordering::Less => lanes == Class::X,
            std::cmp::Ordering::Greater => d.class == Class::X,
        };
        if !fits || d.class != mask.class || !matches!(d.class, Class::X | Class::Y) {
            return wrong();
        }
        w.gathers = true;
        let y = bytes(d.class).max(bytes(lanes)) == 32;
        return w.vex(avx2(op, wide), y, d.n, Some(mask.n), place, None);
    }
    if let Some(&(_, op)) = CHOICES.iter().find(|a| a.0 == name) {
        let [d, a, b, Op::Reg(mask)] = ops else { return wrong() };
        let class = one_class(&[d, a, b])?;
        let (Some(d), Some(a)) = (vector(d), vector(a)) else { return wrong() };
        if class == Class::Mm || mask.class != class {
            return wrong();
        }
        let c = Code { prefix: P66, map: MAP3, op, w: false };
        let register = Expr::number(i64::from(mask.n) << 4);
        return w.vex(c, class == Class::Y, d.n, Some(a.n), b, Some((&register, 1)));
    }
    if let Some(&(_, op)) = FMA4.iter().find(|a| a.0 == name) {
        // One of the two last operands may be in memory: W says which one is
        // in the place that may.
        let [Op::Reg(d), Op::Reg(a), b, c] = ops else { return wrong() };
        let (place, last, w1) = if is_mem(b) { (b, c, false) } else { (c, b, true) };
        let Op::Reg(last) = last else { return wrong() };
        let other = matches!(place, Op::Reg(r) if r.class != Class::X);
        if other || [d, a, last].iter().any(|r| r.class != Class::X) {
            return wrong();
        }
        let c = Code { prefix: P66, map: MAP3, op, w: w1 };
        let register = Expr::number(i64::from(last.n) << 4);
        return w.vex(c, false, d.n, Some(a.n), place, Some((&register, 1)));
    }
    if let Some((base, y)) = of_ymm(name) {
        let [Op::Reg(Reg { class: Class::X, n }), src] = ops else { return wrong() };
        if !is_mem(src) && vector(src).map(|r| r.class) != Some(if y { Class::Y } else { Class::X }) {
            return wrong();
        }
        let r = row(&base[1..]).expect("a row");
        return w.vex(Code { prefix: r.1, map: r.2, op: r.3, w: false }, y, *n, None, src, None);
    }
    match (name, ops) {
        ("vpermilps" | "vpermilpd", [d, src, Op::Imm(e)]) => {
            let class = one_class(&[d, src])?;
            let Some(d) = vector(d).filter(|d| d.class != Class::Mm) else { return wrong() };
            let c = Code { prefix: P66, map: MAP3, op: if name == "vpermilps" { 4 } else { 5 }, w: false };
            return w.vex(c, class == Class::Y, d.n, None, src, Some((byte(e)?, 1)));
        }
        ("vtestps" | "vtestpd", [d, src]) => {
            let class = one_class(&[d, src])?;
            let Some(d) = vector(d).filter(|d| d.class != Class::Mm) else { return wrong() };
            let c = avx2(if name == "vtestps" { 0x0e } else { 0x0f }, false);
            return w.vex(c, class == Class::Y, d.n, None, src, None);
        }
        ("vcvtph2ps", [Op::Reg(d), src])
            if matches!(d.class, Class::X | Class::Y) && (is_mem(src) || xmm(src).is_ok()) =>
        {
            return w.vex(avx2(0x13, false), d.class == Class::Y, d.n, None, src, None);
        }
        ("vcvtps2ph", [dst, Op::Reg(s), Op::Imm(e)])
            if matches!(s.class, Class::X | Class::Y) && (is_mem(dst) || xmm(dst).is_ok()) =>
        {
            let c = Code { prefix: P66, map: MAP3, op: 0x1d, w: false };
            return w.vex(c, s.class == Class::Y, s.n, None, dst, Some((byte(e)?, 1)));
        }
        // From an `xmm` to a `ymm`, and the other way.
        ("vcvtps2pd" | "vcvtdq2pd", [Op::Reg(Reg { class: Class::Y, n }), src]) => {
            if !is_mem(src) {
                xmm(src)?;
            }
            let r = row(&name[1..]).expect("a row");
            return w.vex(Code { prefix: r.1, map: r.2, op: r.3, w: false }, true, *n, None, src, None);
        }
        (
            "vcvtpd2ps" | "vcvtpd2dq" | "vcvttpd2dq",
            [Op::Reg(Reg { class: Class::X, n }), src @ Op::Reg(Reg { class: Class::Y, .. })],
        ) => {
            let r = row(&name[1..]).expect("a row");
            return w.vex(Code { prefix: r.1, map: r.2, op: r.3, w: false }, true, *n, None, src, None);
        }
        (
            "vcvtpd2ps" | "vcvtpd2dq" | "vcvttpd2dq",
            [Op::Reg(Reg { class: Class::X, n }), src @ Op::Mem(Mem { size: Some(size @ (16 | 32)), .. })],
        ) => {
            let r = row(&name[1..]).expect("a row");
            return w.vex(Code { prefix: r.1, map: r.2, op: r.3, w: false }, *size == 32, *n, None, src, None);
        }
        ("vpermq" | "vpermpd", [Op::Reg(Reg { class: Class::Y, n }), src, Op::Imm(e)]) => {
            if !(is_mem(src) || vector(src).is_some_and(|r| r.class == Class::Y)) {
                return wrong();
            }
            let op = (name == "vpermpd") as u8;
            let c = Code { prefix: P66, map: MAP3, op, w: true };
            return w.vex(c, true, *n, None, src, Some((byte(e)?, 1)));
        }
        ("vpblendd", [d, a, b, Op::Imm(e)]) => {
            let class = one_class(&[d, a, b])?;
            let (Some(d), Some(a)) = (vector(d), vector(a)) else { return wrong() };
            if class == Class::Mm {
                return wrong();
            }
            let c = Code { prefix: P66, map: MAP3, op: 0x02, w: false };
            return w.vex(c, class == Class::Y, d.n, Some(a.n), b, Some((byte(e)?, 1)));
        }
        ("vinserti128" | "vinsertf128", [Op::Reg(d), Op::Reg(a), src, Op::Imm(e)])
            if d.class == Class::Y && a.class == Class::Y && (is_mem(src) || xmm(src).is_ok()) =>
        {
            let c = Code { prefix: P66, map: MAP3, op: if name == "vinserti128" { 0x38 } else { 0x18 }, w: false };
            return w.vex(c, true, d.n, Some(a.n), src, Some((byte(e)?, 1)));
        }
        ("vextracti128" | "vextractf128", [dst, Op::Reg(Reg { class: Class::Y, n }), Op::Imm(e)])
            if is_mem(dst) || xmm(dst).is_ok() =>
        {
            let c = Code { prefix: P66, map: MAP3, op: if name == "vextracti128" { 0x39 } else { 0x19 }, w: false };
            return w.vex(c, true, *n, None, dst, Some((byte(e)?, 1)));
        }
        ("vperm2i128" | "vperm2f128", [d, a, b, Op::Imm(e)]) if one_class(&[d, a, b])? == Class::Y => {
            let (Some(d), Some(a)) = (vector(d), vector(a)) else { return wrong() };
            let c = Code { prefix: P66, map: MAP3, op: if name == "vperm2i128" { 0x46 } else { 0x06 }, w: false };
            return w.vex(c, true, d.n, Some(a.n), b, Some((byte(e)?, 1)));
        }
        _ => {}
    }
    let (plain, avx) = match name.strip_prefix('v') {
        Some(rest) => (rest, true),
        None => (name, false),
    };
    if SPECIAL.contains(&plain) {
        return special(plain, avx, suffix, ops, w);
    }
    if suffix.is_some() {
        return wrong();
    }
    if let Some(&(_, by, imm, digit)) = SHIFTS.iter().find(|s| s.0 == plain) {
        return shift(avx, by, imm, digit, ops, w);
    }
    if let Some((n, base)) = comparison(plain) {
        let mut all = ops.to_vec();
        all.push(Op::Imm(Expr::number(i64::from(n))));
        return table(row(&base).expect("a row"), avx, &all, w);
    }
    let Some(r) = row(plain) else { return wrong() };
    table(r, avx, ops, w)
}

/// An instruction of [`TABLE`].
fn table(r: &Row, avx: bool, ops: &[Op], w: &mut Writer) -> Result<()> {
    let &(name, prefix, map, op, kind) = r;
    let c = Code { prefix, map, op, w: false };
    // The immediate, last.
    let (ops, imm) = match (kind, ops) {
        (TwoImm | TwoImmMm | OneImm | OldImm, [ops @ .., Op::Imm(e)]) => (ops, Some((byte(e)?, 1))),
        (TwoImm | TwoImmMm | OneImm | OldImm, _) => return wrong(),
        (OldXmm0, [a, b, Op::Reg(Reg { class: Class::X, n: 0 })]) if !avx => {
            return table(&(name, prefix, map, op, Old), false, &[a.clone(), b.clone()], w);
        }
        _ => (ops, None),
    };
    if let (Widen, true, [Op::Reg(d), src]) = (kind, avx, ops) {
        if !matches!(d.class, Class::X | Class::Y) || !(is_mem(src) || xmm(src).is_ok()) {
            return wrong();
        }
        return w.vex(c, d.class == Class::Y, d.n, None, src, None);
    }
    let class = one_class(&ops.iter().collect::<Vec<_>>())?;
    let y = class == Class::Y;
    if y && (!avx || !has_ymm(name)) {
        return wrong();
    }
    // Of 16 or of 32 bytes: the name does not say.
    if avx && matches!(name, "cvtpd2ps" | "cvttpd2dq" | "cvtpd2dq") && ops.iter().any(is_mem) {
        return wrong();
    }
    if class == Class::Mm {
        let has = matches!(kind, TwoMm | OneMm | TwoImmMm);
        let [Op::Reg(d), src] = ops else { return wrong() };
        if avx || !has {
            return wrong();
        }
        return w.write(Code { prefix: 0, ..c }, d.n, src, imm, &[]);
    }
    match (kind, ops) {
        (Two | TwoMm | TwoImm | TwoImmMm, [Op::Reg(d), Op::Reg(a), b]) if avx => w.vex(c, y, d.n, Some(a.n), b, imm),
        (One | OneMm | OneImm, [Op::Reg(d), src]) if avx => w.vex(c, y, d.n, None, src, imm),
        (
            Two | TwoMm | TwoImm | TwoImmMm | One | OneMm | OneImm | Widen | Old | OldImm | OldXmm0,
            [Op::Reg(d), src],
        ) if !avx => w.write(c, d.n, src, imm, &[]),
        (Move(store), [dst, src]) => {
            let (reg, rm, op) = match (dst, src) {
                // The shorter VEX prefix, with the registers the other way.
                (Op::Reg(d), Op::Reg(s)) if avx && s.n >= 8 && d.n < 8 => (s.n, dst, store),
                (Op::Reg(d), _) => (d.n, src, op),
                (_, Op::Reg(s)) => (s.n, dst, store),
                _ => return wrong(),
            };
            let c = Code { op, ..c };
            if avx { w.vex(c, y, reg, None, rm, None) } else { w.write(c, reg, rm, None, &[]) }
        }
        (Half(store), [m @ Op::Mem(_), Op::Reg(s)]) if !y => {
            let c = Code { op: store, ..c };
            if avx { w.vex(c, false, s.n, None, m, None) } else { w.write(c, s.n, m, None, &[]) }
        }
        (Half(_), [Op::Reg(d), m @ Op::Mem(_)]) if !avx => w.write(c, d.n, m, None, &[]),
        (Half(_), [Op::Reg(d), Op::Reg(a), m @ Op::Mem(_)]) if avx && !y => w.vex(c, false, d.n, Some(a.n), m, None),
        (Store, [m @ Op::Mem(_), Op::Reg(r)]) | (Load, [Op::Reg(r), m @ Op::Mem(_)]) => {
            if avx {
                w.vex(c, y, r.n, None, m, None)
            } else {
                w.write(c, r.n, m, None, &[])
            }
        }
        _ => wrong(),
    }
}

fn shift(avx: bool, by: u8, imm: u8, digit: u8, ops: &[Op], w: &mut Writer) -> Result<()> {
    let bytes = by == 0;
    let c = |op| Code { prefix: P66, map: MAP1, op, w: false };
    if avx {
        let [Op::Reg(d), Op::Reg(a), n] = ops else { return wrong() };
        if d.class != a.class || !matches!(d.class, Class::X | Class::Y) {
            return wrong();
        }
        let y = d.class == Class::Y;
        return match n {
            Op::Imm(e) => w.vex(c(imm), y, digit, Some(d.n), &Op::Reg(*a), Some((byte(e)?, 1))),
            n if !bytes && (is_mem(n) || xmm(n).is_ok()) => w.vex(c(by), y, d.n, Some(a.n), n, None),
            _ => wrong(),
        };
    }
    let [Op::Reg(d), n] = ops else { return wrong() };
    let mm = d.class == Class::Mm;
    if !mm && d.class != Class::X || mm && bytes {
        return wrong();
    }
    let c = |op| Code { prefix: if mm { 0 } else { P66 }, ..c(op) };
    match n {
        Op::Imm(e) => w.write(c(imm), digit, &ops[0], Some((byte(e)?, 1)), &[]),
        n if !bytes && (is_mem(n) || vector(n).is_some_and(|r| r.class == d.class)) => {
            w.write(c(by), d.n, n, None, &[])
        }
        _ => wrong(),
    }
}

/// The instructions of [`SPECIAL`]: moves between kinds of registers, of one
/// element, and conversions of numbers.
fn special(name: &str, avx: bool, suffix: Option<Size>, ops: &[Op], w: &mut Writer) -> Result<()> {
    let c = |prefix, op| Code { prefix, map: MAP1, op, w: false };
    // Writes with the prefix of the form asked for.
    let mut put = |c: Code, reg: u8, first: Option<u8>, rm: &Op, imm: Option<(&Expr, u8)>| {
        if avx { w.vex(c, false, reg, first, rm, imm) } else { w.write(c, reg, rm, imm, &[]) }
    };
    if suffix.is_some() && !takes_suffix(name) {
        return wrong();
    }
    // The size of a general register, or that memory is said to have.
    let size = |op: &Op| match op {
        Op::Mem(m) => Ok(suffix.or(m.size)),
        op => match general(op) {
            Some((_, s)) if suffix.is_none_or(|x| x == s) => Ok(Some(s)),
            _ => wrong(),
        },
    };
    match (name, ops) {
        ("movss" | "movsd", _) => {
            let p = if name == "movss" { PF3 } else { PF2 };
            match ops {
                [m @ Op::Mem(_), src] => put(c(p, 0x11), xmm(src)?, None, m, None),
                [dst, m @ Op::Mem(_)] => put(c(p, 0x10), xmm(dst)?, None, m, None),
                [dst, src] if !avx => {
                    xmm(src)?;
                    put(c(p, 0x10), xmm(dst)?, None, src, None)
                }
                [dst, a, b] if avx => {
                    let (d, a, n) = (xmm(dst)?, xmm(a)?, xmm(b)?);
                    if n >= 8 && d < 8 {
                        return put(c(p, 0x11), n, Some(a), dst, None);
                    }
                    put(c(p, 0x10), d, Some(a), b, None)
                }
                _ => wrong(),
            }
        }
        ("movhlps" | "movlhps", _) => {
            let c = c(NP, if name == "movhlps" { 0x12 } else { 0x16 });
            match ops {
                [d, s] if !avx => {
                    xmm(s)?;
                    put(c, xmm(d)?, None, s, None)
                }
                [d, a, s] if avx => {
                    xmm(s)?;
                    put(c, xmm(d)?, Some(xmm(a)?), s, None)
                }
                _ => wrong(),
            }
        }
        ("movd" | "movq", [dst, src]) => {
            let q = name == "movq";
            // Between two vector registers or with memory, a quadword has
            // its own opcodes.
            match (vector(dst), vector(src)) {
                (Some(d), Some(s)) if q && d.class == Class::X && s.class == Class::X => {
                    if avx && s.n >= 8 && d.n < 8 {
                        return put(c(P66, 0xd6), s.n, None, dst, None);
                    }
                    put(c(PF3, 0x7e), d.n, None, src, None)
                }
                (Some(d), Some(_)) if q && !avx && one_class(&[dst, src])? == Class::Mm => {
                    put(c(NP, 0x6f), d.n, None, src, None)
                }
                (Some(d), None) if q && is_mem(src) => match d.class {
                    Class::X => put(c(PF3, 0x7e), d.n, None, src, None),
                    Class::Mm if !avx => put(c(NP, 0x6f), d.n, None, src, None),
                    _ => wrong(),
                },
                (None, Some(s)) if q && is_mem(dst) => match s.class {
                    Class::X => put(c(P66, 0xd6), s.n, None, dst, None),
                    Class::Mm if !avx => put(c(NP, 0x7f), s.n, None, dst, None),
                    _ => wrong(),
                },
                (v, u) if v.is_some() != u.is_some() => {
                    let r = v.or(u).expect("one");
                    let (rm, op) = if v.is_some() { (src, 0x6e) } else { (dst, 0x7e) };
                    let wide = match general(rm) {
                        // `movd` of a register of 64 bits moves them all.
                        Some((_, 8)) => true,
                        Some((_, 4)) => false,
                        None if is_mem(rm) => false,
                        _ => return wrong(),
                    };
                    let prefix = match r.class {
                        Class::X => P66,
                        Class::Mm if !avx => NP,
                        _ => return wrong(),
                    };
                    if q && !wide {
                        return wrong();
                    }
                    put(Code { w: wide, ..c(prefix, op) }, r.n, None, rm, None)
                }
                _ => wrong(),
            }
        }
        ("movmskps" | "movmskpd" | "pmovmskb", [Op::Reg(d), Op::Reg(s)]) => {
            let (prefix, op) = match name {
                "movmskps" => (NP, 0x50),
                "movmskpd" => (P66, 0x50),
                _ => (P66, 0xd7),
            };
            if !matches!(d.class, Class::D | Class::Q) {
                return wrong();
            }
            let y = s.class == Class::Y && avx;
            let mm = s.class == Class::Mm && !avx && name == "pmovmskb";
            if !y && !mm && s.class != Class::X {
                return wrong();
            }
            let c = c(if mm { NP } else { prefix }, op);
            if avx { w.vex(c, y, d.n, None, &ops[1], None) } else { w.write(c, d.n, &ops[1], None, &[]) }
        }
        ("pinsrw", [Op::Reg(Reg { class: Class::Mm, n }), src, Op::Imm(e)]) if !avx => {
            if !is_mem(src) && general(src).is_none_or(|g| g.0.class != Class::D) {
                return wrong();
            }
            put(c(NP, 0xc4), *n, None, src, Some((byte(e)?, 1)))
        }
        ("pextrw", [Op::Reg(d), s @ Op::Reg(Reg { class: Class::Mm, .. }), Op::Imm(e)])
            if !avx && d.class == Class::D =>
        {
            put(c(NP, 0xc5), d.n, None, s, Some((byte(e)?, 1)))
        }
        ("pinsrb" | "pinsrw" | "pinsrd" | "pinsrq", [d, rest @ .., src, Op::Imm(e)]) => {
            let first = match rest {
                [] if !avx => None,
                [a] if avx => Some(xmm(a)?),
                _ => return wrong(),
            };
            let wide = name == "pinsrq";
            let reg = general(src).map(|g| g.0.class);
            if !(is_mem(src) || reg == Some(if wide { Class::Q } else { Class::D })) {
                return wrong();
            }
            let c = match name {
                "pinsrw" => c(P66, 0xc4),
                "pinsrb" => Code { map: MAP3, ..c(P66, 0x20) },
                _ => Code { map: MAP3, w: wide, ..c(P66, 0x22) },
            };
            put(c, xmm(d)?, first, src, Some((byte(e)?, 1)))
        }
        ("pextrw", [Op::Reg(d), s, Op::Imm(e)]) if matches!(d.class, Class::D | Class::Q) => {
            xmm(s)?;
            put(c(P66, 0xc5), d.n, None, s, Some((byte(e)?, 1)))
        }
        ("pextrb" | "pextrw" | "pextrd" | "pextrq" | "extractps", [dst, s, Op::Imm(e)]) => {
            let (op, wide) = match name {
                "pextrb" => (0x14, false),
                "pextrw" => (0x15, false),
                "pextrd" => (0x16, false),
                "pextrq" => (0x16, true),
                _ => (0x17, false),
            };
            if !(is_mem(dst) || general(dst).is_some_and(|g| g.0.class == if wide { Class::Q } else { Class::D })) {
                return wrong();
            }
            put(Code { map: MAP3, w: wide, ..c(P66, op) }, xmm(s)?, None, dst, Some((byte(e)?, 1)))
        }
        ("cvtsi2ss" | "cvtsi2sd", [d, rest @ .., src]) => {
            let first = match rest {
                [] if !avx => None,
                [a] if avx => Some(xmm(a)?),
                _ => return wrong(),
            };
            let s = size(src)?.ok_or("the size of the number is not known: a suffix is missing")?;
            if s != 4 && s != 8 {
                return wrong();
            }
            let p = if name == "cvtsi2ss" { PF3 } else { PF2 };
            put(Code { w: s == 8, ..c(p, 0x2a) }, xmm(d)?, first, src, None)
        }
        ("cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si", [dst @ Op::Reg(d), src]) => {
            let s = size(dst)?;
            if !matches!(s, Some(4 | 8)) || !(is_mem(src) || xmm(src).is_ok()) {
                return wrong();
            }
            let p = if name.contains("ss") { PF3 } else { PF2 };
            put(
                Code { w: s == Some(8), ..c(p, if name.starts_with("cvtt") { 0x2c } else { 0x2d }) },
                d.n,
                None,
                src,
                None,
            )
        }
        ("movntq", [m @ Op::Mem(_), Op::Reg(Reg { class: Class::Mm, n })]) if !avx => {
            put(c(NP, 0xe7), *n, None, m, None)
        }
        ("maskmovdqu", [d, s]) => {
            xmm(s)?;
            put(c(P66, 0xf7), xmm(d)?, None, s, None)
        }
        ("pshufw", [Op::Reg(Reg { class: Class::Mm, n }), src, Op::Imm(e)]) if !avx => {
            if !(is_mem(src) || vector(src).is_some_and(|r| r.class == Class::Mm)) {
                return wrong();
            }
            put(c(NP, 0x70), *n, None, src, Some((byte(e)?, 1)))
        }
        _ => wrong(),
    }
}
