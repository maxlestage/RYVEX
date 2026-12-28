//! The instructions of AVX-512 that files of assembly use, in the encoding
//! of EVEX: those of integers on `xmm`, `ymm` and `zmm` registers, 0 to 31,
//! with their masks (`{%k1}{z}`) and the elements of memory they repeat
//! (`{1to8}`); those of the masks; and what came with them in the encoding
//! of VEX, `{vex} vpmadd52luq` and AES on `ymm`.
//!
//! The statements of functions do not have them: nobody says there that the
//! registers 16 to 31 or the masks are used.

use super::{Class, Code, MAP1, MAP2, MAP3, Mem, Op, Reg, Writer, X86, byte, general, wrong};
use crate::source::{Expr, Result, Source, split_operands};

/// What an instruction does with its operands, the one written last.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    /// Two sources, the first in the syntax may be memory.
    Three,
    /// The same after an immediate of one byte.
    ThreeImm,
    /// The immediate and one source.
    TwoImm,
    /// A shift by an immediate, whose digit is in ModRM.
    Shift(u8),
    /// A shift by the low half of an `xmm` register or of memory.
    Count,
    /// A load, whose store has this opcode.
    Move(u8),
    /// A comparison into a mask; the kind is the immediate.
    CompareImm,
    Compare,
    /// A part of a register, to a register or memory.
    Extract,
    /// A part of a register changed.
    Insert,
    /// A part of memory, repeated.
    Repeat,
    /// The first element of an `xmm` register or of memory repeated, or
    /// with this opcode a general register.
    Spread(u8),
}

/// What is read of memory, which the short displacement counts in.
#[derive(Clone, Copy, PartialEq)]
enum Unit {
    /// As much as the register has.
    Whole,
    /// The same, or one element of these bytes repeated.
    Lanes(u8),
    /// These bytes.
    Part(u8),
}

use Form::*;
use Unit::*;

/// The name, the mandatory prefix, the map, the opcode, W.
type Row = (&'static str, u8, &'static [u8], u8, bool, Form, Unit);

const P66: u8 = 0x66;
const PF3: u8 = 0xf3;
const PF2: u8 = 0xf2;

const TABLE: &[Row] = &[
    ("vpclmulqdq", P66, MAP3, 0x44, false, ThreeImm, Whole),
    ("vaesenc", P66, MAP2, 0xdc, false, Three, Whole),
    ("vaesenclast", P66, MAP2, 0xdd, false, Three, Whole),
    ("vaesdec", P66, MAP2, 0xde, false, Three, Whole),
    ("vaesdeclast", P66, MAP2, 0xdf, false, Three, Whole),
    ("vpandd", P66, MAP1, 0xdb, false, Three, Lanes(4)),
    ("vpandq", P66, MAP1, 0xdb, true, Three, Lanes(8)),
    ("vpandnd", P66, MAP1, 0xdf, false, Three, Lanes(4)),
    ("vpandnq", P66, MAP1, 0xdf, true, Three, Lanes(8)),
    ("vpord", P66, MAP1, 0xeb, false, Three, Lanes(4)),
    ("vporq", P66, MAP1, 0xeb, true, Three, Lanes(8)),
    ("vpxord", P66, MAP1, 0xef, false, Three, Lanes(4)),
    ("vpxorq", P66, MAP1, 0xef, true, Three, Lanes(8)),
    ("vpternlogd", P66, MAP3, 0x25, false, ThreeImm, Lanes(4)),
    ("vpternlogq", P66, MAP3, 0x25, true, ThreeImm, Lanes(8)),
    ("vmovdqu8", PF2, MAP1, 0x6f, false, Move(0x7f), Whole),
    ("vmovdqu16", PF2, MAP1, 0x6f, true, Move(0x7f), Whole),
    ("vmovdqu32", PF3, MAP1, 0x6f, false, Move(0x7f), Whole),
    ("vmovdqu64", PF3, MAP1, 0x6f, true, Move(0x7f), Whole),
    ("vmovdqa32", P66, MAP1, 0x6f, false, Move(0x7f), Whole),
    ("vmovdqa64", P66, MAP1, 0x6f, true, Move(0x7f), Whole),
    ("vmovups", 0, MAP1, 0x10, false, Move(0x11), Whole),
    ("vmovupd", P66, MAP1, 0x10, true, Move(0x11), Whole),
    ("vmovaps", 0, MAP1, 0x28, false, Move(0x29), Whole),
    ("vmovapd", P66, MAP1, 0x28, true, Move(0x29), Whole),
    ("vpshufb", P66, MAP2, 0x00, false, Three, Whole),
    ("vpaddb", P66, MAP1, 0xfc, false, Three, Whole),
    ("vpaddw", P66, MAP1, 0xfd, false, Three, Whole),
    ("vpaddd", P66, MAP1, 0xfe, false, Three, Lanes(4)),
    ("vpaddq", P66, MAP1, 0xd4, true, Three, Lanes(8)),
    ("vpsubb", P66, MAP1, 0xf8, false, Three, Whole),
    ("vpsubw", P66, MAP1, 0xf9, false, Three, Whole),
    ("vpsubd", P66, MAP1, 0xfa, false, Three, Lanes(4)),
    ("vpsubq", P66, MAP1, 0xfb, true, Three, Lanes(8)),
    ("vpmuludq", P66, MAP1, 0xf4, true, Three, Lanes(8)),
    ("vpmuldq", P66, MAP2, 0x28, true, Three, Lanes(8)),
    ("vpmulld", P66, MAP2, 0x40, false, Three, Lanes(4)),
    ("vpmullq", P66, MAP2, 0x40, true, Three, Lanes(8)),
    ("vpmadd52luq", P66, MAP2, 0xb4, true, Three, Lanes(8)),
    ("vpmadd52huq", P66, MAP2, 0xb5, true, Three, Lanes(8)),
    ("vpslldq", P66, MAP1, 0x73, false, Shift(7), Whole),
    ("vpsrldq", P66, MAP1, 0x73, false, Shift(3), Whole),
    ("vpsrld", P66, MAP1, 0x72, false, Shift(2), Lanes(4)),
    ("vpsrlq", P66, MAP1, 0x73, true, Shift(2), Lanes(8)),
    ("vpslld", P66, MAP1, 0x72, false, Shift(6), Lanes(4)),
    ("vpsllq", P66, MAP1, 0x73, true, Shift(6), Lanes(8)),
    ("vpsrad", P66, MAP1, 0x72, false, Shift(4), Lanes(4)),
    ("vpsraq", P66, MAP1, 0x72, true, Shift(4), Lanes(8)),
    ("vprord", P66, MAP1, 0x72, false, Shift(0), Lanes(4)),
    ("vprorq", P66, MAP1, 0x72, true, Shift(0), Lanes(8)),
    ("vprold", P66, MAP1, 0x72, false, Shift(1), Lanes(4)),
    ("vprolq", P66, MAP1, 0x72, true, Shift(1), Lanes(8)),
    ("vpsrld", P66, MAP1, 0xd2, false, Count, Part(16)),
    ("vpsrlq", P66, MAP1, 0xd3, true, Count, Part(16)),
    ("vpslld", P66, MAP1, 0xf2, false, Count, Part(16)),
    ("vpsllq", P66, MAP1, 0xf3, true, Count, Part(16)),
    ("vpsrad", P66, MAP1, 0xe2, false, Count, Part(16)),
    ("vpsraq", P66, MAP1, 0xe2, true, Count, Part(16)),
    ("vprorvd", P66, MAP2, 0x14, false, Three, Lanes(4)),
    ("vprorvq", P66, MAP2, 0x14, true, Three, Lanes(8)),
    ("vprolvd", P66, MAP2, 0x15, false, Three, Lanes(4)),
    ("vprolvq", P66, MAP2, 0x15, true, Three, Lanes(8)),
    ("vpsrlvd", P66, MAP2, 0x45, false, Three, Lanes(4)),
    ("vpsrlvq", P66, MAP2, 0x45, true, Three, Lanes(8)),
    ("vpsravd", P66, MAP2, 0x46, false, Three, Lanes(4)),
    ("vpsravq", P66, MAP2, 0x46, true, Three, Lanes(8)),
    ("vpsllvd", P66, MAP2, 0x47, false, Three, Lanes(4)),
    ("vpsllvq", P66, MAP2, 0x47, true, Three, Lanes(8)),
    ("vpunpckldq", P66, MAP1, 0x62, false, Three, Lanes(4)),
    ("vpunpckhdq", P66, MAP1, 0x6a, false, Three, Lanes(4)),
    ("vpunpcklqdq", P66, MAP1, 0x6c, true, Three, Lanes(8)),
    ("vpunpckhqdq", P66, MAP1, 0x6d, true, Three, Lanes(8)),
    ("vpblendmb", P66, MAP2, 0x66, false, Three, Whole),
    ("vpblendmw", P66, MAP2, 0x66, true, Three, Whole),
    ("vpblendmd", P66, MAP2, 0x64, false, Three, Lanes(4)),
    ("vpblendmq", P66, MAP2, 0x64, true, Three, Lanes(8)),
    ("vpermd", P66, MAP2, 0x36, false, Three, Lanes(4)),
    ("vpermq", P66, MAP2, 0x36, true, Three, Lanes(8)),
    ("vpermq", P66, MAP3, 0x00, true, TwoImm, Lanes(8)),
    ("vpermi2d", P66, MAP2, 0x76, false, Three, Lanes(4)),
    ("vpermi2q", P66, MAP2, 0x76, true, Three, Lanes(8)),
    ("vpermt2d", P66, MAP2, 0x7e, false, Three, Lanes(4)),
    ("vpermt2q", P66, MAP2, 0x7e, true, Three, Lanes(8)),
    ("vpshufd", P66, MAP1, 0x70, false, TwoImm, Lanes(4)),
    ("vpalignr", P66, MAP3, 0x0f, false, ThreeImm, Whole),
    ("valignd", P66, MAP3, 0x03, false, ThreeImm, Lanes(4)),
    ("valignq", P66, MAP3, 0x03, true, ThreeImm, Lanes(8)),
    ("vshuff32x4", P66, MAP3, 0x23, false, ThreeImm, Lanes(4)),
    ("vshuff64x2", P66, MAP3, 0x23, true, ThreeImm, Lanes(8)),
    ("vshufi32x4", P66, MAP3, 0x43, false, ThreeImm, Lanes(4)),
    ("vshufi64x2", P66, MAP3, 0x43, true, ThreeImm, Lanes(8)),
    ("vpcmpub", P66, MAP3, 0x3e, false, CompareImm, Whole),
    ("vpcmpuw", P66, MAP3, 0x3e, true, CompareImm, Whole),
    ("vpcmpud", P66, MAP3, 0x1e, false, CompareImm, Lanes(4)),
    ("vpcmpuq", P66, MAP3, 0x1e, true, CompareImm, Lanes(8)),
    ("vpcmpb", P66, MAP3, 0x3f, false, CompareImm, Whole),
    ("vpcmpw", P66, MAP3, 0x3f, true, CompareImm, Whole),
    ("vpcmpd", P66, MAP3, 0x1f, false, CompareImm, Lanes(4)),
    ("vpcmpq", P66, MAP3, 0x1f, true, CompareImm, Lanes(8)),
    ("vpcmpeqb", P66, MAP1, 0x74, false, Compare, Whole),
    ("vpcmpeqw", P66, MAP1, 0x75, false, Compare, Whole),
    ("vpcmpeqd", P66, MAP1, 0x76, false, Compare, Lanes(4)),
    ("vpcmpeqq", P66, MAP2, 0x29, true, Compare, Lanes(8)),
    ("vpcmpgtb", P66, MAP1, 0x64, false, Compare, Whole),
    ("vpcmpgtw", P66, MAP1, 0x65, false, Compare, Whole),
    ("vpcmpgtd", P66, MAP1, 0x66, false, Compare, Lanes(4)),
    ("vpcmpgtq", P66, MAP2, 0x37, true, Compare, Lanes(8)),
    ("vptestmb", P66, MAP2, 0x26, false, Compare, Whole),
    ("vptestmw", P66, MAP2, 0x26, true, Compare, Whole),
    ("vptestmd", P66, MAP2, 0x27, false, Compare, Lanes(4)),
    ("vptestmq", P66, MAP2, 0x27, true, Compare, Lanes(8)),
    ("vptestnmb", PF3, MAP2, 0x26, false, Compare, Whole),
    ("vptestnmw", PF3, MAP2, 0x26, true, Compare, Whole),
    ("vptestnmd", PF3, MAP2, 0x27, false, Compare, Lanes(4)),
    ("vptestnmq", PF3, MAP2, 0x27, true, Compare, Lanes(8)),
    ("vextractf32x4", P66, MAP3, 0x19, false, Extract, Part(16)),
    ("vextractf64x2", P66, MAP3, 0x19, true, Extract, Part(16)),
    ("vextractf32x8", P66, MAP3, 0x1b, false, Extract, Part(32)),
    ("vextractf64x4", P66, MAP3, 0x1b, true, Extract, Part(32)),
    ("vextracti32x4", P66, MAP3, 0x39, false, Extract, Part(16)),
    ("vextracti64x2", P66, MAP3, 0x39, true, Extract, Part(16)),
    ("vextracti32x8", P66, MAP3, 0x3b, false, Extract, Part(32)),
    ("vextracti64x4", P66, MAP3, 0x3b, true, Extract, Part(32)),
    ("vinsertf32x4", P66, MAP3, 0x18, false, Insert, Part(16)),
    ("vinsertf64x2", P66, MAP3, 0x18, true, Insert, Part(16)),
    ("vinsertf32x8", P66, MAP3, 0x1a, false, Insert, Part(32)),
    ("vinsertf64x4", P66, MAP3, 0x1a, true, Insert, Part(32)),
    ("vinserti32x4", P66, MAP3, 0x38, false, Insert, Part(16)),
    ("vinserti64x2", P66, MAP3, 0x38, true, Insert, Part(16)),
    ("vinserti32x8", P66, MAP3, 0x3a, false, Insert, Part(32)),
    ("vinserti64x4", P66, MAP3, 0x3a, true, Insert, Part(32)),
    ("vbroadcastf32x4", P66, MAP2, 0x1a, false, Repeat, Part(16)),
    ("vbroadcastf64x2", P66, MAP2, 0x1a, true, Repeat, Part(16)),
    ("vbroadcastf32x8", P66, MAP2, 0x1b, false, Repeat, Part(32)),
    ("vbroadcastf64x4", P66, MAP2, 0x1b, true, Repeat, Part(32)),
    ("vbroadcasti32x4", P66, MAP2, 0x5a, false, Repeat, Part(16)),
    ("vbroadcasti64x2", P66, MAP2, 0x5a, true, Repeat, Part(16)),
    ("vbroadcasti32x8", P66, MAP2, 0x5b, false, Repeat, Part(32)),
    ("vbroadcasti64x4", P66, MAP2, 0x5b, true, Repeat, Part(32)),
    ("vpbroadcastb", P66, MAP2, 0x78, false, Spread(0x7a), Part(1)),
    ("vpbroadcastw", P66, MAP2, 0x79, false, Spread(0x7b), Part(2)),
    ("vpbroadcastd", P66, MAP2, 0x58, false, Spread(0x7c), Part(4)),
    ("vpbroadcastq", P66, MAP2, 0x59, true, Spread(0x7c), Part(8)),
];

/// Those AVX has with the operands of its own; there, its encoding.
const OF_AVX: &[&str] = &[
    "vmovups",
    "vmovupd",
    "vmovaps",
    "vmovapd",
    "vpshufb",
    "vpaddb",
    "vpaddw",
    "vpaddd",
    "vpaddq",
    "vpsubb",
    "vpsubw",
    "vpsubd",
    "vpsubq",
    "vpmuludq",
    "vpmuldq",
    "vpmulld",
    "vpslldq",
    "vpsrldq",
    "vpsrld",
    "vpsrlq",
    "vpslld",
    "vpsllq",
    "vpsrad",
    "vpsrlvd",
    "vpsrlvq",
    "vpsravd",
    "vpsllvd",
    "vpsllvq",
    "vpunpckldq",
    "vpunpckhdq",
    "vpunpcklqdq",
    "vpunpckhqdq",
    "vpermd",
    "vpermq",
    "vpshufd",
    "vpalignr",
    "vpcmpeqb",
    "vpcmpeqw",
    "vpcmpeqd",
    "vpcmpeqq",
    "vpcmpgtb",
    "vpcmpgtw",
    "vpcmpgtd",
    "vpcmpgtq",
    "vpbroadcastb",
    "vpbroadcastw",
    "vpbroadcastd",
    "vpbroadcastq",
];

/// Those without a mask.
fn is_bare(name: &str) -> bool {
    name.starts_with("vaes") || matches!(name, "vpclmulqdq" | "vpslldq" | "vpsrldq")
}

/// An operand, and what is written in braces after it.
struct Arg {
    what: What,
    mask: Option<u8>,
    zero: bool,
    /// `{1to8}`: how many times the element is repeated.
    times: Option<u8>,
}

#[derive(Clone)]
enum What {
    /// The bytes of a register of vectors, and its number.
    Vector(u8, u8),
    Mask(u8),
    Other(Op),
}

fn is_mem(a: &Arg) -> bool {
    matches!(a.what, What::Other(Op::Mem(_)))
}

pub fn is_register(name: &str) -> bool {
    register(&name.to_ascii_lowercase()).is_some()
}

fn register(name: &str) -> Option<What> {
    let digits = name.find(|c: char| c.is_ascii_digit())?;
    let (kind, n) = name.split_at(digits);
    let n: u8 = n.parse().ok()?;
    match kind {
        "xmm" if n < 32 => Some(What::Vector(16, n)),
        "ymm" if n < 32 => Some(What::Vector(32, n)),
        "zmm" if n < 32 => Some(What::Vector(64, n)),
        "k" if n < 8 => Some(What::Mask(n)),
        _ => None,
    }
}

fn arg(x: &X86, text: &str, src: &Source) -> Result<Arg> {
    let (main, mut marks) = text.split_at(text.find('{').unwrap_or(text.len()));
    let main = main.trim();
    let known = main.strip_prefix('%').and_then(|r| register(&r.to_ascii_lowercase()));
    let what = match known {
        Some(what) => what,
        None => What::Other(x.operand(main, src)?),
    };
    let mut arg = Arg { what, mask: None, zero: false, times: None };
    while let Some(after) = marks.trim_start().strip_prefix('{') {
        let (mark, rest) = after.split_once('}').ok_or("a brace is not closed")?;
        marks = rest;
        match mark.trim() {
            "z" => arg.zero = true,
            m if m.starts_with('%') => match register(&m[1..]) {
                Some(What::Mask(n)) if n > 0 && arg.mask.is_none() => arg.mask = Some(n),
                _ => return Err(format!("{{{m}}} is no mask")),
            },
            m => match m.strip_prefix("1to").and_then(|n| n.parse().ok()) {
                Some(n) if arg.times.is_none() => arg.times = Some(n),
                _ => return Err(format!("{{{m}}} is not known here")),
            },
        }
    }
    if !marks.trim().is_empty() { wrong() } else { Ok(arg) }
}

/// Reads an instruction, if it is one of these with an operand that only
/// they have.
pub fn read(x: &X86, text: &str, src: &mut Source) -> Result<bool> {
    let (asked, text) = match text.strip_prefix('{').and_then(|t| t.split_once('}')) {
        Some((mark, rest)) => (Some(mark.trim()), rest.trim()),
        None => (None, text),
    };
    if !matches!(asked, None | Some("vex" | "evex")) {
        return Err(format!("{{{}}} is not known here", asked.unwrap_or_default()));
    }
    let (word, operands) = text.split_at(text.find(char::is_whitespace).unwrap_or(text.len()));
    let name = word.to_ascii_lowercase();
    let mut w = Writer::new(x.long, false, true, vec![]);
    if name.starts_with('k') {
        let args: Vec<Arg> = split_operands(operands).iter().map(|t| arg(x, t, src)).collect::<Result<_>>()?;
        if !of_masks(&name, &args, &mut w)? {
            return Ok(false);
        }
        src.bytes(w.bytes, w.fixes);
        return Ok(true);
    }
    // `vpcmpltuq a, b, k1` is a comparison with its immediate.
    let (name, kind) = match comparison(&name) {
        Some((name, kind)) => (name, Some(kind)),
        None => (name, None),
    };
    let rows: Vec<&Row> = TABLE.iter().filter(|r| r.0 == name).collect();
    if matches!(name.as_str(), "vmovd" | "vmovq") {
        let args: Vec<Arg> = split_operands(operands).iter().map(|t| arg(x, t, src)).collect::<Result<_>>()?;
        if asked.is_some() || !args.iter().any(|a| matches!(a.what, What::Vector(16, 16..))) {
            return Ok(false);
        }
        element(name == "vmovq", &args, &mut w)?;
        src.bytes(w.bytes, w.fixes);
        return Ok(true);
    }
    if rows.is_empty() {
        return if asked.is_some() {
            Err(format!("{{{}}} before {name}", asked.unwrap_or_default()))
        } else {
            Ok(false)
        };
    }
    let mut args: Vec<Arg> = split_operands(operands).iter().map(|t| arg(x, t, src)).collect::<Result<_>>()?;
    args.reverse();
    if let Some(kind) = kind {
        args.push(Arg { what: What::Other(Op::Imm(Expr::number(kind))), mask: None, zero: false, times: None });
    }
    let own = args.iter().any(|a| {
        matches!(a.what, What::Vector(64, _) | What::Vector(_, 16..) | What::Mask(_))
            || a.mask.is_some()
            || a.zero
            || a.times.is_some()
    });
    let of_vex = match asked {
        Some("vex") => true,
        Some(_) => false,
        None => !own,
    };
    if of_vex {
        // AVX shifts no memory by an immediate, repeats no general register
        // and moves no quadwords by those of a register.
        let newer = match rows[0].5 {
            Shift(_) => {
                args.last().is_some_and(|a| matches!(a.what, What::Other(Op::Imm(_)))) && args.iter().any(is_mem)
            }
            Spread(_) => args.iter().any(|a| matches!(a.what, What::Other(Op::Reg(_)))),
            _ => name == "vpermq" && !matches!(args.last(), Some(Arg { what: What::Other(Op::Imm(_)), .. })),
        };
        if OF_AVX.contains(&name.as_str()) && asked.is_none() && !newer {
            return Ok(false);
        }
        // On `ymm`, AES came later than AVX2; the others have to be asked.
        let later = name.starts_with("vaes") || name == "vpclmulqdq";
        if later || asked.is_some() && name.starts_with("vpmadd52") && !own {
            three_of_vex(rows[0], &args, &mut w)?;
            src.bytes(w.bytes, w.fixes);
            return Ok(true);
        }
        if asked.is_some() {
            return wrong();
        }
    }
    if is_bare(&name) && args.iter().any(|a| a.mask.is_some() || a.zero) {
        return wrong();
    }
    for row in &rows {
        if encode(row, &args, &mut w)? {
            src.bytes(w.bytes, w.fixes);
            return Ok(true);
        }
    }
    wrong()
}

/// `vmovd` and `vmovq`: the first element of an `xmm` register, with a
/// general register, memory or another one.
fn element(wide: bool, args: &[Arg], w: &mut Writer) -> Result<()> {
    if args.iter().any(|a| a.mask.is_some() || a.zero || a.times.is_some()) {
        return wrong();
    }
    let class = if wide { Class::Q } else { Class::D };
    let of_vector = |n: u8| Op::Reg(Reg { class: Class::X, n });
    let (prefix, op, reg, rm) = match args {
        [Arg { what: What::Other(op @ Op::Reg(_)), .. }, Arg { what: What::Vector(16, d), .. }] => {
            (P66, 0x6e, *d, op.clone())
        }
        [Arg { what: What::Vector(16, s), .. }, Arg { what: What::Other(op @ Op::Reg(_)), .. }] => {
            (P66, 0x7e, *s, op.clone())
        }
        [Arg { what: What::Other(m @ Op::Mem(_)), .. }, Arg { what: What::Vector(16, d), .. }] => {
            if wide {
                (PF3, 0x7e, *d, m.clone())
            } else {
                (P66, 0x6e, *d, m.clone())
            }
        }
        [Arg { what: What::Vector(16, s), .. }, Arg { what: What::Other(m @ Op::Mem(_)), .. }] => {
            if wide {
                (P66, 0xd6, *s, m.clone())
            } else {
                (P66, 0x7e, *s, m.clone())
            }
        }
        [Arg { what: What::Vector(16, s), .. }, Arg { what: What::Vector(16, d), .. }] if wide => {
            (PF3, 0x7e, *d, of_vector(*s))
        }
        _ => return wrong(),
    };
    if matches!(&rm, Op::Reg(r) if r.class != class && r.class != Class::X) {
        return wrong();
    }
    let c = Code { prefix, map: MAP1, op, w: wide };
    let unit = Part(if wide { 8 } else { 4 });
    w.evex(&Evex { c, size: 16, reg, v: 0, mask: 0, zero: false, times: None, unit }, &rm, None)
}

/// `vpcmpltuq`: the name with an immediate, and the immediate.
fn comparison(name: &str) -> Option<(String, i64)> {
    let rest = name.strip_prefix("vpcmp")?;
    let kinds = [("eq", 0), ("lt", 1), ("le", 2), ("neq", 4), ("nlt", 5), ("nle", 6)];
    let (kind, n) = kinds.iter().find(|(k, _)| {
        rest.strip_prefix(k).is_some_and(|r| matches!(r, "ub" | "uw" | "ud" | "uq" | "b" | "w" | "d" | "q"))
    })?;
    // `vpcmpeqq` has an opcode of its own.
    if *kind == "eq" && rest.len() == 3 {
        return None;
    }
    Some((format!("vpcmp{}", &rest[kind.len()..]), *n))
}

/// Three operands, and perhaps an immediate, in the encoding of VEX.
fn three_of_vex(row: &Row, args: &[Arg], w: &mut Writer) -> Result<()> {
    let &(_, prefix, map, op, wide, form, _) = row;
    let (args, imm) = match (form, args) {
        (ThreeImm, [args @ .., Arg { what: What::Other(Op::Imm(e)), .. }]) => (args, Some((byte(e)?, 1))),
        (Three, args) => (args, None),
        _ => return wrong(),
    };
    let [Arg { what: What::Vector(size, d), .. }, Arg { what: What::Vector(other, a), .. }, b] = args else {
        return wrong();
    };
    let rm = match &b.what {
        What::Vector(n, r) if n == size => Op::Reg(Reg { class: Class::X, n: *r }),
        What::Other(m @ Op::Mem(_)) => m.clone(),
        _ => return wrong(),
    };
    if size != other {
        return wrong();
    }
    w.vex(Code { prefix, map, op, w: wide }, *size == 32, *d, Some(*a), &rm, imm)
}

/// Writes one of the table; not when the operands are not of its form.
fn encode(row: &Row, args: &[Arg], w: &mut Writer) -> Result<bool> {
    let &(_, prefix, map, op, wide, form, unit) = row;
    let c = Code { prefix, map, op, w: wide };
    let (args, imm) = match (form, args) {
        (
            ThreeImm | TwoImm | Shift(_) | CompareImm | Extract | Insert,
            [args @ .., Arg { what: What::Other(Op::Imm(e)), mask: None, zero: false, times: None }],
        ) => (args, Some(byte(e)?)),
        (ThreeImm | TwoImm | Shift(_) | CompareImm | Extract | Insert, _) => return Ok(false),
        _ => (args, None),
    };
    // Only what is written has a mask, only memory is repeated.
    let Some(first) = args.first() else { return Ok(false) };
    if args[1..].iter().any(|a| a.mask.is_some() || a.zero) || first.times.is_some() {
        return Ok(false);
    }
    let vector = |a: &Arg| if let What::Vector(size, n) = a.what { Some((size, n)) } else { None };
    let part = if let Part(n) = unit { n } else { 0 };
    let mut e = Evex { c, size: 0, reg: 0, v: 0, mask: first.mask.unwrap_or(0), zero: first.zero, times: None, unit };
    // The operand of ModRM, and the size of its register.
    let (rm, own) = match (form, args) {
        (Three | ThreeImm, [d, a, b]) => {
            let (Some((size, d)), Some((other, a))) = (vector(d), vector(a)) else { return Ok(false) };
            if size != other {
                return Ok(false);
            }
            (e.size, e.reg, e.v) = (size, d, a);
            (b, size)
        }
        (Compare | CompareImm, [Arg { what: What::Mask(k), .. }, a, b]) if !first.zero => {
            let Some((size, a)) = vector(a) else { return Ok(false) };
            (e.size, e.reg, e.v) = (size, *k, a);
            (b, size)
        }
        (TwoImm, [d, b]) => {
            let Some((size, d)) = vector(d) else { return Ok(false) };
            (e.size, e.reg) = (size, d);
            (b, size)
        }
        (Shift(digit), [d, b]) => {
            let Some((size, d)) = vector(d) else { return Ok(false) };
            (e.size, e.reg, e.v) = (size, digit, d);
            (b, size)
        }
        (Count | Insert, [d, a, b]) => {
            let (Some((size, d)), Some((other, a))) = (vector(d), vector(a)) else { return Ok(false) };
            if size != other || form == Insert && size <= part {
                return Ok(false);
            }
            (e.size, e.reg, e.v) = (size, d, a);
            (b, part)
        }
        (Move(store), [d, b]) => match (vector(d), vector(b)) {
            (Some((size, d)), _) => {
                (e.size, e.reg) = (size, d);
                (b, size)
            }
            (None, Some((size, s))) if !first.zero => {
                (e.size, e.reg, e.c.op) = (size, s, store);
                (first, 0)
            }
            _ => return Ok(false),
        },
        (Extract, [d, s]) => {
            let Some((size, s)) = vector(s).filter(|s| s.0 > part) else { return Ok(false) };
            if first.zero && vector(d).is_none() {
                return Ok(false);
            }
            (e.size, e.reg) = (size, s);
            (d, part)
        }
        (Repeat, [d, b]) => {
            let Some((size, d)) = vector(d).filter(|d| d.0 > part) else { return Ok(false) };
            (e.size, e.reg) = (size, d);
            (b, 0)
        }
        (Spread(of_general), [d, b]) => {
            let Some((size, d)) = vector(d) else { return Ok(false) };
            (e.size, e.reg) = (size, d);
            if let What::Other(op @ Op::Reg(_)) = &b.what {
                let wanted = if wide { Class::Q } else { Class::D };
                if general(op).is_none_or(|g| g.0.class != wanted) {
                    return Ok(false);
                }
                e.c.op = of_general;
            }
            (b, 16)
        }
        _ => return Ok(false),
    };
    // They move elements between the halves or the quarters of a register.
    if e.size == 16 && (row.0.starts_with("vperm") && !row.0.contains("2") || row.0.starts_with("vshuf")) {
        return Ok(false);
    }
    if e.zero && e.mask == 0 {
        return Err("{z} without a mask".into());
    }
    let to = match &rm.what {
        What::Vector(size, n) if *size == own => Op::Reg(Reg { class: Class::X, n: *n }),
        What::Other(op @ Op::Mem(Mem { lanes: None, .. })) => op.clone(),
        What::Other(op @ Op::Reg(_)) if matches!(form, Spread(_)) => op.clone(),
        _ => return Ok(false),
    };
    if let Some(n) = rm.times {
        let Lanes(lane) = unit else { return Ok(false) };
        if !matches!(to, Op::Mem(_)) || n != e.size / lane {
            return Err(format!("{{1to{n}}} is not what this instruction reads"));
        }
        e.times = Some(lane);
    }
    w.evex(&e, &to, imm)?;
    Ok(true)
}

/// What the prefix of EVEX says.
struct Evex {
    c: Code,
    /// The bytes of the vectors.
    size: u8,
    reg: u8,
    v: u8,
    mask: u8,
    zero: bool,
    /// The bytes of the element of memory that is repeated.
    times: Option<u8>,
    unit: Unit,
}

impl Writer {
    fn evex(&mut self, e: &Evex, rm: &Op, imm: Option<&Expr>) -> Result<()> {
        // The bits 3 and 4 of a register are both in the first byte.
        let (b, x) = match rm {
            Op::Reg(r) => (r.n >> 3 & 1, r.n >> 4),
            Op::Mem(m) => {
                self.memory_prefixes(m)?;
                (if let super::Base::Reg(b) = m.base { b >> 3 } else { 0 }, m.index.map_or(0, |i| i.0 >> 3))
            }
            _ => return wrong(),
        };
        let extended = e.reg > 7 || e.v > 7 || x | b != 0;
        if !self.long && (extended || matches!(rm, Op::Reg(r) if r.class == Class::Q)) {
            return Err("a register that code of 32 bits does not have".into());
        }
        let map = if e.c.map == MAP1 {
            1
        } else if e.c.map == MAP2 {
            2
        } else {
            3
        };
        let pp = [0, P66, PF3, PF2].iter().position(|p| *p == e.c.prefix).expect("one of them") as u8;
        self.bytes.extend([
            0x62,
            (!e.reg >> 3 & 1) << 7 | (1 - x) << 6 | (1 - b) << 5 | (!e.reg >> 4 & 1) << 4 | map,
            (e.c.w as u8) << 7 | (!e.v & 15) << 3 | 4 | pp,
            (e.zero as u8) << 7 | (e.size / 32) << 5 | (e.times.is_some() as u8) << 4 | (!e.v >> 4 & 1) << 3 | e.mask,
            e.c.op,
        ]);
        self.unit = match (e.times, e.unit) {
            (Some(lane), _) => lane,
            (None, Part(n)) => n,
            _ => e.size,
        };
        self.modrm(e.reg, rm, imm.is_some() as u8)?;
        match imm {
            Some(e) => self.value(e, 1, crate::source::FixKind::Abs(1)),
            None => Ok(()),
        }
    }
}

/// The instructions of the masks: the end of a name says how many bits.
fn of_masks(name: &str, args: &[Arg], w: &mut Writer) -> Result<bool> {
    if args.iter().any(|a| a.mask.is_some() || a.zero || a.times.is_some()) {
        return wrong();
    }
    let args: Vec<&What> = args.iter().map(|a| &a.what).collect();
    let mask = |n: u8| Op::Reg(Reg { class: Class::X, n });
    if let Some((op, prefix, wide)) = [("kunpckbw", P66, false), ("kunpckwd", 0, false), ("kunpckdq", 0, true)]
        .iter()
        .find(|k| k.0 == name)
        .map(|k| (0x4b, k.1, k.2))
    {
        let [What::Mask(b), What::Mask(a), What::Mask(d)] = args[..] else { return wrong() };
        w.vex(Code { prefix, map: MAP1, op, w: wide }, true, *d, Some(*a), &mask(*b), None)?;
        return Ok(true);
    }
    let Some((stem, bits)) = name.split_at_checked(name.len() - 1) else { return Ok(false) };
    let (prefix, wide) = match bits {
        "b" => (P66, false),
        "w" => (0, false),
        "d" => (P66, true),
        "q" => (0, true),
        _ => return Ok(false),
    };
    let c = |op| Code { prefix, map: MAP1, op, w: wide };
    let three = [("kand", 0x41), ("kandn", 0x42), ("kor", 0x45), ("kxnor", 0x46), ("kxor", 0x47), ("kadd", 0x4a)];
    if let Some((_, op)) = three.iter().find(|k| k.0 == stem) {
        let [What::Mask(b), What::Mask(a), What::Mask(d)] = args[..] else { return wrong() };
        w.vex(c(*op), true, *d, Some(*a), &mask(*b), None)?;
        return Ok(true);
    }
    if let Some((_, op)) = [("knot", 0x44), ("kortest", 0x98), ("ktest", 0x99)].iter().find(|k| k.0 == stem) {
        let [What::Mask(b), What::Mask(a)] = args[..] else { return wrong() };
        w.vex(c(*op), false, *a, None, &mask(*b), None)?;
        return Ok(true);
    }
    match (stem, &args[..]) {
        ("kshiftr" | "kshiftl", [What::Other(Op::Imm(e)), What::Mask(b), What::Mask(d)]) => {
            let op = 0x30 + 2 * (stem == "kshiftl") as u8 + matches!(bits, "d" | "q") as u8;
            let c = Code { prefix: P66, map: MAP3, op, w: matches!(bits, "w" | "q") };
            w.vex(c, false, *d, None, &mask(*b), Some((byte(e)?, 1)))?;
        }
        ("kmov", [What::Mask(b), What::Mask(d)]) => w.vex(c(0x90), false, *d, None, &mask(*b), None)?,
        ("kmov", [What::Other(m @ Op::Mem(_)), What::Mask(d)]) => w.vex(c(0x90), false, *d, None, m, None)?,
        ("kmov", [What::Mask(s), What::Other(m @ Op::Mem(_))]) => w.vex(c(0x91), false, *s, None, m, None)?,
        ("kmov", [What::Mask(_), What::Other(r)] | [What::Other(r), What::Mask(_)]) => {
            let wanted = if bits == "q" { Class::Q } else { Class::D };
            let Some((g, _)) = general(r).filter(|g| g.0.class == wanted) else { return wrong() };
            let c = |op| match bits {
                "b" => Code { prefix: P66, map: MAP1, op, w: false },
                "w" => Code { prefix: 0, map: MAP1, op, w: false },
                _ => Code { prefix: PF2, map: MAP1, op, w: bits == "q" },
            };
            match args[..] {
                [What::Mask(s), _] => w.vex(c(0x93), false, g.n, None, &mask(*s), None)?,
                [_, What::Mask(d)] => w.vex(c(0x92), false, *d, None, r, None)?,
                _ => unreachable!("one is a mask"),
            }
        }
        ("kshiftr" | "kshiftl" | "kmov", _) => return wrong(),
        _ => return Ok(false),
    }
    Ok(true)
}
