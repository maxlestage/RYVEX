//! The assembler of x86, of 64 and of 32 bits: the instructions that
//! headers and programs write in inline assembly, in the syntax of AT&T and
//! in that of Intel (without `%` before the registers). An instruction it
//! does not know, an operand it is not sure of, are refused.
//!
//! The encodings are those clang and gas choose, but where one of two of
//! the same length is as good.

mod evex;
pub(crate) mod half;
mod sse;
mod x87;

use crate::source::{Expr, Fix, FixKind, Item, Result, Source, Syntax, split_operands};

/// The kind of a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// `al`, `sil`, `r8b`: numbers 4 to 7 want a REX prefix.
    B,
    /// `ah`, `ch`, `dh`, `bh`, numbered 4 to 7: no REX prefix with them.
    H,
    W,
    D,
    Q,
    X,
    Y,
    Mm,
    Seg,
    Cr,
    Dr,
    St,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reg {
    class: Class,
    n: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    None,
    Rip,
    Reg(u8),
}

#[derive(Clone, Debug, PartialEq)]
struct Mem {
    seg: Option<u8>,
    base: Base,
    index: Option<(u8, u8)>,
    /// The index is a register of vectors, of this class: the instructions
    /// that gather take no other address, and nothing else takes it.
    lanes: Option<Class>,
    disp: Expr,
    /// The bytes `dword ptr` says.
    size: Option<u8>,
    /// The registers of the address are of 32 bits in code of 64.
    addr32: bool,
    /// They are of 16 bits.
    addr16: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Op {
    Reg(Reg),
    Imm(Expr),
    Mem(Mem),
    /// The target of a direct jump or call.
    Label(Expr),
}

/// The size of an operation on general registers, in bytes.
type Size = u8;

/// An opcode: its mandatory prefix (0 for none), the bytes before it, REX.W.
#[derive(Clone, Copy, Debug)]
struct Code {
    prefix: u8,
    map: &'static [u8],
    op: u8,
    w: bool,
}

const MAP0: &[u8] = &[];
const MAP1: &[u8] = &[0x0f];
const MAP2: &[u8] = &[0x0f, 0x38];
const MAP3: &[u8] = &[0x0f, 0x3a];

fn code(map: &'static [u8], op: u8) -> Code {
    Code { prefix: 0, map, op, w: false }
}

/// The opcode of an operation of integers: one for bytes, the next for the
/// other sizes.
fn sized(map: &'static [u8], op: u8, s: Size) -> Code {
    Code { prefix: if s == 2 { 0x66 } else { 0 }, map, op: if s == 1 { op } else { op + 1 }, w: s == 8 }
}

/// The opcode of an operation of integers that has no form for bytes.
fn wide(map: &'static [u8], op: u8, s: Size) -> Code {
    Code { prefix: if s == 2 { 0x66 } else { 0 }, map, op, w: s == 8 }
}

const CONDITIONS: [(&str, u8); 30] = [
    ("o", 0),
    ("no", 1),
    ("b", 2),
    ("c", 2),
    ("nae", 2),
    ("ae", 3),
    ("nb", 3),
    ("nc", 3),
    ("e", 4),
    ("z", 4),
    ("ne", 5),
    ("nz", 5),
    ("be", 6),
    ("na", 6),
    ("a", 7),
    ("nbe", 7),
    ("s", 8),
    ("ns", 9),
    ("p", 10),
    ("pe", 10),
    ("np", 11),
    ("po", 11),
    ("l", 12),
    ("nge", 12),
    ("ge", 13),
    ("nl", 13),
    ("le", 14),
    ("ng", 14),
    ("g", 15),
    ("nle", 15),
];

/// The number of a condition as `setcc` names it.
pub fn condition(name: &str) -> Option<u8> {
    CONDITIONS.iter().find(|c| c.0 == name).map(|c| c.1)
}

/// Instructions without operands, and their bytes. A `q` or an `l` at the
/// end of a name is part of it.
const PLAIN: [(&str, &[u8]); 124] = [
    ("fcompp", &[0xde, 0xd9]),
    ("fucompp", &[0xda, 0xe9]),
    ("fxtract", &[0xd9, 0xf4]),
    ("fdecstp", &[0xd9, 0xf6]),
    ("fincstp", &[0xd9, 0xf7]),
    ("fyl2xp1", &[0xd9, 0xf9]),
    ("nop", &[0x90]),
    ("pause", &[0xf3, 0x90]),
    ("hlt", &[0xf4]),
    ("cld", &[0xfc]),
    ("std", &[0xfd]),
    ("cli", &[0xfa]),
    ("sti", &[0xfb]),
    ("clc", &[0xf8]),
    ("stc", &[0xf9]),
    ("cmc", &[0xf5]),
    ("lahf", &[0x9f]),
    ("sahf", &[0x9e]),
    ("cpuid", &[0x0f, 0xa2]),
    ("rdtsc", &[0x0f, 0x31]),
    ("rdtscp", &[0x0f, 0x01, 0xf9]),
    ("rdpmc", &[0x0f, 0x33]),
    ("rdmsr", &[0x0f, 0x32]),
    ("wrmsr", &[0x0f, 0x30]),
    ("syscall", &[0x0f, 0x05]),
    ("sysenter", &[0x0f, 0x34]),
    ("ud2", &[0x0f, 0x0b]),
    ("ud2a", &[0x0f, 0x0b]),
    ("int3", &[0xcc]),
    ("lfence", &[0x0f, 0xae, 0xe8]),
    ("mfence", &[0x0f, 0xae, 0xf0]),
    ("sfence", &[0x0f, 0xae, 0xf8]),
    ("cltd", &[0x99]),
    ("cdq", &[0x99]),
    ("cwtl", &[0x98]),
    ("cwde", &[0x98]),
    ("cbtw", &[0x66, 0x98]),
    ("cbw", &[0x66, 0x98]),
    ("cwtd", &[0x66, 0x99]),
    ("cwd", &[0x66, 0x99]),
    ("leave", &[0xc9]),
    ("leavew", &[0x66, 0xc9]),
    ("lretw", &[0x66, 0xcb]),
    ("xgetbv", &[0x0f, 0x01, 0xd0]),
    ("xsetbv", &[0x0f, 0x01, 0xd1]),
    ("xend", &[0x0f, 0x01, 0xd5]),
    ("xtest", &[0x0f, 0x01, 0xd6]),
    ("rdpkru", &[0x0f, 0x01, 0xee]),
    ("wrpkru", &[0x0f, 0x01, 0xef]),
    ("clac", &[0x0f, 0x01, 0xca]),
    ("stac", &[0x0f, 0x01, 0xcb]),
    ("monitor", &[0x0f, 0x01, 0xc8]),
    ("mwait", &[0x0f, 0x01, 0xc9]),
    ("monitorx", &[0x0f, 0x01, 0xfa]),
    ("mwaitx", &[0x0f, 0x01, 0xfb]),
    ("clzero", &[0x0f, 0x01, 0xfc]),
    ("rdpru", &[0x0f, 0x01, 0xfd]),
    ("invlpgb", &[0x0f, 0x01, 0xfe]),
    ("tlbsync", &[0x0f, 0x01, 0xff]),
    ("vmcall", &[0x0f, 0x01, 0xc1]),
    ("vmlaunch", &[0x0f, 0x01, 0xc2]),
    ("vmresume", &[0x0f, 0x01, 0xc3]),
    ("vmxoff", &[0x0f, 0x01, 0xc4]),
    ("vmfunc", &[0x0f, 0x01, 0xd4]),
    ("vmrun", &[0x0f, 0x01, 0xd8]),
    ("vmmcall", &[0x0f, 0x01, 0xd9]),
    ("vmload", &[0x0f, 0x01, 0xda]),
    ("vmsave", &[0x0f, 0x01, 0xdb]),
    ("stgi", &[0x0f, 0x01, 0xdc]),
    ("clgi", &[0x0f, 0x01, 0xdd]),
    ("encls", &[0x0f, 0x01, 0xcf]),
    ("enclu", &[0x0f, 0x01, 0xd7]),
    ("enclv", &[0x0f, 0x01, 0xc0]),
    ("pconfig", &[0x0f, 0x01, 0xc5]),
    ("wrmsrns", &[0x0f, 0x01, 0xc6]),
    ("serialize", &[0x0f, 0x01, 0xe8]),
    ("saveprevssp", &[0xf3, 0x0f, 0x01, 0xea]),
    ("setssbsy", &[0xf3, 0x0f, 0x01, 0xe8]),
    ("wbnoinvd", &[0xf3, 0x0f, 0x09]),
    ("iret", &[0xcf]),
    ("iretl", &[0xcf]),
    ("lret", &[0xcb]),
    ("lretl", &[0xcb]),
    ("clts", &[0x0f, 0x06]),
    ("sysretl", &[0x0f, 0x07]),
    ("sysexit", &[0x0f, 0x35]),
    ("sysexitl", &[0x0f, 0x35]),
    ("invd", &[0x0f, 0x08]),
    ("wbinvd", &[0x0f, 0x09]),
    ("emms", &[0x0f, 0x77]),
    ("endbr64", &[0xf3, 0x0f, 0x1e, 0xfa]),
    ("endbr32", &[0xf3, 0x0f, 0x1e, 0xfb]),
    ("vzeroupper", &[0xc5, 0xf8, 0x77]),
    ("vzeroall", &[0xc5, 0xfc, 0x77]),
    ("fninit", &[0xdb, 0xe3]),
    ("finit", &[0x9b, 0xdb, 0xe3]),
    ("fnclex", &[0xdb, 0xe2]),
    ("fclex", &[0x9b, 0xdb, 0xe2]),
    ("fwait", &[0x9b]),
    ("wait", &[0x9b]),
    ("fnop", &[0xd9, 0xd0]),
    ("fchs", &[0xd9, 0xe0]),
    ("fabs", &[0xd9, 0xe1]),
    ("ftst", &[0xd9, 0xe4]),
    ("fxam", &[0xd9, 0xe5]),
    ("fld1", &[0xd9, 0xe8]),
    ("fldl2t", &[0xd9, 0xe9]),
    ("fldl2e", &[0xd9, 0xea]),
    ("fldpi", &[0xd9, 0xeb]),
    ("fldlg2", &[0xd9, 0xec]),
    ("fldln2", &[0xd9, 0xed]),
    ("fldz", &[0xd9, 0xee]),
    ("f2xm1", &[0xd9, 0xf0]),
    ("fyl2x", &[0xd9, 0xf1]),
    ("fptan", &[0xd9, 0xf2]),
    ("fpatan", &[0xd9, 0xf3]),
    ("fprem1", &[0xd9, 0xf5]),
    ("fprem", &[0xd9, 0xf8]),
    ("fsqrt", &[0xd9, 0xfa]),
    ("fsincos", &[0xd9, 0xfb]),
    ("frndint", &[0xd9, 0xfc]),
    ("fscale", &[0xd9, 0xfd]),
    ("fsin", &[0xd9, 0xfe]),
    ("fcos", &[0xd9, 0xff]),
];

/// Those of code of 64 bits alone.
/// Those of code of 32 bits, and of 16.
const PLAIN32: [(&str, &[u8]); 19] = [
    ("pushal", &[0x60]),
    ("popal", &[0x61]),
    ("pushaw", &[0x66, 0x60]),
    ("popaw", &[0x66, 0x61]),
    ("pusha", &[0x60]),
    ("popa", &[0x61]),
    ("pushad", &[0x60]),
    ("popad", &[0x61]),
    ("leavel", &[0xc9]),
    ("daa", &[0x27]),
    ("das", &[0x2f]),
    ("aaa", &[0x37]),
    ("aas", &[0x3f]),
    ("into", &[0xce]),
    ("salc", &[0xd6]),
    ("aam", &[0xd4, 0x0a]),
    ("aad", &[0xd5, 0x0a]),
    ("iretw", &[0x66, 0xcf]),
    ("icebp", &[0xf1]),
];

const PLAIN64: [(&str, &[u8]); 14] = [
    ("cqto", &[0x48, 0x99]),
    ("cqo", &[0x48, 0x99]),
    ("cltq", &[0x48, 0x98]),
    ("cdqe", &[0x48, 0x98]),
    ("leaveq", &[0xc9]),
    ("swapgs", &[0x0f, 0x01, 0xf8]),
    ("iretq", &[0x48, 0xcf]),
    ("sysretq", &[0x48, 0x0f, 0x07]),
    ("lretq", &[0x48, 0xcb]),
    ("tdcall", &[0x66, 0x0f, 0x01, 0xcc]),
    ("seamcall", &[0x66, 0x0f, 0x01, 0xcf]),
    ("eretu", &[0xf3, 0x0f, 0x01, 0xca]),
    ("erets", &[0xf2, 0x0f, 0x01, 0xca]),
    ("pushfq", &[0x9c]),
];

/// Instructions of one operand in memory: the mandatory prefix, the opcode
/// after `0F` or alone, the digit of ModRM, REX.W.
const MEMORY: [(&str, u8, bool, u8, u8, bool); 83] = [
    ("fisttps", 0, false, 0xdf, 1, false),
    ("fisttpl", 0, false, 0xdb, 1, false),
    ("fisttpll", 0, false, 0xdd, 1, false),
    ("fbld", 0, false, 0xdf, 4, false),
    ("fbstp", 0, false, 0xdf, 6, false),
    ("prefetchnta", 0, true, 0x18, 0, false),
    ("prefetcht0", 0, true, 0x18, 1, false),
    ("prefetcht1", 0, true, 0x18, 2, false),
    ("prefetcht2", 0, true, 0x18, 3, false),
    ("prefetchw", 0, true, 0x0d, 1, false),
    ("clflush", 0, true, 0xae, 7, false),
    ("clflushopt", 0x66, true, 0xae, 7, false),
    ("clwb", 0x66, true, 0xae, 6, false),
    ("ldmxcsr", 0, true, 0xae, 2, false),
    ("stmxcsr", 0, true, 0xae, 3, false),
    ("fxsave", 0, true, 0xae, 0, false),
    ("fxrstor", 0, true, 0xae, 1, false),
    ("fxsave64", 0, true, 0xae, 0, true),
    ("fxrstor64", 0, true, 0xae, 1, true),
    ("fxsaveq", 0, true, 0xae, 0, true),
    ("fxrstorq", 0, true, 0xae, 1, true),
    ("xsave", 0, true, 0xae, 4, false),
    ("xrstor", 0, true, 0xae, 5, false),
    ("xsaveopt", 0, true, 0xae, 6, false),
    ("xsavec", 0, true, 0xc7, 4, false),
    ("xsaves", 0, true, 0xc7, 5, false),
    ("xsave64", 0, true, 0xae, 4, true),
    ("xrstor64", 0, true, 0xae, 5, true),
    ("xsaveopt64", 0, true, 0xae, 6, true),
    ("xsavec64", 0, true, 0xc7, 4, true),
    ("xsaves64", 0, true, 0xc7, 5, true),
    ("xrstors", 0, true, 0xc7, 3, false),
    ("xrstors64", 0, true, 0xc7, 3, true),
    ("cldemote", 0, true, 0x1c, 0, false),
    ("clrssbsy", 0xf3, true, 0xae, 6, false),
    ("rstorssp", 0xf3, true, 0x01, 5, false),
    ("vmptrld", 0, true, 0xc7, 6, false),
    ("vmptrst", 0, true, 0xc7, 7, false),
    ("vmclear", 0x66, true, 0xc7, 6, false),
    ("vmxon", 0xf3, true, 0xc7, 6, false),
    ("cmpxchg8b", 0, true, 0xc7, 1, false),
    ("cmpxchg16b", 0, true, 0xc7, 1, true),
    ("invlpg", 0, true, 0x01, 7, false),
    ("sgdt", 0, true, 0x01, 0, false),
    ("sgdtw", 0x66, true, 0x01, 0, false),
    ("sgdtl", 0, true, 0x01, 0, false),
    ("sgdtq", 0, true, 0x01, 0, false),
    ("sidt", 0, true, 0x01, 1, false),
    ("sidtw", 0x66, true, 0x01, 1, false),
    ("sidtl", 0, true, 0x01, 1, false),
    ("sidtq", 0, true, 0x01, 1, false),
    ("lgdt", 0, true, 0x01, 2, false),
    ("lgdtw", 0x66, true, 0x01, 2, false),
    ("lgdtl", 0, true, 0x01, 2, false),
    ("lgdtq", 0, true, 0x01, 2, false),
    ("lidt", 0, true, 0x01, 3, false),
    ("lidtw", 0x66, true, 0x01, 3, false),
    ("lidtl", 0, true, 0x01, 3, false),
    ("lidtq", 0, true, 0x01, 3, false),
    ("fldcw", 0, false, 0xd9, 5, false),
    ("fnstcw", 0, false, 0xd9, 7, false),
    ("fldenv", 0, false, 0xd9, 4, false),
    ("fnstenv", 0, false, 0xd9, 6, false),
    ("fnsave", 0, false, 0xdd, 6, false),
    ("frstor", 0, false, 0xdd, 4, false),
    ("flds", 0, false, 0xd9, 0, false),
    ("fldl", 0, false, 0xdd, 0, false),
    ("fldt", 0, false, 0xdb, 5, false),
    ("fsts", 0, false, 0xd9, 2, false),
    ("fstl", 0, false, 0xdd, 2, false),
    ("fstps", 0, false, 0xd9, 3, false),
    ("fstpl", 0, false, 0xdd, 3, false),
    ("fstpt", 0, false, 0xdb, 7, false),
    ("filds", 0, false, 0xdf, 0, false),
    ("fildl", 0, false, 0xdb, 0, false),
    ("fildll", 0, false, 0xdf, 5, false),
    ("fildq", 0, false, 0xdf, 5, false),
    ("fists", 0, false, 0xdf, 2, false),
    ("fistl", 0, false, 0xdb, 2, false),
    ("fistps", 0, false, 0xdf, 3, false),
    ("fistpl", 0, false, 0xdb, 3, false),
    ("fistpll", 0, false, 0xdf, 7, false),
    ("fistpq", 0, false, 0xdf, 7, false),
];

/// Operations between registers of the x87 whose operands are `st` and
/// `st(i)`: the bytes, the second plus `i`.
const STACK: [(&str, u8, u8); 16] = [
    ("ffreep", 0xdf, 0xc0),
    ("fxch", 0xd9, 0xc8),
    ("fld", 0xd9, 0xc0),
    ("fstp", 0xdd, 0xd8),
    ("fst", 0xdd, 0xd0),
    ("ffree", 0xdd, 0xc0),
    ("fucom", 0xdd, 0xe0),
    ("fucomp", 0xdd, 0xe8),
    ("fcom", 0xd8, 0xd0),
    ("fcomp", 0xd8, 0xd8),
    ("fcomi", 0xdb, 0xf0),
    ("fcomip", 0xdf, 0xf0),
    ("fcompi", 0xdf, 0xf0),
    ("fucomi", 0xdb, 0xe8),
    ("fucomip", 0xdf, 0xe8),
    ("fucompi", 0xdf, 0xe8),
];

pub struct X86 {
    /// Code of 64 bits, or of 32.
    pub long: bool,
    /// There may be code of 64 bits: the module is one of x86-64, or a file.
    has64: bool,
    /// Code of 16 bits (`.code16`), written as that of 32 is and then
    /// changed by [`to16`].
    half: bool,
    /// `.code16gcc`: what the stack holds is of 4 bytes all the same.
    words: bool,
    pub intel: bool,
    /// The text is a file: its symbols may be anywhere, and the bytes are
    /// those of GNU as.
    file: bool,
    /// The prefixes written alone, for the next instruction.
    pending: Vec<u8>,
}

impl X86 {
    pub fn new(long: bool, intel: bool, file: bool) -> X86 {
        X86 { long, has64: long || file, half: false, words: false, intel, file, pending: vec![] }
    }

    /// For the assembly of a unit of C compiled for 16 bits (`-m16`), which
    /// starts as after `.code16gcc`.
    pub fn half(self) -> X86 {
        X86 { half: true, words: true, ..self }
    }

    /// The bytes the stack holds an address in.
    fn word(&self) -> u8 {
        match (self.long, self.half && !self.words) {
            (true, _) => 8,
            (_, true) => 2,
            _ => 4,
        }
    }

    /// The register of a name.
    fn register(&self, name: &str) -> Option<Reg> {
        let name = name.to_ascii_lowercase();
        let reg = |class, n: usize| Some(Reg { class, n: n as u8 });
        let at = |list: &[&str]| list.iter().position(|x| *x == name);
        let low = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
        let found = if let Some(n) = at(&["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]) {
            reg(Class::B, n)
        } else if let Some(n) = at(&["ah", "ch", "dh", "bh"]) {
            reg(Class::H, n + 4)
        } else if let Some(n) = at(&low) {
            reg(Class::W, n)
        } else if let Some(n) = name.strip_prefix('e').and_then(|r| low.iter().position(|x| *x == r)) {
            reg(Class::D, n)
        } else if let Some(n) = name.strip_prefix('r').and_then(|r| low.iter().position(|x| *x == r)) {
            reg(Class::Q, n)
        } else if let Some(n) = at(&["es", "cs", "ss", "ds", "fs", "gs"]) {
            reg(Class::Seg, n)
        } else if name == "st" {
            reg(Class::St, 0)
        } else {
            let digits = name.find(|c: char| c.is_ascii_digit())?;
            let (kind, rest) = name.split_at(digits);
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            let n: usize = rest[..end].parse().ok()?;
            let class = match (kind, &rest[end..]) {
                ("r", "") if (8..16).contains(&n) => Class::Q,
                ("r", "d") if (8..16).contains(&n) => Class::D,
                ("r", "w") if (8..16).contains(&n) => Class::W,
                ("r", "b" | "l") if (8..16).contains(&n) => Class::B,
                ("xmm", "") if n < 16 => Class::X,
                ("ymm", "") if n < 16 => Class::Y,
                ("mm", "") if n < 8 => Class::Mm,
                ("cr", "") if matches!(n, 0 | 2 | 3 | 4 | 8) => Class::Cr,
                ("db" | "dr", "") if n < 8 => Class::Dr,
                ("st(", ")") if n < 8 => Class::St,
                _ => return None,
            };
            reg(class, n)
        }?;
        // What code of 32 bits does not have.
        let missing = found.class == Class::Q || found.class == Class::B && found.n >= 4 || found.n >= 8;
        (self.long || !missing).then_some(found)
    }

    fn operand(&self, text: &str, src: &Source) -> Result<Op> {
        if self.intel { self.intel_operand(text, src) } else { self.att_operand(text, src) }
    }

    fn att_operand(&self, text: &str, src: &Source) -> Result<Op> {
        if let Some(imm) = text.strip_prefix('$') {
            return Ok(Op::Imm(src.expr(imm)?));
        }
        let mut rest = text;
        let mut seg = None;
        if let Some(name) = text.strip_prefix('%') {
            let squeezed: String = name.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(r) = self.register(&squeezed) {
                return Ok(Op::Reg(r));
            }
            match name.split_once(':') {
                Some((s, after)) if let Some(Reg { class: Class::Seg, n }) = self.register(s.trim()) => {
                    seg = Some(n);
                    rest = after.trim();
                }
                _ => return Err(format!("no register {text}")),
            }
        }
        // disp(base, index, scale): the parenthesis that holds a register.
        let open =
            rest.rfind('(').filter(|&at| rest.ends_with(')') && rest[at + 1..].trim_start().starts_with(['%', ',']));
        let (disp, inner) = match open {
            Some(at) => (&rest[..at], Some(&rest[at + 1..rest.len() - 1])),
            None => (rest, None),
        };
        let disp = if disp.trim().is_empty() { Expr::default() } else { src.expr(disp)? };
        let mut mem =
            Mem { seg, base: Base::None, index: None, lanes: None, disp, size: None, addr32: false, addr16: false };
        if let Some(inner) = inner {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if parts.len() > 3 {
                return Err(format!("no address {text}"));
            }
            let mut regs = vec![];
            for p in parts.iter().take(2) {
                regs.push(match p.strip_prefix('%') {
                    Some(name) => Some(name),
                    None if p.is_empty() => None,
                    None => return Err(format!("no address {text}")),
                });
            }
            let scale = match parts.get(2) {
                Some(s) if !s.is_empty() => src.number(s)?,
                _ => 1,
            };
            self.address(&mut mem, regs[0], regs.get(1).copied().flatten(), scale)?;
        }
        Ok(Op::Mem(mem))
    }

    /// Puts the registers of an address in it.
    fn address(&self, mem: &mut Mem, base: Option<&str>, index: Option<&str>, scale: i64) -> Result<()> {
        let mut classes = vec![];
        let (base, index) = (base.map(str::trim), index.map(str::trim));
        if let Some(b) = base {
            mem.base = match self.register(b) {
                Some(Reg { class: class @ (Class::Q | Class::D), n }) => {
                    classes.push(class);
                    Base::Reg(n)
                }
                Some(Reg { class: class @ Class::W, n }) if !self.long => {
                    classes.push(class);
                    Base::Reg(n)
                }
                None if b.eq_ignore_ascii_case("rip") && self.long && index.is_none() => Base::Rip,
                _ => return Err(format!("an address from {b}")),
            };
        }
        if let Some(i) = index {
            let (class, n) = match self.register(i) {
                Some(Reg { class: class @ (Class::X | Class::Y), n }) if [1, 2, 4, 8].contains(&scale) => {
                    mem.lanes = Some(class);
                    mem.index = Some((n, scale as u8));
                    mem.addr32 = self.long && classes.first() == Some(&Class::D);
                    return Ok(());
                }
                Some(Reg { class: class @ (Class::Q | Class::D), n }) => (class, n),
                Some(Reg { class: class @ Class::W, n }) if !self.long => (class, n),
                _ => return Err(format!("an address indexed by {i}")),
            };
            if n == 4 || ![1, 2, 4, 8].contains(&scale) {
                return Err(format!("an address indexed by {i} * {scale}"));
            }
            classes.push(class);
            mem.index = Some((n, scale as u8));
        }
        if classes.len() == 2 && classes[0] != classes[1] {
            return Err("an address of registers of two sizes".into());
        }
        mem.addr16 = classes.first() == Some(&Class::W);
        if mem.addr16 && half_address(mem).is_none() {
            return Err("an address of registers of 16 bits that no instruction has".into());
        }
        mem.addr32 = self.long && classes.first() == Some(&Class::D);
        Ok(())
    }

    fn intel_operand(&self, text: &str, src: &Source) -> Result<Op> {
        if let Some(r) = self.register(&text.chars().filter(|c| !c.is_whitespace()).collect::<String>()) {
            return Ok(Op::Reg(r));
        }
        // The address is cut at these, which a name in quotes may have.
        if text.split('"').skip(1).step_by(2).any(|name| name.contains(['[', ']', '+', '-', '*', ':', '\\'])) {
            return Err(format!("the name in quotes of {text} is not supported in the syntax of Intel"));
        }
        let mut rest = text;
        let mut size = None;
        let lower = text.to_ascii_lowercase();
        const SIZES: [(&str, u8); 9] = [
            ("byte", 1),
            ("word", 2),
            ("dword", 4),
            ("qword", 8),
            ("tbyte", 10),
            ("xmmword", 16),
            ("oword", 16),
            ("ymmword", 32),
            ("mmword", 8),
        ];
        for (word, bytes) in SIZES {
            if let Some(after) = lower.strip_prefix(word)
                && let Some(p) = after.trim_start().strip_prefix("ptr")
            {
                size = Some(bytes);
                rest = text[text.len() - p.len()..].trim();
            }
        }
        let mut seg = None;
        if let Some((s, after)) = rest.split_once(':')
            && let Some(Reg { class: Class::Seg, n }) = self.register(s.trim())
        {
            seg = Some(n);
            rest = after.trim();
        }
        let Some(open) = rest.find('[') else {
            if size.is_some() || seg.is_some() {
                let disp = src.expr(rest)?;
                return Ok(Op::Mem(Mem {
                    seg,
                    base: Base::None,
                    index: None,
                    lanes: None,
                    disp,
                    size,
                    addr32: false,
                    addr16: false,
                }));
            }
            if let Some(sym) = lower.strip_prefix("offset ") {
                return Ok(Op::Imm(src.expr(&text[text.len() - sym.len()..])?));
            }
            let e = src.expr(rest)?;
            // A symbol alone is the memory at its address, or where a jump
            // goes.
            return Ok(if e.constant().is_some() { Op::Imm(e) } else { Op::Label(e) });
        };
        let inner = rest[open + 1..].strip_suffix(']').ok_or("an address is not closed")?;
        if inner.contains(['[', ']']) {
            return Err(format!("no address {text}"));
        }
        // Terms added together: registers, one times a scale, numbers and
        // one symbol.
        let (mut base, mut index, mut scale) = (None, None, 1);
        let mut disp = rest[..open].trim().to_string();
        let mut sign = '+';
        let mut term = String::new();
        let mut terms = vec![];
        for c in inner.chars().chain(['+']) {
            if matches!(c, '+' | '-') && !term.trim().is_empty() {
                terms.push((sign, std::mem::take(&mut term)));
                sign = c;
            } else if c == '-' {
                sign = if sign == '-' { '+' } else { '-' };
            } else if c != '+' {
                term.push(c);
            }
        }
        for (sign, term) in &terms {
            let term = term.trim();
            let is_reg = |t: &str| self.register(t).is_some() || t.eq_ignore_ascii_case("rip");
            let factors: Vec<&str> = term.split('*').map(str::trim).collect();
            match factors[..] {
                [r] if is_reg(r) && *sign == '+' => {
                    if base.is_none() {
                        base = Some(r.to_string());
                    } else if index.is_none() {
                        index = Some(r.to_string());
                    } else {
                        return Err(format!("no address {text}"));
                    }
                }
                [r, s] | [s, r] if is_reg(r) && *sign == '+' => {
                    if index.is_some() {
                        return Err(format!("no address {text}"));
                    }
                    index = Some(r.to_string());
                    scale = src.number(s)?;
                }
                _ if factors.iter().any(|f| is_reg(f)) => return Err(format!("no address {text}")),
                _ => {
                    disp.push(*sign);
                    disp.push_str(term);
                }
            }
        }
        // `[rax + rsp]`: rsp is no index.
        if index.as_deref().is_some_and(|i| i.eq_ignore_ascii_case("rsp") || i.eq_ignore_ascii_case("esp"))
            && scale == 1
        {
            std::mem::swap(&mut base, &mut index);
        }
        let disp = if disp.is_empty() { Expr::default() } else { src.expr(&disp)? };
        let mut mem = Mem { seg, base: Base::None, index: None, lanes: None, disp, size, addr32: false, addr16: false };
        self.address(&mut mem, base.as_deref(), index.as_deref(), scale)?;
        Ok(Op::Mem(mem))
    }
}

/// An instruction being written.
struct Writer {
    long: bool,
    /// The code is of 16 bits.
    half: bool,
    file: bool,
    bytes: Vec<u8>,
    fixes: Vec<Fix>,
    /// The prefixes of the same statement, that go after those of the
    /// address and of the size.
    prefixes: Vec<u8>,
    /// The instruction takes an address with a vector of indices.
    gathers: bool,
    /// The bytes that a displacement of one byte counts in (EVEX).
    unit: u8,
}

/// How an immediate of 4 bytes is written: an operation of 64 bits extends
/// it with its sign.
fn immediate(wide: bool, size: u8) -> FixKind {
    if wide && size == 4 { FixKind::Signed32 } else { FixKind::Abs(size) }
}

fn segment_prefix(n: u8) -> u8 {
    [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65][n as usize]
}

/// The field of ModRM of an address of registers of 16 bits, or of none.
fn half_address(m: &Mem) -> Option<u8> {
    let base = match m.base {
        Base::Reg(n) => Some(n),
        Base::None => None,
        Base::Rip => return None,
    };
    let index = match m.index {
        Some((n, 1)) => Some(n),
        Some(_) => return None,
        None => None,
    };
    const PAIRS: [(Option<u8>, Option<u8>); 9] = [
        (Some(3), Some(6)),
        (Some(3), Some(7)),
        (Some(5), Some(6)),
        (Some(5), Some(7)),
        (Some(6), None),
        (Some(7), None),
        (Some(5), None),
        (Some(3), None),
        (None, None),
    ];
    // An address alone is the form that %bp has no place in.
    PAIRS.iter().position(|p| *p == (base, index)).map(|n| if n == 8 { 6 } else { n as u8 })
}

/// Makes an instruction written for code of 32 bits one of code of 16: the
/// prefix of the size of the operands is there where it was not, if the
/// instruction has a size. (That of addresses is right already.) Returns the
/// number of bytes added before the opcode, -1 if one is taken.
fn to16(bytes: &mut Vec<u8>) -> i32 {
    let prefixes =
        bytes.iter().take_while(|b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3)).count();
    let modrm = |at: usize| bytes.get(prefixes + at).map_or((3, 0), |b| (b >> 6, b >> 3 & 7));
    // Of one byte.
    let of_crc = bytes[..prefixes].contains(&0xf2);
    let sized = match bytes[prefixes..] {
        [0x0f, op, ..] => match op {
            0x00 => modrm(2).0 == 3 && modrm(2).1 < 2,
            0x01 => {
                let (mode, digit) = modrm(2);
                if mode == 3 { digit == 4 } else { digit < 4 }
            }
            0x02 | 0x03 | 0x1f | 0x40..=0x4f | 0x80..=0x8f | 0xa0 | 0xa1 | 0xa3..=0xa5 | 0xa8 | 0xa9 => true,
            // `movbe` and `crc32`, `rdrand` and `rdseed`, but not `rdpid`.
            0x38 => {
                matches!(bytes.get(prefixes + 2), Some(0xf1))
                    || matches!(bytes.get(prefixes + 2), Some(0xf0)) && !of_crc
            }
            0xc7 => modrm(2).0 == 3 && modrm(2).1 >= 6 && !bytes[..prefixes].contains(&0xf3),
            0xab..=0xad | 0xaf | 0xb1..=0xb7 | 0xb8 | 0xba..=0xbf | 0xc1 | 0xc8..=0xcf => true,
            _ => false,
        },
        [op, ..] => match op {
            0x00..=0x3f => matches!(op & 7, 1 | 3 | 5) || op < 0x20 && matches!(op & 7, 6 | 7),
            0x40..=0x61 | 0x68..=0x6b | 0x6d | 0x6f | 0x81 | 0x83 | 0x85 | 0x87 | 0x89 | 0x8b..=0x8d | 0x8f => true,
            0x91..=0x9a | 0x9c | 0x9d | 0xa1 | 0xa3 | 0xa5 | 0xa7 | 0xa9 | 0xab | 0xad | 0xaf => true,
            0xb8..=0xbf | 0xc1..=0xc3 | 0xc7..=0xcb | 0xcf | 0xd1 | 0xd3 => true,
            0xe5 | 0xe7..=0xea | 0xed | 0xef | 0xf7 | 0xff => true,
            _ => false,
        },
        [] => false,
    };
    if !sized {
        return 0;
    }
    if let Some(at) = bytes[..prefixes].iter().position(|b| *b == 0x66) {
        bytes.remove(at);
        return -1;
    }
    // After those of the segment and of addresses.
    let at = bytes[..prefixes].iter().take_while(|b| !matches!(b, 0xf0 | 0xf2 | 0xf3)).count();
    bytes.insert(at, 0x66);
    1
}

impl Writer {
    fn new(long: bool, half: bool, file: bool, prefixes: Vec<u8>) -> Writer {
        Writer { long, half, file, bytes: vec![], fixes: vec![], prefixes, gathers: false, unit: 1 }
    }

    /// Writes a number or an address in `size` bytes; an immediate of an
    /// operation of 8 bytes is sign-extended from 4.
    fn value(&mut self, e: &Expr, size: u8, kind: FixKind) -> Result<()> {
        match (e.constant(), kind) {
            (Some(n), _) => self.bytes.extend_from_slice(&n.to_le_bytes()[..size as usize]),
            (None, kind) => {
                let four = matches!(kind, FixKind::Abs(4) | FixKind::Signed32);
                if !self.file && self.long && four && e.minus.is_none() {
                    return Err("the address of a symbol in 4 bytes: write it relative to rip".into());
                }
                let mut value = e.clone();
                if matches!(kind, FixKind::Abs(_) | FixKind::Signed32) && value.minus.is_none() && of_table(e) {
                    // `$_GLOBAL_OFFSET_TABLE_ + (. - 1b)`: the distance
                    // counts from the instruction, and the linker counts
                    // from these bytes.
                    value.number += self.bytes.len() as i64;
                }
                self.fixes.push(Fix { at: self.bytes.len(), kind, value });
                self.bytes.extend(std::iter::repeat_n(0, size as usize));
            }
        }
        Ok(())
    }

    /// The prefixes, the opcode and the operands: `reg` the number of the
    /// field of ModRM, `rm` a register or memory. `imm`: an immediate and
    /// its bytes. `bytes` lists the registers of one byte among the
    /// operands, which decide of the REX prefix.
    fn write(&mut self, c: Code, reg: u8, rm: &Op, imm: Option<(&Expr, u8)>, bytes: &[Reg]) -> Result<()> {
        let (b, x) = match rm {
            Op::Reg(r) => (r.n >> 3, 0),
            Op::Mem(m) => {
                self.memory_prefixes(m)?;
                (if let Base::Reg(b) = m.base { b >> 3 } else { 0 }, m.index.map_or(0, |i| i.0 >> 3))
            }
            _ => return Err("an operand that is neither a register nor memory".into()),
        };
        self.prefix(c);
        let mut rex = (c.w as u8) << 3 | (reg >> 3) << 2 | x << 1 | b;
        if bytes.iter().any(|r| r.class == Class::B && r.n >= 4) {
            rex |= 0x40;
        }
        if rex != 0 {
            if !self.long {
                return Err("an instruction of 64 bits".into());
            }
            if bytes.iter().any(|r| r.class == Class::H) {
                return Err("ah, bh, ch or dh with an operand that wants a REX prefix".into());
            }
            self.bytes.push(0x40 | rex);
        }
        self.bytes.extend_from_slice(c.map);
        self.bytes.push(c.op);
        self.modrm(reg, rm, imm.map_or(0, |i| i.1))?;
        if let Some((e, size)) = imm {
            self.value(e, size, immediate(c.w, size))?;
        }
        Ok(())
    }

    /// The prefix of an opcode, and those written before the name.
    fn prefix(&mut self, c: Code) {
        if c.prefix != 0 {
            self.bytes.push(c.prefix);
        }
        self.bytes.append(&mut self.prefixes);
    }

    fn memory_prefixes(&mut self, m: &Mem) -> Result<()> {
        if m.lanes.is_some() && !self.gathers {
            return wrong();
        }
        if let Some(s) = m.seg {
            self.bytes.push(segment_prefix(s));
        }
        if m.addr32 || m.addr16 != self.half && !(m.base == Base::None && m.index.is_none()) {
            self.bytes.push(0x67);
        }
        Ok(())
    }

    fn modrm(&mut self, reg: u8, rm: &Op, after: u8) -> Result<()> {
        if let Op::Mem(m) = rm
            && m.disp.how == Some("TLSCALL")
        {
            // The call through a descriptor of a variable has a mark, and
            // no bytes for the variable.
            self.fixes.push(Fix { at: 0, kind: FixKind::Abs(0), value: m.disp.clone() });
            return self.modrm(reg, &Op::Mem(Mem { disp: Expr::number(0), ..m.clone() }), after);
        }
        let reg = (reg & 7) << 3;
        let m = match rm {
            Op::Reg(r) => {
                self.bytes.push(0xc0 | reg | r.n & 7);
                return Ok(());
            }
            Op::Mem(m) => m,
            _ => unreachable!("checked by write"),
        };
        if m.addr16 || self.half && m.base == Base::None && m.index.is_none() {
            let rm = half_address(m).ok_or("an address of 16 bits that no instruction has")?;
            let (mode, size) = match m.disp.constant() {
                _ if m.base == Base::None => (0, 2),
                Some(0) if rm != 6 => (0, 0),
                Some(n) if i8::try_from(n).is_ok() => (0x40, 1),
                _ => (0x80, 2),
            };
            self.bytes.push(mode | reg | rm);
            return if size == 0 { Ok(()) } else { self.value(&m.disp, size, FixKind::Abs(size)) };
        }
        let sib = |scale: u8, index: u8, base: u8| (scale.trailing_zeros() as u8 * 64) | ((index & 7) << 3) | base & 7;
        let base = match m.base {
            Base::Rip => {
                self.bytes.push(reg | 5);
                return match m.disp.constant() {
                    Some(n) => {
                        let n = i32::try_from(n).map_err(|_| "a displacement of more than 32 bits")?;
                        self.bytes.extend_from_slice(&n.to_le_bytes());
                        Ok(())
                    }
                    None => self.value(&m.disp, 4, FixKind::Rel32 { after, call: false }),
                };
            }
            Base::None => {
                match m.index {
                    Some((i, s)) => self.bytes.extend([reg | 4, sib(s, i, 5)]),
                    None if self.long => self.bytes.extend([reg | 4, 0x25]),
                    None => self.bytes.push(reg | 5),
                }
                return self.displacement(&m.disp, 4);
            }
            Base::Reg(b) => b,
        };
        let unit = i64::from(self.unit);
        let (mode, size) = match m.disp.constant() {
            Some(0) if base & 7 != 5 => (0, 0),
            Some(n) if n % unit == 0 && i8::try_from(n / unit).is_ok() => (0x40, 1),
            _ => (0x80, 4),
        };
        match m.index {
            Some((i, s)) => self.bytes.extend([mode | reg | 4, sib(s, i, base)]),
            None if base & 7 == 4 => self.bytes.extend([mode | reg | 4, 0x24]),
            None => self.bytes.push(mode | reg | base & 7),
        }
        match (size, m.disp.constant()) {
            (0, _) => Ok(()),
            (1, Some(n)) => self.displacement(&Expr::number(n / unit), 1),
            _ => self.displacement(&m.disp, size),
        }
    }

    fn displacement(&mut self, e: &Expr, size: u8) -> Result<()> {
        if let Some(n) = e.constant() {
            let fits = i32::try_from(n).is_ok() || !self.long && u32::try_from(n).is_ok();
            if !fits {
                return Err("a displacement of more than 32 bits".into());
            }
        }
        if self.long && of_table(e) {
            return Err("the distance of the table of offsets, in an address without rip".into());
        }
        let kind = if self.long && size == 4 { FixKind::Signed32 } else { FixKind::Abs(size) };
        self.value(e, size, kind)
    }

    /// An instruction in the encoding of VEX: `pp` as the mandatory prefix,
    /// `v` the register beside those of ModRM.
    #[allow(clippy::too_many_arguments)]
    fn vex(&mut self, c: Code, wide: bool, reg: u8, v: Option<u8>, rm: &Op, imm: Option<(&Expr, u8)>) -> Result<()> {
        let (b, x) = match rm {
            Op::Reg(r) => (r.n >> 3, 0),
            Op::Mem(m) => {
                self.memory_prefixes(m)?;
                (if let Base::Reg(b) = m.base { b >> 3 } else { 0 }, m.index.map_or(0, |i| i.0 >> 3))
            }
            _ => return Err("an operand that is neither a register nor memory".into()),
        };
        let map = match c.map.len() {
            1 => 1,
            _ if c.map == MAP2 => 2,
            _ => 3,
        };
        let pp = match c.prefix {
            0x66 => 1,
            0xf3 => 2,
            0xf2 => 3,
            _ => 0,
        };
        let last = (!v.unwrap_or(0) & 15) << 3 | (wide as u8) << 2 | pp;
        let r = reg >> 3;
        if map == 1 && !c.w && x == 0 && b == 0 {
            self.bytes.extend([0xc5, (1 - r) << 7 | last]);
        } else {
            self.bytes.extend([0xc4, (1 - r) << 7 | (1 - x) << 6 | (1 - b) << 5 | map, (c.w as u8) << 7 | last]);
        }
        self.bytes.push(c.op);
        self.modrm(reg, rm, imm.map_or(0, |i| i.1))?;
        if let Some((e, size)) = imm {
            self.value(e, size, FixKind::Abs(size))?;
        }
        Ok(())
    }
}

/// The bytes of a general register.
fn gp_size(r: Reg) -> Option<Size> {
    match r.class {
        Class::B | Class::H => Some(1),
        Class::W => Some(2),
        Class::D => Some(4),
        Class::Q => Some(8),
        _ => None,
    }
}

fn general(op: &Op) -> Option<(Reg, Size)> {
    match op {
        Op::Reg(r) => gp_size(*r).map(|s| (*r, s)),
        _ => None,
    }
}

fn is_mem(op: &Op) -> bool {
    matches!(op, Op::Mem(_))
}

/// The symbol whose relocations are the distance of the table of offsets.
pub const TABLE_OF_OFFSETS: Option<&str> = Some("_GLOBAL_OFFSET_TABLE_");

fn of_table(e: &Expr) -> bool {
    e.plus.as_deref() == TABLE_OF_OFFSETS && e.how.is_none()
}

fn wrong<T>() -> Result<T> {
    Err("operands that this instruction does not take, or that this assembler does not know for it".into())
}

/// Whether a number fits `bytes` bytes, signed or not.
fn fits(n: i64, bytes: u8) -> bool {
    bytes >= 8 || n >> (8 * bytes) == 0 || n >> (8 * bytes - 1) == -1
}

/// The size of an operation: that of its suffix, of its registers, or of
/// its memory in the syntax of Intel; all must agree.
fn size_of(suffix: Option<Size>, ops: &[&Op]) -> Result<Size> {
    let mut size = suffix;
    for op in ops {
        let own = match op {
            Op::Mem(m) => m.size,
            Op::Reg(_) if general(op).is_none() => return wrong(),
            op => general(op).map(|g| g.1),
        };
        match (size, own) {
            (Some(a), Some(b)) if a != b => return Err("operands of different sizes".into()),
            (None, Some(_)) => size = own,
            _ => {}
        }
    }
    let size = size.ok_or("the size of the operation is not known: a suffix is missing")?;
    if [1, 2, 4, 8].contains(&size) { Ok(size) } else { wrong() }
}

impl X86 {
    /// Encodes one instruction without its prefixes: its bytes, or a jump.
    fn encode(&self, name: &str, suffix: Option<Size>, ops: &[Op], w: &mut Writer) -> Result<Option<Item>> {
        if self.long
            && let Some(p) = PLAIN64.iter().find(|p| p.0 == name)
            && !(name == "lretq" && !ops.is_empty())
        {
            return self.plain(p.1, ops, w);
        }
        if !self.long
            && let Some(p) = PLAIN32.iter().find(|p| p.0 == name)
        {
            return self.plain(p.1, ops, w);
        }
        if let Some(p) = PLAIN.iter().find(|p| p.0 == name) {
            if !(matches!(name, "nop" | "lret" | "lretw" | "lretl") && !ops.is_empty()) {
                return self.plain(p.1, ops, w);
            }
            let [op] = ops else { return wrong() };
            let s = size_of(suffix, &[op])?;
            w.write(wide(MAP1, 0x1f, s), 0, op, None, &[])?;
            return Ok(None);
        }
        if let Some(&(_, prefix, mapped, op, digit, rexw)) = MEMORY.iter().find(|m| m.0 == name) {
            let [m @ Op::Mem(_)] = ops else { return wrong() };
            w.write(Code { prefix, map: if mapped { MAP1 } else { MAP0 }, op, w: rexw }, digit, m, None, &[])?;
            return Ok(None);
        }
        if let Some(&(_, first, second)) = STACK.iter().find(|m| m.0 == name) {
            let n = match ops {
                [] if matches!(name, "fxch" | "fucom" | "fucomp" | "fcom" | "fcomp") => 1,
                [Op::Reg(Reg { class: Class::St, n })] => *n,
                // `fcomi %st(1), %st`, `faddp %st, %st(1)`.
                [Op::Reg(Reg { class: Class::St, n: 0 }), Op::Reg(Reg { class: Class::St, n })]
                    if ["fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"].contains(&name) =>
                {
                    *n
                }
                _ => return wrong(),
            };
            w.bytes.extend([first, second + n]);
            return Ok(None);
        }
        if x87::known(name) {
            x87::encode(name, self.intel, ops, w)?;
            return Ok(None);
        }
        self.general(name, suffix, ops, w)
    }

    fn plain(&self, bytes: &[u8], ops: &[Op], w: &mut Writer) -> Result<Option<Item>> {
        if !ops.is_empty() {
            return wrong();
        }
        w.bytes.append(&mut w.prefixes);
        w.bytes.extend_from_slice(bytes);
        Ok(None)
    }

    fn general(&self, name: &str, suffix: Option<Size>, ops: &[Op], w: &mut Writer) -> Result<Option<Item>> {
        let regs: Vec<Reg> = ops.iter().filter_map(|o| general(o).map(|g| g.0)).collect();
        const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
        const SHIFTS: [&str; 9] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar", ""];
        if let Some(k) = ALU.iter().position(|a| *a == name) {
            let [dst, src] = ops else { return wrong() };
            let s = size_of(suffix, &[dst, src])?;
            let k = k as u8;
            match (dst, src) {
                (_, Op::Imm(e)) => {
                    let small = s > 1 && self.short_immediate(e, s);
                    let accumulator = matches!(dst, Op::Reg(r) if r.n == 0 && r.class != Class::H);
                    self.check_immediate(e, s)?;
                    if small {
                        w.write(wide(MAP0, 0x83, s), k, dst, Some((e, 1)), &regs)?;
                    } else if accumulator {
                        let c = sized(MAP0, k * 8 + 4, s);
                        self.no_modrm(c, 0, Some((e, s.min(4))), w)?;
                    } else {
                        w.write(sized(MAP0, 0x80, s), k, dst, Some((e, s.min(4))), &regs)?;
                    }
                }
                (_, Op::Reg(r)) => w.write(sized(MAP0, k * 8, s), r.n, dst, None, &regs)?,
                (Op::Reg(r), Op::Mem(_)) => w.write(sized(MAP0, k * 8 + 2, s), r.n, src, None, &regs)?,
                _ => return wrong(),
            }
            return Ok(None);
        }
        if let Some(k) = SHIFTS.iter().position(|a| *a == name) {
            let k = [0, 1, 2, 3, 4, 5, 4, 7][k];
            let (dst, by) = match ops {
                [dst] => (dst, None),
                [dst, by] => (dst, Some(by)),
                _ => return wrong(),
            };
            let s = size_of(suffix, &[dst])?;
            let regs: Vec<Reg> = general(dst).map(|g| g.0).into_iter().collect();
            match by {
                None => w.write(sized(MAP0, 0xd0, s), k, dst, None, &regs)?,
                Some(Op::Imm(e)) if e.constant() == Some(1) => w.write(sized(MAP0, 0xd0, s), k, dst, None, &regs)?,
                Some(Op::Imm(e)) => w.write(sized(MAP0, 0xc0, s), k, dst, Some((byte(e)?, 1)), &regs)?,
                Some(Op::Reg(Reg { class: Class::B, n: 1 })) => w.write(sized(MAP0, 0xd2, s), k, dst, None, &regs)?,
                _ => return wrong(),
            }
            return Ok(None);
        }
        if let Some(cc) = name.strip_prefix("set").and_then(condition) {
            let [dst] = ops else { return wrong() };
            if size_of(suffix.or(Some(1)), &[dst])? != 1 {
                return wrong();
            }
            w.write(code(MAP1, 0x90 + cc), 0, dst, None, &regs)?;
            return Ok(None);
        }
        if let Some(cc) = name.strip_prefix("cmov").and_then(condition) {
            let [Op::Reg(dst), src] = ops else { return wrong() };
            let s = no_bytes(size_of(suffix, &[&ops[0], src])?)?;
            w.write(wide(MAP1, 0x40 + cc, s), dst.n, src, None, &[])?;
            return Ok(None);
        }
        if let Some(cc) = name.strip_prefix('j').and_then(condition) {
            let [Op::Label(to)] = ops else { return wrong() };
            return Ok(Some(Item::Jump {
                short: vec![0x70 + cc],
                long: vec![0x0f, 0x80 + cc],
                half: self.half,
                to: to.clone(),
            }));
        }
        let word = self.word();
        match (name, ops) {
            ("jmp", [Op::Label(to)]) => {
                return Ok(Some(Item::Jump { short: vec![0xeb], long: vec![0xe9], half: self.half, to: to.clone() }));
            }
            ("call", [Op::Label(to)]) if self.half && suffix.unwrap_or(word) == 2 => {
                w.bytes.extend([0x66, 0xe8, 0, 0]);
                w.fixes.push(Fix { at: 2, kind: FixKind::Rel16, value: to.clone() });
            }
            ("call", [Op::Label(to)]) => {
                w.bytes.push(0xe8);
                w.fixes.push(Fix { at: 1, kind: FixKind::Rel32 { after: 0, call: true }, value: to.clone() });
                w.bytes.extend([0; 4]);
            }
            ("jecxz" | "jrcxz" | "jcxz" | "loop" | "loope" | "loopz" | "loopne" | "loopnz", [Op::Label(to)]) => {
                let op = match name {
                    "loopne" | "loopnz" => 0xe0,
                    "loope" | "loopz" => 0xe1,
                    "loop" => 0xe2,
                    "jrcxz" if self.long => 0xe3,
                    "jecxz" => {
                        if self.long {
                            w.bytes.push(0x67);
                        }
                        0xe3
                    }
                    _ => return wrong(),
                };
                w.bytes.push(op);
                w.fixes.push(Fix { at: w.bytes.len(), kind: FixKind::Rel8, value: to.clone() });
                w.bytes.push(0);
            }
            ("jmp" | "call", [to @ (Op::Reg(_) | Op::Mem(_))]) => {
                let s = size_of(suffix.or(Some(word)), &[to])?;
                if s != word && !(self.half && s > 1) {
                    return wrong();
                }
                w.write(Code { w: false, ..wide(MAP0, 0xff, s) }, if name == "jmp" { 4 } else { 2 }, to, None, &[])?;
            }
            ("ret" | "retn" | "pushf" | "popf" | "lret", _)
                if self.half && (ops.is_empty() || name.contains("ret") && matches!(ops, [Op::Imm(_)])) =>
            {
                let s = suffix.unwrap_or(word);
                if s != 2 && s != 4 {
                    return wrong();
                }
                if s == 2 {
                    w.bytes.push(0x66);
                }
                w.bytes.push(match name {
                    "pushf" => 0x9c,
                    "popf" => 0x9d,
                    "lret" => 0xcb,
                    _ => 0xc3,
                });
                if let [Op::Imm(e)] = ops {
                    *w.bytes.last_mut().expect("one") -= 1;
                    self.check_immediate(e, 2)?;
                    w.value(e, 2, FixKind::Abs(2))?;
                }
            }
            ("lret", [Op::Imm(e)]) => {
                match suffix {
                    Some(2) => w.bytes.push(0x66),
                    Some(8) if self.long => w.bytes.push(0x48),
                    None | Some(4) => {}
                    _ => return wrong(),
                }
                w.bytes.push(0xca);
                self.check_immediate(e, 2)?;
                w.value(e, 2, FixKind::Abs(2))?;
            }
            ("ret" | "retn", []) if suffix.is_none_or(|s| s == word) => w.bytes.push(0xc3),
            ("ret" | "retn", [Op::Imm(e)]) if suffix.is_none_or(|s| s == word) => {
                w.bytes.push(0xc2);
                self.check_immediate(e, 2)?;
                w.value(e, 2, FixKind::Abs(2))?;
            }
            ("pushf", []) if suffix.is_none_or(|s| s == word) => w.bytes.push(0x9c),
            ("popf", []) if suffix.is_none_or(|s| s == word) => w.bytes.push(0x9d),
            ("push" | "pop", [Op::Reg(Reg { class: Class::Seg, n })]) => {
                let pop = (name == "pop") as u8;
                if suffix.unwrap_or(word) == 2 {
                    w.bytes.push(0x66);
                }
                match n {
                    4 | 5 => w.bytes.extend([0x0f, 0xa0 + (n - 4) * 8 + pop]),
                    _ if !self.long && !(*n == 1 && pop == 1) => w.bytes.push(6 + n * 8 + pop),
                    _ => return wrong(),
                }
            }
            ("push", [Op::Imm(e)]) => {
                let s = suffix.unwrap_or(word);
                if s != word && s != 2 && !(self.half && s == 4) {
                    return wrong();
                }
                self.check_immediate(e, s)?;
                if s == 2 {
                    w.bytes.push(0x66);
                }
                if self.short_immediate(e, s) {
                    w.bytes.push(0x6a);
                    w.value(e, 1, FixKind::Abs(1))?;
                } else {
                    w.bytes.push(0x68);
                    w.value(e, s.min(4), immediate(self.long, s.min(4)))?;
                }
            }
            ("push" | "pop", [op]) => {
                let s = size_of(suffix.or(if is_mem(op) { Some(word) } else { None }), &[op])?;
                if s != word && s != 2 && !(self.half && s == 4) {
                    return wrong();
                }
                let push = name == "push";
                let c = Code { w: false, ..wide(MAP0, 0, s) };
                match op {
                    Op::Reg(r) => self.no_modrm(Code { op: if push { 0x50 } else { 0x58 }, ..c }, r.n, None, w)?,
                    _ => {
                        let (op_, digit) = if push { (0xff, 6) } else { (0x8f, 0) };
                        w.write(Code { op: op_, ..c }, digit, op, None, &[])?
                    }
                }
            }
            ("enter", [Op::Imm(a), Op::Imm(b)]) if suffix.is_none_or(|s| s == word || s == 2) => {
                // The same order in both syntaxes, and that of AT&T is
                // turned round.
                let (size, depth) = if self.intel { (a, b) } else { (b, a) };
                if suffix.unwrap_or(word) == 2 {
                    w.bytes.push(0x66);
                }
                w.bytes.push(0xc8);
                self.check_immediate(size, 2)?;
                w.value(size, 2, FixKind::Abs(2))?;
                w.value(byte(depth)?, 1, FixKind::Abs(1))?;
            }
            ("mov", _) => self.mov(suffix, ops, &regs, w)?,
            ("movabs", [Op::Reg(r), Op::Imm(e)]) if r.class == Class::Q && suffix.is_none_or(|s| s == 8) => {
                self.no_modrm(wide(MAP0, 0xb8, 8), r.n, Some((e, 8)), w)?;
            }
            ("lea", [Op::Reg(r), m @ Op::Mem(_)]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0]])?)?;
                w.write(wide(MAP0, 0x8d, s), r.n, m, None, &[])?;
            }
            ("test", [a, b]) => {
                let s = size_of(suffix, &[a, b])?;
                match (a, b) {
                    (Op::Reg(r), Op::Imm(e)) if r.n == 0 && r.class != Class::H => {
                        self.check_immediate(e, s)?;
                        self.no_modrm(sized(MAP0, 0xa8, s), 0, Some((e, s.min(4))), w)?
                    }
                    (_, Op::Imm(e)) => {
                        self.check_immediate(e, s)?;
                        w.write(sized(MAP0, 0xf6, s), 0, a, Some((e, s.min(4))), &regs)?
                    }
                    (_, Op::Reg(r)) => w.write(sized(MAP0, 0x84, s), r.n, a, None, &regs)?,
                    (Op::Reg(r), Op::Mem(_)) => w.write(sized(MAP0, 0x84, s), r.n, b, None, &regs)?,
                    _ => return wrong(),
                }
            }
            ("xchg", [a, b]) => {
                let s = size_of(suffix, &[a, b])?;
                match (a, b) {
                    (Op::Reg(x), Op::Reg(y)) if s > 1 && (x.n == 0 || y.n == 0) => {
                        let other = if y.n == 0 { x.n } else { y.n };
                        // `90` alone does not clear the high half of rax.
                        if self.long && s == 4 && other == 0 {
                            w.write(sized(MAP0, 0x86, s), 0, a, None, &[])?;
                        } else if self.half && other == 0 {
                            // `90` is `nop` there too, that no prefix follows.
                            w.bytes.extend_from_slice(if s == 4 { &[0x66, 0x90] } else { &[0x90] });
                        } else if s == 8 && other == 0 {
                            w.bytes.push(0x90);
                        } else {
                            self.no_modrm(wide(MAP0, 0x90, s), other, None, w)?;
                        }
                    }
                    (_, Op::Reg(r)) => w.write(sized(MAP0, 0x86, s), r.n, a, None, &regs)?,
                    (Op::Reg(r), Op::Mem(_)) => w.write(sized(MAP0, 0x86, s), r.n, b, None, &regs)?,
                    _ => return wrong(),
                }
            }
            ("xadd" | "cmpxchg", [dst, Op::Reg(r)]) => {
                let s = size_of(suffix, &[dst, &ops[1]])?;
                w.write(sized(MAP1, if name == "xadd" { 0xc0 } else { 0xb0 }, s), r.n, dst, None, &regs)?;
            }
            ("not" | "neg" | "mul" | "div" | "idiv", [op]) => {
                let digit =
                    ["not", "neg", "mul", "", "div", "idiv"].iter().position(|x| *x == name).expect("one") as u8;
                w.write(sized(MAP0, 0xf6, size_of(suffix, &[op])?), digit + 2, op, None, &regs)?;
            }
            // Older code names the accumulator: `mull %edx, %eax`.
            ("mul" | "div" | "idiv", [Op::Reg(acc), op]) if acc.n == 0 && acc.class != Class::H => {
                size_of(suffix, &[&ops[0], op])?;
                return self.general(name, suffix, std::slice::from_ref(op), w);
            }
            ("imul", [op]) => w.write(sized(MAP0, 0xf6, size_of(suffix, &[op])?), 5, op, None, &regs)?,
            ("imul", [Op::Reg(r), src @ (Op::Reg(_) | Op::Mem(_))]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0], src])?)?;
                w.write(wide(MAP1, 0xaf, s), r.n, src, None, &[])?;
            }
            ("imul", [Op::Reg(r), rest @ ..]) if matches!(rest, [_, Op::Imm(_)] | [Op::Imm(_)]) => {
                let src = if rest.len() == 2 { &rest[0] } else { &ops[0] };
                let Some(Op::Imm(e)) = rest.last() else { return wrong() };
                let s = no_bytes(size_of(suffix, &[&ops[0], src])?)?;
                self.check_immediate(e, s)?;
                let (op, n) = if self.short_immediate(e, s) { (0x6b, 1) } else { (0x69, s.min(4)) };
                w.write(wide(MAP0, op, s), r.n, src, Some((e, n)), &[])?;
            }
            ("inc" | "dec", [op]) => {
                let s = size_of(suffix, &[op])?;
                let digit = (name == "dec") as u8;
                match op {
                    Op::Reg(r) if !self.long && s > 1 => {
                        self.no_modrm(wide(MAP0, 0x40 + 8 * digit, s), r.n, None, w)?
                    }
                    _ => w.write(sized(MAP0, 0xfe, s), digit, op, None, &regs)?,
                }
            }
            ("shld" | "shrd", [dst, Op::Reg(r), by @ ..]) => {
                let s = no_bytes(size_of(suffix, &[dst, &ops[1]])?)?;
                let op = if name == "shld" { 0xa4 } else { 0xac };
                match by {
                    [Op::Imm(e)] => w.write(wide(MAP1, op, s), r.n, dst, Some((byte(e)?, 1)), &[])?,
                    [Op::Reg(Reg { class: Class::B, n: 1 })] | [] => {
                        w.write(wide(MAP1, op + 1, s), r.n, dst, None, &[])?
                    }
                    _ => return wrong(),
                }
            }
            ("bt" | "bts" | "btr" | "btc", [dst, by]) => {
                let k = ["bt", "bts", "btr", "btc"].iter().position(|x| *x == name).expect("one") as u8;
                match by {
                    Op::Imm(e) => {
                        let s = no_bytes(size_of(suffix, &[dst])?)?;
                        w.write(wide(MAP1, 0xba, s), 4 + k, dst, Some((byte(e)?, 1)), &[])?;
                    }
                    Op::Reg(r) => {
                        let s = no_bytes(size_of(suffix, &[dst, by])?)?;
                        w.write(wide(MAP1, 0xa3 + 8 * k, s), r.n, dst, None, &[])?;
                    }
                    _ => return wrong(),
                }
            }
            ("bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" | "adcx" | "adox", [Op::Reg(r), src]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0], src])?)?;
                let (prefix, map, op) = match name {
                    "bsf" => (0, MAP1, 0xbc),
                    "bsr" => (0, MAP1, 0xbd),
                    "tzcnt" => (0xf3, MAP1, 0xbc),
                    "lzcnt" => (0xf3, MAP1, 0xbd),
                    "popcnt" => (0xf3, MAP1, 0xb8),
                    "adcx" => (0x66, MAP2, 0xf6),
                    _ => (0xf3, MAP2, 0xf6),
                };
                if s == 2 {
                    if map == MAP2 {
                        return wrong();
                    }
                    w.bytes.push(0x66);
                    if is_mem(src) && matches!(src, Op::Mem(m) if m.seg.is_some() || m.addr32) {
                        return wrong();
                    }
                }
                w.write(Code { prefix, map, op, w: s == 8 }, r.n, src, None, &[])?;
            }
            ("bswap", [Op::Reg(r)]) => {
                let s = size_of(suffix, &[&ops[0]])?;
                if s < 4 {
                    return wrong();
                }
                self.no_modrm(wide(MAP1, 0xc8, s), r.n, None, w)?;
            }
            ("movbe", [Op::Reg(r), m @ Op::Mem(_)] | [m @ Op::Mem(_), Op::Reg(r)]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0], &ops[1]])?)?;
                let store = is_mem(&ops[0]) as u8;
                w.write(wide(MAP2, 0xf0 + store, s), r.n, m, None, &[])?;
            }
            ("movnti", [m @ Op::Mem(_), Op::Reg(r)]) => {
                let s = size_of(suffix, &[m, &ops[1]])?;
                if s < 4 {
                    return wrong();
                }
                w.write(wide(MAP1, 0xc3, s), r.n, m, None, &[])?;
            }
            ("crc32", [Op::Reg(r), src]) => {
                let s = size_of(suffix, &[src])?;
                let dst = gp_size(*r);
                if !(dst == Some(4) && s < 8 || dst == Some(8) && (s == 8 || s == 1)) {
                    return wrong();
                }
                if s == 2 {
                    w.bytes.push(0x66);
                }
                let bytes: Vec<Reg> = general(src).map(|g| g.0).into_iter().collect();
                let c = Code { prefix: 0xf2, map: MAP2, op: if s == 1 { 0xf0 } else { 0xf1 }, w: dst == Some(8) };
                w.write(c, r.n, src, None, &bytes)?;
            }
            ("rdrand" | "rdseed", [Op::Reg(_)]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0]])?)?;
                w.write(wide(MAP1, 0xc7, s), if name == "rdrand" { 6 } else { 7 }, &ops[0], None, &[])?;
            }
            ("rdfsbase" | "rdgsbase" | "wrfsbase" | "wrgsbase", [Op::Reg(_)]) if self.long => {
                let s = size_of(suffix, &[&ops[0]])?;
                if s < 4 {
                    return wrong();
                }
                let digit = ["rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase"].iter().position(|x| *x == name);
                let c = Code { prefix: 0xf3, map: MAP1, op: 0xae, w: s == 8 };
                w.write(c, digit.expect("one") as u8, &ops[0], None, &[])?;
            }
            // The registers of the system, and what their selectors name.
            ("sldt" | "str" | "lldt" | "ltr" | "verr" | "verw" | "smsw" | "lmsw", [op]) => {
                let (at, digit) = match name {
                    "smsw" => (0x01, 4),
                    "lmsw" => (0x01, 6),
                    _ => {
                        let digit = ["sldt", "str", "lldt", "ltr", "verr", "verw"].iter().position(|x| *x == name);
                        (0x00, digit.expect("one") as u8)
                    }
                };
                // Memory is always of 16 bits; the others read as many of a
                // register, and say it so.
                let stores = matches!(name, "sldt" | "str" | "smsw");
                let s = if is_mem(op) { 4 } else { no_bytes(size_of(suffix, &[op])?)? };
                if is_mem(op) && suffix.is_some_and(|s| s != 2)
                    || (!stores && s == 8)
                    || name == "lmsw" && !is_mem(op) && s != 2
                {
                    return wrong();
                }
                w.write(wide(MAP1, at, if stores { s } else { 4 }), digit, op, None, &[])?;
            }
            ("lar" | "lsl", [Op::Reg(r), src]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0]])?)?;
                if general(src).is_some_and(|g| g.1 == 1) {
                    return wrong();
                }
                w.write(wide(MAP1, if name == "lar" { 2 } else { 3 }, s), r.n, src, None, &[])?;
            }
            ("rdpid", [Op::Reg(r)]) if r.class == if self.long { Class::Q } else { Class::D } => {
                w.write(Code { prefix: 0xf3, ..code(MAP1, 0xc7) }, 7, &ops[0], None, &[])?;
            }
            ("invept" | "invvpid" | "invpcid", [Op::Reg(r), m @ Op::Mem(_)])
                if r.class == if self.long { Class::Q } else { Class::D } =>
            {
                let op = ["invept", "invvpid", "invpcid"].iter().position(|x| *x == name).expect("one") as u8;
                w.write(Code { prefix: 0x66, ..code(MAP2, 0x80 + op) }, r.n, m, None, &[])?;
            }
            ("vmread", [to, Op::Reg(r)]) | ("vmwrite", [Op::Reg(r), to]) => {
                size_of(Some(word), &[to, &Op::Reg(*r)])?;
                w.write(code(MAP1, if name == "vmread" { 0x78 } else { 0x79 }), r.n, to, None, &[])?;
            }
            ("ud0" | "ud1", [Op::Reg(r), src]) => {
                let s = no_bytes(size_of(suffix, &[&ops[0], src])?)?;
                w.write(wide(MAP1, if name == "ud0" { 0xff } else { 0xb9 }, s), r.n, src, None, &[])?;
            }
            ("ljmp" | "lcall", [m @ Op::Mem(_)]) => {
                let c = wide(MAP0, 0xff, no_bytes(suffix.unwrap_or(if self.half { 2 } else { 4 }))?);
                w.write(c, if name == "ljmp" { 5 } else { 3 }, m, None, &[])?;
            }
            // `ljmp $selector, $offset`.
            ("ljmp" | "lcall", [Op::Imm(to), Op::Imm(selector)]) if !self.long && suffix != Some(1) => {
                let s = suffix.unwrap_or(if self.half { 2 } else { 4 });
                if s == 2 {
                    w.bytes.push(0x66);
                }
                w.bytes.push(if name == "ljmp" { 0xea } else { 0x9a });
                w.value(to, s, FixKind::Abs(s))?;
                w.value(selector, 2, FixKind::Abs(2))?;
            }
            ("rdssp" | "incssp", [Op::Reg(_)]) => {
                let s = size_of(suffix, &[&ops[0]])?;
                let (op, digit) = if name == "rdssp" { (0x1e, 1) } else { (0xae, 5) };
                if s < 4 {
                    return wrong();
                }
                w.write(Code { prefix: 0xf3, ..wide(MAP1, op, s) }, digit, &ops[0], None, &[])?;
            }
            ("wrss" | "wruss", [m @ Op::Mem(_), Op::Reg(r)]) => {
                let s = size_of(suffix, &[&ops[1]])?;
                if s < 4 {
                    return wrong();
                }
                let (prefix, op) = if name == "wrss" { (0, 0xf6) } else { (0x66, 0xf5) };
                w.write(Code { prefix, ..wide(MAP2, op, s) }, r.n, m, None, &[])?;
            }
            ("movdiri", [m @ Op::Mem(_), Op::Reg(r)]) => {
                let s = size_of(suffix, &[&ops[1]])?;
                if s < 4 {
                    return wrong();
                }
                w.write(wide(MAP2, 0xf9, s), r.n, m, None, &[])?;
            }
            ("movdir64b" | "enqcmd" | "enqcmds", [Op::Reg(r), m @ Op::Mem(_)]) if gp_size(*r) == Some(word) => {
                let prefix = [0x66, 0xf2, 0xf3]
                    [["movdir64b", "enqcmd", "enqcmds"].iter().position(|x| *x == name).expect("one")];
                w.write(Code { prefix, ..code(MAP2, 0xf8) }, r.n, m, None, &[])?;
            }
            ("umwait" | "tpause" | "umonitor", [Op::Reg(r)]) => {
                let (prefix, want) = match name {
                    "umwait" => (0xf2, 4),
                    "tpause" => (0x66, 4),
                    _ => (0xf3, word),
                };
                if gp_size(*r) != Some(want) {
                    return wrong();
                }
                w.write(Code { prefix, ..code(MAP1, 0xae) }, 6, &ops[0], None, &[])?;
            }
            ("fnstsw" | "fstsw", [] | [Op::Reg(Reg { class: Class::W, n: 0 })]) => {
                if name == "fstsw" {
                    w.bytes.push(0x9b);
                }
                w.bytes.extend([0xdf, 0xe0]);
            }
            ("fnstsw" | "fstsw" | "fstcw" | "fstenv" | "fsave", [m @ Op::Mem(_)]) => {
                // The names without `n` wait first.
                if name != "fnstsw" {
                    w.bytes.push(0x9b);
                }
                let op = if matches!(name, "fstcw" | "fstenv") { 0xd9 } else { 0xdd };
                w.write(code(MAP0, op), if matches!(name, "fstenv" | "fsave") { 6 } else { 7 }, m, None, &[])?;
            }
            ("int", [Op::Imm(e)]) => {
                if e.constant() == Some(3) {
                    w.bytes.push(0xcc);
                } else {
                    w.bytes.push(0xcd);
                    w.value(byte(e)?, 1, FixKind::Abs(1))?;
                }
            }
            ("in", [Op::Reg(r), port]) | ("out", [port, Op::Reg(r)]) if r.n == 0 && r.class != Class::H => {
                let s = size_of(suffix, &[&Op::Reg(*r)])?;
                if s == 8 {
                    return wrong();
                }
                let out = if name == "out" { 2 } else { 0 };
                match port {
                    Op::Reg(Reg { class: Class::W, n: 2 }) => self.no_modrm(sized(MAP0, 0xec + out, s), 0, None, w)?,
                    Op::Imm(e) => self.no_modrm(sized(MAP0, 0xe4 + out, s), 0, Some((byte(e)?, 1)), w)?,
                    _ => return wrong(),
                }
            }
            ("in" | "out", [Op::Reg(Reg { class: Class::W, n: 2 })]) if suffix.is_some_and(|s| s < 8) => {
                let out = if name == "out" { 2 } else { 0 };
                self.no_modrm(sized(MAP0, 0xec + out, suffix.unwrap_or(1)), 0, None, w)?;
            }
            ("movs" | "cmps" | "stos" | "lods" | "scas" | "ins" | "outs", []) => {
                let Some(s) = suffix else { return wrong() };
                let op = match name {
                    "movs" => 0xa4,
                    "cmps" => 0xa6,
                    "stos" => 0xaa,
                    "lods" => 0xac,
                    "scas" => 0xae,
                    _ if s == 8 => return wrong(),
                    "ins" => 0x6c,
                    _ => 0x6e,
                };
                self.no_modrm(sized(MAP0, op, s), 0, None, w)?;
            }
            ("movzx" | "movsx" | "movsxd", [Op::Reg(r), src]) => {
                let from = match (suffix, general(src), src) {
                    (Some(s), None, _) => s,
                    (s, Some((_, own)), _) if s.is_none_or(|s| s == own) => own,
                    (None, None, Op::Mem(m)) => m.size.ok_or("the size of the memory is not known")?,
                    _ => return wrong(),
                };
                let to = gp_size(*r).ok_or("a general register is wanted")?;
                let bytes: Vec<Reg> = general(src).map(|g| g.0).into_iter().collect();
                let signed = name != "movzx";
                match from {
                    1 | 2 if to > from && name != "movsxd" => {
                        let op = if signed { 0xbe } else { 0xb6 } + (from == 2) as u8;
                        w.write(wide(MAP1, op, to), r.n, src, None, &bytes)?;
                    }
                    4 if to == 8 && signed => w.write(wide(MAP0, 0x63, 8), r.n, src, None, &[])?,
                    _ => return wrong(),
                }
            }
            ("xbegin", [Op::Label(to)]) => {
                w.bytes.extend([0xc7, 0xf8]);
                w.fixes.push(Fix { at: 2, kind: FixKind::Rel32 { after: 0, call: false }, value: to.clone() });
                w.bytes.extend([0; 4]);
            }
            ("xabort", [Op::Imm(e)]) => {
                w.bytes.extend([0xc6, 0xf8]);
                w.value(byte(e)?, 1, FixKind::Abs(1))?;
            }
            ("andn" | "bextr" | "bzhi" | "shlx" | "sarx" | "shrx" | "pdep" | "pext" | "mulx", [Op::Reg(d), a, b]) => {
                let s = size_of(suffix, &[&ops[0], a, b])?;
                if s < 4 {
                    return wrong();
                }
                let (prefix, op, second) = match name {
                    "andn" => (0, 0xf2, false),
                    "bextr" => (0, 0xf7, true),
                    "bzhi" => (0, 0xf5, true),
                    "shlx" => (0x66, 0xf7, true),
                    "sarx" => (0xf3, 0xf7, true),
                    "shrx" => (0xf2, 0xf7, true),
                    "pdep" => (0xf2, 0xf5, false),
                    "pext" => (0xf3, 0xf5, false),
                    _ => (0xf2, 0xf6, false),
                };
                let c = Code { prefix, map: MAP2, op, w: s == 8 };
                // Which operand may be in memory.
                let (v, rm) = if second { (b, a) } else { (a, b) };
                let Op::Reg(v) = v else { return wrong() };
                w.vex(c, false, d.n, Some(v.n), rm, None)?;
            }
            ("blsr" | "blsmsk" | "blsi", [Op::Reg(d), src]) => {
                let s = size_of(suffix, &[&ops[0], src])?;
                if s < 4 {
                    return wrong();
                }
                let digit = ["", "blsr", "blsmsk", "blsi"].iter().position(|x| *x == name).expect("one") as u8;
                let c = Code { prefix: 0, map: MAP2, op: 0xf3, w: s == 8 };
                w.vex(c, false, digit, Some(d.n), src, None)?;
            }
            ("rorx", [Op::Reg(d), src, Op::Imm(e)]) => {
                let s = size_of(suffix, &[&ops[0], src])?;
                if s < 4 {
                    return wrong();
                }
                let c = Code { prefix: 0xf2, map: MAP3, op: 0xf0, w: s == 8 };
                w.vex(c, false, d.n, None, src, Some((byte(e)?, 1)))?;
            }
            _ => {
                sse::encode(name, suffix, ops, w)?;
            }
        }
        Ok(None)
    }

    /// Refuses an immediate wider than the operation, or than 4 bytes
    /// sign-extended for one of 8.
    fn check_immediate(&self, e: &Expr, s: Size) -> Result<()> {
        match e.constant() {
            // `$~0x80000000`: the bits of the size are what counts, as with
            // GNU as.
            Some(n) if s < 8 && n < 0 && n > -1 << (8 * s) => Ok(()),
            Some(n) if s == 8 && i32::try_from(n).is_err() || !fits(n, s) => {
                Err(format!("the immediate {n} does not fit the operation"))
            }
            // The distance between two labels is a number like another.
            None if !self.file && s != 4 && e.minus.is_none() => Err("the address of a symbol as an immediate".into()),
            _ => Ok(()),
        }
    }

    /// Whether an immediate is written in one byte, sign-extended to the
    /// size of the operation.
    fn short_immediate(&self, e: &Expr, s: Size) -> bool {
        let Some(n) = e.constant() else { return false };
        // The bits of the size, read as signed.
        let shift = 64 - 8 * u32::from(s);
        i8::try_from((n << shift) >> shift).is_ok()
    }

    /// An instruction without ModRM: a register in the opcode, an
    /// immediate.
    fn no_modrm(&self, c: Code, n: u8, imm: Option<(&Expr, u8)>, w: &mut Writer) -> Result<()> {
        w.prefix(c);
        let rex = (c.w as u8) << 3 | n >> 3;
        if rex != 0 {
            if !self.long {
                return Err("an instruction of 64 bits".into());
            }
            w.bytes.push(0x40 | rex);
        }
        w.bytes.extend_from_slice(c.map);
        w.bytes.push(c.op + (n & 7));
        if let Some((e, size)) = imm {
            w.value(e, size, immediate(c.w, size))?;
        }
        Ok(())
    }

    fn mov(&self, suffix: Option<Size>, ops: &[Op], regs: &[Reg], w: &mut Writer) -> Result<()> {
        let [dst, src] = ops else { return wrong() };
        match (dst, src) {
            // Segment registers: the selector, whatever the size said.
            (_, Op::Reg(Reg { class: Class::Seg, n })) => {
                let s = match dst {
                    Op::Reg(_) => size_of(suffix, &[dst])?,
                    _ => 4,
                };
                w.write(Code { w: false, ..wide(MAP0, 0x8c, no_bytes(s)?) }, *n, dst, None, &[])?;
                return Ok(());
            }
            (Op::Reg(Reg { class: Class::Seg, n }), Op::Reg(_) | Op::Mem(_)) if *n != 1 => {
                if let Some((_, s)) = general(src)
                    && s < 2
                {
                    return wrong();
                }
                return w.write(code(MAP0, 0x8e), *n, src, None, &[]);
            }
            (Op::Reg(r), Op::Reg(Reg { class: class @ (Class::Cr | Class::Dr), n }))
            | (Op::Reg(Reg { class: class @ (Class::Cr | Class::Dr), n }), Op::Reg(r)) => {
                let want = if self.long { Class::Q } else { Class::D };
                if r.class != want {
                    return wrong();
                }
                let to = !general(dst).is_some() as u8 * 2;
                let op = if *class == Class::Cr { 0x20 } else { 0x21 } + to;
                return w.write(code(MAP1, op), *n, &Op::Reg(*r), None, &[]);
            }
            _ => {}
        }
        let sse = |o: &Op| matches!(o, Op::Reg(r) if matches!(r.class, Class::X | Class::Mm));
        if suffix == Some(8) && (sse(dst) || sse(src)) {
            return sse::encode("movq", None, ops, w);
        }
        let s = size_of(suffix, &[dst, src])?;
        match (dst, src) {
            (Op::Reg(r), Op::Imm(e)) => match (s, e.constant()) {
                (8, Some(n)) if i32::try_from(n).is_ok() => w.write(wide(MAP0, 0xc7, 8), 0, dst, Some((e, 4)), &[]),
                // An address: 4 bytes are enough in the usual model.
                (8, None) if self.file => w.write(wide(MAP0, 0xc7, 8), 0, dst, Some((e, 4)), &[]),
                (8, _) => self.no_modrm(wide(MAP0, 0xb8, 8), r.n, Some((e, 8)), w),
                (1, _) => {
                    self.check_immediate(e, 1)?;
                    if r.class == Class::B && r.n >= 4 && r.n < 8 {
                        w.bytes.push(0x40);
                    }
                    self.no_modrm(code(MAP0, 0xb0), r.n, Some((e, 1)), w)
                }
                (s, _) => {
                    self.check_immediate(e, s)?;
                    self.no_modrm(wide(MAP0, 0xb8, s), r.n, Some((e, s)), w)
                }
            },
            (Op::Mem(_), Op::Imm(e)) => {
                self.check_immediate(e, s)?;
                w.write(sized(MAP0, 0xc6, s), 0, dst, Some((e, s.min(4))), &[])
            }
            // The form of the accumulator and an address alone, shorter in
            // code of 32 bits; not for what the linker may change to `lea`.
            (Op::Reg(r), Op::Mem(m)) | (Op::Mem(m), Op::Reg(r))
                if !self.long
                    && r.n == 0
                    && r.class != Class::H
                    && m.base == Base::None
                    && m.index.is_none()
                    && m.disp.how != Some("GOT") =>
            {
                w.memory_prefixes(m)?;
                let store = is_mem(dst) as u8 * 2;
                let size = if self.half { 2 } else { 4 };
                self.no_modrm(sized(MAP0, 0xa0 + store, s), 0, Some((&m.disp, size)), w)
            }
            (_, Op::Reg(r)) => w.write(sized(MAP0, 0x88, s), r.n, dst, None, regs),
            (Op::Reg(r), Op::Mem(_)) => w.write(sized(MAP0, 0x8a, s), r.n, src, None, regs),
            _ => wrong(),
        }
    }
}

fn no_bytes(s: Size) -> Result<Size> {
    if s == 1 { wrong() } else { Ok(s) }
}

/// An immediate of one byte.
fn byte(e: &Expr) -> Result<&Expr> {
    match e.constant() {
        Some(n) if fits(n, 1) => Ok(e),
        _ => Err("an immediate that does not fit one byte".into()),
    }
}

/// Whether [`X86::encode`] knows a name as it is, so that its last letter is
/// no suffix.
fn known(name: &str, long: bool) -> bool {
    const NAMES: [&str; 117] = [
        "add",
        "or",
        "adc",
        "sbb",
        "and",
        "sub",
        "xor",
        "cmp",
        "rol",
        "ror",
        "rcl",
        "rcr",
        "shl",
        "shr",
        "sal",
        "sar",
        "jmp",
        "call",
        "ret",
        "retn",
        "pushf",
        "popf",
        "push",
        "pop",
        "mov",
        "movabs",
        "lea",
        "test",
        "xchg",
        "xadd",
        "cmpxchg",
        "not",
        "neg",
        "mul",
        "div",
        "idiv",
        "imul",
        "inc",
        "dec",
        "shld",
        "shrd",
        "bt",
        "bts",
        "btr",
        "btc",
        "bsf",
        "bsr",
        "tzcnt",
        "lzcnt",
        "popcnt",
        "adcx",
        "adox",
        "bswap",
        "movbe",
        "movnti",
        "crc32",
        "rdrand",
        "rdseed",
        "rdfsbase",
        "rdgsbase",
        "wrfsbase",
        "wrgsbase",
        "fnstsw",
        "fstsw",
        "fstcw",
        "fstenv",
        "fsave",
        "int",
        "in",
        "out",
        "movzx",
        "movsx",
        "movsxd",
        "xbegin",
        "xabort",
        "andn",
        "bextr",
        "bzhi",
        "shlx",
        "sarx",
        "shrx",
        "pdep",
        "pext",
        "mulx",
        "rorx",
        "sldt",
        "str",
        "lldt",
        "ltr",
        "verr",
        "verw",
        "smsw",
        "lmsw",
        "lar",
        "lsl",
        "rdpid",
        "invept",
        "invvpid",
        "invpcid",
        "vmread",
        "vmwrite",
        "ud0",
        "ud1",
        "ljmp",
        "lcall",
        "rdssp",
        "incssp",
        "enter",
        "wrss",
        "wruss",
        "movdiri",
        "movdir64b",
        "enqcmd",
        "enqcmds",
        "umwait",
        "tpause",
        "umonitor",
    ];
    NAMES.contains(&name)
        || ["jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz", "blsr", "blsmsk", "blsi"].contains(&name)
        || PLAIN.iter().any(|p| p.0 == name)
        || !long && PLAIN32.iter().any(|p| p.0 == name)
        || long && PLAIN64.iter().any(|p| p.0 == name)
        || MEMORY.iter().any(|p| p.0 == name)
        || STACK.iter().any(|p| p.0 == name)
        || ["set", "cmov", "j"].iter().any(|p| name.strip_prefix(p).and_then(condition).is_some())
        || x87::known(name)
        || sse::known(name)
}

fn suffix_size(c: char) -> Option<Size> {
    match c {
        'b' => Some(1),
        'w' => Some(2),
        'l' | 'd' => Some(4),
        'q' => Some(8),
        _ => None,
    }
}

impl X86 {
    /// Whether the operands of an instruction of strings are written, those
    /// it always has: `movsb (%rsi), %es:(%rdi)`.
    fn names_string(&self, word: &str, operands: &[&str]) -> bool {
        let Some((base, size)) = word.split_at_checked(4).filter(|w| w.1.len() == 1 && operands.len() == 2) else {
            return false;
        };
        let (from, to) = match (self.long, self.half) {
            (true, _) => ("(%rsi)", "(%rdi)"),
            (_, true) => ("(%si)", "(%di)"),
            _ => ("(%esi)", "(%edi)"),
        };
        let value = match size {
            "b" => "%al",
            "w" => "%ax",
            "l" => "%eax",
            "q" if self.long => "%rax",
            _ => return false,
        };
        let is_from = |o: &str| o.strip_prefix("%ds:").unwrap_or(o) == from;
        let is_to = |o: &str| o.strip_prefix("%es:").unwrap_or(o) == to;
        match (base, operands) {
            ("movs", [a, b]) => is_from(a) && is_to(b),
            ("cmps", [a, b]) => is_to(a) && is_from(b),
            ("stos", [a, b]) => *a == value && is_to(b),
            ("lods", [a, b]) => is_from(a) && *b == value,
            ("scas", [a, b]) => is_to(a) && *b == value,
            _ => false,
        }
    }

    /// The name of an instruction as [`X86::encode`] has it, and the size
    /// its suffix says.
    fn name(&self, word: &str, operands: usize) -> Result<(String, Option<Size>)> {
        let cut = |n: usize| (&word[..word.len() - n], word.chars().last().and_then(suffix_size));
        // The instructions of strings, whose names those of SSE share.
        if operands == 0
            && word.len() == 5
            && let (base @ ("movs" | "cmps" | "stos" | "lods" | "scas" | "outs"), Some(s)) = cut(1)
        {
            return Ok((base.into(), Some(s)));
        }
        if operands == 0
            && let ("ins", Some(s)) = cut(1)
        {
            return Ok(("ins".into(), Some(s)));
        }
        if !self.intel {
            // The extensions of AT&T: `movzbl`, `movswq`, `movslq`, `movzb`.
            if let Some((signed, rest)) =
                word.strip_prefix("movz").map(|r| (false, r)).or(word.strip_prefix("movs").map(|r| (true, r)))
            {
                let sizes: Vec<Option<Size>> = rest.chars().map(suffix_size).collect();
                if let [Some(from), ref to @ ..] = sizes[..]
                    && to.len() <= 1
                    && !rest.contains('d')
                    && operands == 2
                {
                    // The size of the destination is that of its register,
                    // which [`X86::instruction`] checks against the suffix.
                    let name = if signed { "movsx" } else { "movzx" };
                    return Ok((name.into(), Some(from)));
                }
            }
            if word == "movq" && operands == 2 {
                return Ok(("mov".into(), Some(8)));
            }
        }
        // The shadow stack: the size is part of the name, one with its `d`.
        if let Some(base @ ("rdssp" | "incssp" | "wrss" | "wruss")) = word.strip_suffix(['d', 'q']) {
            return Ok((base.into(), cut(1).1));
        }
        if known(word, self.long) {
            return Ok((word.into(), None));
        }
        if !self.intel || matches!(word, "retq" | "callq") {
            let (base, size) = cut(1);
            let takes = !(PLAIN.iter().any(|p| p.0 == base) && base != "nop")
                && !MEMORY.iter().any(|p| p.0 == base)
                && !STACK.iter().any(|p| p.0 == base)
                && !x87::known(base)
                && !word.ends_with('d')
                && (!sse::known(base) || sse::takes_suffix(base));
            if known(base, self.long) && takes && size.is_some() {
                return Ok((base.into(), size));
            }
        }
        Err(format!("the instruction {word} is not known to the assembler of RYVEX"))
    }
}

impl Syntax for X86 {
    fn instruction(&mut self, text: &str, src: &mut Source) -> Result<()> {
        if self.file && !self.intel && text.starts_with(['v', 'k', '{']) && evex::read(self, text, src)? {
            return Ok(());
        }
        let mut rest = text;
        let mut prefixes = vec![];
        loop {
            let (word, after) = match rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                Some(at) if at > 0 => rest.split_at(at),
                Some(_) => return Err("no instruction".into()),
                None => (rest, ""),
            };
            let lower = word.to_ascii_lowercase();
            let prefix = match lower.as_str() {
                "" if text.is_empty() && !self.pending.is_empty() => {
                    return Err("a prefix without its instruction".into());
                }
                "" if self.file => {
                    src.bytes(prefixes, vec![]);
                    return Ok(());
                }
                "" => {
                    // For the instruction of the next statement.
                    self.pending.append(&mut prefixes);
                    return Ok(());
                }
                "lock" => 0xf0,
                "rep" | "repe" | "repz" => 0xf3,
                "repne" | "repnz" => 0xf2,
                "data16" if !self.half => 0x66,
                "xacquire" => 0xf2,
                "xrelease" => 0xf3,
                "notrack" => 0x3e,
                // Right before the instruction, which must not have such a
                // prefix itself.
                "rex64" if self.long && self.file => {
                    let next = after.split_whitespace().next();
                    if !matches!(next, None | Some("call" | "callq" | "jmp" | "jmpq")) {
                        return Err("rex64 is known alone or before a call".into());
                    }
                    0x48
                }
                "cs" | "ds" | "es" | "ss" | "fs" | "gs" if !self.intel => {
                    let Some(Reg { n, .. }) = self.register(&lower) else { return wrong() };
                    segment_prefix(n)
                }
                _ => {
                    return self.one(&lower, after.trim(), prefixes, src);
                }
            };
            prefixes.push(prefix);
            rest = after.trim_start();
        }
    }

    fn is_register(&self, text: &str) -> bool {
        text.strip_prefix('%').is_some_and(|name| self.register(name).is_some() || evex::is_register(name))
    }

    fn comment(&self, rest: &str, _start: bool) -> bool {
        rest.starts_with('#') || rest.starts_with("//")
    }

    fn directive(&mut self, word: &str, args: &str, src: &mut Source) -> Result<bool> {
        match word {
            ".code64" if self.has64 && args.is_empty() => (self.long, self.half) = (true, false),
            ".code32" if args.is_empty() => (self.long, self.half) = (false, false),
            ".code16" | ".code16gcc" if args.is_empty() => {
                (self.long, self.half, self.words) = (false, true, word == ".code16gcc");
            }
            // Which processors have the instructions: all are read.
            ".arch" => {}
            ".att_syntax" if matches!(args, "" | "prefix") => self.intel = false,
            // Alone, as rustc writes it: clang reads the names of the
            // registers without a `%` then too.
            ".intel_syntax" if matches!(args, "" | "noprefix") => self.intel = true,
            // The mark of the call through the descriptor of a variable.
            _ => {
                let _ = src;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn nops(&self, mut n: usize) -> Vec<u8> {
        if self.file {
            return self.long_nops(n);
        }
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
        let mut out = vec![];
        while n > 0 {
            let k = n.min(9);
            out.extend_from_slice(NOPS[k - 1]);
            n -= k;
        }
        out
    }

    fn word(&self) -> u8 {
        2
    }

    fn align_is_power(&self) -> bool {
        false
    }
}

impl X86 {
    /// Marks the loads of an address from the table of offsets that the
    /// linker may replace by the address itself.
    fn relaxed(&self, name: &str, bytes: &[u8], fixes: &mut [Fix]) {
        const NAMES: [&str; 11] = ["mov", "test", "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "call"];
        for f in fixes {
            let (opcode, modrm) = match f.at.checked_sub(2) {
                Some(at) if NAMES.contains(&name) || name == "jmp" => (bytes[at], bytes[at + 1]),
                _ => continue,
            };
            let load = opcode == 0x8b || opcode == 0x85 || opcode & !0x38 == 0x03 || opcode == 0xff;
            if !load || f.at + 4 != bytes.len() || bytes[0] == 0x66 {
                continue;
            }
            f.value.how = match (f.value.how, f.kind) {
                (Some("GOTPCREL"), FixKind::Rel32 { .. }) if modrm & 0xc7 == 5 => {
                    let rex = f.at >= 3 && bytes[f.at - 3] & 0xf0 == 0x40;
                    Some(if rex { "REX_GOTPCRELX" } else { "GOTPCRELX" })
                }
                (Some("GOT"), FixKind::Abs(4)) if !self.long => Some("GOTX"),
                (how, _) => how,
            };
        }
    }

    /// What GNU as fills code with: the longest instructions that do
    /// nothing, jumped over when they are many.
    fn long_nops(&self, mut n: usize) -> Vec<u8> {
        const LONG: [&[u8]; 11] = [
            &[0x90],
            &[0x66, 0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x1f, 0x40, 0x00],
            &[0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        // `lea 0(%esi), %esi`, for the processors without the others.
        const OLD: [&[u8]; 8] = [
            &[0x90],
            &[0x66, 0x90],
            &[0x8d, 0x76, 0x00],
            &[0x8d, 0x74, 0x26, 0x00],
            &[0x2e, 0x8d, 0x74, 0x26, 0x00],
            &[0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00],
            &[0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
            &[0x2e, 0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
        ];
        let (table, jumped): (&[&[u8]], usize) = if self.long { (&LONG, 8) } else { (&OLD, 3) };
        let mut out = vec![];
        if n / table.len() >= jumped {
            if n - 2 < 128 {
                out.extend([0xeb, n as u8 - 2]);
            } else {
                out.push(0xe9);
                out.extend_from_slice(&(n as u32 - 5).to_le_bytes());
            }
            n -= out.len();
        }
        while n > 0 {
            let k = n.min(table.len());
            out.extend_from_slice(table[k - 1]);
            n -= k;
        }
        out
    }

    fn one(&mut self, word: &str, operands: &str, prefixes: Vec<u8>, src: &mut Source) -> Result<()> {
        let mut texts = split_operands(operands);
        if !self.intel && self.names_string(word, &texts) {
            texts.clear();
        }
        let (name, suffix) = self.name(word, texts.len())?;
        // `*` before the place that holds a far address.
        let far = matches!(name.as_str(), "ljmp" | "lcall");
        let jumps = name == "jmp"
            || name == "call"
            || name == "xbegin"
            || name.starts_with("loop")
            || name.starts_with('j') && (matches!(name.as_str(), "jecxz" | "jrcxz") || condition(&name[1..]).is_some());
        let mut ops = vec![];
        for t in &texts {
            if jumps && !self.intel {
                ops.push(match t.strip_prefix('*') {
                    Some(to) => match self.operand(to.trim(), src)? {
                        op @ (Op::Reg(_) | Op::Mem(_)) => op,
                        _ => return wrong(),
                    },
                    None if t.starts_with(['%', '$', '(']) => return wrong(),
                    None => Op::Label(src.expr(t)?),
                });
                continue;
            }
            // The port, as an address: `inl (%dx), %eax`.
            let port = !self.intel && matches!(name.as_str(), "in" | "out") && *t == "(%dx)";
            let t = if port { &"%dx" } else { t };
            let t = if far { t.strip_prefix('*').unwrap_or(t).trim_start() } else { t };
            ops.push(match self.operand(t, src)? {
                // Intel: a symbol alone is where a jump goes, or memory.
                Op::Label(e) if !jumps => {
                    let base = if self.long { Base::Rip } else { Base::None };
                    Op::Mem(Mem {
                        seg: None,
                        base,
                        index: None,
                        lanes: None,
                        disp: e,
                        size: None,
                        addr32: false,
                        addr16: false,
                    })
                }
                Op::Imm(e) if jumps => Op::Label(e),
                op => op,
            });
        }
        if !self.file && ops.iter().any(|o| matches!(o, Op::Label(e) if e.constant().is_some())) {
            return Err("a jump to an address that is a number".into());
        }
        if !self.intel {
            ops.reverse();
            // `movzbl`: the register written is of the size of the suffix.
            if matches!(name.as_str(), "movzx" | "movsx") && word.len() == 6 && !word.ends_with('x') {
                let to = word.chars().last().and_then(suffix_size);
                if ops.first().and_then(general).map(|g| g.1) != to {
                    return Err("operands of different sizes".into());
                }
            }
        }
        let first = std::mem::take(&mut self.pending);
        const LOCKED: [&str; 18] = [
            "add",
            "or",
            "adc",
            "sbb",
            "and",
            "sub",
            "xor",
            "not",
            "neg",
            "inc",
            "dec",
            "bts",
            "btr",
            "btc",
            "xadd",
            "cmpxchg",
            "cmpxchg8b",
            "cmpxchg16b",
        ];
        // `xchg` locks the memory in either order.
        let locks = LOCKED.contains(&name.as_str()) && matches!(ops.first(), Some(Op::Mem(_)))
            || name == "xchg" && ops.iter().any(is_mem);
        if (first.contains(&0xf0) || prefixes.contains(&0xf0)) && !locks {
            return Err("lock before an instruction that writes no memory".into());
        }
        let mut w = Writer::new(self.long, self.half, self.file, prefixes);
        let item = self.encode(&name, suffix, &ops, &mut w)?;
        if self.half
            && word == name
            && (matches!(&name[..], "sgdt" | "sidt" | "lgdt" | "lidt")
                || !self.words && matches!(&name[..], "lret" | "leave" | "pusha" | "popa")
                || name == "iret")
        {
            // The size of the code itself.
            w.bytes.insert(0, 0x66);
            w.fixes.iter_mut().for_each(|f| f.at += 1);
        }
        // An instruction whose bytes are written one by one: its prefixes
        // before them.
        let mut all = first;
        all.append(&mut w.prefixes);
        match item {
            Some(Item::Jump { mut short, mut long, half, to }) => {
                short.splice(0..0, all.iter().copied());
                long.splice(0..0, all);
                src.items.push(Item::Jump { short, long, half, to });
            }
            Some(item) => src.items.push(item),
            None => {
                for f in &mut w.fixes {
                    f.at += all.len();
                }
                all.append(&mut w.bytes);
                self.relaxed(&name, &all, &mut w.fixes);
                if self.half {
                    let moved = to16(&mut all);
                    w.fixes.iter_mut().for_each(|f| f.at = f.at.wrapping_add_signed(moved as isize));
                }
                src.bytes(all, w.fixes)
            }
        }
        Ok(())
    }
}
