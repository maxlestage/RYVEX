//! Inline assembly ([`Inst::Asm`](crate::Inst::Asm)): the text a program
//! gives for a machine it names, with its operands.
//!
//! The front-ends read the constraints of their language (those of GNU C,
//! those LLVM writes) and choose for each operand what the instruction says:
//! a class of registers, one register, an address in memory, a constant.
//! Nothing here depends on the target but the names of registers and the
//! text, which the IR does not read: a backend that has an assembler gives
//! the registers, prints the operands in the text and encodes it.
//!
//! In the text format, the operands are in the order the template numbers
//! them:
//!
//! ```text
//! v3:i32 = asm volatile memory "xaddl %0, %1" [out i32 r, mem v1+4, tied 0 v2] clobber ["rcx"]
//! v4:i64 = result v3, 1
//! ```
//!
//! The first output is the value of the instruction, the output `n` after
//! it `result v, n`, as for a call with several results. An output nobody
//! reads may have no `result`, whatever the others. `anywhere` after `asm`
//! says that the statement may run where the program does not run it
//! ([`Asm::anywhere`]).
//!
//! `in constant v2` is an operand that must be a constant; what the
//! instruction takes, if not any, comes after the word: `in constant (0 to
//! 31) v2`, `in constant (-2147483648 to 2147483647, symbol) v2`, and for
//! AArch64 `add`, `sub`, `logical 32`, `move 64`.

use crate::{Lane, Type, Value, vector};
use std::fmt;

named_enum! {
    /// The registers an operand may take, for any of the class.
    AsmClass {
        /// A general register.
        Int = "r",
        /// A general register whose low byte has a name of its own on i686
        /// (`a`, `b`, `c` and `d` of x86).
        Byte = "q",
        /// A general register that needs no REX prefix (x86).
        Legacy = "legacy",
        /// A register of floats and vectors.
        Vector = "x",
        /// The low half of them (`v0` to `v15` of AArch64), or the first
        /// (`xmm0` to `xmm7`).
        VectorLow = "xlow",
        /// The first eight of them (`v0` to `v7` of AArch64).
        VectorFirst = "xfirst",
    }
}

/// Where an operand in a register is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AsmPlace {
    Class(AsmClass),
    /// This register, by the name of its whole (`rax`, `xmm3`, `x8`, `v0`),
    /// or `eax` on i686.
    Fixed(String),
    /// No register: a constant of the code, one of these at least, which the
    /// value must be when the code is generated (the optimizer may have made
    /// it one).
    Constant(Vec<AsmConstant>),
}

/// Constants an operand takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AsmConstant {
    /// The numbers from the first to the second, included.
    Range(i64, i64),
    /// The address of a symbol, plus a number.
    Symbol,
    /// The numbers that `add` of AArch64 takes: 12 bits, or 12 bits then 12
    /// zeros.
    Add,
    /// Those that `sub` takes in the place of an `add` of the number: the
    /// opposites of [`AsmConstant::Add`].
    Sub,
    /// The numbers that a logical instruction of AArch64 on so many bits (32
    /// or 64) takes.
    Logical(u8),
    /// The numbers that one `mov` of AArch64 writes in a register of so many
    /// bits (32 or 64).
    Move(u8),
}

impl AsmConstant {
    /// Any constant.
    pub const ANY: [AsmConstant; 2] = [AsmConstant::Range(i64::MIN, i64::MAX), AsmConstant::Symbol];
}

/// An operand, by its number in the template.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AsmOperand {
    /// A result of this type. `early`: written before every operand is
    /// read, so that no input may be in its register.
    Out { ty: Type, place: AsmPlace, early: bool },
    /// A value read.
    In { value: Value, place: AsmPlace },
    /// A value read in the register of the output of this number.
    Tied { value: Value, to: u32 },
    /// The memory at this address plus an offset, read or written: the
    /// template has an address.
    Mem { addr: Value, offset: i32 },
}

/// A statement of inline assembly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Asm {
    /// The text, with the operands as GNU C writes them (`%0`, `%w1`, `%%`
    /// for a percent sign). One of several alternatives of syntax is chosen
    /// before.
    pub template: String,
    /// In the syntax of Intel rather than that of AT&T (x86).
    pub intel: bool,
    /// More than its outputs is wanted of it: it is not removed when nobody
    /// reads them, and runs as many times as the program says, in its order.
    pub volatile: bool,
    /// It reads and writes memory beyond its operands (the clobber
    /// `memory`).
    pub memory: bool,
    /// It may run where the program does not run it: a front end wrote it
    /// for an operation of the program, of instructions that every processor
    /// the function runs on has. One the program wrote itself may be behind a
    /// test of the processor.
    pub anywhere: bool,
    pub operands: Vec<AsmOperand>,
    /// The registers it overwrites besides those of its outputs, by the
    /// names of [`AsmPlace::Fixed`]. The flags are always overwritten.
    pub clobbers: Vec<String>,
}

impl Asm {
    /// An empty statement that may read and write any memory: the accesses
    /// before it stay before it, those after it after.
    pub fn barrier() -> Asm {
        let (template, operands, clobbers) = (String::new(), vec![], vec![]);
        Asm { template, intel: false, volatile: true, memory: true, anywhere: false, operands, clobbers }
    }

    /// The types of the outputs, in order: the value of the instruction,
    /// then those its `result`s read.
    pub fn outputs(&self) -> impl Iterator<Item = Type> + '_ {
        self.operands.iter().filter_map(|o| match o {
            AsmOperand::Out { ty, .. } => Some(*ty),
            _ => None,
        })
    }

    /// The values read, addresses included.
    pub fn args(&self) -> impl Iterator<Item = Value> + '_ {
        self.operands.iter().filter_map(|o| match o {
            AsmOperand::In { value, .. } | AsmOperand::Tied { value, .. } | AsmOperand::Mem { addr: value, .. } => {
                Some(*value)
            }
            AsmOperand::Out { .. } => None,
        })
    }

    pub fn args_mut(&mut self) -> impl Iterator<Item = &mut Value> + '_ {
        self.operands.iter_mut().filter_map(|o| match o {
            AsmOperand::In { value, .. } | AsmOperand::Tied { value, .. } | AsmOperand::Mem { addr: value, .. } => {
                Some(value)
            }
            AsmOperand::Out { .. } => None,
        })
    }

    /// Whether it may do more than compute its outputs from the values it
    /// reads, as a call of a function nothing is known of: it is volatile,
    /// or touches memory.
    pub fn has_effects(&self) -> bool {
        self.volatile || self.memory || self.operands.iter().any(|o| matches!(o, AsmOperand::Mem { .. }))
    }

    /// Whether it only computes one value from vectors and constants, as an
    /// operation of the IR does: once for two of the same operands, and where
    /// the program does not run it if it says so ([`Asm::anywhere`]). An operand in a general
    /// register that is read may be an address, whose memory the text
    /// reads without saying it: such a statement stays where it is.
    pub fn is_computation(&self) -> bool {
        let vector = |c: AsmClass| matches!(c, AsmClass::Vector | AsmClass::VectorLow | AsmClass::VectorFirst);
        let mut read = false;
        !self.has_effects()
            && self.clobbers.is_empty()
            && !self.is_empty()
            && self.outputs().count() == 1
            && self.operands.iter().all(|o| match o {
                AsmOperand::Out { place: AsmPlace::Class(_), .. } | AsmOperand::Tied { .. } => true,
                AsmOperand::In { place: AsmPlace::Class(c), .. } => {
                    read = true;
                    vector(*c)
                }
                AsmOperand::In { place: AsmPlace::Constant(_), .. } => true,
                _ => false,
            })
            && match self.operands.first() {
                Some(AsmOperand::Out { place: AsmPlace::Class(c), .. }) if vector(*c) => true,
                _ => read && !self.operands.iter().any(|o| matches!(o, AsmOperand::Tied { .. })),
            }
    }

    /// Whether its value is where it went (`asm goto`): the front ends end
    /// the text of such a statement with this label, after what gives the
    /// value, and the backends make a jump of it where a branch alone reads
    /// that.
    pub fn is_goto(&self) -> bool {
        self.template.ends_with(Asm::GOTO_END)
    }

    /// The last line of the text of an `asm goto` ([`Asm::is_goto`]).
    pub const GOTO_END: &'static str = "\n.Lryvex_end:";

    /// Whether it only asks the processor to bring memory closer (`prefetcht0`
    /// of x86, `prfm` of AArch64), written by a front end for a hint of the
    /// program: it stays where it is, as what has effects, but neither reads
    /// nor writes for the program, keeps no address, and stops nothing.
    pub fn is_hint(&self) -> bool {
        self.volatile
            && self.anywhere
            && !self.memory
            && self.clobbers.is_empty()
            && ["prefetch", "prfm "].iter().any(|w| self.template.starts_with(w))
            && !self.template.contains(['\n', ';'])
            && self.operands.iter().all(|o| matches!(o, AsmOperand::Mem { .. }))
    }

    /// The sign of each lane of `x`, a vector of type `ty`, as the bits of an
    /// `i32`, the first lane in the lowest and zeros above: `pmovmskb`,
    /// `movmskps` or `movmskpd` of x86-64 (of 32 bytes with AVX, those of
    /// bytes with AVX2). For lanes of 2 bytes, the sign of each byte.
    pub fn signs(ty: Type, x: Value, vex: bool) -> Asm {
        let word = match ty.lane().map(Lane::bytes) {
            Some(8) => "movmskpd",
            Some(4) => "movmskps",
            _ => "pmovmskb",
        };
        let out = AsmOperand::Out { ty: Type::I32, place: AsmPlace::Class(AsmClass::Int), early: false };
        let from = AsmOperand::In { value: x, place: AsmPlace::Class(AsmClass::Vector) };
        Asm::computation(format!("{}{word} %1, %k0", if vex { "v" } else { "" }), vec![out, from])
    }

    /// The width of the lanes whose signs a statement of [`Asm::signs`]
    /// gives, and the vector; `None` for another statement.
    pub fn signs_of(&self) -> Option<(Lane, Value)> {
        let lane = match self.template.strip_prefix('v').unwrap_or(&self.template) {
            "pmovmskb %1, %k0" => Lane::I8,
            "movmskps %1, %k0" => Lane::I32,
            "movmskpd %1, %k0" => Lane::I64,
            _ => return None,
        };
        match self.operands[..] {
            [AsmOperand::Out { .. }, AsmOperand::In { value, .. }] if !self.intel && !self.has_effects() => {
                Some((lane, value))
            }
            _ => None,
        }
    }

    /// The lanes of two vectors of 16 bytes of type `ty` in lanes of half
    /// the width, those of `a` first, each brought to the nearest number the
    /// width has: `packssdw` or `packsswb` of x86-64, or for lanes of 2
    /// bytes `packuswb`, to numbers without sign (`unsigned`). Lanes of
    /// zeros or of ones stay so by the first two.
    pub fn packed(ty: Type, a: Value, b: Value, unsigned: bool, vex: bool) -> Asm {
        let (word, to) = match (ty.lane(), unsigned) {
            (Some(Lane::I32), _) => ("packssdw", Lane::I16),
            (_, true) => ("packuswb", Lane::I8),
            _ => ("packsswb", Lane::I8),
        };
        let vector = || AsmPlace::Class(AsmClass::Vector);
        let out = AsmOperand::Out { ty: Type::Vector(to), place: vector(), early: false };
        let b = AsmOperand::In { value: b, place: vector() };
        if vex {
            let a = AsmOperand::In { value: a, place: vector() };
            return Asm::computation(format!("v{word} %2, %1, %0"), vec![out, a, b]);
        }
        Asm::computation(format!("{word} %2, %0"), vec![out, AsmOperand::Tied { value: a, to: 0 }, b])
    }

    /// A load of a vector of type `ty`, or a store of `value` for one, that
    /// reads or writes only the lanes whose sign is set in `mask`, and gives
    /// zeros for the others, which may be outside any memory: `vmaskmovps`
    /// and `vmaskmovpd` of AVX, or with AVX2 (`integers`) `vpmaskmovd` and
    /// `vpmaskmovq`, on lanes of 4 or 8 bytes.
    pub fn masked(ty: Type, mask: Value, addr: Value, value: Option<Value>, integers: bool) -> Asm {
        let word = match (integers, ty.lane().map(Lane::bytes)) {
            (false, Some(4)) => "vmaskmovps",
            (false, _) => "vmaskmovpd",
            (true, Some(4)) => "vpmaskmovd",
            (true, _) => "vpmaskmovq",
        };
        let vector = || AsmPlace::Class(AsmClass::Vector);
        let mask = AsmOperand::In { value: mask, place: vector() };
        let (order, first) = match value {
            Some(value) => ("%0, %1, %2", AsmOperand::In { value, place: vector() }),
            None => ("%2, %1, %0", AsmOperand::Out { ty, place: vector(), early: false }),
        };
        let operands = vec![first, mask, AsmOperand::Mem { addr, offset: 0 }];
        let asm = Asm::computation(format!("{word} {order}"), operands);
        Asm { volatile: value.is_some(), memory: true, ..asm }
    }

    /// What a statement of [`Asm::masked`] does: the lanes it reads or
    /// writes, the value stored, the mask and the address; `None` for
    /// another statement.
    pub fn masked_lanes(&self) -> Option<(Lane, Option<Value>, Value, Value)> {
        let (name, order) = self.template.split_once(' ')?;
        let lane = match name {
            "vmaskmovps" | "vpmaskmovd" => Lane::I32,
            "vmaskmovpd" | "vpmaskmovq" => Lane::I64,
            _ => return None,
        };
        let (stored, mask, addr) = match (order, &self.operands[..]) {
            ("%0, %1, %2", &[AsmOperand::In { value, .. }, ref mask, ref addr]) => (Some(value), mask, addr),
            ("%2, %1, %0", [AsmOperand::Out { .. }, mask, addr]) => (None, mask, addr),
            _ => return None,
        };
        match (mask, addr) {
            (&AsmOperand::In { value: mask, .. }, &AsmOperand::Mem { addr, offset: 0 })
                if !self.intel && self.clobbers.is_empty() =>
            {
                Some((lane, stored, mask, addr))
            }
            _ => None,
        }
    }

    fn computation(template: String, operands: Vec<AsmOperand>) -> Asm {
        Asm { template, intel: false, volatile: false, memory: false, anywhere: true, operands, clobbers: vec![] }
    }

    /// What a statement of [`Asm::signs`] or [`Asm::packed`] gives, from the
    /// types and the bits of its operands in order; `None` for another
    /// statement.
    pub fn computed(&self, args: &[(Type, vector::Bits)]) -> Option<vector::Bits> {
        let vectors = args.iter().all(|(t, _)| t.is_vector());
        if self.intel || self.has_effects() || !self.clobbers.is_empty() || !vectors {
            return None;
        }
        let text = self.template.strip_prefix('v').unwrap_or(&self.template);
        match (text, args) {
            ("pmovmskb %1, %k0" | "movmskps %1, %k0" | "movmskpd %1, %k0", &[(t, x)]) => {
                let l = match text.as_bytes()[7] {
                    b's' => Lane::I32,
                    b'd' => Lane::I64,
                    _ => Lane::I8,
                };
                let set = |i: u32| vector::lane(x, l, i) >> (l.bits() - 1);
                Some([(0..t.bytes() / l.bytes()).fold(0, |r, i| r | (set(i) as u128) << i), 0])
            }
            (
                "packssdw %2, %0"
                | "packssdw %2, %1, %0"
                | "packsswb %2, %0"
                | "packsswb %2, %1, %0"
                | "packuswb %2, %0"
                | "packuswb %2, %1, %0",
                &[(ta, a), (tb, b)],
            ) if !ta.is_wide() && !tb.is_wide() => {
                let (l, to) = if text.starts_with("packssdw") { (Lane::I32, Lane::I16) } else { (Lane::I16, Lane::I8) };
                let most = (1i64 << (to.bits() - 1)) - 1;
                let (least, most) = if text.starts_with("packus") { (0, 2 * most + 1) } else { (-most - 1, most) };
                let one = |x: vector::Bits, i: u32| l.ty().sext(vector::lane(x, l, i)).clamp(least, most) as u64;
                let n = l.count();
                Some(vector::from_lanes(to, (0..2 * n).map(|i| if i < n { one(a, i) } else { one(b, i - n) })))
            }
            _ => None,
        }
    }

    /// Whether the template holds no instruction: a barrier for the
    /// compiler, whose outputs are the values tied to them.
    pub fn is_empty(&self) -> bool {
        self.template.split(['\n', ';']).all(|line| line.trim().is_empty())
    }

    /// The value tied to the output of this number among the operands.
    pub fn tied_to(&self, number: u32) -> Option<Value> {
        self.operands.iter().find_map(|o| match o {
            AsmOperand::Tied { value, to } if *to == number => Some(*value),
            _ => None,
        })
    }

    /// What is wrong with the statement by itself; `ty` gives the type of a
    /// value.
    pub(crate) fn check(&self, own: Option<Type>, ty: &dyn Fn(Value) -> Option<Type>) -> Result<(), String> {
        if self.outputs().next() != own {
            return Err("asm whose value is not its first output".into());
        }
        if own.is_none() && !self.volatile {
            return Err("asm without outputs that is not volatile".into());
        }
        let mut tied = vec![];
        for o in &self.operands {
            match o {
                AsmOperand::Out { place: AsmPlace::Constant(_), .. } => {
                    return Err("asm whose output is a constant".into());
                }
                AsmOperand::In { place: AsmPlace::Constant(takes), .. } => {
                    let good = |c: &AsmConstant| match c {
                        AsmConstant::Range(min, max) => min <= max,
                        AsmConstant::Symbol | AsmConstant::Add | AsmConstant::Sub => true,
                        AsmConstant::Logical(bits) | AsmConstant::Move(bits) => matches!(bits, 32 | 64),
                    };
                    if takes.is_empty() || !takes.iter().all(good) {
                        return Err("asm with an operand that no constant can be".into());
                    }
                }
                AsmOperand::Tied { value, to } => {
                    let Some(AsmOperand::Out { ty: out, .. }) = self.operands.get(*to as usize) else {
                        return Err(format!("asm with an operand tied to {to}, which is no output"));
                    };
                    if tied.contains(to) {
                        return Err(format!("asm with two operands tied to {to}"));
                    }
                    tied.push(*to);
                    // The bits above those of the narrower of the two are
                    // unspecified.
                    let bank = |t: Type| t.is_int();
                    if ty(*value).map(bank) != Some(bank(*out)) {
                        return Err(format!("asm with an operand tied to {to}, of another kind of registers"));
                    }
                }
                AsmOperand::Mem { addr, .. } if ty(*addr) != Some(Type::Ptr) => {
                    return Err("asm with memory at an address that is not a ptr".into());
                }
                _ => {}
            }
        }
        Ok(())
    }
}
