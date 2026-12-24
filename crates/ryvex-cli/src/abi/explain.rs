//! Where the arguments and the result of a C function travel on a target,
//! register by register: what `ryvex abi` prints.
//!
//! The classes are those of `ryvex_c::abi`, the mapping ryvex-c compiles
//! calls with ([`abi::signature`] for a call, variable arguments included);
//! this module follows them to the registers and the stack as the C
//! convention of the target places them. Where the mapping of RYVEX is not
//! the C convention ([`abi::Sig::c_abi`]), the place shown is the one of the
//! C convention, and a note says what RYVEX does instead.

use ryvex_c::abi::{self, Class, Conv, Pass};
use ryvex_c::types::{Type, Types};
use ryvex_codegen::{Arch, Os, Target};
use ryvex_ir::Type as T;

/// A C signature, as read from a declaration.
#[derive(Clone, Debug)]
pub struct Signature {
    pub name: String,
    pub ret: Type,
    pub params: Vec<Type>,
    pub variadic: bool,
    /// The types of the variable arguments to show (and to pass in a
    /// check), after the default argument promotions.
    pub extra: Vec<Type>,
}

impl Signature {
    /// The declaration, as C writes it.
    pub fn text(&self, types: &Types) -> String {
        let mut params: Vec<String> = self.params.iter().map(|p| types.name(p)).collect();
        if self.variadic {
            params.push("...".into());
        }
        if params.is_empty() {
            params.push("void".into());
        }
        format!("{} {}({})", types.name(&self.ret), self.name, params.join(", "))
    }
}

/// One argument or the result.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// `p1`, `p2`... for the named parameters, `...1`, `...2` for the
    /// variable arguments, `result`.
    pub label: String,
    pub ctype: String,
    pub size: u64,
    pub align: u64,
    /// What the convention makes of it.
    pub class: String,
    /// Where it travels: a register, a place on the stack, or the pieces of
    /// an aggregate with theirs.
    pub places: Vec<String>,
    /// The same in a few characters, for the table of every target.
    pub short: String,
}

/// The explanation of a signature on a target.
#[derive(Clone, Debug)]
pub struct Explained {
    pub target: Target,
    pub convention: &'static str,
    /// How the offsets on the stack are counted.
    pub stack: &'static str,
    pub items: Vec<Item>,
    /// The rule for variable arguments, for a function that takes them.
    pub variadic: Option<&'static str>,
    /// What RYVEX does otherwise than the C convention, and other remarks.
    pub notes: Vec<String>,
}

/// The name of the convention of a target and how its stack offsets count.
fn convention(conv: Conv) -> (&'static str, &'static str) {
    match conv {
        Conv::SysV => ("System V AMD64", "stack+N is N bytes above the stack pointer at the call"),
        Conv::Win64 => (
            "Microsoft x64",
            "stack+N is N bytes above the stack pointer at the call; the caller reserves the first 32 \
             bytes for the four register arguments, so the fifth argument is at stack+32",
        ),
        Conv::Aapcs64 => ("AAPCS64", "stack+N is N bytes above the stack pointer at the call"),
        Conv::Apple64 => (
            "AAPCS64 as Apple changes it (arm64 Darwin)",
            "stack+N is N bytes above the stack pointer at the call; a named argument there takes its own \
             size and alignment",
        ),
        Conv::WinArm64 => {
            ("AAPCS64 as Windows changes it (ARM64)", "stack+N is N bytes above the stack pointer at the call")
        }
        Conv::Lp64d => ("RISC-V LP64D", "stack+N is N bytes above the stack pointer at the call"),
        Conv::La64 => ("LoongArch LP64D", "stack+N is N bytes above the stack pointer at the call"),
        Conv::Elfv2 => (
            "PowerPC64 ELFv2",
            "stack+N is N bytes above the stack pointer at the call: doubleword d of the parameters is at \
             stack+32+8d, the first eight in r3 to r10",
        ),
        Conv::Elfv1 => (
            "PowerPC64 ELFv1 (glibc on big-endian PowerPC64)",
            "stack+N is N bytes above the stack pointer at the call: doubleword d of the parameters is at \
             stack+48+8d, the first eight in r3 to r10",
        ),
        Conv::N64 => (
            "MIPS n64",
            "stack+N is N bytes above the stack pointer at the call: eight positions in registers, then \
             8 bytes each",
        ),
        Conv::S390x => (
            "s390x ELF",
            "stack+N is N bytes above the stack pointer at the call (r15): the arguments there start at \
             stack+160, 8 bytes each, the value in the last bytes of its slot",
        ),
        Conv::I386 => (
            "System V i386",
            "stack+N is byte N of the arguments, which start just above the return address (at esp+4 in \
             the function): every argument is on the stack, in words of 4 bytes; a value of 8 bytes in two \
             words is written low:high",
        ),
        Conv::Ilp32d => (
            "RISC-V ILP32D",
            "stack+N is N bytes above the stack pointer at the call; a value of 8 bytes in two words is \
             written low:high",
        ),
        Conv::AapcsVfp => (
            "AAPCS-VFP, the hard-float EABI",
            "stack+N is N bytes above the stack pointer at the call; a value of 8 bytes in two words is \
             written low:high, dN is the pair s(2N):s(2N+1)",
        ),
        Conv::V9 => (
            "SPARC V9 (64-bit)",
            "stack+N is %sp+2047+N at the call: doubleword p of the parameters is at stack+128+8p, the first \
             six in %o0 to %o5",
        ),
    }
}

/// What variable arguments become, for a function that takes them.
fn variadic_rule(conv: Conv) -> &'static str {
    match conv {
        Conv::SysV => {
            "where named arguments of their types would go (float promoted to double); al holds an upper \
             bound of the vector registers used"
        }
        Conv::Aapcs64 | Conv::S390x => "where named arguments of their types would go (float promoted to double)",
        Conv::Apple64 => "all on the stack after the named ones, 8 bytes each, none in registers",
        Conv::WinArm64 => {
            "the function receives every argument, the named ones too, in x0 to x7 then on the stack, \
             floats as their bits in integer registers"
        }
        Conv::Win64 => {
            "one position each after the named ones; a double goes in the integer register of its position \
             (and a copy in its xmm register)"
        }
        Conv::Lp64d | Conv::La64 => "in the integer registers left, floats as their bits, then on the stack",
        Conv::Elfv2 | Conv::Elfv1 => {
            "in the doublewords after the named ones; a double also goes in the next float register"
        }
        Conv::N64 => "in the positions left, floats as their bits in integer registers, then on the stack",
        Conv::V9 => "in the positions left, floats as their bits in integer registers, then on the stack",
        Conv::I386 => "on the stack after the named ones, as named arguments of their types (float promoted to double)",
        Conv::Ilp32d => {
            "in the integer registers left, floats as their bits, those of 8 bytes in an even pair of registers \
             (or 8 bytes of the stack at a multiple of 8), then on the stack"
        }
        Conv::AapcsVfp => {
            "the whole call follows the base standard, the named arguments and the result too: no float \
             register, floats as their bits in r0 to r3 then on the stack, a double in an even pair (or 8 \
             bytes of the stack at a multiple of 8), no homogeneous aggregate"
        }
    }
}

/// The name of a register of a kind, by its number among the argument (or
/// result) registers and the type of the value it holds.
type Name = fn(usize, T) -> String;

/// Registers of one kind, taken in order.
struct Bank {
    count: usize,
    used: usize,
    name: Name,
}

impl Bank {
    fn new(count: usize, name: Name) -> Bank {
        Bank { count, used: 0, name }
    }

    fn left(&self) -> usize {
        self.count - self.used
    }

    fn take(&mut self, t: T) -> Option<String> {
        (self.used < self.count).then(|| {
            self.used += 1;
            (self.name)(self.used - 1, t)
        })
    }
}

/// The argument area of the stack.
struct Stack {
    base: u64,
    at: u64,
}

impl Stack {
    fn take(&mut self, size: u64, align: u64) -> String {
        self.at = self.at.next_multiple_of(align.max(1));
        let place = format!("stack+{}", self.base + self.at);
        self.at += size.max(1);
        place
    }

    /// An 8-byte slot.
    fn slot(&mut self) -> String {
        self.take(8, 8)
    }
}

/// What one argument or the result becomes, before its C type is added.
struct Out {
    class: String,
    places: Vec<String>,
    short: String,
}

impl Out {
    fn new(class: impl Into<String>, places: Vec<String>) -> Out {
        let short = places.join("+");
        Out { class: class.into(), places, short }
    }

    fn none(class: &str) -> Out {
        Out { class: class.into(), places: vec![], short: "-".into() }
    }

    /// An aggregate in pieces: each piece and its place.
    fn pieces(class: impl Into<String>, size: u64, pieces: &[(T, u32)], places: Vec<String>) -> Out {
        let short = places.join("+");
        let places = pieces
            .iter()
            .zip(&places)
            .map(|((t, off), place)| {
                // A float of 16 bits is in the low half of an `f32`: its
                // bytes stop where the next piece starts.
                let next = pieces.iter().map(|p| p.1).filter(|next| next > off).min().map_or(size, u64::from);
                let (start, end) = (u64::from(*off), (u64::from(*off) + u64::from(t.bytes())).min(size).min(next));
                format!("bytes {start}-{} in {place}", end.max(start + 1) - 1)
            })
            .collect();
        Out { class: class.into(), places, short }
    }

    fn by_reference(place: String) -> Out {
        Out {
            class: "by reference: the address of a copy the caller makes".into(),
            short: format!("&{place}"),
            places: vec![place],
        }
    }

    fn on_stack(class: impl Into<String>, place: String, size: u64) -> Out {
        Out { class: class.into(), short: format!("{place}({size})"), places: vec![format!("{size} bytes at {place}")] }
    }
}

fn gpr_x(i: usize, _: T) -> String {
    format!("x{i}")
}

fn fpr_v(i: usize, t: T) -> String {
    match t {
        T::F32 => format!("s{i}"),
        T::F64 => format!("d{i}"),
        T::Vector(_) => format!("q{i}"),
        _ => format!("v{i}"),
    }
}

fn gpr_sysv(i: usize, _: T) -> String {
    ["rdi", "rsi", "rdx", "rcx", "r8", "r9"][i].into()
}

fn ret_sysv(i: usize, _: T) -> String {
    ["rax", "rdx"][i].into()
}

fn xmm(i: usize, _: T) -> String {
    format!("xmm{i}")
}

fn gpr_rv(i: usize, _: T) -> String {
    format!("a{i}")
}

fn fpr_rv(i: usize, _: T) -> String {
    format!("fa{i}")
}

fn gpr_la(i: usize, _: T) -> String {
    format!("$a{i}")
}

fn fpr_la(i: usize, _: T) -> String {
    format!("$fa{i}")
}

fn gpr_z(i: usize, _: T) -> String {
    format!("r{}", i + 2)
}

fn fpr_z(i: usize, _: T) -> String {
    format!("f{}", 2 * i)
}

/// The conventions whose registers are taken kind by kind: x86-64 System V,
/// the AAPCS64 family, RISC-V, LoongArch and s390x.
struct Banks {
    conv: Conv,
    gpr: Bank,
    fpr: Bank,
    ret_gpr: Name,
    ret_fpr: Name,
    /// The register of the address of a result in memory when it is not the
    /// first argument register.
    sret_apart: Option<&'static str>,
    stack: Stack,
    /// Every value goes to the integer registers then the stack, one after
    /// the other (a function with variable arguments of Windows on ARM64).
    all_integers: bool,
}

impl Banks {
    fn new(conv: Conv, all_integers: bool) -> Banks {
        let (gpr, fpr, ret_gpr, ret_fpr, sret_apart, base): (Bank, Bank, Name, Name, Option<&str>, u64) = match conv {
            Conv::SysV => (Bank::new(6, gpr_sysv), Bank::new(8, xmm), ret_sysv, xmm, None, 0),
            Conv::Lp64d => (Bank::new(8, gpr_rv), Bank::new(8, fpr_rv), gpr_rv, fpr_rv, None, 0),
            Conv::La64 => (Bank::new(8, gpr_la), Bank::new(8, fpr_la), gpr_la, fpr_la, None, 0),
            Conv::S390x => (Bank::new(5, gpr_z), Bank::new(4, fpr_z), gpr_z, fpr_z, None, 160),
            // The AAPCS64 family: x8 holds the address of a result in
            // memory.
            _ => (Bank::new(8, gpr_x), Bank::new(8, fpr_v), gpr_x, fpr_v, Some("x8"), 0),
        };
        let stack = Stack { base, at: 0 };
        Banks { conv, gpr, fpr, ret_gpr, ret_fpr, sret_apart, stack, all_integers }
    }

    /// RISC-V and LoongArch place the pieces of an aggregate one by one (the
    /// second half on the stack when one register is left), and a float
    /// without a float register in an integer one.
    fn one_by_one(&self) -> bool {
        matches!(self.conv, Conv::Lp64d | Conv::La64) || self.all_integers
    }

    /// An integer, or what travels as one.
    fn integer(&mut self, t: T) -> String {
        match self.gpr.take(t) {
            Some(r) => r,
            None => self.stack.slot(),
        }
    }

    /// A scalar of the IR, named or variable.
    fn scalar(&mut self, t: T, variable: bool, c_type: &Type, types: &Types) -> String {
        if self.conv == Conv::Apple64 && !variable {
            // On the stack, its own size.
            let bank = if t.is_float() { &mut self.fpr } else { &mut self.gpr };
            return match bank.take(t) {
                Some(r) => r,
                None => {
                    let size = types.size(c_type).max(1);
                    self.stack.take(size, size)
                }
            };
        }
        let as_integer = self.all_integers || (variable && self.conv.variable_floats_as_integers());
        if t.is_float() && !as_integer {
            if let Some(r) = self.fpr.take(t) {
                return r;
            }
            if self.one_by_one() && !variable && self.gpr.left() > 0 {
                return self.integer(t);
            }
            return self.stack.slot();
        }
        self.integer(t)
    }

    fn param(&mut self, c: &Class, t: &Type, types: &Types, variable: bool) -> Out {
        let size = types.size(t);
        if self.conv == Conv::Apple64 && variable && !t.is_wide_int() {
            return self.on_the_stack_8(c, size);
        }
        match c {
            Class::Ignore => Out::none("nothing: an empty aggregate"),
            Class::X87 => unreachable!("a result only"),
            Class::Scalar(ir) => {
                let place = self.scalar(*ir, variable, t, types);
                let kind =
                    if variable && ir.is_float() && (self.all_integers || self.conv.variable_floats_as_integers()) {
                        format!("{} (variable: its bits in an integer register or word)", scalar_kind(t))
                    } else {
                        scalar_kind(t)
                    };
                Out::new(kind, vec![place])
            }
            Class::Pieces(_) if abi::quad_members(t, self.conv, types) > 0 => {
                self.quads(abi::quad_members(t, self.conv, types), t, types)
            }
            // x86-64: of the class X87, always in memory, whatever registers
            // are left.
            Class::Pieces(_) if types.is_x87(t) => {
                let place = self.stack.take(16, 16);
                Out::on_stack(format!("{X87} on the stack, at a multiple of 16 bytes"), place, 16)
            }
            // AArch64 Linux: an aggregate of 16 bytes aligned to 16 by its
            // members too.
            Class::Pieces(pieces)
                if types.is_pair(t) || abi::even_pair(t, self.conv, types) || abi::vector_pair(t, self.conv, types) =>
            {
                self.int128(pieces, what(t, types), variable)
            }
            // macOS and Windows on ARM64: whole vectors from the start.
            Class::Pieces(pieces) if t.is_vector() && pieces[0].0.is_vector() => self.vector16(t, types),
            Class::Pieces(pieces) => self.aggregate(pieces, t, types, variable),
            Class::Narrow(_) | Class::Right(_) => Out::pieces(
                format!("{} as the integer its bytes make", aggregate(t)),
                size,
                &[(T::I64, 0)],
                vec![self.integer(T::I64)],
            ),
            Class::Indirect if self.conv == Conv::SysV && t.is_record() => {
                let place = self.stack.take(size.next_multiple_of(8), types.align(t).max(8));
                Out::on_stack("aggregate of the class MEMORY: its bytes copied to the stack", place, size)
            }
            Class::Indirect => Out::by_reference(self.integer(T::Ptr)),
            // x86-64: of the class MEMORY, or without the registers it
            // wants; the registers left stay for the later arguments.
            Class::Stack(_) => {
                let place = self.stack.take(size.next_multiple_of(8), types.align(t).max(8));
                let class = match abi::classify(t, self.conv, types, Pass::Named).0 {
                    Class::Indirect => "aggregate of the class MEMORY: its bytes copied to the stack",
                    _ => "aggregate on the stack: too few registers left for all of it",
                };
                Out::on_stack(class, place, size)
            }
        }
    }

    /// An `__int128`, or a `long double` of 128 bits on RISC-V and
    /// LoongArch (`what` says which): two integer registers, an even pair
    /// where the convention wants one; on RISC-V and LoongArch its low half
    /// in the last register and its high half on the stack; else 16 bytes
    /// of the stack at a multiple of 16, and on AArch64 no later argument
    /// takes an integer register.
    fn int128(&mut self, pieces: &[(T, u32)], what: &str, variable: bool) -> Out {
        if self.conv == Conv::Apple64 && variable {
            let place = self.stack.take(16, 16);
            return Out::on_stack(format!("{what}, variable: on the stack, at a multiple of 16 bytes"), place, 16);
        }
        let even = match self.conv {
            Conv::Aapcs64 | Conv::WinArm64 => true,
            Conv::Lp64d | Conv::La64 => variable,
            _ => false,
        };
        if even && self.gpr.used % 2 == 1 && self.gpr.used < self.gpr.count {
            self.gpr.used += 1;
        }
        if self.gpr.left() >= 2 {
            let places = pieces.iter().map(|(t, _)| self.gpr.take(*t).unwrap_or_default()).collect();
            let class =
                if even { format!("{what} in an even pair of registers") } else { format!("{what} in registers") };
            return Out::pieces(class, 16, pieces, places);
        }
        if self.gpr.left() == 1 && self.one_by_one() {
            let places = vec![self.gpr.take(T::I64).unwrap_or_default(), self.stack.slot()];
            return Out::pieces(format!("{what} split between registers and the stack"), 16, pieces, places);
        }
        if self.conv != Conv::SysV {
            self.gpr.used = self.gpr.count;
        }
        let place = self.stack.take(16, 16);
        Out::on_stack(format!("{what} on the stack, at a multiple of 16 bytes"), place, 16)
    }

    /// AArch64 Linux: a `long double` of 128 bits, or a homogeneous
    /// aggregate of `n` of them, each whole in the next vector register,
    /// named or variable; else whole on the stack at a multiple of 16
    /// bytes, and no later argument takes a vector register.
    fn quads(&mut self, n: usize, t: &Type, types: &Types) -> Out {
        if t.is_vector() {
            return self.vector16(t, types);
        }
        let scalar = types.is_quad(t);
        if self.fpr.left() >= n {
            let first = self.fpr.used;
            self.fpr.used += n;
            if scalar {
                return Out::new(format!("{BINARY128}, whole in a vector register"), vec![format!("q{first}")]);
            }
            let places = (0..n).map(|k| format!("bytes {}-{} in q{}", 16 * k, 16 * k + 15, first + k)).collect();
            let short = (0..n).map(|k| format!("q{}", first + k)).collect::<Vec<_>>().join("+");
            return Out {
                class: format!("homogeneous aggregate of {BINARY128}, each whole in a vector register"),
                places,
                short,
            };
        }
        self.fpr.used = self.fpr.count;
        let place = self.stack.take(16 * n as u64, 16);
        let what = if scalar { BINARY128.to_string() } else { format!("homogeneous aggregate of {BINARY128}") };
        Out::on_stack(
            format!("{what}, whole on the stack at a multiple of 16 bytes: too few vector registers left"),
            place,
            16 * n as u64,
        )
    }

    /// x86-64 System V and AArch64: a vector of 16 bytes, whole in the next
    /// vector register (xmm or q), else whole on the stack at a multiple of
    /// 16 bytes.
    fn vector16(&mut self, t: &Type, types: &Types) -> Out {
        let size = types.size(t);
        if let Some(reg) = self.fpr.take(T::F64) {
            let reg = if self.conv == Conv::SysV { reg } else { format!("q{}", self.fpr.used - 1) };
            return Out::new(format!("vector of {size} bytes, whole in a vector register"), vec![reg]);
        }
        let place = self.stack.take(16, 16);
        Out::on_stack(
            format!(
                "vector of {size} bytes, whole on the stack at a multiple of 16 bytes: too few vector registers left"
            ),
            place,
            16,
        )
    }

    fn aggregate(&mut self, pieces: &[(T, u32)], t: &Type, types: &Types, variable: bool) -> Out {
        let size = types.size(t);
        let floats = pieces.iter().filter(|p| in_float_register(p.0)).count();
        let ints = pieces.len() - floats;
        let what = if t.is_vector() {
            "vector"
        } else if floats == pieces.len() && matches!(self.conv, Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64) {
            homogeneous(pieces)
        } else {
            "aggregate"
        };
        if self.one_by_one() {
            let places: Vec<String> =
                pieces.iter().map(|(ir, _)| self.scalar(*ir, variable, &Type::Void, types)).collect();
            let on_stack = places.iter().filter(|p| p.starts_with("stack")).count();
            let class = match on_stack {
                0 => format!("{what} in registers"),
                n if n == places.len() => format!("{what} on the stack"),
                _ => format!("{what} split between registers and the stack"),
            };
            return Out::pieces(class, size, pieces, places);
        }
        if self.gpr.left() >= ints && self.fpr.left() >= floats {
            let places = pieces
                .iter()
                .map(|(ir, _)| {
                    if in_float_register(*ir) { self.fpr.take(*ir) } else { self.gpr.take(*ir) }.unwrap_or_default()
                })
                .collect();
            return Out::pieces(format!("{what} in registers"), size, pieces, places);
        }
        // Whole on the stack; on AArch64 no later argument takes a register
        // of the kinds it wanted.
        if self.sret_apart.is_some() {
            if ints > 0 {
                self.gpr.used = self.gpr.count;
            }
            if floats > 0 {
                self.fpr.used = self.fpr.count;
            }
        }
        // Apple gives a homogeneous aggregate on the stack its own size and
        // alignment; the others round it to 8 bytes. AArch64 Linux counts
        // the alignment its members give it alone.
        let align = if self.conv == Conv::Aapcs64 { abi::natural_align(t, types) } else { types.align(t) };
        let place = if self.conv == Conv::Apple64 && floats == pieces.len() {
            self.stack.take(size, align)
        } else {
            self.stack.take(size.next_multiple_of(8), align.max(8))
        };
        Out::on_stack(format!("{what} on the stack: too few registers left for all of it"), place, size)
    }

    /// A variable argument of Apple Silicon: every value in 8 bytes of the
    /// stack.
    fn on_the_stack_8(&mut self, c: &Class, size: u64) -> Out {
        match c {
            Class::Ignore => Out::none("nothing: an empty aggregate"),
            Class::Scalar(_) => Out::new("variable: on the stack", vec![self.stack.slot()]),
            Class::Pieces(pieces) => {
                let places = pieces.iter().map(|_| self.stack.slot()).collect();
                Out::pieces("variable aggregate: on the stack", size, pieces, places)
            }
            _ => Out::by_reference(self.stack.slot()),
        }
    }

    fn result(&mut self, ret: &Type, types: &Types) -> (Out, bool) {
        let size = types.size(ret);
        match abi::classify(ret, self.conv, types, Pass::Result).0 {
            Class::Ignore if ret.is_void() => (Out::none("nothing"), false),
            Class::Ignore => (Out::none("nothing: an empty aggregate"), false),
            Class::X87 => (x87_result(ret, types), false),
            Class::Scalar(t) => {
                let place = if t.is_float() { (self.ret_fpr)(0, t) } else { (self.ret_gpr)(0, t) };
                (Out::new(scalar_kind(ret), vec![place]), false)
            }
            Class::Pieces(_) if abi::quad_members(ret, self.conv, types) > 0 => {
                let n = abi::quad_members(ret, self.conv, types);
                let out = if ret.is_vector() {
                    let reg = if self.conv == Conv::SysV { "xmm0" } else { "q0" };
                    Out::new(format!("vector of {size} bytes, whole in a vector register"), vec![reg.into()])
                } else if types.is_quad(ret) {
                    Out::new(format!("{BINARY128}, whole in a vector register"), vec!["q0".into()])
                } else {
                    Out {
                        class: format!("homogeneous aggregate of {BINARY128}, each whole in a vector register"),
                        places: (0..n).map(|k| format!("bytes {}-{} in q{k}", 16 * k, 16 * k + 15)).collect(),
                        short: (0..n).map(|k| format!("q{k}")).collect::<Vec<_>>().join("+"),
                    }
                };
                (out, false)
            }
            Class::Pieces(pieces) => {
                let (mut i, mut f) = (0, 0);
                let places = pieces
                    .iter()
                    .map(|(t, _)| {
                        let (n, name) =
                            if in_float_register(*t) { (&mut f, self.ret_fpr) } else { (&mut i, self.ret_gpr) };
                        *n += 1;
                        name(*n - 1, *t)
                    })
                    .collect();
                let hfa = pieces.iter().all(|p| in_float_register(p.0))
                    && matches!(self.conv, Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64);
                if ret.is_vector() && pieces[0].0.is_vector() {
                    let class = format!("vector of {size} bytes, whole in a vector register");
                    return (Out::new(class, places), false);
                }
                let class = if ret.is_vector() {
                    "vector in registers".to_string()
                } else if hfa {
                    format!("{} in registers", homogeneous(&pieces))
                } else {
                    format!("{} in registers", what(ret, types))
                };
                (Out::pieces(class, size, &pieces, places), false)
            }
            Class::Narrow(_) | Class::Right(_) => {
                let class = format!("{} as an integer", aggregate(ret));
                (Out::pieces(class, size, &[(T::I64, 0)], vec![(self.ret_gpr)(0, T::I64)]), false)
            }
            Class::Indirect | Class::Stack(_) => {
                let reg = match self.sret_apart {
                    Some(r) => r.to_string(),
                    None => self.gpr.take(T::Ptr).unwrap_or_default(),
                };
                let back = if self.conv == Conv::SysV { ", returned in rax" } else { "" };
                (in_memory(&reg, back), true)
            }
        }
    }
}

/// Whether a value of the IR is in a register of floats or of vectors.
fn in_float_register(t: T) -> bool {
    t.is_float() || t.is_vector()
}

/// What AArch64 calls an aggregate whose pieces are all in such registers.
fn homogeneous(pieces: &[(T, u32)]) -> &'static str {
    if pieces.iter().all(|p| p.0.is_vector()) {
        "homogeneous aggregate of vectors"
    } else {
        "homogeneous float aggregate"
    }
}

/// A result in memory: the caller gives its address.
fn in_memory(reg: &str, back: &str) -> Out {
    Out {
        class: "in memory (sret)".into(),
        places: vec![format!("the caller passes the address of the result in {reg}{back}")],
        short: format!("mem(&{reg})"),
    }
}

/// The class of an `__int128`, which travels as the two doublewords of its
/// bytes (the high one first in big-endian).
const INT128: &str = "integer of 128 bits, as its two doublewords";
/// The class of a `_BitInt` of more than 64 bits.
const BITINT: &str = "integer of 65 to 128 bits, as its two doublewords";

/// The class of a `long double` that is the binary128 of IEEE 754, which
/// travels as the two doublewords of its bytes, as an `__int128` does (the
/// high one first in big-endian), in float registers where the target
/// passes it so.
const QUAD: &str = "long double (binary128 of IEEE 754), as its two doublewords";

/// AArch64 Linux: a `long double` of 128 bits, which travels whole in a
/// vector register.
const BINARY128: &str = "long double (binary128 of IEEE 754)";

/// The class of a `long double` of x87 (x86-64 and i686 Linux): the 80
/// bits of its value, padded to 16 bytes (12 on i686).
const X87: &str = "long double (80-bit extended of x87)";

/// A result of the class X87: in st0, an aggregate of a lone `long double`
/// as its member.
fn x87_result(ret: &Type, types: &Types) -> Out {
    let class = if types.is_x87(ret) { X87.to_string() } else { format!("aggregate of a lone {X87}, as its member") };
    Out::new(class, vec!["st0".into()])
}

/// What the pieces of a class are of: an aggregate, an `__int128`, a
/// `_BitInt` as wide, or a `long double` of 128 bits.
fn what(t: &Type, types: &Types) -> &'static str {
    if t.is_int128() {
        INT128
    } else if t.is_wide_bitint() {
        BITINT
    } else if types.is_x87(t) {
        X87
    } else if types.is_quad(t) {
        QUAD
    } else if t.is_vector() {
        "vector"
    } else {
        "aggregate"
    }
}

/// What an aggregate class carries: a vector or an aggregate.
fn aggregate(t: &Type) -> &'static str {
    if t.is_vector() { "vector" } else { "aggregate" }
}

fn scalar_kind(t: &Type) -> String {
    match t {
        Type::Half(_) | Type::Float | Type::Double(_) => "floating point".into(),
        Type::Ptr(_) => "pointer".into(),
        Type::Int(..) => "integer".into(),
        _ => "scalar".into(),
    }
}

/// The values of the IR of a class, with the offsets of the pieces of an
/// aggregate.
fn values(c: &Class) -> Vec<(T, Option<u32>)> {
    match c {
        Class::Ignore | Class::X87 => vec![],
        Class::Scalar(t) => vec![(*t, None)],
        Class::Pieces(p) => p.iter().map(|(t, o)| (*t, Some(*o))).collect(),
        Class::Narrow(_) | Class::Right(_) => vec![(T::I64, None)],
        Class::Stack(words) => (0..*words).map(|w| (T::I64, Some(8 * w))).collect(),
        Class::Indirect => vec![(T::Ptr, None)],
    }
}

/// What a class makes of an argument, its places given value by value.
fn out_of(c: &Class, t: &Type, types: &Types, places: Vec<String>, variable_ints: bool) -> Out {
    let size = types.size(t);
    match c {
        Class::Ignore => Out::none("nothing: an empty aggregate"),
        Class::X87 => x87_result(t, types),
        Class::Scalar(ir) if variable_ints && ir.is_float() => {
            Out::new(format!("{} (variable: its bits in an integer register or word)", scalar_kind(t)), places)
        }
        Class::Scalar(_) => Out::new(scalar_kind(t), places),
        Class::Pieces(p) => {
            let on_stack = places.iter().filter(|p| p.starts_with("stack")).count();
            let class = match on_stack {
                0 => "in registers",
                n if n == places.len() => "on the stack",
                _ => "split between registers and the stack",
            };
            Out::pieces(format!("{} {class}", what(t, types)), size, p, places)
        }
        Class::Narrow(_) | Class::Right(_) => {
            Out::pieces(format!("{} as the integer its bytes make", aggregate(t)), size, &[(T::I64, 0)], places)
        }
        Class::Stack(words) => {
            let words: Vec<(T, u32)> = (0..*words).map(|w| (T::I64, 8 * w)).collect();
            Out::pieces(format!("{} on the stack", aggregate(t)), size, &words, places)
        }
        Class::Indirect => Out::by_reference(places.into_iter().next().unwrap_or_default()),
    }
}

/// Explains a signature on a target. `None` when the C front-end has no
/// convention for it.
pub fn explain(target: Target, types: &Types, sig: &Signature) -> Option<Explained> {
    let conv = Conv::of(target)?;
    let (convention, stack) = convention(conv);
    let mut all = sig.params.clone();
    all.extend(sig.extra.iter().cloned());
    let named = sig.variadic.then_some(sig.params.len());
    let mapped = abi::signature(&all, &sig.ret, conv, types, named, false);
    let label = |i: usize| {
        if i < sig.params.len() { format!("p{}", i + 1) } else { format!("...{}", i + 1 - sig.params.len()) }
    };
    let mut outs: Vec<Out> = vec![];
    let result;
    match conv {
        Conv::Win64 => {
            let regs = ["rcx", "rdx", "r8", "r9"];
            let mut position = usize::from(mapped.sret);
            let place = |p: usize, float: bool| match (p < 4, float) {
                (true, true) => format!("xmm{p}"),
                (true, false) => regs[p].to_string(),
                (false, _) => format!("stack+{}", 32 + 8 * (p - 4)),
            };
            for (i, c) in mapped.params.iter().enumerate() {
                let variable = i >= sig.params.len();
                let mut places = vec![];
                if *c != Class::Ignore {
                    // A vector of a lone float is that float.
                    let float = matches!(c, Class::Scalar(t) if t.is_float())
                        || matches!(c, Class::Pieces(p) if all[i].is_vector() && p.iter().all(|x| x.0.is_float()));
                    places.push(if float && variable && position < 4 {
                        format!("{} and a copy in xmm{position}", regs[position])
                    } else {
                        place(position, float)
                    });
                    position += 1;
                }
                let out = match c {
                    Class::Pieces(p) if all[i].is_vector() => {
                        let class = if p[0].0.is_float() {
                            "vector of one element: as that floating point"
                        } else {
                            "vector of one element: as that integer"
                        };
                        Out::pieces(class, types.size(&all[i]), p, places)
                    }
                    Class::Pieces(_) => Out::pieces(
                        "aggregate of 1, 2, 4 or 8 bytes: its bytes as an integer",
                        types.size(&all[i]),
                        &[(T::I64, 0)],
                        places,
                    ),
                    c => out_of(c, &all[i], types, places, false),
                };
                outs.push(out);
            }
            result = match &mapped.ret {
                // Whole in xmm0, the low doubleword in its low half.
                Class::Pieces(_) if sig.ret.is_int128() => Out::new(INT128, vec!["xmm0".into()]),
                // A vector in xmm0, but one of a lone integer, in rax.
                Class::Pieces(p) if sig.ret.is_vector() => {
                    let (class, reg) = if p[0].0.is_float() {
                        ("vector, whole in a vector register", "xmm0")
                    } else {
                        ("vector of one element: as that integer", "rax")
                    };
                    Out::new(class, vec![reg.into()])
                }
                Class::Indirect => in_memory("rcx", ", returned in rax"),
                Class::Ignore => Out::none(if sig.ret.is_void() { "nothing" } else { "nothing: an empty aggregate" }),
                Class::Scalar(t) if t.is_float() => Out::new(scalar_kind(&sig.ret), vec!["xmm0".into()]),
                Class::Pieces(_) => Out::pieces(
                    "aggregate of 1, 2, 4 or 8 bytes: its bytes as an integer",
                    types.size(&sig.ret),
                    &[(T::I64, 0)],
                    vec!["rax".into()],
                ),
                _ => Out::new(scalar_kind(&sig.ret), vec!["rax".into()]),
            };
        }
        Conv::N64 | Conv::V9 => {
            let mut position = usize::from(mapped.sret);
            for (i, c) in mapped.params.iter().enumerate() {
                let variable = i >= sig.params.len();
                // SPARC64: an `__int128` at an even place.
                position += mapped.pads.get(i).map_or(0, Vec::len);
                let places = values(c)
                    .into_iter()
                    .map(|(t, _)| {
                        let p = position;
                        position += 1;
                        let float = t.is_float() && !variable;
                        match conv {
                            Conv::N64 if p >= 8 => format!("stack+{}", 8 * (p - 8)),
                            Conv::N64 if float => format!("$f{}", 12 + p),
                            Conv::N64 => format!("$a{p}"),
                            _ if float && p < 16 && t == T::F32 => format!("%f{}", 2 * p + 1),
                            _ if float && p < 16 => format!("%d{}", 2 * p),
                            _ if !float && p < 6 => format!("%o{p}"),
                            _ => format!("stack+{}", 128 + 8 * p),
                        }
                    })
                    .collect();
                outs.push(out_of(c, &all[i], types, places, variable));
            }
            let class = abi::classify(&sig.ret, conv, types, Pass::Result).0;
            result = match (&class, conv) {
                (Class::Indirect, Conv::N64) => in_memory("$a0", ", returned in $v0"),
                (Class::Indirect, _) => in_memory("%o0", ""),
                (Class::Ignore, _) => {
                    Out::none(if sig.ret.is_void() { "nothing" } else { "nothing: an empty aggregate" })
                }
                (Class::Scalar(t), Conv::N64) => {
                    Out::new(scalar_kind(&sig.ret), vec![if t.is_float() { "$f0" } else { "$v0" }.into()])
                }
                (Class::Scalar(t), _) => Out::new(
                    scalar_kind(&sig.ret),
                    vec![
                        match t {
                            T::F32 => "%f0",
                            T::F64 => "%d0",
                            _ => "%o0",
                        }
                        .into(),
                    ],
                ),
                (Class::Pieces(p), Conv::N64) => {
                    let all_floats = p.iter().all(|x| x.0.is_float());
                    let places = (0..p.len())
                        .map(|i| if all_floats { format!("$f{}", 2 * i) } else { format!("$v{i}") })
                        .collect();
                    Out::pieces(format!("{} in registers", what(&sig.ret, types)), types.size(&sig.ret), p, places)
                }
                (Class::Pieces(p), _) => {
                    let places = p
                        .iter()
                        .map(|(t, off)| {
                            let d = (off / 8) as usize;
                            if t.is_float() { format!("%d{}", 2 * d) } else { format!("%o{d}") }
                        })
                        .collect();
                    Out::pieces(format!("{} in registers", what(&sig.ret, types)), types.size(&sig.ret), p, places)
                }
                (c, _) => out_of(c, &sig.ret, types, vec!["%o0".into()], false),
            };
        }
        Conv::I386 | Conv::Ilp32d => {
            // The words of the argument area each value is in, as the
            // backends place them: a0 to a7 then the stack on RISC-V 32, the
            // stack alone on i686; none for a float register.
            let words = abi::area_words(conv, &mapped.ir_params);
            let rv = conv == Conv::Ilp32d;
            let word = |w: &u32| match (rv, *w) {
                (true, w) if w < 32 => format!("a{}", w / 4),
                (true, w) => format!("stack+{}", w - 32),
                (false, w) => format!("stack+{w}"),
            };
            let mut float = 0;
            let mut k = usize::from(mapped.sret);
            for (i, c) in mapped.params.iter().enumerate() {
                let variable = i >= sig.params.len();
                k += mapped.pads.get(i).map_or(0, Vec::len);
                let places = values(c)
                    .into_iter()
                    .map(|_| {
                        let w = &words[k];
                        k += 1;
                        if w.is_empty() {
                            float += 1;
                            format!("fa{}", float - 1)
                        } else {
                            w.iter().map(word).collect::<Vec<_>>().join(":")
                        }
                    })
                    .collect::<Vec<String>>();
                outs.push(match c {
                    Class::Pieces(_) if types.is_x87(&all[i]) => {
                        let first = places[0].split(':').next().unwrap_or_default().to_string();
                        Out::on_stack(format!("{X87}: its 12 bytes on the stack"), first, 12)
                    }
                    Class::Pieces(_) if !rv => Out::on_stack(
                        "aggregate: its bytes copied to the stack",
                        places[0].clone(),
                        types.size(&all[i]),
                    ),
                    c => out_of(c, &all[i], types, places, rv && variable),
                });
            }
            let (int, wide, fp) = if rv { ("a0", "a0:a1", "fa0") } else { ("eax", "eax:edx", "st0") };
            result = match &mapped.ret {
                Class::Indirect if rv => in_memory("a0", ""),
                Class::Indirect => in_memory(
                    "stack+0",
                    ", returned in eax; the function takes the address off the stack itself (ret 4)",
                ),
                Class::Ignore => Out::none(if sig.ret.is_void() { "nothing" } else { "nothing: an empty aggregate" }),
                Class::X87 => x87_result(&sig.ret, types),
                Class::Scalar(t) if t.is_float() => Out::new(scalar_kind(&sig.ret), vec![fp.into()]),
                Class::Scalar(T::I64) => Out::new(scalar_kind(&sig.ret), vec![wide.into()]),
                // i686: the only float in a register of SSE.
                Class::Pieces(_) if sig.ret.is_half() => Out::new(scalar_kind(&sig.ret), vec!["xmm0".into()]),
                Class::Pieces(p) => {
                    let (mut f, mut r) = (0, 0);
                    let places = p
                        .iter()
                        .map(|(t, _)| {
                            if t.is_float() {
                                f += 1;
                                format!("fa{}", f - 1)
                            } else if *t == T::I64 {
                                r += 2;
                                format!("a{}:a{}", r - 2, r - 1)
                            } else {
                                r += 1;
                                format!("a{}", r - 1)
                            }
                        })
                        .collect();
                    Out::pieces(format!("{} in registers", what(&sig.ret, types)), types.size(&sig.ret), p, places)
                }
                c => out_of(c, &sig.ret, types, vec![int.into()], false),
            };
        }
        Conv::AapcsVfp => {
            // Each value where the backend puts the list of the IR, which
            // is where the AAPCS has it.
            let places = abi::arm_places(&mapped);
            let base = sig.variadic;
            let mut k = usize::from(mapped.sret);
            for (i, c) in mapped.params.iter().enumerate() {
                k += mapped.pads.get(i).map_or(0, Vec::len);
                let names: Vec<String> = values(c)
                    .into_iter()
                    .map(|_| {
                        let (t, at) = places[k];
                        k += 1;
                        at.name(t)
                    })
                    .collect();
                let t = &all[i];
                let hfa = !base && t.is_record() && abi::arm_hfa(t, types).is_some();
                outs.push(match c {
                    Class::Scalar(ir) if t.is_float() && !ir.is_float() => {
                        let why = if base {
                            "a function with variable arguments: its bits in core registers or words"
                        } else {
                            "no float register left: its bits on the stack"
                        };
                        Out::new(format!("floating point ({why})"), names)
                    }
                    Class::Pieces(p) if hfa => {
                        let class = if names[0].starts_with("stack") {
                            "homogeneous float aggregate on the stack: too few float registers left"
                        } else {
                            "homogeneous float aggregate in registers"
                        };
                        Out::pieces(class, types.size(t), p, names)
                    }
                    c => out_of(c, t, types, names, false),
                });
            }
            let size = types.size(&sig.ret);
            result = match &mapped.ret {
                Class::Indirect => in_memory("r0", ""),
                Class::Ignore => Out::none(if sig.ret.is_void() { "nothing" } else { "nothing: an empty aggregate" }),
                Class::Scalar(t) if sig.ret.is_float() && !t.is_float() => Out::new(
                    "floating point (a function with variable arguments: its bits in core registers)",
                    vec![if *t == T::I64 { "r0:r1" } else { "r0" }.into()],
                ),
                Class::Scalar(T::F32) => Out::new(scalar_kind(&sig.ret), vec!["s0".into()]),
                Class::Scalar(T::F64) => Out::new(scalar_kind(&sig.ret), vec!["d0".into()]),
                Class::Scalar(T::I64) => Out::new(scalar_kind(&sig.ret), vec!["r0:r1".into()]),
                Class::Pieces(p) if p[0].0.is_float() => {
                    // Member by member, as the convention names them.
                    let (ft, n) = abi::arm_hfa(&sig.ret, types).unwrap_or((p[0].0, p.len() as u32));
                    let members: Vec<(T, u32)> = (0..n).map(|i| (ft, i * ft.bytes())).collect();
                    let names = (0..n).map(|i| if ft == T::F32 { format!("s{i}") } else { format!("d{i}") }).collect();
                    Out::pieces("homogeneous float aggregate in registers", size, &members, names)
                }
                Class::Pieces(p) => Out::pieces("aggregate of at most 4 bytes in r0", size, p, vec!["r0".into()]),
                c => out_of(c, &sig.ret, types, vec!["r0".into()], false),
            };
        }
        Conv::Elfv2 | Conv::Elfv1 => {
            // Each value has its doubleword, or the next float register.
            let header = if conv == Conv::Elfv1 { 48 } else { 32 };
            let mut k = usize::from(mapped.sret);
            let mut float = 0;
            for (i, c) in mapped.params.iter().enumerate() {
                let places = values(c)
                    .into_iter()
                    .map(|_| {
                        let d = mapped.doublewords.get(k).copied().flatten();
                        k += 1;
                        match d {
                            Some(d) if d < 8 => format!("r{}", 3 + d),
                            Some(d) => format!("stack+{}", header + 8 * d),
                            None => {
                                float += 1;
                                format!("f{float}")
                            }
                        }
                    })
                    .collect();
                outs.push(elfv2_out(c, &all[i], types, places, i >= sig.params.len()));
            }
            result = match &mapped.ret {
                Class::Indirect => in_memory("r3", ""),
                Class::Ignore => Out::none(if sig.ret.is_void() { "nothing" } else { "nothing: an empty aggregate" }),
                Class::Scalar(t) => {
                    Out::new(scalar_kind(&sig.ret), vec![if t.is_float() { "f1" } else { "r3" }.into()])
                }
                Class::Pieces(p) => {
                    let (mut f, mut r) = (0, 0);
                    let places = p
                        .iter()
                        .map(|(t, _)| {
                            if t.is_float() {
                                f += 1;
                                format!("f{f}")
                            } else {
                                r += 1;
                                format!("r{}", 2 + r)
                            }
                        })
                        .collect();
                    Out::pieces(format!("{} in registers", what(&sig.ret, types)), types.size(&sig.ret), p, places)
                }
                c => out_of(c, &sig.ret, types, vec!["r3".into()], false),
            };
        }
        _ => {
            let all_integers = conv == Conv::WinArm64 && sig.variadic;
            let mut banks = Banks::new(conv, all_integers);
            // The address of a result in memory comes first.
            let (out, _) = banks.result(&sig.ret, types);
            result = out;
            for (i, c) in mapped.params.iter().enumerate() {
                // AAPCS64 has the class of the argument itself: the mapping
                // gives the floats of a homogeneous aggregate that goes to
                // the stack as the doublewords of its bytes.
                let own;
                let c = if matches!(conv, Conv::Aapcs64 | Conv::WinArm64) && !all_integers {
                    own = abi::classify(&all[i], conv, types, Pass::Named).0;
                    &own
                } else {
                    c
                };
                outs.push(banks.param(c, &all[i], types, i >= sig.params.len()));
            }
        }
    }
    let item = |label: String, t: &Type, out: Out| Item {
        label,
        ctype: types.name(t),
        size: types.size(t),
        align: types.align(t),
        class: out.class,
        places: out.places,
        short: out.short,
    };
    let mut items: Vec<Item> = outs.into_iter().enumerate().map(|(i, out)| item(label(i), &all[i], out)).collect();
    items.push(item("result".into(), &sig.ret, result));
    let mut notes = vec![];
    if let Some(why) = &mapped.c_abi {
        notes.push(format!(
            "RYVEX does not pass this signature as the C convention does ({why}): ryvex-c refuses to call a \
             function of another module with it, and code of other compilers cannot call a definition of it"
        ));
    }
    for t in &sig.extra {
        if let Some(why) = abi::va_arg_refused(t, conv, types) {
            notes.push(format!("RYVEX: va_arg does not read {} ({why})", types.name(t)));
        }
    }
    if all.iter().chain([&sig.ret]).any(|t| abi::has_long_double(t, types))
        && let Some(note) = long_double_note(target, types)
    {
        notes.push(note.into());
    }
    let variadic = (sig.variadic && sig.extra.is_empty()).then(|| variadic_rule(conv));
    if sig.variadic && !sig.extra.is_empty() {
        notes.push(format!("variable arguments: {}", variadic_rule(conv)));
    }
    Some(Explained { target, convention, stack, items, variadic, notes })
}

/// ELFv2: a variable float travels both in its doubleword and in a float
/// register; the members of a homogeneous aggregate that find no float
/// register are in its doublewords.
fn elfv2_out(c: &Class, t: &Type, types: &Types, places: Vec<String>, variable: bool) -> Out {
    match c {
        Class::Pieces(p) if !t.is_record() && !t.is_wide_int() => {
            let class = if variable {
                "floating point (variable: in its doubleword and in a float register)"
            } else {
                "floating point (no float register left: in its doubleword)"
            };
            Out {
                class: class.into(),
                short: places.join("+"),
                places: p.iter().zip(&places).map(|(_, pl)| pl.clone()).collect(),
            }
        }
        c => out_of(c, t, types, places, false),
    }
}

/// What a signature with a `long double` has to know of it on a target.
fn long_double_note(target: Target, types: &Types) -> Option<&'static str> {
    if types.x87 {
        return Some(
            "long double: the 80-bit extended type of x87, as the C compilers of this system have it; ryvex-c \
             computes with the instructions of x87 and converts to and from __int128 with the functions of \
             libgcc, as clang does",
        );
    }
    if types.quad {
        return Some(if target.arch == Arch::Sparc64 {
            "long double: the binary128 of IEEE 754, as the C compilers of this system have it; ryvex-c calls \
             the _Qp_ functions of the C library for its arithmetic, as clang does"
        } else if target.arch == Arch::S390x {
            "long double: the binary128 of IEEE 754, as the C compilers of this system have it; ryvex-c \
             computes with the instructions of the processor for it and converts to and from __int128 with \
             the functions of libgcc, as clang does"
        } else {
            "long double: the binary128 of IEEE 754, as the C compilers of this system have it; ryvex-c calls \
             the functions of libgcc (__addtf3 and the others) for its arithmetic, as clang does"
        });
    }
    if types.long_double_refused.is_some() {
        return Some(
            "long double: RYVEX has the double of the machine (64 bits) where the C compilers of this system \
             have a wider type: this explanation is that of a double",
        );
    }
    match (target.arch, target.os) {
        (Arch::Ppc64le, Os::Linux) => Some(
            "long double: RYVEX has the double of the machine (64 bits), as the C compilers of this system \
             with -mlong-double-64, whose C library then gives the functions of double for those of long \
             double; code compiled with the type of 128 bits does not agree with it",
        ),
        (Arch::X86_64, Os::Macos) => Some(
            "long double: RYVEX has the double of the machine (64 bits) where the C compilers of this system \
             have the 80 bits of x87: this explanation is that of a double, and the headers of RYVEX give the \
             functions of double for those of long double",
        ),
        _ => None,
    }
}

/// "16 bytes, align 8"; nothing for `void`.
fn size_text(item: &Item) -> String {
    if item.ctype == "void" {
        return String::new();
    }
    format!("{} byte{}, align {}", item.size, if item.size == 1 { "" } else { "s" }, item.align)
}

/// The explanation as text, for one target.
pub fn render(e: &Explained, text: &str) -> String {
    let mut out = format!("{} ({})\n  {text}\n", e.target.name(), e.convention);
    let width = |f: fn(&Item) -> String| e.items.iter().map(|i| f(i).len()).max().unwrap_or(0);
    let (lw, tw) = (width(|i| i.label.clone()), width(|i| i.ctype.clone()));
    let sw = width(size_text);
    for (n, item) in e.items.iter().enumerate() {
        if n + 1 == e.items.len()
            && let Some(rule) = e.variadic
        {
            out += &format!("  {:<lw$}  {rule}\n", "...");
        }
        let size = size_text(item);
        let places = if item.places.is_empty() { String::new() } else { format!(": {}", item.places.join(", ")) };
        out += &format!("  {:<lw$}  {:<tw$}  {:<sw$}  {}{places}\n", item.label, item.ctype, size, item.class);
    }
    if e.items.iter().any(|i| i.places.iter().any(|p| p.contains("stack+"))) {
        out += &format!("  ({})\n", e.stack);
    }
    for note in &e.notes {
        out += &format!("  note: {note}\n");
    }
    out
}

/// A table of the targets, one row each: the places of each argument and
/// of the result.
pub fn table(rows: &[Explained]) -> String {
    let Some(first) = rows.first() else { return String::new() };
    let mut header = vec!["target".to_string()];
    header.extend(first.items.iter().map(|i| i.label.clone()));
    let mut lines = vec![header];
    for e in rows {
        let mut line = vec![e.target.name()];
        line.extend(e.items.iter().map(|i| i.short.clone()));
        lines.push(line);
    }
    let columns = lines.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> =
        (0..columns).map(|c| lines.iter().filter_map(|l| l.get(c)).map(String::len).max().unwrap_or(0)).collect();
    let mut out = String::new();
    for l in lines {
        let cells: Vec<String> = l.iter().enumerate().map(|(c, s)| format!("{s:<w$}", w = widths[c])).collect();
        out += cells.join("  ").trim_end();
        out.push('\n');
    }
    out
}
