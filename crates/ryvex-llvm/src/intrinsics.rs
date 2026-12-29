//! The intrinsics of LLVM (`llvm.memcpy`, `llvm.smax`, `llvm.ctpop`...), and
//! the operations on `i128`, kept as two `i64` (low, high).
//!
//! RYVEX's IR has no instruction for bit counts, byte swaps or rotations:
//! they are expanded into shifts, masks and selects. `llvm.sqrt` is the
//! `fsqrt` of the IR, and the roundings to an integral value (`llvm.floor`,
//! `llvm.ceil`, `llvm.trunc`, `llvm.round`, `llvm.roundeven`, and
//! `llvm.rint` and `llvm.nearbyint` in the rounding mode of the processor)
//! its `ffloor`, `fceil`, `ftrunc`, `fround`, `fnearest` and `frint`, of
//! whole vectors where they are vectors of the IR; `llvm.modf`, `llvm.minimum` and
//! `llvm.maximum` (a NaN given back, -0 below +0) are expanded from them
//! and from comparisons. `llvm.fma` is the `fma` of the IR, rounded once,
//! which a target without the instruction computes by a call to `fma`;
//! `llvm.fmuladd` its `fmuladd`, fused where the target has the
//! instruction, a multiplication then an addition elsewhere (on vectors of
//! the IR, always: their lanes are not fused). The other mathematical
//! functions (`llvm.pow`, `llvm.exp`...) become calls to the C math
//! library, which the system linker adds (`-lm`).

use crate::Error;
use crate::abi::{self, Abi};
use crate::layout::{container, show};
use crate::llvm::{Arg, Const, Operand, Ty};
use crate::translate::{Fx, Late, Sc, native};
use ryvex_codegen::Arch;
use ryvex_codegen::int128::{self, Helper, Pair};
use ryvex_ir::{BinOp, ByteOrder, CastOp, FCond, FmaOp, ICond, Inst, Type, UnOp, Value};

/// The name of a function on `i128` the module adds, local to it.
pub(crate) fn helper_name(helper: Helper) -> String {
    format!(
        "__ryvex_i128_{}",
        match helper {
            Helper::UDivMod => "udivmod",
            Helper::SDivMod => "sdivmod",
            Helper::ToF64 => "to_f64",
            Helper::ToF32 => "to_f32",
            Helper::FromF64 => "from_f64",
        }
    )
}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// Copies and fills of at most this many bytes, of a constant size, are
/// expanded into loads and stores.
const INLINE_MEM: u64 = 128;

/// The C function of a mathematical intrinsic, for `double`; `f` is appended
/// for `float`.
fn libm(base: &str) -> Option<&'static str> {
    Some(match base {
        "sin" => "sin",
        "cos" => "cos",
        "tan" => "tan",
        "exp" => "exp",
        "exp2" => "exp2",
        "exp10" => "exp10",
        "log" => "log",
        "log2" => "log2",
        "log10" => "log10",
        "pow" => "pow",
        "ldexp" => "ldexp",
        "asin" => "asin",
        "acos" => "acos",
        "atan" => "atan",
        "atan2" => "atan2",
        "sinh" => "sinh",
        "cosh" => "cosh",
        "tanh" => "tanh",
        _ => return None,
    })
}

impl Fx<'_, '_> {
    fn arg(&mut self, a: &Arg) -> Result<Vec<Value>, Error> {
        self.operand(&a.ty, &a.value)
    }

    pub(crate) fn arg1(&mut self, a: &Arg) -> Result<Value, Error> {
        let v = self.arg(a)?;
        match v.as_slice() {
            [x] => Ok(*x),
            _ => err(format!("{} where a scalar is expected", show(&a.ty))),
        }
    }

    pub(crate) fn const_arg(&self, a: &Arg) -> Option<i128> {
        self.const_int(&crate::llvm::Typed { ty: a.ty.clone(), value: a.value.clone() })
    }

    /// The address the function returns to, that of its place in memory, or
    /// that of the frame. Every backend saves the return address at a place
    /// it keeps from the arguments on the stack ([`Inst::StackArgs`]), but
    /// that of SPARC64, where it stays in a register window, and that of
    /// Windows on ARM64. The frame is what clang gives where a chain of
    /// frames starts there (the place of the saved frame pointer on x86,
    /// AArch64 and ARMv7, the top of the frame on RISC-V and LoongArch64),
    /// else its top. With a `level`, those of a caller, through the chain of
    /// the frames.
    fn frame(&mut self, name: &str, base: &str, level: u64) -> Result<Vec<Value>, Error> {
        // On RISC-V, LoongArch64, MIPS64 and ARMv7, the words of the
        // registers of a function with variable arguments are above.
        let home16 = -i64::from(self.below.next_multiple_of(16));
        let home8 = -i64::from(self.below.next_multiple_of(8));
        let (ret, frame) = match self.cx.abi {
            Abi::SysV | Abi::Aapcs64 | Abi::Apple64 => (-8, -16),
            Abi::Win64 => (-40, -48),
            Abi::I386 => (-4, -8),
            Abi::Ilp32d => (home16 - 4, home16),
            Abi::Lp64d | Abi::La64 | Abi::N64 => (home16 - 8, home16),
            Abi::AapcsVfp | Abi::AapcsSoftfp => (home8 - 4, home8 - 8),
            // At 16 bytes of the frame of the caller, whose area of
            // parameters starts at 32, or 48 in ELFv1.
            Abi::Elfv2 if self.cx.target.abi == ryvex_codegen::Abi::Elfv1 => (-96, -112),
            Abi::Elfv2 => (-80, -96),
            // `%r14` in the save area the caller gives.
            Abi::S390x => (-48, -160),
            Abi::V9 | Abi::WinA64 | Abi::Wasm => {
                return err(format!("the intrinsic @{name} is not supported on this target"));
            }
        };
        if level > 0 && !matches!(self.cx.abi, Abi::SysV | Abi::Aapcs64 | Abi::Apple64 | Abi::I386) {
            return err(format!("@{name} of a caller (a level above 0) is not supported on this target"));
        }
        let args = self.push(Inst::StackArgs(0), Some(Type::Ptr));
        // Each frame starts with the address of that of its caller, and the
        // return address after it.
        let mut at = args;
        for n in 0..level {
            at = self.load(Type::Ptr, at, if n == 0 { frame } else { 0 });
        }
        let ret = if level > 0 { ret - frame } else { ret };
        Ok(vec![match base {
            "returnaddress" if self.cx.abi == Abi::Aapcs64 => {
                let address = self.load(Type::Ptr, at, ret);
                let plain = ryvex_codegen::asm::return_address(address);
                self.push(Inst::Asm(Box::new(plain)), Some(Type::Ptr))
            }
            "returnaddress" => self.load(Type::Ptr, at, ret),
            "frameaddress" if level > 0 => at,
            "frameaddress" => self.ptr_add_k(args, frame),
            _ if matches!(self.cx.abi, Abi::SysV | Abi::Win64 | Abi::I386 | Abi::Aapcs64 | Abi::Apple64) => {
                self.ptr_add_k(args, ret)
            }
            _ => return err(format!("the intrinsic @{name} is not supported on this target")),
        }])
    }

    /// A bit for each element of the vector `arg`, set where the element, as
    /// an integer, compares so with 0, the first in the lowest bit of `ret`.
    fn signs(&mut self, name: &str, arg: &Arg, cond: &str, ret: &Ty) -> Result<Vec<Value>, Error> {
        let v = self.arg(arg)?;
        let Ty::Vector(n, of) = self.lay().resolve(&arg.ty)?.clone() else {
            return err(format!("@{name} of what is not a vector"));
        };
        let bits = match self.lay().resolve(&of)? {
            Ty::Double => 64,
            Ty::Float => 32,
            Ty::Int(bits) => *bits,
            _ => return err(format!("@{name} of {}", show(&arg.ty))),
        };
        let ints = Ty::Vector(n, Box::new(Ty::Int(bits)));
        let v = match self.vector_convert("bitcast", &arg.ty, &v, &ints) {
            Some(v) => v,
            None => self.convert("bitcast", &arg.ty, v, &ints)?,
        };
        let zeros = self.operand(&ints, &Operand::Const(Const::Zero))?;
        let signs = self.icmp_op(cond, &ints, v, zeros)?;
        let all = Ty::Int(n as u32);
        let flags = Ty::Vector(n, Box::new(Ty::Int(1)));
        let mask = match self.mask_convert("bitcast", &flags, &signs, &all) {
            Some(mask) => mask,
            None => self.convert("bitcast", &flags, signs, &all)?,
        };
        self.convert("zext", &all, mask, ret)
    }

    /// The intrinsics of LoongArch64 that the standard library of Rust uses:
    /// the barriers (`ibar`, the hint of a loop that waits), and what its hash
    /// tables ask of the vectors of LSX (`vmskltz`, `vmskgez` and `vmsknz`, a
    /// bit for each element in a vector of zeros; `vori`, `vandi` and `vxori`
    /// with a constant byte).
    fn loongarch(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let unknown = || err(format!("the intrinsic @{name} is not supported"));
        if self.cx.target.arch != Arch::Loongarch64 {
            return unknown();
        }
        let whole = Ty::Int(128);
        let op = name.strip_prefix("llvm.loongarch.").unwrap_or(name);
        match (op, args) {
            ("ibar" | "dbar", [hint]) => self.barrier(name, op, hint, 1 << 15),
            (
                "lsx.vmskltz.b" | "lsx.vmskltz.h" | "lsx.vmskltz.w" | "lsx.vmskltz.d" | "lsx.vmskgez.b"
                | "lsx.vmsknz.b",
                [v],
            ) => {
                let cond = match op {
                    "lsx.vmskgez.b" => "sge",
                    "lsx.vmsknz.b" => "ne",
                    _ => "slt",
                };
                let bits = self.signs(name, v, cond, &whole)?;
                self.convert("bitcast", &whole, bits, ret)
            }
            ("lsx.vori.b" | "lsx.vandi.b" | "lsx.vxori.b", [v, byte]) => {
                let Some(byte) = self.const_arg(byte) else {
                    return err(format!("@{name} with a number that is not a constant"));
                };
                let op = op.trim_start_matches("lsx.v").trim_end_matches("i.b");
                let x = self.arg(v)?;
                let byte = Const::Splat(Box::new((Ty::Int(8), Const::Int(byte & 255))));
                let y = self.operand(&v.ty, &Operand::Const(byte))?;
                match self.vector_bin(op, &v.ty, &x, &y) {
                    Some(r) => Ok(r),
                    None => self.binop(op, &v.ty, x, y),
                }
            }
            _ => unknown(),
        }
    }

    /// One barrier instruction of the processor, with its number, below `end`
    /// ([`ryvex_codegen::threads::barrier_of_name`]).
    fn barrier(&mut self, name: &str, op: &str, number: &Arg, end: i128) -> Result<Vec<Value>, Error> {
        match self.const_arg(number) {
            Some(n) if (0..end).contains(&n) => {
                self.push(Inst::Call(format!("__ryvex_barrier_{op}_{n}"), vec![], false), None);
                Ok(vec![])
            }
            _ => err(format!("@{name} with a number that is not a constant below {end}")),
        }
    }

    /// A call to an intrinsic: `name` is the whole name, `llvm.` included.
    pub fn intrinsic(&mut self, name: &str, ret: &Ty, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let parts: Vec<&str> = name.split('.').skip(1).collect();
        let base = parts.first().copied().unwrap_or("");
        let two = parts.get(..2).map(|p| p.join(".")).unwrap_or_default();
        let a = |i: usize| -> Result<&Arg, Error> {
            args.get(i).ok_or_else(|| Error::new(0, format!("@{name}: missing argument {i}")))
        };
        match base {
            // Hints, debug information, lifetimes: nothing to do.
            "dbg" | "lifetime" | "invariant" | "assume" | "sideeffect" | "donothing" | "pseudoprobe" | "var"
            | "codeview" | "experimental"
                if base != "experimental" || two == "experimental.noalias" =>
            {
                return Ok(vec![]);
            }
            "expect" | "annotation" | "ptr" | "launder" | "strip" | "canonicalize" | "arithmetic" => {
                if base == "ptr" && two != "ptr.annotation" {
                    let hint = if name.starts_with("llvm.experimental.vp.") || name.starts_with("llvm.vp.") {
                        ": compile for the base ISA (-march=rv64gc, -march=armv8-a)"
                    } else {
                        ""
                    };
                    return err(format!("the intrinsic @{name} is not supported{hint}"));
                }
                return self.arg(a(0)?);
            }
            // Memory wanted soon: the address, whether to write it, how close
            // to keep it, and whether it is data. The same instruction as
            // `ryvex cc` asks for, on the processors it does.
            "prefetch" => {
                let level = |i: usize| Ok::<_, Error>(self.const_arg(a(i)?).unwrap_or(0));
                let (write, near, data) = (level(1)? == 1, level(2)?, level(3)? == 1);
                let arm = self.cx.arch == Arch::Aarch64;
                if data && (arm || matches!(self.cx.arch, Arch::X86_64 | Arch::I686)) {
                    let addr = self.arg(a(0)?)?[0];
                    let hint = ryvex_codegen::asm::prefetch(arm, addr, write, near.clamp(0, 3) as u8);
                    self.push(Inst::Asm(Box::new(hint)), None);
                }
                return Ok(vec![]);
            }
            // The hint of a loop that waits (`std::hint::spin_loop` of Rust):
            // nothing to do, as for the one of inline assembly.
            "x86" if name == "llvm.x86.sse2.pause" => return Ok(vec![]),
            // That of ARM is `yield` (1), and `nop` is 0. The others wait for
            // an event or send one, which is something to do.
            "arm" | "aarch64" if parts[1..] == ["hint"] && matches!(self.const_arg(a(0)?), Some(0 | 1)) => {
                return Ok(vec![]);
            }
            // The signs of the elements of a vector, as bits: what the hash
            // tables of C++ and Rust look at (`_mm_movemask_epi8`). clang
            // writes them so when it does not optimize, and as a comparison
            // when it does.
            "x86"
                if matches!(
                    &parts[1..],
                    ["sse2" | "avx2", "pmovmskb", ..] | ["sse" | "sse2" | "avx", "movmsk", ..]
                ) =>
            {
                return self.signs(name, a(0)?, "slt", ret);
            }
            "x86" => return self.x86_intrinsic(name, ret, args),
            "loongarch" => return self.loongarch(name, ret, args),
            "wasm" if self.cx.arch == Arch::Wasm32 => return self.wasm_intrinsic(name, args),
            // The barriers of `<arm_acle.h>`, by the instruction itself.
            "aarch64" if self.cx.target.arch == Arch::Aarch64 && matches!(parts[1..], ["isb" | "dmb" | "dsb"]) => {
                return self.barrier(name, parts[1], a(0)?, 16);
            }
            "aarch64" if self.cx.target.arch == Arch::Aarch64 => return self.arm_intrinsic(name, ret, args),
            "returnaddress" | "frameaddress" | "addressofreturnaddress" => {
                let level = match args.first() {
                    Some(a) => self.const_arg(a).filter(|n| *n <= 0xffff),
                    None => Some(0),
                };
                let Some(level) = level else {
                    return err(format!("the level of @{name} is a constant, 65535 at most"));
                };
                return self.frame(name, base, level as u64);
            }
            // The number a `landingpad` gives for a type it catches.
            "eh" if two == "eh.typeid" => {
                let Operand::Const(Const::Global(n)) = &a(0)?.value else {
                    return err(format!("@{name} of a type that is not a global"));
                };
                return Ok(vec![self.push(Inst::TypeId(crate::consts::symbol(n)), Some(Type::I32))]);
            }
            // An address with some of its bits cleared, to align it.
            "ptrmask" => {
                let (p, mask) = (self.arg1(a(0)?)?, self.arg1(a(1)?)?);
                let mask = self.resize(mask, Type::Ptr);
                return Ok(vec![self.bin(BinOp::And, p, mask)]);
            }
            "allow" => return Ok(vec![self.iconst(Type::I8, 1)]),
            "is" if two == "is.constant" => return Ok(vec![self.iconst(Type::I8, 0)]),
            "objectsize" => {
                let min = self.const_arg(a(1)?).unwrap_or(0) != 0;
                let t = self.scalar(ret)?.ty();
                return Ok(vec![self.iconst(t, if min { 0 } else { u64::MAX })]);
            }
            // Copied by elements that no thread sees half written.
            "memcpy" | "memmove" | "memset" if parts.get(1) == Some(&"element") => {
                return err(format!("the intrinsic @{name} is not supported"));
            }
            "memcpy" | "memmove" | "memset" => return self.mem(base, args).map(|_| vec![]),
            "debugtrap" if self.cx.x86_insts => {
                self.breakpoint();
                return Ok(vec![]);
            }
            // `llvm.fake.use`: a value that a debugger may look at.
            "fake" => return Ok(vec![]),
            "trap" | "debugtrap" | "ubsantrap" | "looptrap" => {
                self.trap();
                return Ok(vec![]);
            }
            // The stack of a function is the list of its blocks of a size
            // known only when the program runs, when it has some, or the
            // stack itself on Windows.
            "stacksave" => {
                return Ok(vec![match self.dynamic {
                    Some(Late::List(list)) => self.load(Type::Ptr, list, 0),
                    Some(Late::Stack) => self.push(Inst::StackSave, Some(Type::Ptr)),
                    None => self.iconst(Type::Ptr, 0),
                }]);
            }
            "stackrestore" => {
                if let Some(late) = self.dynamic {
                    let to = self.arg1(a(0)?)?;
                    let give_back = match late {
                        Late::List(list) => Inst::Call(crate::translate::DYNAMIC_RELEASE.into(), vec![list, to], false),
                        Late::Stack => Inst::StackRestore(to),
                    };
                    self.push(give_back, None);
                }
                return Ok(vec![]);
            }
            "va_start" => {
                let ap = self.arg1(a(0)?)?;
                self.va_start(ap)?;
                return Ok(vec![]);
            }
            "va_end" => return Ok(vec![]),
            "masked" if matches!(parts.get(1), Some(&("udiv" | "sdiv" | "urem" | "srem"))) => {
                return self.masked_division(name, parts[1], ret, args);
            }
            "get" if name.starts_with("llvm.get.active.lane.mask.") => return self.active_lanes(ret, args),
            "pext" | "pdep" => return self.bits_of_mask(name, base, ret, args),
            "masked" => return self.masked(name, parts.get(1).copied().unwrap_or(""), ret, args),
            "va_copy" => {
                let (d, s) = (self.arg1(a(0)?)?, self.arg1(a(1)?)?);
                let n = self.va_list_size();
                self.copy_inline(d, s, n, false, [0, 0]);
                return Ok(vec![]);
            }
            _ => {}
        }
        // Those above are all that have no argument.
        let Some(ty) = args.first().map(|a| &a.ty) else {
            return err(format!("the intrinsic @{name} is not supported"));
        };
        if self.is_fp80(ty) || self.is_fp80(ret) {
            return self.x87_intrinsic(name, ret, args);
        }
        if let Some(r) = self.half_intrinsic(name, ret, args)? {
            return Ok(r);
        }
        const ON_I128: [&str; 20] = [
            "abs",
            "fshl",
            "fshr",
            "sadd",
            "uadd",
            "ssub",
            "usub",
            "smul",
            "umul",
            "ctpop",
            "ctlz",
            "cttz",
            "bswap",
            "bitreverse",
            "smax",
            "smin",
            "umax",
            "umin",
            "scmp",
            "ucmp",
        ];
        if self.is_i128(ty) && !ON_I128.contains(&base) {
            return err(format!("the intrinsic @{name} on i128 is not supported"));
        }
        match base {
            "abs" if self.is_i128(ty) => {
                // With s the sign in every bit: (x ^ s) - s.
                let x = self.arg(a(0)?)?;
                let (lo, hi) = Self::pair(&x)?;
                let s = self.bin_k(BinOp::AShr, hi, 63);
                let flipped = [self.bin(BinOp::Xor, lo, s), self.bin(BinOp::Xor, hi, s)];
                self.i128_bin("sub", &flipped, &[s, s])
            }
            "abs" => {
                let x = self.arg(a(0)?)?;
                if let Some(r) = self.vector_abs(ty, &x) {
                    return Ok(r);
                }
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    let z = self.zero(t);
                    let n = self.bin(BinOp::Sub, z, v);
                    let bits = self.int_bits(ty)?;
                    let sv = self.sext_in(v, bits);
                    let sz = self.zero(t);
                    let neg = self.icmp(ICond::Slt, sv, sz);
                    let n = self.canon(n, bits);
                    out.push(self.select(neg, n, v));
                }
                Ok(out)
            }
            "smax" | "smin" | "umax" | "umin" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                if let Some(r) = self.vector_compared(base, ty, &x, &y) {
                    return Ok(r);
                }
                let cond = match base {
                    "smax" => "sgt",
                    "smin" => "slt",
                    "umax" => "ugt",
                    _ => "ult",
                };
                let c = self.icmp_op(cond, ty, x.clone(), y.clone())?;
                // One comparison for the words of an integer wider than 64
                // bits, which each element of a vector may be.
                let words = x.len() / c.len();
                Ok((0..x.len()).map(|i| self.select(c[i / words], x[i], y[i])).collect())
            }
            "scmp" | "ucmp" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let (lt, gt) = if base == "scmp" { ("slt", "sgt") } else { ("ult", "ugt") };
                let l = self.icmp_op(lt, ty, x.clone(), y.clone())?;
                let g = self.icmp_op(gt, ty, x, y)?;
                if self.is_i128(ret) {
                    // -1, 0 or 1 in the low word, and its sign in the other.
                    let (minus, zero) = (self.iconst(Type::I64, u64::MAX), self.iconst(Type::I64, 0));
                    let one = self.iconst(Type::I64, 1);
                    let lo = self.select(g[0], one, zero);
                    return Ok(vec![self.select(l[0], minus, lo), self.select(l[0], minus, zero)]);
                }
                let rt = self.scalar(ret)?;
                let Sc::Int(rbits) = rt else { return err("scmp of a float result") };
                let mut out = vec![];
                for (l, g) in l.into_iter().zip(g) {
                    let one = self.iconst(rt.ty(), 1);
                    let zero = self.iconst(rt.ty(), 0);
                    let minus = self.iconst(rt.ty(), u64::MAX);
                    let minus = self.canon(minus, rbits);
                    let r = self.select(g, one, zero);
                    out.push(self.select(l, minus, r));
                }
                Ok(out)
            }
            "is" if two == "is.fpclass" => {
                let Some(mask) = self.const_arg(a(1)?) else {
                    return err(format!("@{name} with classes that are not a constant"));
                };
                let x = self.arg(a(0)?)?;
                Ok(x.into_iter().map(|v| self.fpclass(v, mask as u32)).collect())
            }
            "fabs" | "copysign" => {
                let x = self.arg(a(0)?)?;
                let y = if base == "copysign" { Some(self.arg(a(1)?)?) } else { None };
                if y.is_none()
                    && let Some(r) = self.vector_fabs(ty, &x)
                {
                    return Ok(r);
                }
                let mut out = vec![];
                for (i, v) in x.into_iter().enumerate() {
                    let t = self.ty(v);
                    let it = abi::bits_of(t);
                    let sign = 1u64 << (it.bits() - 1);
                    if let Some(y) = &y {
                        out.push(self.copysign(v, y[i]));
                        continue;
                    }
                    let bits = self.cast(CastOp::Bitcast, v, it);
                    let r = self.bin_k(BinOp::And, bits, !sign & it.mask());
                    out.push(self.cast(CastOp::Bitcast, r, t));
                }
                Ok(out)
            }
            "fmuladd" | "fma" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let z = self.arg(a(2)?)?;
                let op = if base == "fma" { FmaOp::Fused } else { FmaOp::MulAdd };
                // A vector of the IR whole (see `crate::vectors`).
                if let Some(r) = self.vector_fma(op, ret, &x, &y, &z) {
                    return Ok(r);
                }
                let mut out = vec![];
                for i in 0..x.len() {
                    let t = self.ty(x[i]);
                    out.push(self.push(Inst::Fma(op, x[i], y[i], z[i]), Some(t)));
                }
                Ok(out)
            }
            "powi" => {
                let x = self.arg(a(0)?)?;
                let n = self.arg1(a(1)?)?;
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    let f = if t == Type::F32 { "__powisf2" } else { "__powidf2" };
                    out.push(self.push(Inst::Call(f.into(), vec![v, n], false), Some(t)));
                }
                Ok(out)
            }
            "fptosi" | "fptoui" if parts.get(1) == Some(&"sat") => {
                if self.is_i128(ret) {
                    return self.i128_from_float(base == "fptosi", ty, a(0)?);
                }
                // RYVEX's conversions saturate, NaN giving 0.
                let x = self.arg(a(0)?)?;
                let (_, te) = self.lanes(ret)?;
                let ts = self.scalar(&te)?;
                let (_, fe) = self.lanes(ty)?;
                let fs = self.scalar(&fe)?;
                let mut out = vec![];
                for v in x {
                    let Sc::Int(bits) = ts else { return err(format!("llvm.{base}.sat to {}", show(ret))) };
                    if native(bits) {
                        out.push(self.convert1(base, fs, ts, v)?);
                        continue;
                    }
                    // Through 64 bits, then the bounds of the width.
                    let signed = base == "fptosi";
                    let r = self.convert1(base, fs, Sc::Int(64), v)?;
                    let max = self.iconst(Type::I64, (1u64 << (bits - signed as u32)) - 1);
                    let above = self.icmp(if signed { ICond::Sgt } else { ICond::Ugt }, r, max);
                    let mut r = self.select(above, max, r);
                    if signed {
                        let min = self.iconst(Type::I64, (-1i64 << (bits - 1)) as u64);
                        let below = self.icmp(ICond::Slt, r, min);
                        r = self.select(below, min, r);
                    }
                    let r = self.resize(r, ts.ty());
                    out.push(self.canon(r, bits));
                }
                Ok(out)
            }
            // IEEE's square root, correctly rounded, which no libm call
            // needs: `llvm.sqrt` sets no `errno`. Each backend has the
            // instruction (`sqrtsd`, `fsqrt`...), so nothing is spilled
            // around a call.
            "sqrt" => {
                let x = self.arg(a(0)?)?;
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    out.push(self.push(Inst::Unary(UnOp::FSqrt, v), Some(t)));
                }
                Ok(out)
            }
            // The smaller (greater) of two numbers, the other when one is a
            // NaN, as C's `fmin` (`fmax`) computes it and LLVM's backend for
            // x86-64 does: `isnan(x) ? y : y < x ? y : x`, whose inner
            // choice is the `minsd y, x` (`maxsd`) of x86-64. Two zeros give
            // `x`, as both do.
            "minnum" | "maxnum" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                if let Some(r) = self.vector_minmax(base == "maxnum", ty, &x, &y) {
                    return Ok(r);
                }
                Ok(x.into_iter().zip(y).map(|(x, y)| self.minmax(base == "maxnum", x, y)).collect())
            }
            // Roundings to an integral value, exact, as the C library
            // computes them, without `errno` (see `ryvex_ir::UnOp`).
            "floor" | "ceil" | "trunc" | "round" | "roundeven" | "rint" | "nearbyint" => {
                let op = match base {
                    "floor" => UnOp::FFloor,
                    "ceil" => UnOp::FCeil,
                    "trunc" => UnOp::FTrunc,
                    "round" => UnOp::FRound,
                    "roundeven" => UnOp::FNearest,
                    _ => UnOp::FRint,
                };
                let x = self.arg(a(0)?)?;
                // A vector of the IR whole (see `crate::vectors`).
                if let Some(r) = self.vector_unary(op, ret, &x) {
                    return Ok(r);
                }
                let mut out = vec![];
                for v in x {
                    let t = self.ty(v);
                    out.push(self.push(Inst::Unary(op, v), Some(t)));
                }
                Ok(out)
            }
            // The integral part (`ftrunc`) and what remains, of the sign of
            // `x`: a zero when `x` is integral (an infinity too), a NaN for
            // a NaN. The fractional parts first, then the integral ones.
            "modf" => {
                let x = self.arg(a(0)?)?;
                let mut fracs = vec![];
                let mut ints = vec![];
                for v in x {
                    let t = self.ty(v);
                    let i = self.push(Inst::Unary(UnOp::FTrunc, v), Some(t));
                    let d = self.bin(BinOp::FSub, v, i);
                    let integral = self.fcmp(FCond::Eq, v, i);
                    let zero = self.zero(t);
                    let f = self.select(integral, zero, d);
                    fracs.push(self.copysign(f, v));
                    ints.push(i);
                }
                fracs.extend(ints);
                Ok(fracs)
            }
            // The fraction and the exponent, which the library writes.
            "frexp" if self.lanes(ty)?.0 == 1 && name.ends_with(".i32") => {
                let x = self.arg1(a(0)?)?;
                let t = self.ty(x);
                let to = self.slot(4, 4)?;
                let f = if t == Type::F32 { "frexpf" } else { "frexp" };
                let fraction = self.push(Inst::Call(f.into(), vec![x, to], false), Some(t));
                Ok(vec![fraction, self.load(Type::I32, to, 0)])
            }
            "sincos" => {
                let x = self.arg(a(0)?)?;
                let mut out = vec![];
                for f in ["sin", "cos"] {
                    for &v in &x {
                        let t = self.ty(v);
                        let f = if t == Type::F32 { format!("{f}f") } else { f.into() };
                        out.push(self.push(Inst::Call(f, vec![v], false), Some(t)));
                    }
                }
                Ok(out)
            }
            "minimum" | "maximum" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                Ok(x.into_iter().zip(y).map(|(x, y)| self.minimum(base == "maximum", x, y)).collect())
            }
            "minimumnum" | "maximumnum" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let max = base == "maximumnum";
                Ok(x.into_iter().zip(y).map(|(x, y)| self.minimum_number(max, x, y)).collect())
            }
            b if libm(b).is_some() => {
                let f = libm(b).expect("checked");
                let lists: Vec<Vec<Value>> = args.iter().map(|x| self.arg(x)).collect::<Result<_, _>>()?;
                let mut out = vec![];
                for i in 0..lists[0].len() {
                    let t = self.ty(lists[0][i]);
                    let name = if t == Type::F32 { format!("{f}f") } else { f.to_string() };
                    let call_args: Vec<Value> = lists.iter().map(|l| l[i]).collect();
                    out.push(self.push(Inst::Call(name, call_args, false), Some(t)));
                }
                Ok(out)
            }
            "ctpop" | "ctlz" | "cttz" | "bswap" | "bitreverse" if self.is_i128(ty) => {
                // Word by word; a count is a small number in the low word.
                let x = self.arg(a(0)?)?;
                let (lo, hi) = Self::pair(&x)?;
                let zero = self.iconst(Type::I64, 0);
                Ok(match base {
                    "ctpop" => {
                        let (l, h) = (self.popcount(lo), self.popcount(hi));
                        vec![self.bin(BinOp::Add, l, h), zero]
                    }
                    "ctlz" | "cttz" => {
                        // The zeros of the first word, and those of the
                        // second when the first is all zeros.
                        let (first, second) = if base == "ctlz" { (hi, lo) } else { (lo, hi) };
                        let count = |fx: &mut Self, v| if base == "ctlz" { fx.ctlz(v, 64) } else { fx.cttz(v, 64) };
                        let (n, more) = (count(self, first), count(self, second));
                        let more = self.bin_k(BinOp::Add, more, 64);
                        let empty = self.icmp(ICond::Eq, first, zero);
                        vec![self.select(empty, more, n), zero]
                    }
                    "bswap" => vec![self.bswap(hi, 64)?, self.bswap(lo, 64)?],
                    _ => vec![self.bitreverse(hi, 64), self.bitreverse(lo, 64)],
                })
            }
            "ctpop" | "ctlz" | "cttz" | "bswap" | "bitreverse" => {
                let x = self.arg(a(0)?)?;
                let bits = self.int_bits(ty)?;
                let mut out = vec![];
                for v in x {
                    out.push(match base {
                        "ctpop" => self.popcount(v),
                        "ctlz" => self.ctlz(v, bits),
                        "cttz" => self.cttz(v, bits),
                        "bswap" => self.bswap(v, bits)?,
                        _ => self.bitreverse(v, bits),
                    });
                }
                Ok(out)
            }
            "fshl" | "fshr" if self.is_i128(ty) => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let z = self.arg(a(2)?)?;
                // The words shifted by n and, on the other side, by 1 then
                // by 127 - n, which is a shift of 128 when n is 0.
                let n = self.bin_k(BinOp::And, z[0], 127);
                let rest = self.bin_k(BinOp::Xor, n, 127);
                let (n, rest, one) = ([n, n], [rest, rest], self.iconst(Type::I64, 1));
                let (a, b) = if base == "fshl" {
                    let once = self.i128_bin("lshr", &y, &[one, one])?;
                    (self.i128_bin("shl", &x, &n)?, self.i128_bin("lshr", &once, &rest)?)
                } else {
                    let once = self.i128_bin("shl", &x, &[one, one])?;
                    (self.i128_bin("shl", &once, &rest)?, self.i128_bin("lshr", &y, &n)?)
                };
                self.i128_bin("or", &a, &b)
            }
            "fshl" | "fshr" => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                let z = self.arg(a(2)?)?;
                let bits = self.int_bits(ty)?;
                let mut out = vec![];
                for i in 0..x.len() {
                    out.push(self.funnel(base == "fshl", x[i], y[i], z[i], bits));
                }
                Ok(out)
            }
            "sadd" | "uadd" | "ssub" | "usub" | "smul" | "umul" if parts.get(1) == Some(&"with") => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                if self.is_i128(ty) {
                    return self.i128_overflow(base, &x, &y);
                }
                if self.is_wide(ty) {
                    return self.wide_overflow(base, ty, x, y);
                }
                let bits = self.word_bits(ty)?;
                // Of vectors: every result, then every flag.
                let (mut out, mut flags) = (vec![], vec![]);
                for (x, y) in x.into_iter().zip(y) {
                    let (r, o) = self.overflow(base, x, y, bits);
                    out.push(r);
                    flags.push(o);
                }
                out.extend(flags);
                Ok(out)
            }
            "sadd" | "uadd" | "ssub" | "usub" if parts.get(1) == Some(&"sat") => {
                let x = self.arg(a(0)?)?;
                let y = self.arg(a(1)?)?;
                if self.is_i128(ty) {
                    return self.i128_saturated(base, &x, &y);
                }
                if let Some(r) = self.vector_compared(base, ty, &x, &y) {
                    return Ok(r);
                }
                let bits = self.word_bits(ty)?;
                let mut out = vec![];
                for i in 0..x.len() {
                    let (r, o) = self.overflow(base, x[i], y[i], bits);
                    let t = self.ty(r);
                    let sat = match base {
                        "uadd" => self.iconst(t, u64::MAX),
                        "usub" => self.iconst(t, 0),
                        _ => {
                            // The bound on the side of the sign of x (adding) or
                            // the opposite of y's (subtracting).
                            let max = self.iconst(t, (1u64 << (bits - 1)) - 1);
                            let min = self.iconst(t, 1u64 << (bits - 1));
                            let sx = self.sext_in(x[i], bits);
                            let z = self.zero(t);
                            let neg = self.icmp(ICond::Slt, sx, z);
                            self.select(neg, min, max)
                        }
                    };
                    let sat = self.canon(sat, bits);
                    out.push(self.select(o, sat, r));
                }
                Ok(out)
            }
            "vector" if parts.get(1) == Some(&"reduce") => {
                let op = parts.get(2).copied().unwrap_or("");
                let (start, vec_arg) = if matches!(op, "fadd" | "fmul") { (Some(a(0)?), a(1)?) } else { (None, a(0)?) };
                let v = self.arg(vec_arg)?;
                // Whether one is set, or each: of a mask held whole.
                if matches!(op, "or" | "and")
                    && let Some(r) = self.mask_test(&v, op == "and")
                {
                    return Ok(vec![r]);
                }
                if let Some(r) = self.vector_reduce(op, &vec_arg.ty, &v) {
                    return Ok(vec![r]);
                }
                let (_, e) = self.lanes(&vec_arg.ty)?;
                let sc = self.scalar(&e)?;
                let mut acc = match start {
                    Some(s) => self.arg1(s)?,
                    None => *v.first().ok_or(Error::new(0, "reduction of an empty vector"))?,
                };
                let rest = if start.is_some() { &v[..] } else { &v[1..] };
                for &x in rest {
                    acc = match op {
                        "add" | "mul" | "and" | "or" | "xor" | "fadd" | "fmul" => self.bin1(op, sc, acc, x)?,
                        "smax" | "smin" | "umax" | "umin" => {
                            let cond = match op {
                                "smax" => "sgt",
                                "smin" => "slt",
                                "umax" => "ugt",
                                _ => "ult",
                            };
                            let c = self.icmp_op(cond, &e, vec![acc], vec![x])?;
                            self.select(c[0], acc, x)
                        }
                        "fmax" | "fmin" => self.minmax(op == "fmax", acc, x),
                        "fmaximum" | "fminimum" => self.minimum(op == "fmaximum", acc, x),
                        "fmaximumnum" | "fminimumnum" => self.minimum_number(op == "fmaximumnum", acc, x),
                        o => return err(format!("the reduction {o} is not supported")),
                    };
                }
                Ok(vec![acc])
            }
            "vector" => match self.vector_intrinsic(name, &parts[1..], ret, args)? {
                Some(r) => Ok(r),
                None => err(format!("the intrinsic @{name} is not supported")),
            },
            // The name of LLVM 21 for `llvm.vector.partial.reduce.add`.
            "experimental" if name.starts_with("llvm.experimental.vector.partial.reduce.add.") => {
                match self.vector_intrinsic(name, &parts[2..], ret, args)? {
                    Some(r) => Ok(r),
                    None => err(format!("the intrinsic @{name} is not supported")),
                }
            }
            "experimental" if name.starts_with("llvm.experimental.memset.pattern.") && args.len() == 4 => {
                let ty = &args[1].ty;
                let whole = self.lay().store_size(ty)? == self.lay().size(ty)?;
                if self.const_arg(&args[3]) != Some(0) || !whole {
                    return err(format!(
                        "the intrinsic @{name} of {}, volatile or with gaps, is not supported",
                        show(ty)
                    ));
                }
                let (leaves, stride) = (self.leaves(ty)?, self.lay().size(ty)?);
                let align = args[0].attrs.align.clamp(1, self.lay().align(ty)?) as u32;
                let mut called = format!("__ryvex_fill_{stride}_{align}");
                for l in &leaves {
                    called += &format!("_{:?}_{}", l.ty, l.offset);
                }
                let mut values = vec![self.arg1(&args[0])?];
                values.extend(self.operand(ty, &args[1].value)?);
                let count = self.arg1(&args[2])?;
                values.push(self.resize(count, Type::I64));
                let mut fills = self.cx.fills.borrow_mut();
                fills
                    .entry(called.clone())
                    .or_insert_with(|| crate::translate::fill_function(&called, &leaves, stride, align));
                drop(fills);
                self.push(Inst::Call(called, values, false), None);
                Ok(vec![])
            }
            "experimental" if two == "experimental.cttz" => {
                // The index of the first element that is not zero, or the count.
                let x = self.arg(a(0)?)?;
                let t = self.scalar(ret)?.ty();
                if let Some(first) = self.first_set(&x) {
                    return Ok(vec![self.resize(first, t)]);
                }
                let mut r = self.iconst(t, x.len() as u64);
                for (i, &b) in x.iter().enumerate().rev() {
                    let k = self.iconst(t, i as u64);
                    let z = self.zero(self.ty(b));
                    let nz = self.icmp(ICond::Ne, b, z);
                    r = self.select(nz, k, r);
                }
                Ok(vec![r])
            }
            "load" if two == "load.relative" => {
                let p = self.arg1(a(0)?)?;
                let off = self.arg1(a(1)?)?;
                let q = self.ptr_add(p, off);
                let rel = self.load(Type::I32, q, 0);
                Ok(vec![self.ptr_add(p, rel)])
            }
            "threadlocal" if self.cx.arch == ryvex_codegen::Arch::Wasm32 => Ok(vec![self.arg1(&args[0])?]),
            "threadlocal" => {
                let crate::llvm::Operand::Const(crate::llvm::Const::Global(g)) = &a(0)?.value else {
                    return err("thread-local variables are not supported");
                };
                if !self.cx.native_tls && !self.cx.emulated_tls {
                    return err("thread-local variables are not supported");
                }
                Ok(vec![self.thread_local(&crate::consts::symbol(g))])
            }
            _ => err(format!("the intrinsic @{name} is not supported")),
        }
    }

    /// `llvm.maxnum` (`max`) or `llvm.minnum` of two floats (see
    /// [`Fx::intrinsic`]).
    pub(crate) fn minmax(&mut self, max: bool, x: Value, y: Value) -> Value {
        // Two `half`s, by their bits.
        if self.ty(x) == Type::I16 {
            let (x, y) = (self.widened_half(x), self.widened_half(y));
            let r = self.minmax(max, x, y);
            return self.rounded_half(r);
        }
        let c = self.fcmp(if max { FCond::Gt } else { FCond::Lt }, y, x);
        let m = self.select(c, y, x);
        let nan = self.fcmp(FCond::Ne, x, x);
        self.select(nan, y, m)
    }

    /// `llvm.maximum` (`max`) or `llvm.minimum` of two floats: a NaN when
    /// one is, and of two zeros -0 the smaller.
    pub(crate) fn minimum(&mut self, max: bool, x: Value, y: Value) -> Value {
        if self.ty(x) == Type::I16 {
            let (x, y) = (self.widened_half(x), self.widened_half(y));
            let r = self.minimum(max, x, y);
            return self.rounded_half(r);
        }
        let c = self.fcmp(if max { FCond::Gt } else { FCond::Lt }, x, y);
        // `y` when it is a NaN.
        let m = self.select(c, x, y);
        let nan = self.fcmp(FCond::Ne, x, x);
        let m = self.select(nan, x, m);
        self.order_zeros(max, x, y, m)
    }

    /// `llvm.maximumnum` (`max`) or `llvm.minimumnum`: the other when one is
    /// a NaN, and of two zeros -0 the smaller.
    fn minimum_number(&mut self, max: bool, x: Value, y: Value) -> Value {
        if self.ty(x) == Type::I16 {
            let (x, y) = (self.widened_half(x), self.widened_half(y));
            let r = self.minimum_number(max, x, y);
            return self.rounded_half(r);
        }
        let m = self.minmax(max, x, y);
        self.order_zeros(max, x, y, m)
    }

    /// `m`, the smaller (greater) of `x` and `y` but when they are equal:
    /// then the bits of both together, `or` (`and`), which make of two
    /// zeros of different signs -0 (+0).
    fn order_zeros(&mut self, max: bool, x: Value, y: Value, m: Value) -> Value {
        let t = self.ty(x);
        let it = abi::bits_of(t);
        let (bx, by) = (self.cast(CastOp::Bitcast, x, it), self.cast(CastOp::Bitcast, y, it));
        let both = self.bin(if max { BinOp::And } else { BinOp::Or }, bx, by);
        let both = self.cast(CastOp::Bitcast, both, t);
        let eq = self.fcmp(FCond::Eq, x, y);
        self.select(eq, both, m)
    }

    /// The magnitude of `x` with the sign of `y`, from their bits.
    fn copysign(&mut self, x: Value, y: Value) -> Value {
        let t = self.ty(x);
        let it = abi::bits_of(t);
        let sign = 1u64 << (it.bits() - 1);
        let bits = self.cast(CastOp::Bitcast, x, it);
        let magnitude = self.bin_k(BinOp::And, bits, !sign & it.mask());
        let yb = self.cast(CastOp::Bitcast, y, it);
        let s = self.bin_k(BinOp::And, yb, sign);
        let r = self.bin(BinOp::Or, magnitude, s);
        self.cast(CastOp::Bitcast, r, t)
    }

    /// Whether a float is of one of the classes of `mask`, as
    /// `llvm.is.fpclass` numbers them: signaling and quiet NaN, then
    /// infinity, normal, subnormal and zero, negative from bit 2 up and
    /// positive from bit 9 down. Read from the bits of the number: no
    /// comparison of floats, which a signaling NaN would disturb.
    fn fpclass(&mut self, v: Value, mask: u32) -> Value {
        let t = self.ty(v);
        let (it, inf, quiet, least_normal) = match t {
            // The bits of a `half`.
            Type::I16 => (Type::I16, 0x7c00u64, 0x0200u64, 0x0400u64),
            Type::F32 => (Type::I32, 0x7f80_0000, 0x0040_0000, 0x0080_0000),
            _ => (Type::I64, 0x7ff0 << 48, 1 << 51, 1 << 52),
        };
        let sign = 1u64 << (it.bits() - 1);
        let bits = self.cast(CastOp::Bitcast, v, it);
        let abs = self.bin_k(BinOp::And, bits, !sign & it.mask());
        let top = self.bin_k(BinOp::And, bits, sign);
        let zero = self.zero(it);
        let negative = self.icmp(ICond::Ne, top, zero);
        let positive = self.not1(negative);
        let inf = self.iconst(it, inf);
        let nan = self.icmp(ICond::Ugt, abs, inf);
        let quiet = self.bin_k(BinOp::And, abs, quiet);
        let quiet = self.icmp(ICond::Ne, quiet, zero);
        let loud = self.not1(quiet);
        let least = self.iconst(it, least_normal);
        let below_normal = self.icmp(ICond::Ult, abs, least);
        let below_inf = self.icmp(ICond::Ult, abs, inf);
        let is_zero = self.icmp(ICond::Eq, abs, zero);
        let not_zero = self.not1(is_zero);
        let not_below = self.not1(below_normal);
        // Each class, and the classes of `mask` it stands for when the
        // number is negative and when it is positive.
        let classes = [
            (self.bin(BinOp::And, nan, loud), 1 << 0, 1 << 0),
            (self.bin(BinOp::And, nan, quiet), 1 << 1, 1 << 1),
            (self.icmp(ICond::Eq, abs, inf), 1 << 2, 1 << 9),
            (self.bin(BinOp::And, not_below, below_inf), 1 << 3, 1 << 8),
            (self.bin(BinOp::And, below_normal, not_zero), 1 << 4, 1 << 7),
            (is_zero, 1 << 5, 1 << 6),
        ];
        let mut found = self.iconst(Type::I8, 0);
        for (class, when_negative, when_positive) in classes {
            let class = match (mask & when_negative != 0, mask & when_positive != 0) {
                (true, true) => class,
                (true, false) => self.bin(BinOp::And, class, negative),
                (false, true) => self.bin(BinOp::And, class, positive),
                (false, false) => continue,
            };
            found = self.bin(BinOp::Or, found, class);
        }
        found
    }

    fn int_bits(&self, ty: &Ty) -> Result<u32, Error> {
        let (_, e) = self.lanes(ty)?;
        match self.scalar(&e)? {
            Sc::Int(b) => Ok(b),
            _ => err(format!("an integer operation on {}", show(ty))),
        }
    }

    /// [`Self::int_bits`] of integers that one RYVEX value holds.
    fn word_bits(&self, ty: &Ty) -> Result<u32, Error> {
        match self.int_bits(ty)? {
            bits @ 1..=64 => Ok(bits),
            _ => err(format!("an operation that saturates or tells its overflow on {}", show(ty))),
        }
    }

    /// `llvm.memcpy`, `llvm.memmove`, `llvm.memset`: expanded when the size is
    /// a small constant, else calls to the C functions. The pieces of an
    /// expansion are aligned as the `align` of the pointers says, 1
    /// without one.
    fn mem(&mut self, base: &str, args: &[Arg]) -> Result<(), Error> {
        if args.len() < 3 {
            return err(format!("llvm.{base} takes 3 arguments"));
        }
        let d = self.arg1(&args[0])?;
        let x = self.arg1(&args[1])?;
        let n = self.const_arg(&args[2]);
        // The last argument: whether the accesses are volatile.
        self.volatile = args.get(3).and_then(|a| self.const_arg(a)) == Some(1);
        if let Some(n) = n.filter(|&n| (0..=INLINE_MEM as i128).contains(&n)) {
            let n = n as u64;
            let aligns = [&args[0], &args[1]].map(|a| a.attrs.align.max(1));
            if base == "memset" {
                let byte = self.resize(x, Type::I8);
                self.access_align = aligns[0];
                self.fill_inline(d, byte, n);
                self.access_align = 0;
            } else {
                self.copy_inline(d, x, n, base == "memmove", aligns);
            }
            self.volatile = false;
            return Ok(());
        }
        self.volatile = false;
        let len = self.arg1(&args[2])?;
        let len = self.resize(len, self.size_type());
        let x = if base == "memset" { self.resize(x, Type::I32) } else { x };
        self.push(Inst::Call(base.into(), vec![d, x, len], false), Some(Type::Ptr));
        Ok(())
    }

    /// Copies `n` bytes by words; for `memmove`, every load before the stores.
    /// `aligns`: what is known of the alignment of `d` and of `s` (0:
    /// that of the size of each word).
    pub fn copy_inline(&mut self, d: Value, s: Value, n: u64, overlap: bool, aligns: [u64; 2]) {
        let mut chunks = vec![];
        let mut off = 0;
        for size in [8u64, 4, 2, 1] {
            while n - off >= size {
                chunks.push((off, size));
                off += size;
            }
        }
        let mut loaded = vec![];
        for &(o, size) in &chunks {
            self.access_align = aligns[1];
            let v = self.load(container(size as u32 * 8), s, o as i64);
            self.access_align = aligns[0];
            if overlap {
                loaded.push(v);
            } else {
                self.store(v, d, o as i64);
            }
        }
        for (&(o, _), v) in chunks.iter().zip(loaded) {
            self.store(v, d, o as i64);
        }
        self.access_align = 0;
    }

    fn fill_inline(&mut self, d: Value, byte: Value, n: u64) {
        let b64 = self.resize(byte, Type::I64);
        let wide = self.bin_k(BinOp::Mul, b64, 0x0101_0101_0101_0101);
        let mut off = 0;
        for size in [8u64, 4, 2, 1] {
            while n - off >= size {
                let t = container(size as u32 * 8);
                let v = self.resize(wide, t);
                self.store(v, d, off as i64);
                off += size;
            }
        }
    }

    /// The number of bits set in an integer (canonical: its upper bits clear).
    fn popcount(&mut self, v: Value) -> Value {
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        // The classic: sums of 2, 4, 8 bits, then a multiplication.
        let a = self.bin_k(BinOp::LShr, x, 1);
        let a = self.bin_k(BinOp::And, a, 0x5555_5555_5555_5555);
        let x = self.bin(BinOp::Sub, x, a);
        let l = self.bin_k(BinOp::And, x, 0x3333_3333_3333_3333);
        let h = self.bin_k(BinOp::LShr, x, 2);
        let h = self.bin_k(BinOp::And, h, 0x3333_3333_3333_3333);
        let x = self.bin(BinOp::Add, l, h);
        let s = self.bin_k(BinOp::LShr, x, 4);
        let x = self.bin(BinOp::Add, x, s);
        let x = self.bin_k(BinOp::And, x, 0x0f0f_0f0f_0f0f_0f0f);
        let x = self.bin_k(BinOp::Mul, x, 0x0101_0101_0101_0101);
        let x = self.bin_k(BinOp::LShr, x, 56);
        self.resize(x, t)
    }

    /// Leading zeros, `bits` for 0: those of the word that holds the
    /// integer, but the ones above it.
    fn ctlz(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let w = if bits > 32 { Type::I64 } else { Type::I32 };
        let x = self.resize(v, w);
        let n = self.push(Inst::Unary(UnOp::Clz, x), Some(w));
        let n = if bits < w.bits() { self.bin_k(BinOp::Sub, n, u64::from(w.bits() - bits)) } else { n };
        self.resize(n, t)
    }

    /// Trailing zeros, `bits` for 0: a bit set above the integer stops the
    /// count there.
    fn cttz(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let w = if bits > 32 { Type::I64 } else { Type::I32 };
        let x = self.resize(v, w);
        let x = if bits < w.bits() { self.bin_k(BinOp::Or, x, 1 << bits) } else { x };
        let n = self.push(Inst::Unary(UnOp::Ctz, x), Some(w));
        self.resize(n, t)
    }

    /// The bytes in the other order: those of the word that holds the
    /// integer, which come to its top, moved down.
    fn bswap(&mut self, v: Value, bits: u32) -> Result<Value, Error> {
        if !bits.is_multiple_of(16) {
            return err(format!("bswap of an i{bits}"));
        }
        let t = self.ty(v);
        let w = if bits > 32 { Type::I64 } else { Type::I32 };
        let x = self.resize(v, w);
        let r = self.push(Inst::Unary(UnOp::Bswap, x), Some(w));
        let r = if bits < w.bits() { self.bin_k(BinOp::LShr, r, u64::from(w.bits() - bits)) } else { r };
        Ok(self.resize(r, t))
    }

    fn bitreverse(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        let x = self.resize(v, Type::I64);
        let mut acc = self.iconst(Type::I64, 0);
        for i in 0..bits {
            let b = self.bin_k(BinOp::LShr, x, i as u64);
            let b = self.bin_k(BinOp::And, b, 1);
            let b = self.bin_k(BinOp::Shl, b, (bits - 1 - i) as u64);
            acc = self.bin(BinOp::Or, acc, b);
        }
        self.resize(acc, t)
    }

    /// `fshl(a, b, c)`: the high half of `a:b << c % bits`; `fshr`: the low half
    /// of `a:b >> c % bits`.
    fn funnel(&mut self, left: bool, a: Value, b: Value, c: Value, bits: u32) -> Value {
        let t = self.ty(a);
        let w = Type::I64;
        let (a64, b64) = (self.resize(a, w), self.resize(b, w));
        let c64 = self.resize(c, w);
        let s = self.bin_k(BinOp::URem, c64, bits as u64);
        let width = self.iconst(w, bits as u64);
        let rs = self.bin(BinOp::Sub, width, s);
        let r = if left {
            let hi = self.bin(BinOp::Shl, a64, s);
            let lo = self.shr_wide(b64, rs, bits);
            self.bin(BinOp::Or, hi, lo)
        } else {
            let lo = self.bin(BinOp::LShr, b64, s);
            let hi = self.shl_wide(a64, rs, bits);
            self.bin(BinOp::Or, hi, lo)
        };
        let r = if bits < 64 { self.bin_k(BinOp::And, r, (1u64 << bits) - 1) } else { r };
        // A shift by 0 gives the first (fshl) or second (fshr) operand whole.
        let z = self.iconst(w, 0);
        let zero = self.icmp(ICond::Eq, s, z);
        let whole = if left { a64 } else { b64 };
        let r = self.select(zero, whole, r);
        self.resize(r, t)
    }

    /// `x >> n` for `n` in 1..=bits, 0 when `n` is `bits` (64-bit shifts take
    /// their count modulo 64).
    fn shr_wide(&mut self, x: Value, n: Value, bits: u32) -> Value {
        let r = self.bin(BinOp::LShr, x, n);
        if bits < 64 {
            return r;
        }
        let k = self.iconst(Type::I64, 64);
        let full = self.icmp(ICond::Eq, n, k);
        let z = self.iconst(Type::I64, 0);
        self.select(full, z, r)
    }

    fn shl_wide(&mut self, x: Value, n: Value, bits: u32) -> Value {
        let r = self.bin(BinOp::Shl, x, n);
        if bits < 64 {
            return r;
        }
        let k = self.iconst(Type::I64, 64);
        let full = self.icmp(ICond::Eq, n, k);
        let z = self.iconst(Type::I64, 0);
        self.select(full, z, r)
    }

    /// The result of an operation with overflow check, and whether it
    /// overflowed (`i8` 0 or 1).
    fn overflow(&mut self, base: &str, x: Value, y: Value, bits: u32) -> (Value, Value) {
        let t = self.ty(x);
        let op = match base {
            "sadd" | "uadd" => BinOp::Add,
            "ssub" | "usub" => BinOp::Sub,
            _ => BinOp::Mul,
        };
        let raw = self.bin(op, x, y);
        let r = self.canon(raw, bits);
        let o = match base {
            "uadd" => self.icmp(ICond::Ult, r, x),
            "usub" => self.icmp(ICond::Ult, x, y),
            "sadd" | "ssub" => {
                // Overflow when the sign of the result differs from the sign
                // both operands share (add), or from the sign of x when the
                // operands have different signs (sub).
                let sr = self.sext_in(r, bits);
                let sx = self.sext_in(x, bits);
                let sy = self.sext_in(y, bits);
                let a = self.bin(BinOp::Xor, sx, sr);
                let b = if base == "sadd" { self.bin(BinOp::Xor, sy, sr) } else { self.bin(BinOp::Xor, sx, sy) };
                let both = self.bin(BinOp::And, a, b);
                let z = self.zero(t);
                self.icmp(ICond::Slt, both, z)
            }
            "umul" => {
                if bits <= 32 {
                    let wx = self.resize(x, Type::I64);
                    let wy = self.resize(y, Type::I64);
                    let p = self.bin(BinOp::Mul, wx, wy);
                    let hi = self.bin_k(BinOp::LShr, p, bits as u64);
                    let z = self.iconst(Type::I64, 0);
                    self.icmp(ICond::Ne, hi, z)
                } else {
                    // y != 0 && r / y != x
                    let z = self.zero(t);
                    let ynz = self.icmp(ICond::Ne, y, z);
                    let one = self.iconst(t, 1);
                    let safe = self.select(ynz, y, one);
                    let q = self.bin(BinOp::UDiv, r, safe);
                    let ne = self.icmp(ICond::Ne, q, x);
                    self.bin(BinOp::And, ynz, ne)
                }
            }
            _ => {
                // smul
                if bits <= 32 {
                    let sx = self.sext_in(x, bits);
                    let sy = self.sext_in(y, bits);
                    let wx = self.sresize(sx, Type::I64);
                    let wy = self.sresize(sy, Type::I64);
                    let p = self.bin(BinOp::Mul, wx, wy);
                    let back = self.bin_k(BinOp::Shl, p, 64 - bits as u64);
                    let back = self.bin_k(BinOp::AShr, back, 64 - bits as u64);
                    self.icmp(ICond::Ne, back, p)
                } else if bits < 64 {
                    // The product of the two numbers in 64 bits, whether it
                    // is right there, and whether it holds in the width.
                    let sx = self.sext_in(x, bits);
                    let sy = self.sext_in(y, bits);
                    let (p, wraps) = self.overflow(base, sx, sy, 64);
                    let kept = self.sext_in(p, bits);
                    let wide = self.icmp(ICond::Ne, kept, p);
                    self.bin(BinOp::Or, wraps, wide)
                } else {
                    // y == -1: overflow iff x == MIN; else y != 0 && r / y != x.
                    let min = self.iconst(t, 1u64 << 63);
                    let m1 = self.iconst(t, u64::MAX);
                    let z = self.zero(t);
                    let one = self.iconst(t, 1);
                    let is_m1 = self.icmp(ICond::Eq, y, m1);
                    let ynz = self.icmp(ICond::Ne, y, z);
                    let usable = {
                        let n = self.not1(is_m1);
                        self.bin(BinOp::And, ynz, n)
                    };
                    let safe = self.select(usable, y, one);
                    let q = self.bin(BinOp::SDiv, r, safe);
                    let ne = self.icmp(ICond::Ne, q, x);
                    let o1 = self.bin(BinOp::And, usable, ne);
                    let xmin = self.icmp(ICond::Eq, x, min);
                    let o2 = self.bin(BinOp::And, is_m1, xmin);
                    self.bin(BinOp::Or, o1, o2)
                }
            }
        };
        (r, o)
    }

    // --- i128 ------------------------------------------------------------------------

    fn pair(v: &[Value]) -> Result<(Value, Value), Error> {
        match v {
            [lo, hi] => Ok((*lo, *hi)),
            _ => err("an i128 that is not two words"),
        }
    }

    pub fn i128_bin(&mut self, op: &str, a: &[Value], b: &[Value]) -> Result<Vec<Value>, Error> {
        let (al, ah) = Self::pair(a)?;
        let (bl, bh) = Self::pair(b)?;
        let (x, y) = (Pair::new(al, ah), Pair::new(bl, bh));
        let words = |p: Pair| vec![p.lo, p.hi];
        Ok(match op {
            "and" => words(int128::bitwise(self, BinOp::And, x, y)),
            "or" => words(int128::bitwise(self, BinOp::Or, x, y)),
            "xor" => words(int128::bitwise(self, BinOp::Xor, x, y)),
            "add" => words(int128::add(self, x, y)),
            "sub" => words(int128::sub(self, x, y)),
            "mul" => words(int128::mul(self, x, y)),
            "shl" => words(int128::shift(self, BinOp::Shl, x, bl)),
            "lshr" => words(int128::shift(self, BinOp::LShr, x, bl)),
            "ashr" => words(int128::shift(self, BinOp::AShr, x, bl)),
            "udiv" | "sdiv" | "urem" | "srem" => {
                let f = match op {
                    "udiv" => "__udivti3",
                    "sdiv" => "__divti3",
                    "urem" => "__umodti3",
                    _ => "__modti3",
                };
                if self.wide_helpers() {
                    let helper = if op.starts_with('u') { Helper::UDivMod } else { Helper::SDivMod };
                    let rem = self.iconst(Type::I32, op.ends_with("rem") as u64);
                    let args = vec![al, ah, bl, bh, rem];
                    return Ok(self.wide_helper(helper, args, Type::I64));
                }
                let mut args = vec![];
                self.wide_arg(al, ah, &mut args)?;
                self.wide_arg(bl, bh, &mut args)?;
                self.wide_call(f, args)?
            }
            o => return err(format!("{o} on i128 is not supported")),
        })
    }

    /// Whether the divisions of `i128` and its conversions from and to floats
    /// are functions the module adds ([`Helper`]), not those of the library
    /// of a compiler: on Windows, where a program is linked with `msvcrt.dll`
    /// alone, on the targets of 32 bits, whose library in C has none, and
    /// in a module of WebAssembly, which may be one without any library.
    fn wide_helpers(&self) -> bool {
        self.cx.abi.windows() || self.cx.abi.words32() || self.cx.abi == Abi::Wasm
    }

    /// Calls such a function, whose first result has the type `ret`.
    fn wide_helper(&mut self, helper: Helper, args: Vec<Value>, ret: Type) -> Vec<Value> {
        let mut added = self.cx.wide_helpers.borrow_mut();
        for h in std::iter::once(&helper).chain(helper.calls()) {
            if !added.contains(h) {
                added.push(*h);
            }
        }
        drop(added);
        let first = self.push(Inst::Call(helper_name(helper), args, false), Some(ret));
        match ret {
            Type::I64 => vec![first, self.push(Inst::Result(first, 1), Some(Type::I64))],
            _ => vec![first],
        }
    }

    /// An `i128` among the arguments of a function of the compiler's
    /// library (`__udivti3`...), as the C convention of the target passes
    /// it: in two registers, the word at the lower address first, or
    /// through its address (s390x).
    fn wide_arg(&mut self, lo: Value, hi: Value, args: &mut Vec<Value>) -> Result<(), Error> {
        match (self.cx.abi, self.lay().order) {
            (Abi::S390x, _) => {
                let p = self.slot(16, 8)?;
                self.store(hi, p, 0);
                self.store(lo, p, 8);
                args.push(p);
            }
            (_, ByteOrder::Big) => args.extend([hi, lo]),
            (_, ByteOrder::Little) => args.extend([lo, hi]),
        }
        Ok(())
    }

    /// Calls a function of the compiler's library that returns an `i128`:
    /// its two words, the low one first. They come back in two registers,
    /// or where the address given before the arguments says (s390x).
    fn wide_call(&mut self, f: &str, mut args: Vec<Value>) -> Result<Vec<Value>, Error> {
        Ok(match (self.cx.abi, self.lay().order) {
            (Abi::S390x, _) => {
                let to = self.slot(16, 8)?;
                args.insert(0, to);
                self.push(Inst::Call(f.into(), args, false), None);
                vec![self.load(Type::I64, to, 8), self.load(Type::I64, to, 0)]
            }
            (_, ByteOrder::Big) => {
                let hi = self.push(Inst::Call(f.into(), args, false), Some(Type::I64));
                let lo = self.push(Inst::Result(hi, 1), Some(Type::I64));
                vec![lo, hi]
            }
            (_, ByteOrder::Little) => {
                let lo = self.push(Inst::Call(f.into(), args, false), Some(Type::I64));
                let hi = self.push(Inst::Result(lo, 1), Some(Type::I64));
                vec![lo, hi]
            }
        })
    }

    /// The high 64 bits of the product of two `i64`.
    fn mulhu(&mut self, a: Value, b: Value) -> Value {
        int128::mulhu(self, a, b)
    }

    pub fn i128_cmp(&mut self, cond: &str, a: &[Value], b: &[Value]) -> Result<Value, Error> {
        let (al, ah) = Self::pair(a)?;
        let (bl, bh) = Self::pair(b)?;
        let Some(c) = ICond::from_name(cond) else { return err(format!("unknown condition {cond}")) };
        Ok(int128::cmp(self, c, Pair::new(al, ah), Pair::new(bl, bh)))
    }

    pub fn i128_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let fi = self.is_i128(from);
        let ti = self.is_i128(to);
        match (op, fi, ti) {
            ("zext" | "sext", false, true) => {
                let bits = self.int_bits(from)?;
                let x = v[0];
                if op == "zext" {
                    let lo = self.resize(x, Type::I64);
                    Ok(vec![lo, self.iconst(Type::I64, 0)])
                } else {
                    let s = self.sext_in(x, bits);
                    let lo = self.sresize(s, Type::I64);
                    let hi = self.bin_k(BinOp::AShr, lo, 63);
                    Ok(vec![lo, hi])
                }
            }
            ("trunc", true, false) => {
                let bits = self.int_bits(to)?;
                let r = self.resize(v[0], container(bits));
                Ok(vec![self.canon(r, bits)])
            }
            ("sitofp" | "uitofp", true, false) => {
                let t = self.scalar(to)?.ty();
                let f = match (op, t) {
                    ("sitofp", Type::F32) => "__floattisf",
                    ("sitofp", _) => "__floattidf",
                    ("uitofp", Type::F32) => "__floatuntisf",
                    _ => "__floatuntidf",
                };
                let (lo, hi) = Self::pair(&v)?;
                if self.wide_helpers() {
                    let helper = if t == Type::F32 { Helper::ToF32 } else { Helper::ToF64 };
                    let unsigned = self.iconst(Type::I32, (op == "uitofp") as u64);
                    return Ok(self.wide_helper(helper, vec![lo, hi, unsigned], t));
                }
                let mut args = vec![];
                self.wide_arg(lo, hi, &mut args)?;
                Ok(vec![self.push(Inst::Call(f.into(), args, false), Some(t))])
            }
            ("fptosi" | "fptoui", false, true) => {
                let t = self.ty(v[0]);
                if self.wide_helpers() {
                    let x = if t == Type::F32 { self.cast(CastOp::FExt, v[0], Type::F64) } else { v[0] };
                    let unsigned = self.iconst(Type::I32, (op == "fptoui") as u64);
                    return Ok(self.wide_helper(Helper::FromF64, vec![x, unsigned], Type::I64));
                }
                let f = match (op, t) {
                    ("fptosi", Type::F32) => "__fixsfti",
                    ("fptosi", _) => "__fixdfti",
                    ("fptoui", Type::F32) => "__fixunssfti",
                    _ => "__fixunsdfti",
                };
                self.wide_call(f, v)
            }
            _ => err(format!("{op} from {} to {} is not supported", show(from), show(to))),
        }
    }

    /// The product of two `u128`, and whether it overflowed.
    fn u128_mulo(&mut self, x: &[Value], y: &[Value]) -> Result<(Vec<Value>, Value), Error> {
        let (al, ah) = Self::pair(x)?;
        let (bl, bh) = Self::pair(y)?;
        let z = self.iconst(Type::I64, 0);
        let lo = self.bin(BinOp::Mul, al, bl);
        let mid = self.mulhu(al, bl);
        let t1 = self.bin(BinOp::Mul, al, bh);
        let t1h = self.mulhu(al, bh);
        let t2 = self.bin(BinOp::Mul, ah, bl);
        let t2h = self.mulhu(ah, bl);
        let s1 = self.bin(BinOp::Add, mid, t1);
        let c1 = self.icmp(ICond::Ult, s1, mid);
        let hi = self.bin(BinOp::Add, s1, t2);
        let c2 = self.icmp(ICond::Ult, hi, s1);
        let anz = self.icmp(ICond::Ne, ah, z);
        let bnz = self.icmp(ICond::Ne, bh, z);
        let both = self.bin(BinOp::And, anz, bnz);
        let h1 = self.icmp(ICond::Ne, t1h, z);
        let h2 = self.icmp(ICond::Ne, t2h, z);
        let mut o = both;
        for f in [h1, h2, c1, c2] {
            o = self.bin(BinOp::Or, o, f);
        }
        Ok((vec![lo, hi], o))
    }

    /// The negation of an `i128`.
    fn neg128(&mut self, x: &[Value]) -> Result<Vec<Value>, Error> {
        let z = self.iconst(Type::I64, 0);
        self.i128_bin("sub", &[z, z], x)
    }

    pub(crate) fn i128_overflow(&mut self, base: &str, x: &[Value], y: &[Value]) -> Result<Vec<Value>, Error> {
        if base == "umul" {
            let (r, o) = self.u128_mulo(x, y)?;
            return Ok(vec![r[0], r[1], o]);
        }
        if base == "smul" {
            // The product of the magnitudes, then the sign.
            let z = self.iconst(Type::I64, 0);
            let xn = self.icmp(ICond::Slt, x[1], z);
            let yn = self.icmp(ICond::Slt, y[1], z);
            let nx = self.neg128(x)?;
            let ny = self.neg128(y)?;
            let ax: Vec<Value> = (0..2).map(|i| self.select(xn, nx[i], x[i])).collect();
            let ay: Vec<Value> = (0..2).map(|i| self.select(yn, ny[i], y[i])).collect();
            let (p, o) = self.u128_mulo(&ax, &ay)?;
            let neg = self.bin(BinOp::Xor, xn, yn);
            // The magnitude fits below 2^127, or is 2^127 for a negative result.
            let top = self.bin_k(BinOp::LShr, p[1], 63);
            let top = self.resize(top, Type::I8);
            let rest_nz = {
                let h = self.bin_k(BinOp::And, p[1], (1u64 << 63) - 1);
                let r = self.bin(BinOp::Or, h, p[0]);
                self.icmp(ICond::Ne, r, z)
            };
            let not_neg = self.not1(neg);
            let big = self.bin(BinOp::Or, not_neg, rest_nz);
            let too_big = self.bin(BinOp::And, top, big);
            let o = self.bin(BinOp::Or, o, too_big);
            let np = self.neg128(&p)?;
            let lo = self.select(neg, np[0], p[0]);
            let hi = self.select(neg, np[1], p[1]);
            return Ok(vec![lo, hi, o]);
        }
        let op = if matches!(base, "sadd" | "uadd") { "add" } else { "sub" };
        let r = self.i128_bin(op, x, y)?;
        let o = match base {
            "uadd" => self.i128_cmp("ult", &r, x)?,
            "usub" => self.i128_cmp("ult", x, y)?,
            _ => {
                let a = self.bin(BinOp::Xor, x[1], r[1]);
                let b =
                    if base == "sadd" { self.bin(BinOp::Xor, y[1], r[1]) } else { self.bin(BinOp::Xor, x[1], y[1]) };
                let both = self.bin(BinOp::And, a, b);
                let z = self.iconst(Type::I64, 0);
                self.icmp(ICond::Slt, both, z)
            }
        };
        let mut out = r;
        out.push(o);
        Ok(out)
    }

    /// `llvm.fptosi.sat` and `llvm.fptoui.sat` to `i128`: the conversion,
    /// then the bounds of the type past them, and 0 of a NaN. What the
    /// function of the library gives past the bounds is not looked at.
    fn i128_from_float(&mut self, signed: bool, from: &Ty, x: &Arg) -> Result<Vec<Value>, Error> {
        let x = self.arg1(x)?;
        let t = self.ty(x);
        if !matches!(t, Type::F32 | Type::F64) || !matches!(self.lay().resolve(from)?, Ty::Float | Ty::Double) {
            return err(format!("a conversion that saturates from {} to i128 is not supported", show(from)));
        }
        let op = if signed { "fptosi" } else { "fptoui" };
        let r = self.i128_convert(op, from, vec![x], &Ty::Int(128))?;
        let (low, high) = if signed { (i128::MIN, i128::MAX) } else { (0, u128::MAX as i128) };
        let words = |v: i128| [v as u64, (v >> 64) as u64];
        // The first float past the greatest integer, a power of two.
        let end = if signed { 2f64.powi(127) } else { 2f64.powi(128) };
        // `f32` has no 2^128: every finite one is below, and infinity is not.
        let above = if t == Type::F32 && !signed {
            let greatest = self.fconst(t, f64::from(f32::MAX));
            self.fcmp(FCond::Gt, x, greatest)
        } else {
            let end = self.fconst(t, end);
            self.fcmp(FCond::Ge, x, end)
        };
        let start = self.fconst(t, if signed { -end } else { 0.0 });
        let below = self.fcmp(FCond::Lt, x, start);
        let ordered = self.fcmp(FCond::Eq, x, x);
        let zero = self.iconst(Type::I64, 0);
        let mut out = vec![];
        for (i, v) in r.into_iter().enumerate() {
            let (max, min) = (self.iconst(Type::I64, words(high)[i]), self.iconst(Type::I64, words(low)[i]));
            let v = self.select(above, max, v);
            let v = self.select(below, min, v);
            out.push(self.select(ordered, v, zero));
        }
        Ok(out)
    }

    /// `llvm.uadd.sat` and the others on `i128`: the result, or the bound
    /// it went past.
    fn i128_saturated(&mut self, base: &str, x: &[Value], y: &[Value]) -> Result<Vec<Value>, Error> {
        let r = self.i128_overflow(base, x, y)?;
        let bound = match base {
            "uadd" => [self.iconst(Type::I64, u64::MAX); 2],
            "usub" => [self.iconst(Type::I64, 0); 2],
            // On the side of the sign of `x`: what is added has the same,
            // what is subtracted the opposite.
            _ => {
                let sign = self.bin_k(BinOp::AShr, x[1], 63);
                [self.bin_k(BinOp::Xor, sign, u64::MAX), self.bin_k(BinOp::Xor, sign, u64::MAX >> 1)]
            }
        };
        Ok((0..2).map(|i| self.select(r[2], bound[i], r[i])).collect())
    }
}
