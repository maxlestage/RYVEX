// `asm!` in functions: the classes of registers and their modifiers, the
// registers with a name, what is read and written, early and late, the
// constants and the symbols, the clobbers of an ABI, memory, the labels of
// the program, and the instructions that never return. RYVEX has no
// assembler for the last processors, where nothing is run.

#![feature(asm_goto_with_outputs)]

#[cfg(target_arch = "x86_64")]
mod run {
    use std::arch::asm;
    use std::arch::x86_64::*;
    use std::hint::black_box;
    use std::mem::MaybeUninit;

    fn add(a: u64, b: u64) -> u64 {
        let c: u64;
        unsafe { asm!("lea {}, [{} + {}]", out(reg) c, in(reg) a, in(reg) b, options(pure, nomem, nostack)) };
        c
    }

    /// Two outputs of one instruction, in the registers it names.
    fn product(a: u64, b: u64) -> (u64, u64) {
        let (lo, hi);
        unsafe { asm!("mul {}", in(reg) a, inout("rax") b => lo, out("rdx") hi, options(pure, nomem)) };
        (lo, hi)
    }

    fn sizes(x: u32, y: u16, z: u8) -> (u32, u16, u8, u64) {
        let (mut a, mut b, mut c) = (x, y, z);
        let whole: u64;
        unsafe {
            asm!("add {0:e}, 1", "add {1:x}, 2", "add {2}, 3", "movzx {3:e}, {4:l}",
                inout(reg) a, inout(reg) b, inout(reg_byte) c, lateout(reg) whole, in(reg_abcd) x);
        }
        (a, b, c, whole)
    }

    fn high(x: u32) -> u32 {
        let y: u32;
        unsafe { asm!("movzx {1:e}, {0:h}", in(reg_abcd) x, out(reg_abcd) y) };
        y
    }

    /// Early outputs share no register with the inputs; `%` and braces in
    /// the text of AT&T.
    fn att(a: i64, b: i64) -> i64 {
        let r: i64;
        unsafe { asm!("movq ${n}, {r}\n\taddq {a}, {r}; imulq {b}, {r} # {{%rax}}", a = in(reg) a, b = in(reg) b,
            r = out(reg) r, n = const 3 - 5, options(att_syntax)) };
        r
    }

    extern "C" fn callee(a: u64, b: u64) -> u64 {
        black_box(a) * 10 + b
    }
    static TABLE: [u32; 4] = [10, 20, 30, 40];

    /// A call from the text: everything the convention lets it change is.
    fn calls(a: u64, b: u64) -> u64 {
        let keep = [black_box(1.5f64), black_box(2.5), black_box(3.5)];
        let r: u64;
        unsafe { asm!("call {f}", f = sym callee, in("rdi") a, in("rsi") b, lateout("rax") r, clobber_abi("C")) };
        r + (keep[0] * keep[1] * keep[2] * 8.0) as u64
    }

    fn symbol(i: usize) -> u32 {
        let r: u32;
        unsafe { asm!("lea {t}, [rip + {table}]", "mov {r:e}, [{t} + 4 * {i}]", t = out(reg) _, table = sym TABLE,
            i = in(reg) i, r = lateout(reg) r) };
        r
    }

    fn vectors(x: f32, y: f64) -> (f32, f64, [i32; 4]) {
        let (mut a, b): (f32, f64) = (x, y);
        let c: f64;
        let v: __m128i;
        unsafe {
            asm!("addss {0}, {0}", inout(xmm_reg) a);
            asm!("movapd {0}, {1}", "mulsd {0:x}, {0:x}", out(xmm_reg) c, in(xmm_reg) b);
            let w = _mm_set_epi32(4, 3, 2, 1);
            asm!("pshufd {0}, {1}, 0x1b", "paddd {0}, xmm7", lateout(xmm_reg) v, in(xmm_reg) w, in("xmm7") w);
            (a, c, std::mem::transmute(v))
        }
    }

    fn memory(p: &mut [u64; 3]) -> MaybeUninit<u64> {
        let r: MaybeUninit<u64>;
        unsafe {
            asm!("mov {r}, qword ptr [{p}]", "xchg qword ptr [{p} + 8], {r}", "mov [{p} + 16], {r}", p = in(reg) p, r = out(reg) r);
        }
        r
    }

    /// The text goes to one of two blocks, with an output.
    fn labels(x: u32) -> &'static str {
        let seen: u32;
        unsafe {
            asm!("lea {1:e}, [{0:e} + 1]", "cmp {0:e}, 5", "je {2}", "ja {3}", in(reg) x, out(reg) seen,
                label { return if seen == 6 { "five" } else { "wrong" } },
                label { return "more" });
        }
        if seen == x + 1 { "less" } else { "wrong" }
    }

    fn text(s: &[u8]) -> usize {
        let n: usize;
        unsafe {
            asm!("2:", "cmp byte ptr [{p} + {n}], 0", "je 3f", "inc {n}", "jmp 2b", "3:", p = in(reg) s.as_ptr(),
                n = inout(reg) 0usize => n, options(readonly, nostack));
        }
        n
    }

    fn leaves(code: i32) -> ! {
        unsafe { asm!("syscall", in("rax") 231, in("rdi") code, options(noreturn, nostack)) }
    }

    pub fn main() {
        println!("{} {:?}", add(black_box(40), 2), product(black_box(u64::MAX), 3));
        println!("{:?} {}", sizes(black_box(0x1ff), 65535, 254), high(black_box(0x1234)));
        println!("{} {} {}", att(black_box(10), 7), calls(black_box(4), 2), symbol(black_box(2)));
        println!("{:?}", vectors(black_box(1.25), black_box(3.0)));
        let mut m = [1, 2, 3];
        println!("{} {:?}", unsafe { memory(black_box(&mut m)).assume_init() }, m);
        println!("{} {} {}", labels(black_box(1)), labels(black_box(5)), labels(black_box(9)));
        println!("{}", text(black_box(b"some text\0")));
        let mut flags: u64;
        unsafe { asm!("pushfq", "pop {}", out(reg) flags) };
        flags |= 2;
        println!("{}", flags & 2);
        // The standard library has `asm!` of its own there.
        #[allow(unused_unsafe)]
        let id = unsafe { __cpuid(0) };
        println!("{} {:x} {:x} {:x}", id.eax, id.ebx, id.ecx, id.edx);
        leaves(black_box(7));
    }
}

#[cfg(target_arch = "aarch64")]
mod run {
    use std::arch::aarch64::*;
    use std::arch::asm;
    use std::hint::black_box;

    extern "C" fn callee(a: u64, b: u64) -> u64 {
        black_box(a) * 10 + b
    }
    static TABLE: [u32; 4] = [10, 20, 30, 40];

    fn labels(x: u32) -> &'static str {
        let seen: u32;
        unsafe {
            asm!("add {1:w}, {0:w}, #1", "cmp {0:w}, #5", "b.eq {2}", "b.hi {3}", in(reg) x, out(reg) seen,
                label { return if seen == 6 { "five" } else { "wrong" } },
                label { return "more" });
        }
        if seen == x + 1 { "less" } else { "wrong" }
    }

    pub fn main() {
        let (a, b, c): (u64, u32, u32);
        let (x, y) = (black_box(40u64), black_box(7u32));
        unsafe {
            asm!("add {}, {}, #{}", out(reg) a, in(reg) x, const 2, options(pure, nomem, nostack));
            asm!("mul {0:w}, {1:w}, {1:w}", "sub {0:w}, {0:w}, w9", out(reg) b, in(reg) y, in("x9") 5u64);
            asm!("adrp {t}, {table}", "add {t}, {t}, :lo12:{table}", "ldr {r:w}, [{t}, #8]", t = out(reg) _,
                table = sym TABLE, r = lateout(reg) c);
        }
        println!("{a} {b} {c}");
        let r: u64;
        let keep = [black_box(1.5f64), black_box(2.5), black_box(3.5)];
        unsafe { asm!("bl {f}", f = sym callee, inlateout("x0") x => r, in("x1") 2u64, clobber_abi("C")) };
        println!("{r} {}", keep[0] * keep[1] * keep[2]);
        let (mut f, d): (f32, f64) = (black_box(1.25), black_box(3.0));
        let e: f64;
        let v: uint32x4_t;
        unsafe {
            asm!("fadd {0:s}, {0:s}, {0:s}", inout(vreg) f);
            asm!("fmul {0:d}, {1:d}, {1:d}", out(vreg) e, in(vreg) d);
            let w = vld1q_u32(TABLE.as_ptr());
            asm!("rev64 {0:v}.4s, {1:v}.4s", "mul {0:v}.4s, {0:v}.4s, {1:v}.s[1]", out(vreg) v, in(vreg_low16) w);
            println!("{f} {e} {:?}", std::mem::transmute::<_, [u32; 4]>(v));
        }
        println!("{} {} {}", labels(black_box(1)), labels(black_box(5)), labels(black_box(9)));
        unsafe { asm!("svc #0", in("x8") 94, in("x0") black_box(7), options(noreturn, nostack)) }
    }
}

#[cfg(target_arch = "riscv64")]
mod run {
    use std::arch::asm;
    use std::hint::black_box;

    extern "C" fn callee(a: u64, b: u64) -> u64 {
        black_box(a) * 10 + b
    }
    static TABLE: [u32; 4] = [10, 20, 30, 40];

    fn labels(x: u32) -> &'static str {
        let seen: u32;
        unsafe {
            asm!("addiw {1}, {0}, 1", "li t0, 5", "beq {0}, t0, {2}", "bgtu {0}, t0, {3}", in(reg) x, out(reg) seen,
                label { return if seen == 6 { "five" } else { "wrong" } },
                label { return "more" }, out("t0") _);
        }
        if seen == x + 1 { "less" } else { "wrong" }
    }

    pub fn main() {
        let (a, b, c): (u64, u32, u32);
        let (x, y) = (black_box(40u64), black_box(7u32));
        unsafe {
            asm!("addi {}, {}, {}", out(reg) a, in(reg) x, const 2, options(pure, nomem, nostack));
            asm!("mulw {0}, {1}, {1}", "subw {0}, {0}, t3", out(reg) b, in(reg) y, in("t3") 5u64);
            asm!("la {t}, {table}", "lw {r}, 8({t})", t = out(reg) _, table = sym TABLE, r = lateout(reg) c);
        }
        println!("{a} {b} {c}");
        let r: u64;
        let keep = [black_box(1.5f64), black_box(2.5), black_box(3.5)];
        unsafe { asm!("call {f}", f = sym callee, inlateout("a0") x => r, in("a1") 2u64, clobber_abi("C")) };
        println!("{r} {}", keep[0] * keep[1] * keep[2]);
        let (mut f, d): (f32, f64) = (black_box(1.25), black_box(3.0));
        let e: f64;
        unsafe {
            asm!("fadd.s {0}, {0}, {0}", inout(freg) f);
            asm!("fmul.d {0}, {1}, {1}", out(freg) e, in(freg) d);
        }
        println!("{f} {e}");
        println!("{} {} {}", labels(black_box(1)), labels(black_box(5)), labels(black_box(9)));
        unsafe { asm!("ecall", in("a7") 94, in("a0") black_box(7), options(noreturn, nostack)) }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
mod run {
    pub fn main() {}
}

fn main() {
    run::main();
}
