#![no_std]
#![no_main]
use core::arch::asm;
extern "C" { fn printf(f: *const u8, ...) -> i32; }
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
#[cfg(target_arch = "x86_64")]
fn all() -> u32 {
    let mut bad = 0;
    let mut check = |ok: bool, n: u32| if !ok { unsafe { printf(b"check %d\n\0".as_ptr(), n); } bad += 1 };
    let mut x: u64 = 3;
    unsafe { asm!("add {0}, {1}", inout(reg) x, in(reg) 4u64) };
    check(x == 7, 1);
    let y: u64;
    unsafe { asm!("lea {o}, [{a} + {b}*2 + 5]", o = out(reg) y, a = in(reg) x, b = in(reg) 10u64, options(pure, nomem, nostack)) };
    check(y == 32, 2);
    let (a, b, c, d): (u32, u32, u32, u32);
    unsafe { asm!("push rbx", "cpuid", "mov {0:e}, ebx", "pop rbx", out(reg) b, inout("eax") 0 => a, inout("ecx") 0 => c, out("edx") d) };
    check(a > 0 && b | c | d != 0, 3);
    let s = b"hello\n"; let r: isize;
    unsafe { asm!("syscall", inlateout("rax") 1isize => r, in("rdi") 1, in("rsi") s.as_ptr(), in("rdx") s.len(), out("rcx") _, out("r11") _, options(nostack)) };
    check(r == 6, 4);
    let mut f = 2.0f64;
    unsafe { asm!("mulsd {0}, {1}", inout(xmm_reg) f, in(xmm_reg) 1.5f64) };
    check(f == 3.0, 5);
    let v = core::hint::black_box(9u32);
    let z: u8;
    unsafe { asm!("cmp {0:e}, {k}", "sete {1}", in(reg) v, out(reg_byte) z, k = const 9) };
    check(z == 1, 6);
    extern "C" fn twice(x: u64) -> u64 { x * 2 }
    let t: u64;
    unsafe { asm!("call {f}", f = sym twice, in("rdi") 21u64, out("rax") t, clobber_abi("C")) };
    check(t == 42, 7);
    let mut n = 0u32;
    unsafe { asm!("2:", "inc {0:e}", "cmp {0:e}, 10", "jne 2b", inout(reg) n) };
    check(n == 10, 8);
    let mut m = [1u32, 2, 3, 4];
    unsafe { asm!("movdqu {v}, [{p}]", "paddd {v}, {v}", "movdqu [{p}], {v}", v = out(xmm_reg) _, p = in(reg) &mut m) };
    check(m == [2, 4, 6, 8], 9);
    let w: u16;
    unsafe { asm!("mov {0:x}, 0x1234", "xchg {0:l}, {0:h}", out(reg_abcd) w) };
    check(w == 0x3412, 10);
    bad
}
#[cfg(target_arch = "riscv64")]
fn all() -> u32 {
    let mut bad = 0;
    let mut check = |ok: bool, n: u32| if !ok { unsafe { printf(b"check %d\n\0".as_ptr(), n); } bad += 1 };
    let mut x: u64 = 3;
    unsafe { asm!("add {0}, {0}, {1}", inout(reg) x, in(reg) 4u64) };
    check(x == 7, 1);
    let s = b"hello\n"; let r: isize;
    unsafe { asm!("ecall", in("a7") 64, inlateout("a0") 1isize => r, in("a1") s.as_ptr(), in("a2") s.len(), options(nostack)) };
    check(r == 6, 2);
    let mut f = 2.0f64;
    unsafe { asm!("fmul.d {0}, {0}, {1}", inout(freg) f, in(freg) 1.5f64) };
    check(f == 3.0, 3);
    extern "C" fn twice(x: u64) -> u64 { x * 2 }
    let t: u64;
    unsafe { asm!("call {f}", f = sym twice, inout("a0") 21u64 => t, clobber_abi("C")) };
    check(t == 42, 4);
    let c: u64;
    unsafe { asm!("rdtime {}", out(reg) c, options(nomem, nostack)) };
    check(c != 0, 5);
    let mut n = 0u32;
    unsafe { asm!("2:", "addiw {0}, {0}, 1", "li {t}, {last}", "bne {0}, {t}, 2b", inout(reg) n, t = out(reg) _, last = const 10) };
    check(n == 10, 6);
    let mut m = [1u32, 2];
    unsafe { asm!("amoadd.w.aqrl {0}, {1}, ({2})", out(reg) n, in(reg) 5, in(reg) &mut m[1]) };
    check(n == 2 && m == [1, 7], 7);
    core::hint::spin_loop();
    let b: u8;
    unsafe { asm!("li {}, 0x1ff", out(reg) b) };
    check(b == 255, 8);
    bad
}
#[cfg(target_arch = "aarch64")]
fn all() -> u32 {
    let mut bad = 0;
    let mut check = |ok: bool, n: u32| if !ok { unsafe { printf(b"check %d\n\0".as_ptr(), n); } bad += 1 };
    let mut x: u64 = 3;
    unsafe { asm!("add {0}, {0}, {1}", inout(reg) x, in(reg) 4u64) };
    check(x == 7, 1);
    let s = b"hello\n"; let r: isize;
    unsafe { asm!("svc 0", in("x8") 64, inlateout("x0") 1isize => r, in("x1") s.as_ptr(), in("x2") s.len(), options(nostack)) };
    check(r == 6, 2);
    let mut f = 2.0f64;
    unsafe { asm!("fmul {0:d}, {0:d}, {1:d}", inout(vreg) f, in(vreg) 1.5f64) };
    check(f == 3.0, 3);
    extern "C" fn twice(x: u64) -> u64 { x * 2 }
    let t: u64;
    unsafe { asm!("bl {f}", f = sym twice, inout("x0") 21u64 => t, clobber_abi("C")) };
    check(t == 42, 4);
    let c: u64;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) c, options(nomem, nostack)) };
    check(c != 0, 5);
    let mut m = [1u32, 2, 3, 4];
    unsafe { asm!("ld1 {{{v}.4s}}, [{p}]", "add {v}.4s, {v}.4s, {v}.4s", "str {v:q}, [{p}]", v = out(vreg) _, p = in(reg) &mut m) };
    check(m == [2, 4, 6, 8], 6);
    let mut n = 0u32;
    unsafe { asm!("2:", "add {0:w}, {0:w}, #1", "cmp {0:w}, #10", "b.ne 2b", inout(reg) n) };
    check(n == 10, 7);
    bad
}
#[no_mangle]
pub extern "C" fn main() -> i32 { let n = all(); unsafe { printf(b"%d bad\n\0".as_ptr(), n) }; n as i32 }
