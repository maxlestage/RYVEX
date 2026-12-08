//! A program without the standard library, whose LLVM IR rustc writes and
//! RYVEX imports: traits, generics, enums, slices, closures, u128.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { abort() }
}

/// Never called with panic=abort; the linker of rustc wants it all the same.
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

unsafe extern "C" {
    fn putchar(c: i32) -> i32;
    fn abort() -> !;
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}

fn out(s: &[u8]) {
    for &b in s {
        unsafe { putchar(b as i32) };
    }
}

fn out_u128(mut x: u128) {
    let mut buf = [0u8; 40];
    let mut n = 0;
    loop {
        buf[n] = b'0' + (x % 10) as u8;
        n += 1;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        unsafe { putchar(buf[n] as i32) };
    }
}

fn out_i64(x: i64) {
    if x < 0 {
        out(b"-");
    }
    out_u128(x.unsigned_abs() as u128);
}

fn line(label: &[u8], x: i64) {
    out(label);
    out(b" ");
    out_i64(x);
    out(b"\n");
}

trait Shape {
    fn area(&self) -> f64;
    fn sides(&self) -> u32 {
        0
    }
}

struct Rect {
    w: f64,
    h: f64,
}

struct Tri {
    base: f64,
    height: f64,
}

impl Shape for Rect {
    fn area(&self) -> f64 {
        self.w * self.h
    }
    fn sides(&self) -> u32 {
        4
    }
}

impl Shape for Tri {
    fn area(&self) -> f64 {
        self.base * self.height / 2.0
    }
    fn sides(&self) -> u32 {
        3
    }
}

#[derive(Clone, Copy)]
enum Op {
    Push(i64),
    Add,
    Mul,
    Neg,
    Dup,
}

fn eval(ops: &[Op]) -> Option<i64> {
    let mut stack = [0i64; 16];
    let mut sp = 0usize;
    for op in ops {
        match *op {
            Op::Push(x) => {
                *stack.get_mut(sp)? = x;
                sp += 1;
            }
            Op::Add | Op::Mul => {
                if sp < 2 {
                    return None;
                }
                let (a, b) = (stack[sp - 2], stack[sp - 1]);
                sp -= 1;
                stack[sp - 1] = if let Op::Add = op { a.wrapping_add(b) } else { a.wrapping_mul(b) };
            }
            Op::Neg => *stack.get_mut(sp.checked_sub(1)?)? = stack[sp - 1].wrapping_neg(),
            Op::Dup => {
                let top = *stack.get(sp.checked_sub(1)?)?;
                *stack.get_mut(sp)? = top;
                sp += 1;
            }
        }
    }
    if sp == 1 { Some(stack[0]) } else { None }
}

fn largest<T: PartialOrd + Copy>(v: &[T]) -> Option<T> {
    let mut it = v.iter();
    let mut m = *it.next()?;
    for &x in it {
        if x > m {
            m = x;
        }
    }
    Some(m)
}

fn insertion_sort<T: PartialOrd + Copy>(v: &mut [T]) {
    for i in 1..v.len() {
        let x = v[i];
        let mut j = i;
        while j > 0 && v[j - 1] > x {
            v[j] = v[j - 1];
            j -= 1;
        }
        v[j] = x;
    }
}

struct Heap {
    ptr: *mut u64,
    len: usize,
}

impl Heap {
    fn new(len: usize) -> Heap {
        let ptr = unsafe { malloc(len * 8) } as *mut u64;
        Heap { ptr, len }
    }
    fn slice(&mut self) -> &mut [u64] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        unsafe { free(self.ptr as *mut u8) };
        out(b"freed\n");
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: i32, _argv: *const *const u8) -> i32 {
    let shapes: [&dyn Shape; 3] = [&Rect { w: 3.0, h: 4.5 }, &Tri { base: 6.0, height: 2.0 }, &Rect { w: 1.0, h: 1.0 }];
    let total: f64 = shapes.iter().map(|s| s.area()).sum();
    let sides: u32 = shapes.iter().map(|s| s.sides()).sum();
    line(b"area*100", (total * 100.0) as i64);
    line(b"sides", sides as i64);
    let prog = [Op::Push(6), Op::Dup, Op::Mul, Op::Push(argc as i64 + 4), Op::Add, Op::Neg];
    line(b"eval", eval(&prog).unwrap_or(-1));
    line(b"bad", eval(&[Op::Add]).unwrap_or(-1));
    let mut v = [17i32, -3, 99, 4, 0, 42, -77, 8];
    insertion_sort(&mut v);
    for x in v {
        out_i64(x as i64);
        out(b" ");
    }
    out(b"\n");
    line(b"largest", largest(&v).unwrap_or(0) as i64);
    let mut words = [b"pear".as_slice(), b"apple", b"fig"];
    words.sort_unstable();
    for w in words {
        out(w);
        out(b" ");
    }
    out(b"\n");
    let fact: u128 = (1..=30u128).product();
    out_u128(fact);
    out(b"\n");
    let evens = (0..50u64).filter(|x| x % 2 == 0).map(|x| x * x).fold(0u64, |a, b| a.wrapping_add(b));
    line(b"evens", evens as i64);
    let mut h = Heap::new(10);
    for (i, x) in h.slice().iter_mut().enumerate() {
        *x = (i as u64 + 1) * 3;
    }
    let hs: u64 = h.slice().iter().sum();
    line(b"heap", hs as i64);
    drop(h);
    (evens % 256) as i32
}
