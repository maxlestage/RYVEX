//! Milestone 1: no standard library, `main` called by the C runtime.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[link(name = "c")]
unsafe extern "C" {
    fn write(fd: i32, buf: *const u8, len: usize) -> isize;
}

fn print(s: &[u8]) {
    unsafe {
        write(1, s.as_ptr(), s.len());
    }
}

fn print_num(mut n: i64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = n < 0;
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    }
    while n != 0 {
        let d = (n % 10).unsigned_abs() as u8;
        i -= 1;
        buf[i] = b'0' + d;
        n /= 10;
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    print(&buf[i..]);
}

fn println_num(label: &[u8], n: i64) {
    print(label);
    print_num(n);
    print(b"\n");
}

#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

impl Point {
    fn dist2(&self, o: &Point) -> i32 {
        let dx = self.x - o.x;
        let dy = self.y - o.y;
        dx * dx + dy * dy
    }
}

enum Shape {
    Circle { r: u32 },
    Rect(u32, u32),
    Empty,
}

fn area(s: &Shape) -> u32 {
    match s {
        Shape::Circle { r } => 3 * r * r,
        Shape::Rect(w, h) => w * h,
        Shape::Empty => 0,
    }
}

fn fib(n: u64) -> u64 {
    if n < 2 { n } else { fib(n - 1) + fib(n - 2) }
}

fn sum(xs: &[i64]) -> i64 {
    let mut s = 0;
    for x in xs {
        s += *x;
    }
    s
}

fn find(xs: &[u8], b: u8) -> Option<usize> {
    let mut i = 0;
    while i < xs.len() {
        if xs[i] == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn big(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
    a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> i32 {
    print(b"Hello from RYVEX (no_std)\n");
    println_num(b"fib(20) = ", fib(20) as i64);
    let a = Point { x: 1, y: 2 };
    let b = Point { x: 4, y: 6 };
    println_num(b"dist2 = ", a.dist2(&b) as i64);
    let shapes = [Shape::Circle { r: 3 }, Shape::Rect(4, 5), Shape::Empty];
    let mut total = 0;
    for s in shapes.iter() {
        total += area(s);
    }
    println_num(b"areas = ", total as i64);
    let xs = [1i64, -2, 3, -4, 5, 600];
    println_num(b"sum = ", sum(&xs));
    println_num(b"sum[1..4] = ", sum(&xs[1..4]));
    match find(b"hello", b'l') {
        Some(i) => println_num(b"found at ", i as i64),
        None => print(b"not found\n"),
    }
    if find(b"hello", b'z').is_none() {
        print(b"z not found\n");
    }
    println_num(b"big = ", big(1, 2, 3, 4, 5, 6, 7, 8) as i64);
    let mut acc: u32 = 1;
    for i in 1..=10u32 {
        acc = acc.wrapping_mul(i).rotate_left(3) ^ i;
    }
    println_num(b"acc = ", acc as i64);
    println_num(b"neg = ", -12345);
    let f = 2.5f64 * 4.0;
    println_num(b"float = ", f as i64);
    42
}

/// `core` is built with unwinding tables that name this symbol; with
/// `panic=abort` it is never called.
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print(b"panic!\n");
    loop {}
}
