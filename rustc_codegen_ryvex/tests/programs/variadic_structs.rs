//! Structures passed as variable arguments to a C function
//! (`variadic_structs.c`, compiled by clang and linked with the program),
//! which reads them with `va_arg`: of two, three and five `f32`, of two
//! `f64`, of an integer and a float, of 24 bytes, between integers and
//! doubles, in the registers and on the stack.
use std::ffi::c_int;

#[repr(C)]
#[derive(Clone, Copy)]
struct F2 {
    a: f32,
    b: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct F3 {
    a: f32,
    b: f32,
    c: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct F5 {
    a: f32,
    b: f32,
    c: f32,
    d: f32,
    e: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct D2 {
    a: f64,
    b: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Mixed {
    i: c_int,
    f: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct L3 {
    a: i64,
    b: i64,
    c: i64,
}

unsafe extern "C" {
    fn variadic_sum(n: c_int, ...) -> u64;
    fn variadic_after(named: F3, n: c_int, ...) -> u64;
}

fn main() {
    let x = F3 { a: 1.5, b: 2.25, c: -3.5 };
    let y = F2 { a: 4.5, b: 5.75 };
    let z = F5 { a: 0.5, b: 1.0, c: 1.5, d: 2.0, e: 2.5 };
    let w = D2 { a: 6.25, b: 7.5 };
    let m = Mixed { i: -9, f: 0.75 };
    let l = L3 { a: 1, b: -2, c: 3 };
    unsafe {
        println!("{}", variadic_sum(1, 3, x));
        println!("{}", variadic_sum(1, 2, y));
        println!("{}", variadic_sum(1, 5, z));
        println!("{}", variadic_sum(1, 4, w));
        println!("{}", variadic_sum(1, 6, m));
        println!("{}", variadic_sum(1, 7, l));
        println!("{}", variadic_sum(3, 1, 9.75f64, 3, x, 0, 42));
        // The five floats of `z` across the last registers and the stack.
        println!("{}", variadic_sum(4, 3, x, 2, y, 5, z, 1, 1.25f64));
        println!("{}", variadic_sum(7, 4, w, 3, x, 4, w, 5, z, 2, y, 6, m, 0, 3));
        // Thirteen doubles first: every float register is taken.
        println!(
            "{}",
            variadic_sum(9, 1, 1.0f64, 1, 2.0f64, 1, 3.0f64, 1, 4.0f64, 1, 5.0f64, 1, 6.0f64, 3, x, 5, z, 2, y)
        );
        println!("{}", variadic_sum(4, 7, l, 3, x, 7, l, 2, y));
        println!("{}", variadic_after(x, 2, x, 5, y_as_f3(y), 6));
        println!("{}", variadic_after(y_as_f3(y), 3, x, 1, x, 2, x, 3));
    }
}

fn y_as_f3(y: F2) -> F3 {
    F3 { a: y.a, b: y.b, c: y.a + y.b }
}
