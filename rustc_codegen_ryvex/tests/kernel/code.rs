#![no_std]
//! What tests/kernel.sh compiles for a target without a system.

use core::ptr::{read_volatile, write_volatile};

#[unsafe(no_mangle)]
pub extern "C" fn copy(a: &mut [u64; 9], b: &[u64; 9]) {
    *a = *b;
}

#[unsafe(no_mangle)]
pub extern "C" fn ones(a: &mut [u32; 64]) {
    for x in a.iter_mut() {
        *x = x.wrapping_add(1);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn leaf(n: i64) -> i64 {
    let mut t = [0i64; 8];
    let mut s = 0;
    for i in 0..8 {
        unsafe { write_volatile(&mut t[i], n + i as i64) };
    }
    for x in &t {
        s += unsafe { read_volatile(x) };
    }
    s
}

#[unsafe(no_mangle)]
pub extern "C" fn large(f: extern "C" fn(*mut u8)) {
    let mut t = [0u8; 20000];
    f(t.as_mut_ptr());
}
