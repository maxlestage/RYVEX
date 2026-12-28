#![no_std]
#![cfg_attr(not(host), feature(abi_x86_interrupt))]
#![allow(unexpected_cfgs, non_upper_case_globals, static_mut_refs)]
//! What tests/kernel.sh compiles for a target without a system, and the
//! functions that crates/ryvex-cli/tests/asm/interrupt.c calls as the
//! processor does.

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

#[cfg(not(host))]
mod interruptions {
    use super::*;

    /// What the processor pushes.
    #[repr(C)]
    pub struct Frame {
        ip: u64,
        cs: u64,
        flags: u64,
        sp: u64,
        ss: u64,
    }

    #[unsafe(no_mangle)]
    pub static mut seen: [u64; 4] = [0; 4];

    static mut CALLS: u64 = 0;

    unsafe extern "C" {
        /// Changes the registers a function may change.
        fn work(code: u64) -> i32;
    }

    extern "x86-interrupt" fn plain(mut frame: Frame) {
        unsafe {
            CALLS += 1;
            seen[0] = frame.ip;
            CALLS += work(0) as u64;
            write_volatile(&mut frame.flags, frame.flags | 1);
        }
    }

    extern "x86-interrupt" fn coded(frame: Frame, code: u64) {
        unsafe {
            seen[1] = frame.ip;
            seen[2] = code;
            CALLS += work(code) as u64;
            seen[3] = CALLS + 1;
        }
    }

    extern "x86-interrupt" fn nothing(_: Frame) {}

    /// The functions as a table of the interruptions has them.
    #[repr(C)]
    pub struct Table(
        extern "x86-interrupt" fn(Frame),
        extern "x86-interrupt" fn(Frame, u64),
        extern "x86-interrupt" fn(Frame),
    );

    #[unsafe(no_mangle)]
    pub static table: Table = Table(plain, coded, nothing);
}
