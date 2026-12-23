//! Symbols the linker chooses: weak definitions, and symbols of the C
//! library that may be absent.
#![feature(linkage)]

use std::ffi::c_void;

unsafe extern "C" {
    #[linkage = "extern_weak"]
    static getpid: *const c_void;
    #[linkage = "extern_weak"]
    static ryvex_nothing_defines_this: *const c_void;
}

#[linkage = "weak"]
#[unsafe(no_mangle)]
extern "C" fn ryvex_weak_default(x: i32) -> i32 {
    x + 1
}

#[linkage = "weak"]
#[unsafe(no_mangle)]
static ryvex_weak_number: i32 = 41;

#[linkage = "linkonce_odr"]
#[inline(never)]
fn shared(x: i32) -> i32 {
    x * 2
}

fn main() {
    let (there, absent) = unsafe { (!getpid.is_null(), ryvex_nothing_defines_this.is_null()) };
    println!("getpid is there: {there}, the other is absent: {absent}");
    if there {
        let process: extern "C" fn() -> i32 = unsafe { std::mem::transmute(getpid) };
        println!("the same process: {}", process() == std::process::id() as i32);
    }
    println!("{} {} {}", ryvex_weak_default(1), ryvex_weak_number + 1, shared(21));
}
