//! A `#![no_std]` Rust program compiled by rustc for `wasm32-unknown-unknown`
//! (with an allocator on `memory.grow`, `alloc` collections, trait objects,
//! 128-bit integers and float formatting), then to native code by RYVEX. It
//! must print and return what the same program compiled natively with std
//! gives, and what Node.js gives.
//!
//! Skipped, with a message, when the wasm32 target of rustc is not installed.

mod common;

use common::*;
use ryvex_codegen::Arch;
use ryvex_wasm_import::{Options, import};
use std::process::Command;

const PROGRAM: &str = r#"
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

#[cfg(target_arch = "wasm32")]
mod sys {
    #[repr(C)]
    struct Iov { buf: *const u8, len: usize }
    #[link(wasm_import_module = "wasi_snapshot_preview1")]
    unsafe extern "C" {
        fn fd_write(fd: i32, iovs: *const Iov, n: i32, written: *mut i32) -> i32;
    }
    pub fn out(s: &[u8]) {
        let v = Iov { buf: s.as_ptr(), len: s.len() };
        let mut w = 0;
        unsafe { fd_write(1, &v, 1, &mut w) };
    }
    struct Bump;
    static mut NEXT: usize = 0;
    static mut END: usize = 0;
    unsafe impl core::alloc::GlobalAlloc for Bump {
        unsafe fn alloc(&self, l: core::alloc::Layout) -> *mut u8 {
            unsafe {
                if NEXT == 0 {
                    NEXT = core::arch::wasm32::memory_size(0) * 65536;
                    END = NEXT;
                }
                let at = (NEXT + l.align() - 1) & !(l.align() - 1);
                let end = at + l.size();
                while end > END {
                    if core::arch::wasm32::memory_grow(0, 1) == usize::MAX {
                        return core::ptr::null_mut();
                    }
                    END += 65536;
                }
                NEXT = end;
                at as *mut u8
            }
        }
        unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
    }
    #[global_allocator]
    static A: Bump = Bump;
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo) -> ! {
        core::arch::wasm32::unreachable()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod sys {
    pub fn out(s: &[u8]) {
        use std::io::Write;
        std::io::stdout().write_all(s).unwrap();
    }
}

trait Shape {
    fn area(&self) -> f64;
    fn name(&self) -> &'static str;
}
struct Circle(f64);
struct Rect(f64, f64);
impl Shape for Circle {
    fn area(&self) -> f64 { 3.141592653589793 * self.0 * self.0 }
    fn name(&self) -> &'static str { "circle" }
}
impl Shape for Rect {
    fn area(&self) -> f64 { self.0 * self.1 }
    fn name(&self) -> &'static str { "rect" }
}

fn run() -> i32 {
    let mut s = String::new();
    let mut v: Vec<u64> = (0..5000u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40).collect();
    v.sort_unstable();
    v.dedup();
    writeln!(s, "{} {} {} {}", v.len(), v[0], v[v.len() / 2], v[v.len() - 1]).unwrap();
    let mut m = BTreeMap::new();
    for w in "the quick brown fox jumps over the lazy dog and the end of the fox".split(' ') {
        *m.entry(w).or_insert(0u32) += 1;
    }
    for (k, c) in &m {
        write!(s, "{k}={c} ").unwrap();
    }
    s.push('\n');
    let shapes: Vec<Box<dyn Shape>> = vec![Box::new(Circle(1.5)), Box::new(Rect(2.0, 3.25)), Box::new(Circle(0.1))];
    for sh in &shapes {
        writeln!(s, "{} {:.4}", sh.name(), sh.area()).unwrap();
    }
    let x: u128 = 0xdead_beef_cafe_babe_1234_5678_9abc_def0;
    writeln!(s, "{:x} {}", x.wrapping_mul(x) ^ (x >> 7), x / 1_000_000_007).unwrap();
    let f: f64 = (1..=20).map(|i| 1.0 / i as f64).sum();
    writeln!(s, "{f:.10} {:e} {}", f * 1e10, (f * 1000.0) as i32).unwrap();
    let words: Vec<String> = m.keys().map(|k| k.chars().rev().collect()).collect();
    writeln!(s, "{}", words.join(",")).unwrap();
    let h = s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    writeln!(s, "{h:016x}").unwrap();
    sys::out(s.as_bytes());
    (h % 128) as i32
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn main() -> i32 {
    run()
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    std::process::exit(run());
}
"#;

fn has_wasm_target() -> bool {
    let out = Command::new("rustup").args(["target", "list", "--installed"]).output();
    out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).lines().any(|l| l.trim() == "wasm32-unknown-unknown"))
}

fn rustc(args: &[&str]) {
    let out = Command::new("rustc").args(args).output().unwrap();
    assert!(out.status.success(), "rustc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn no_std_rust_program() {
    if !has_wasm_target() {
        eprintln!("the wasm32-unknown-unknown target of rustc is not installed: skipped");
        return;
    }
    let dir = TempDir::new("rust");
    let src = dir.path("prog.rs");
    std::fs::write(&src, PROGRAM).unwrap();
    let src = src.to_str().unwrap();
    let native = dir.path("native");
    rustc(&["--edition", "2024", "-O", "-o", native.to_str().unwrap(), src]);
    let want = run_executable(&dir.path("reference"), &std::fs::read(&native).unwrap(), None);
    assert!(want.code.is_some());
    for opt in ["0", "2", "s"] {
        let wasm_path = dir.path(&format!("prog-{opt}.wasm"));
        rustc(&[
            "--edition",
            "2024",
            "--target",
            "wasm32-unknown-unknown",
            "--crate-type",
            "cdylib",
            "-C",
            "panic=abort",
            "-C",
            &format!("opt-level={opt}"),
            "-o",
            wasm_path.to_str().unwrap(),
            src,
        ]);
        let wasm = std::fs::read(&wasm_path).unwrap();
        if let Some(node) = node() {
            let (out, code) = run_node(&node, &dir, &format!("prog-{opt}"), &wasm);
            assert_eq!((String::from_utf8_lossy(&out), code), (String::from_utf8_lossy(&want.stdout), want.code));
        }
        let m = import(&wasm, &Options::default()).unwrap_or_else(|e| panic!("opt-level {opt}: {e}"));
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
            let Some(ran) = run_native(&dir, &format!("prog-{opt}"), &m, arch) else { continue };
            assert_eq!(
                (String::from_utf8_lossy(&ran.stdout), ran.code),
                (String::from_utf8_lossy(&want.stdout), want.code),
                "opt-level {opt} on {}",
                arch.name()
            );
        }
    }
}
