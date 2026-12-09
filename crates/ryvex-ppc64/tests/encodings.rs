//! The code of the two byte orders: the same instruction words, their bytes
//! in the order of the target, but for an `f32` in the doubleword of a
//! parameter; and the entry of an executable as `llvm-mc` assembles it for
//! each. The comparison with `llvm-mc` is skipped, with a message, when it
//! cannot be found.

use ryvex_ir::{ByteOrder, Module, parse};
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-ppc64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The instruction words of code written in the order given.
fn words(order: ByteOrder, code: &[u8]) -> Vec<u32> {
    code.chunks(4).map(|w| order.read(w) as u32).collect()
}

/// The words of every function of a module for each byte order, with its
/// relocations: the little-endian target first.
fn both(name: &str, m: &Module) -> Vec<(String, [Vec<u32>; 2])> {
    m.functions
        .iter()
        .map(|f| {
            let compile = |order| {
                ryvex_ppc64::compile_function_of_in(order, m, f).unwrap_or_else(|e| panic!("{name}: @{}: {e}", f.name))
            };
            let (little, big) = (compile(ByteOrder::Little), compile(ByteOrder::Big));
            assert_eq!(little.relocs, big.relocs, "{name}: @{}", f.name);
            (f.name.clone(), [words(ByteOrder::Little, &little.code), words(ByteOrder::Big, &big.code)])
        })
        .collect()
}

#[test]
fn both_byte_orders_have_the_same_words() {
    let programs = [
        ("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir")),
        ("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir")),
        ("system", include_str!("../../ryvex-ir/tests/system.ry-ir")),
    ];
    let mut count = 0;
    for (name, text) in programs {
        let mut m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        ryvex_codegen::runtime::link_into(&mut m).unwrap();
        for (function, [little, big]) in both(name, &m) {
            assert_eq!(little, big, "{name}: @{function}");
            count += little.len();
        }
    }
    assert!(count > 500, "{count} words");
    for returns in [false, true] {
        let little = ryvex_ppc64::start_in(ByteOrder::Little, returns);
        let big = ryvex_ppc64::start_in(ByteOrder::Big, returns);
        assert_eq!(words(ByteOrder::Little, &little.code), words(ByteOrder::Big, &big.code));
        assert_eq!(little.relocs, big.relocs);
    }
}

/// An `f32` beyond the float registers is in the four bytes of low weight
/// of its doubleword: the first ones of a little-endian target, the last
/// ones of a big-endian one. Nothing else differs.
#[test]
fn a_single_on_the_stack_lies_in_the_low_half_of_its_doubleword() {
    let types = vec!["f32"; 14].join(", ");
    let mut text = format!("fn @last({types}) -> f32 {{\nb0:\n  v0:f32 = param 13\n  ret v0\n}}\n\n");
    text.push_str("fn @caller(f32) -> f32 {\nb0:\n  v0:f32 = param 0\n");
    text.push_str(&format!("  v1:f32 = call @last({})\n  ret v1\n}}\n", vec!["v0"; 14].join(", ")));
    let m = parse::module(&text).unwrap();
    // `lfs` and `stfs`, without their registers and their offset.
    let (lfs, stfs) = (48 << 26, 52 << 26);
    for ((function, [little, big]), op) in both("singles", &m).into_iter().zip([lfs, stfs]) {
        assert_eq!(little.len(), big.len(), "@{function}");
        let different: Vec<(u32, u32)> = little.into_iter().zip(big).filter(|(l, b)| l != b).collect();
        let [(l, b)] = different[..] else { panic!("@{function}: {different:08x?}") };
        assert_eq!((l & 0xfc00_0000, l + 4), (op, b), "@{function}: {l:08x} {b:08x}");
    }
}

/// The `.text` of an ELF object of 64 bits, of either byte order.
fn text_of(order: ByteOrder, obj: &[u8]) -> Vec<u8> {
    let at = |o: usize, n: usize| order.read(&obj[o..o + n]) as usize;
    let (shoff, shnum, shstrndx) = (at(0x28, 8), at(0x3c, 2), at(0x3e, 2));
    let header = |i: usize| shoff + 64 * i;
    let names = at(header(shstrndx) + 24, 8);
    let text = (0..shnum)
        .find(|&i| obj[names + at(header(i), 4)..].starts_with(b".text\0"))
        .expect("an object has a .text section");
    obj[at(header(text) + 24, 8)..][..at(header(text) + 32, 8)].to_vec()
}

/// What `llvm-mc` assembles from `text` for the target of the byte order
/// given; `None` without `llvm-mc`, or with one that does not know PowerPC.
fn assemble(dir: &TempDir, order: ByteOrder, text: &str) -> Option<Vec<u8>> {
    let triple = if order == ByteOrder::Big { "powerpc64-linux-gnu" } else { "powerpc64le-linux-gnu" };
    std::fs::write(dir.0.join("code.s"), format!(".text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args([&format!("-triple={triple}"), "-filetype=obj", "code.s", "-o", "code.o"])
        .output()
        .ok()?;
    let errors = String::from_utf8_lossy(&out.stderr);
    if errors.contains("unable to get target") || errors.contains("No available targets") {
        return None;
    }
    assert!(out.status.success(), "llvm-mc:\n{text}\n{errors}");
    Some(text_of(order, &std::fs::read(dir.0.join("code.o")).unwrap()))
}

#[test]
fn the_entry_as_llvm_mc_assembles_it() {
    let dir = TempDir::new("encodings");
    let entry = "ld 3, 0(1)\naddi 4, 1, 8\nrldicr 1, 1, 0, 59\nstdu 1, -96(1)\nli 0, 0\nstd 0, 0(1)\nbl main@notoc";
    let exit = "li 0, 234\nsc\ntrap";
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for (returns, text) in [(true, format!("{entry}\n{exit}")), (false, format!("{entry}\nli 3, 0\n{exit}"))] {
            let Some(want) = assemble(&dir, order, &text) else {
                eprintln!("no llvm-mc for PowerPC: skipped");
                return;
            };
            assert_eq!(ryvex_ppc64::start_in(order, returns).code, want, "{order:?}, main returns: {returns}");
        }
    }
}
