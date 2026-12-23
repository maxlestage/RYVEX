//! Loads and stores that say the alignment of their address, built with
//! `Builder::load_aligned` and `Builder::store_aligned`: the interpreter
//! holds them to it, and the executables of SPARC64 (which QEMU stops on a
//! misaligned access) and RISC-V read them in pieces. Those that only hint
//! it (`Builder::load_hinted`, `Builder::store_hinted`) run at any address.

use ryvex_sdk::ir::{Data, Linkage};
use ryvex_sdk::prelude::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// `export fn @main() -> i64`: a u64 of a buffer read at offset 1, written
/// at offset 9, read there again and as a u32 at offset 11, every access
/// aligned to `align` (0: none said). Gives the low 7 bits of their sum.
fn module(align: u32) -> Module {
    accesses(
        |b, ty, p, offset| b.load_aligned(ty, p, offset, align),
        |b, x, p, offset| b.store_aligned(x, p, offset, align),
    )
}

/// [`module`] with accesses that hint an alignment on their size (`hint`
/// true) or nothing.
fn hinted(hint: bool) -> Module {
    let size = |ty: Type| if hint { ty.bytes() } else { 0 };
    accesses(
        |b, ty, p, offset| b.load_hinted(ty, p, offset, size(ty)),
        |b, x, p, offset| {
            let ty = b.ty(x);
            b.store_hinted(x, p, offset, size(ty))
        },
    )
}

/// The function of [`module`], its loads and stores made by `load` and
/// `store`.
fn accesses(
    mut load: impl FnMut(&mut Builder, Type, Value, i32) -> Value,
    mut store: impl FnMut(&mut Builder, Value, Value, i32),
) -> Module {
    let buffer = Data {
        name: "buffer".into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: (1..=24).collect(),
        zeros: 0,
        section: None,
        relocs: vec![],
    };
    let mut main = Function::new("main", vec![], Some(Type::I64));
    let mut b = Builder::new(&mut main);
    let p = b.addr("buffer");
    let x = load(&mut b, Type::I64, p, 1);
    store(&mut b, x, p, 9);
    let y = load(&mut b, Type::I64, p, 9);
    let z = load(&mut b, Type::I32, p, 11);
    let z = b.cast(CastOp::Zext, z, Type::I64);
    let s = b.bin(BinOp::Add, x, y);
    let s = b.bin(BinOp::Add, s, z);
    let mask = b.iconst(Type::I64, 0x7f);
    let r = b.bin(BinOp::And, s, mask);
    b.ret(Some(r));
    Module { functions: vec![main], data: vec![buffer], ..Default::default() }
}

/// What [`module`] gives on a processor of that byte order.
fn expected(big: bool) -> i64 {
    let mut buf: Vec<u8> = (1..=24).collect();
    let read = |b: &[u8]| {
        if big { u64::from_be_bytes(b.try_into().unwrap()) } else { u64::from_le_bytes(b.try_into().unwrap()) }
    };
    let x = read(&buf[1..9]);
    let bytes = if big { x.to_be_bytes() } else { x.to_le_bytes() };
    buf[9..17].copy_from_slice(&bytes);
    let y = read(&buf[9..17]);
    let w = &buf[11..15];
    let z = if big { u32::from_be_bytes(w.try_into().unwrap()) } else { u32::from_le_bytes(w.try_into().unwrap()) };
    (x.wrapping_add(y).wrapping_add(z as u64) & 0x7f) as i64
}

/// Runs an executable under `qemu`; its exit status, or None when `qemu`
/// is missing.
fn run(qemu: &str, name: &str, exe: &[u8]) -> Option<i32> {
    Command::new(qemu).arg("--version").output().ok().filter(|o| o.status.success())?;
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, exe).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(qemu).arg(&path).output().unwrap();
    Some(out.status.code().unwrap_or_else(|| panic!("{name} stopped by a signal: {:?}", out.status)))
}

#[test]
fn accesses_say_their_alignment() {
    let m = module(1);
    ryvex_sdk::verify(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("+1 align 1\n") && text.contains("+11 align 1\n"), "{text}");
    assert_eq!(ryvex_sdk::parse(&text).unwrap().to_string(), text);
    assert_eq!(ryvex_sdk::interpret(&m, "main", &[]).unwrap().code, expected(false));

    // An address said to be more aligned than it is stops the interpreter.
    let e = ryvex_sdk::interpret(&module(8), "main", &[]).unwrap_err();
    assert!(e.to_string().contains("said to be aligned to 8"), "{e}");
    // 0 says nothing, as `load` and `store`.
    assert!(!module(0).to_string().contains("+1 align"));

    for (arch, qemu, big) in [(Arch::Sparc64, "qemu-sparc64", true), (Arch::Riscv64, "qemu-riscv64", false)] {
        for level in [Level::O0, Level::O2] {
            let exe = Compiler::new().opt(level).target(arch).compile(&m).unwrap();
            let name = format!("sdk-aligned-{}-{level:?}", arch.name());
            if let Some(code) = run(qemu, &name, &exe) {
                assert_eq!(code as i64, expected(big), "{name}");
            }
        }
    }
}

#[test]
fn accesses_hint_their_alignment() {
    let m = hinted(true);
    ryvex_sdk::verify(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("+1 hint 8\n") && text.contains("+9 hint 8\n") && text.contains("+11 hint 4\n"), "{text}");
    assert!(text.lines().filter(|l| l.contains(" = load ") || l.contains("store ")).all(|l| !l.contains(" align ")));
    assert_eq!(ryvex_sdk::parse(&text).unwrap().to_string(), text);
    // A hint is no promise: the interpreter runs the accesses at odd
    // addresses.
    assert_eq!(ryvex_sdk::interpret(&m, "main", &[]).unwrap().code, expected(false));
    // 0 hints nothing, as `load` and `store`.
    assert!(!hinted(false).to_string().contains(" hint "));

    // SPARC64 tests the addresses when the program runs, MIPS64 reads them
    // with lwl/lwr, RISC-V and x86-64 whole.
    for (arch, qemu, big) in [
        (Arch::Sparc64, "qemu-sparc64", true),
        (Arch::Mips64, "qemu-mips64", true),
        (Arch::Riscv64, "qemu-riscv64", false),
        (Arch::X86_64, "qemu-x86_64", false),
    ] {
        for level in [Level::O0, Level::O2] {
            let exe = Compiler::new().opt(level).target(arch).compile(&m).unwrap();
            let name = format!("sdk-hinted-{}-{level:?}", arch.name());
            if let Some(code) = run(qemu, &name, &exe) {
                assert_eq!(code as i64, expected(big), "{name}");
            }
        }
    }
}
