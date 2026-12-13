//! The machine-code helpers of `ryvex_ppc64::helpers`: their words compared
//! with what `llvm-mc` assembles from their text, for both byte orders, then
//! in programs run under `qemu-ppc64le` and `qemu-ppc64`: the atomic
//! operations at every size in both byte orders, and thread-local variables
//! in an executable linked by `ld.lld`.
//! Each part is skipped, with a message, when its tool is not there.

use ryvex_codegen::Backend;
use ryvex_ir::{ByteOrder, parse};
use ryvex_ppc64::helpers::{Atomic, atomic, atomic_in, tls_address, tls_address_in};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-ppc64le";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-ppc64-helpers-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tool: &str) -> bool {
    let ok = Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {tool}: skipped");
    }
    ok
}

/// Runs an executable under qemu.
fn run(path: &Path) -> Output {
    run_with(QEMU, path)
}

/// Runs an executable under the qemu given.
fn run_with(qemu: &str, path: &Path) -> Output {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(qemu).arg(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// The bytes of the `.text` section of a relocatable ELF object.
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

/// The instructions of the helper of an operation, as an assembler reads
/// them.
fn assembly(op: Atomic, size: u32) -> String {
    let at = size.max(1) as usize - 1;
    let load = ["lbz", "lhz", "", "lwz", "", "", "", "ld"][at];
    let store = ["stb", "sth", "", "stw", "", "", "", "std"][at];
    let reserve = ["lbarx", "lharx", "", "lwarx", "", "", "", "ldarx"][at];
    let conditional = ["stbcx.", "sthcx.", "", "stwcx.", "", "", "", "stdcx."][at];
    match op {
        Atomic::Load => format!("sync\n{load} 3, 0(3)\nlwsync\nblr"),
        Atomic::Store => format!("sync\n{store} 4, 0(3)\nsync\nblr"),
        Atomic::Fence => "sync\nblr".into(),
        Atomic::Swap => format!("sync\n1:\n{reserve} 9, 0, 3\n{conditional} 4, 0, 3\nbne 0, 1b\nlwsync\nmr 3, 9\nblr"),
        Atomic::Add => format!(
            "sync\n1:\n{reserve} 9, 0, 3\nadd 10, 9, 4\n{conditional} 10, 0, 3\nbne 0, 1b\nlwsync\nmr 3, 9\nblr"
        ),
        Atomic::CompareSwap => format!(
            "sync\n{}1:\n{reserve} 9, 0, 3\ncmpd 9, 4\nbne 0, 2f\n{conditional} 5, 0, 3\nbne 0, 1b\nli 4, 1\nb 3f\n\
             2:\nli 4, 0\n3:\nlwsync\nmr 3, 9\nblr",
            if size < 8 { format!("clrldi 4, 4, {}\n", 64 - 8 * size) } else { String::new() }
        ),
    }
}

#[test]
fn helpers_as_llvm_mc_assembles_them() {
    let dir = TempDir::new("encodings");
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for op in Atomic::ALL {
            for size in [1u32, 2, 4, 8] {
                let Some(want) = assemble(&dir, order, &assembly(op, size)) else {
                    eprintln!("no llvm-mc for PowerPC: skipped");
                    return;
                };
                assert_eq!(atomic_in(order, op, size).code, want, "{op:?} on {size} bytes, {order:?}");
            }
        }
        // The offsets of the thread-local are left to the linker.
        let want = assemble(&dir, order, "addis 3, 13, 0\naddi 3, 3, 0\nblr").unwrap();
        assert_eq!(tls_address_in(order, "address", "x").code, want, "{order:?}");
    }
    assert_eq!(atomic(Atomic::Swap, 4), atomic_in(ByteOrder::Little, Atomic::Swap, 4));
}

const CELL: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];

fn quote(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// A program that, on the `size` bytes at `offset` of a cell of 16 bytes,
/// loads, stores, swaps, adds, compares and swaps with a wrong then with the
/// right expected value, and writes the cell and what each call returned;
/// with what it must write. The operands have bits set above their size,
/// which the helpers must not read. What is written is in the byte order
/// of the target.
fn atomic_program(order: ByteOrder, size: u32, offset: usize) -> (String, Vec<u8>) {
    let n = size as usize;
    let mask = if size == 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
    let junk = !mask & 0xdead_beef_0000_0000;
    let [c1, c2, c3, c4, c5] = [
        0x8182_8384_8586_8788u64,
        0xf1f2_f3f4_f5f6_f7f8,
        0x0f1f_2f3f_4f5f_6f7f,
        0x0123_4567_89ab_cdef,
        0xa5a5_5a5a_c3c3_3c3c,
    ];
    // What the helpers do, on a copy of the cell.
    let mut cell = CELL;
    let read = |cell: &[u8; 16]| order.read(&cell[offset..offset + n]);
    let write = |cell: &mut [u8; 16], x: u64| order.write(x & mask, &mut cell[offset..offset + n]);
    let bytes = |x: u64| {
        let mut b = [0u8; 8];
        order.write(x, &mut b);
        b
    };
    let mut out = vec![];
    out.extend(bytes(read(&cell))); // load
    write(&mut cell, c1); // store
    out.extend(bytes(read(&cell))); // swap
    write(&mut cell, c2);
    out.extend(bytes(read(&cell))); // add
    write(&mut cell, c2.wrapping_add(c3));
    let now = read(&cell);
    let wrong = now ^ 1;
    out.extend(bytes(now)); // a compare-and-swap that fails
    // The second result of a compare-and-swap is stored as one byte.
    out.extend([0; 8]);
    out.extend(bytes(now)); // one that succeeds
    out.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    write(&mut cell, c5);
    let mut want = cell.to_vec();
    want.extend(out);
    let int = |x: u64| (x & mask | junk) as i64;
    let text = format!(
        r#"
data mut @cell align 8 = "{cell}"
data mut @out align 8 = "{zeros}"
export fn @main() -> i32 {{
b0:
  v0:ptr = addr @cell
  v1:ptr = iconst {offset}
  v2:ptr = add v0, v1
  v3:ptr = addr @out
  v4:i64 = call @__ryvex_atomic_load_{size}(v2)
  store v4, v3
  v5:i64 = iconst {c1}
  call @__ryvex_atomic_store_{size}(v2, v5)
  v6:i64 = iconst {c2}
  v7:i64 = call @__ryvex_atomic_swap_{size}(v2, v6)
  store v7, v3+8
  v8:i64 = iconst {c3}
  v9:i64 = call @__ryvex_atomic_add_{size}(v2, v8)
  store v9, v3+16
  v10:i64 = iconst {wrong}
  v11:i64 = iconst {c4}
  v12:i64 = call @__ryvex_atomic_cas_{size}(v2, v10, v11)
  v13:i8 = result v12, 1
  store v12, v3+24
  store v13, v3+32
  v14:i64 = iconst {right}
  v15:i64 = iconst {c5}
  v16:i64 = call @__ryvex_atomic_cas_{size}(v2, v14, v15)
  v17:i8 = result v16, 1
  store v16, v3+40
  store v17, v3+48
  call @__ryvex_atomic_fence()
  v18:i32 = iconst 1
  v19:i64 = iconst 16
  v20:i64 = sys write(v18, v0, v19)
  v21:i64 = iconst 56
  v22:i64 = sys write(v18, v3, v21)
  v23:i32 = iconst 0
  ret v23
}}
"#,
        cell = quote(&CELL),
        zeros = quote(&[0; 56]),
        c1 = int(c1),
        c2 = int(c2),
        c3 = int(c3),
        c4 = int(c4),
        c5 = int(c5),
        wrong = int(wrong),
        right = int(now),
    );
    (text, want)
}

/// Every operation at every size, at every place of an aligned word, in
/// both byte orders: the bytes around a value of 1 or 2 bytes stay as they
/// are. The executable of `ppc64le` is linked here with the helpers; that
/// of `ppc64` gets those the module calls from `compile_executable_in`.
#[test]
fn atomic_operations() {
    for (order, qemu) in [(ByteOrder::Little, QEMU), (ByteOrder::Big, "qemu-ppc64")] {
        if !have(qemu) {
            continue;
        }
        for size in [1u32, 2, 4, 8] {
            for offset in (0..8).step_by(size as usize) {
                let name = format!("atomic{size}at{offset}-{order:?}");
                let (text, want) = atomic_program(order, size, offset);
                let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
                let exe = if order == ByteOrder::Little {
                    let mut obj = ryvex_ppc64::Ppc64.compile(&m).unwrap();
                    obj.functions.insert(0, ryvex_ppc64::start(true));
                    obj.functions.extend(Atomic::ALL.map(|op| atomic(op, size)));
                    ryvex_codegen::elf::link_executable(&[obj], "_start").unwrap()
                } else {
                    ryvex_ppc64::compile_executable_in(order, &m).unwrap_or_else(|e| panic!("{name}: {e}"))
                };
                let dir = TempDir::new(&name);
                let path = dir.0.join(&name);
                std::fs::write(&path, exe).unwrap();
                let out = run_with(qemu, &path);
                assert_eq!(out.status.code(), Some(0), "{name}: {:?}", out.status);
                assert_eq!(out.stdout, want, "{name}");
            }
        }
    }
}

/// Two thread-local variables, in an executable linked by `ld.lld`. No C
/// library is there to make the block of the thread: the program finds the
/// initial values of the thread-locals through the program headers and uses
/// them in place, as the block of its only thread. On PowerPC the thread
/// pointer is 0x7000 bytes after the start of the block.
#[test]
fn thread_locals_linked_by_lld() {
    if !have("ld.lld") {
        return;
    }
    let text = r#"
data mut @first align 8 = "\x07\x00\x00\x00\x00\x00\x00\x00"
data mut @second align 8 = "\x23\x00\x00\x00\x00\x00\x00\x00"
data mut @plain align 8 = "\x00\x01\x00\x00\x00\x00\x00\x00"
export fn @main() -> i64 {
b0:
  v0:ptr = addr @__ehdr_start
  v1:i64 = load v0+32
  v2:i64 = bitcast v0
  v3:i64 = add v2, v1
  jump b1
b1:
  v4:i64 = phi [b0: v3], [b2: v10]
  v5:ptr = bitcast v4
  v6:i32 = load v5
  v7:i32 = iconst 7
  v8:i8 = icmp eq v6, v7
  br v8, b3, b2
b2:
  v9:i64 = iconst 56
  v10:i64 = add v4, v9
  jump b1
b3:
  v11:i64 = load v5+16
  v12:i64 = iconst 28672
  v13:i64 = add v11, v12
  call @set_thread_pointer(v13)
  v14:ptr = call @first_address()
  v15:ptr = call @second_address()
  v16:i64 = load v14
  v17:i64 = load v15
  v18:i64 = iconst 2
  v19:i64 = add v17, v18
  store v19, v15
  v20:ptr = call @second_address()
  v21:i64 = load v20
  v22:ptr = addr @plain
  v23:i64 = load v22
  v24:i64 = add v16, v21
  v25:i64 = add v24, v23
  v26:i64 = bitcast v14
  v27:i64 = bitcast v15
  v28:i64 = sub v27, v26
  v29:i64 = add v25, v28
  ret v29
}
"#;
    let m = parse::module(text).unwrap();
    let mut obj = ryvex_ppc64::Ppc64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_ppc64::start(true));
    obj.functions.push(tls_address("first_address", "first"));
    obj.functions.push(tls_address("second_address", "second"));
    // mr 13, 3; blr
    obj.functions.push(ryvex_codegen::CompiledFunction {
        name: "set_thread_pointer".into(),
        linkage: ryvex_ir::Linkage::Local,
        code: [0x7c6d_1b78u32, 0x4e80_0020].iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocs: vec![],
        align: 4,
    });
    let thread_locals = ["first".to_string(), "second".to_string()].into();
    let bytes = ryvex_codegen::elf::write_object_with(&obj, &thread_locals).unwrap();
    let dir = TempDir::new("tls");
    std::fs::write(dir.0.join("tls.o"), bytes).unwrap();
    let exe = dir.0.join("tls");
    let out = Command::new("ld.lld")
        .args(["-static", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(dir.0.join("tls.o"))
        .output()
        .unwrap();
    assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
    if !have(QEMU) {
        return;
    }
    // 7 + (35 + 2), the variable that is not thread-local (256), and the 8
    // bytes between the two thread-locals: 308, modulo 256.
    assert_eq!(run(&exe).status.code(), Some((7 + 37 + 256 + 8) & 0xff));
}
