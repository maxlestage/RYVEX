//! The machine-code helpers of `ryvex_la64::helpers`: their words compared
//! with what `llvm-mc` assembles from their text, then in programs run under
//! `qemu-loongarch64`: the atomic operations at every size (those on 1 and 2
//! bytes work on the word that holds them), and thread-local variables in an
//! executable linked by `ld.lld`. Each part is skipped, with a message, when
//! its tool is not there.

use ryvex_codegen::Backend;
use ryvex_ir::parse;
use ryvex_la64::helpers::{Atomic, atomic, tls_address};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-loongarch64";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-la64-helpers-{name}-{}", std::process::id()));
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
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(QEMU).arg(path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// The bytes of the `.text` section of a relocatable ELF object.
fn text_of(obj: &[u8]) -> Vec<u8> {
    let at = |o: usize, n: usize| {
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(&obj[o..o + n]);
        u64::from_le_bytes(b) as usize
    };
    let (shoff, shnum, shstrndx) = (at(0x28, 8), at(0x3c, 2), at(0x3e, 2));
    let header = |i: usize| shoff + 64 * i;
    let names = at(header(shstrndx) + 24, 8);
    let text = (0..shnum)
        .find(|&i| obj[names + at(header(i), 4)..].starts_with(b".text\0"))
        .expect("an object has a .text section");
    obj[at(header(text) + 24, 8)..][..at(header(text) + 32, 8)].to_vec()
}

/// What `llvm-mc` assembles from `text`; `None` without `llvm-mc`, or with
/// one that does not know LoongArch.
fn assemble(dir: &TempDir, text: &str) -> Option<Vec<u8>> {
    std::fs::write(dir.0.join("code.s"), format!(".text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args(["-triple=loongarch64-linux-gnu", "-filetype=obj", "code.s", "-o", "code.o"])
        .output()
        .ok()?;
    let errors = String::from_utf8_lossy(&out.stderr);
    if errors.contains("unable to get target") || errors.contains("No available targets") {
        return None;
    }
    assert!(out.status.success(), "llvm-mc:\n{text}\n{errors}");
    Some(text_of(&std::fs::read(dir.0.join("code.o")).unwrap()))
}

/// The instructions of the helper of an operation, as an assembler reads
/// them.
fn assembly(op: Atomic, size: u32) -> String {
    let d = if size == 8 { "d" } else { "w" };
    // The result, from `from`: the bits above its bytes cleared.
    let result = |from: &str| match size {
        8 => format!("move $a0, {from}"),
        _ => format!("bstrpick.d $a0, {from}, {}, 0", 8 * size - 1),
    };
    // An operation on 1 or 2 bytes starts by finding the word, the place of
    // the value in it and the mask of its bits.
    let mask = if size == 1 { "ori $t1, $zero, 255" } else { "lu12i.w $t1, 15\nori $t1, $t1, 4095" };
    let narrow = format!(
        "andi $t0, $a0, 3\nbstrins.d $a0, $zero, 1, 0\nslli.d $t0, $t0, 3\n{mask}\nsll.w $t1, $t1, $t0\n\
         nor $t4, $t1, $zero\nsll.w $a1, $a1, $t0\nand $a1, $a1, $t1"
    );
    let load = ["ld.bu", "ld.hu", "", "ld.wu", "", "", "", "ld.d"][size.max(1) as usize - 1];
    let store = ["st.b", "st.h", "", "st.w", "", "", "", "st.d"][size.max(1) as usize - 1];
    match op {
        Atomic::Load => format!("dbar 0\n{load} $a0, $a0, 0\ndbar 0\nret"),
        Atomic::Store => format!("dbar 0\n{store} $a1, $a0, 0\ndbar 0\nret"),
        Atomic::Fence => "dbar 0\nret".into(),
        Atomic::Swap if size < 4 => format!(
            "{narrow}\n1:\nll.w $t2, $a0, 0\nand $t3, $t2, $t4\nor $t3, $t3, $a1\nsc.w $t3, $a0, 0\nbeqz $t3, 1b\n\
             and $t2, $t2, $t1\nsrl.w $a0, $t2, $t0\nret"
        ),
        Atomic::Add if size < 4 => format!(
            "{narrow}\n1:\nll.w $t2, $a0, 0\nadd.w $t3, $t2, $a1\nand $t3, $t3, $t1\nand $t5, $t2, $t4\n\
             or $t3, $t3, $t5\nsc.w $t3, $a0, 0\nbeqz $t3, 1b\nand $t2, $t2, $t1\nsrl.w $a0, $t2, $t0\nret"
        ),
        Atomic::CompareSwap if size < 4 => format!(
            "{narrow}\nsll.w $a2, $a2, $t0\nand $a2, $a2, $t1\n1:\nll.w $t2, $a0, 0\nand $t3, $t2, $t1\n\
             bne $t3, $a1, 2f\nand $t5, $t2, $t4\nor $t5, $t5, $a2\nsc.w $t5, $a0, 0\nbeqz $t5, 1b\n\
             ori $a1, $zero, 1\nb 3f\n2:\ndbar 0\nori $a1, $zero, 0\n3:\nsrl.w $a0, $t3, $t0\nret"
        ),
        Atomic::Swap => {
            format!("1:\nll.{d} $t0, $a0, 0\nmove $t1, $a1\nsc.{d} $t1, $a0, 0\nbeqz $t1, 1b\n{}\nret", result("$t0"))
        }
        Atomic::Add => format!(
            "1:\nll.{d} $t0, $a0, 0\nadd.d $t1, $t0, $a1\nsc.{d} $t1, $a0, 0\nbeqz $t1, 1b\n{}\nret",
            result("$t0")
        ),
        Atomic::CompareSwap => format!(
            "{}1:\nll.{d} $t0, $a0, 0\nbne $t0, $a1, 2f\nmove $t1, $a2\nsc.{d} $t1, $a0, 0\nbeqz $t1, 1b\n\
             ori $a1, $zero, 1\nb 3f\n2:\ndbar 0\nori $a1, $zero, 0\n3:\n{}\nret",
            if size == 4 { "slli.w $a1, $a1, 0\n" } else { "" },
            result("$t0")
        ),
    }
}

#[test]
fn helpers_as_llvm_mc_assembles_them() {
    let dir = TempDir::new("encodings");
    for op in Atomic::ALL {
        for size in [1u32, 2, 4, 8] {
            let Some(want) = assemble(&dir, &assembly(op, size)) else {
                eprintln!("no llvm-mc for LoongArch: skipped");
                return;
            };
            assert_eq!(atomic(op, size).code, want, "{op:?} on {size} bytes");
        }
    }
    // The offsets of the thread-local are left to the linker.
    let want = assemble(&dir, "lu12i.w $a0, 0\nori $a0, $a0, 0\nadd.d $a0, $a0, $tp\nret").unwrap();
    assert_eq!(tls_address("address", "x").code, want);
}

const CELL: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];

fn quote(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// A program that, on the `size` bytes at `offset` of a cell of 16 bytes,
/// loads, stores, swaps, adds, compares and swaps with a wrong then with the
/// right expected value, and writes the cell and what each call returned;
/// with what it must write. The operands have bits set above their size,
/// which the helpers must not read.
fn atomic_program(size: u32, offset: usize) -> (String, Vec<u8>) {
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
    let read = |cell: &[u8; 16]| {
        let mut b = [0u8; 8];
        b[..size as usize].copy_from_slice(&cell[offset..offset + size as usize]);
        u64::from_le_bytes(b)
    };
    let write = |cell: &mut [u8; 16], x: u64| {
        cell[offset..offset + size as usize].copy_from_slice(&x.to_le_bytes()[..size as usize]);
    };
    let mut out = vec![];
    out.extend(read(&cell).to_le_bytes()); // load
    write(&mut cell, c1); // store
    out.extend(read(&cell).to_le_bytes()); // swap
    write(&mut cell, c2);
    out.extend(read(&cell).to_le_bytes()); // add
    write(&mut cell, c2.wrapping_add(c3));
    let now = read(&cell);
    let wrong = now ^ 1;
    out.extend(now.to_le_bytes()); // a compare-and-swap that fails
    out.extend(0u64.to_le_bytes());
    out.extend(now.to_le_bytes()); // one that succeeds
    out.extend(1u64.to_le_bytes());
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

/// Every operation at every size, at every place of an aligned word: the
/// bytes around a value of 1 or 2 bytes stay as they are.
#[test]
fn atomic_operations() {
    for size in [1u32, 2, 4, 8] {
        for offset in (0..8).step_by(size as usize) {
            let name = format!("atomic{size}at{offset}");
            let (text, want) = atomic_program(size, offset);
            let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let mut obj = ryvex_la64::La64.compile(&m).unwrap();
            obj.functions.insert(0, ryvex_la64::start(true));
            obj.functions.extend(Atomic::ALL.map(|op| atomic(op, size)));
            let exe = ryvex_codegen::elf::link_executable(&[obj], "_start").unwrap();
            if !have(QEMU) {
                return;
            }
            let dir = TempDir::new(&name);
            let path = dir.0.join(&name);
            std::fs::write(&path, exe).unwrap();
            let out = run(&path);
            assert_eq!(out.status.code(), Some(0), "{name}: {:?}", out.status);
            assert_eq!(out.stdout, want, "{name}");
        }
    }
}

/// Two thread-local variables, in an executable linked by `ld.lld`. No C
/// library is there to make the block of the thread: the program finds the
/// initial values of the thread-locals through the program headers and uses
/// them in place, as the block of its only thread. On LoongArch the block
/// starts where the thread pointer points.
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
  call @set_thread_pointer(v11)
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
    let mut obj = ryvex_la64::La64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_la64::start(true));
    obj.functions.push(tls_address("first_address", "first"));
    obj.functions.push(tls_address("second_address", "second"));
    // move $tp, $a0; ret
    obj.functions.push(ryvex_codegen::CompiledFunction {
        name: "set_thread_pointer".into(),
        linkage: ryvex_ir::Linkage::Local,
        code: [0x0015_0082u32, 0x4c00_0020].iter().flat_map(|w| w.to_le_bytes()).collect(),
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
