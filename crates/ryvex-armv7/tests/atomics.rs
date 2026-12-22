//! The atomic operations of the backend (`ryvex_armv7::atomics`): their
//! bytes, against those clang's assembler gives for `atomics.s`, and what
//! they do in programs run under `qemu-arm`.

use ryvex_ir::parse;
use std::path::PathBuf;
use std::process::Command;

const QEMU: &str = "qemu-arm";
/// The sizes the target has atomic operations for.
const SIZES: [u32; 4] = [1, 2, 4, 8];

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-armv7-atomics-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tool: &str, arg: &str) -> bool {
    let ok = Command::new(tool).arg(arg).output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {tool}: skipped");
    }
    ok
}

/// The bytes of the section `.text` of an ELF32 object.
fn text_of(object: &[u8]) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_le_bytes(object[at..at + 4].try_into().unwrap()) as usize;
    let u16_at = |at: usize| u16::from_le_bytes(object[at..at + 2].try_into().unwrap()) as usize;
    let header = |k: usize| u32_at(32) + k * u16_at(46);
    let names = u32_at(header(u16_at(50)) + 16);
    for k in 0..u16_at(48) {
        let h = header(k);
        if object[names + u32_at(h)..].starts_with(b".text\0") {
            return object[u32_at(h + 16)..u32_at(h + 16) + u32_at(h + 20)].to_vec();
        }
    }
    panic!("no .text")
}

/// The code of every operation, in the order of `atomics.s`, is what clang
/// assembles.
#[test]
fn as_clang_assembles_them() {
    if !have("clang", "--version") {
        return;
    }
    let dir = TempDir::new("asm");
    let (source, object) = (dir.0.join("atomics.s"), dir.0.join("atomics.o"));
    let text = include_str!("atomics.s");
    std::fs::write(&source, text).unwrap();
    let out = Command::new("clang")
        .args(["--target=armv7a-linux-gnueabihf", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let want = text_of(&std::fs::read(&object).unwrap());
    let mut at = 0;
    for line in text.lines().filter_map(|l| l.strip_suffix(':')) {
        let code = ryvex_armv7::atomics::atomic(&format!("__ryvex_atomic_{line}")).expect(line).code;
        assert_eq!(code, want[at..at + code.len()], "{line}");
        at += code.len();
    }
    assert_eq!(at, want.len());
    assert!(ryvex_armv7::atomics::atomic("__ryvex_atomic_load_3").is_none());
}

const CELL: [u8; 16] = *b"\x11\x82\x33\x94\x55\xa6\x77\xb8\x99\xca\xbb\xdc\xdd\xee\xff\x10";

fn quote(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// A program that, on the `size` bytes at `offset` of a cell of 16 bytes,
/// loads, stores, swaps, adds, compares and swaps with a wrong then with the
/// right expected value, and writes the cell and what each call returned;
/// with what it must write. The operands have bits set above their size,
/// which the operations must not read.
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
    let wrong = now ^ if size == 8 { 1 << 40 } else { 1 };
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

/// Every operation at every size, at every place of an aligned doubleword,
/// called from A32 and from Thumb code.
#[test]
fn every_operation() {
    if !have(QEMU, "-version") {
        return;
    }
    for size in SIZES {
        for offset in (0..8).step_by(size as usize) {
            let name = format!("atomic{size}at{offset}");
            let (text, want) = atomic_program(size, offset);
            let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            for thumb in [false, true] {
                let exe = ryvex_codegen::thumb::with(thumb, || ryvex_armv7::compile_executable(&m))
                    .unwrap_or_else(|e| panic!("{name}, thumb {thumb}: {e}"));
                let dir = TempDir::new(&name);
                let path = dir.0.join(&name);
                std::fs::write(&path, exe).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                }
                let out = Command::new(QEMU).arg(&path).output().unwrap();
                assert_eq!(out.status.code(), Some(0), "{name}: {:?}", out.status);
                assert_eq!(out.stdout, want, "{name}");
            }
        }
    }
}
