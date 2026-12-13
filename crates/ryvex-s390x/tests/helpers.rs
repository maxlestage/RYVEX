//! The atomic operations of `ryvex_s390x::helpers`, in programs run under
//! `qemu-s390x`: every operation at every size, those on 1 and 2 bytes
//! working on the big-endian word that holds them.

use ryvex_ir::parse;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-s390x";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-s390x-helpers-{name}-{}", std::process::id()));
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
    // What the helpers do, on a copy of the cell, in the order of s390x.
    let mut cell = CELL;
    let read = |cell: &[u8; 16]| {
        let mut b = [0u8; 8];
        b[8 - n..].copy_from_slice(&cell[offset..offset + n]);
        u64::from_be_bytes(b)
    };
    let write = |cell: &mut [u8; 16], x: u64| {
        cell[offset..offset + n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    };
    let mut out = vec![];
    out.extend(read(&cell).to_be_bytes()); // load
    write(&mut cell, c1); // store
    out.extend(read(&cell).to_be_bytes()); // swap
    write(&mut cell, c2);
    out.extend(read(&cell).to_be_bytes()); // add
    write(&mut cell, c2.wrapping_add(c3));
    let now = read(&cell);
    let wrong = now ^ 1;
    // The second result of a compare-and-swap is stored as one byte.
    out.extend(now.to_be_bytes()); // a compare-and-swap that fails
    out.extend([0; 8]);
    out.extend(now.to_be_bytes()); // one that succeeds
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

/// Every operation at every size, at every place of an aligned word: the
/// bytes around a value of 1 or 2 bytes stay as they are. The executable
/// gets the helpers the module calls from `compile_executable`.
#[test]
fn atomic_operations() {
    for size in [1u32, 2, 4, 8] {
        for offset in (0..8).step_by(size as usize) {
            let name = format!("atomic{size}at{offset}");
            let (text, want) = atomic_program(size, offset);
            let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let exe = ryvex_s390x::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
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
