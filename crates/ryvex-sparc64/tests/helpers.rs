//! The machine-code helpers of `ryvex_sparc64::helpers`: their words
//! compared with what `llvm-mc` assembles from their text (that of LLVM 18
//! where the first one found does not know SPARC), then the atomic
//! operations at every size and every place in programs run under
//! `qemu-sparc64`. Each part is skipped, with a message, when its tool is
//! not there.

use ryvex_ir::{ByteOrder, parse};
use ryvex_sparc64::helpers::{Atomic, atomic, helper};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QEMU: &str = "qemu-sparc64";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-sparc64-helpers-{name}-{}", std::process::id()));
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

/// The `.text` of a big-endian ELF object of 64 bits.
fn text_of(obj: &[u8]) -> Vec<u8> {
    let at = |o: usize, n: usize| ByteOrder::Big.read(&obj[o..o + n]) as usize;
    let (shoff, shnum, shstrndx) = (at(0x28, 8), at(0x3c, 2), at(0x3e, 2));
    let header = |i: usize| shoff + 64 * i;
    let names = at(header(shstrndx) + 24, 8);
    let text = (0..shnum)
        .find(|&i| obj[names + at(header(i), 4)..].starts_with(b".text\0"))
        .expect("an object has a .text section");
    obj[at(header(text) + 24, 8)..][..at(header(text) + 32, 8)].to_vec()
}

/// What `llvm-mc` assembles from `text` for SPARC V9: that of the `PATH`,
/// else `llvm-mc-18`; `None` when neither knows SPARC.
fn assemble(dir: &TempDir, text: &str) -> Option<Vec<u8>> {
    std::fs::write(dir.0.join("code.s"), format!(".text\nstart:\n{text}\n")).unwrap();
    for tool in ["llvm-mc", "llvm-mc-18"] {
        let Ok(out) = Command::new(tool)
            .current_dir(&dir.0)
            .args(["-triple=sparcv9-linux-gnu", "-filetype=obj", "code.s", "-o", "code.o"])
            .output()
        else {
            continue;
        };
        let errors = String::from_utf8_lossy(&out.stderr);
        if errors.contains("unable to get target") || errors.contains("No available targets") {
            continue;
        }
        assert!(out.status.success(), "{tool}:\n{text}\n{errors}");
        return Some(text_of(&std::fs::read(dir.0.join("code.o")).unwrap()));
    }
    None
}

/// The instructions of the helper of an operation, as an assembler reads
/// them.
fn assembly(op: Atomic, size: u32) -> String {
    let at = size.max(1) as usize - 1;
    let load = ["ldub", "lduh", "", "lduw", "", "", "", "ldx"][at];
    let store = ["stb", "sth", "", "stw", "", "", "", "stx"][at];
    let cas = if size == 8 { "casx" } else { "cas" };
    let ret = "retl\nnop";
    let membar = "membar 15";
    let narrow = || {
        let mask = if size == 1 { "mov 0xff, %g3\n" } else { "sethi %hi(0xffff), %g3\nor %g3, 0x3ff, %g3\n" };
        let mut t = format!(
            "and %o0, -4, %g1\nand %o0, 3, %g2\nxor %g2, {}, %g2\nsllx %g2, 3, %g2\n{mask}sllx %g3, %g2, %g3\n\
             sllx %o1, %g2, %g5\n",
            4 - size
        );
        if op != Atomic::Add {
            t += "and %g5, %g3, %g5\n";
        }
        if op == Atomic::CompareSwap {
            t += "sllx %o2, %g2, %o2\nand %o2, %g3, %o2\n";
        }
        t + membar + "\n"
    };
    let narrow_end = format!("{membar}\nand %o3, %g3, %o0\nsrlx %o0, %g2, %o0\n{ret}");
    match op {
        Atomic::Load => format!("{membar}\n{load} [%o0], %o0\n{membar}\n{ret}"),
        Atomic::Store => format!("{membar}\n{store} %o1, [%o0]\n{membar}\n{ret}"),
        Atomic::Fence => format!("{membar}\n{ret}"),
        Atomic::Swap if size < 4 => format!(
            "{}1:\nlduw [%g1], %o3\nandn %o3, %g3, %o4\nor %o4, %g5, %o4\ncas [%g1], %o3, %o4\ncmp %o3, %o4\n\
             bne,pt %xcc, 1b\nnop\n{narrow_end}",
            narrow()
        ),
        Atomic::Add if size < 4 => format!(
            "{}1:\nlduw [%g1], %o3\nadd %o3, %g5, %o4\nand %o4, %g3, %o4\nandn %o3, %g3, %o5\nor %o4, %o5, %o4\n\
             cas [%g1], %o3, %o4\ncmp %o3, %o4\nbne,pt %xcc, 1b\nnop\n{narrow_end}",
            narrow()
        ),
        Atomic::CompareSwap if size < 4 => format!(
            "{}1:\nlduw [%g1], %o3\nand %o3, %g3, %o4\ncmp %o4, %g5\nbne,pt %xcc, 2f\nnop\nandn %o3, %g3, %o4\n\
             or %o4, %o2, %o4\ncas [%g1], %o3, %o4\ncmp %o3, %o4\nbne,pt %xcc, 1b\nnop\nmov 1, %o1\n\
             ba,pt %xcc, 3f\nnop\n2:\nmov 0, %o1\n3:\n{narrow_end}",
            narrow()
        ),
        Atomic::Swap | Atomic::Add => format!(
            "{membar}\n1:\n{load} [%o0], %o3\n{}\n{cas} [%o0], %o3, %o4\ncmp %o3, %o4\nbne,pt %xcc, 1b\nnop\n\
             {membar}\nmov %o3, %o0\n{ret}",
            if op == Atomic::Swap { "mov %o1, %o4" } else { "add %o3, %o1, %o4" }
        ),
        Atomic::CompareSwap => format!(
            "{}{membar}\n{cas} [%o0], %o1, %o2\n{membar}\ncmp %o2, %o1\nmov %o2, %o0\nmov 0, %o1\n\
             move %xcc, 1, %o1\n{ret}",
            if size == 4 { "srl %o1, 0, %o1\n" } else { "" }
        ),
    }
}

/// The functions of threads, as an assembler reads them.
fn thread_assembly(name: &str) -> String {
    let syscall = |nr: u32| format!("mov {nr}, %g1\nta 0x6d\nsub %g0, %o0, %g1\nmovcs %xcc, %g1, %o0\nretl\nnop");
    match name {
        "self" => "mov %g7, %o0\nretl\nnop".into(),
        "set_self" => "mov %o0, %g7\nmov 0, %o0\nretl\nnop".into(),
        "futex" => syscall(142),
        "protect" => syscall(74),
        "yield" => syscall(245),
        "affinity" => syscall(260),
        "publish" => "membar #StoreStore\nretl\nnop".into(),
        "map" => {
            format!("mov %o0, %o1\nmov 0, %o0\nmov 3, %o2\nmov 0x62, %o3\nmov -1, %o4\nmov 0, %o5\n{}", syscall(71))
        }
        // The new stack pointer: 176 bytes below the top, less the bias.
        "spawn" => "mov %o1, %g2\nmov %o2, %g3\nadd %o0, -2223, %o1\nsethi %hi(0x2d0f00), %o0\n\
                    or %o0, 0x300, %o0\nmov 0, %o2\nmov 217, %g1\nta 0x6d\nbcs,pt %xcc, 1f\nnop\n\
                    brnz,pt %o1, 2f\nnop\nretl\nnop\n1:\nsub %g0, %o0, %o0\nretl\nnop\n\
                    2:\nmov 0, %fp\nmov %g3, %o0\ncall %g2\nnop\nmov 0, %o0\nmov 1, %g1\nta 0x6d\nta 5"
            .into(),
        _ => unreachable!(),
    }
}

#[test]
fn helpers_as_llvm_mc_assembles_them() {
    let dir = TempDir::new("encodings");
    for op in Atomic::ALL {
        for size in [1u32, 2, 4, 8] {
            let Some(want) = assemble(&dir, &assembly(op, size)) else {
                eprintln!("no llvm-mc for SPARC: skipped");
                return;
            };
            assert_eq!(atomic(op, size).code, want, "{op:?} on {size} bytes");
        }
    }
    for name in ["self", "set_self", "futex", "protect", "yield", "affinity", "publish", "map", "spawn"] {
        let want = assemble(&dir, &thread_assembly(name)).unwrap();
        assert_eq!(helper(&format!("__ryvex_thread_{name}")).unwrap().code, want, "{name}");
    }
}

const CELL: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];

fn quote(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// A program that, on the `size` bytes at `offset` of a cell of 16 bytes,
/// loads, stores, swaps, adds, compares and swaps with a wrong then with the
/// right expected value, and writes the cell and what each call returned;
/// with what it must write, in the big-endian order. The operands
/// have bits set above their size, which the helpers must not read.
fn atomic_program(size: u32, offset: usize) -> (String, Vec<u8>) {
    let order = ByteOrder::Big;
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

/// Every operation at every size, at every place of an aligned word: the
/// bytes around a value of 1 or 2 bytes stay as they are. The executable
/// gets the helpers the module calls from `compile_executable`.
#[test]
fn atomic_operations() {
    if !have(QEMU) {
        return;
    }
    for size in [1u32, 2, 4, 8] {
        for offset in (0..8).step_by(size as usize) {
            let name = format!("atomic{size}at{offset}");
            let (text, want) = atomic_program(size, offset);
            let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let exe = ryvex_sparc64::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
            let dir = TempDir::new(&name);
            let path = dir.0.join(&name);
            std::fs::write(&path, exe).unwrap();
            let out = run(&path);
            assert_eq!(out.status.code(), Some(0), "{name}: {:?}", out.status);
            assert_eq!(out.stdout, want, "{name}");
        }
    }
}
