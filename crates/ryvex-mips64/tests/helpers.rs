//! The machine-code helpers of `ryvex_mips64::helpers`: their words compared
//! with what `llvm-mc` assembles from their text, for both byte orders, then
//! the atomic operations at every size and every place in programs run
//! under `qemu-mips64el` and `qemu-mips64`. Each part is skipped, with a
//! message, when its tool is not there.

use ryvex_ir::{ByteOrder, parse};
use ryvex_mips64::helpers::{Atomic, atomic, atomic_in, helper_in};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-mips64-helpers-{name}-{}", std::process::id()));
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
fn run(qemu: &str, path: &Path) -> Output {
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

/// The `.text` of an ELF object of 64 bits, of the byte order given.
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
/// given; `None` without `llvm-mc`.
fn assemble(dir: &TempDir, order: ByteOrder, text: &str) -> Option<Vec<u8>> {
    let triple = if order == ByteOrder::Big { "mips64-linux-gnuabi64" } else { "mips64el-linux-gnuabi64" };
    std::fs::write(dir.0.join("code.s"), format!(".set noreorder\n.set noat\n.text\nstart:\n{text}\n")).unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir.0)
        .args([&format!("-triple={triple}"), "-mcpu=mips64r2", "-filetype=obj", "code.s", "-o", "code.o"])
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
/// them: $1 is at, $2 and $3 v0 and v1, $4 to $8 a0 to a4, $12 to $15 t0
/// to t3.
fn assembly(order: ByteOrder, op: Atomic, size: u32) -> String {
    let at = size.max(1) as usize - 1;
    let load = ["lbu", "lhu", "", "lwu", "", "", "", "ld"][at];
    let store = ["sb", "sh", "", "sw", "", "", "", "sd"][at];
    let (ll, sc, add) = if size == 8 { ("lld", "scd", "daddu") } else { ("ll", "sc", "addu") };
    let ret = "jr $31\nnop";
    let narrow = || {
        let big = if order == ByteOrder::Big { format!("xori $13, $13, {}\n", 4 - size) } else { String::new() };
        let mask = if size == 1 { 0xff } else { 0xffff };
        let mut t = format!(
            "daddiu $12, $0, -4\nand $12, $4, $12\nandi $13, $4, 3\n{big}sll $13, $13, 3\nori $14, $0, {mask}\n\
             sllv $14, $14, $13\nnor $15, $14, $0\nsllv $7, $5, $13\n"
        );
        if op != Atomic::Add {
            t += "and $7, $7, $14\n";
        }
        if op == Atomic::CompareSwap {
            t += "sllv $8, $6, $13\nand $8, $8, $14\n";
        }
        t
    };
    let narrow_end = format!("sync\nand $2, $2, $14\nsrlv $2, $2, $13\n{ret}");
    let wide_end = format!("sync\n{}{ret}", if size == 4 { "dext $2, $2, 0, 32\n" } else { "" });
    let extend = if size == 4 { "sll $5, $5, 0\n" } else { "" };
    match op {
        Atomic::Load => format!("sync\n{load} $2, 0($4)\nsync\n{ret}"),
        Atomic::Store => format!("sync\n{store} $5, 0($4)\nsync\n{ret}"),
        Atomic::Fence => format!("sync\n{ret}"),
        Atomic::Swap if size < 4 => format!(
            "{}sync\n1:\nll $2, 0($12)\nand $1, $2, $15\nor $1, $1, $7\nsc $1, 0($12)\nbeq $1, $0, 1b\nnop\n{narrow_end}",
            narrow()
        ),
        Atomic::Add if size < 4 => format!(
            "{}sync\n1:\nll $2, 0($12)\naddu $1, $2, $7\nand $1, $1, $14\nand $3, $2, $15\nor $1, $1, $3\n\
             sc $1, 0($12)\nbeq $1, $0, 1b\nnop\n{narrow_end}",
            narrow()
        ),
        Atomic::CompareSwap if size < 4 => format!(
            "{}sync\n1:\nll $2, 0($12)\nand $1, $2, $14\nbne $1, $7, 2f\nnop\nand $1, $2, $15\nor $1, $1, $8\n\
             sc $1, 0($12)\nbeq $1, $0, 1b\nnop\ndaddiu $3, $0, 1\nb 3f\nnop\n2:\ndaddiu $3, $0, 0\n3:\n{narrow_end}",
            narrow()
        ),
        Atomic::Swap => {
            format!("sync\n1:\n{ll} $2, 0($4)\nor $1, $5, $0\n{sc} $1, 0($4)\nbeq $1, $0, 1b\nnop\n{wide_end}")
        }
        Atomic::Add => {
            format!(
                "{extend}sync\n1:\n{ll} $2, 0($4)\n{add} $1, $2, $5\n{sc} $1, 0($4)\nbeq $1, $0, 1b\nnop\n{wide_end}"
            )
        }
        Atomic::CompareSwap => format!(
            "{extend}sync\n1:\n{ll} $2, 0($4)\nbne $2, $5, 2f\nnop\nor $1, $6, $0\n{sc} $1, 0($4)\nbeq $1, $0, 1b\n\
             nop\ndaddiu $3, $0, 1\nb 3f\nnop\n2:\ndaddiu $3, $0, 0\n3:\n{wide_end}"
        ),
    }
}

/// The functions of threads, as an assembler reads them.
fn thread_assembly(name: &str) -> String {
    let syscall = |nr: u32| format!("daddiu $2, $0, {nr}\nsyscall\ndsubu $1, $0, $2\nmovn $2, $1, $7\njr $31\nnop");
    match name {
        "self" => "rdhwr $3, $29\nor $2, $3, $0\njr $31\nnop".into(),
        "set_self" => syscall(5242),
        "futex" => syscall(5194),
        "protect" => syscall(5010),
        "yield" => syscall(5023),
        "affinity" => syscall(5196),
        "publish" => "sync\njr $31\nnop".into(),
        "map" => format!(
            "or $5, $4, $0\ndaddiu $4, $0, 0\ndaddiu $6, $0, 3\ndaddiu $7, $0, 0xc02\ndaddiu $8, $0, -1\n\
             daddiu $9, $0, 0\n{}",
            syscall(5009)
        ),
        "spawn" => "daddiu $12, $4, -16\nsd $5, 0($12)\nsd $6, 8($12)\nor $5, $12, $0\nlui $4, 0x2d\n\
                    ori $4, $4, 0xf00\ndaddiu $6, $0, 0\ndaddiu $2, $0, 5055\nsyscall\nbne $7, $0, 1f\nnop\n\
                    beq $2, $0, 2f\nnop\njr $31\nnop\n1:\ndsubu $2, $0, $2\njr $31\nnop\n\
                    2:\nld $25, 0($29)\nld $4, 8($29)\nor $30, $0, $0\njalr $25\nnop\ndaddiu $4, $0, 0\n\
                    daddiu $2, $0, 5058\nsyscall\nbreak"
            .into(),
        _ => unreachable!(),
    }
}

#[test]
fn helpers_as_llvm_mc_assembles_them() {
    let dir = TempDir::new("encodings");
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for op in Atomic::ALL {
            for size in [1u32, 2, 4, 8] {
                let Some(want) = assemble(&dir, order, &assembly(order, op, size)) else {
                    eprintln!("no llvm-mc: skipped");
                    return;
                };
                assert_eq!(atomic_in(order, op, size).code, want, "{op:?} on {size} bytes, {order:?}");
            }
        }
        for name in ["self", "set_self", "futex", "protect", "yield", "affinity", "publish", "map", "spawn"] {
            let want = assemble(&dir, order, &thread_assembly(name)).unwrap();
            let f = helper_in(order, &format!("__ryvex_thread_{name}")).unwrap();
            assert_eq!(f.code, want, "{name}, {order:?}");
        }
    }
    assert_eq!(atomic(Atomic::Swap, 2), atomic_in(ByteOrder::Little, Atomic::Swap, 2));
}

const CELL: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];

fn quote(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\x{b:02x}")).collect()
}

/// A program that, on the `size` bytes at `offset` of a cell of 16 bytes,
/// loads, stores, swaps, adds, compares and swaps with a wrong then with the
/// right expected value, and writes the cell and what each call returned;
/// with what it must write, in the byte order of the target. The operands
/// have bits set above their size, which the helpers must not read.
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
/// are. The executable gets the helpers the module calls from
/// `compile_executable_in`.
#[test]
fn atomic_operations() {
    for (order, qemu) in [(ByteOrder::Little, "qemu-mips64el"), (ByteOrder::Big, "qemu-mips64")] {
        if !have(qemu) {
            continue;
        }
        for size in [1u32, 2, 4, 8] {
            for offset in (0..8).step_by(size as usize) {
                let name = format!("atomic{size}at{offset}-{order:?}");
                let (text, want) = atomic_program(order, size, offset);
                let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
                let exe = ryvex_mips64::compile_executable_in(order, &m).unwrap_or_else(|e| panic!("{name}: {e}"));
                let dir = TempDir::new(&name);
                let path = dir.0.join(&name);
                std::fs::write(&path, exe).unwrap();
                let out = run(qemu, &path);
                assert_eq!(out.status.code(), Some(0), "{name}: {:?}", out.status);
                assert_eq!(out.stdout, want, "{name}");
            }
        }
    }
}
