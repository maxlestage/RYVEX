//! The C API called from Rust, through its `extern "C"` functions.

mod common;

use common::*;
use ryvex_capi::consts::*;
use ryvex_capi::*;
use std::ffi::{CStr, c_char, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};

/// `s * 31 + t`, as the kitchen function mixes its terms.
fn mix(s: &mut i64, t: i64) {
    *s = s.wrapping_mul(31).wrapping_add(t);
}

/// What `@kitchen(x, y)` computes, written in Rust.
fn kitchen_expected(x: i64, y: f64) -> i64 {
    let mut s = 0;
    let u = x as u64;
    for t in [
        x.wrapping_add(3),
        x.wrapping_sub(3),
        x.wrapping_mul(3),
        x / 3,
        (u / 3) as i64,
        x % 3,
        (u % 3) as i64,
        x & 3,
        x | 3,
        x ^ 3,
        x << 3,
        (u >> 3) as i64,
        x >> 3,
        ((u128::from(u) * u128::from(u)) >> 64) as i64,
        ((i128::from(x) * i128::from(x)) >> 64) as i64,
        x.wrapping_neg(),
        !x,
        (-y < 0.0) as i64,
        (y + 2.0) as i64,
        (y - 2.0) as i64,
        (y * 2.0) as i64,
        (y / 2.0) as i64,
        y as u64 as i64,
        (x as f64) as i64,
        ((x & 0xffff) as f64) as i64,
        x as i32 as i64,
        x as u32 as i64,
        (y.to_bits() >> 52) as i64,
        (y as f32 as f64) as i64,
        (y * 2.0 + y) as i64,
    ] {
        mix(&mut s, t);
    }
    for c in [y == 2.0, y != 2.0, y < 2.0, y <= 2.0, y > 2.0, y >= 2.0] {
        mix(&mut s, c as i64);
    }
    for c in [x == 3, x != 3, x < 3, x <= 3, x > 3, x >= 3, u < 3, u <= 3, u > 3, u >= 3] {
        mix(&mut s, c as i64);
    }
    for t in [if x < 3 { x } else { 3 }, x, x / 7, x % 7, x.wrapping_add(x)] {
        mix(&mut s, t);
    }
    s
}

/// `@divmod(i64, i64) -> (i64, i64)`, `@twice(i64) -> i64`, and
/// `@kitchen(i64, f64) -> i64`, which uses every kind of instruction.
fn kitchen(m: &Module) {
    const I64: u32 = RYVEX_TYPE_I64;
    let divmod = m.function("divmod", &[I64, I64], &[I64, I64]);
    let b = m.builder();
    b.at(divmod, 0);
    let (a, d) = (m.param(divmod, 0), m.param(divmod, 1));
    let q = b.bin(RYVEX_BINOP_SDIV, a, d);
    let r = b.bin(RYVEX_BINOP_SREM, a, d);
    b.retx(1, r);
    b.ret(q);

    let twice = m.function("twice", &[I64], &[I64]);
    b.at(twice, 0);
    let x = m.param(twice, 0);
    let t = b.bin(RYVEX_BINOP_ADD, x, x);
    b.ret(t);

    let f = m.function("kitchen", &[I64, RYVEX_TYPE_F64], &[I64]);
    let (x, y) = (m.param(f, 0), m.param(f, 1));
    b.at(f, 0);
    let mut s = b.iconst(I64, 0);
    let k31 = b.iconst(I64, 31);
    let mut acc = |t: u32| {
        let m31 = b.bin(RYVEX_BINOP_MUL, s, k31);
        s = b.bin(RYVEX_BINOP_ADD, m31, t);
    };
    let p = b.slot(16, 8);
    b.store(x, p, 8);
    let l = b.load(I64, p, 8);
    let three = b.iconst(I64, 3);
    for op in RYVEX_BINOP_ADD..=RYVEX_BINOP_ASHR {
        acc(b.bin(op, l, three));
    }
    acc(b.bin(RYVEX_BINOP_UMULH, l, l));
    acc(b.bin(RYVEX_BINOP_SMULH, l, x));
    acc(b.unary(RYVEX_UNOP_NEG, x));
    acc(b.unary(RYVEX_UNOP_NOT, x));
    let ny = b.unary(RYVEX_UNOP_FNEG, y);
    let zero = b.fconst(RYVEX_TYPE_F64, 0.0);
    let neg = b.fcmp(RYVEX_FCMP_OLT, ny, zero);
    acc(b.cast(RYVEX_CAST_ZEXT, neg, I64));
    let two = b.fconst(RYVEX_TYPE_F64, 2.0);
    for op in RYVEX_BINOP_FADD..=RYVEX_BINOP_FDIV {
        let r = b.bin(op, y, two);
        acc(b.cast(RYVEX_CAST_FPTOSI, r, I64));
    }
    acc(b.cast(RYVEX_CAST_FPTOUI, y, I64));
    let fx = b.cast(RYVEX_CAST_SITOFP, x, RYVEX_TYPE_F64);
    acc(b.cast(RYVEX_CAST_FPTOSI, fx, I64));
    let mask = b.iconst(I64, 0xffff);
    let low = b.bin(RYVEX_BINOP_AND, x, mask);
    let fl = b.cast(RYVEX_CAST_UITOFP, low, RYVEX_TYPE_F64);
    acc(b.cast(RYVEX_CAST_FPTOSI, fl, I64));
    let x32 = b.cast(RYVEX_CAST_TRUNC, x, RYVEX_TYPE_I32);
    acc(b.cast(RYVEX_CAST_SEXT, x32, I64));
    acc(b.cast(RYVEX_CAST_ZEXT, x32, I64));
    let bits = b.cast(RYVEX_CAST_BITCAST, y, I64);
    let k52 = b.iconst(I64, 52);
    acc(b.bin(RYVEX_BINOP_LSHR, bits, k52));
    let y32 = b.cast(RYVEX_CAST_FPTRUNC, y, RYVEX_TYPE_F32);
    let y64 = b.cast(RYVEX_CAST_FPEXT, y32, RYVEX_TYPE_F64);
    acc(b.cast(RYVEX_CAST_FPTOSI, y64, I64));
    // The product exact: the same fused or not, on every target.
    let m = b.fma(RYVEX_FMA_FMULADD, y, two, y);
    acc(b.cast(RYVEX_CAST_FPTOSI, m, I64));
    for cond in RYVEX_FCMP_OEQ..=RYVEX_FCMP_OGE {
        let c = b.fcmp(cond, y, two);
        acc(b.cast(RYVEX_CAST_ZEXT, c, I64));
    }
    for cond in RYVEX_ICMP_EQ..=RYVEX_ICMP_UGE {
        let c = b.icmp(cond, x, three);
        acc(b.cast(RYVEX_CAST_ZEXT, c, I64));
    }
    let lt = b.icmp(RYVEX_ICMP_SLT, x, three);
    acc(b.select(lt, x, three));
    acc(b.copy(x));
    let seven = b.iconst(I64, 7);
    let call = b.call("divmod", &[x, seven], I64);
    let rem = b.result(call, 1, I64);
    acc(call);
    acc(rem);
    let fp = b.addr("twice");
    acc(b.call_ind(fp, &[x], I64));
    b.ret(s);
}

/// `@classify(i64) -> i64`: a switch, and a trap above 100.
fn classify(m: &Module) {
    let f = m.function("classify", &[RYVEX_TYPE_I64], &[RYVEX_TYPE_I64]);
    let x = m.param(f, 0);
    let blocks: Vec<u32> = (0..6).map(|_| m.block(f)).collect();
    let b = m.builder();
    b.at(f, 0);
    b.switch(x, &[(0, blocks[0]), (1, blocks[1]), (5, blocks[2])], blocks[3]);
    for (i, k) in [10, 20, 30].into_iter().enumerate() {
        b.at(f, blocks[i]);
        let v = b.iconst(RYVEX_TYPE_I64, k);
        b.ret(v);
    }
    b.at(f, blocks[3]);
    let hundred = b.iconst(RYVEX_TYPE_I64, 100);
    let big = b.icmp(RYVEX_ICMP_UGT, x, hundred);
    b.br(big, blocks[4], blocks[5]);
    b.at(f, blocks[4]);
    b.trap();
    b.at(f, blocks[5]);
    let v = b.iconst(RYVEX_TYPE_I64, 40);
    b.ret(v);
}

/// Data objects (`@msg`, and `@table` holding its address), `@greet()` that
/// writes the message and returns nothing, `@quit()` that exits with 7, and
/// `@main() -> i64` that greets and returns kitchen(x, y) & 0x7f.
fn program(m: &Module, x: i64, y: f64) {
    kitchen(m);
    m.data("msg", false, b"hello\n");
    let table = m.data("table", true, &[0; 8]);
    // SAFETY: a live module and a NUL-terminated symbol.
    ok!(unsafe { ryvex_data_add_reloc(m.0, table, 0, c("msg").as_ptr(), 0) });

    let b = m.builder();
    let greet = m.function("greet", &[], &[]);
    b.at(greet, 0);
    let t = b.addr("table");
    let p = b.load(RYVEX_TYPE_PTR, t, 0);
    let fd = b.iconst(RYVEX_TYPE_I32, 1);
    let len = b.iconst(RYVEX_TYPE_I64, 6);
    b.sys(RYVEX_SYS_WRITE, &[fd, p, len]);
    b.ret_void();

    let quit = m.function("quit", &[], &[]);
    b.at(quit, 0);
    let code = b.iconst(RYVEX_TYPE_I32, 7);
    b.sys(RYVEX_SYS_EXIT, &[code]);
    b.ret_void();

    let main = m.function("main", &[], &[RYVEX_TYPE_I64]);
    b.at(main, 0);
    b.call("greet", &[], RYVEX_TYPE_VOID);
    let (xv, yv) = (b.iconst(RYVEX_TYPE_I64, x), b.fconst(RYVEX_TYPE_F64, y));
    let r = b.call("kitchen", &[xv, yv], RYVEX_TYPE_I64);
    let mask = b.iconst(RYVEX_TYPE_I64, 0x7f);
    let r = b.bin(RYVEX_BINOP_AND, r, mask);
    b.ret(r);
}

#[test]
fn builds_a_factorial_and_runs_it_everywhere() {
    let m = Module::new();
    factorial(&m);
    m.verify();
    let text = m.text();
    assert!(text.contains("phi [b0: v1], [b2: v"), "{text}");
    assert_eq!(m.run("fact", &[10]).0, 3_628_800);

    // The text reads back into the same module.
    let again = Module::parse(&text);
    again.verify();
    assert_eq!(again.text(), text);

    for level in [RYVEX_O0, RYVEX_O1, RYVEX_O2] {
        let o = m.clone_module();
        o.optimize(level);
        o.verify();
        let f = o.find("fact");
        let mut name = null_mut();
        // SAFETY: a live module and a valid output; the string is freed once.
        unsafe {
            ok!(ryvex_function_name(o.0, f, &mut name));
            assert_eq!(CStr::from_ptr(name).to_str().unwrap(), "fact");
            ryvex_string_free(name);
        }
        assert_eq!(o.run("fact", &[12]).0, 479_001_600);
    }
    if host_has_jit() {
        let mut jit = null_mut();
        let mut f = None;
        // SAFETY: a live module, no external symbols, valid outputs; @fact takes and returns an i64.
        unsafe {
            ok!(ryvex_jit_create(m.0, RYVEX_O2, null(), null(), 0, &mut jit));
            ok!(ryvex_jit_function(jit, c("fact").as_ptr(), &mut f));
            let fact: extern "C" fn(i64) -> i64 = std::mem::transmute(f.unwrap());
            assert_eq!(fact(20), 2_432_902_008_176_640_000);
            ryvex_jit_free(jit);
        }
    }
}

#[test]
fn every_instruction_agrees_with_rust() {
    let m = Module::new();
    kitchen(&m);
    m.verify();
    let cases = [(1_234_567, 10.75), (-987_654_321, 3.5), (3, 2.0), (0, 0.25)];
    for &(x, y) in &cases {
        let want = kitchen_expected(x, y);
        assert_eq!(m.run("kitchen", &[x as u64, f64::to_bits(y)]).0 as i64, want, "kitchen({x}, {y})");
    }
    for level in [RYVEX_O1, RYVEX_O2] {
        let o = m.clone_module();
        o.optimize(level);
        for &(x, y) in &cases {
            assert_eq!(o.run("kitchen", &[x as u64, f64::to_bits(y)]).0 as i64, kitchen_expected(x, y));
        }
    }
    if host_has_jit() {
        for level in [RYVEX_O0, RYVEX_O2] {
            let mut jit = null_mut();
            let mut f = None;
            // SAFETY: a live module, valid outputs; @kitchen is (i64, f64) -> i64.
            unsafe {
                ok!(ryvex_jit_create(m.0, level, null(), null(), 0, &mut jit));
                ok!(ryvex_jit_function(jit, c("kitchen").as_ptr(), &mut f));
                let kitchen: extern "C" fn(i64, f64) -> i64 = std::mem::transmute(f.unwrap());
                for &(x, y) in &cases {
                    assert_eq!(kitchen(x, y), kitchen_expected(x, y), "JIT at level {level}: kitchen({x}, {y})");
                }
                ryvex_jit_free(jit);
            }
        }
    }
}

#[test]
fn switches_traps_exits_and_data() {
    let m = Module::new();
    classify(&m);
    program(&m, 1_234_567, 10.75);
    m.verify();
    for (x, want) in [(0, 10), (1, 20), (5, 30), (7, 40), (100, 40)] {
        assert_eq!(m.run("classify", &[x]).0, want);
    }
    // SAFETY: a live module, NUL-terminated strings, one argument.
    let status = unsafe { ryvex_interpret(m.0, c("classify").as_ptr(), [1000u64].as_ptr(), 1, null_mut(), null_mut()) };
    assert_eq!(status, RYVEX_ERR_INTERP, "{}", last_error());
    assert_eq!(m.run("quit", &[]).0, 7);
    let (code, out) = m.run("main", &[]);
    assert_eq!(out, b"hello\n");
    assert_eq!(code as i64, kitchen_expected(1_234_567, 10.75) & 0x7f);
}

/// Runs an executable of `arch` on this machine, natively or under QEMU; None
/// when it cannot run here.
fn run_executable(arch: u32, name: &str, bytes: &[u8]) -> Option<(i32, Vec<u8>)> {
    let runner = match arch {
        RYVEX_ARCH_X86_64 if host_is_x86_64() => None,
        RYVEX_ARCH_X86_64 => Some("qemu-x86_64"),
        RYVEX_ARCH_AARCH64 => Some("qemu-aarch64"),
        RYVEX_ARCH_RISCV64 => Some("qemu-riscv64"),
        RYVEX_ARCH_SPARC64 => Some("qemu-sparc64"),
        RYVEX_ARCH_MIPS64 => Some("qemu-mips64"),
        _ => return None,
    };
    if let Some(r) = runner
        && Command::new(r).arg("--version").output().is_err()
    {
        eprintln!("{r} is missing: the {name} executable is not run");
        return None;
    }
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another thread of the tests may fork while the file is still open for
    // writing in it: the kernel then refuses to run it for a moment (ETXTBSY).
    for _ in 0..50 {
        let out = match runner {
            Some(r) => Command::new(r).arg(&path).output(),
            None => Command::new(&path).output(),
        };
        match out {
            Ok(out) => return Some((out.status.code().unwrap(), out.stdout)),
            Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("cannot run {}: {e}", path.display()),
        }
    }
    panic!("cannot run {}: busy", path.display())
}

#[test]
fn compiles_for_every_architecture() {
    let m = Module::new();
    program(&m, -987_654_321, 3.5);
    let want = (kitchen_expected(-987_654_321, 3.5) & 0x7f) as i32;
    for (arch, name) in
        [(RYVEX_ARCH_X86_64, "x86_64"), (RYVEX_ARCH_AARCH64, "aarch64"), (RYVEX_ARCH_RISCV64, "riscv64")]
    {
        let obj = m.compile(arch, RYVEX_OUTPUT_OBJECT, RYVEX_O1);
        assert_eq!(&obj[..4], b"\x7fELF");
        assert_eq!(obj[16], 1, "an object is ET_REL");
        for level in [RYVEX_O0, RYVEX_O2] {
            let exe = m.compile(arch, RYVEX_OUTPUT_EXECUTABLE, level);
            assert_eq!(&exe[..4], b"\x7fELF");
            assert_eq!(exe[16], 2, "an executable is ET_EXEC");
            if let Some((code, out)) = run_executable(arch, &format!("capi-{name}-O{level}"), &exe) {
                assert_eq!((code, out.as_slice()), (want, &b"hello\n"[..]), "{name} at O{level}");
            }
        }
    }
    let wasm = m.compile(RYVEX_ARCH_WASM32, RYVEX_OUTPUT_EXECUTABLE, RYVEX_O2);
    assert_eq!(&wasm[..8], b"\0asm\x01\0\0\0");
}

/// `export fn @main() -> i64`: integers and floats of a buffer read and
/// written at odd offsets, each access saying the alignment of its address;
/// gives a sum of what it read, with `bad` an access that says more than
/// its address has.
fn misaligned(m: &Module, bad: bool) {
    m.data("buffer", true, &(1..=32).collect::<Vec<u8>>());
    let f = m.function("main", &[], &[RYVEX_TYPE_I64]);
    let b = m.builder();
    b.at(f, 0);
    let p = b.addr("buffer");
    let x = b.load_aligned(RYVEX_TYPE_I64, p, 1, 1);
    let y = b.load_aligned(RYVEX_TYPE_I32, p, 6, 2);
    let z = b.load_aligned(RYVEX_TYPE_I16, p, 11, 1);
    b.store_aligned(x, p, 17, 1);
    let w = b.load_aligned(RYVEX_TYPE_I64, p, 17, 1);
    let g = b.load_aligned(RYVEX_TYPE_F64, p, 3, 1);
    b.store_aligned(g, p, 21, if bad { 8 } else { 1 });
    let h = b.load_aligned(RYVEX_TYPE_I64, p, 21, 1);
    let natural = b.load_aligned(RYVEX_TYPE_I64, p, 8, 0);
    let y = b.cast(RYVEX_CAST_ZEXT, y, RYVEX_TYPE_I64);
    let z = b.cast(RYVEX_CAST_ZEXT, z, RYVEX_TYPE_I64);
    let mut s = b.bin(RYVEX_BINOP_XOR, x, y);
    for v in [z, w, h, natural] {
        let k = b.iconst(RYVEX_TYPE_I64, 31);
        s = b.bin(RYVEX_BINOP_MUL, s, k);
        s = b.bin(RYVEX_BINOP_XOR, s, v);
    }
    let k = b.iconst(RYVEX_TYPE_I64, 7);
    let r = b.bin(RYVEX_BINOP_LSHR, s, k);
    let mask = b.iconst(RYVEX_TYPE_I64, 0x7f);
    let r = b.bin(RYVEX_BINOP_AND, r, mask);
    b.ret(r);
}

/// What [`misaligned`] gives on a processor of that byte order.
fn misaligned_expected(big: bool) -> i64 {
    let mut buf: Vec<u8> = (1..=32).collect();
    let int = |b: &[u8]| {
        let mut x = [0u8; 8];
        if big {
            x[8 - b.len()..].copy_from_slice(b);
            u64::from_be_bytes(x)
        } else {
            x[..b.len()].copy_from_slice(b);
            u64::from_le_bytes(x)
        }
    };
    let bytes = |x: u64| if big { x.to_be_bytes() } else { x.to_le_bytes() };
    let x = int(&buf[1..9]);
    let y = int(&buf[6..10]);
    let z = int(&buf[11..13]);
    buf[17..25].copy_from_slice(&bytes(x));
    let w = int(&buf[17..25]);
    let g = int(&buf[3..11]);
    buf[21..29].copy_from_slice(&bytes(g));
    let h = int(&buf[21..29]);
    let natural = int(&buf[8..16]);
    let mut s = x ^ y;
    for v in [z, w, h, natural] {
        s = s.wrapping_mul(31) ^ v;
    }
    ((s >> 7) & 0x7f) as i64
}

#[test]
fn accesses_say_their_alignment() {
    let m = Module::new();
    misaligned(&m, false);
    m.verify();
    let text = m.text();
    assert!(text.contains("+1 align 1\n") && text.contains("+6 align 2\n") && text.contains("+8\n"), "{text}");
    assert_eq!(Module::parse(&text).text(), text);
    // The bytes are those of a little-endian processor.
    let want = misaligned_expected(false);
    assert_eq!(m.run("main", &[]).0 as i64, want);
    let o = m.clone_module();
    o.optimize(RYVEX_O2);
    o.verify();
    assert_eq!(o.run("main", &[]).0 as i64, want);
    for (arch, name) in [
        (RYVEX_ARCH_X86_64, "x86_64"),
        (RYVEX_ARCH_AARCH64, "aarch64"),
        (RYVEX_ARCH_RISCV64, "riscv64"),
        (RYVEX_ARCH_SPARC64, "sparc64"),
    ] {
        for level in [RYVEX_O0, RYVEX_O2] {
            let exe = m.compile(arch, RYVEX_OUTPUT_EXECUTABLE, level);
            if let Some((code, _)) = run_executable(arch, &format!("capi-aligned-{name}-O{level}"), &exe) {
                // SPARC64 is big-endian: it reads other numbers.
                let want = misaligned_expected(arch == RYVEX_ARCH_SPARC64);
                assert_eq!(code as i64, want, "{name} at O{level}");
            }
        }
    }

    // An access that says more than its address has stops the interpreter.
    let bad = Module::new();
    misaligned(&bad, true);
    bad.verify();
    // SAFETY: a live module, a string, no arguments, no outputs.
    let status = unsafe { ryvex_interpret(bad.0, c("main").as_ptr(), null(), 0, null_mut(), null_mut()) };
    assert_eq!(status, RYVEX_ERR_INTERP, "{}", last_error());

    // An alignment that is not a power of two is refused.
    let f = bad.function("other", &[RYVEX_TYPE_PTR], &[]);
    let b = bad.builder();
    b.at(f, 0);
    let p = bad.param(f, 0);
    let mut out = u32::MAX;
    // SAFETY: a live builder and a valid output.
    unsafe {
        assert_eq!(ryvex_build_load_aligned(b.0, RYVEX_TYPE_I32, p, 0, 3, &mut out), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_store_aligned(b.0, p, p, 0, 6), RYVEX_ERR_INVALID);
    }
    assert_eq!(out, u32::MAX);
}

/// `export fn @main() -> i64`: the accesses of [`misaligned`] at the same
/// odd offsets, each hinting an alignment on its size that its address does
/// not have (`hint 8` at an offset of 1...), and one hinting the alignment
/// its address has; gives what [`misaligned`] gives.
fn hinted(m: &Module) {
    m.data("buffer", true, &(1..=32).collect::<Vec<u8>>());
    let f = m.function("main", &[], &[RYVEX_TYPE_I64]);
    let b = m.builder();
    b.at(f, 0);
    let p = b.addr("buffer");
    let x = b.load_hinted(RYVEX_TYPE_I64, p, 1, 8);
    let y = b.load_hinted(RYVEX_TYPE_I32, p, 6, 4);
    let z = b.load_hinted(RYVEX_TYPE_I16, p, 11, 2);
    b.store_hinted(x, p, 17, 8);
    let w = b.load_hinted(RYVEX_TYPE_I64, p, 17, 8);
    let g = b.load_hinted(RYVEX_TYPE_F64, p, 3, 8);
    b.store_hinted(g, p, 21, 8);
    let h = b.load_hinted(RYVEX_TYPE_I64, p, 21, 8);
    let natural = b.load_hinted(RYVEX_TYPE_I64, p, 8, 8);
    let y = b.cast(RYVEX_CAST_ZEXT, y, RYVEX_TYPE_I64);
    let z = b.cast(RYVEX_CAST_ZEXT, z, RYVEX_TYPE_I64);
    let mut s = b.bin(RYVEX_BINOP_XOR, x, y);
    for v in [z, w, h, natural] {
        let k = b.iconst(RYVEX_TYPE_I64, 31);
        s = b.bin(RYVEX_BINOP_MUL, s, k);
        s = b.bin(RYVEX_BINOP_XOR, s, v);
    }
    let k = b.iconst(RYVEX_TYPE_I64, 7);
    let r = b.bin(RYVEX_BINOP_LSHR, s, k);
    let mask = b.iconst(RYVEX_TYPE_I64, 0x7f);
    let r = b.bin(RYVEX_BINOP_AND, r, mask);
    b.ret(r);
}

#[test]
fn accesses_hint_their_alignment() {
    let m = Module::new();
    hinted(&m);
    m.verify();
    let text = m.text();
    assert!(text.contains("+1 hint 8\n") && text.contains("+6 hint 4\n") && text.contains("+8 hint 8\n"), "{text}");
    assert!(text.lines().filter(|l| l.contains(" = load ") || l.contains("store ")).all(|l| !l.contains(" align ")));
    assert_eq!(Module::parse(&text).text(), text);
    // A hint is no promise: the interpreter runs the accesses at odd
    // addresses, before and after the optimizer.
    let want = misaligned_expected(false);
    assert_eq!(m.run("main", &[]).0 as i64, want);
    let o = m.clone_module();
    o.optimize(RYVEX_O2);
    o.verify();
    assert_eq!(o.run("main", &[]).0 as i64, want);
    // The executables run them too: whole on x86-64, AArch64 and RISC-V
    // (whose Linux takes a misaligned access), after a test of the address
    // on SPARC64 (which QEMU stops on a misaligned access), with lwl/lwr on
    // MIPS64.
    for (arch, name) in [
        (RYVEX_ARCH_X86_64, "x86_64"),
        (RYVEX_ARCH_AARCH64, "aarch64"),
        (RYVEX_ARCH_RISCV64, "riscv64"),
        (RYVEX_ARCH_SPARC64, "sparc64"),
        (RYVEX_ARCH_MIPS64, "mips64"),
    ] {
        for level in [RYVEX_O0, RYVEX_O2] {
            let exe = m.compile(arch, RYVEX_OUTPUT_EXECUTABLE, level);
            if let Some((code, _)) = run_executable(arch, &format!("capi-hinted-{name}-O{level}"), &exe) {
                let big = matches!(arch, RYVEX_ARCH_SPARC64 | RYVEX_ARCH_MIPS64);
                assert_eq!(code as i64, misaligned_expected(big), "{name} at O{level}");
            }
        }
    }

    // A hint that is not a power of two is refused.
    let f = m.function("other", &[RYVEX_TYPE_PTR], &[]);
    let b = m.builder();
    b.at(f, 0);
    let p = m.param(f, 0);
    let mut out = u32::MAX;
    // SAFETY: a live builder and a valid output.
    unsafe {
        assert_eq!(ryvex_build_load_hinted(b.0, RYVEX_TYPE_I32, p, 0, 3, &mut out), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_store_hinted(b.0, p, p, 0, 12), RYVEX_ERR_INVALID);
    }
    assert_eq!(out, u32::MAX);
    assert!(last_error().contains("not 0 or a power of two"), "{}", last_error());
    // 0 hints nothing, as ryvex_build_load.
    let v = b.load_hinted(RYVEX_TYPE_I32, p, 4, 0);
    b.store_hinted(v, p, 8, 0);
    b.ret_void();
    m.verify();
    assert!(m.text().contains(" = load v0+4\n") && m.text().contains(", v0+8\n"), "{}", m.text());

    // An access says an alignment or a hint, not both.
    let text = "fn @f(ptr) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:i32 = load v0+1 align 1 hint 4\n  ret v1\n}\n";
    let both = Module::parse(text);
    // SAFETY: a live module.
    assert_eq!(unsafe { ryvex_module_verify(both.0) }, RYVEX_ERR_VERIFY, "{}", last_error());
    assert!(last_error().contains("not both"), "{}", last_error());
}

/// `add`, `sub`, `mul` and `shl` that promise not to wrap: the text of the
/// IR says so, the interpreter and the backends compute them, the
/// optimizer keeps a loop of them right; flags on another operation or on
/// a `ptr` are refused.
#[test]
fn arithmetic_promises_not_to_wrap() {
    let m = Module::new();
    // fn @sum(i32 n) -> i64: the sum of i * 3 for i from 0 below n, the
    // index an i32 that grows by `add nsw` and is widened in the loop.
    let f = m.function("sum", &[RYVEX_TYPE_I32], &[RYVEX_TYPE_I64]);
    let (head, body, done) = (m.block(f), m.block(f), m.block(f));
    let b = m.builder();
    b.at(f, 0);
    let n = m.param(f, 0);
    let zero = b.iconst(RYVEX_TYPE_I32, 0);
    let zero64 = b.iconst(RYVEX_TYPE_I64, 0);
    b.jump(head);
    b.at(f, head);
    let i = b.phi(RYVEX_TYPE_I32);
    let acc = b.phi(RYVEX_TYPE_I64);
    m.incoming(f, i, 0, zero);
    m.incoming(f, acc, 0, zero64);
    let more = b.icmp(RYVEX_ICMP_SLT, i, n);
    b.br(more, body, done);
    b.at(f, body);
    let three = b.iconst(RYVEX_TYPE_I32, 3);
    let t = b.bin_wrap(RYVEX_BINOP_MUL, i, three, RYVEX_WRAP_NSW);
    let wide = b.cast(RYVEX_CAST_SEXT, t, RYVEX_TYPE_I64);
    let next_acc = b.bin_wrap(RYVEX_BINOP_ADD, acc, wide, RYVEX_WRAP_NSW | RYVEX_WRAP_NUW);
    let one = b.iconst(RYVEX_TYPE_I32, 1);
    let next = b.bin_wrap(RYVEX_BINOP_ADD, i, one, RYVEX_WRAP_NSW);
    b.jump(head);
    m.incoming(f, i, body, next);
    m.incoming(f, acc, body, next_acc);
    b.at(f, done);
    b.ret(acc);
    m.verify();
    let text = m.text();
    assert!(text.contains("= mul nsw ") && text.contains("= add nuw nsw ") && text.contains("= add nsw "), "{text}");
    assert_eq!(m.run("sum", &[100]).0, 14850);
    // Read back from its text, the same.
    let again = Module::parse(&text);
    assert_eq!(again.text(), text);

    // Flags on a division, on floats or on a pointer are refused.
    let g = m.function("other", &[RYVEX_TYPE_PTR, RYVEX_TYPE_F64, RYVEX_TYPE_I32], &[]);
    b.at(g, 0);
    let (p, x, k) = (m.param(g, 0), m.param(g, 1), m.param(g, 2));
    let mut out = u32::MAX;
    // SAFETY: a live builder and a valid output.
    unsafe {
        let nsw = RYVEX_WRAP_NSW;
        assert_eq!(ryvex_build_bin_wrap(b.0, RYVEX_BINOP_SDIV, k, k, nsw, &mut out), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_bin_wrap(b.0, RYVEX_BINOP_FADD, x, x, nsw, &mut out), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_bin_wrap(b.0, RYVEX_BINOP_ADD, p, p, nsw, &mut out), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_bin_wrap(b.0, RYVEX_BINOP_ADD, k, k, 4, &mut out), RYVEX_ERR_INVALID);
    }
    assert_eq!(out, u32::MAX);
    // No flags is ryvex_build_bin.
    b.bin_wrap(RYVEX_BINOP_SDIV, k, k, 0);
    b.ret_void();
    m.verify();
}

/// The flags of an ELF64 header of big-endian PowerPC64: 1 for ELFv1, 2 for
/// ELFv2.
fn ppc64_flags(elf: &[u8]) -> u32 {
    assert_eq!((&elf[..4], elf[4], elf[5]), (&b"\x7fELF"[..], 2, 2), "a big-endian ELF64 file");
    u32::from_be_bytes(elf[48..52].try_into().unwrap())
}

/// Links objects of PowerPC64 ELFv1 statically with glibc by GNU ld (clang
/// drives the `ld` of the cross binutils, under `/usr` or
/// `$RYVEX_CROSS_ROOT/usr`) and runs the program under qemu-ppc64; None,
/// after saying what is missing, when something is.
fn run_elfv1(name: &str, object: &[u8]) -> Option<(i32, Vec<u8>)> {
    const TRIPLE: &str = "powerpc64-linux-gnu";
    let root = std::env::var("RYVEX_CROSS_ROOT").ok();
    let usr = std::path::Path::new(root.as_deref().unwrap_or("/")).join("usr");
    let ld = usr.join("bin").join(format!("{TRIPLE}-ld"));
    let works = |tool: &str, args: &[&str]| Command::new(tool).args(args).output().is_ok_and(|o| o.status.success());
    let missing = if !works("qemu-ppc64", &["--version"]) {
        Some("qemu-ppc64".to_string())
    } else if !usr.join(TRIPLE).join("lib/libc.a").exists() || !usr.join("lib/gcc-cross").join(TRIPLE).is_dir() {
        Some(format!("C library of {TRIPLE} under {}", usr.display()))
    } else if !ld.exists() {
        Some(format!("{TRIPLE}-ld"))
    } else {
        ["clang", "clang-21", "clang-20", "clang-19", "clang-18"]
            .into_iter()
            .all(|c| !works(c, &["--version"]))
            .then(|| "clang".to_string())
    };
    if let Some(what) = missing {
        eprintln!("skipped: no {what}, the {name} object is not linked");
        return None;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (obj, exe) = (dir.join(format!("{name}.o")), dir.join(name));
    std::fs::write(&obj, object).unwrap();
    let clang = ["clang", "clang-21", "clang-20", "clang-19", "clang-18"]
        .into_iter()
        .find(|c| works(c, &["--version"]))
        .unwrap();
    let mut link = Command::new(clang);
    link.arg(format!("--target={TRIPLE}"))
        .arg(format!("--gcc-toolchain={}", usr.display()))
        .arg(format!("--sysroot={}", usr.join(TRIPLE).display()))
        .arg("-static")
        .arg(format!("--ld-path={}", ld.display()))
        .arg(&obj)
        .arg("-o")
        .arg(&exe);
    // The ld unpacked under RYVEX_CROSS_ROOT finds its libbfd there.
    let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
    if root.is_some() && libs.is_dir() {
        let old = std::env::var("LD_LIBRARY_PATH").map(|o| format!(":{o}")).unwrap_or_default();
        link.env("LD_LIBRARY_PATH", format!("{}{old}", libs.display()));
    }
    let linked = link.output().unwrap();
    assert!(linked.status.success(), "GNU ld: {}", String::from_utf8_lossy(&linked.stderr));
    let out = Command::new("qemu-ppc64").arg(&exe).output().unwrap();
    Some((out.status.code().unwrap(), out.stdout))
}

#[test]
fn writes_objects_of_ppc64_elfv1_for_gnu_ld() {
    let m = Module::new();
    program(&m, 1_234_567, 10.75);
    let want = (kitchen_expected(1_234_567, 10.75) & 0x7f) as i32;
    assert_eq!(ppc64_flags(&m.compile(RYVEX_ARCH_PPC64, RYVEX_OUTPUT_OBJECT, RYVEX_O2)), 2);
    for level in [RYVEX_O0, RYVEX_O2] {
        let obj = m.compile(RYVEX_ARCH_PPC64_ELFV1, RYVEX_OUTPUT_OBJECT, level);
        assert_eq!(ppc64_flags(&obj), 1, "an object of ELFv1");
        assert_eq!(u16::from_be_bytes([obj[16], obj[17]]), 1, "an object is ET_REL");
        if let Some((code, out)) = run_elfv1(&format!("capi-ppc64-elfv1-O{level}"), &obj) {
            assert_eq!((code, out.as_slice()), (want, &b"hello\n"[..]), "ELFv1 at O{level}");
        }
    }
    // RYVEX does not link ELFv1 itself.
    let mut buf = Buffer { data: null_mut(), len: 0 };
    // SAFETY: a live module and a valid output.
    let status = unsafe { ryvex_compile(m.0, RYVEX_ARCH_PPC64_ELFV1, RYVEX_OUTPUT_EXECUTABLE, RYVEX_O2, &mut buf) };
    assert_eq!(status, RYVEX_ERR_UNSUPPORTED);
    assert!(buf.data.is_null());
    assert!(last_error().contains("GNU ld"), "{}", last_error());
}

extern "C" fn host_mix(a: i64, b: i64) -> i64 {
    a * 100 + b
}

#[test]
fn the_jit_calls_functions_of_the_host() {
    let m = Module::new();
    let f = m.function("use_host", &[RYVEX_TYPE_I64], &[RYVEX_TYPE_I64]);
    let b = m.builder();
    b.at(f, 0);
    let x = m.param(f, 0);
    let k = b.iconst(RYVEX_TYPE_I64, 7);
    let r = b.call("host_mix", &[x, k], RYVEX_TYPE_I64);
    let p = b.addr("answer");
    let answer = b.load(RYVEX_TYPE_I64, p, 0);
    let r = b.bin(RYVEX_BINOP_ADD, r, answer);
    b.ret(r);
    m.data("answer", true, &42u64.to_le_bytes());
    m.verify();
    let names = [c("host_mix")];
    let name_ptrs = [names[0].as_ptr()];
    let addrs = [host_mix as *mut c_void];
    let mut jit = null_mut();
    // SAFETY: a live module, arrays of one name and one address, a valid output.
    let status = unsafe { ryvex_jit_create(m.0, RYVEX_O2, name_ptrs.as_ptr(), addrs.as_ptr(), 1, &mut jit) };
    if !host_has_jit() {
        assert_eq!(status, RYVEX_ERR_UNSUPPORTED);
        return;
    }
    ok!(status);
    let mut fp = None;
    let mut data = null_mut();
    // SAFETY: a live JIT, valid outputs; @use_host is i64 -> i64 and @answer holds an i64.
    unsafe {
        ok!(ryvex_jit_function(jit, c("use_host").as_ptr(), &mut fp));
        let use_host: extern "C" fn(i64) -> i64 = std::mem::transmute(fp.unwrap());
        assert_eq!(use_host(5), 549);
        ok!(ryvex_jit_address(jit, c("answer").as_ptr(), &mut data));
        assert_eq!(*(data as *const u64), 42);
        assert_eq!(ryvex_jit_function(jit, c("nothing").as_ptr(), &mut fp), RYVEX_ERR_NOT_FOUND);
        ryvex_jit_free(jit);
    }
    // Without the host function, the symbol is undefined.
    // SAFETY: a live module, no symbols, a valid output.
    let status = unsafe { ryvex_jit_create(m.0, RYVEX_O0, null(), null(), 0, &mut jit) };
    assert_eq!(status, RYVEX_ERR_JIT);
    assert!(last_error().contains("host_mix"), "{}", last_error());
}

#[test]
fn bad_input_gives_errors_not_crashes() {
    let m = Module::new();
    let f = factorial(&m);
    let b = m.builder();
    let mut v = 0u32;
    let mut out = null_mut();
    // SAFETY: every pointer is valid or deliberately null; ids are deliberately wrong.
    unsafe {
        assert_eq!(ryvex_module_create(null_mut()), RYVEX_ERR_NULL);
        assert_eq!(ryvex_module_verify(null()), RYVEX_ERR_NULL);
        assert!(last_error().contains("m is NULL"));
        assert_eq!(ryvex_build_iconst(null_mut(), RYVEX_TYPE_I64, 1, &mut v), RYVEX_ERR_NULL);
        // No position yet.
        assert_eq!(ryvex_build_iconst(b.0, RYVEX_TYPE_I64, 1, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_builder_position(b.0, 99, 0), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_builder_position(b.0, f, 99), RYVEX_ERR_INVALID);
        ok!(ryvex_builder_position(b.0, f, 0));
        let (mut pf, mut pb) = (u32::MAX, u32::MAX);
        ok!(ryvex_builder_get_position(b.0, &mut pf, &mut pb));
        assert_eq!((pf, pb), (f, 0));
        assert_eq!(ryvex_build_iconst(b.0, RYVEX_TYPE_VOID, 1, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_iconst(b.0, 42, 1, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_bin(b.0, 99, 0, 0, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_bin(b.0, RYVEX_BINOP_ADD, 0, 9999, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_jump(b.0, 9999), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_build_call(b.0, null(), null(), 0, RYVEX_TYPE_VOID, &mut v), RYVEX_ERR_NULL);
        assert_eq!(ryvex_build_call(b.0, c("g").as_ptr(), null(), 2, RYVEX_TYPE_VOID, &mut v), RYVEX_ERR_NULL);
        assert_eq!(ryvex_build_result(b.0, 0, 1, RYVEX_TYPE_I64, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_phi_add_incoming(m.0, f, 0, 0, 0), RYVEX_ERR_INVALID, "v0 is not a phi");
        assert_eq!(ryvex_function_param(m.0, f, 1, &mut v), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_value_type(m.0, f, 9999, &mut v), RYVEX_ERR_INVALID);
        ok!(ryvex_value_type(m.0, f, 0, &mut v));
        assert_eq!(v, RYVEX_TYPE_I64);

        // Names: unknown, taken, not UTF-8.
        assert_eq!(ryvex_module_get_function(m.0, c("nope").as_ptr(), &mut v), RYVEX_ERR_NOT_FOUND);
        let i64s = [RYVEX_TYPE_I64];
        let add =
            |name: *const c_char| ryvex_module_add_function(m.0, name, 0, i64s.as_ptr(), 1, null(), 0, null_mut());
        assert_eq!(add(c("fact").as_ptr()), RYVEX_ERR_INVALID);
        assert_eq!(add(c"\xff\xfe".as_ptr()), RYVEX_ERR_INVALID);
        assert_eq!(
            ryvex_module_add_function(m.0, c("g").as_ptr(), 0, [0u32].as_ptr(), 1, null(), 0, null_mut()),
            RYVEX_ERR_INVALID
        );
        assert_eq!(
            ryvex_module_add_function(m.0, c("g").as_ptr(), 4, null(), 0, null(), 0, null_mut()),
            RYVEX_ERR_INVALID
        );
        assert_eq!(
            ryvex_module_add_data(m.0, c("d").as_ptr(), 0, 0, 3, null(), 0, null_mut()),
            RYVEX_ERR_INVALID,
            "an alignment of 3"
        );
        let mut d = 0;
        ok!(ryvex_module_add_data(m.0, c("d").as_ptr(), 0, 0, 8, [0u8; 4].as_ptr(), 4, &mut d));
        assert_eq!(ryvex_data_add_reloc(m.0, d, 0, c("fact").as_ptr(), 0), RYVEX_ERR_INVALID, "8 bytes past 4");
        assert_eq!(ryvex_data_add_reloc(m.0, 99, 0, c("fact").as_ptr(), 0), RYVEX_ERR_INVALID);

        // Weak symbols, other names, sections.
        ok!(ryvex_module_add_weak_ref(m.0, c("hook").as_ptr()));
        ok!(ryvex_module_add_weak_ref(m.0, c("hook").as_ptr()));
        ok!(ryvex_module_add_alias(m.0, c("fact2").as_ptr(), RYVEX_LINKAGE_WEAK, c("fact").as_ptr(), 0));
        ok!(ryvex_module_add_alias(m.0, c("d2").as_ptr(), RYVEX_LINKAGE_ONCE, c("d").as_ptr(), 2));
        assert_eq!(
            ryvex_module_add_alias(m.0, c("d3").as_ptr(), RYVEX_LINKAGE_ONCE, c("d").as_ptr(), 5),
            RYVEX_ERR_INVALID
        );
        assert_eq!(ryvex_module_add_alias(m.0, c("d2").as_ptr(), 0, c("d").as_ptr(), 0), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_module_add_alias(m.0, c("x").as_ptr(), 0, c("nope").as_ptr(), 0), RYVEX_ERR_NOT_FOUND);
        ok!(ryvex_data_set_section(m.0, d, c(".mine").as_ptr()));
        assert_eq!(ryvex_data_set_section(m.0, d, c("").as_ptr()), RYVEX_ERR_INVALID);
        ok!(ryvex_function_set_section(m.0, 0, c(".text.mine").as_ptr()));
        let mut printed = null_mut();
        ok!(ryvex_module_print(m.0, &mut printed));
        let text = std::ffi::CStr::from_ptr(printed).to_str().unwrap().to_string();
        ryvex_string_free(printed);
        for want in
            ["extern weak @hook", "weak alias @fact2 = @fact", "once alias @d2 = @d+2", "\".mine\"", "\".text.mine\""]
        {
            assert!(text.contains(want), "{want}: {text}");
        }
        ok!(ryvex_function_set_section(m.0, 0, null()));

        // Text that does not parse, modules that do not verify.
        assert_eq!(ryvex_module_parse(c("fn @f( {").as_ptr(), &mut out), RYVEX_ERR_PARSE);
        assert!(out.is_null(), "no output on failure");
        assert_eq!(ryvex_module_parse(null(), &mut out), RYVEX_ERR_NULL);
        let broken = Module::parse(
            "export fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i8 = icmp eq v0, v0\n  ret v1\n}\n",
        );
        assert_eq!(ryvex_module_verify(broken.0), RYVEX_ERR_VERIFY);
        assert!(last_error().contains("returns i8"), "{}", last_error());
        assert_eq!(ryvex_module_optimize(broken.0, RYVEX_O2), RYVEX_ERR_VERIFY);
        let mut buf = Buffer { data: null_mut(), len: 0 };
        assert_eq!(ryvex_compile(broken.0, RYVEX_ARCH_X86_64, 0, RYVEX_O2, &mut buf), RYVEX_ERR_VERIFY);
        assert!(buf.data.is_null());
        assert_eq!(ryvex_module_optimize(m.0, 7), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_compile(m.0, RYVEX_ARCH_PPC64_ELFV1 + 1, 0, RYVEX_O2, &mut buf), RYVEX_ERR_INVALID);

        // No main for an executable.
        let lib = Module::new();
        factorial(&lib);
        assert_eq!(ryvex_compile(lib.0, RYVEX_ARCH_X86_64, 0, RYVEX_O2, &mut buf), RYVEX_ERR_CODEGEN);
        assert!(last_error().contains("main"), "{}", last_error());

        // The interpreter: unknown entry, wrong arguments.
        assert_eq!(ryvex_interpret(lib.0, c("nope").as_ptr(), null(), 0, null_mut(), null_mut()), RYVEX_ERR_NOT_FOUND);
        assert_eq!(ryvex_interpret(lib.0, c("fact").as_ptr(), null(), 0, null_mut(), null_mut()), RYVEX_ERR_INVALID);
        assert_eq!(ryvex_interpret(lib.0, c("fact").as_ptr(), null(), 1, null_mut(), null_mut()), RYVEX_ERR_NULL);

        // Freeing NULL does nothing; a freed buffer is emptied.
        ryvex_module_free(null_mut());
        ryvex_builder_free(null_mut());
        ryvex_jit_free(null_mut());
        ryvex_string_free(null_mut());
        ryvex_buffer_free(null_mut());
        ryvex_buffer_free(&mut buf);
        assert_eq!(ryvex_jit_function(null(), c("f").as_ptr(), &mut None), RYVEX_ERR_NULL);
    }
}

#[test]
fn names_and_version() {
    // SAFETY: the library returns static NUL-terminated strings.
    let name = |s| unsafe { CStr::from_ptr(ryvex_status_name(s)) }.to_str().unwrap();
    assert_eq!(name(RYVEX_OK), "RYVEX_OK");
    assert_eq!(name(RYVEX_ERR_PANIC), "RYVEX_ERR_PANIC");
    assert_eq!(name(1000), "RYVEX_ERR_UNKNOWN");
    // SAFETY: as above.
    let version = unsafe { CStr::from_ptr(ryvex_version()) }.to_str().unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let mut count = 0;
    let m = Module::new();
    // SAFETY: a live module and a valid output.
    ok!(unsafe { ryvex_module_function_count(m.0, &mut count) });
    assert_eq!(count, 0);
}

/// `fma` rounds once: `(1 + 2^-52) * (1 - 2^-52) - 1` is `-2^-104`, which
/// the product rounded first loses; `fmuladd` computes either.
#[test]
fn fused_multiplication_addition() {
    let m = Module::new();
    let f = m.function("fused", &[RYVEX_TYPE_F64, RYVEX_TYPE_F64, RYVEX_TYPE_F64], &[RYVEX_TYPE_I64]);
    let b = m.builder();
    b.at(f, 0);
    let (x, y, z) = (m.param(f, 0), m.param(f, 1), m.param(f, 2));
    let r = b.fma(RYVEX_FMA_FMA, x, y, z);
    let bits = b.cast(RYVEX_CAST_BITCAST, r, RYVEX_TYPE_I64);
    b.ret(bits);
    m.verify();
    let (one_up, one_down) = (1.0 + f64::EPSILON, 1.0 - f64::EPSILON);
    let args = [one_up.to_bits(), one_down.to_bits(), (-1.0f64).to_bits()];
    assert_eq!(f64::from_bits(m.run("fused", &args).0), -(2.0f64.powi(-104)));
    m.optimize(RYVEX_O2);
    assert_eq!(f64::from_bits(m.run("fused", &args).0), -(2.0f64.powi(-104)));
    // An operation the header does not name: refused.
    let mut out = 0;
    // SAFETY: a live builder and a valid output.
    assert_ne!(unsafe { ryvex_build_fma(b.0, 2, x, y, z, &mut out) }, RYVEX_OK);
}

#[test]
fn several_results_and_parameters() {
    let m = Module::parse(
        "export fn @swap(i64, i32) -> (i32, i64) {\nb0:\n  v0:i64 = param 0\n  v1:i32 = param 1\n  retx 1, v0\n  ret v1\n}\n",
    );
    m.verify();
    let f = m.find("swap");
    let mut n = 0;
    let mut ty = 0;
    // SAFETY: a live module and valid outputs.
    unsafe {
        ok!(ryvex_function_param_count(m.0, f, &mut n));
        ok!(ryvex_value_type(m.0, f, m.param(f, 1), &mut ty));
    }
    assert_eq!((n, ty), (2, RYVEX_TYPE_I32));
    let g = m.function("user", &[], &[RYVEX_TYPE_I64]);
    let b = m.builder();
    b.at(g, 0);
    let x = b.iconst(RYVEX_TYPE_I64, 40);
    let y = b.iconst(RYVEX_TYPE_I32, 2);
    let call = b.call("swap", &[x, y], RYVEX_TYPE_I32);
    let second = b.result(call, 1, RYVEX_TYPE_I64);
    let first = b.cast(RYVEX_CAST_SEXT, call, RYVEX_TYPE_I64);
    let sum = b.bin(RYVEX_BINOP_ADD, first, second);
    b.ret(sum);
    m.verify();
    assert_eq!(m.run("user", &[]).0, 42);
    m.optimize(RYVEX_O2);
    assert_eq!(m.run("user", &[]).0, 42);
}
