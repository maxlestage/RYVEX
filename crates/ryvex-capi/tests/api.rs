//! The C API called from Rust, through its `extern "C"` functions.

mod common;

use common::*;
use ryvex_capi::consts::*;
use ryvex_capi::*;
use std::ffi::{CStr, c_void};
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
    if host_is_x86_64() {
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
    if host_is_x86_64() {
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
    if !host_is_x86_64() {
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
        let add = |name: *const i8| ryvex_module_add_function(m.0, name, 0, i64s.as_ptr(), 1, null(), 0, null_mut());
        assert_eq!(add(c("fact").as_ptr()), RYVEX_ERR_INVALID);
        assert_eq!(add(c"\xff\xfe".as_ptr()), RYVEX_ERR_INVALID);
        assert_eq!(
            ryvex_module_add_function(m.0, c("g").as_ptr(), 0, [0u32].as_ptr(), 1, null(), 0, null_mut()),
            RYVEX_ERR_INVALID
        );
        assert_eq!(
            ryvex_module_add_function(m.0, c("g").as_ptr(), 2, null(), 0, null(), 0, null_mut()),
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
        assert_eq!(ryvex_compile(m.0, RYVEX_ARCH_SPARC64 + 1, 0, RYVEX_O2, &mut buf), RYVEX_ERR_INVALID);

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
