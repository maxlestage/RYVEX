use ryvex_ir::{interp, parse};
use ryvex_jit::{Jit, JitBuilder};

/// The JIT runs on x86-64, and on AArch64 Linux.
fn runs_here() -> bool {
    use ryvex_codegen::Arch;
    matches!(Arch::host(), Some(Arch::X86_64)) || (Arch::host() == Some(Arch::Aarch64) && cfg!(target_os = "linux"))
}

const FIB: &str = r#"
export fn @fib(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 2
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @fib(v4)
  v6:i64 = sub v0, v1
  v7:i64 = call @fib(v6)
  v8:i64 = add v5, v7
  ret v8
}

data mut @counter align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00"

export fn @bump(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @counter
  v2:i64 = load v1
  v3:i64 = add v2, v0
  store v3, v1
  ret v3
}

export fn @hypot2(f64, f64) -> f64 {
b0:
  v0:f64 = param 0
  v1:f64 = param 1
  v2:f64 = fmul v0, v0
  v3:f64 = fmul v1, v1
  v4:f64 = fadd v2, v3
  ret v4
}
"#;

#[test]
fn calls_compiled_functions() {
    if !runs_here() {
        return;
    }
    let m = parse::module(FIB).unwrap();
    let jit = Jit::new(&m).unwrap();
    // SAFETY: the signatures match the IR.
    let fib: extern "C" fn(i64) -> i64 = unsafe { jit.get("fib") }.unwrap();
    let bump: extern "C" fn(i64) -> i64 = unsafe { jit.get("bump") }.unwrap();
    let hypot2: extern "C" fn(f64, f64) -> f64 = unsafe { jit.get("hypot2") }.unwrap();
    for n in 0..25 {
        let want = interp::run(&m, "fib", &[n], 10_000_000).unwrap().code;
        assert_eq!(fib(n as i64), want);
    }
    assert_eq!(bump(5), 5);
    assert_eq!(bump(7), 12);
    assert_eq!(hypot2(3.0, 4.0), 25.0);
}

extern "C" fn host_square(x: i64) -> i64 {
    x * x
}

#[test]
fn calls_back_into_the_host() {
    if !runs_here() {
        return;
    }
    let text = r#"
export fn @sum_squares(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v2], [b2: v6]
  v4:i64 = phi [b0: v1], [b2: v7]
  v5:i8 = icmp sle v3, v0
  br v5, b2, b3
b2:
  v8:i64 = call @square(v3)
  v7:i64 = add v4, v8
  v6:i64 = add v3, v2
  jump b1
b3:
  ret v4
}
"#;
    let m = parse::module(text).unwrap();
    assert!(Jit::new(&m).is_err(), "square is not defined");
    let jit =
        JitBuilder::new().define("square", host_square as extern "C" fn(i64) -> i64 as usize).compile(&m).unwrap();
    // SAFETY: the signature matches the IR.
    let f: extern "C" fn(i64) -> i64 = unsafe { jit.get("sum_squares") }.unwrap();
    assert_eq!(f(10), 385);
}
