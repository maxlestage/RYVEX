//! The ILP32D convention, checked against clang: an object of the backend
//! and one of `clang --target=riscv32-unknown-linux-gnu -mabi=ilp32d` call
//! each other, linked by `ld.lld` and run under `qemu-riscv32`. Narrow
//! integers in a0-a7 (unsigned: the IR does not say their sign), `i64` in
//! pairs of registers and in a0:a1, floats in fa0-fa7 and fa0, a structure
//! through the address in a0, addresses in data (`.rela.data`), and the
//! registers each side keeps. The C side has no conversion between `long
//! long` and the floats and no division of `long long`: those are calls of
//! the runtime of the compiler, which a static program of RYVEX has not.

use ryvex_codegen::Backend;
use ryvex_ir::parse;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-rv32-clang-{name}-{}", std::process::id()));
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
    Command::new(tool).arg(arg).output().is_ok_and(|o| o.status.success())
}

const C: &str = r#"
typedef struct { int a, b, c; } Three;
extern long long ry_poly(long long x, int y, double z);
extern double ry_avg(double a, float b, int c);
long long c_mix(unsigned char a, unsigned short b, int c, long long d, double e, float f) {
  return a + b + c + d + (int)(e * 2) + (int)f;
}
double c_scale(double x, long long k) { return x * (int)(k >> 2) * 4; }
float c_half(float x) { return x / 2; }
Three c_three(int x) { Three t = {x, x * 2, x * 3}; return t; }
long long c_calls_back(long long x) {
  long long s = 0;
  for (int i = 0; i < 4; i++) s += ry_poly(x + i, i, 0.5) ^ (s << 3);
  return s + (int)(ry_avg(1.0, 2.0f, 3) * 1000);
}
"#;

const PROGRAM: &str = r#"
data @nl align 1 = "\n"
data @minus align 1 = "-"
; Addresses in data: `.rela.data` for the linker.
data @table align 8 = zeroes 16 { 0: @nl, 8: @minus+0 }

fn @print(i64) {
b0:
  v0:i64 = param 0
  v1:ptr = slot 32, 8
  v2:i64 = iconst 0
  v3:i8 = icmp slt v0, v2
  br v3, b1, b2
b1:
  v4:ptr = addr @minus
  v5:i32 = iconst 1
  v6:i64 = iconst 1
  v7:i64 = sys write(v5, v4, v6)
  jump b2
b2:
  v9:i64 = neg v0
  v8:i64 = select v3, v9, v0
  v10:i64 = iconst 32
  v11:i64 = iconst 10
  v12:i64 = iconst 48
  v13:i64 = iconst 1
  v14:i64 = bitcast v1
  jump b3
b3:
  v15:i64 = phi [b2: v8], [b3: v17]
  v16:i64 = phi [b2: v10], [b3: v18]
  v17:i64 = udiv v15, v11
  v19:i64 = urem v15, v11
  v20:i64 = add v19, v12
  v21:i8 = trunc v20
  v18:i64 = sub v16, v13
  v22:i64 = add v14, v18
  v23:ptr = bitcast v22
  store v21, v23
  v24:i8 = icmp ne v17, v2
  br v24, b3, b4
b4:
  v25:i64 = add v14, v18
  v26:ptr = bitcast v25
  v27:i64 = sub v10, v18
  v28:i32 = iconst 1
  v29:i64 = sys write(v28, v26, v27)
  v30:ptr = addr @nl
  v31:i64 = sys write(v28, v30, v13)
  ret
}

; Many 64-bit values alive at once, in pairs of registers: saved ones are
; taken, which the caller keeps its own values in.
export fn @ry_poly(i64, i32, f64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:f64 = param 2
  v3:i64 = mul v0, v0
  v4:i64 = sext v1
  v5:i64 = mul v0, v4
  v6:i64 = xor v3, v5
  v7:i64 = iconst 1000
  v8:i64 = mul v4, v7
  v9:i64 = add v6, v8
  v10:f64 = fconst 4.0
  v11:f64 = fmul v2, v10
  v12:i64 = fptosi v11
  v13:i64 = add v9, v12
  v14:i64 = iconst 3
  v15:i64 = ashr v3, v14
  v16:i64 = add v13, v15
  v17:i64 = iconst 2
  v18:i64 = shl v5, v17
  v19:i64 = sub v16, v18
  ret v19
}

export fn @ry_avg(f64, f32, i32) -> f64 {
b0:
  v0:f64 = param 0
  v1:f32 = param 1
  v2:i32 = param 2
  v3:f64 = fpext v1
  v4:f64 = sitofp v2
  v5:f64 = fadd v0, v3
  v6:f64 = fadd v5, v4
  v7:f64 = fconst 3.0
  v8:f64 = fdiv v6, v7
  ret v8
}

export fn @main() -> i32 {
b0:
  v0:i8 = iconst 251
  v1:i16 = iconst 65236
  v2:i32 = iconst 100000
  v3:i64 = iconst -5000000000
  v4:f64 = fconst 2.75
  v5:f32 = fconst 7.75
  v6:i64 = call @c_mix(v0, v1, v2, v3, v4, v5)
  call @print(v6)
  v7:f64 = fconst 1.5
  v8:i64 = iconst -3000000000
  v9:f64 = call @c_scale(v7, v8)
  v10:i64 = fptosi v9
  call @print(v10)
  v11:f32 = fconst 5.0
  v12:f32 = call @c_half(v11)
  v13:f64 = fpext v12
  v14:f64 = fconst 10.0
  v15:f64 = fmul v13, v14
  v16:i64 = fptosi v15
  call @print(v16)
  v17:ptr = slot 12, 4
  v18:i32 = iconst 7
  call @c_three(sret v17, v18)
  v19:i32 = load v17
  v20:i32 = load v17+4
  v21:i32 = load v17+8
  v22:i64 = sext v19
  v23:i64 = sext v20
  v24:i64 = sext v21
  call @print(v22)
  call @print(v23)
  call @print(v24)
  v25:i64 = iconst 10
  v26:i64 = call @c_calls_back(v25)
  call @print(v26)
  v28:ptr = addr @table
  v29:ptr = load v28+8
  v30:ptr = addr @minus
  v31:i8 = icmp eq v29, v30
  v32:ptr = load v28
  v33:ptr = addr @nl
  v34:i8 = icmp eq v32, v33
  v35:i8 = and v31, v34
  v36:i64 = zext v35
  call @print(v36)
  v27:i32 = iconst 3
  ret v27
}
"#;

#[test]
fn calls_between_ryvex_and_clang() {
    if !have("clang", "--version") || !have("ld.lld", "--version") || !have("qemu-riscv32", "-version") {
        eprintln!("no clang, ld.lld or qemu-riscv32: skipped");
        return;
    }
    let dir = TempDir::new("calls");
    let out = Command::new("clang")
        .current_dir(&dir.0)
        .args(["--target=riscv32-unknown-linux-gnu", "-march=rv32imafd", "-mabi=ilp32d", "-mno-relax", "-fno-pic"])
        .args(["-O2", "-ffreestanding", "-fno-stack-protector", "-x", "c"])
        .args(["-c", "-", "-o", "c.o"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(C.as_bytes())?;
            child.wait_with_output()
        })
        .unwrap();
    if !out.status.success() {
        eprintln!("clang does not compile for riscv32 here: skipped ({})", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let m = parse::module(PROGRAM).unwrap();
    ryvex_ir::verify::module(&m).unwrap();
    for level in [ryvex_opt::Level::O0, ryvex_opt::Level::O2] {
        let mut m = m.clone();
        ryvex_opt::optimize_for(&mut m, level, ryvex_ir::DataLayout::ILP32);
        let mut obj = ryvex_rv32::Rv32.compile(&m).unwrap();
        obj.functions.insert(0, ryvex_rv32::start(true));
        std::fs::write(dir.0.join("ryvex.o"), ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
        let out = Command::new("ld.lld")
            .current_dir(&dir.0)
            .args(["-static", "ryvex.o", "c.o", "-o", "program"])
            .output()
            .unwrap();
        assert!(out.status.success(), "ld.lld: {}", String::from_utf8_lossy(&out.stderr));
        let program = dir.0.join("program");
        let runs = [("qemu", Command::new("qemu-riscv32").arg(&program).output().unwrap())];
        for (how, out) in runs {
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "-4999834501\n-4500000000\n25\n7\n14\n21\n187358\n1\n",
                "{level:?} ({how})"
            );
            assert_eq!(out.status.code(), Some(3), "{level:?} ({how})");
        }
    }
}
