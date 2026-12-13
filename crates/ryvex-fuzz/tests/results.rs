//! Functions of several results on every target: a function gives up to
//! eleven, and its callers read only the value of the call, the first two
//! results, all of them, or only the value of a call through its address,
//! each with a slot and more values live across the call than registers.
//! Every backend must run them as the interpreter does, or refuse the
//! function whose results its registers do not hold: never write results in
//! memory its caller did not leave for them, nor in registers a call keeps,
//! nor panic. Results that every backend holds (at most four integers and
//! four floats, the integers among the first six) are never refused.

use ryvex_fuzz::{FUEL, Stage, TARGETS, interpret, run_stage};
use ryvex_ir::{parse, verify};
use ryvex_opt::Level;
use std::fmt::Write;
use std::time::Duration;

/// `@print(i64)`: a signed integer in decimal and a new line.
const PRINT: &str = r#"
data @nl align 1 = "\n"
data @minus align 1 = "-"

fn @print(i64) noinline {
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
"#;

/// Writes the body of a function line by line, numbering values.
struct Gen {
    text: String,
    next: u32,
}

impl Gen {
    fn new() -> Gen {
        Gen { text: String::new(), next: 0 }
    }

    /// `vN:ty = rhs`, giving vN.
    fn val(&mut self, ty: &str, rhs: &str) -> String {
        let v = format!("v{}", self.next);
        self.next += 1;
        writeln!(self.text, "  {v}:{ty} = {rhs}").unwrap();
        v
    }

    fn line(&mut self, s: &str) {
        writeln!(self.text, "  {s}").unwrap();
    }

    /// The value as an `i64`: integers sign-extended, floats times 1000.
    fn widen(&mut self, ty: &str, v: &str) -> String {
        match ty {
            "i64" => v.to_string(),
            "f32" | "f64" => {
                let w = if ty == "f32" { self.val("f64", &format!("fpext {v}")) } else { v.to_string() };
                let k = self.val("f64", "fconst 1000.0");
                let m = self.val("f64", &format!("fmul {w}, {k}"));
                self.val("i64", &format!("fptosi {m}"))
            }
            _ => self.val("i64", &format!("sext {v}")),
        }
    }

    fn print(&mut self, ty: &str, v: &str) {
        let w = self.widen(ty, v);
        self.line(&format!("call @print({w})"));
    }
}

/// `@many(i32, i64, f64)` of results `types`, its callers and `main`.
fn program(types: &[&str]) -> String {
    let mut text = String::from(PRINT);
    let mut g = Gen::new();
    let a = g.val("i32", "param 0");
    let b = g.val("i64", "param 1");
    let c = g.val("f64", "param 2");
    let mut values = vec![];
    for (i, ty) in types.iter().enumerate() {
        let k = (i as i64 + 1) * 1_000_000_007;
        values.push(match *ty {
            "i64" => {
                let k = g.val("i64", &format!("iconst {k}"));
                g.val("i64", &format!("mul {b}, {k}"))
            }
            "f64" => {
                let k = g.val("f64", &format!("fconst {i}.25"));
                g.val("f64", &format!("fmul {c}, {k}"))
            }
            "f32" => {
                let t = g.val("f32", &format!("fptrunc {c}"));
                let k = g.val("f64", &format!("fconst {i}.75"));
                let k = g.val("f32", &format!("fptrunc {k}"));
                g.val("f32", &format!("fadd {t}, {k}"))
            }
            ty => {
                let k = g.val("i32", &format!("iconst {}", k % 1000));
                let s = g.val("i32", &format!("add {a}, {k}"));
                if ty == "i32" { s } else { g.val(ty, &format!("trunc {s}")) }
            }
        });
    }
    for (i, v) in values.iter().enumerate().skip(1) {
        g.line(&format!("retx {i}, {v}"));
    }
    g.line(&format!("ret {}", values[0]));
    writeln!(text, "fn @many(i32, i64, f64) -> ({}) noinline {{\nb0:\n{}}}\n", types.join(", "), g.text).unwrap();
    let callers = [("first", 1, false), ("two", 2, false), ("all", types.len(), false), ("through", 1, true)];
    for (name, read, indirect) in callers {
        let mut g = Gen::new();
        let p = g.val("i64", "param 0");
        let s = g.val("ptr", "slot 64, 8");
        for k in 0..8 {
            let m = g.val("i64", &format!("iconst {}", 3 * k + 1));
            let x = g.val("i64", &format!("mul {p}, {m}"));
            g.line(&format!("store {x}, {s}+{}", 8 * k));
        }
        let mut live = vec![];
        for k in 0..12 {
            let m = g.val("i64", &format!("iconst {}", 1000 * k + 13));
            live.push(("i64", g.val("i64", &format!("xor {p}, {m}"))));
        }
        let pf = g.val("f64", &format!("sitofp {p}"));
        for k in 0..6 {
            let m = g.val("f64", &format!("fconst {k}.5"));
            live.push(("f64", g.val("f64", &format!("fadd {pf}, {m}"))));
        }
        let a = g.val("i32", &format!("trunc {p}"));
        let call = if indirect {
            let f = g.val("ptr", "addr @many");
            format!("call_ind {f}({a}, {p}, {pf})")
        } else {
            format!("call @many({a}, {p}, {pf})")
        };
        let r = g.val(types[0], &call);
        let mut results = vec![(types[0], r.clone())];
        for (i, &ty) in types.iter().enumerate().take(read).skip(1) {
            results.push((ty, g.val(ty, &format!("result {r}, {i}"))));
        }
        let mut sum = g.val("i64", "iconst 0");
        let m = g.val("i64", "iconst 31");
        for (ty, v) in results.iter().chain(&live) {
            let w = g.widen(ty, v);
            let x = g.val("i64", &format!("mul {sum}, {m}"));
            sum = g.val("i64", &format!("add {x}, {w}"));
        }
        for k in 0..8 {
            let l = g.val("i64", &format!("load {s}+{}", 8 * k));
            let x = g.val("i64", &format!("mul {sum}, {m}"));
            sum = g.val("i64", &format!("add {x}, {l}"));
        }
        for (ty, v) in &results {
            g.print(ty, v);
        }
        g.line(&format!("ret {sum}"));
        writeln!(text, "fn @{name}(i64) -> i64 noinline {{\nb0:\n{}}}\n", g.text).unwrap();
    }
    let mut g = Gen::new();
    let mut live: Vec<String> = (0..6).map(|k| g.val("i64", &format!("iconst {}", 7919 * k + 3))).collect();
    for (k, (name, ..)) in callers.iter().enumerate() {
        let x = g.val("i64", &format!("iconst {}", 987_654_321 - 123_456_789 * k as i64));
        let r = g.val("i64", &format!("call @{name}({x})"));
        g.print("i64", &r);
        let y = g.val("i64", &format!("add {r}, {}", live[k]));
        live.push(y);
    }
    for v in &live {
        g.print("i64", v);
    }
    let z = g.val("i32", "iconst 7");
    g.line(&format!("ret {z}"));
    writeln!(text, "export fn @main() -> i32 {{\nb0:\n{}}}\n", g.text).unwrap();
    text
}

/// Whether every backend holds these results in registers.
fn fits_everywhere(types: &[&str]) -> bool {
    let float = |t: &str| t.starts_with('f');
    let floats = types.iter().filter(|t| float(t)).count();
    floats <= 4 && types.len() - floats <= 4 && types.iter().skip(6).all(|t| float(t))
}

#[test]
fn several_results_everywhere() {
    let shapes: &[&[&str]] = &[
        &["i32", "i32", "i32", "i32"],
        &["f64", "i64", "i64"],
        &["i64", "i64", "i64", "i64"],
        &["i64", "f64", "i32", "f32", "i64", "f64", "i16", "f32"],
        &["i8", "f64", "i16", "f64", "i64", "f32", "f64"],
        &["i64", "i32", "i32", "i32", "i32"],
        &["i64", "i64", "i64", "i64", "i64", "i64"],
        &["i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32"],
        &["i32", "i64", "f64", "i32", "i64", "f32", "i32", "i64", "f64", "i32"],
        &["f64", "f64", "f64", "f64", "f64", "f64", "f64", "f64", "f64", "f64"],
        &["i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32"],
    ];
    let targets: Vec<_> = TARGETS.iter().filter(|t| t.available()).collect();
    let mut failures = vec![];
    let (mut ran, mut refused) = (0, 0);
    for shape in shapes {
        let text = program(shape);
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{shape:?}: {e}"));
        verify::module(&m).unwrap_or_else(|e| panic!("{shape:?}: {e}"));
        for &t in &targets {
            let want = interpret(&m, t.layout, FUEL).unwrap();
            for level in [Level::O0, Level::O2] {
                let got = run_stage(&m, Stage::Native(t, level), FUEL, Duration::from_secs(60));
                let refusal = match &got.status {
                    Err(e) => e.starts_with("compile:") && !e.contains("panic") && e.contains("results"),
                    Ok(_) => false,
                };
                if got == want {
                    ran += 1;
                } else if refusal && !fits_everywhere(shape) {
                    refused += 1;
                } else {
                    failures.push(format!("{shape:?} on {} {level:?}: {got} instead of {want}", t.name));
                }
            }
        }
    }
    eprintln!("{ran} runs as the interpreter, {refused} refusals");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
