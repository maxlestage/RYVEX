//! Vectors of `i1` held whole (`ryvex-llvm`'s `mask`), in hand-written LLVM
//! IR: the values of the elements, run by the interpreter for processors
//! with SSE2 alone and with AVX2, and the instructions of the IR the main
//! cases come to. Random functions are compared with clang by the tests of
//! `ryvex-fuzz` (`lanes`).

use ryvex_ir::{interp, verify};
use ryvex_llvm::Arch;

/// The module of a text, for the processor its functions say.
fn import(text: &str, arch: Arch) -> ryvex_ir::Module {
    let target = ryvex_llvm::Target::new(arch, ryvex_llvm::Os::Linux);
    let m = ryvex_llvm::import_for(text, target).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name())).module;
    verify::module(&m).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name()));
    m
}

const CPUS: [&str; 3] = ["x86-64", "x86-64-v2", "x86-64-v3"];

/// What `main` returns for each processor, before and after the optimizer:
/// always the same. `text` writes `#0` where a function has attributes.
fn value(text: &str) -> i64 {
    let mut all = vec![];
    for cpu in CPUS {
        let text = format!("{text}\nattributes #0 = {{ noinline \"target-cpu\"=\"{cpu}\" }}\n");
        let m = import(&text, Arch::X86_64);
        let mut opt = m.clone();
        ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
        for m in [&m, &opt] {
            all.push(interp::run(m, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("{cpu}: {e}\n{text}")).code);
        }
    }
    assert!(all.iter().all(|&x| x == all[0]), "{all:?}\n{text}");
    all[0]
}

/// The bits a function gives of two vectors, `i32 @t(ty %x, ty %y)`, called
/// so that nothing is known of them.
fn bits(ty: &str, body: &str, x: &str, y: &str) -> i64 {
    value(&format!(
        "define internal i32 @t({ty} %x, {ty} %y) #0 {{\n{body}}}\n\
         define i32 @main() #0 {{\n  %r = call i32 @t({ty} {x}, {ty} {y})\n  ret i32 %r\n}}"
    ))
}

const NAN: &str = "0x7FF8000000000000";

/// Every `fcmp`, on lanes that are less, equal, greater, and with a NaN on
/// each side and on both, by each of the uses of the mask.
#[test]
fn every_comparison_of_floats() {
    // Less, equal, greater, unordered.
    let conds = [
        ("oeq", 0b0010),
        ("ogt", 0b0100),
        ("oge", 0b0110),
        ("olt", 0b0001),
        ("ole", 0b0011),
        ("one", 0b0101),
        ("ord", 0b0111),
        ("ueq", 0b1010),
        ("ugt", 0b1100),
        ("uge", 0b1110),
        ("ult", 0b1001),
        ("ule", 0b1011),
        ("une", 0b1101),
        ("uno", 0b1000),
        ("true", 0b1111),
        ("false", 0b0000),
    ];
    let lanes =
        [("1.0", "2.0", 0), ("0.0", "-0.0", 1), ("2.0", "-3.0", 2), (NAN, "1.0", 3), ("1.0", NAN, 3), (NAN, NAN, 3)];
    for (cond, holds) in conds {
        for (float, int, n, uses) in [("float", "i32", 4, 0), ("double", "i64", 2, 0), ("float", "i32", 4, 1)] {
            for at in 0..lanes.len() {
                let of = |k: usize| lanes[(at + k) % lanes.len()];
                let list = |y: bool| {
                    let each = (0..n).map(|k| format!("{float} {}", if y { of(k).1 } else { of(k).0 }));
                    format!("<{}>", each.collect::<Vec<_>>().join(", "))
                };
                let want: i64 = (0..n).map(|k| ((holds >> of(k).2) & 1) << k).sum();
                let (fv, iv) = (format!("<{n} x {float}>"), format!("<{n} x {int}>"));
                let body = [
                    format!("  %m = fcmp {cond} {fv} %x, %y\n  %b = bitcast <{n} x i1> %m to i{n}\n"),
                    // The choice, then the integers it chose.
                    format!(
                        "  %c = fcmp {cond} {fv} %x, %y\n  \
                         %s = select <{n} x i1> %c, {iv} splat ({int} 7), {iv} splat ({int} 9)\n  \
                         %m = icmp eq {iv} %s, splat ({int} 7)\n  %b = bitcast <{n} x i1> %m to i{n}\n"
                    ),
                ];
                let end = format!("  %r = zext i{n} %b to i32\n  ret i32 %r\n");
                let body = format!("{}{end}", body[uses]);
                assert_eq!(bits(&fv, &body, &list(false), &list(true)), want, "{cond} {float} {at}");
            }
        }
    }
}

/// Every `icmp` of lanes of each width, with and without sign.
#[test]
fn every_comparison_of_integers() {
    for (width, n) in [(8u32, 16usize), (16, 8), (32, 4), (64, 2), (64, 4)] {
        let top = 1i128 << (width - 1);
        let halves = if width == 64 { [(1 << 40, 5), (5, 1 << 31)] } else { [(2, 5), (5, 3)] };
        let pairs = [(0, 0), (-1, 0), (0, -1), (-top, top - 1), (top - 1, -top), (3, 3), halves[0], halves[1]];
        for cond in ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"] {
            for at in (0..pairs.len()).step_by(n.min(pairs.len())) {
                let of = |k: usize| pairs[(at + k) % pairs.len()];
                let list = |y: bool| {
                    let each = (0..n).map(|k| format!("i{width} {}", if y { of(k).1 } else { of(k).0 }));
                    format!("<{}>", each.collect::<Vec<_>>().join(", "))
                };
                let holds = |(x, y): (i128, i128)| {
                    let (ux, uy) = (x.rem_euclid(2 * top), y.rem_euclid(2 * top));
                    match cond {
                        "eq" => x == y,
                        "ne" => x != y,
                        "slt" => x < y,
                        "sle" => x <= y,
                        "sgt" => x > y,
                        "sge" => x >= y,
                        "ult" => ux < uy,
                        "ule" => ux <= uy,
                        "ugt" => ux > uy,
                        _ => ux >= uy,
                    }
                };
                let want: i64 = (0..n).map(|k| i64::from(holds(of(k))) << k).sum();
                let ty = format!("<{n} x i{width}>");
                // The bits of the mask, those of its extensions, and those
                // of what it chooses.
                for more in [
                    format!("  %b = bitcast <{n} x i1> %m to i{n}\n"),
                    format!(
                        "  %e = sext <{n} x i1> %m to {ty}\n  %n = icmp eq {ty} %e, splat (i{width} -1)\n  \
                         %b = bitcast <{n} x i1> %n to i{n}\n"
                    ),
                    format!(
                        "  %e = zext <{n} x i1> %m to {ty}\n  %a = add {ty} %e, splat (i{width} 4)\n  \
                         %n = icmp eq {ty} %a, splat (i{width} 5)\n  %b = bitcast <{n} x i1> %n to i{n}\n"
                    ),
                    format!(
                        "  %s = select <{n} x i1> %m, {ty} %x, {ty} splat (i{width} 77)\n  \
                         %n = icmp ne {ty} %s, splat (i{width} 77)\n  %b = bitcast <{n} x i1> %n to i{n}\n"
                    ),
                ] {
                    let body =
                        format!("  %m = icmp {cond} {ty} %x, %y\n{more}  %r = zext i{n} %b to i32\n  ret i32 %r\n");
                    assert_eq!(bits(&ty, &body, &list(false), &list(true)), want, "{cond} {ty} at {at}\n{body}");
                }
            }
        }
    }
}

/// The logic, the choices between masks, the reductions and the tests of
/// the bits, for every pair of masks of four lanes of some.
#[test]
fn the_logic_of_masks() {
    let v = "<4 x i32>";
    let t = "<4 x i1>";
    let list = |m: i64| {
        let each = (0..4).map(|k| format!("i32 {}", (m >> k) & 1));
        format!("<{}>", each.collect::<Vec<_>>().join(", "))
    };
    // `a` as its elements, `b` as the opposites of a mask.
    let masks = "  %a = icmp ne <4 x i32> %x, zeroinitializer\n  %b = icmp eq <4 x i32> %y, splat (i32 1)\n";
    type Of = fn(i64, i64) -> i64;
    let cases: [(String, Of); 13] = [
        (format!("%c = and {t} %a, %b"), |a, b| a & b),
        (format!("%c = or {t} %a, %b"), |a, b| a | b),
        (format!("%c = xor {t} %a, %b"), |a, b| a ^ b),
        (format!("%c = xor {t} %a, splat (i1 true)"), |a, _| !a & 15),
        (format!("%c = select {t} %a, {t} %b, {t} zeroinitializer"), |a, b| a & b),
        (format!("%c = select {t} %a, {t} splat (i1 true), {t} %b"), |a, b| a | b),
        (format!("%c = select {t} %a, {t} zeroinitializer, {t} %b"), |a, b| !a & b),
        (format!("%c = select {t} %a, {t} %b, {t} splat (i1 true)"), |a, b| (!a | b) & 15),
        (format!("%c = select {t} %a, {t} %b, {t} <i1 0, i1 1, i1 1, i1 0>"), |a, b| a & b | !a & 0b0110),
        (format!("%c = and {t} %b, <i1 1, i1 0, i1 1, i1 0>"), |_, b| b & 0b0101),
        (format!("%c = freeze {t} %a"), |a, _| a),
        (format!("%c = shufflevector {t} %a, {t} %b, {v} <i32 3, i32 2, i32 1, i32 0>"), |a, _| {
            (0..4).map(|k| ((a >> (3 - k)) & 1) << k).sum()
        }),
        (format!("%c = trunc {v} %x to {t}"), |a, _| a),
    ];
    for (op, of) in cases {
        for (a, b) in [(0, 0), (15, 15), (0b0101, 0b0011), (0b1000, 0b1110), (0b0111, 0b0000), (15, 0b0010)] {
            let want = of(a, b);
            let run = |end: &str| bits(v, &format!("{masks}  {op}\n{end}"), &list(a), &list(b));
            let word = "  %w = bitcast <4 x i1> %c to i4\n";
            assert_eq!(run(&format!("{word}  %r = zext i4 %w to i32\n  ret i32 %r\n")), want, "{op} {a} {b}");
            for (test, holds) in [
                ("eq i4 %w, 0", want == 0),
                ("ne i4 %w, 0", want != 0),
                ("eq i4 %w, -1", want == 15),
                ("ne i4 %w, -1", want != 15),
                ("ugt i4 %w, 6", want > 6),
            ] {
                let end = format!("{word}  %z = icmp {test}\n  %r = zext i1 %z to i32\n  ret i32 %r\n");
                assert_eq!(run(&end), i64::from(holds), "{op} {a} {b}: {test}");
            }
        }
    }
}

/// Reductions, loops whose phis are vectors of `i1`, and what is counted.
#[test]
fn masks_through_loops() {
    let text = |cond: &str, start: &str, op: &str, reduce: &str| {
        format!(
            "@a = constant [12 x i32] [i32 1, i32 -5, i32 9, i32 4, i32 2, i32 8, i32 9, i32 0, i32 3, i32 -7, i32 9, i32 6]\n\
             declare i1 @llvm.vector.reduce.{reduce}.v4i1(<4 x i1>)\n\
             declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)\n\
             define i32 @main() #0 {{\nentry:\n  br label %loop\nloop:\n  \
             %i = phi i64 [ 0, %entry ], [ %j, %loop ]\n  %m = phi <4 x i1> [ {start}, %entry ], [ %n, %loop ]\n  \
             %k = phi <4 x i32> [ zeroinitializer, %entry ], [ %l, %loop ]\n  \
             %p = getelementptr i32, ptr @a, i64 %i\n  %x = load <4 x i32>, ptr %p, align 4\n  \
             %c = icmp {cond} <4 x i32> %x, splat (i32 9)\n  %n = {op} <4 x i1> %m, %c\n  \
             %e = zext <4 x i1> %c to <4 x i32>\n  %l = add <4 x i32> %k, %e\n  \
             %j = add i64 %i, 4\n  %z = icmp ult i64 %j, 12\n  br i1 %z, label %loop, label %end\nend:\n  \
             %r = call i1 @llvm.vector.reduce.{reduce}.v4i1(<4 x i1> %n)\n  \
             %s = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %l)\n  \
             %q = zext i1 %r to i32\n  %t = mul i32 %q, 100\n  %u = add i32 %t, %s\n  ret i32 %u\n}}"
        )
    };
    let zeros = "zeroinitializer";
    let ones = "splat (i1 true)";
    assert_eq!(value(&text("eq", zeros, "or", "or")), 103);
    assert_eq!(value(&text("eq", zeros, "or", "and")), 3);
    assert_eq!(value(&text("eq", ones, "and", "or")), 100 + 3);
    assert_eq!(value(&text("eq", ones, "and", "and")), 3);
    assert_eq!(value(&text("sle", ones, "and", "and")), 112);
    assert_eq!(value(&text("sgt", zeros, "or", "or")), 0);
}

/// The least, the greatest, the magnitude and what saturates, which are a
/// comparison and a choice.
#[test]
fn operations_that_choose() {
    type Of = fn(i64, i64) -> i64;
    let cases: [(&str, Of); 8] = [
        ("smin", |x, y| x.min(y)),
        ("smax", |x, y| x.max(y)),
        ("umin", |x, y| (x & 0xffff).min(y & 0xffff)),
        ("umax", |x, y| (x & 0xffff).max(y & 0xffff)),
        ("sadd.sat", |x, y| (x + y).clamp(-0x8000, 0x7fff)),
        ("ssub.sat", |x, y| (x - y).clamp(-0x8000, 0x7fff)),
        ("uadd.sat", |x, y| ((x & 0xffff) + (y & 0xffff)).min(0xffff)),
        ("usub.sat", |x, y| ((x & 0xffff) - (y & 0xffff)).max(0)),
    ];
    let xs = [0, 1, -1, 32767, -32768, 32767, -32768, 1000];
    let ys = [0, -1, -1, 1, -1, -32768, 32767, -2000];
    let list = |v: &[i64]| format!("<{}>", v.iter().map(|x| format!("i16 {x}")).collect::<Vec<_>>().join(", "));
    let v = "<8 x i16>";
    for (name, of) in cases {
        let want: Vec<i64> = xs.iter().zip(ys).map(|(&x, y)| of(x, y) as i16 as i64).collect();
        let text = format!(
            "declare {v} @llvm.{name}.v8i16({v}, {v})\n\
             define i32 @t({v} %x, {v} %y) #0 {{\n  %r = call {v} @llvm.{name}.v8i16({v} %x, {v} %y)\n  \
             %m = icmp eq {v} %r, {}\n  %b = bitcast <8 x i1> %m to i8\n  %w = zext i8 %b to i32\n  ret i32 %w\n}}\n\
             define i32 @main() #0 {{\n  %r = call i32 @t({v} {}, {v} {})\n  ret i32 %r\n}}",
            list(&want),
            list(&xs),
            list(&ys)
        );
        assert_eq!(value(&text), 255, "{name}");
    }
}

/// Loads and stores under a mask: what it leaves out may be outside any
/// memory, and is not touched.
#[test]
fn accesses_under_a_mask() {
    let text = "
@a = global [4 x i32] [i32 1, i32 2, i32 3, i32 4]
declare <4 x i32> @llvm.masked.load.v4i32.p0(ptr, i32, <4 x i1>, <4 x i32>)
declare void @llvm.masked.store.v4i32.p0(<4 x i32>, ptr, i32, <4 x i1>)
declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)
define i32 @t(ptr %p, <4 x i32> %k) #0 {
  %m = icmp sgt <4 x i32> %k, splat (i32 5)
  %x = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr %p, i32 4, <4 x i1> %m, <4 x i32> splat (i32 100))
  %y = add <4 x i32> %x, splat (i32 10)
  call void @llvm.masked.store.v4i32.p0(<4 x i32> %y, ptr %p, i32 4, <4 x i1> %m)
  %r = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %x)
  ret i32 %r
}
define i32 @main() #0 {
  %b = getelementptr i32, ptr @a, i64 2
  %r = call i32 @t(ptr %b, <4 x i32> <i32 9, i32 7, i32 0, i32 5>)
  %l = call i32 @t(ptr null, <4 x i32> <i32 0, i32 1, i32 0, i32 5>)
  %x = load <4 x i32>, ptr @a, align 4
  %s = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %x)
  %t = mul i32 %s, 1000
  %u = add i32 %r, %t
  %v = add i32 %u, %l
  ret i32 %v
}";
    // 3 + 4 + 200, 1 + 2 + 13 + 14, and nothing read at the null pointer.
    assert_eq!(value(text), 207 + 30_000 + 400);
}

/// The IR of the function `@f` of `text`.
fn printed(text: &str, arch: Arch) -> String {
    let m = import(text, arch);
    m.functions.iter().find(|f| f.name == "f").expect("@f").to_string()
}

/// No lane is taken apart where the mask is used whole, and none is held
/// for a processor whose backend would undo it.
#[test]
fn masks_are_whole_in_the_ir() {
    let of = |attributes: &str, ty: &str, body: &str| {
        format!(
            "declare i1 @llvm.vector.reduce.or.v4i1(<4 x i1>)\n\
             define i32 @f(ptr %p, ptr %q, ptr %o) {attributes} {{\n  %x = load {ty}, ptr %p, align 4\n  \
             %y = load {ty}, ptr %q, align 4\n{body}}}\n"
        )
    };
    let v = "<4 x i32>";
    let chosen = "  %m = icmp slt <4 x i32> %x, %y\n  %n = icmp eq <4 x i32> %y, splat (i32 3)\n  \
                  %a = select <4 x i1> %m, <4 x i1> splat (i1 true), <4 x i1> %n\n  \
                  %r = select <4 x i1> %a, <4 x i32> %x, <4 x i32> %y\n  store <4 x i32> %r, ptr %o, align 4\n  ret i32 0\n";
    let any = "  %m = icmp slt <4 x i32> %x, %y\n  %b = bitcast <4 x i1> %m to i4\n  \
               %z = icmp eq i4 %b, 0\n  %r = zext i1 %z to i32\n  ret i32 %r\n";
    let extended = "  %m = icmp ugt <4 x i32> %x, %y\n  %e = zext <4 x i1> %m to <4 x i32>\n  \
                    %s = sext <4 x i1> %m to <4 x i32>\n  store <4 x i32> %e, ptr %o, align 4\n  \
                    store <4 x i32> %s, ptr %p, align 4\n  ret i32 0\n";
    for body in [chosen, extended] {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let ir = printed(&of("", v, body), arch);
            assert!(ir.contains("vicmp"), "{ir}");
            assert!(!ir.contains("vextract") && !ir.contains(" icmp"), "{ir}");
        }
    }
    // The signs of the lanes, or both halves of the vector.
    let ir = printed(&of("", v, any), Arch::X86_64);
    assert!(ir.contains("movmskps") && !ir.contains("vextract"), "{ir}");
    let ir = printed(&of("", v, any), Arch::Aarch64);
    assert_eq!(ir.matches("vextract").count(), 2, "{ir}");
    // The backend of RISC-V has no vectors.
    for body in [chosen, any, extended] {
        let ir = printed(&of("", v, body), Arch::Riscv64);
        assert!(!ir.contains("vicmp"), "{ir}");
    }
    // An order of `i64`s is one instruction with SSE4.2, and is made of
    // their halves without it.
    let body = chosen.replace("<4 x i32>", "<2 x i64>").replace("<4 x i1>", "<2 x i1>").replace("i32 3", "i64 3");
    let old = printed(&of("", "<2 x i64>", &body), Arch::X86_64);
    assert!(old.contains(":i32x4 = vicmp sgt") && !old.contains("vextract"), "{old}");
    let new = printed(&of("\"target-cpu\"=\"x86-64-v2\"", "<2 x i64>", &body), Arch::X86_64);
    assert!(new.contains(":i64x2 = vicmp slt") && !new.contains("vextract"), "{new}");
}
