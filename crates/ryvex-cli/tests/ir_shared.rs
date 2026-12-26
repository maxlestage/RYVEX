//! Values of LLVM IR that no front-end of C passes, between functions that
//! RYVEX compiles and functions that LLVM compiles: pairs of floats, `i128`,
//! results of more parts than the registers of the convention, arguments
//! wider than two registers. The convention of Rust and the languages that
//! return several values write such signatures.
//!
//! The callers and the callees are two modules, each compiled by RYVEX and
//! by clang, linked in the four ways and run: here, under QEMU, and under
//! wine for Windows. Every scalar of every argument and result is compared.
//! The tools that are missing are said and what needs them is skipped.

mod cross;

use cross::{
    AARCH64, ARMV7, Cross, HOST, I686, LOONGARCH64, MIPS64, MIPS64EL, Machine, PPC64LE, RISCV64, S390X, SPARC64,
    TempDir, build, tool, works,
};
use std::process::{Command, Stdio};

/// A result and the arguments of a function.
type Signature = (&'static str, &'static [&'static str]);

const EVERY: &[Signature] = &[
    ("{ double, double }", &["{ double, double }", "double"]),
    ("[2 x double]", &["i64", "[2 x double]", "{ float, double }"]),
    ("{ float, float }", &["{ float, float }", "float", "{ float, float }"]),
    ("{ i32, float }", &["{ i32, float }"]),
    ("{ i64, double }", &["{ double, i64 }", "i32"]),
    ("{ i64, double, double }", &["{ i64, double, double }", "{ i64, i64, i64 }"]),
    ("{ double, double, i64 }", &["{ double, double, i64 }"]),
    ("{ double, double, double }", &["[3 x double]"]),
    ("{ i64, float, float }", &["{ i64, float, float }"]),
    ("{ float, i64, float }", &["{ float, i64, float }"]),
    ("{ i32, i32, i32, i32 }", &["{ i32, i32, i32, i32 }"]),
    ("{ i32, i32, i32, i32, i32 }", &["i64", "{ i32, i32, i32, i32, i32 }"]),
    ("{ i64, i64, i64 }", &["{ i64, i64, i64 }", "[3 x i64]", "[3 x i64]"]),
    ("[5 x i64]", &["[5 x i64]", "i32", "[4 x i64]"]),
    ("{ ptr, i64, ptr, i32, i64 }", &["ptr", "{ ptr, i32 }"]),
    ("[9 x i64]", &["double", "i64"]),
    ("[9 x double]", &["[4 x double]", "[7 x double]", "double"]),
    ("[7 x float]", &["[4 x float]", "[7 x float]", "[2 x float]", "float"]),
    ("i128", &["i128", "i64", "i128", "i128", "i32", "i128", "i64"]),
    ("i128", &["i64", "i64", "i64", "i64", "i64", "i128", "i64"]),
    ("i128", &["i64", "i64", "i64", "i64", "i64", "i64", "i64", "i128", "i64"]),
    ("{ i64, i128 }", &["i32"]),
    ("{ i128, i64 }", &["i128", "double"]),
    ("{ i128, i128 }", &["i32", "i32", "i128", "i32"]),
    ("i64", &["{ i64, i128 }", "i64", "{ i128, i64 }", "i128"]),
    ("i64", &["[2 x i32]", "i32", "[3 x i64]", "i64"]),
    ("i64", &["i64", "i64", "i64", "i64", "i64", "i64", "i64", "{ i64, float, double, i32 }", "i32"]),
    ("{ i8, i16, i8 }", &["i32", "{ i8, i16, i8 }"]),
    ("{ i64, { double, i32 }, i8 }", &["{ i64, { double, i32 }, i8 }"]),
];

/// The scalars of a type, in order, with the indices of each.
fn scalars(ty: &str, at: &[usize], out: &mut Vec<(Vec<usize>, String)>) {
    let within = |i| [at, &[i]].concat();
    if let Some((n, element)) = ty.strip_prefix(['[', '<']).and_then(|t| t[..t.len() - 1].split_once(" x ")) {
        (0..n.parse().unwrap()).for_each(|i| scalars(element, &within(i), out));
    } else if let Some(fields) = ty.strip_prefix('{') {
        let (mut depth, mut from, mut field) = (0, 0, 0);
        let fields = &fields[..fields.len() - 1];
        for (i, c) in fields.char_indices().chain([(fields.len(), ',')]) {
            match c {
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    scalars(fields[from..i].trim(), &within(field), out);
                    (from, field) = (i + 1, field + 1);
                }
                _ => {}
            }
        }
    } else {
        out.push((at.to_vec(), ty.to_string()));
    }
}

/// The value the scalar of number `n` of a signature has.
fn literal(ty: &str, n: usize) -> String {
    let bits = 0x9d3b_57f1_c68e_24a5_71fc_0b69_e83d_d217_u128.rotate_left(11 * n as u32);
    match ty {
        "float" | "double" => format!("{}.5", 1000 + 7 * n),
        "ptr" => format!("inttoptr (i32 {} to ptr)", bits & 0x7fff_ffff),
        _ => {
            let width: u32 = ty[1..].parse().unwrap();
            (bits >> (128 - width.min(128))).to_string()
        }
    }
}

/// The instructions that compare the value `v` with the literals from `n`
/// on, and put 1 in `@bad` when one differs.
fn compare(ty: &str, v: &str, n: &mut usize, out: &mut String) {
    let mut all = vec![];
    scalars(ty, &[], &mut all);
    for (path, scalar) in all {
        let k = *n;
        *n += 1;
        let of = path.iter().map(|i| format!(", {i}")).collect::<String>();
        let mut x = format!("%x{k}");
        match (path.is_empty(), ty.starts_with('<')) {
            (true, _) => x = v.to_string(),
            (_, true) => *out += &format!("  {x} = extractelement {ty} {v}, i32 {}\n", path[0]),
            _ => *out += &format!("  {x} = extractvalue {ty} {v}{of}\n"),
        }
        let compared = if matches!(&*scalar, "float" | "double") { "fcmp une" } else { "icmp ne" };
        *out += &format!(
            "  %d{k} = {compared} {scalar} {x}, {}\n  %e{k} = zext i1 %d{k} to i32\n  %f{k} = load i32, ptr @bad\n  \
             %g{k} = or i32 %e{k}, %f{k}\n  store i32 %g{k}, ptr @bad\n",
            literal(&scalar, k)
        );
    }
}

/// The constant whose scalars are the literals from `n` on.
fn constant(ty: &str, n: &mut usize) -> String {
    let mut all = vec![];
    scalars(ty, &[], &mut all);
    let mut literals = all.iter().map(|(_, scalar)| {
        *n += 1;
        literal(scalar, *n - 1)
    });
    if !ty.starts_with(['{', '[', '<']) {
        return literals.next().unwrap();
    }
    // The text of the type, with a value after each scalar: the types of
    // the arrays and vectors are written again before each element.
    fn put(ty: &str, literals: &mut dyn Iterator<Item = String>) -> String {
        if let Some((n, element)) = ty.strip_prefix(['[', '<']).and_then(|t| t[..t.len() - 1].split_once(" x ")) {
            let elements: Vec<String> =
                (0..n.parse().unwrap()).map(|_| format!("{element} {}", put(element, literals))).collect();
            return format!("{}{}{}", &ty[..1], elements.join(", "), &ty[ty.len() - 1..]);
        }
        let Some(fields) = ty.strip_prefix('{') else { return literals.next().unwrap() };
        let (mut depth, mut from, mut out) = (0, 0, vec![]);
        let fields = &fields[..fields.len() - 1];
        for (i, c) in fields.char_indices().chain([(fields.len(), ',')]) {
            match c {
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    let field = fields[from..i].trim();
                    out.push(format!("{field} {}", put(field, literals)));
                    from = i + 1;
                }
                _ => {}
            }
        }
        format!("{{ {} }}", out.join(", "))
    }
    put(ty, &mut literals)
}

/// The two modules of the signatures, callers then callees. The entry is
/// `name`; it gives the number of the first signature whose values did not
/// arrive, from 1, or 0.
fn modules(header: &str, signatures: &[Signature], name: &str) -> (String, String) {
    let mut callers = format!("{header}@bad = global i32 0\n");
    let mut callees = format!("{header}@bad = external global i32\n");
    let mut entry = String::from("  %n0 = add i32 0, 0\n");
    for (i, (result, arguments)) in signatures.iter().enumerate() {
        let (mut k, mut body) = (0, String::new());
        let (mut parameters, mut given) = (vec![], vec![]);
        for (j, ty) in arguments.iter().enumerate() {
            given.push(format!("{ty} {}", constant(ty, &mut k.clone())));
            compare(ty, &format!("%a{j}"), &mut k, &mut body);
            parameters.push(format!("{ty} %a{j}"));
        }
        let returned = constant(result, &mut k.clone());
        let (parameters, types, given) = (parameters.join(", "), arguments.join(", "), given.join(", "));
        callees += &format!("define {result} @f{i}({parameters}) {{\n{body}  ret {result} {returned}\n}}\n");
        // By its name, then by a pointer.
        let mut by_name = String::new();
        compare(result, "%r", &mut k.clone(), &mut by_name);
        let by_pointer = by_name.clone();
        callers += &format!(
            "declare {result} @f{i}({types})\n@p{i} = global ptr @f{i}\n\
             define internal void @c{i}() noinline {{\n  %r = call {result} @f{i}({given})\n{by_name}  ret void\n}}\n\
             define internal void @d{i}() noinline {{\n  %p = load volatile ptr, ptr @p{i}\n  \
             %r = call {result} %p({given})\n{by_pointer}  ret void\n}}\n"
        );
        entry += &format!(
            "  call void @c{i}()\n  call void @d{i}()\n  %b{i} = load i32, ptr @bad\n  %z{i} = icmp eq i32 %n{i}, 0\n  \
             %w{i} = icmp ne i32 %b{i}, 0\n  %y{i} = and i1 %z{i}, %w{i}\n  %n{} = select i1 %y{i}, i32 {}, i32 %n{i}\n",
            i + 1,
            i + 1
        );
    }
    callers += &format!("define i32 @{name}() {{\n{entry}  ret i32 %n{}\n}}\n", signatures.len());
    (callers, callees)
}

/// A module whose function `name` divides `i128`s and converts them from and
/// to floats, by RYVEX: the number of the first result that is not that of
/// Rust, from 1, or 0.
fn arithmetic(header: &str, name: &str) -> String {
    let mut globals = header.to_string();
    let mut body = String::from("  %n0 = add i32 0, 0\n");
    let mut n = 0;
    let mut check = |ty: &str, operation: &str, want: String, compared: &str| {
        body += &format!(
            "{operation}  %w{n} = {compared} {ty} %r{n}, {want}\n  %z{n} = icmp eq i32 %n{n}, 0\n  \
             %y{n} = and i1 %z{n}, %w{n}\n  %n{} = select i1 %y{n}, i32 {}, i32 %n{n}\n",
            n + 1,
            n + 1
        );
        n += 1;
        n
    };
    let mut at = 0;
    let values = [7i128, -1, 1 << 64, -0x1234_5678_9abc_def0_1122_3344_5566_7788, i128::MAX / 3, 1_000_000_007];
    for (i, &a) in values.iter().enumerate() {
        globals += &format!("@v{i} = global i128 {a}\n");
        let load = |k: usize, x: &str, at: usize| format!("  %{x}{at} = load volatile i128, ptr @v{k}\n");
        for (j, &b) in values.iter().enumerate() {
            let (ua, ub) = (a as u128, b as u128);
            for (op, want) in
                [("sdiv", a / b), ("srem", a % b), ("udiv", (ua / ub) as i128), ("urem", (ua % ub) as i128)]
            {
                let two = format!("{}{}", load(i, "a", at), load(j, "b", at));
                at = check("i128", &format!("{two}  %r{at} = {op} i128 %a{at}, %b{at}\n"), want.to_string(), "icmp ne");
            }
        }
        let one = load(i, "a", at);
        let want = format!("0x{:016X}", (a as f64).to_bits());
        at = check("double", &format!("{one}  %r{at} = sitofp i128 %a{at} to double\n"), want, "fcmp une");
        let one = load(i, "a", at);
        let want = format!("0x{:016X}", (a as u128 as f64).to_bits());
        at = check("double", &format!("{one}  %r{at} = uitofp i128 %a{at} to double\n"), want, "fcmp une");
        let back = format!("{}  %d{at} = sitofp i128 %a{at} to double\n", load(i, "a", at));
        let want = (a as f64 as i128).to_string();
        at = check("i128", &format!("{back}  %r{at} = fptosi double %d{at} to i128\n"), want, "icmp ne");
    }
    format!("{globals}define i32 @{name}() {{\n{body}  ret i32 %n{at}\n}}\n")
}

/// Two modules that give each other an `i1` and an `i24` in registers whose
/// other bits are set: LLVM clears nothing above an integer of an aggregate.
fn unclean(header: &str, name: &str) -> (String, String) {
    let from = "  %b = trunc i64 %x to i1\n  %c = trunc i64 %x to i24\n";
    let caller = format!(
        "{header}@bits = global i64 -1152921504606846974\ndeclare {{ i64, i1 }} @f(i64, {{ i64, i1 }}, {{ i8, i24 }})\n\
         define i32 @{name}() {{\n  %x = load volatile i64, ptr @bits\n{from}  \
         %p = insertvalue {{ i64, i1 }} zeroinitializer, i1 %b, 1\n  \
         %q = insertvalue {{ i8, i24 }} zeroinitializer, i24 %c, 1\n  \
         %r = call {{ i64, i1 }} @f(i64 %x, {{ i64, i1 }} %p, {{ i8, i24 }} %q)\n  \
         %s = extractvalue {{ i64, i1 }} %r, 0\n  %t = extractvalue {{ i64, i1 }} %r, 1\n  \
         %u = trunc i64 %s to i32\n  %v = zext i1 %t to i32\n  %w = add i32 %u, %v\n  ret i32 %w\n}}\n"
    );
    // Zero in all: the `i1`s are 0 and the `i24` is 2.
    let callee = format!(
        "{header}define {{ i64, i1 }} @f(i64 %x, {{ i64, i1 }} %p, {{ i8, i24 }} %q) {{\n{from}  \
         %d = extractvalue {{ i64, i1 }} %p, 1\n  %e = zext i1 %d to i64\n  \
         %g = extractvalue {{ i8, i24 }} %q, 1\n  %h = zext i24 %g to i64\n  %i = icmp ne i64 %h, 2\n  \
         %j = zext i1 %i to i64\n  %k = add i64 %e, %j\n  %l = insertvalue {{ i64, i1 }} zeroinitializer, i64 %k, 0\n  \
         %m = insertvalue {{ i64, i1 }} %l, i1 %b, 1\n  ret {{ i64, i1 }} %m\n}}\n"
    );
    (caller, callee)
}

/// Two modules that write and read in each other's memory an integer whose
/// bits do not fill its words, alone, in an array and in a packed structure:
/// in big-endian memory its low word is at no multiple of 8. No instruction
/// says its alignment.
fn in_memory(header: &str) -> (String, String) {
    let [a, b] = ["77371252455336267181195265", "-316912650057057350374175801344"];
    let check = |x: &str, y: &str| {
        format!(
            "  %a = load volatile i100, ptr {x}\n  %b = load i100, ptr {y}\n  %c = icmp ne i100 %a, {a}\n  \
             %d = icmp ne i100 %b, {b}\n  %e = or i1 %c, %d\n  %r = zext i1 %e to i32\n"
        )
    };
    let write = |x: &str, y: &str| {
        format!(
            "  %s = alloca i100\n  store volatile i100 {a}, ptr %s\n  %t = load volatile i100, ptr %s\n  \
             store i100 %t, ptr {x}\n  store volatile i100 {b}, ptr {y}\n"
        )
    };
    let field = "getelementptr (<{ i8, i100 }>, ptr @p, i32 0, i32 1)";
    let second = "getelementptr ([2 x i100], ptr @w, i32 0, i32 1)";
    let packed = |access: &str| access.replace(&format!("ptr {field}"), &format!("ptr {field}, align 1"));
    let caller = format!(
        "{header}@w = global [2 x i100] zeroinitializer\n@p = global <{{ i8, i100 }}> zeroinitializer\n\
         declare i32 @f()\ndefine i32 @main() {{\n{}  %f = call i32 @f()\n{}  %z = or i32 %f, %r\n  ret i32 %z\n}}\n",
        packed(&write(second, field)),
        packed(&check("@w", field)),
    );
    let callee = format!(
        "{header}@w = external global [2 x i100]\n@p = external global <{{ i8, i100 }}>\n\
         define i32 @f() {{\n{}{}  ret i32 %r\n}}\n",
        packed(&check(second, field)),
        packed(&write("@w", field)),
    );
    (caller, callee)
}

/// The results of three or four floats, of which x86-64 has some in st0 and
/// st1: they are refused.
const THREE_FLOATS: [&str; 1] = ["{ double, double, double }"];

/// Those of [`EVERY`] without the values of these types, a result or an
/// argument, and others.
fn without(results: &[&str], arguments: &[&str], more: &[Signature]) -> Vec<Signature> {
    let kept = |(r, a): &&Signature| !results.contains(r) && !a.iter().any(|a| arguments.contains(a));
    EVERY.iter().filter(kept).chain(more).copied().collect()
}

/// Writes the two modules in `dir`, and builds each by RYVEX and by `clang`
/// at two levels; `run` links the caller and the callee it is given and gives
/// the status of the program.
fn four_ways(
    dir: &TempDir,
    target: &str,
    (callers, callees): (String, String),
    signatures: &[Signature],
    clang: &dyn Fn(&[&str]),
    run: &dyn Fn(&str, &str) -> Option<i32>,
) {
    std::fs::write(dir.0.join("caller.ll"), callers).unwrap();
    std::fs::write(dir.0.join("callee.ll"), callees).unwrap();
    for level in ["-O0", "-O2"] {
        for name in ["caller", "callee"] {
            let from = format!("{name}.ll");
            clang(&["-Wno-override-module", level, "-c", &from, "-o", &format!("{name}.clang.o")]);
            build(dir, &[&from, level, "--object", "-o", &format!("{name}.ryvex.o")]);
        }
        for (a, b) in [("clang", "clang"), ("ryvex", "ryvex"), ("clang", "ryvex"), ("ryvex", "clang")] {
            let status = run(&format!("caller.{a}.o"), &format!("callee.{b}.o"));
            let wrong = status.and_then(|n| signatures.get((n as usize).wrapping_sub(1)));
            assert_eq!(status, Some(0), "{target} {level}: {a} calls {b}: {wrong:?}");
        }
    }
}

/// Builds and runs [`arithmetic`]: `run` links the object it is given.
fn divides(dir: &TempDir, target: &str, module: &str, run: &dyn Fn(&str) -> Option<i32>) {
    std::fs::write(dir.0.join("wide.ll"), module).unwrap();
    for level in ["-O0", "-O2"] {
        build(dir, &["wide.ll", level, "--object", "-o", "wide.o"]);
        assert_eq!(run("wide.o"), Some(0), "{target} {level}");
    }
}

/// The triple and the data layout clang gives a module.
fn header(dir: &TempDir, clang: &dyn Fn(&[&str])) -> String {
    std::fs::write(dir.0.join("empty.c"), "int unused;\n").unwrap();
    clang(&["-S", "-emit-llvm", "empty.c", "-o", "empty.ll"]);
    let text = std::fs::read_to_string(dir.0.join("empty.ll")).unwrap();
    text.lines().filter(|l| l.starts_with("target ")).map(|l| format!("{l}\n")).collect()
}

fn on(m: &'static Machine, signatures: &[Signature]) {
    let dir = TempDir::new(&format!("ir-shared-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    let clang = |args: &[&str]| cross.clang(&dir, args);
    let header = header(&dir, &clang);
    // The code of the modules is not of position.
    four_ways(&dir, m.triple, modules(&header, signatures, "main"), signatures, &clang, &|a, b| {
        cross.clang(&dir, &["-no-pie", a, b, "-o", "p"]);
        cross.run(&dir, "p").0
    });
    four_ways(&dir, m.triple, unclean(&header, "main"), &[], &clang, &|a, b| {
        cross.clang(&dir, &["-no-pie", a, b, "-o", "p"]);
        cross.run(&dir, "p").0
    });
    four_ways(&dir, m.triple, in_memory(&header), &[], &clang, &|a, b| {
        cross.clang(&dir, &["-no-pie", a, b, "-o", "p"]);
        cross.run(&dir, "p").0
    });
    divides(&dir, m.triple, &arithmetic(&header, "main"), &|a| {
        cross.clang(&dir, &["-no-pie", "-static-libgcc", a, "-o", "p"]);
        cross.run(&dir, "p").0
    });
}

/// For a target that has no C library here: `start` calls `main` and
/// leaves with its result.
fn bare(triple: &str, flags: &[&str], qemu: &str, start: &str, signatures: &[Signature]) {
    let dir = TempDir::new(&format!("ir-shared-{triple}"));
    let target = format!("--target={triple}");
    if !works("clang", &["--version"]) || !works("ld.lld", &["--version"]) || !works(qemu, &["--version"]) {
        eprintln!("{triple}: skipped: no clang, ld.lld or {qemu}");
        return;
    }
    let clang = |args: &[&str]| {
        tool(&dir, Command::new("clang").arg(&target).args(flags).args(args));
    };
    std::fs::write(dir.0.join("start.s"), start).unwrap();
    clang(&["-c", "start.s", "-o", "start.o"]);
    let header = header(&dir, &clang);
    let run = |objects: &[&str]| {
        tool(&dir, Command::new("ld.lld").args(["-static", "start.o", "-o", "p"]).args(objects));
        Command::new(qemu).arg(dir.0.join("p")).status().unwrap().code()
    };
    // The code generator of LLVM takes the registers of floats of the
    // functions, not of the triple.
    let with_floats = |text: String| match triple.starts_with("arm") {
        true => text.replace("{\n", "\"target-features\"=\"+vfp3d16\" {\n"),
        false => text,
    };
    let (callers, callees) = modules(&header, signatures, "main");
    let two = (with_floats(callers), with_floats(callees));
    four_ways(&dir, triple, two, signatures, &clang, &|a, b| run(&[a, b]));
    four_ways(&dir, triple, unclean(&header, "main"), &[], &clang, &|a, b| run(&[a, b]));
    divides(&dir, triple, &arithmetic(&header, "main"), &|a| run(&[a]));
}

#[test]
fn values_here() {
    on(&HOST, &without(&THREE_FLOATS, &[], &[]));
}

/// A `Bool` of Swift is an `i1` that nothing extends.
#[test]
fn a_bool_in_the_convention_of_swift_here() {
    let dir = TempDir::new("ir-shared-swift");
    let Some(cross) = Cross::find(&HOST, &dir) else { return };
    let clang = |args: &[&str]| cross.clang(&dir, args);
    let (caller, callee) = unclean(&header(&dir, &clang), "main");
    let caller = caller.replace("declare {", "declare swiftcc {").replace("call {", "call swiftcc {");
    let callee = callee.replace("define {", "define swiftcc {");
    assert!(caller.matches("swiftcc").count() == 2 && callee.contains("swiftcc"));
    four_ways(&dir, "swiftcc", (caller, callee), &[], &clang, &|a, b| {
        cross.clang(&dir, &["-no-pie", a, b, "-o", "p"]);
        cross.run(&dir, "p").0
    });
}

#[test]
fn values_on_aarch64() {
    on(&AARCH64, EVERY);
}

#[test]
fn values_on_riscv64_and_loongarch64() {
    let wide: &[Signature] = &[("i192", &["i192", "i32"]), ("i256", &["i64", "i256", "double"])];
    on(&RISCV64, &without(&[], &[], wide));
    on(&LOONGARCH64, &without(&[], &[], wide));
}

#[test]
fn values_on_ppc64le() {
    on(&PPC64LE, &without(&[], &["[2 x i32]", "[7 x float]"], &[]));
}

#[test]
fn values_on_mips64() {
    on(&MIPS64EL, EVERY);
    on(&MIPS64, EVERY);
}

#[test]
fn values_on_s390x() {
    on(&S390X, &without(&[], &["{ i64, i128 }"], &[]));
}

#[test]
fn values_on_sparc64() {
    on(&SPARC64, &without(&["[9 x double]"], &[], &[]));
}

/// The two vectors are how rustc returns an `f32` and an `f64`.
#[test]
fn values_on_i686() {
    let two_floats = [
        "{ double, double }",
        "[2 x double]",
        "{ float, float }",
        "{ i64, double, double }",
        "{ double, double, i64 }",
        "{ i64, float, float }",
        "{ float, i64, float }",
    ];
    let floats: &[Signature] = &[("<4 x i8>", &["{ double, double }"]), ("<8 x i8>", &["float", "i128"])];
    on(&I686, &without(&two_floats, &[], floats));
}

#[test]
fn values_on_armv7() {
    on(&ARMV7, &without(&["{ i64, float, float }", "{ float, i64, float }"], &[], &[]));
}

/// The floats in the integer registers.
#[test]
fn values_on_armv7_android() {
    let start = ".globl _start\n_start:\n bl main\n mov r7, #1\n svc #0\n";
    bare("armv7a-linux-androideabi21", &[], "qemu-arm", start, &without(&["{ i32, float }"], &[], &[]));
}

#[test]
fn values_on_riscv32() {
    let start = ".globl _start\n_start:\n call main\n li a7, 93\n ecall\n";
    let flags = ["-march=rv32gc", "-mabi=ilp32d", "-mno-relax"];
    bare("riscv32-unknown-linux-gnu", &flags, "qemu-riscv32", start, &without(&[], &["{ i64, i128 }"], &[]));
}

/// With the operations on `i128` that a Windows program finds in no library.
#[test]
fn values_on_windows() {
    if !works("clang", &["--version"]) || !works("lld-link", &["--version"]) {
        eprintln!("skipped: no clang or lld-link");
        return;
    }
    let wine = ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]));
    let Some(wine) = wine else {
        eprintln!("skipped: no wine");
        return;
    };
    let dir = TempDir::new("ir-shared-windows");
    let clang = |args: &[&str]| {
        tool(&dir, Command::new("clang").arg("--target=x86_64-pc-windows-msvc").args(args));
    };
    let header = format!("{}@_fltused = global i32 0\n", header(&dir, &clang));
    let run = |objects: &[&str]| {
        let mut link = Command::new("lld-link");
        link.args(["/subsystem:console", "/entry:entry", "/nodefaultlib", "/out:p.exe"]).args(objects);
        tool(&dir, &mut link);
        let mut run = Command::new(wine);
        run.arg(dir.0.join("p.exe")).env("WINEDEBUG", "-all").env_remove("TMPDIR");
        run.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().code()
    };
    let signatures = without(&THREE_FLOATS, &[], &[]);
    let (callers, callees) = modules(&header, &signatures, "entry");
    let callees = callees.replace("@_fltused = global i32 0", "");
    four_ways(&dir, "x86_64-windows", (callers, callees), &signatures, &clang, &|a, b| run(&[a, b]));
    let (callers, callees) = unclean(&header, "entry");
    let callees = callees.replace("@_fltused = global i32 0", "");
    four_ways(&dir, "x86_64-windows", (callers, callees), &[], &clang, &|a, b| run(&[a, b]));
    divides(&dir, "x86_64-windows", &arithmetic(&header, "entry"), &|a| run(&[a]));
}
