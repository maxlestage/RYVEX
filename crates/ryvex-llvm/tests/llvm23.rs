//! What LLVM 22 and 23 write that the versions before them did not, in
//! hand-written LLVM IR: read and run by the interpreter, or refused.

use ryvex_ir::{interp, verify};
use ryvex_llvm::Arch;

/// What `main` returns, the same before and after the optimizer.
fn value(text: &str) -> i64 {
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap_or_else(|e| panic!("import: {e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("verify: {e}"));
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    let [a, b] =
        [&m, &opt].map(|m| interp::run(m, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("run: {e}")).code);
    assert_eq!(a, b, "the optimizer changed the result");
    a
}

fn error(text: &str) -> String {
    ryvex_llvm::import(text, Arch::X86_64).err().unwrap_or_else(|| panic!("taken:\n{text}")).to_string()
}

/// `ptrtoaddr`, the address of a pointer as an integer, as an instruction
/// and in a constant.
#[test]
fn addresses_of_pointers() {
    let text = "
@a = global [4 x i32] zeroinitializer
@at = global i64 ptrtoaddr (ptr getelementptr (i8, ptr @a, i64 8) to i64)
define i64 @f(ptr %p) noinline {
  %x = ptrtoaddr ptr %p to i64
  %y = load i64, ptr @at
  %d = sub i64 %y, %x
  %e = add i64 %d, sub (i64 ptrtoaddr (ptr getelementptr (i8, ptr @a, i64 1) to i64), i64 ptrtoaddr (ptr @a to i64))
  ret i64 %e
}
define i32 @main() {
  %r = call i64 @f(ptr @a)
  %t = trunc i64 %r to i32
  ret i32 %t
}
";
    assert_eq!(value(text), 9);
}

/// The numbers written in hexadecimal, and the shortest decimal text that
/// gives a `float` back.
#[test]
fn numbers() {
    let is = |ty: &str, x: &str, bits: &str, want: &str| {
        let text = format!(
            "@g = global {ty} {x}\ndefine {bits} @f({ty} %x) noinline {{\n  %b = bitcast {ty} %x to {bits}\n  \
             ret {bits} %b\n}}\ndefine i32 @main() {{\n  %a = call {bits} @f({ty} {x})\n  \
             %b = load volatile {bits}, ptr @g\n  %c = icmp eq {bits} %a, {want}\n  \
             %d = icmp eq {bits} %b, {want}\n  %e = and i1 %c, %d\n  %r = zext i1 %e to i32\n  ret i32 %r\n}}\n"
        );
        assert_eq!(value(&text), 1, "{ty} {x} is not {want}");
    };
    is("float", "1.000000e-01", "i32", "1036831949");
    is("float", "0x1.8p3", "i32", "1094713344");
    is("float", "-0x1.fp-13", "i32", "-1183318016");
    // Nearer to one `float` than to the other, but for the `double` between.
    is("float", "0x1.00000100000000001p0", "i32", "1065353217");
    is("double", "+0x1.fffffffffffffp1023", "i64", "9218868437227405311");
    is("double", "0x0.0p0", "i64", "0");
    is("double", "1.000000e-01", "i64", "4591870180066957722");
    is("half", "1.000000e-01", "i16", "11878");
    is("half", "0x1.8p1", "i16", "16896");
    is("x86_fp80", "1.000000e+00", "i80", "302222231531620438900736");
    is("x86_fp80", "-0x1.8p0", "i80", "-302236066589675721064448");
    is("x86_fp80", "1.000000e-01", "i80", "302153978578547713559757");
    is("i32", "u0x8000", "i32", "32768");
    is("i32", "s0x8000", "i32", "-32768");
    is("i32", "s0x0", "i32", "0");
    is("i64", "s0xFFFFFFFFFFFFFFFE", "i64", "-2");
    is("i128", "u0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "i128", "-1");
    is("i128", "340282366920938463463374607431768211455", "i128", "-1");
    for bad in
        ["float 0x1.8", "float 0x1.p", "i32 u0x", "i32 s0xG", "i32 0x10", "i128 u0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"]
    {
        error(&format!("@g = global {bad}\ndefine i32 @main() {{\n  ret i32 0\n}}\n"));
    }
}

/// The types of bytes, which may hold a pointer, and the texts between
/// `/*` and `*/`.
#[test]
fn bytes_and_comments() {
    let text = "
@g = global b8 3
define i32 @main() {
  %p = alloca i64 /* a slot
     of two lines */
  %b = bitcast ptr %p to b64
  store b64 %b, ptr %p
  %q = load ptr, ptr %p
  %same = icmp eq ptr %p, %q
  %x = load b8, ptr @g
  %y = bitcast b8 %x to i8
  %z = zext i8 %y to i32
  %n = call i1 @llvm.is.fpclass.f64(double -0.0, /* (nzero) */ i32 32)
  %a = select i1 %same, i32 %z, i32 100
  %r = select i1 %n, i32 %a, i32 200
  ret i32 %r
}
";
    assert_eq!(value(text), 3);
    assert!(error("define void @f() { /* ret void\n}\n").contains("without an end"));
}

/// The text of `module asm`, which LLVM 23 writes on lines of its own, with
/// the processor it is for before: all of it is read.
#[test]
fn assembly_of_the_module() {
    for text in [
        "module asm\n    \".globl f\"\n    \".globl g\"\n",
        "module asm(target_features: \"+avx\", target_cpu: \"x86-64\")\n    \".globl f\"\n    \"frobnicate\"\n",
    ] {
        let of = |arch| ryvex_llvm::import(&format!("{text}define void @f() {{\n  ret void\n}}\n"), arch);
        let (m, wrong) = (of(Arch::X86_64), text.contains("frobnicate"));
        match m {
            Ok(m) => assert!(!wrong && m.functions[0].linkage == ryvex_ir::Linkage::Export),
            Err(e) => assert!(wrong && e.to_string().contains("module-level inline assembly"), "{e}"),
        }
    }
    error("module asm(target_cpu: \"x86-64\")\ndefine void @f() {\n  ret void\n}\n");
}

/// What a call does more than call is refused, not left out; a promise is
/// nothing to do.
#[test]
fn bundles_of_calls() {
    let of = |bundle: &str| {
        ryvex_llvm::import(
            &format!(
                "declare void @g()\ndefine void @f(ptr %p) {{\n  call void %p() #1 [ {bundle} ]\n  ret void\n}}\n"
            ),
            Arch::X86_64,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    assert_eq!(of("\"deopt\"(i32 1)"), Ok(()));
    for tag in ["kcfi", "ptrauth", "clang.arc.attachedcall", "deactivation-symbol"] {
        for bundle in [format!("\"{tag}\"(i32 1)"), format!("\"deopt\"(), \"{tag}\"(i32 1)")] {
            let e = of(&bundle).expect_err("taken");
            assert!(e.contains(tag), "{e}");
        }
    }
    let text =
        "define i32 @main() {\n  call void @llvm.assume(i1 true) [ \"align\"(ptr null, i64 8) ]\n  ret i32 4\n}\n";
    assert_eq!(value(text), 4);
}

#[test]
fn atomic_operations_on_each_element_are_refused() {
    for op in ["elementwise add", "volatile elementwise add", "fmax"] {
        let text = format!(
            "define void @f(ptr %p) {{\n  %r = atomicrmw {op} ptr %p, <2 x float> zeroinitializer seq_cst, align 8\n  \
             ret void\n}}\n"
        );
        error(&text);
    }
}

/// The intrinsics that move the elements of vectors, and divisions under a
/// mask.
#[test]
fn intrinsics_on_elements() {
    // Each gives a vector, whose elements are the digits of the result.
    let digits = |call: &str, n: usize, want: i64| {
        let mut text = String::from(
            "@a = global <4 x i32> <i32 1, i32 2, i32 3, i32 4>\n@b = global <4 x i32> <i32 5, i32 6, i32 7, i32 8>\n\
             @m = global [4 x i8] c\"\\01\\00\\01\\01\"\ndefine i32 @main() {\n  %a = load volatile <4 x i32>, ptr @a\n  \
             %b = load volatile <4 x i32>, ptr @b\n  %m8 = load volatile <4 x i8>, ptr @m\n  \
             %m = trunc <4 x i8> %m8 to <4 x i1>\n",
        );
        text += &format!("  {call}\n  %s0 = add i32 0, 0\n");
        for i in 0..n {
            text += &format!("  %e{i} = extractelement <{n} x i32> %v, i32 {i}\n  %t{i} = mul i32 %s{i}, 10\n");
            text += &format!("  %s{} = add i32 %t{i}, %e{i}\n", i + 1);
        }
        text += &format!("  ret i32 %s{n}\n}}\n");
        assert_eq!(value(&text), want, "{call}");
    };
    let v4 = "<4 x i32>";
    digits(&format!("%v = call {v4} @llvm.vector.reverse.v4i32({v4} %a)"), 4, 4321);
    digits(&format!("%v = call {v4} @llvm.vector.splice.left.v4i32({v4} %a, {v4} %b, i32 1)"), 4, 2345);
    digits(&format!("%v = call {v4} @llvm.vector.splice.right.v4i32({v4} %a, {v4} %b, i32 1)"), 4, 4567);
    digits(
        &format!("%v = call {v4} @llvm.vector.insert.v4i32.v2i32({v4} %a, <2 x i32> <i32 8, i32 9>, i64 2)"),
        4,
        1289,
    );
    digits(&format!("%v = call <2 x i32> @llvm.vector.extract.v2i32.v4i32({v4} %a, i64 2)"), 2, 34);
    digits(&format!("%v = call <8 x i32> @llvm.vector.interleave2.v8i32({v4} %a, {v4} %b)"), 8, 15263748);
    let two = format!("%w = call {{ <2 x i32>, <2 x i32> }} @llvm.vector.deinterleave2.v4i32({v4} %a)");
    digits(&format!("{two}\n  %v = extractvalue {{ <2 x i32>, <2 x i32> }} %w, 1"), 2, 24);
    let sum = "@llvm.vector.partial.reduce.add.v2i32.v2i32.v4i32";
    digits(
        &format!(
            "%w = call <2 x i32> {sum}(<2 x i32> <i32 1, i32 0>, {v4} %a)\n  %x = call i32 @llvm.vector.reduce.add.v2i32(<2 x i32> %w)\n  %v = insertelement <1 x i32> poison, i32 %x, i32 0"
        ),
        1,
        11,
    );
    // An element that is not of the mask would divide by zero.
    digits(
        &format!(
            "%w = call {v4} @llvm.masked.udiv.v4i32({v4} %b, {v4} <i32 1, i32 0, i32 2, i32 4>, <4 x i1> %m)\n  %v = shufflevector {v4} %w, {v4} poison, <3 x i32> <i32 0, i32 2, i32 3>"
        ),
        3,
        532,
    );
    for (base, end, want) in [("0", "2", 1100), ("3", "9", 1111), ("9", "3", 0), ("-2", "-1", 1000), ("-2", "1", 0)] {
        digits(
            &format!(
                "%w = call <4 x i1> @llvm.get.active.lane.mask.v4i1.i32(i32 {base}, i32 {end})\n  %v = zext <4 x i1> %w to {v4}"
            ),
            4,
            want,
        );
    }
}

/// `llvm.experimental.memset.pattern`, the loop that fills an array, which
/// clang writes so for macOS: whole elements, none of them, and no byte
/// after the last.
#[test]
fn fills_of_an_array() {
    let fill = |ty: &str, x: &str, n: u32| {
        let name = format!("@llvm.experimental.memset.pattern.p0.{}.i64", if ty == "double" { "f64" } else { ty });
        value(&format!(
            "declare void {name}(ptr, {ty}, i64, i1)\n\
             define void @fill(ptr %p, i64 %n) noinline {{\n  \
             call void {name}(ptr align 4 %p, {ty} {x}, i64 %n, i1 false)\n  ret void\n}}\n\
             define i32 @main() {{\nstart:\n  %a = alloca [16 x i32], align 16\n  \
             call void @llvm.memset.p0.i64(ptr %a, i8 0, i64 64, i1 false)\n  %b = getelementptr i8, ptr %a, i64 4\n  \
             call void @fill(ptr %b, i64 {n})\n  br label %loop\nloop:\n  \
             %i = phi i64 [ 0, %start ], [ %j, %loop ]\n  %s = phi i32 [ 0, %start ], [ %t, %loop ]\n  \
             %q = getelementptr i32, ptr %a, i64 %i\n  %x = load i32, ptr %q\n  %m = mul i32 %s, 3\n  \
             %t = add i32 %m, %x\n  %j = add i64 %i, 1\n  %c = icmp eq i64 %j, 16\n  \
             br i1 %c, label %end, label %loop\nend:\n  ret i32 %t\n}}\n\
             declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n"
        ))
    };
    let want = |words: &[u32], n: usize| {
        let mut a = [0u32; 16];
        for (i, x) in a[1..].iter_mut().take(n * words.len()).enumerate() {
            *x = words[i % words.len()];
        }
        i64::from(a.iter().fold(0u32, |s, x| s.wrapping_mul(3).wrapping_add(*x)) as i32)
    };
    for n in [0, 1, 7] {
        assert_eq!(fill("i32", "305419896", n), want(&[0x1234_5678], n as usize));
        assert_eq!(fill("double", "1.5", n), want(&[0, 0x3ff8_0000], n as usize));
        assert_eq!(fill("i64", "4294967298", n), want(&[2, 1], n as usize));
    }
    assert_eq!(fill("i128", "36893488147419103233", 3), want(&[1, 0, 2, 0], 3));
}

/// The intrinsics that move or write halves keep their bits, those of a NaN
/// that signals too, and write no more than 2 bytes for each.
#[test]
fn halves_are_moved_by_their_bits() {
    let v4 = "<4 x half>";
    for (call, want) in [
        (format!("%v = call {v4} @llvm.vector.reverse.v4f16({v4} %a)"), "4, i16 3, i16 2, i16 31745"),
        (
            format!("%v = call {v4} @llvm.vector.splice.left.v4f16({v4} %a, {v4} %a, i32 3)"),
            "4, i16 31745, i16 2, i16 3",
        ),
        (
            format!("%v = call {v4} @llvm.vector.insert.v4f16.v2f16({v4} %a, <2 x half> %l, i64 2)"),
            "31745, i16 2, i16 31745, i16 2",
        ),
        (
            "call void @llvm.experimental.memset.pattern.p0.f16.i64(ptr %q, half %e, i64 2, i1 false)\n  \
             %v = load <4 x half>, ptr %p"
                .into(),
            "9, i16 31745, i16 31745, i16 9",
        ),
    ] {
        let text = format!(
            "@a = global <4 x i16> <i16 31745, i16 2, i16 3, i16 4>\ndefine i32 @main() {{\n  \
             %i = load volatile <4 x i16>, ptr @a\n  %a = bitcast <4 x i16> %i to {v4}\n  \
             %l = shufflevector {v4} %a, {v4} poison, <2 x i32> <i32 0, i32 1>\n  \
             %e = extractelement {v4} %a, i32 0\n  %p = alloca <4 x i16>\n  \
             store <4 x i16> splat (i16 9), ptr %p\n  %q = getelementptr i16, ptr %p, i64 1\n  {call}\n  \
             %b = bitcast {v4} %v to <4 x i16>\n  %c = icmp eq <4 x i16> %b, <i16 {want}>\n  \
             %d = bitcast <4 x i1> %c to i4\n  %r = zext i4 %d to i32\n  ret i32 %r\n}}\n"
        );
        assert_eq!(value(&text), 15, "{call}");
    }
}

/// Inline assembly of comments alone, which Rust writes to hide a value from
/// the optimizer, and the hint of a loop that waits, on the targets whose
/// assembler RYVEX does not have; another instruction there is refused.
#[test]
fn comments_in_inline_assembly() {
    let text = "
define i64 @f(i64 %x, ptr %p) {
  call void asm sideeffect \"# ${0}\", \"r,~{memory}\"(ptr %p)
  call void asm sideeffect alignstack \"/* ${0} */ # nop\\0A/* a */\\0A# nop\", \"r,~{memory}\"(i64 %x)
  %r = call i64 asm \"/* ${0} */\", \"=r,0\"(i64 %x)
  call void asm sideeffect \"TEXT\", \"\"()
  ret i64 %r
}
";
    let pause = ".option push\\0A.option arch, +zihintpause\\0Apause\\0A.option pop";
    let import = |text: &str, with: &str, arch| ryvex_llvm::import(&text.replace("TEXT", with), arch);
    for arch in [Arch::Riscv64, Arch::Riscv32, Arch::Loongarch64, Arch::Ppc64le, Arch::S390x] {
        import(text, "", arch).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        let riscv = matches!(arch, Arch::Riscv64 | Arch::Riscv32);
        assert_eq!(import(text, pause, arch).is_ok(), riscv, "{arch:?}");
        for with in ["nop", "/* a */ nop", "# a\\0A  nop"] {
            // RISC-V has an assembler.
            match import(text, with, arch) {
                Ok(_) => assert!(riscv, "{arch:?}: {with}"),
                Err(e) => assert!(!riscv && e.to_string().contains("inline assembly is not supported"), "{e}"),
            }
        }
        let open = import(text, "/* a", arch);
        assert!(riscv || open.is_err_and(|e| e.to_string().contains("inline assembly is not supported")));
    }
}

/// An intrinsic of an extension of AArch64 is taken in a function made for
/// it, by its name, by one that brings it or by a version of the
/// architecture, and refused elsewhere, where LLVM has no instruction for it.
#[test]
fn intrinsics_of_extensions_of_aarch64() {
    let vector = |ty: &str| (ty.to_string(), ty.to_string());
    let sum = ("<4 x i32>".to_string(), "<16 x i8>".to_string());
    // The intrinsic, its result and first argument, the others, how many of
    // them, then what has it and what does not.
    let cases = [
        ("crc32x", ("i32".into(), "i64".into()), 1, "+crc +v8.1a +v9a", "+v8a,+sha3 +v8.1a,-crc"),
        ("crypto.aese", vector("<16 x i8>"), 1, "+aes +crypto", "+sha3 +v8.6a +aes,-aes"),
        ("crypto.sha256h", vector("<4 x i32>"), 2, "+sha2 +sha3 +crypto", "+aes +v9.2a"),
        ("crypto.sha512h", vector("<2 x i64>"), 2, "+sha3", "+sha2 +crypto +v8.6a"),
        ("crypto.rax1", vector("<2 x i64>"), 1, "+sha3 -sha3,+sha3", "+sha2 +v8.6a"),
        ("crypto.eor3u.v16i8", vector("<16 x i8>"), 2, "+sha3", "+sha2 -sha3"),
        ("neon.sdot.v4i32.v16i8", sum.clone(), 2, "+dotprod +v8.4a", "+v8.3a +i8mm"),
        ("neon.usdot.v4i32.v16i8", sum, 2, "+i8mm +v8.6a +v9.1a", "+dotprod +v8.5a +v9a"),
        ("neon.sqrdmlah.v4i32", vector("<4 x i32>"), 2, "+rdm +v8.1a", "+v8a"),
        ("neon.vcadd.rot90.v4f32", vector("<4 x float>"), 1, "+complxnum +v8.3a", "+v8.2a"),
        ("neon.frint32x.v4f32", vector("<4 x float>"), 0, "+fptoint +v8.5a", "+v8.4a"),
    ];
    for (name, (ret, other), more, with, without) in cases {
        let taken = |attributes: &str| {
            let types: Vec<&str> = std::iter::once(ret.as_str()).chain((0..more).map(|_| other.as_str())).collect();
            let named: Vec<String> = types.iter().enumerate().map(|(i, t)| format!("{t} %x{i}")).collect();
            let named = named.join(", ");
            let text = format!(
                "declare {ret} @llvm.aarch64.{name}({})\ndefine internal {ret} @f({named}) #0 {{\n  \
                 %r = call {ret} @llvm.aarch64.{name}({named})\n  ret {ret} %r\n}}\nattributes #0 = {{ {attributes} }}\n",
                types.join(", ")
            );
            match ryvex_llvm::import(&text, Arch::Aarch64) {
                Ok(_) => true,
                Err(e) => {
                    assert!(e.message.contains("is not made for the extension"), "{text}{e}");
                    false
                }
            }
        };
        for f in with.split(' ') {
            assert!(taken(&format!("\"target-cpu\"=\"generic\" \"target-features\"=\"+neon,{f}\"")), "{name} {f}");
        }
        for f in without.split(' ') {
            assert!(!taken(&format!("\"target-cpu\"=\"generic\" \"target-features\"=\"+neon,{f}\"")), "{name} {f}");
        }
        assert!(!taken("nounwind"), "{name}");
        // Which extensions a processor has, LLVM alone knows.
        assert!(taken("\"target-cpu\"=\"apple-m1\""), "{name}");
    }
}
