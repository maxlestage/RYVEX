//! Errors in programs: each is reported once, at its file, line and column,
//! with the line of source and a caret under the column.

use ryvex_c::{Arch, Level, Options, Os, Target};

/// Compiles `src` as `t.c` and checks the first error: its position and its
/// message, then the source line and the caret.
fn check(src: &str, line: u32, col: u32, message: &str) {
    let opts = Options::new(Arch::X86_64, Level::O0);
    let e = match ryvex_c::compile_str("t.c", src, &opts) {
        Ok(_) => panic!("compiled without an error:\n{src}"),
        Err(e) => e.to_string(),
    };
    let head = format!("t.c:{line}:{col}: error: {message}");
    assert!(e.starts_with(&head), "want {head:?}, got:\n{e}");
    let text = src.lines().nth(line as usize - 1).unwrap();
    let mut rest = e.lines().skip(1);
    let shown = rest.next().unwrap_or_default();
    assert!(shown.ends_with(&format!("| {text}")), "source line {shown:?} in:\n{e}");
    let caret = rest.next().unwrap_or_default();
    let bar = caret.find('|').expect("a caret line");
    assert_eq!(caret[bar + 2..].find('^'), Some(col as usize - 1), "caret in:\n{e}");
}

#[test]
fn lexical_and_preprocessor_errors() {
    check("#error stop here\n", 1, 2, "#error stop here");
    check("#include \"missing.h\"\n", 1, 10, "'missing.h' file not found");
    check("#if 1 +\n#endif\n", 1, 2, "#if expression ends too soon");
    check("#define F(a, b) a\nint x = F(1);\n", 2, 9, "the macro F takes 2 arguments, given 1");
    check("#ifdef X\nint a;\n", 1, 1, "unterminated conditional directive");
}

#[test]
fn syntax_errors() {
    check("int main(void) {\n    int a = 1\n    return a;\n}\n", 3, 5, "expected ';' before 'return'");
    check("int f(void) { break; }\n", 1, 15, "'break' outside a loop or a switch");
    check("int f(void) { goto nowhere; }\n", 1, 20, "use of undeclared label 'nowhere'");
    check("int f(void) { switch (1) { case 1: case 1: return 0; } return 1; }\n", 1, 36, "duplicate case value");
}

#[test]
fn type_errors() {
    check("int main(void) {\n    return x;\n}\n", 2, 12, "use of undeclared identifier 'x'");
    check("struct s { int a; };\nint f(struct s v) { return v.b; }\n", 2, 30, "no member named 'b' in 'struct s'");
    check(
        "int f(int);\nint g(void) { return f(1, 2); }\n",
        2,
        23,
        "too many arguments to function call: expected 1, have 2",
    );
    check(
        "int f(void) { int *p = 0; double d = 1.0; p = d; return 0; }\n",
        1,
        47,
        "incompatible types in assignment: 'double' to 'int *'",
    );
    check("int f(void) { return \"x\" + 1.0; }\n", 1, 26, "invalid operands to '+' ('char *' and 'double')");
    check("int a; double a;\n", 1, 15, "conflicting types for 'a'");
    check("int f(int n) { int a[n]; return a[0]; }\n", 1, 22, "variable length arrays are not supported");
}

#[test]
fn errors_in_headers_name_the_header() {
    let dir = std::env::temp_dir().join(format!("ryvex-c-diag-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("h.h"), "int ok;\nint bad = ;\n").unwrap();
    let mut opts = Options::new(Arch::X86_64, Level::O0);
    opts.include_dirs.push(dir.clone());
    let r = ryvex_c::compile_str("t.c", "#include <h.h>\nint main(void) { return 0; }\n", &opts);
    std::fs::remove_dir_all(&dir).unwrap();
    let e = r.expect_err("an error").to_string();
    assert!(e.contains("h.h:2:11: error:"), "{e}");
    assert!(e.contains("int bad = ;"), "{e}");
}

/// Calls the C convention cannot express in the IR are refused rather than
/// miscompiled.
#[test]
fn unsupported_calls_are_refused() {
    // x86-64 passes a structure of 24 bytes on the stack: after the six
    // integer registers, filled with values that say nothing.
    let x64 = Options::new(Arch::X86_64, Level::O0);
    let src = "struct big { long a, b, c; };\nlong use(struct big);\nlong f(struct big b) { return use(b); }\n";
    let m = ryvex_c::compile_str("t.c", src, &x64).unwrap_or_else(|e| panic!("{e}"));
    let f = m.function("f").unwrap();
    assert_eq!(f.params.len(), 9);
    let args = f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| match f.inst(v) {
        ryvex_ir::Inst::Call(name, args, _) if name == "use" => Some(args.len()),
        _ => None,
    });
    assert_eq!(args, Some(9));
    // Aligned to 16 bytes, it would need a stack place the IR does not say.
    let src = "struct big { long a, b, c; } __attribute__((aligned(16)));\nlong use(struct big);\nlong f(struct big b) { return use(b); }\n";
    let e = ryvex_c::compile_str("t.c", src, &x64).expect_err("an error").to_string();
    assert!(e.contains("cannot call use of another module"), "{e}");
    // AArch64 returns three floats in s0 to s2: results of the call.
    let opts = Options::new(Arch::Aarch64, Level::O0);
    let src = "struct v3 { float x, y, z; };\nstruct v3 make(void);\nfloat f(void) { return make().z; }\n";
    let m = ryvex_c::compile_str("t.c", src, &opts).unwrap_or_else(|e| panic!("{e}"));
    let f = m.function("f").unwrap();
    let results = f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| matches!(f.inst(v), ryvex_ir::Inst::Result(..)));
    assert_eq!(results.count(), 2);
    // A structure larger than 16 bytes returns through x8: the call carries
    // the sret flag.
    let src = "struct big { long a, b, c; };\nstruct big make(void);\nlong f(void) { return make().a; }\n";
    let m = ryvex_c::compile_str("t.c", src, &opts).unwrap_or_else(|e| panic!("{e}"));
    let f = m.function("f").unwrap();
    let call = f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| match f.inst(v) {
        ryvex_ir::Inst::Call(name, _, sret) => Some((name.as_str(), *sret)),
        _ => None,
    });
    assert_eq!(call, Some(("make", true)));
}

/// What `__int128` does not have: bit-fields, cases beyond 64 bits, the
/// builtins of overflow, the targets of 32 bits; and the result Windows on
/// x86-64 returns in xmm0, which a call to another module would need.
#[test]
fn int128_limits_are_refused() {
    check("struct s { __int128 b : 3; };\n", 1, 25, "a bit-field of type __int128 is not supported");
    check(
        "int f(__int128 v) { switch (v) { case (__int128)1 << 64: return 1; } return 0; }\n",
        1,
        34,
        "a case of a switch on __int128 beyond 64 bits is not supported",
    );
    check(
        "int f(__int128 a, __int128 *r) { return __builtin_add_overflow(a, a, r); }\n",
        1,
        41,
        "'__builtin_add_overflow' on __int128 is not supported",
    );
    for arch in [Arch::I686, Arch::Riscv32, Arch::Armv7] {
        let e = ryvex_c::compile_str("t.c", "__int128 x;\n", &Options::new(arch, Level::O0)).expect_err("an error");
        assert!(e.to_string().contains("t.c:1:1: error: __int128 is not supported on this target"), "{e}");
    }
    let windows = Options::for_target(Target::new(Arch::X86_64, Os::Windows), Level::O0);
    let src = "__int128 g(__int128);\n__int128 f(__int128 x) { return g(x) + 1; }\n";
    let e = ryvex_c::compile_str("t.c", src, &windows).expect_err("an error").to_string();
    assert!(e.contains("cannot call g of another module: an __int128 result (in xmm0 on Windows)"), "{e}");
    // Its arguments go by reference, as the convention says.
    let src = "void g(__int128, long);\nvoid f(__int128 x) { g(x, 1); }\n";
    ryvex_c::compile_str("t.c", src, &windows).unwrap_or_else(|e| panic!("{e}"));
}

/// On x86-64, float variable arguments go to functions of other modules as
/// to the others, the `printf` family included: the backend sets `%al`.
#[test]
fn float_variable_arguments_to_other_modules() {
    let opts = Options::new(Arch::X86_64, Level::O0);
    let src = "int printf(const char *, ...);\nvoid take(int, ...);\n\
               void f(void) { void (*p)(int, ...) = take; p(1, 2.0); take(1, 2.0); printf(\"%f\", 2.0); }\n";
    let m = ryvex_c::compile_str("t.c", src, &opts).unwrap_or_else(|e| panic!("{e}"));
    let calls: Vec<&str> = m
        .functions
        .iter()
        .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(move |&v| f.inst(v)))
        .filter_map(|i| match i {
            ryvex_ir::Inst::Call(name, ..) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(calls, ["take", "printf"]);
}
