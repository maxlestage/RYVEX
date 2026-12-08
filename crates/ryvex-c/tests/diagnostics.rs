//! Errors in programs: each is reported once, at its file, line and column,
//! with the line of source and a caret under the column.

use ryvex_c::{Arch, Level, Options};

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
    let opts = Options::new(Arch::X86_64, Level::O0);
    let src = "void take(int, ...);\nvoid f(void) { void (*p)(int, ...) = take; p(1, 2.0); }\n";
    let e = ryvex_c::compile_str("t.c", src, &opts).expect_err("an error").to_string();
    assert!(e.contains("not supported on x86-64"), "{e}");
    let opts = Options::new(Arch::Aarch64, Level::O0);
    let src = "struct big { long a, b, c; };\nstruct big make(void);\nlong f(void) { return make().a; }\n";
    let e = ryvex_c::compile_str("t.c", src, &opts).expect_err("an error").to_string();
    assert!(e.contains("cannot call make of another module"), "{e}");
}
