//! Errors in programs: each is reported once, at its file, line and column,
//! with the line of source and a caret under the column.

use ryvex_c::{Arch, Level, Options, Os, Target};

/// Compiles `src` as `t.c` and checks the first error: its position and its
/// message, then the source line and the caret.
fn check(src: &str, line: u32, col: u32, message: &str) {
    check_as(Options::new(Arch::X86_64, Level::O0), src, line, col, message);
}

/// [`check`] with options.
fn check_as(opts: Options, src: &str, line: u32, col: u32, message: &str) {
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

/// The attribute `cleanup`: what it names, and the ways into and out of the
/// scope of its variable that call nothing.
#[test]
fn cleanups() {
    let clean = "void f(int *);\n#define C __attribute__((cleanup(f)))\n";
    let refused = |code: &str, col: u32, message: &str| check(&format!("{clean}{code}\n"), 3, col, message);
    refused("void g(void) { int x __attribute__((cleanup(h))); }", 45, "use of undeclared identifier 'h'");
    refused(
        "int v; void g(void) { int x __attribute__((cleanup(v))); }",
        52,
        "'v', the argument of the attribute 'cleanup', is not a function",
    );
    let scope = "the scope of a variable with the attribute 'cleanup'";
    refused("void g(void) { goto in; { int x C = 1; in: x++; } }", 21, &format!("a goto into {scope}"));
    refused("void g(int n) { switch (n) { int x C; case 1: x = 1; } }", 39, &format!("a switch into {scope}"));
    refused("void g(int n) { switch (n) { int x C; default: x = 1; } }", 39, &format!("a switch into {scope}"));
    let out = "a computed goto or an 'asm goto' out of the scope of a variable with the attribute 'cleanup'";
    refused("void g(void) { void *p = &&out; { int x C = 1; goto *p; } out:; }", 48, out);
    refused("void g(void) { { int x C = 1; asm goto(\"\" : : : : out); } out:; }", 51, out);
    // A `case` in the scope of one the whole `switch` is in.
    let around = format!("{clean}void g(int n) {{ int x C = n; switch (n) {{ case 1: x++; default:; }} }}\n");
    ryvex_c::compile_str("t.c", &around, &Options::new(Arch::X86_64, Level::O0)).expect("a switch in the scope");
    // Nothing would be called there when an exception passes.
    let macos = Options::for_target(Target::new(Arch::X86_64, Os::Macos), Level::O0);
    let opts = Options { exceptions: true, ..macos };
    let src = "void f(int *);\nvoid g(void) { int x __attribute__((cleanup(f))); }\n";
    check_as(opts, src, 2, 45, "the attribute 'cleanup' is not supported with -fexceptions on this target");
}

/// The unions of GNU C a parameter takes the members of.
#[test]
fn transparent_unions() {
    let u = "typedef union { int *i; const char *c; } u __attribute__((transparent_union));\nvoid f(u);\n";
    let refused = |code: &str, col: u32, message: &str| check(&format!("{u}{code}\n"), 3, col, message);
    refused("void g(long *p) { f(p); }", 21, "incompatible types in argument passing: 'long *' to 'union <anonymous>'");
    refused(
        "void g(const int *p) { f(p); }",
        26,
        "incompatible types in argument passing: 'const int *' to 'union <anonymous>'",
    );
    refused("void g(int *p) { u x = p; }", 24, "cannot initialize 'union <anonymous>' with this expression");
    refused("void f(long *);", 6, "conflicting types for 'f'");
    check(
        "typedef union { struct { long a, b; } s; } u __attribute__((transparent_union));\n",
        1,
        61,
        "the attribute 'transparent_union' on a union of these members is not supported",
    );
}

/// The attributes a program does not do what it says without.
#[test]
fn attributes_not_supported() {
    check_as(
        Options::for_target(Target::new(Arch::I686, Os::Linux), Level::O0),
        "int f(int);\nint g(int) __attribute__((ifunc(\"choose\")));\n",
        2,
        27,
        "the attribute 'ifunc' is not supported on this target",
    );
    // On a symbol only declared, as in <pthread.h>: refused where it is used
    // or defined. (On macOS alone: elsewhere the backend has both
    // conventions.)
    let macos = || Options::for_target(Target::new(Arch::X86_64, Os::Macos), Level::O0);
    let ms = "the attribute 'ms_abi' is not supported";
    let declared = "__attribute__((ms_abi)) int f(int);\nint g(void);\n";
    ryvex_c::compile_str("t.c", declared, &macos()).expect("declarations alone");
    let used = "'f' has the attribute 'ms_abi', which is not supported";
    check_as(macos(), &format!("{declared}int g(void) {{ return f(1); }}\n"), 3, 22, used);
    check_as(macos(), "__attribute__((ms_abi)) int f(int a) { return a; }\n", 1, 16, ms);
    check_as(macos(), "int (*p)(int) __attribute__((ms_abi));\n", 1, 30, ms);
    check("struct s { int a; } __attribute__((ms_struct));\n", 1, 36, "the attribute 'ms_struct' is not supported");
    check(
        "struct s { int a; } __attribute__((scalar_storage_order(\"big-endian\")));\n",
        1,
        57,
        "a structure in the other byte order than the target's is not supported",
    );
    // What is called keeps more registers: only the function itself has to.
    let a64 = || Options::for_target(Target::new(Arch::Aarch64, Os::Linux), Level::O0);
    let declared = "__attribute__((aarch64_vector_pcs)) __Float32x4_t f(__Float32x4_t);\n";
    let called = "__Float32x4_t g(__Float32x4_t x) { return f(x) + x; }\n";
    ryvex_c::compile_str("t.c", &format!("{declared}{called}"), &a64()).expect("a call");
    let defined = "__attribute__((aarch64_vector_pcs)) __Float32x4_t f(__Float32x4_t x) { return x; }\n";
    check_as(a64(), defined, 1, 16, "the attribute 'aarch64_vector_pcs' is not supported");
    check("typedef float c __attribute__((mode(SC)));\n", 1, 37, "the mode is not one of the type 'float'");
    check("typedef float c __attribute__((mode(SI)));\n", 1, 37, "the mode is not one of the type 'float'");
}

/// The names GCC gives the vectors of AArch64, which `<math.h>` reads where
/// it is told of GCC 9 and later: those of NEON are types, those of SVE only
/// say what a function that is elsewhere takes.
#[test]
fn the_vectors_of_gcc_on_aarch64() {
    let a64 = |src: &str| {
        ryvex_c::compile_str("t.c", src, &Options::for_target(Target::new(Arch::Aarch64, Os::Linux), Level::O0))
    };
    let read = "typedef __Float32x4_t f32x4; typedef __SVFloat32_t sv; typedef __SVBool_t svb;
sv expf_sve(sv, svb); __SVFloat64_t exp_sve(__SVFloat64_t, __SVBool_t);
_Static_assert(sizeof(__Int8x8_t) == 8 && sizeof(__Poly16x8_t) == 16 && _Alignof(__Float64x2_t) == 16, \"\");
_Static_assert(_Generic((__Uint32x2_t){1, 2}[0], unsigned: 1, default: 0), \"\");
f32x4 twice(f32x4 x) { return x + x; }
";
    a64(read).expect("the types");
    a64("typedef __SVFloat32_t sv; sv x;\n").expect_err("an object of SVE");
    // Nowhere else.
    check("__Float32x4_t x;\n", 1, 1, "unknown type name '__Float32x4_t'");
}

/// The writes of `const` objects, which GCC and clang both refuse, and the
/// writes near them, which one of them accepts at least.
#[test]
fn writes_of_const_objects() {
    let head = "struct c { const int k; int m; }; struct n { struct c in; int z; }; struct p { int v, a[3]; };
struct arrays { struct c a[2]; }; struct bits { const int b : 3; int o; }; typedef const int row[2];
extern const int ci; extern const struct p cp; extern struct c s1, s2; extern struct n n1, n2;
extern const int arr[3]; extern row two[2]; extern const int *pc; extern int *const cpt; extern const struct p *pp;
extern struct arrays a1, a2; extern struct bits b1; extern int i; extern const _Atomic int at;
void f(const int par) { ";
    let refused = [
        ("ci = 1;", 1, "an assignment of a const object"),
        ("ci += 1;", 1, "an assignment of a const object"),
        ("ci++;", 1, "'++' of a const object"),
        ("--ci;", 3, "'--' of a const object"),
        ("cp.v = 1;", 4, "an assignment of a const object"),
        ("cp.a[1] = 1;", 5, "an assignment of a const object"),
        ("arr[0] = 1;", 4, "an assignment of a const object"),
        ("two[1][0] = 1;", 7, "an assignment of a const object"),
        ("*pc = 1;", 1, "an assignment of a const object"),
        ("cpt = 0;", 1, "an assignment of a const object"),
        ("pp->a[0]++;", 6, "'++' of a const object"),
        ("s1.k = 1;", 4, "an assignment of a const object"),
        ("s1 = s2;", 1, "an assignment of a 'struct c', whose member 'k' is const"),
        ("n1 = n2;", 1, "an assignment of a 'struct n', whose member 'k' is const"),
        ("n1.in = s1;", 4, "an assignment of a 'struct c', whose member 'k' is const"),
        ("par = 1;", 1, "an assignment of a const object"),
        ("at = 1;", 1, "an assignment of a const object"),
        ("__typeof__(ci) x = 1; x = 2;", 23, "an assignment of a const object"),
        ("__func__[0] = 1;", 9, "an assignment of a const object"),
        ("__builtin_add_overflow(1, 2, &ci);", 30, "'__builtin_add_overflow' would write a const object"),
    ];
    let start = head.lines().last().unwrap().len() as u32 + 1;
    for (line, col, message) in refused {
        check(&format!("{head}{line} }}\n"), 6, start + col - 1, message);
    }
    let accepted = [
        "s1.m = 1; n1.in.m = 2; n1.z = 3; pc = 0; *cpt = 1; *(int *)pc = 1;",
        "a1 = a2; b1.b = 1; \"abc\"[0] = 'x'; { __auto_type x = ci; x = 2; }",
        "struct { const int *p; } x, y = {0}; x = y; const int *q[2]; q[0] = pc; i = ci;",
        "__typeof__(+ci) x = 1; x = 2; const struct p y = {1}; (void)y; for (const int *w = arr; w < arr + 3; w++);",
    ];
    for line in accepted {
        let src = format!("{head}{line} }}\n");
        if let Err(e) = ryvex_c::compile_str("t.c", &src, &Options::new(Arch::X86_64, Level::O0)) {
            panic!("{line}: {e}");
        }
    }
}

/// The errors on `_Float16`: the targets where clang has none, and what
/// RYVEX leaves out of it.
#[test]
fn floats_of_16_bits() {
    let on = |arch| Options::new(arch, Level::O0);
    for arch in [Arch::Ppc64le, Arch::Mips64, Arch::Sparc64, Arch::S390x] {
        check_as(on(arch), "_Float16 a;\n", 1, 1, "_Float16 is not supported on this target");
        check_as(on(arch), "float a = 1.0f16;\n", 1, 11, "invalid suffix 'f16' on floating constant '1.0f16'");
        ryvex_c::compile_str("t.c", "#ifdef __FLT16_MANT_DIG__\n#error\n#endif\n", &on(arch)).unwrap();
    }
    for arch in [Arch::Aarch64, Arch::Armv7] {
        ryvex_c::compile_str("t.c", "__fp16 a = 1.5f16; _Float16 b = 0.1;\n", &on(arch)).unwrap();
        check_as(on(arch), "extern _Float16 a; extern __fp16 a;\n", 1, 34, "conflicting types for 'a'");
    }
    check("__fp16 a;\n", 1, 1, "__fp16 is not supported on this target");
    let head = "_Float16 h; int *p; _Complex int c;\n";
    for (line, col, message) in [
        ("_Float16 _Complex z;", 1, "_Complex _Float16 is not supported"),
        ("typedef _Float16 v __attribute__((vector_size(8)));", 35, "vector_size on '_Float16'"),
        ("long _Float16 z;", 1, "invalid combination of type specifiers"),
        ("struct s { _Float16 a : 3; };", 25, "a bit-field must have an integer type"),
        ("int f(void) { return h % 2; }", 24, "invalid operands to '%' ('_Float16' and 'int')"),
        ("int f(void) { return h << 2; }", 24, "invalid operands to '<<' ('_Float16' and 'int')"),
        ("int f(void) { return ~h; }", 22, "invalid operand to unary '~'"),
        ("int f(void) { return p[h]; }", 23, "invalid operands to '+' ('int *' and '_Float16')"),
        ("int f(void) { return !(c + h); }", 26, "invalid operands to '+' ('_Complex int' and '_Float16')"),
        ("void *f(void) { return (void *)h; }", 24, "cannot cast '_Float16' to 'void *'"),
        ("int f(void) { return __builtin_nansf16(\"\") > 1; }", 22, "a signaling NaN of type _Float16"),
        ("float x = 1.0f17;", 11, "invalid floating constant '1.0f17'"),
    ] {
        check(&format!("{head}{line}\n"), 2, col, message);
    }
}

/// The errors on `_Complex` numbers: what has no meaning for them, as with
/// GCC and clang, and what RYVEX does not have.
#[test]
fn complex_numbers() {
    let head = "struct s { int a; }; extern _Complex double z, w; extern _Complex int c; extern double d;
extern int *p; extern struct s st; void f(void) { ";
    let refused = [
        ("z % w;", 3, "invalid operands to '%' ('_Complex double' and '_Complex double')"),
        ("z < 1;", 3, "invalid operands to '<' ('_Complex double' and 'int')"),
        ("z <<= 1;", 3, "invalid operands of an assignment of a _Complex number"),
        ("d %= z;", 3, "invalid operands of an assignment of a _Complex number"),
        ("z = p;", 5, "incompatible types in assignment: 'int *' to '_Complex double'"),
        ("st = z;", 6, "incompatible types in assignment: '_Complex double' to 'struct s'"),
        ("p = (int *)z;", 5, "cannot cast '_Complex double' to 'int *'"),
        ("switch (c) {}", 9, "the expression of a switch must have an integer type"),
        ("z.re;", 3, "no member named 're' in '_Complex double'"),
        ("__real__ p;", 1, "a part of a 'int *', not a number"),
        ("__imag__ d = 1;", 1, "the operand of an assignment is not a modifiable lvalue"),
        ("&__real__ (z + w);", 1, "cannot take the address of an rvalue"),
        ("d ? z : p;", 3, "the operands of '?:' have incompatible types"),
        ("_Atomic _Complex float a; a |= 1;", 29, "invalid operands of an assignment of a _Complex number"),
        ("_Complex _Bool b;", 1, "'_Complex _Bool' is invalid"),
        ("_Complex struct s b;", 1, "invalid combination of type specifiers with _Complex"),
        ("static _Complex double b = z;", 28, "the initializer of an object with static storage is not constant"),
        ("const _Complex double b = 1; b = 2;", 30, "an assignment of a const object"),
        ("__builtin_complex(1.0, 2.0f);", 1, "the arguments of __builtin_complex are two floats of one type"),
        ("1.0ii;", 1, "invalid imaginary constant '1.0ii'"),
    ];
    let start = head.lines().last().unwrap().len() as u32 + 1;
    for (line, col, message) in refused {
        check(&format!("{head}{line} }}\n"), 2, start + col - 1, message);
    }
}

/// The conventions of Windows and of System V on x86-64: taken wherever a
/// type may say one, a part of the type; without effect on another processor.
#[test]
fn conventions_of_another_system() {
    let programs = [
        "int f(int a) @;\nint g(void) { return f(1); }\n",
        "int f(int) @;\nint (@ *p)(int) = f;\n",
        "typedef int (@ *callback)(int);\ncallback p;\nint g(void) { return p(1); }\n",
        "typedef int callback(int) @;\ncallback f;\ncallback *p = f;\n",
        "struct s { int (@ *member)(int); };\nint g(struct s *p) { return p->member(1); }\n",
        "int g(int (@ *p)(int)) { return p(1); }\n",
        "int g(void *p) { return ((int (@ *)(int))p)(1); }\n",
        "int g(void *p) { int (@ *q)(int) = p; return q(1); }\n",
        "int g(void) { int f(int) @; return f(1); }\n",
        "int @ f(int a) { return a; }\n",
        "void *@ f(int a) { return 0; }\n",
        "[[gnu::ms_abi]] int f(int a) { return a; }\n",
        // Warned of and left by GCC and clang.
        "@ int x;\n",
    ];
    let windows = || Options::for_target(Target::new(Arch::X86_64, Os::Windows), Level::O0);
    let linux = || Options::new(Arch::X86_64, Level::O0);
    for text in programs {
        for attribute in ["ms_abi", "sysv_abi"] {
            let text = text.replace('@', &format!("__attribute__(({attribute}))"));
            for options in [linux(), windows(), Options::new(Arch::Aarch64, Level::O0)] {
                ryvex_c::compile_str("t.c", &text, &options).unwrap_or_else(|e| panic!("{text}{e}"));
            }
        }
    }
    let ms = "#define MS __attribute__((ms_abi))\n#define SYSV __attribute__((sysv_abi))\n";
    let refused = |line: &str, col: u32, message: &str| check(&format!("{ms}{line}\n"), 3, col, message);
    refused("MS SYSV int f(int);", 4, "the attributes 'ms_abi' and 'sysv_abi' are not compatible");
    let deep = "the attribute 'ms_abi' only applies to a function or a pointer to one, which this is not";
    refused("MS int (*table[4])(int);", 1, deep);
    ryvex_c::compile_str("t.c", &format!("{ms}int (MS *table[4])(int);\n"), &linux()).expect("a table of pointers");
    let other = |text: &str| {
        let e = ryvex_c::compile_str("t.c", &format!("{ms}{text}"), &linux()).err();
        e.unwrap_or_else(|| panic!("compiled without an error: {text}")).to_string()
    };
    for text in [
        "MS int f(int);\nint (*p)(int) = f;\n",
        "int f(int);\nMS int f(int);\n",
        "MS int f(int);\nint f(int a) { return a; }\n",
        "int f(int);\nint (MS *p)(int) = f;\n",
        "int (*q)(int);\nMS int f(int); void g(void) { q = f; }\n",
        "void h(int (*)(int));\nMS int f(int); void g(void) { h(f); }\n",
        "MS int f(int);\nint (*g(void))(int) { return f; }\n",
        "typedef int (MS *callback)(int);\nint (**g(callback *p))(int) { return p; }\n",
        "void h(void (*)(int (*)(int)));\nvoid f(int (MS *)(int)); void g(void) { h(f); }\n",
    ] {
        let e = other(text);
        assert!(e.contains("t.c:4:"), "{e}");
    }
    let cast = "MS int f(int);\nint (*p)(int) = (int (*)(int))f;\nvoid *q = f; int (MS *n)(int) = 0;\n";
    ryvex_c::compile_str("t.c", &format!("{ms}{cast}"), &linux()).expect("a cast, void * and null");
    // Two types, and a list of arguments of each.
    let list = "a function 'ms_abi' starts a '__builtin_ms_va_list', not a 'va_list'";
    refused("MS void f(int n, ...) { __builtin_va_list ap; __builtin_va_start(ap, n); }", 66, list);
    let list = "a '__builtin_ms_va_list' is started in a function 'ms_abi' only";
    refused("void f(int n, ...) { __builtin_ms_va_list ap; __builtin_ms_va_start(ap, n); }", 69, list);
    // On Windows, the functions with variable arguments of the other one.
    let text = "__attribute__((sysv_abi)) int f(int n, ...) { return n; }\n";
    let e = ryvex_c::compile_str("t.c", text, &windows()).expect_err("refused").to_string();
    assert!(e.contains("sysv_abi"), "{e}");
}

/// The attributes of symbols where GCC and clang refuse them, or where
/// RYVEX does.
#[test]
fn symbols_for_the_linker() {
    // Weak and of the unit alone.
    let message = "'x' is weak, and cannot be static";
    check("static int x __attribute__((weak));\n", 1, 29, message);
    check("#pragma weak x\nstatic int x(void) { return 1; }\n", 1, 2, message);
    check("static int x(void);\nint x(void) __attribute__((weak));\nint x(void) { return 1; }\n", 2, 28, message);
    check("void f(void) { static int x __attribute__((weak)); }\n", 1, 44, message);
    check(
        "void f(void) { int x __attribute__((weak)); }\n",
        1,
        37,
        "the attribute 'weak' on a variable without linkage",
    );
    // Sections.
    let no_symbol = "the attribute 'section' only applies to functions and variables with static storage";
    check("void f(void) { int x __attribute__((section(\"s\"))); }\n", 1, 37, no_symbol);
    check("typedef int t __attribute__((section(\"s\")));\n", 1, 30, no_symbol);
    check("struct s { int a __attribute__((section(\"s\"))); };\n", 1, 33, no_symbol);
    check("void f(int a __attribute__((section(\"s\")))) {}\n", 1, 29, no_symbol);
    check("int a __attribute__((section(\"\")));\n", 1, 30, "the attribute 'section' takes a string that is a name");
    check("int a __attribute__((section));\n", 1, 22, "the attribute 'section' takes a string");
    check(
        "int a __attribute__((section(\"s\")));\nextern int a __attribute__((section(\"t\")));\n",
        2,
        29,
        "'a' was declared in the section \"s\"",
    );
    check(
        "_Thread_local int a __attribute__((section(\"s\"))) = 1;\n",
        1,
        19,
        "the thread-local variable 'a' cannot be placed in the section \"s\"",
    );
    // Other names.
    let unknown = "'b' is an alias of 'a', which the unit does not define";
    check("extern int a;\nextern int b __attribute__((alias(\"a\")));\n", 2, 29, unknown);
    check("extern int a;\n#pragma weak b = a\n", 2, 2, unknown);
    check("int a;\nint b __attribute__((alias(\"a\")));\n", 2, 22, "'b' has the attribute 'alias'");
    check(
        "int a(void) { return 1; }\nint b(void) __attribute__((alias(\"a\"))) { return 2; }\n",
        2,
        28,
        "'b' has the attribute 'alias'",
    );
    check(
        "int a(void) { return 1; }\nint b(void) __attribute__((alias(\"a\")));\nint b(void) { return 2; }\n",
        2,
        28,
        "'b' is defined, and an alias of 'a'",
    );
    check(
        "int a(void) __attribute__((alias(\"b\")));\nint b(void) __attribute__((alias(\"a\")));\n",
        1,
        28,
        "'a' is an alias of itself",
    );
    check(
        "int a(void) { extern int b(void) __attribute__((alias(\"a\"))); return b(); }\n",
        1,
        49,
        "the attribute 'alias' in a function is not supported",
    );
    check(
        "_Thread_local int a;\nextern _Thread_local int b __attribute__((alias(\"a\")));\n",
        2,
        43,
        "an alias of a thread-local variable ('b') is not supported",
    );
    check(
        "int a(void) __attribute__((weakref(\"b\")));\n",
        1,
        28,
        "'a' has the attribute 'weakref', and must be static",
    );
    check(
        "static int a(void) __attribute__((weakref));\n",
        1,
        35,
        "the attribute 'weakref' needs the name of its target",
    );
    // The address of a symbol that may be absent is no constant condition.
    let constant = "the initializer of an object with static storage is not constant";
    check("extern int a __attribute__((weak));\nint b = &a ? 1 : 2;\n", 2, 12, constant);
    check("extern int a;\nint *p = &a;\nextern int a __attribute__((weak));\nint b = !&a;\n", 4, 9, constant);
    // macOS has no other names, and its sections are in a segment.
    let macos = || Options::for_target(Target::new(Arch::Aarch64, Os::Macos), Level::O0);
    let aliases = "the attribute 'alias' is not supported on macOS";
    check_as(macos(), "int a;\nextern int b __attribute__((alias(\"_a\")));\n", 2, 29, aliases);
    check_as(macos(), "int a;\n#pragma weak b = a\n", 2, 2, "'#pragma weak' with another name is not supported");
    let section = "a section of macOS is named \"segment,section\"";
    check_as(macos(), "int a __attribute__((section(\"records\")));\n", 1, 30, section);
}

/// A thread-local variable that may be absent is refused, however the unit
/// says it is weak: where no object defines it, clang compiles `&a` to the
/// address of other data of the thread, and `if (&a)` is true. One the unit
/// defines may be weak.
#[test]
fn a_thread_local_variable_that_may_be_absent_is_refused() {
    let refused = [
        ("extern _Thread_local int a __attribute__((weak));\nint f(void) { return &a != 0; }\n", 1, 43),
        (
            "extern _Thread_local int a;\nextern _Thread_local int a __attribute__((weak));\nint *f(void) { return &a; }\n",
            2,
            43,
        ),
        ("extern _Thread_local int a;\nint f(void) { return a; }\n#pragma weak a\n", 3, 2),
        ("int f(void) { extern _Thread_local int a __attribute__((weak)); return a; }\n", 1, 57),
    ];
    let message = "a thread-local variable that may be absent ('a') is not supported";
    let native = format!("{message}: its address would not be null then");
    for arch in Arch::ALL.into_iter().filter(|&a| a != Arch::Wasm32) {
        for (source, line, column) in refused {
            check_as(Options::new(arch, Level::O0), source, line, column, &native);
        }
        let defined = "extern _Thread_local int a __attribute__((weak));\n_Thread_local int a = 3;\nint f(void) { return &a != 0; }\n";
        ryvex_c::compile_str("t.c", defined, &Options::new(arch, Level::O0)).unwrap();
    }
    for target in [Target::new(Arch::X86_64, Os::Windows), Target::new(Arch::Aarch64, Os::Macos)] {
        check_as(Options::for_target(target, Level::O0), refused[0].0, 1, 43, message);
    }
}

/// `__builtin_setjmp` where its backend writes it, with the buffer of clang;
/// elsewhere a refusal, not a call of a function that is not there.
#[test]
fn builtin_setjmp_of_the_other_targets() {
    let set = "void *b[5];\nint f(void) { return __builtin_setjmp(b); }\n";
    let jump = "void *b[5];\nvoid f(void) { __builtin_longjmp(b, 1); }\n";
    for arch in Arch::ALL.into_iter().filter(|&a| a != Arch::Wasm32) {
        let options = || Options::new(arch, Level::O0);
        if matches!(arch, Arch::X86_64 | Arch::Aarch64) {
            ryvex_c::compile_str("t.c", set, &options()).unwrap();
            ryvex_c::compile_str("t.c", jump, &options()).unwrap();
        } else {
            let of = |name| format!("'{name}' is not supported on this target (x86-64 and AArch64 have it)");
            check_as(options(), set, 2, 22, &of("__builtin_setjmp"));
            check_as(options(), jump, 2, 16, &of("__builtin_longjmp"));
        }
    }
    let one = "the second argument of '__builtin_longjmp' must be the constant 1";
    check("void *b[5];\nvoid f(int x) { __builtin_longjmp(b, x); }\n", 2, 38, one);
    check("void *b[5];\nvoid f(int x) { __builtin_longjmp(b, 2); }\n", 2, 38, one);
    check(
        "void *b[5];\nint f(void) { return __builtin_setjmp(b, 1); }\n",
        2,
        22,
        "too many arguments to '__builtin_setjmp'",
    );
}

/// Every target of C has variables of each thread: none is shared in
/// silence, each is reached by the function the backend adds.
#[test]
fn thread_local_variables_of_every_target() {
    let text = "static _Thread_local int x = 1;\nint *f(void) { static __thread int y; return x ? &x : &y; }\n";
    let linux = Arch::ALL.into_iter().filter(|&a| a != Arch::Wasm32).map(|a| Target::new(a, Os::Linux));
    let others = [Os::Windows, Os::Macos].into_iter().flat_map(|o| [Arch::X86_64, Arch::Aarch64].map(|a| (a, o)));
    for target in linux.chain(others.map(|(a, o)| Target::new(a, o))) {
        let options = Options::for_target(target, Level::O0);
        let m = ryvex_c::compile_str("t.c", text, &options).unwrap_or_else(|e| panic!("{}: {e}", target.name()));
        assert_eq!(m.data.iter().filter(|d| ryvex_codegen::tls::is_variable(d)).count(), 2, "{}", target.name());
        let f = m.function("f").unwrap().to_string();
        assert!(f.contains("call @__ryvex_tls.x") && !f.contains("addr @x"), "{}: {f}", target.name());
    }
}

/// The elements of a flexible array member: in an object of the stack, no.
#[test]
fn flexible_members_of_locals() {
    let message = "a flexible array member is only initialized in an object with static storage";
    let list = "struct s { int n; int v[]; };\n";
    check(&format!("{list}int f(void) {{ struct s x = {{1, {{2, 3}}}}; return x.n; }}\n"), 2, 24, message);
    check(&format!("{list}int f(void) {{ return ((struct s){{1, {{2, 3}}}}).n; }}\n"), 2, 23, message);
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
    check("int n = 3; int a[n];\n", 1, 18, "an array of variable length outside a function");
    // A name of a type aligned above the size of its type has no arrays,
    // as GCC and clang refuse them.
    check(
        "struct s { int a; char b; };\ntypedef struct s t __attribute__((aligned(16)));\nt a[2];\n",
        3,
        3,
        "alignment of array elements is greater than element size",
    );
    check(
        "typedef int i8 __attribute__((aligned(8)));\nstruct h { char c; i8 m[2]; };\n",
        2,
        23,
        "alignment of array elements is greater than element size",
    );
    check("void f(int n) { int a[n] = {1}; }\n", 1, 26, "an array of variable length can only be initialized with {}");
    check("void f(int n) { extern int (*a)[n]; }\n", 1, 30, "'a' has a variable length and static storage");
    check("void f(int n) { static int a[n]; }\n", 1, 28, "'a' has a variable length and static storage");
    check("void f(int n, int a[*]) {}\n", 1, 21, "'[*]' outside the parameters of a prototype");
    check("struct s;\nvoid f(int n, struct s a[n]);\n", 2, 26, "array of incomplete type 'struct s'");
    check(
        "void f(int n) { switch (n) { int a[n]; case 1:; } }\n",
        1,
        40,
        "a switch into the scope of an array of variable length",
    );
    check("void f(int a[n], int n);\n", 1, 14, "use of undeclared identifier 'n'");
    check("void f(int n) { struct s { int a[n]; }; }\n", 1, 36, "a member cannot have a variable length");
}

/// A scalar that becomes every element of a vector: refused where a part of
/// its value may be lost, as by GCC and clang; what one of them alone takes
/// is taken.
#[test]
fn scalars_of_vectors() {
    let of = |vector: &str, code: &str| {
        let src = format!(
            "typedef {vector} v __attribute__((vector_size(16)));
char c; short s; int i; unsigned u; long l; unsigned long ul; float f; double d; long double ld; _Bool b;
void g(v x) {{ {code}; }}"
        );
        let opts = Options::new(Arch::X86_64, Level::O0);
        ryvex_c::compile_str("t.c", &src, &opts).map(|_| ()).map_err(|e| e.to_string())
    };
    for (vector, kept, lost) in [
        (
            "float",
            "c s f ld b 3 16777216 5000000000 3u 'a' 1.0 0.1f 2.5 1.0L (float)i (1+2) (int)3.5",
            "i u l ul d 16777217 2147483647 4294967295u 0.1 1e40 1e-50",
        ),
        ("double", "c s i u f d ld b 2147483647 4294967295u 5000000000 0.1 0.1f", "l ul 9007199254740993"),
        ("signed char", "c b 3 -1 'a' 128 255", "s i u l ul f d 256 300 -129 1.0f 2.5"),
        ("unsigned char", "c b 3 -1 255", "s i l 256 300"),
        ("short", "c s 300 65535", "i l 65536 70000 f"),
        ("int", "c s i u 2147483647 4294967295u", "l ul 5000000000 d f 2.5"),
        ("long", "c i u l ul 5000000000", "d f"),
    ] {
        for scalar in kept.split(' ') {
            for code in
                [format!("x + {scalar}"), format!("x == {scalar}"), format!("{scalar} - x"), format!("x *= {scalar}")]
            {
                let done = of(vector, &code);
                assert!(done.is_ok(), "{vector}: {code}: {done:?}");
            }
        }
        for scalar in lost.split(' ') {
            for code in [format!("x + {scalar}"), format!("{scalar} < x"), format!("x -= {scalar}")] {
                assert!(of(vector, &code).is_err(), "{vector}: {code}");
            }
        }
    }
    // The count of a shift is any integer.
    for code in ["x << l", "x >>= i", "x << 300", "l << x"] {
        let done = of("signed char", code);
        assert!(done.is_ok(), "{code}: {done:?}");
    }
    let src = "typedef float v __attribute__((vector_size(16)));\nv f(v x, int i) { return x + i; }\n";
    check(src, 2, 30, "a 'int' as every element of a 'float __attribute__((vector_size(16)))' may lose a part");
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
    // Aligned to 16 bytes, at a multiple of 16 bytes of the stack: a word
    // that says nothing before it where it would be at an odd one.
    let src = "struct big { long a, b, c; } __attribute__((aligned(16)));\nlong use(int, struct big);\n\
               long f(struct big b) { return use(1, b); }\n";
    let m = ryvex_c::compile_str("t.c", src, &x64).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.function("f").unwrap().params.len(), 10);
    let src = "struct big { long a, b, c; } __attribute__((aligned(16)));\nlong use(long, long, long, long, long, \
               long, long, struct big);\nlong f(struct big b) { return use(1, 2, 3, 4, 5, 6, 7, b); }\n";
    let m = ryvex_c::compile_str("t.c", src, &x64).unwrap_or_else(|e| panic!("{e}"));
    let f = m.function("f").unwrap();
    let args = f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| match f.inst(v) {
        ryvex_ir::Inst::Call(name, args, _) if name == "use" => Some(args.len()),
        _ => None,
    });
    assert_eq!(args, Some(6 + 1 + 1 + 4));
    // Aligned to 32 bytes, it would need a stack place the IR does not say.
    let src = "struct big { long a, b, c; } __attribute__((aligned(32)));\nlong use(struct big);\nlong f(struct big b) { return use(b); }\n";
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
    // Its result comes in xmm0 and its arguments go by reference, as the
    // convention says.
    let src = "__int128 g(__int128);\n__int128 f(__int128 x) { return g(x) + 1; }\n";
    ryvex_c::compile_str("t.c", src, &windows).unwrap_or_else(|e| panic!("{e}"));
    let src = "void g(__int128, long);\nvoid f(__int128 x) { g(x, 1); }\n";
    ryvex_c::compile_str("t.c", src, &windows).unwrap_or_else(|e| panic!("{e}"));
}

/// On x86-64, float variable arguments go to functions of other modules as
/// to the others, the `printf` family included, and through pointers: the
/// backend sets `%al`. A vector of 16 bytes goes through the image of the
/// registers (`__ryvex_sysv_call`, which sets `%al` too).
#[test]
fn float_variable_arguments_to_other_modules() {
    let opts = Options::new(Arch::X86_64, Level::O0);
    let src = "int printf(const char *, ...);\nvoid take(int, ...);\n\
               typedef float four __attribute__((vector_size(16)));\n\
               void f(four v) { void (*p)(int, ...) = take; p(1, 2.0); p(1, v); take(1, 2.0); printf(\"%f\", 2.0); }\n";
    let m = ryvex_c::compile_str("t.c", src, &opts).unwrap_or_else(|e| panic!("{e}"));
    let calls: Vec<&str> = m
        .functions
        .iter()
        .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(move |&v| f.inst(v)))
        .filter_map(|i| match i {
            ryvex_ir::Inst::Call(name, ..) => Some(name.as_str()),
            ryvex_ir::Inst::CallInd(..) => Some("through a pointer"),
            _ => None,
        })
        .collect();
    assert_eq!(calls, ["through a pointer", "__ryvex_sysv_call", "take", "printf"]);
}

/// The names of the functions a module calls, in order.
fn calls(m: &ryvex_ir::Module) -> Vec<String> {
    m.functions
        .iter()
        .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(move |&v| f.inst(v)))
        .filter_map(|i| match i {
            ryvex_ir::Inst::Call(name, ..) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// The functions whose addresses a module takes.
fn addresses(m: &ryvex_ir::Module) -> Vec<String> {
    m.functions
        .iter()
        .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(move |&v| f.inst(v)))
        .filter_map(|i| match i {
            ryvex_ir::Inst::Addr(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// `long double` is the binary128 of IEEE 754 where the C compilers of
/// Linux have it and RYVEX follows them, its arithmetic in the functions
/// libgcc has (those of the C library on SPARC64, those the backend adds on
/// s390x), and the 80-bit type of x87 on x86-64 and i686 Linux. Elsewhere
/// it is RYVEX's 64-bit `double`, which the C of those targets has too, or
/// offers.
#[test]
fn long_double_of_each_target() {
    let src = "long double f(long double a, long double b, int i) { return a * b + i < 2 ? a / b : -a; }\n\
               _Static_assert(sizeof(long double) == 16 && _Alignof(long double) == 16, \"binary128\");\n";
    let m = ryvex_c::compile_str("t.c", src, &Options::new(Arch::Riscv64, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(calls(&m), ["__multf3", "__floatsitf", "__addtf3", "__floatsitf", "__lttf2", "__divtf3"]);
    let m = ryvex_c::compile_str("t.c", src, &Options::new(Arch::Sparc64, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(calls(&m), ["_Qp_mul", "_Qp_itoq", "_Qp_add", "_Qp_itoq", "_Qp_flt", "_Qp_div"]);
    // A structure of one is passed by the address of a copy between the
    // functions of the module, and refused between modules (RISC-V 64,
    // LoongArch64, MIPS64, SPARC64).
    let one = "struct one { long double v; };\nstruct one g(struct one);\n\
               static struct one h(struct one o) { return o; }\nstruct one f(struct one o) { return g(h(o)); }\n";
    for arch in [Arch::Riscv64, Arch::Loongarch64, Arch::Mips64, Arch::Sparc64] {
        let e = ryvex_c::compile_str("t.c", one, &Options::new(arch, Level::O0)).expect_err("an error").to_string();
        assert!(e.contains("t.c:4:38: error: cannot call g of another module: a structure with a long double"), "{e}");
    }
    let printf = "int printf(const char *, ...);\nvoid f(long double x) {\n    printf(\"%Lf\", x);\n}\n";
    let sqrtl = "long double sqrtl(long double);\ndouble f(double x) { return sqrtl(x); }\n";
    let va = "#include <stdarg.h>\nlong double f(int n, ...) {\n    va_list ap;\n    va_start(ap, n);\n    \
              return va_arg(ap, long double);\n}\n";
    // RISC-V 32: by address, libgcc's functions too (the result through the
    // address given first). AArch64: whole in vector registers, each call
    // through the function of the backend that loads them from an image.
    let m = ryvex_c::compile_str("t.c", src, &Options::new(Arch::Riscv32, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(calls(&m), ["__multf3", "__floatsitf", "__addtf3", "__floatsitf", "__lttf2", "__divtf3"]);
    let m = ryvex_c::compile_str("t.c", src, &Options::new(Arch::Aarch64, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(calls(&m), vec!["__ryvex_aapcs64_call"; 6]);
    assert_eq!(addresses(&m), ["__multf3", "__floatsitf", "__addtf3", "__floatsitf", "__lttf2", "__divtf3"]);
    // s390x: by address, as an `__int128`, its arithmetic in the functions
    // of the processor's instructions the backend adds to the module, 16
    // bytes aligned to 8.
    let s390x = src.replace("_Alignof(long double) == 16", "_Alignof(long double) == 8");
    let m =
        ryvex_c::compile_str("t.c", &s390x, &Options::new(Arch::S390x, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
    let s390x_calls = [
        "__ryvex_s390x_quad_mul",
        "__ryvex_s390x_quad_from_i32",
        "__ryvex_s390x_quad_add",
        "__ryvex_s390x_quad_from_i32",
        "__ryvex_s390x_quad_cmp",
        "__ryvex_s390x_quad_div",
    ];
    assert_eq!(calls(&m), s390x_calls);
    for arch in [Arch::Aarch64, Arch::Riscv32, Arch::S390x] {
        let opts = Options::new(arch, Level::O0);
        ryvex_c::compile_str("t.c", one, &opts).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        for text in [printf, sqrtl, va] {
            ryvex_c::compile_str("t.c", text, &opts).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        }
    }
    // x86-64 and i686 Linux: the 80-bit type of x87, its arithmetic in the
    // functions of x87 code the backend adds to the module, its result in
    // st0 (`__ryvex_x87_return` before the return, `__ryvex_x87_result`
    // after the call); between modules as in C.
    let x87 = "long double f(long double a, long double b, int i) { return a * b + i < 2 ? a / b : -a; }\n\
               _Static_assert(sizeof(long double) == SIZE && _Alignof(long double) == ALIGN, \"x87\");\n\
               _Static_assert(__LDBL_MANT_DIG__ == 64 && __SIZEOF_LONG_DOUBLE__ == SIZE, \"x87\");\n";
    for (arch, size, align) in [(Arch::X86_64, 16, 16), (Arch::I686, 12, 4)] {
        let mut opts = Options::new(arch, Level::O0);
        opts.define(&format!("SIZE={size}"));
        opts.define(&format!("ALIGN={align}"));
        let m = ryvex_c::compile_str("t.c", x87, &opts).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        let x87_calls = [
            "__ryvex_x87_mul",
            "__ryvex_x87_from_i32",
            "__ryvex_x87_add",
            "__ryvex_x87_from_i32",
            "__ryvex_x87_cmp",
            "__ryvex_x87_div",
            "__ryvex_x87_return",
            // At the end the function does not reach.
            "__ryvex_x87_return",
        ];
        assert_eq!(calls(&m), x87_calls, "{arch:?}");
        for text in [one, printf, sqrtl, va] {
            ryvex_c::compile_str("t.c", text, &opts).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        }
    }
    // The targets whose C has the 64-bit type too, or offers it
    // (little-endian PowerPC64, whose C library has the functions of
    // `double` for those of `long double` then), and macOS on x86-64, whose
    // headers of RYVEX give those of `double`.
    for target in [
        Target::new(Arch::Armv7, Os::Linux),
        Target::new(Arch::Ppc64le, Os::Linux),
        Target::new(Arch::Ppc64, Os::Linux),
        Target::new(Arch::Aarch64, Os::Macos),
        Target::new(Arch::X86_64, Os::Macos),
        Target::new(Arch::X86_64, Os::Windows),
        Target::new(Arch::Aarch64, Os::Windows),
    ] {
        let opts = Options::for_target(target, Level::O0);
        ryvex_c::compile_str("t.c", printf, &opts).unwrap_or_else(|e| panic!("{}: {e}", target.name()));
    }
}

/// The priority of a constructor or a destructor is an integer from 0 to
/// 65535, as GCC wants it.
#[test]
fn priorities_of_constructors() {
    let message = "the priority of constructor is an integer from 0 to 65535";
    check("__attribute__((constructor(65536))) static void f(void) {}\n", 1, 28, message);
    check("__attribute__((constructor(-1))) static void f(void) {}\n", 1, 28, message);
    let message = "the priority of destructor is an integer from 0 to 65535";
    check("int n;\n__attribute__((destructor(n))) static void f(void) {}\n", 2, 27, message);
}

/// The errors of C23: its words in an older program, what it took out, and
/// what it adds.
#[test]
fn errors_of_c23() {
    let c23 = || Options { standard: ryvex_c::Standard::C23, ..Options::new(Arch::X86_64, Level::O0) };
    check_as(c23(), "typedef int bool;\n", 1, 1, "invalid combination of type specifiers");
    check_as(
        c23(),
        "int f(a) int a; { return a; }\n",
        1,
        7,
        "unknown type name 'a' (C23 has no definitions of the old style)",
    );
    check_as(c23(), "int g(void) { return h(); }\n", 1, 22, "call to undeclared function 'h'");
    check_as(
        c23(),
        "int f(int v) {\n    constexpr int k = v;\n    return k;\n}\n",
        2,
        23,
        "the initializer of a constexpr object is not a constant",
    );
    check_as(c23(), "enum e : unsigned char { A = 300 };\n", 1, 26, "the value of 'A' does not fit in 'unsigned char'");
    check_as(
        c23(),
        "int f(void) { auto x; return 0; }\n",
        1,
        21,
        "an object whose type is inferred needs an initializer",
    );
    check_as(c23(), "#embed \"no/such/file\"\n", 1, 8, "'\"no/such/file\"' resource not found");
}

/// What C99 took out of C89: a function called without a declaration, a
/// declaration without a type. The options that allow them again say
/// nothing in C23, as with clang.
#[test]
fn errors_of_c89() {
    let implicit = "int g(void) { return h(); }\n";
    let message = "call to undeclared function 'h'; ISO C99 and later do not support implicit function declarations";
    check(implicit, 1, 22, message);
    let message = "type specifier missing, defaults to 'int'; ISO C99 and later do not support implicit int";
    check("static x = 1;\n", 1, 8, message);
    check("f(void) { return 1; }\n", 1, 1, message);
    let allowed = |standard| Options {
        standard,
        implicit_functions: true,
        implicit_int: true,
        ..Options::new(Arch::X86_64, Level::O0)
    };
    check_as(allowed(ryvex_c::Standard::C23), implicit, 1, 22, "call to undeclared function 'h'");
    let c89 = || Options { standard: ryvex_c::Standard::C89, ..Options::new(Arch::X86_64, Level::O0) };
    check_as(
        c89(),
        "int g(void) { return __builtin_nothing(); }\n",
        1,
        22,
        "call to undeclared function '__builtin_nothing'",
    );
    check_as(c89(), "foo x;\n", 1, 1, "unknown type name 'foo'");
}

/// No object reaches 2^61 bytes, or 2^32 on the targets of 32 bits, as
/// with clang; its size would not be the one the program computes with.
#[test]
fn sizes_that_reach_the_limit() {
    let compiles = |options: Options, src: &str| {
        if let Err(e) = ryvex_c::compile_str("t.c", src, &options) {
            panic!("{src}: {e}");
        }
    };
    let on64 = || Options::new(Arch::X86_64, Level::O0);
    let on32 = || Options::new(Arch::I686, Level::O0);
    check("char a[1ul << 61];\n", 1, 8, "array is too large (2305843009213693952 elements)");
    check("extern int a[1ul << 59];\n", 1, 14, "array is too large (576460752303423488 elements)");
    check("int a[1ul << 30][1ul << 30];\n", 1, 7, "array is too large (1073741824 elements)");
    check("typedef char t[(__int128)1 << 64];\n", 1, 16, "array is too large");
    check("unsigned long n = sizeof(char[~0ul]);\n", 1, 31, "array is too large (18446744073709551615 elements)");
    check("void f(int n, char p[1ul << 62]);\n", 1, 22, "array is too large (4611686018427387904 elements)");
    check("short a[] = {[1ul << 60] = 1};\n", 1, 13, "array is too large (1152921504606846977 elements)");
    let half = "char a[1ul << 60], b[1ul << 60];";
    check(
        &format!("struct s {{ {half} }};\n"),
        1,
        10,
        "the structure is too large: it reaches 2305843009213693952 bytes",
    );
    let least = "char a[(1ul << 61) - 1]";
    check(&format!("union u {{ {least}; int b; }};\n"), 1, 9, "the union is too large");
    compiles(on64(), &format!("extern {least}; extern int b[1ul << 58]; int e[1ul << 62][0];\n"));
    compiles(on64(), &format!("union u {{ {half} }}; _Static_assert(sizeof(union u) == 1ul << 60, \"\");\n"));
    check_as(on32(), "char a[0x100000000];\n", 1, 8, "array is too large (4294967296 elements)");
    check_as(on32(), "int a[1 << 30];\n", 1, 7, "array is too large (1073741824 elements)");
    let two = "struct s { char a[1u << 31], b[1u << 31]; };\n";
    check_as(on32(), two, 1, 10, "the structure is too large: it reaches 4294967296 bytes");
    compiles(on32(), "extern char a[0xffffffff]; struct s { char a[1u << 31]; int b; };\n");
}

/// The builtins refused: a hint out of its range, the frame of a caller,
/// a return address RYVEX cannot give, a function of the library that is
/// not called.
#[test]
fn errors_of_builtins() {
    let in_function = |body: &str| format!("void *f(void *p, int n) {{ return {body}; }}\n");
    check(&in_function("(__builtin_prefetch(p, 2), p)"), 1, 57, "argument value 2 is outside the valid range [0, 1]");
    check(
        &in_function("(__builtin_prefetch(p, n), p)"),
        1,
        57,
        "argument to '__builtin_prefetch' must be a constant integer",
    );
    check(&in_function("__builtin_malloc"), 1, 34, "builtin functions must be directly called");
    check(&in_function("__builtin_assume_aligned(p, 3)"), 1, 62, "requested alignment is not a power of 2");
    check(
        &in_function("__builtin_choose_expr(n, p, p)"),
        1,
        56,
        "'__builtin_choose_expr' requires a constant expression",
    );
    let message = "the return address of a function with variable arguments";
    let arm = || Options::new(Arch::Aarch64, Level::O0);
    check_as(arm(), "void *f(int n, ...) { return __builtin_return_address(0); }\n", 1, 30, message);
    let sparc = || Options::new(Arch::Sparc64, Level::O0);
    let message = "the address of the frame or of the caller is not supported on this target";
    check_as(sparc(), &in_function("__builtin_frame_address(0)"), 1, 34, message);
    let riscv = || Options::new(Arch::Riscv64, Level::O0);
    let message = "the address of the frame or of the caller of a caller is not supported on this target";
    check_as(riscv(), &in_function("__builtin_frame_address(2)"), 1, 34, message);
}

/// `_BitInt` goes to 128 bits on the targets of 64 bits, to 64 on those of
/// 32, and has beyond 64 bits the limits of `__int128`; a structure of one
/// aligned to 16 bytes does not cross a call to another module on
/// LoongArch64.
#[test]
fn bitint_limits_are_refused() {
    check("_BitInt(129) x;\n", 1, 9, "a _BitInt of more than 128 bits is not supported");
    check("unsigned _BitInt(128) x = 0x1'00000000'00000000'00000000'00000000uwb;\n", 1, 27, "invalid integer constant");
    check(
        "_BitInt(128) x = 0x80000000000000000000000000000000wb;\n",
        1,
        18,
        "'0x80000000000000000000000000000000wb' needs a _BitInt of more than 128 bits, which is not supported",
    );
    check("struct s { _BitInt(100) b : 70; };\n", 1, 29, "a bit-field of type _BitInt(100) is not supported");
    check(
        "int f(_BitInt(90) v) { switch (v) { case (_BitInt(90))1 << 64: return 1; } return 0; }\n",
        1,
        37,
        "a case of a switch on _BitInt(90) beyond 64 bits is not supported",
    );
    check(
        "int f(_BitInt(90) a, _BitInt(90) *r) { return __builtin_add_overflow(a, a, r); }\n",
        1,
        47,
        "'__builtin_add_overflow' on _BitInt(90) is not supported",
    );
    for arch in [Arch::I686, Arch::Riscv32, Arch::Armv7] {
        let on = |src: &str, col, message: &str| check_as(Options::new(arch, Level::O0), src, 1, col, message);
        on("_BitInt(65) x;\n", 9, "a _BitInt of more than 64 bits is not supported on this target");
        on("int x = 0x10000000000000000wb;\n", 9, "'0x10000000000000000wb' needs a _BitInt of more than 64 bits");
    }
    let loongarch = Options::new(Arch::Loongarch64, Level::O0);
    let src = "struct s { _BitInt(100) v; };\nvoid g(struct s);\nvoid f(struct s x) { g(x); }\n";
    let message = "cannot call g of another module: a structure aligned to more than 8 bytes passed by value";
    check_as(loongarch, src, 3, 23, message);
}

/// `_Alignas` below the alignment of the type, as the name of the type
/// gives it, on a variable or a member, and where C does not have it; the
/// arrays of a type aligned above its size, whatever their declarator.
#[test]
fn alignments_are_refused() {
    let least =
        |n: u32, name: &str| format!("requested alignment is less than minimum alignment of {n} for type '{name}'");
    check("_Alignas(1) int a;\n", 1, 17, &least(4, "int"));
    check("_Alignas(2) int a[3];\n", 1, 17, &least(4, "int[3]"));
    check("void f(void) { _Alignas(char) double d; }\n", 1, 38, &least(8, "double"));
    check("void f(void) { static _Alignas(4) long d; }\n", 1, 40, &least(8, "long"));
    check("struct s { _Alignas(2) int m; };\n", 1, 28, &least(4, "int"));
    check("_Alignas(1) int a __attribute__((aligned(2)));\n", 1, 17, &least(4, "int"));
    let named = "typedef int T16 __attribute__((aligned(16)));\n";
    let array = "typedef int A16[4] __attribute__((aligned(16)));\n";
    check(&format!("{named}_Alignas(8) T16 a;\n"), 2, 17, &least(16, "int"));
    check(&format!("{array}_Alignas(8) A16 a;\n"), 2, 17, &least(16, "int[4]"));
    check("_Alignas(3) int a;\n", 1, 10, "requested alignment is not a power of 2");
    check("typedef _Alignas(16) int t;\n", 1, 26, "'_Alignas' only applies to variables and members");
    check("_Alignas(16) int f(void);\n", 1, 18, "'_Alignas' only applies to variables and members");
    check("struct s { _Alignas(8) int m : 3; };\n", 1, 28, "'_Alignas' cannot be applied to a bit-field");
    check("void f(_Alignas(16) int x);\n", 1, 8, "'_Alignas' cannot be applied to a parameter");
    let message = "alignment of array elements is greater than element size";
    check(&format!("{named}T16 a[2];\n"), 2, 5, message);
    check(&format!("{named}T16 (a)[2];\n"), 2, 8, message);
    check(&format!("{named}T16 (*a)[2];\n"), 2, 9, message);
    check(&format!("{named}struct s {{ T16 (m)[2]; }};\n"), 2, 19, message);
    check("typedef char C16[3] __attribute__((aligned(16)));\nC16 a[2];\n", 2, 5, message);
    // What is allowed: a type named with a lower alignment, the attribute
    // alone, no alignment at all, and what both ask together.
    let ok = "typedef int T1 __attribute__((aligned(1)));\n_Alignas(1) T1 a;\n_Alignas(0) int b;\n\
              __attribute__((aligned(1))) int c;\n_Alignas(1) int d __attribute__((aligned(8)));\n\
              _Alignas(1) _Alignas(8) int e;\ntypedef int A16[4] __attribute__((aligned(16)));\nA16 (f)[2];\n";
    ryvex_c::compile_str("t.c", ok, &Options::new(Arch::X86_64, Level::O0)).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn atomic_types_and_operations_are_refused() {
    check("_Atomic(int[3]) x;\n", 1, 1, "_Atomic cannot be applied to array type 'int[3]'");
    check("typedef int A[3];\n_Atomic A x;\n", 2, 1, "_Atomic cannot be applied to array type 'int[3]'");
    check("_Atomic(const int) x;\n", 1, 1, "_Atomic cannot be applied to a qualified type");
    check("_Atomic(_Atomic int) x;\n", 1, 1, "_Atomic cannot be applied to atomic type '_Atomic(int)'");
    check("_Atomic void *p;\n", 1, 1, "_Atomic cannot be applied to incomplete type 'void'");
    check("_Atomic(int (void)) f;\n", 1, 1, "_Atomic cannot be applied to function type");
    check(
        "struct s { int a; };\n_Atomic struct s x;\n",
        2,
        1,
        "an _Atomic structure, union or vector is not supported",
    );
    check("_Atomic long double x;\n", 1, 1, "an _Atomic object of 16 bytes is not supported ('long double')");
    check("_Atomic __int128 x;\n", 1, 1, "an _Atomic object of 16 bytes is not supported ('__int128')");
    check("_Atomic _BitInt(32) x;\n", 1, 1, "_Atomic cannot be applied to integer type '_BitInt(32)'");
    check("struct s { _Atomic int a : 3; };\n", 1, 28, "a bit-field must have an integer type");
    let complex = "_Atomic _Complex double z;\nvoid f(void) { __c11_atomic_fetch_add(&z, 1, 5); }\n";
    check(complex, 2, 16, "invalid atomic operation on '_Complex double'");
    let number = "the first argument of __atomic_load_n must be a pointer to an integer, a float or a pointer, not \
                  '_Complex float *'";
    check("_Complex float z;\nvoid f(void) { __atomic_load_n(&z, 5); }\n", 2, 32, number);
    // By value, GCC and clang do not agree.
    check(
        "struct s { _Atomic int a; };\nint f(struct s v) { return 1; }\n",
        2,
        5,
        "passing 'struct s', which has _Atomic members, by value is not supported",
    );
    check(
        "struct s { _Atomic int a; } x;\nvoid g();\nvoid f(void) { g(x); }\n",
        3,
        18,
        "passing 'struct s', which has _Atomic members, by value is not supported",
    );
    // An object that is not aligned to its size.
    check(
        "struct __attribute__((packed)) s { char c; _Atomic int a; };\nint f(struct s *p) { return p->a; }\n",
        2,
        32,
        "an atomic operation on 4 bytes at an address aligned to 1 is not supported",
    );
    check(
        "struct s { short a, b; } x, y;\nvoid f(void) { __atomic_load(&x, &y, 5); }\n",
        2,
        16,
        "an atomic operation on 4 bytes at an address aligned to 2 is not supported",
    );
    // The builtins.
    check(
        "int x;\nint f(void) { return __c11_atomic_load(&x, 5); }\n",
        2,
        40,
        "the first argument of __c11_atomic_load must be a pointer to an _Atomic type, not 'int *'",
    );
    check(
        "void f(void *p) { __atomic_store_n(p, 1, 5); }\n",
        1,
        36,
        "the first argument of __atomic_store_n must be a pointer to an integer, a float or a pointer, not 'void *'",
    );
    check(
        "__int128 x;\nvoid f(void) { __atomic_store_n(&x, 1, 5); }\n",
        2,
        33,
        "__atomic_store_n on an object of 16 bytes is not supported (1, 2, 4 or 8 are)",
    );
    check("int x;\nvoid f(void) { __atomic_store_n(&x, 1); }\n", 2, 16, "__atomic_store_n takes 3 arguments, given 2");
    check(
        "int x; long y;\nint f(void) { return __atomic_compare_exchange_n(&x, &y, 1, 0, 5, 5); }\n",
        2,
        54,
        "an argument of __atomic_compare_exchange_n must point to 'int', not 'long *'",
    );
    check("float x;\nvoid f(void) { __atomic_fetch_or(&x, 1, 5); }\n", 2, 16, "invalid atomic operation on 'float'");
    check(
        "int x;\nvoid f(void) { __sync_fetch_and_add_8(&x, 1); }\n",
        2,
        16,
        "__sync_fetch_and_add_8 on an object of 4 bytes",
    );
}

/// Where the target has no atomic operation of a size, an object may be
/// declared, and its first access is an error, a plain one never made.
#[test]
fn atomic_operations_a_target_lacks_are_refused() {
    let rv32 = || Options::new(Arch::Riscv32, Level::O0);
    let message = "atomic operations on 8 bytes are not supported on this target";
    check_as(rv32(), "_Atomic long long x;\nlong long f(void) { return x; }\n", 2, 28, message);
    check_as(rv32(), "_Atomic long long x;\nvoid f(void) { x++; }\n", 2, 17, message);
    check_as(rv32(), "_Atomic double x;\nvoid f(void) { x = 1; }\n", 2, 18, message);
    // The `_Complex` numbers have libatomic, but on Windows and macOS, where
    // one that is not aligned to its size is refused.
    let wide = "_Atomic _Complex double z;\nvoid f(void) { z += 1; }\n";
    let plain = "_Complex double z, v;\nvoid f(void) { __atomic_load(&z, &v, 5); }\n";
    let called = |source: &str, target: Target| {
        let m = ryvex_c::compile_str("t.c", source, &Options::for_target(target, Level::O0)).unwrap();
        let mut called = ryvex_c::external_symbols(&m);
        called.retain(|s| s.contains("atomic"));
        called
    };
    for arch in Arch::ALL.into_iter().filter(|&a| a != Arch::Wasm32) {
        let linux = Target::new(arch, Os::Linux);
        if arch == Arch::Aarch64 {
            assert_eq!(called(wide, linux), ["__ryvex_atomic_cas_16"]);
            // The backend has it: a program with it alone needs no library.
            let m = ryvex_c::compile_str("t.c", wide, &Options::for_target(linux, Level::O0)).unwrap();
            assert!(ryvex_c::is_freestanding(&m));
        } else {
            assert_eq!(called(wide, linux), ["__atomic_compare_exchange", "__atomic_load"], "{}", arch.name());
        }
        assert_eq!(called(plain, linux), ["__atomic_load"], "{}", arch.name());
    }
    let message = "an atomic operation on 16 bytes at an address aligned to 8 is not supported";
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for os in [Os::Windows, Os::Macos] {
            let target = Target::new(arch, os);
            assert_eq!(called(wide, target), ["__ryvex_atomic_cas_16"], "{}", target.name());
            check_as(Options::for_target(target, Level::O0), plain, 2, 16, message);
        }
    }
    // A constant that an instruction which writes reads is not in read-only
    // memory; the others are.
    let fixed = "const _Atomic _Complex double z = 1;\nconst struct { int a; _Atomic _Complex double z[2]; } s = {1};\n\
                 const _Atomic _Complex float f = 1;\nconst _Complex double plain = 1;\n";
    let written = |target| {
        let m = ryvex_c::compile_str("t.c", fixed, &Options::for_target(target, Level::O0)).unwrap();
        m.data.iter().filter(|d| d.writable).map(|d| d.name.clone()).collect::<Vec<_>>()
    };
    for (arch, os) in [(Arch::X86_64, Os::Windows), (Arch::X86_64, Os::Macos), (Arch::Aarch64, Os::Linux)] {
        assert_eq!(written(Target::new(arch, os)), ["z", "s"], "{} {os:?}", arch.name());
    }
    assert!(written(Target::new(Arch::X86_64, Os::Linux)).is_empty());
    let fine = "_Atomic long long unused;\n_Atomic int x;\nint f(void) { return x++; }\n";
    ryvex_c::compile_str("t.c", fine, &rv32()).unwrap();
    // The processors of ARM before ARMv7 have none, and say it.
    let old = ryvex_codegen::arm::Profile::parse_name("armv6kz").unwrap();
    ryvex_codegen::arm::with(old, || {
        let arm = || Options::new(Arch::Armv7, Level::O0);
        let message = "atomic operations on 1 bytes are not supported on this target";
        check_as(arm(), "_Atomic char x;\nvoid f(void) { x = 1; }\n", 2, 18, message);
        let message = "atomic operations are not supported on this target";
        check_as(arm(), "void f(void) { __sync_synchronize(); }\n", 1, 16, message);
        let source = "#include <stdatomic.h>\natomic_int x;\nint has = !__STDC_NO_ATOMICS__;\n";
        ryvex_c::compile_str("t.c", source, &arm()).unwrap();
    });
    for (arch, os) in [(Arch::X86_64, Os::Windows), (Arch::Aarch64, Os::Macos), (Arch::Riscv32, Os::Linux)] {
        let opts = Options::for_target(Target::new(arch, os), Level::O0);
        let source =
            "#ifdef __STDC_NO_ATOMICS__\n#error no atomics\n#endif\n_Atomic int x;\nint f(void) { return ++x; }\n";
        ryvex_c::compile_str("t.c", source, &opts).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
    }
}

/// A compound literal is an object, a cast to the type of an object not.
#[test]
fn an_increment_of_a_cast_is_refused() {
    for source in [
        "int f(int x) { return ++(int){3} + --(int){x}; }\n",
        "int f(int x) { return ++(_Atomic int){3} + --(_Atomic(int)){x}; }\n",
    ] {
        ryvex_c::compile_str("t.c", source, &Options::new(Arch::X86_64, Level::O0)).unwrap();
    }
    let message = "the operand of '++' is not a modifiable lvalue";
    check("int f(int x) { return ++(int)x; }\n", 1, 25, message);
    check("int f(int x) { return --(int)x; }\n", 1, 25, "the operand of '--' is not a modifiable lvalue");
}

#[test]
fn a_misplaced_pragma_of_the_environment_of_floats() {
    let message = "'#pragma STDC FENV_ACCESS' can only appear at file scope or at the start of a compound statement";
    check("void f(void) {\n  int a;\n#pragma STDC FENV_ACCESS ON\n  a = 1;\n}\nint b;\n", 3, 2, message);
}

/// Without a narrow type for the values, a packed enumeration is refused
/// where the Microsoft compiler sets the layout; a `#pragma pack` among the
/// arguments of a macro has no place of its own in what the macro gives.
#[test]
fn packings_with_no_place_are_refused() {
    let windows = Options::for_target(Target::new(Arch::X86_64, Os::Windows), Level::O0);
    let message = "the attribute 'packed' of an enumeration is not supported on this target";
    check_as(windows, "enum e { A } __attribute__((packed));\n", 1, 8, message);
    let macro_call = "#define ID(x) x\nID(\n#pragma pack(1)\nstruct s { char c; int i; };\n)\n";
    check(macro_call, 3, 1, "#pragma pack among the arguments of a macro (_Pragma can be there)");
    let ignored = "#define ID(x) x\nID(\n#pragma GCC poison_nothing\nint i;\n)\n";
    ryvex_c::compile_str("t.c", ignored, &Options::new(Arch::X86_64, Level::O0)).unwrap();
}

/// Local variables that no frame holds: larger than 4 GiB, whose size would
/// wrap, or aligned to more than what the backends round to.
#[test]
fn local_variables_no_frame_holds_are_refused() {
    let use_it = "void use(void *);\n";
    check(
        &format!("{use_it}void f(void) {{ char a[4294967296]; use(a); }}\n"),
        2,
        21,
        "a local variable of 4 GiB or more",
    );
    check(
        &format!("{use_it}void f(void) {{ char a[1L << 40]; use(a); }}\n"),
        2,
        21,
        "a local variable of 4 GiB or more",
    );
    let aligned = |n: u32| format!("a local variable aligned to {n} bytes is not supported: at most 4096");
    check(&format!("{use_it}void f(void) {{ _Alignas(8192) char a; use(&a); }}\n"), 2, 36, &aligned(8192));
    let attribute = format!("{use_it}void f(void) {{ char a[7] __attribute__((aligned(65536))); use(a); }}\n");
    check(&attribute, 2, 21, &aligned(65536));
    let variable = format!("{use_it}void f(int n) {{ char a[n] __attribute__((aligned(8192))); use(a); }}\n");
    check(&variable, 2, 22, &aligned(8192));
    // Those of the frame's page, and any alignment out of a frame.
    let fine = format!(
        "{use_it}_Alignas(65536) char g;\nvoid f(void) {{ _Alignas(4096) char a; static _Alignas(65536) char s; \
         use(&a); use(&s); use(&g); }}\n"
    );
    ryvex_c::compile_str("t.c", &fine, &Options::new(Arch::X86_64, Level::O0)).unwrap();
}

/// Chains that are long and flat, from the parser to the object, in a thread
/// of a small stack as that of a test: they need no more of it than one
/// link.
#[test]
fn long_chains_compile() {
    const N: usize = 3000;
    let each = |f: &dyn Fn(usize) -> String| (0..N).map(f).collect::<String>();
    let body = |b: String| format!("int f(int x, int y) {{ int r = 0; {b} return r; }}\n");
    let programs = [
        ("labels of cases", body(format!("switch (x) {{ {} r = 1; }}", each(&|i| format!("case {i}: "))))),
        ("else if", body(format!("if (x < 0) r = 1; {}", each(&|i| format!("else if (x == {i}) r = {i} ^ y; "))))),
        ("+", body(format!("r = x{};", each(&|i| format!(" + (y ^ {i})"))))),
        ("&&", body(format!("r = x{};", each(&|i| format!(" && y != {i}"))))),
        ("||", body(format!("r = x{};", each(&|i| format!(" || y == {i}"))))),
        (",", body(format!("r = 1{};", each(&|i| format!(", x ^= {i}"))))),
        ("?:", body(format!("r = {} 7;", each(&|i| format!("x == {i} ? y + {i} : "))))),
        ("labels", body(format!("{} r = 1;", each(&|i| format!("l{i}: "))))),
        ("statements", body(each(&|i| format!("r += x ^ {i}; ")))),
        ("initializers", format!("int a[] = {{ {} }};\n", each(&|i| format!("{i} + 1, ")))),
        ("declarators", format!("int a0{};\n", each(&|i| format!(", *b{i}, c{i}(int)")))),
        ("strings", format!("const char *s = {};\n", each(&|i| format!("\"{i}\" ")))),
        ("the + of a constant", format!("int a = 0{};\n", each(&|i| format!(" + {i}")))),
        ("the + of #if", format!("#if 0{}\nint a;\n#endif\n", " + 1".repeat(N))),
        // What reads the member of a structure an element is in goes through
        // each dimension once.
        ("dimensions", format!("int a{}; int f(void) {{ return a{}; }}\n", "[1]".repeat(60), "[0]".repeat(60))),
    ];
    for (what, src) in &programs {
        for level in [Level::O0, Level::O2] {
            if let Err(e) = ryvex_c::compile_str("t.c", src, &Options::new(Arch::X86_64, level)) {
                panic!("{what} at {level:?}: {}", e.to_string().chars().take(300).collect::<String>());
            }
        }
    }
}

/// What is one in the other more times than the stack could hold is refused,
/// with the place; what a program may well have is not.
#[test]
fn a_nesting_too_deep_is_refused() {
    // What comes before, what opens, what is within, what closes, what comes
    // after.
    let shapes = [
        ("int f(int x) { return ", "(", "x", ")", "; }"),
        ("int f(int x) { return ", "-(", "x", ")", "; }"),
        ("int f(int x) { return ", "!", "x", "", "; }"),
        ("int f(int x) { return ", "(char)", "x", "", "; }"),
        ("int f(int x) { return ", "f(", "x", ")", "; }"),
        ("int f(int x) { return ", "x ? ", "x", " : 1", "; }"),
        ("int f(int x) { return ", "sizeof(char[", "4", "])", "; }"),
        ("int a[9]; int f(int x) { return ", "a[", "x", "]", "; }"),
        ("int f(int x) { return ", "({ ", "x;", " });", " 1; }"),
        ("int f(int x) { ", "{ ", "x = 1;", " }", " return x; }"),
        ("int f(int x) { ", "if (x) ", "x = 1;", "", " return x; }"),
        ("int f(int x) { ", "while (x) ", "x = 1;", "", " return x; }"),
        ("int f(int x) { ", "x = ", "1", "", "; return x; }"),
        ("int ", "(", "a", ")", ";"),
        ("int *", "*", "a", "", ";"),
        ("int a = ", "{ ", "1", " }", ";"),
        ("", "struct { ", "int a;", " } b;", " int c;"),
        ("#if ", "(", "1", ")", "\nint a;\n#endif"),
        ("#define A(x) x\nint a = ", "A(", "1", ")", ";"),
    ];
    let compiled = |src: &str, level| ryvex_c::compile_str("t.c", src, &Options::new(Arch::X86_64, level));
    for (before, open, inner, close, after) in shapes {
        let nested = |n: usize| format!("{before}{}{inner}{}{after}\n", open.repeat(n), close.repeat(n));
        let refused = |n: usize| {
            let e = match compiled(&nested(n), Level::O0) {
                Ok(_) => return None,
                Err(e) => e.to_string(),
            };
            Some(e.lines().next().unwrap_or_default().chars().take(200).collect::<String>())
        };
        // One pointer to another takes nothing of the stack.
        let flat = open == "*";
        assert_eq!(refused(200), None, "{open} 200 times");
        let e = refused(6000);
        assert!(flat || e.as_ref().is_some_and(|e| e.contains("nested too deeply here")), "{open} 6000 times: {e:?}");
    }
    let long = format!("int f(int x) {{ return x{}; }}\n", " + x".repeat(60_000));
    let e = compiled(&long, Level::O0).expect_err("refused").to_string();
    assert!(e.contains("operators in a row"), "{}", &e[..200.min(e.len())]);
}

/// The values of the cases of a switch are apart, ranges and signs included.
#[test]
fn cases_twice() {
    let f = |ty: &str, cases: &str| format!("int f({ty} x) {{ switch (x) {{ {cases} }} return 0; }}\n");
    let refused = |ty: &str, cases: &str| {
        let e = ryvex_c::compile_str("t.c", &f(ty, cases), &Options::new(Arch::X86_64, Level::O0)).err();
        e.is_some_and(|e| e.to_string().contains("duplicate case value"))
    };
    for cases in [
        "case 1: case 2: case 1:;",
        "case 1 ... 5: case 5:;",
        "case 1 ... 5: case 1:;",
        "case 1 ... 5: case 3:;",
        "case 3: case 1 ... 5:;",
        "case 7: case 3: case 1 ... 5:;",
        "case -1: case 0: case -3 ... -1:;",
        "case 1 ... 5: case 8: case 4 ... 6:;",
    ] {
        assert!(refused("int", cases), "{cases}");
    }
    assert!(refused("unsigned long", "case 1 ... 0xfffffffffffffff0: case 0x8000000000000000:;"));
    for cases in
        ["case 1 ... 5: case 6: case 0:;", "case -5 ... -1: case 0 ... 9: case 10:;", "case 3: case 5: case 4:;"]
    {
        assert!(!refused("int", cases), "{cases}");
    }
    assert!(!refused("unsigned long", "case 0x8000000000000000: case 0x7fffffffffffffff: case 0:;"));
}

/// What is said of the conversions of pointers without a cast: errors
/// where GCC 14 and clang 21 both refuse, warnings where one of them warns.
#[test]
fn conversions_of_pointers() {
    let x64 = || Options::new(Arch::X86_64, Level::O0);
    let said = |opts: &Options, src: &str| -> Vec<String> {
        let unit = ryvex_c::compile_str_unit("t.c", src, opts).unwrap_or_else(|e| panic!("{src}: {e}"));
        unit.warnings.iter().map(|w| format!("{}:{}: {}", w.line, w.col, w.message)).collect()
    };
    let asked = |flags: &[&str]| {
        let mut opts = x64();
        flags.iter().for_each(|f| opts.conversions.flag(f));
        opts
    };
    // Errors.
    check(
        "int *f(long x) { return x; }\n",
        1,
        25,
        "integer to pointer without a cast in return: 'long' to 'int *' [-Wint-conversion]",
    );
    check(
        "void g(int);\nvoid f(char *p) { g(p); }\n",
        2,
        21,
        "pointer to integer without a cast in argument passing: 'char *' to 'int' [-Wint-conversion]",
    );
    check(
        "int f(long);\nint (*p)(int) = f;\n",
        2,
        17,
        "incompatible pointer types in initialization: 'int (*)(long)' to 'int (*)(int)' [-Wincompatible-pointer-types]",
    );
    // A function that takes a `char` is not called without its prototype.
    check(
        "int f(char);\nint (*p)() = f;\n",
        2,
        14,
        "incompatible pointer types in initialization: 'int (*)(char)' to 'int (*)()' [-Wincompatible-pointer-types]",
    );
    // Warnings.
    let pointers = "void f(char *q) {\n  int *p = q;\n  p = q;\n}\n";
    let text = |place: &str, what: &str| {
        format!("{place}: incompatible pointer types in {what}: 'char *' to 'int *' [-Wincompatible-pointer-types]")
    };
    let both = vec![text("2:12", "initialization"), text("3:7", "assignment")];
    assert_eq!(said(&x64(), pointers), both);
    let qualifiers = "char *f(const char *s) { return s; }\n";
    let discarded = "1:33: qualifiers discarded in return: 'const char *' to 'char *' [-Wdiscarded-qualifiers]";
    assert_eq!(said(&x64(), qualifiers), [discarded]);
    // Said once where an initializer is read twice.
    let twice =
        "struct s { struct { int *p; } in; }; char c;\nvoid f(void) { struct s x = { (&c, (struct s){ &c }.in) }; }\n";
    assert_eq!(said(&x64(), twice).len(), 1);
    // Nothing: what every program does.
    for valid in [
        "void *a(int *p) { return p; } int *b(void *p) { return p; } const int *c(int *p) { return p; }",
        "int *a = 0; int *b = (void *)0; int *c = 1 - 1; enum { Z }; int *d = Z; int *e = '\\0';",
        "unsigned char *a(char *p) { return p; } int *b(unsigned *p) { return p; } char *c = \"text\";",
        "enum e { A } *a(unsigned *p) { return p; } unsigned *b(enum e *p) { return p; }",
        "int f(int, char *); int (*a)() = f; int (*b)(int, char *) = f; int g(); int (*c)(char *) = g;",
        "void *a(void (*p)(void)) { return p; } void (*b(void *p))(void) { return p; }",
        "int x[]; int (*a)[3] = &x; int (*b)[] = &x; void f(int n, int p[n][n]) { int (*q)[3] = p; (void)q; }",
        "_Bool f(int *p) { return p; }",
        "typedef int near __attribute__((aligned(1))); near *f(int *p) { return p; }",
        "typedef int v __attribute__((vector_size(16))), u __attribute__((vector_size(16), aligned(1)));\n\
         u *f(v *p) { return p; }",
        "typedef union { int *i; char *c; } u __attribute__((transparent_union)); void f(u);\n\
         void g(int *i, char *c, void *v) { f(i); f(c); f(v); f(0); }",
        "void f(int *p, long *q) { __atomic_exchange_n(&q, p, 0); __sync_lock_test_and_set(&p, q); }",
    ] {
        assert_eq!(said(&x64(), valid), [""; 0], "{valid}");
    }
    // The options, in their order.
    let integers = "int *f(long x) { return x; }\n";
    let functions = "int f(long);\nint (*p)(int) = f;\n";
    let refused = |flags: &[&str], src: &str| ryvex_c::compile_str_unit("t.c", src, &asked(flags)).is_err();
    for (flags, src, warnings) in [
        (&["-Wno-incompatible-pointer-types"][..], pointers, Some(0)),
        (&["-Wno-incompatible-pointer-types"], functions, Some(0)),
        (&["-Wno-incompatible-pointer-types"], qualifiers, Some(0)),
        (&["-Wno-incompatible-pointer-types"], integers, None),
        (&["-Wno-incompatible-function-pointer-types"], functions, Some(0)),
        (&["-Wno-error=incompatible-pointer-types"], functions, Some(1)),
        (&["-Wno-error=incompatible-pointer-types", "-Werror"], functions, Some(1)),
        (&["-Wno-int-conversion"], integers, Some(0)),
        (&["-Wno-error=int-conversion"], integers, Some(1)),
        (&["-Wno-int-conversion", "-Werror=int-conversion"], integers, None),
        (&["-Wno-discarded-qualifiers"], qualifiers, Some(0)),
        (&["-Werror"], qualifiers, None),
        (&["-Werror", "-Wno-error"], qualifiers, Some(1)),
        (&["-Werror=incompatible-pointer-types"], pointers, None),
        (&["-Werror=incompatible-pointer-types"], qualifiers, Some(1)),
        (&["-w"], pointers, Some(0)),
        (&["-w", "-Werror"], pointers, Some(0)),
        (&["-w"], integers, None),
        (&["-Wno-error"], integers, None),
        (&["-fpermissive"], integers, Some(1)),
        (&["-fpermissive", "-w"], integers, Some(0)),
        (&["-fpermissive", "-pedantic-errors"], integers, None),
    ] {
        match warnings {
            Some(n) => assert_eq!(said(&asked(flags), src).len(), n, "{flags:?} {src}"),
            None => assert!(refused(flags, src), "{flags:?} {src}"),
        }
    }
    // The editions before C99.
    let c89 = Options { standard: ryvex_c::Standard::C89, ..x64() };
    assert_eq!((said(&c89, integers).len(), said(&c89, functions).len()), (1, 1));
    // The pragmas.
    let pragmas = "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wint-conversion\"\n\
                   int *f(long x) { return x; }\n#pragma GCC diagnostic warning \"-Wint-conversion\"\n\
                   int *g(long x) { return x; }\n#pragma GCC diagnostic pop\n";
    assert_eq!(said(&x64(), pragmas).len(), 1);
    assert!(refused(&[], &format!("{pragmas}int *h(long x) {{ return x; }}\n")));
    let error = "#pragma clang diagnostic error \"-Wincompatible-pointer-types\"\n";
    assert!(refused(&[], &format!("{error}{pointers}")));
}
