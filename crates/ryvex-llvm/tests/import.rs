//! Hand-written LLVM IR, imported and run by the interpreter. These tests need
//! no external compiler.

use ryvex_ir::{interp, verify};
use ryvex_llvm::Arch;

/// Imports `text` for x86-64, checks it before and after the optimizer, and
/// runs `main` in the interpreter on both. Returns the output and the exit code.
fn run(text: &str) -> (String, i64) {
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap_or_else(|e| panic!("import: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("verify: {e}"));
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    verify::module(&opt).unwrap_or_else(|e| panic!("verify after the optimizer: {e}"));
    let a = interp::run(&m, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("interpreter: {e}"));
    let b = interp::run(&opt, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("interpreter: {e}"));
    assert_eq!((&a.stdout, a.code), (&b.stdout, b.code), "the optimizer changed the result");
    (String::from_utf8_lossy(&a.stdout).into_owned(), a.code)
}

fn error(text: &str) -> ryvex_llvm::Error {
    match ryvex_llvm::import(text, Arch::X86_64) {
        Ok(_) => panic!("imported without an error"),
        Err(e) => e,
    }
}

#[test]
fn parses_a_module() {
    let m = ryvex_llvm::parse(
        r#"
source_filename = "x.c"
target datalayout = "e-m:e-i64:64-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.P = type { i32, double }
@g = global i32 7, align 4
@s = private unnamed_addr constant [3 x i8] c"hi\00", align 1

declare i32 @puts(ptr noundef)

define dso_local i32 @f(i32 noundef %x) #0 {
entry:
  %y = add nsw i32 %x, 1
  ret i32 %y
}

attributes #0 = { noinline nounwind }
!llvm.module.flags = !{!0}
!0 = !{i32 1, !"wchar_size", i32 4}
"#,
    )
    .unwrap();
    assert_eq!(m.triple.as_deref(), Some("x86_64-unknown-linux-gnu"));
    assert!(m.types.contains_key("struct.P"));
    assert_eq!(m.globals.len(), 2);
    let names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["puts", "f"]);
    assert!(m.functions[0].is_declaration());
    assert_eq!(m.functions[1].blocks.len(), 1);
}

#[test]
fn loops_phis_and_switch() {
    let (out, code) = run(r#"
declare i32 @putchar(i32)

define i32 @main() {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next, %latch ]
  %sum = phi i32 [ 0, %entry ], [ %sum2, %latch ]
  switch i32 %i, label %other [
    i32 0, label %zero
    i32 3, label %three
  ]

zero:
  br label %latch

three:
  %t = mul i32 %i, 10
  br label %latch

other:
  br label %latch

latch:
  %add = phi i32 [ 1, %zero ], [ %t, %three ], [ %i, %other ]
  %sum2 = add i32 %sum, %add
  %c = add i32 %i, 48
  call i32 @putchar(i32 %c)
  %next = add nuw nsw i32 %i, 1
  %done = icmp eq i32 %next, 6
  br i1 %done, label %exit, label %loop

exit:
  ret i32 %sum2
}
"#);
    assert_eq!(out, "012345");
    // 1 + 1 + 2 + 30 + 4 + 5
    assert_eq!(code, 43);
}

#[test]
fn structs_globals_and_arithmetic() {
    let (out, code) = run(r#"
%struct.P = type { i8, i64, [2 x i16] }

@msg = private unnamed_addr constant [4 x i8] c"ok\0A\00", align 1
@table = internal global [3 x ptr] [ptr @msg, ptr getelementptr (i8, ptr @msg, i64 1), ptr null], align 8
@p = global %struct.P { i8 -1, i64 1000000000000, [2 x i16] [i16 -2, i16 300] }, align 8

declare i64 @write(i32, ptr, i64)

define i32 @main() {
  %a = load ptr, ptr @table, align 8
  call i64 @write(i32 1, ptr %a, i64 3)
  %f = getelementptr inbounds %struct.P, ptr @p, i32 0, i32 2, i64 1
  %v = load i16, ptr %f, align 2
  %b = getelementptr inbounds %struct.P, ptr @p, i32 0, i32 0
  %c = load i8, ptr %b, align 1
  %cs = sext i8 %c to i32
  %vs = zext i16 %v to i32
  %r = add i32 %cs, %vs
  %big = load i64, ptr getelementptr inbounds (%struct.P, ptr @p, i32 0, i32 1), align 8
  %q = udiv i64 %big, 1000000000
  %q32 = trunc i64 %q to i32
  %s = sub i32 %q32, %r
  %w = trunc i32 %s to i7
  %we = zext i7 %w to i32
  %agg = insertvalue { i32, i32 } undef, i32 %we, 1
  %x = extractvalue { i32, i32 } %agg, 1
  ret i32 %x
}
"#);
    assert_eq!(out, "ok\n");
    // 1000 - (-1 + 300) = 701, truncated to 7 bits: 701 & 127 = 61.
    assert_eq!(code, 61);
}

#[test]
fn intrinsics_and_overflow() {
    let (_, code) = run(r#"
declare i32 @llvm.ctpop.i32(i32)
declare i32 @llvm.ctlz.i32(i32, i1)
declare i32 @llvm.smax.i32(i32, i32)
declare { i32, i1 } @llvm.sadd.with.overflow.i32(i32, i32)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
declare void @llvm.lifetime.start.p0(i64, ptr)

define i32 @main() {
  %buf = alloca [16 x i8], align 16
  call void @llvm.lifetime.start.p0(i64 16, ptr %buf)
  call void @llvm.memset.p0.i64(ptr %buf, i8 3, i64 16, i1 false)
  %p = getelementptr i8, ptr %buf, i64 9
  %b = load i8, ptr %p, align 1
  %bz = zext i8 %b to i32
  %pc = call i32 @llvm.ctpop.i32(i32 255)
  %lz = call i32 @llvm.ctlz.i32(i32 1, i1 false)
  %m = call i32 @llvm.smax.i32(i32 -5, i32 %bz)
  %o = call { i32, i1 } @llvm.sadd.with.overflow.i32(i32 2147483647, i32 1)
  %of = extractvalue { i32, i1 } %o, 1
  %ofz = zext i1 %of to i32
  %s1 = add i32 %pc, %lz
  %s2 = add i32 %s1, %m
  %s3 = add i32 %s2, %ofz
  ret i32 %s3
}
"#);
    // 8 + 31 + 3 + 1
    assert_eq!(code, 43);
}

#[test]
fn skips_debug_information() {
    let (_, code) = run(r#"
define dso_local i32 @main() #0 !dbg !10 {
  %x = alloca i32, align 4
    #dbg_declare(ptr %x, !14, !DIExpression(), !15)
  store i32 5, ptr %x, align 4, !dbg !15, !tbaa !16
  %v = load i32, ptr %x, align 4, !dbg !15
  switch i32 %v, label %a [
    i32 5, label %b
  ], !dbg !15

a:
  ret i32 1, !dbg !15

b:
  ret i32 9, !dbg !15
}

declare !dbg !20 i32 @unused(i32) #0

attributes #0 = { nounwind }
!10 = distinct !DISubprogram(name: "main", scope: !1, file: !1, line: 1, type: !11, unit: !0)
!15 = !DILocation(line: 2, column: 3, scope: !10)
"#);
    assert_eq!(code, 9);
}

#[test]
fn errors_carry_line_numbers() {
    let e = error("define i32 @main() {\n  %x = add i32 1, 2\n  %y = frobnicate i32 %x\n  ret i32 %y\n}\n");
    assert_eq!(e.line, 3, "{e}");
    let e = error("define i32 @main() {\n  ret i32 %missing\n}\n");
    assert_eq!(e.line, 2, "{e}");
}

#[test]
fn reports_unsupported_constructs() {
    let e = error(
        "declare void @f()\ndeclare i32 @__gxx_personality_v0(...)\n\
         define void @g() personality ptr @__gxx_personality_v0 {\n  invoke void @f() to label %a unwind label %b\n\
         a:\n  ret void\nb:\n  %l = landingpad { ptr, i32 } cleanup\n  resume { ptr, i32 } %l\n}\n",
    );
    assert!(e.message.contains("exceptions"), "{e}");
    let e = error("define void @g() {\n  call void asm sideeffect \"nop\", \"\"()\n  ret void\n}\n");
    assert_eq!(e.line, 2, "{e}");
    let e = error("target triple = \"aarch64-unknown-linux-gnu\"\ndefine void @g() {\n  ret void\n}\n");
    assert!(e.message.contains("aarch64"), "{e}");
}

#[test]
fn imports_for_every_native_target() {
    let text = r#"
%struct.S = type { i64, double }

define void @fill(ptr noalias sret(%struct.S) align 8 %out, i64 %a, double %b) {
  store i64 %a, ptr %out, align 8
  %f = getelementptr inbounds %struct.S, ptr %out, i32 0, i32 1
  store double %b, ptr %f, align 8
  ret void
}

define i64 @main() {
  %s = alloca %struct.S, align 8
  call void @fill(ptr sret(%struct.S) align 8 %s, i64 40, double 2.5)
  %v = load i64, ptr %s, align 8
  %f = getelementptr inbounds %struct.S, ptr %s, i32 0, i32 1
  %d = load double, ptr %f, align 8
  %i = fptosi double %d to i64
  %r = add i64 %v, %i
  ret i64 %r
}
"#;
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        let m = ryvex_llvm::import(text, arch).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
        verify::module(&m).unwrap();
        let out = interp::run(&m, "main", &[], 1_000_000).unwrap();
        assert_eq!(out.code, 42, "{}", arch.name());
    }
}
