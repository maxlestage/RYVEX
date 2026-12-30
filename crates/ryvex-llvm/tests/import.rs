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

/// The address of a vtable as clang++ writes it: `inrange` with its range
/// before the indices (LLVM 19 and after), or on an index (LLVM 18 and
/// before, the clang++ of some cross targets).
#[test]
fn vtable_addresses_of_both_forms() {
    let (out, code) = run(r#"
@vt = internal constant { [4 x i64] } { [4 x i64] [i64 1, i64 2, i64 30, i64 400] }, align 8

define i32 @main() {
  %a = load i64, ptr getelementptr inbounds inrange(-16, 16) ({ [4 x i64] }, ptr @vt, i32 0, i32 0, i32 2), align 8
  %b = load i64, ptr getelementptr inbounds ({ [4 x i64] }, ptr @vt, i64 0, inrange i32 0, i64 3), align 8
  %p = getelementptr inbounds { [4 x i64] }, ptr @vt, i32 0, inrange i32 0, i32 1
  %c = load i64, ptr %p, align 8
  %s = add i64 %a, %b
  %t = add i64 %s, %c
  %r = trunc i64 %t to i32
  ret i32 %r
}
"#);
    assert_eq!((out.as_str(), code), ("", 432));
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

/// An `alloca` of a block that runs again is another object at each turn,
/// as those of the turns before are still there.
#[test]
fn an_alloca_in_a_loop_is_new_at_each_turn() {
    let (_, code) = run(r#"
define i32 @main() {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next, %loop ]
  %list = phi ptr [ null, %entry ], [ %cell, %loop ]
  %cell = alloca { ptr, i32 }, align 8
  store ptr %list, ptr %cell, align 8
  %at = getelementptr inbounds { ptr, i32 }, ptr %cell, i64 0, i32 1
  store i32 %i, ptr %at, align 8
  %next = add nsw i32 %i, 1
  %more = icmp slt i32 %next, 8
  br i1 %more, label %loop, label %sum

sum:
  %p = phi ptr [ %cell, %loop ], [ %before, %sum ]
  %s = phi i32 [ 0, %loop ], [ %s2, %sum ]
  %from = getelementptr inbounds { ptr, i32 }, ptr %p, i64 0, i32 1
  %v = load i32, ptr %from, align 8
  %s2 = add nsw i32 %s, %v
  %before = load ptr, ptr %p, align 8
  %end = icmp eq ptr %before, null
  br i1 %end, label %done, label %sum

done:
  ret i32 %s2
}
"#);
    assert_eq!(code, 28);
}

/// `llvm.lifetime` says when the variables are in use: those of blocks that
/// do not meet get one place in the frame, whatever keeps their address.
#[test]
fn variables_of_blocks_that_end_share_the_frame() {
    let text = |end: &str| {
        format!(
            r#"
declare void @llvm.lifetime.start.p0(i64, ptr)
declare void @llvm.lifetime.end.p0(ptr)
define i32 @fill(ptr %p, i32 %n) noinline {{
  %q = getelementptr i32, ptr %p, i32 7
  store i32 %n, ptr %q
  %r = add i32 %n, 1
  ret i32 %r
}}
define i32 @main() {{
  %a = alloca [16 x i32], align 16
  %b = alloca [12 x i32], align 4
  call void @llvm.lifetime.start.p0(i64 64, ptr %a)
  %x = call i32 @fill(ptr %a, i32 30)
  %q = getelementptr i32, ptr %a, i32 7
  %y = load i32, ptr %q
  {end}
  call void @llvm.lifetime.start.p0(i64 48, ptr %b)
  %z = call i32 @fill(ptr %b, i32 %y)
  call void @llvm.lifetime.end.p0(ptr %b)
  %s = add i32 %x, %z
  ret i32 %s
}}
"#
        )
    };
    let slots = |end: &str| {
        let text = text(end);
        assert_eq!(run(&text).1, 62);
        let mut m = ryvex_llvm::import(&text, Arch::X86_64).unwrap();
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O1);
        let f = m.function("main").unwrap();
        let of = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match *f.inst(v) {
            ryvex_ir::Inst::Slot { size, align } => Some((size, align)),
            _ => None,
        });
        of.collect::<Vec<_>>()
    };
    assert_eq!(slots("call void @llvm.lifetime.end.p0(ptr %a)"), [(64, 16)]);
    assert_eq!(slots("").len(), 2);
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

/// Relative pointers in data (the distance from a field of the object to a
/// symbol, in 32 bits), pointers written as integers, integers wider than
/// 128 bits read and written, and `alloca`s of a size known only when the
/// program runs, freed by `llvm.stackrestore` and at the return.
#[test]
fn relative_pointers_wide_integers_and_dynamic_allocas() {
    let text = r#"
target triple = "x86_64-unknown-linux-gnu"

@target = constant [4 x i8] c"\01\02\03\04"
@table = constant { i32, i32, i8 } {
  i32 trunc (i64 sub (i64 ptrtoint (ptr @target to i64), i64 ptrtoint (ptr @table to i64)) to i32),
  i32 add (i32 trunc (i64 sub (i64 ptrtoint (ptr getelementptr inbounds ([4 x i8], ptr @target, i64 0, i64 3) to i64), i64 ptrtoint (ptr getelementptr inbounds ({ i32, i32, i8 }, ptr @table, i32 0, i32 1) to i64)) to i32), i32 1),
  i8 7 }

declare ptr @llvm.stacksave.p0()
declare void @llvm.stackrestore.p0(ptr)

define i64 @follow(ptr %field) noinline {
  %d = load i32, ptr %field
  %wide = sext i32 %d to i64
  %at = ptrtoint ptr %field to i64
  %sum = add i64 %at, %wide
  ret i64 %sum
}

define i64 @sum_to(i64 %n) noinline {
entry:
  %cells = alloca i64, i64 %n, align 16
  br label %fill
fill:
  %i = phi i64 [ 0, %entry ], [ %next, %fill ]
  %cell = getelementptr i64, ptr %cells, i64 %i
  store i64 %i, ptr %cell
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, %n
  br i1 %more, label %fill, label %add
add:
  %j = phi i64 [ 0, %fill ], [ %nextj, %add ]
  %acc = phi i64 [ 0, %fill ], [ %total, %add ]
  %cellj = getelementptr i64, ptr %cells, i64 %j
  %x = load i64, ptr %cellj
  %total = add i64 %acc, %x
  %nextj = add i64 %j, 1
  %morej = icmp ult i64 %nextj, %n
  br i1 %morej, label %add, label %done
done:
  %aligned = ptrtoint ptr %cells to i64
  %low = and i64 %aligned, 15
  %result = add i64 %total, %low
  ret i64 %result
}

define i32 @main() {
entry:
  %a = call i64 @follow(ptr @table)
  %pa = inttoptr i64 %a to ptr
  %first = load i8, ptr %pa
  %b = call i64 @follow(ptr getelementptr inbounds ({ i32, i32, i8 }, ptr @table, i32 0, i32 1))
  %b1 = sub i64 %b, 1
  %pb = inttoptr i64 %b1 to ptr
  %last = load i8, ptr %pb
  %f = zext i8 %first to i64
  %l = zext i8 %last to i64
  ; 1 + 4 * 10
  %l10 = mul i64 %l, 10
  %rel = add i64 %f, %l10
  br label %loop
loop:
  %n = phi i64 [ 1, %entry ], [ %n1, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %acc1, %loop ]
  %saved = call ptr @llvm.stacksave.p0()
  %scratch = alloca i8, i64 %n, align 1
  store i8 3, ptr %scratch
  %three = load i8, ptr %scratch
  %t = zext i8 %three to i64
  %s = call i64 @sum_to(i64 %n)
  %acc0 = add i64 %acc, %s
  %acc1 = add i64 %acc0, %t
  call void @llvm.stackrestore.p0(ptr %saved)
  %n1 = add i64 %n, 1
  %again = icmp ule i64 %n1, 10
  br i1 %again, label %loop, label %out
out:
  ; the sums of 0..n-1 for n = 1..10 are 165, plus 30
  %wide = alloca i136, align 8
  %w = zext i64 %acc1 to i136
  store i136 %w, ptr %wide, align 8
  %top = getelementptr i8, ptr %wide, i64 16
  %zero = load i8, ptr %top
  %back = load i136, ptr %wide, align 8
  %narrow = trunc i136 %back to i32
  %z = zext i8 %zero to i32
  %tagged = ptrtoint ptr inttoptr (i64 -1369094143301881233 to ptr) to i64
  %high = lshr i64 %tagged, 56
  %h = trunc i64 %high to i32
  %r = trunc i64 %rel to i32
  %x1 = add i32 %narrow, %z
  %x2 = add i32 %x1, %r
  %x3 = sub i32 %x2, %h
  ret i32 %x3
}
"#;
    // 195 + 41 - 0xed
    assert_eq!(run(text).1, 195 + 41 - 0xed);
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let table = m.data_object("table").unwrap();
    let relocs: Vec<(u32, &str, i64, ryvex_ir::RelocForm)> =
        table.relocs.iter().map(|r| (r.offset, r.symbol.as_str(), r.addend, r.form)).collect();
    use ryvex_ir::RelocForm::Rel32;
    assert_eq!(relocs, [(0, "target", 0, Rel32), (4, "target", 4, Rel32)]);
    assert_eq!(table.bytes.len(), 12);
    // A distance that is not counted from the object itself has no relocation.
    let e = error(
        "@a = constant i8 1\n@b = constant i8 2\n\
         @c = constant i32 trunc (i64 sub (i64 ptrtoint (ptr @a to i64), i64 ptrtoint (ptr @b to i64)) to i32)\n",
    );
    assert!(e.message.contains("only 4-byte distances from the object itself"), "{e}");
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
    // The exceptions of Windows, elsewhere: funclets.
    let e = error(
        "declare void @f()\ndeclare i32 @__CxxFrameHandler3(...)\n\
         define void @g() personality ptr @__CxxFrameHandler3 {\n  invoke void @f() to label %a unwind label %b\n\
         a:\n  ret void\nb:\n  %s = catchswitch within none [label %c] unwind to caller\n\
         c:\n  %p = catchpad within %s [ptr null, i32 64, ptr null]\n  catchret from %p to label %a\n}\n",
    );
    assert!(
        e.message.contains("@g: the exceptions of Windows with funclets") && e.message.contains("x86-64 Windows only"),
        "{e}"
    );
    assert_eq!(e.line, 3, "{e}");
    let e = error("define void @g() {\n  call void asm sideeffect \"nop\", \"t\"(double 1.0)\n  ret void\n}\n");
    assert_eq!(e.line, 2, "{e}");
    let e = error("target triple = \"aarch64-unknown-linux-gnu\"\ndefine void @g() {\n  ret void\n}\n");
    assert!(e.message.contains("aarch64"), "{e}");
}

/// `invoke`, `landingpad`, `resume`, the personality and
/// `llvm.eh.typeid.for`: the call ends its block, the phi of the landing
/// block is a slot written before each call, the pair of the landing pad is
/// the exception and the selector.
#[test]
fn imports_calls_that_may_unwind() {
    let text = r#"
@_ZTIi = external constant ptr
@_ZTId = external constant ptr

declare i32 @__gxx_personality_v0(...)
declare i32 @llvm.eh.typeid.for.p0(ptr)
declare void @llvm.donothing()

define weak void @may_throw(i32 %x) {
  ret void
}

define weak i32 @value(i32 %x) {
  ret i32 %x
}

define i32 @guard(i32 %x) personality ptr @__gxx_personality_v0 {
entry:
  %y = add i32 %x, 1
  invoke void @may_throw(i32 %x)
          to label %ok unwind label %lp, !dbg !1

ok:
  %r = invoke i32 @value(i32 %y) #0
          to label %quiet unwind label %lp

quiet:
  invoke void @llvm.donothing()
          to label %done unwind label %other

done:
  ret i32 %r

lp:
  %where = phi i32 [ 1, %entry ], [ %y, %ok ]
  %l = landingpad { ptr, i32 }
          cleanup
          catch ptr @_ZTIi
          filter [2 x ptr] [ptr @_ZTIi, ptr @_ZTId]
  %sel = extractvalue { ptr, i32 } %l, 1
  %id = call i32 @llvm.eh.typeid.for.p0(ptr @_ZTIi)
  %is = icmp eq i32 %sel, %id
  br i1 %is, label %caught, label %out

caught:
  ret i32 %where

out:
  %e = extractvalue { ptr, i32 } %l, 0
  %again = insertvalue { ptr, i32 } poison, ptr %e, 0
  %both = insertvalue { ptr, i32 } %again, i32 %sel, 1
  resume { ptr, i32 } %both

other:
  %c = landingpad { ptr, i32 }
          catch ptr null
  ret i32 0
}

define i32 @main() {
  %r = call i32 @guard(i32 41)
  ret i32 %r
}
"#;
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    verify::module(&m).unwrap();
    let f = m.function("guard").unwrap();
    let printed = f.to_string();
    for line in [
        "fn @guard(i32) -> i32 personality @__gxx_personality_v0 {",
        "landingpad cleanup, catch @_ZTIi, filter [@_ZTIi, @_ZTId]\n",
        "= typeid @_ZTIi\n",
        "  resume v",
    ] {
        assert!(printed.contains(line), "{line:?} is not in\n{printed}");
    }
    // Two calls that may unwind; the intrinsic is not one, so nothing
    // reaches its landing block, which the optimizer removes.
    assert_eq!(f.blocks.iter().filter(|b| matches!(b.term, ryvex_ir::Term::Invoke(..))).count(), 2, "{printed}");
    assert_eq!(printed.matches("landingpad").count(), 2, "{printed}");
    assert!(!printed.contains("phi"), "{printed}");
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O1);
    let f = opt.function("guard").unwrap();
    assert_eq!(f.catch_types(), [Some("_ZTIi".to_string()), Some("_ZTId".to_string())]);
    let printed = f.to_string();
    // (Each has its own, for the number that it hands on.)
    assert_eq!(printed.matches("landingpad").count(), 2, "{printed}");
    assert_eq!(printed.matches("invoke").count(), 2, "{printed}");
    assert_eq!(run(text), (String::new(), 42));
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
        assert_eq!(m.function("fill").unwrap().noalias, [0], "{}", arch.name());
        assert!(m.function("main").unwrap().noalias.is_empty());
    }
    // The big-endian targets of the positional conventions: PowerPC64
    // (ELFv2) and SPARC64.
    for arch in [Arch::Ppc64, Arch::Sparc64] {
        let m = ryvex_llvm::import(text, arch).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
        verify::module(&m).unwrap();
        let out = interp::run_in(arch.byte_order(), &m, "main", &[], 1_000_000).unwrap();
        assert_eq!(out.code, 42, "{}", arch.name());
    }
}

/// SPARC64: what clang writes for `struct fi { float f; int i; }` passed and
/// returned by value. The `int` shares a doubleword with the `float` and
/// comes as an `i32 inreg` after it, as the padding after a last `float`
/// does: LLVM puts it in an integer register, the `float` in a float one,
/// and the importer, which cannot tell the two cases apart, refuses both
/// rather than pass one of them wrong.
#[test]
fn a_float_and_an_int_in_one_doubleword_are_refused_on_sparc64() {
    let head = "target datalayout = \"E-m:e-i64:64-i128:128-n32:64-S128\"\n\
                target triple = \"sparc64-unknown-linux-gnu\"\n\
                %struct.fi = type { float, i32 }\n";
    let parameter = "define dso_local signext i32 @take(float inreg %0, i32 inreg %1) {\n\
                     %3 = fptosi float %0 to i32\n  %4 = add nsw i32 %1, %3\n  ret i32 %4\n}\n";
    let result = "define dso_local inreg %struct.fi @give(i32 noundef signext %0) {\n  \
                  %2 = insertvalue %struct.fi { float 1.500000e+00, i32 poison }, i32 %0, 1\n  \
                  ret %struct.fi %2\n}\n";
    let call = "declare signext i32 @take(float inreg, i32 inreg)\n\
                define dso_local signext i32 @main() {\n  \
                %1 = call signext i32 @take(float inreg 1.500000e+00, i32 inreg 7)\n  ret i32 %1\n}\n";
    for (what, body) in [("an argument", parameter), ("a result", result), ("an argument", call)] {
        let e = ryvex_llvm::import(&format!("{head}{body}"), Arch::Sparc64).expect_err(what);
        assert!(
            e.message.contains(&format!("a `float` and an `i32` in one doubleword of {what} (`inreg`, SPARC64)"))
                && e.message.contains("struct { float f; int i; }"),
            "{e}"
        );
    }
    // Two floats share theirs, as an image of its bytes.
    let pair = "define dso_local float @sum(float inreg %0, float inreg %1) {\n  \
                %3 = fadd float %0, %1\n  ret float %3\n}\n";
    let m = ryvex_llvm::import(&format!("{head}{pair}"), Arch::Sparc64).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.function("sum").unwrap().params, [ryvex_ir::Type::F64]);
}

/// SPARC64: an `i128` argument starts at an even doubleword when the data
/// layout aligns `i128` on 16 bytes (`i128:128`, clang 20 and later, whose
/// LLVM passes it so), and at the next one otherwise (clang 18): in the
/// definition, in a call, and among variable arguments. Each doubleword is
/// a parameter of RYVEX, the one skipped too.
#[test]
fn an_i128_argument_of_sparc64_is_aligned_as_its_data_layout_says() {
    let body = "target triple = \"sparc64-unknown-linux-gnu\"\n\
                define i64 @second(i64 %a, i128 %b) {\n  %t = trunc i128 %b to i64\n  \
                %s = add i64 %a, %t\n  ret i64 %s\n}\n\
                declare i64 @variable(i32, ...)\n\
                define i64 @calls(i128 %x) {\n  %1 = call i64 @second(i64 1, i128 %x)\n  \
                %2 = call i64 (i32, ...) @variable(i32 signext 3, i128 %x, i64 11)\n  \
                %3 = add i64 %1, %2\n  ret i64 %3\n}\n";
    use ryvex_ir::{Inst, Type::I64};
    for (layout, padded) in [("E-m:e-i64:64-i128:128-n32:64-S128", true), ("E-m:e-i64:64-n32:64-S128", false)] {
        let text = format!("target datalayout = \"{layout}\"\n{body}");
        let m = ryvex_llvm::import(&text, Arch::Sparc64).unwrap_or_else(|e| panic!("{layout}: {e}"));
        verify::module(&m).unwrap();
        // `a` at 0, `b` at 2 and 3 after an unused 1; or at 1 and 2.
        let second = m.function("second").unwrap();
        assert_eq!(second.params, vec![I64; 3 + padded as usize], "{layout}");
        let calls = m.function("calls").unwrap();
        let args: Vec<usize> = calls
            .insts
            .iter()
            .filter_map(|i| match &i.inst {
                Inst::Call(_, args, _) => Some(args.len()),
                _ => None,
            })
            .collect();
        // `second`: 1, then the word skipped, then `x`; `variable`: 3, the
        // word skipped, `x`, 11.
        assert_eq!(args, [3 + padded as usize, 4 + padded as usize], "{layout}");
    }
}

/// A function with variable arguments reads as many as it is given, past
/// the registers: those of the registers saved right below its arguments
/// on the stack, which it finds from their address (`stackargs`), with no
/// word of the stack among its parameters. For the targets whose `va_list`
/// is a pointer, with integers of the size of a word. The interpreter takes
/// the values of a call in order and puts those past the parameters at
/// that address: it runs the program where the call gives the registers in
/// the order of the parameters (the conventions of positions, RISC-V 32 and
/// ARMv7); the tests of `programs.rs` run the others.
#[test]
fn a_variadic_function_reads_as_many_arguments_as_it_is_given() {
    for (arch, word, run) in [
        (Arch::Riscv64, "i64", false),
        (Arch::Loongarch64, "i64", false),
        (Arch::Ppc64le, "i64", true),
        (Arch::Ppc64, "i64", true),
        (Arch::Mips64el, "i64", true),
        (Arch::Mips64, "i64", true),
        (Arch::Sparc64, "i64", true),
        (Arch::I686, "i32", false),
        (Arch::Riscv32, "i32", true),
        (Arch::Armv7, "i32", true),
    ] {
        let n: u64 = 45;
        let args: Vec<String> = (1..=n).map(|i| format!("{word} {}", i * 3 - 1)).collect();
        let text = format!(
            r#"
declare void @llvm.va_start(ptr)
declare void @llvm.va_end(ptr)

define {word} @sum(i32 %n, ...) {{
entry:
  %ap = alloca ptr
  call void @llvm.va_start(ptr %ap)
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %i1, %body ]
  %s = phi {word} [ 0, %entry ], [ %s1, %body ]
  %more = icmp slt i32 %i, %n
  br i1 %more, label %body, label %done
body:
  %x = va_arg ptr %ap, {word}
  %k = add {word} %s, 7
  %t = mul {word} %k, 3
  %s1 = add {word} %t, %x
  %i1 = add i32 %i, 1
  br label %loop
done:
  call void @llvm.va_end(ptr %ap)
  ret {word} %s
}}

define i32 @main() {{
  %r = call {word} (i32, ...) @sum(i32 {n}, {args})
  %c = trunc {word} %r to i32
  ret i32 %c
}}
"#,
            args = args.join(", ")
        );
        let m = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
        verify::module(&m).unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
        let sum = m.function("sum").unwrap();
        // Its registers, of integers and of floats, and none of the stack.
        assert!(sum.params.len() <= 16, "{}: {} parameters", arch.name(), sum.params.len());
        assert!(sum.stack_args().is_some(), "{}: no stackargs", arch.name());
        if !run {
            continue;
        }
        let mut want: u64 = 0;
        for i in 1..=n {
            want = want.wrapping_add(7).wrapping_mul(3).wrapping_add(i * 3 - 1);
        }
        let out = interp::run_in(arch.byte_order(), &m, "main", &[], 1_000_000)
            .unwrap_or_else(|e| panic!("{}: {e}", arch.name()));
        assert_eq!(out.code as u32, want as u32, "{}", arch.name());
    }
}

/// The static constructors and destructors of a module: on Linux their
/// addresses in `.init_array` and `.fini_array`, the priority after a dot,
/// as LLVM writes them, of 8 bytes or of 4 as the pointers of the target,
/// and, for what runs a module without a C library, a `main` that calls the
/// constructors by priority, the old `main`, then the destructors in the
/// order of the C library; on Windows their addresses in the sections of
/// `.CRT` that tell their priorities, as LLVM writes them; on macOS the constructors in `__mod_init_func` by priority,
/// and for the destructors of each priority a function that calls them in
/// the other order, given to `__cxa_atexit` by a constructor of that
/// priority after the others, as LLVM lowers them.
#[test]
fn static_constructors_and_destructors_by_system() {
    use ryvex_llvm::{Os, Target};
    let ctors = r#"
@llvm.global_ctors = appending global [3 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @c0, ptr null }, { i32, ptr, ptr } { i32 101, ptr @c101, ptr null }, { i32, ptr, ptr } { i32 400, ptr @c400, ptr null }]
"#;
    let dtors = r#"
@llvm.global_dtors = appending global [3 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @d0, ptr null }, { i32, ptr, ptr } { i32 300, ptr @d300, ptr null }, { i32, ptr, ptr } { i32 65535, ptr @d0b, ptr null }]
"#;
    let mut functions = String::new();
    for f in ["c0", "c101", "c400", "d0", "d300", "d0b"] {
        functions += &format!("define internal void @{f}() {{\n  ret void\n}}\n");
    }
    functions += "define i32 @main() {\n  ret i32 0\n}\n";
    let both = format!("{ctors}{dtors}{functions}");
    let import = |text: &str, arch: Arch, os: Os| ryvex_llvm::import_for(text, Target::new(arch, os)).map(|i| i.module);
    // The section of each address, and the function it holds.
    let tables = |m: &ryvex_ir::Module| -> Vec<(String, String)> {
        let pointers = m.data.iter().filter(|d| d.section.is_some());
        pointers.map(|d| (d.section.clone().unwrap(), d.relocs[0].symbol.clone())).collect()
    };

    let callees = |m: &ryvex_ir::Module, name: &str| -> Vec<String> {
        let calls = m.function(name).unwrap().insts.iter().filter_map(|i| match &i.inst {
            ryvex_ir::Inst::Call(f, ..) => Some(f.clone()),
            _ => None,
        });
        calls.collect()
    };
    let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
        list.iter().map(|(s, f)| (s.to_string(), f.to_string())).collect()
    };
    let main = ryvex_llvm::translate::MAIN_AFTER_CTORS;
    for (arch, size) in [(Arch::X86_64, 8), (Arch::I686, 4)] {
        let mut m = import(&both, arch, Os::Linux).unwrap();
        verify::module(&m).unwrap();
        let want = [
            (".init_array", "c0"),
            (".init_array.101", "c101"),
            (".init_array.400", "c400"),
            (".fini_array", "d0"),
            (".fini_array.300", "d300"),
            (".fini_array", "d0b"),
        ];
        assert_eq!(tables(&m), pairs(&want), "{}", arch.name());
        assert!(m.data.iter().filter(|d| d.section.is_some()).all(|d| d.writable && d.bytes.len() == size));
        assert!(m.function(main).is_none());
        ryvex_llvm::translate::structors_in_main(&mut m).unwrap();
        verify::module(&m).unwrap();
        assert!(tables(&m).is_empty());
        assert_eq!(callees(&m, "main"), ["c101", "c400", "c0", main, "d0b", "d0", "d300"]);
    }

    for arch in [Arch::X86_64, Arch::Aarch64] {
        let m = import(&both, arch, Os::Windows).unwrap();
        verify::module(&m).unwrap();
        assert!(m.function(main).is_none());
        let want = [
            (".CRT$XCU", "c0"),
            (".CRT$XCA00101", "c101"),
            (".CRT$XCL", "c400"),
            (".CRT$XTX", "d0"),
            (".CRT$XTC00300", "d300"),
            (".CRT$XTX", "d0b"),
        ];
        assert_eq!(tables(&m), pairs(&want), "{}", arch.name());
        assert!(m.data.iter().filter(|d| d.section.is_some()).all(|d| !d.writable && d.bytes.len() == 8));

        let m = import(&both, arch, Os::Macos).unwrap();
        verify::module(&m).unwrap();
        let section = ryvex_codegen::macho::MOD_INIT_FUNC;
        let want = [
            (section, "c101"),
            (section, "__ryvex_register_call_dtors.300"),
            (section, "c400"),
            (section, "c0"),
            (section, "__ryvex_register_call_dtors.65535"),
        ];
        assert_eq!(tables(&m), pairs(&want), "{}", arch.name());
        assert_eq!(callees(&m, "__ryvex_call_dtors.65535"), ["d0b", "d0"]);
        assert_eq!(callees(&m, "__ryvex_call_dtors.300"), ["d300"]);
        assert_eq!(callees(&m, "__ryvex_register_call_dtors.300"), ["__cxa_atexit"]);
        let text = m.to_string();
        assert!(text.contains("addr @__ryvex_call_dtors.300") && text.contains("addr @__dso_handle"), "{text}");
    }
    // A priority that does not fit.
    let wide = ctors.replace("i32 400", "i32 70000");
    for os in [Os::Linux, Os::Windows] {
        let e = import(&format!("{wide}{functions}"), Arch::X86_64, os).unwrap_err();
        assert!(e.message.contains("is not from 0 to 65535"), "{e}");
    }
}

/// A vector of `i1` in memory is the integer of its bits, the first element
/// in the lowest one: loaded, stored, alone, in a structure and in an array,
/// with an element changed at an index known only when the program runs, and
/// in constants, whose first element is the highest bit on a big-endian
/// target. The bytes are those clang gives. More than 64 of them are refused.
#[test]
fn vectors_of_bits_in_memory() {
    const VALUES: &str = r#"
@v = global <12 x i1> <i1 1, i1 0, i1 1, i1 1, i1 0, i1 0, i1 0, i1 0, i1 0, i1 1, i1 0, i1 0>, align 2
@s = global { i8, <3 x i1>, [2 x <9 x i1>] } { i8 5, <3 x i1> <i1 1, i1 1, i1 0>, [2 x <9 x i1>] [<9 x i1> splat (i1 1), <9 x i1> <i1 0, i1 1, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0>] }, align 2
"#;
    let (out, code) = run(&format!(
        r#"{VALUES}
@one = global i64 1
@out = global [16 x i8] zeroinitializer
declare i64 @write(i32, ptr, i64)

define i32 @main() {{
  %v = load <12 x i1>, ptr @v, align 2
  store <12 x i1> %v, ptr @out, align 2
  %i = load volatile i64, ptr @one
  %old = extractelement <12 x i1> %v, i64 %i
  %new = xor i1 %old, true
  %w = insertelement <12 x i1> %v, i1 %new, i64 %i
  %o2 = getelementptr i8, ptr @out, i64 2
  store <12 x i1> %w, ptr %o2, align 2
  %s = load {{ i8, <3 x i1>, [2 x <9 x i1>] }}, ptr @s, align 2
  %t = insertvalue {{ i8, <3 x i1>, [2 x <9 x i1>] }} %s, <9 x i1> zeroinitializer, 2, 0
  %o4 = getelementptr i8, ptr @out, i64 4
  store {{ i8, <3 x i1>, [2 x <9 x i1>] }} %t, ptr %o4, align 2
  %bits = bitcast <12 x i1> %w to i12
  %wide = zext i12 %bits to i32
  %o12 = getelementptr i8, ptr @out, i64 12
  store i32 %wide, ptr %o12, align 4
  %n = call i64 @write(i32 1, ptr @out, i64 16)
  ret i32 0
}}
"#
    ));
    assert_eq!((out.as_bytes(), code), (&[13, 2, 15, 2, 5, 3, 0, 0, 2, 0, 0, 0, 15, 2, 0, 0][..], 0));

    let bytes = |arch: Arch, name: &str| {
        let m = ryvex_llvm::import(VALUES, arch).unwrap();
        let d = m.data.iter().find(|d| d.name == name).unwrap();
        d.bytes.clone()
    };
    assert_eq!(bytes(Arch::X86_64, "v"), [13, 2]);
    assert_eq!(bytes(Arch::X86_64, "s"), [5, 3, 0xff, 1, 2, 0]);
    assert_eq!(bytes(Arch::S390x, "v"), [0b1011, 0b0000_0100]);
    assert_eq!(bytes(Arch::S390x, "s"), [5, 0b110, 1, 0xff, 0, 0x80]);

    let e = error("define void @f(ptr %p) {\n  %v = load <4097 x i1>, ptr %p\n  ret void\n}");
    assert!(e.message.contains("vectors of i1 in memory are not supported"), "{e}");
}

/// Vectors of more than 64 bits, constants of both byte orders and a switch
/// on 128 bits whose cases differ in one half only.
#[test]
fn wide_vectors_of_bits_and_wide_switches() {
    const VALUES: &str = r#"
@w = global <65 x i1> <i1 1, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 1, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 0, i1 1>, align 16
"#;
    let bytes = |arch: Arch| ryvex_llvm::import(VALUES, arch).unwrap().data[0].bytes[..9].to_vec();
    assert_eq!(bytes(Arch::X86_64), [1, 2, 0, 0, 0, 0, 0, 0, 1]);
    // Element 0 is the highest bit of the integer there, as clang writes it.
    assert_eq!(bytes(Arch::S390x), [1, 0, 0x80, 0, 0, 0, 0, 0, 1]);

    let (_, code) = run(r#"
@n = global i128 18446744073709551617
define i32 @of(i128 %x) {
  switch i128 %x, label %none [
    i128 1, label %low
    i128 18446744073709551616, label %high
    i128 18446744073709551617, label %both
    i128 -1, label %all
  ]
low:
  ret i32 1
high:
  ret i32 2
both:
  ret i32 3
all:
  ret i32 4
none:
  ret i32 0
}
define i32 @main() {
  %n = load volatile i128, ptr @n
  %a = call i32 @of(i128 %n)
  %low = and i128 %n, 1
  %b = call i32 @of(i128 %low)
  %high = sub i128 %n, 1
  %c = call i32 @of(i128 %high)
  %m = sub i128 0, %low
  %d = call i32 @of(i128 %m)
  %two = shl i128 %n, 1
  %e = call i32 @of(i128 %two)
  %a2 = shl i32 %a, 6
  %b2 = shl i32 %b, 4
  %c2 = shl i32 %c, 2
  %s1 = or i32 %a2, %b2
  %s2 = or i32 %s1, %c2
  %s3 = add i32 %s2, %d
  %s4 = sub i32 %s3, %e
  ret i32 %s4
}
"#);
    assert_eq!(code, 3 * 64 + 16 + 8 + 4);
}

/// The IR clang makes of an element written in a wide vector of booleans
/// uses a vector of integers as one of `i1`: an error, not a panic.
#[test]
fn a_shuffle_of_a_value_of_another_type() {
    let e = error(
        "define void @f(ptr %p) {\n  %b = shufflevector <256 x i256> zeroinitializer, <256 x i256> poison, <256 x i32> \
         zeroinitializer\n  %c = shufflevector <256 x i1> %b, <256 x i1> poison, <256 x i32> zeroinitializer\n  \
         store <256 x i1> %c, ptr %p\n  ret void\n}",
    );
    assert!(e.message.contains("another type"), "{e}");
}

/// The return address and the frame of a function that called this one, and
/// both where the backend keeps them at no fixed place, or keeps no chain of
/// frames.
#[test]
fn frames_that_are_refused() {
    let ir = |triple: &str, what: &str, level: u32| {
        format!(
            "target triple = \"{triple}\"\ndeclare ptr @llvm.{what}(i32)\n\
             define ptr @f() {{\n  %r = call ptr @llvm.{what}(i32 {level})\n  ret ptr %r\n}}\n"
        )
    };
    for what in ["returnaddress", "frameaddress.p0"] {
        for level in [0, 1] {
            assert!(ryvex_llvm::import(&ir("x86_64-unknown-linux-gnu", what, level), Arch::X86_64).is_ok(), "{what}");
        }
        for (triple, arch, level) in
            [("riscv64-unknown-linux-gnu", Arch::Riscv64, 1), ("sparc64-unknown-linux-gnu", Arch::Sparc64, 0)]
        {
            let e = ryvex_llvm::import(&ir(triple, what, level), arch).unwrap_err();
            assert!(e.message.contains("address"), "{triple} {what}: {e}");
        }
    }
}

/// The loads and stores under a mask, each lane on its own: a mask known
/// only when the program runs and a constant one, the lanes passed through,
/// the addresses of a `getelementptr` of vector indices for a gather and a
/// scatter (whose last lane wins where two addresses are the same), the
/// elements read and written in a row by an expansion and a compression,
/// and the form of the newer versions of LLVM, without the alignment.
#[test]
fn loads_and_stores_under_a_mask() {
    let (out, code) = run(r#"
target triple = "x86_64-unknown-linux-gnu"
@src = global [8 x i32] [i32 10, i32 11, i32 12, i32 13, i32 14, i32 15, i32 16, i32 17]
@sel = global <4 x i32> <i32 1, i32 0, i32 1, i32 1>
@out = global [36 x i32] zeroinitializer

declare <4 x i32> @llvm.masked.load.v4i32.p0(ptr, i32, <4 x i1>, <4 x i32>)
declare void @llvm.masked.store.v4i32.p0(<4 x i32>, ptr, i32, <4 x i1>)
declare <4 x i32> @llvm.masked.gather.v4i32.v4p0(<4 x ptr>, i32, <4 x i1>, <4 x i32>)
declare void @llvm.masked.scatter.v4i32.v4p0(<4 x i32>, <4 x ptr>, i32, <4 x i1>)
declare <4 x i32> @llvm.masked.expandload.v4i32(ptr, <4 x i1>, <4 x i32>)
declare void @llvm.masked.compressstore.v4i32(<4 x i32>, ptr, <4 x i1>)
declare i64 @write(i32, ptr, i64)

define i32 @main() {
  %s = load <4 x i32>, ptr @sel, align 16
  %m = icmp ne <4 x i32> %s, zeroinitializer
  %p1 = getelementptr i32, ptr @src, i64 1
  %a = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr %p1, i32 4, <4 x i1> %m, <4 x i32> <i32 91, i32 92, i32 93, i32 94>)
  store <4 x i32> %a, ptr @out, align 4
  %o4 = getelementptr i32, ptr @out, i64 4
  call void @llvm.masked.store.v4i32.p0(<4 x i32> <i32 100, i32 101, i32 102, i32 103>, ptr %o4, i32 4, <4 x i1> %m)
  %ps = getelementptr inbounds i32, ptr @src, <4 x i64> <i64 7, i64 0, i64 3, i64 5>
  %g = call <4 x i32> @llvm.masked.gather.v4i32.v4p0(<4 x ptr> %ps, i32 4, <4 x i1> %m, <4 x i32> splat (i32 9))
  %o8 = getelementptr i32, ptr @out, i64 8
  store <4 x i32> %g, ptr %o8, align 4
  %o12 = getelementptr i32, ptr @out, i64 12
  %pd = getelementptr i32, ptr %o12, <4 x i64> <i64 2, i64 2, i64 3, i64 2>
  call void @llvm.masked.scatter.v4i32.v4p0(<4 x i32> <i32 1, i32 2, i32 3, i32 4>, <4 x ptr> %pd, i32 4, <4 x i1> %m)
  %e = call <4 x i32> @llvm.masked.expandload.v4i32(ptr @src, <4 x i1> %m, <4 x i32> <i32 91, i32 92, i32 93, i32 94>)
  %o16 = getelementptr i32, ptr @out, i64 16
  store <4 x i32> %e, ptr %o16, align 4
  %o20 = getelementptr i32, ptr @out, i64 20
  call void @llvm.masked.compressstore.v4i32(<4 x i32> <i32 5, i32 6, i32 7, i32 8>, ptr %o20, <4 x i1> %m)
  %c = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr %p1, i32 4, <4 x i1> <i1 false, i1 true, i1 true, i1 false>, <4 x i32> zeroinitializer)
  %o24 = getelementptr i32, ptr @out, i64 24
  store <4 x i32> %c, ptr %o24, align 4
  %n = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr align 4 %p1, <4 x i1> %m, <4 x i32> poison)
  %n0 = extractelement <4 x i32> %n, i64 0
  %n2 = extractelement <4 x i32> %n, i64 2
  %o28 = getelementptr i32, ptr @out, i64 28
  store i32 %n0, ptr %o28, align 4
  %o29 = getelementptr i32, ptr @out, i64 29
  store i32 %n2, ptr %o29, align 4
  %o32 = getelementptr i32, ptr @out, i64 32
  call void @llvm.masked.store.v4i32.p0(<4 x i32> <i32 7, i32 7, i32 7, i32 7>, ptr %o32, i32 4, <4 x i1> zeroinitializer)
  %w = call i64 @write(i32 1, ptr @out, i64 144)
  ret i32 0
}
"#);
    // Every byte below 128: the output is read as text.
    assert_eq!(code, 0);
    let words: Vec<i32> =
        out.as_bytes().chunks(4).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>();
    let want = [
        [11, 92, 13, 14],
        [100, 0, 102, 103],
        [17, 9, 13, 15],
        [0, 0, 4, 3],
        [10, 92, 11, 12],
        [5, 7, 8, 0],
        [0, 12, 13, 0],
        [11, 13, 0, 0],
        [0, 0, 0, 0],
    ];
    assert_eq!(words, want.concat());
}

/// `llvm.sqrt` is the `fsqrt` of the IR, and `llvm.minnum` and
/// `llvm.maxnum` choices of floats, without a call to the C library: the
/// other number where one is a NaN, the first of two zeros (as C's `fmin`
/// and `fmax`), lane by lane for vectors, and in a reduction.
#[test]
fn float_intrinsics_in_place() {
    let text = r#"
target triple = "x86_64-unknown-linux-gnu"
declare double @llvm.sqrt.f64(double)
declare <2 x double> @llvm.sqrt.v2f64(<2 x double>)
declare double @llvm.minnum.f64(double, double)
declare float @llvm.maxnum.f32(float, float)
declare <2 x double> @llvm.maxnum.v2f64(<2 x double>, <2 x double>)
declare double @llvm.vector.reduce.fmin.v2f64(<2 x double>)

define i32 @main() {
  %s = call double @llvm.sqrt.f64(double 2.250000e+00)
  %v = call <2 x double> @llvm.sqrt.v2f64(<2 x double> <double 9.0, double 16.0>)
  %v1 = extractelement <2 x double> %v, i64 1
  %a = call double @llvm.minnum.f64(double 3.0, double %s)
  %n = call double @llvm.minnum.f64(double 0x7FF8000000000000, double 5.0)
  %n2 = call double @llvm.minnum.f64(double 7.0, double 0x7FF8000000000000)
  %f = call float @llvm.maxnum.f32(float -2.0, float 0.5)
  %fd = fpext float %f to double
  %z = call double @llvm.minnum.f64(double -0.0, double 0.0)
  %zs = fdiv double 1.0, %z
  %m = call <2 x double> @llvm.maxnum.v2f64(<2 x double> %v, <2 x double> <double 10.0, double 0x7FF8000000000000>)
  %m0 = extractelement <2 x double> %m, i64 0
  %m1 = extractelement <2 x double> %m, i64 1
  %r = call double @llvm.vector.reduce.fmin.v2f64(<2 x double> <double 0x7FF8000000000000, double 6.0>)
  ; 1.5 + 4 + 1.5 + 5 + 7 + 0.5 + 10 + 4 + 6 = 39.5, -inf for -0.0
  %t1 = fadd double %v1, %a
  %t2 = fadd double %t1, %n
  %t3 = fadd double %t2, %n2
  %t4 = fadd double %t3, %fd
  %t5 = fadd double %t4, %m0
  %t6 = fadd double %t5, %m1
  %t7 = fadd double %t6, %r
  %t8 = fadd double %t7, %s
  %t9 = fmul double %t8, 2.0
  %neg = fcmp olt double %zs, 0.0
  %ti = fptosi double %t9 to i32
  %k = select i1 %neg, i32 %ti, i32 0
  ret i32 %k
}
"#;
    let (_, code) = run(text);
    assert_eq!(code, 79);
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let main = m.function("main").unwrap();
    let insts: Vec<&ryvex_ir::Inst> = main.blocks.iter().flat_map(|b| &b.insts).map(|&v| main.inst(v)).collect();
    assert!(!insts.iter().any(|i| matches!(i, ryvex_ir::Inst::Call(..))), "{main}");
    let sqrts = insts.iter().filter(|i| matches!(i, ryvex_ir::Inst::Unary(ryvex_ir::UnOp::FSqrt, _))).count();
    assert_eq!(sqrts, 3, "{main}");
}

/// The roundings of LLVM (`llvm.floor`...) are those of the IR, of whole
/// vectors too; `llvm.minimum` and `llvm.maximum` give a NaN where one is
/// and order -0 below +0; `llvm.modf` keeps the sign of its operand. Each
/// check compares the bits of a result, and the exit code counts the
/// failed ones.
#[test]
fn roundings_minimum_and_modf() {
    // (type, call, expected bits)
    let nan = "0x7FF8000000000000";
    let checks: &[(&str, String, u64)] = &[
        ("double", "@llvm.floor.f64(double -0.5)".into(), (-1.0f64).to_bits()),
        ("double", "@llvm.ceil.f64(double -0.5)".into(), (-0.0f64).to_bits()),
        ("double", "@llvm.trunc.f64(double 2.75)".into(), 2.0f64.to_bits()),
        ("double", "@llvm.round.f64(double -2.5)".into(), (-3.0f64).to_bits()),
        ("double", "@llvm.roundeven.f64(double 2.5)".into(), 2.0f64.to_bits()),
        ("double", "@llvm.rint.f64(double -1.5)".into(), (-2.0f64).to_bits()),
        ("double", "@llvm.nearbyint.f64(double 0.5)".into(), 0),
        ("double", "@llvm.floor.f64(double 0x4330000000000001)".into(), 0x4330000000000001),
        ("float", "@llvm.ceil.f32(float 1.25)".into(), 2.0f32.to_bits() as u64),
        ("float", "@llvm.round.f32(float -0.25)".into(), (-0.0f32).to_bits() as u64),
        ("double", format!("@llvm.minimum.f64(double {nan}, double 1.0)"), 0x7FF8000000000000),
        ("double", format!("@llvm.minimum.f64(double 1.0, double {nan})"), 0x7FF8000000000000),
        ("double", format!("@llvm.maximum.f64(double {nan}, double 1.0)"), 0x7FF8000000000000),
        ("double", "@llvm.minimum.f64(double 0.0, double -0.0)".into(), (-0.0f64).to_bits()),
        ("double", "@llvm.maximum.f64(double -0.0, double 0.0)".into(), 0),
        ("double", "@llvm.minimum.f64(double 2.0, double 3.0)".into(), 2.0f64.to_bits()),
        ("double", "@llvm.maximum.f64(double 2.0, double 3.0)".into(), 3.0f64.to_bits()),
        ("float", "@llvm.minimum.f32(float -0.0, float 0.0)".into(), (-0.0f32).to_bits() as u64),
        ("double", format!("@llvm.minimumnum.f64(double {nan}, double 4.0)"), 4.0f64.to_bits()),
        ("double", "@llvm.maximumnum.f64(double -0.0, double 0.0)".into(), 0),
        ("double", "@llvm.minimumnum.f64(double 0.0, double -0.0)".into(), (-0.0f64).to_bits()),
        (
            "double",
            format!("@llvm.vector.reduce.fminimum.v2f64(<2 x double> <double 1.0, double {nan}>)"),
            0x7FF8000000000000,
        ),
        ("double", "@llvm.vector.reduce.fmaximum.v2f64(<2 x double> <double -0.0, double 0.0>)".into(), 0),
    ];
    let mut body = String::new();
    let mut declares = std::collections::BTreeSet::new();
    let mut count = String::from("0");
    let check = |body: &mut String, ty: &str, value: &str, bits: u64, i: usize, count: &mut String| {
        let it = if ty == "float" { "i32" } else { "i64" };
        body.push_str(&format!(
            "  %b{i} = bitcast {ty} {value} to {it}\n  %ok{i} = icmp eq {it} %b{i}, {}\n  %f{i} = zext i1 %ok{i} to i32\n  %c{i} = sub i32 1, %f{i}\n  %n{i} = add i32 {count}, %c{i}\n",
            if ty == "float" { bits as u32 as i32 as i64 } else { bits as i64 }
        ));
        *count = format!("%n{i}");
    };
    let mut i = 0;
    for (ty, call, bits) in checks {
        let name = &call[..call.find('(').unwrap()];
        let params = call[call.find('(').unwrap() + 1..call.len() - 1]
            .split(", ")
            .map(|p| if p.starts_with('<') { &p[..p.find('>').unwrap() + 1] } else { p.split(' ').next().unwrap() })
            .collect::<Vec<_>>()
            .join(", ");
        declares.insert(format!("declare {ty} {name}({params})"));
        body.push_str(&format!("  %v{i} = call {ty} {call}\n"));
        check(&mut body, ty, &format!("%v{i}"), *bits, i, &mut count);
        i += 1;
    }
    // Whole vectors: floor of <1.5, -1.5>, nearest of <0.5, 1.5, 2.5, -0.5>.
    declares.insert("declare <2 x double> @llvm.floor.v2f64(<2 x double>)".into());
    declares.insert("declare <4 x float> @llvm.nearbyint.v4f32(<4 x float>)".into());
    declares.insert("declare { double, double } @llvm.modf.f64(double)".into());
    declares.insert("declare { <2 x float>, <2 x float> } @llvm.modf.v2f32(<2 x float>)".into());
    body.push_str("  %vf = call <2 x double> @llvm.floor.v2f64(<2 x double> <double 1.5, double -1.5>)\n");
    body.push_str(
        "  %vn = call <4 x float> @llvm.nearbyint.v4f32(<4 x float> <float 0.5, float 1.5, float 2.5, float -0.5>)\n",
    );
    body.push_str("  %md = call { double, double } @llvm.modf.f64(double -3.25)\n");
    body.push_str("  %mi = call { double, double } @llvm.modf.f64(double 0xFFF0000000000000)\n");
    body.push_str("  %mv = call { <2 x float>, <2 x float> } @llvm.modf.v2f32(<2 x float> <float 5.0, float -0.75>)\n");
    let mut more: Vec<(&str, String, u64)> = vec![];
    for (k, want) in [1.0f64, -2.0].iter().enumerate() {
        body.push_str(&format!("  %vf{k} = extractelement <2 x double> %vf, i64 {k}\n"));
        more.push(("double", format!("%vf{k}"), want.to_bits()));
    }
    for (k, want) in [0.0f32, 2.0, 2.0, -0.0].iter().enumerate() {
        body.push_str(&format!("  %vn{k} = extractelement <4 x float> %vn, i64 {k}\n"));
        more.push(("float", format!("%vn{k}"), want.to_bits() as u64));
    }
    for (name, k, want) in [("md", 0, -0.25f64), ("md", 1, -3.0), ("mi", 0, -0.0), ("mi", 1, f64::NEG_INFINITY)] {
        body.push_str(&format!("  %{name}{k} = extractvalue {{ double, double }} %{name}, {k}\n"));
        more.push(("double", format!("%{name}{k}"), want.to_bits()));
    }
    for (k, wants) in [[0.0f32, -0.75], [5.0, -0.0]].iter().enumerate() {
        body.push_str(&format!("  %mv{k} = extractvalue {{ <2 x float>, <2 x float> }} %mv, {k}\n"));
        for (l, want) in wants.iter().enumerate() {
            body.push_str(&format!("  %mv{k}{l} = extractelement <2 x float> %mv{k}, i64 {l}\n"));
            more.push(("float", format!("%mv{k}{l}"), want.to_bits() as u64));
        }
    }
    for (ty, value, bits) in &more {
        check(&mut body, ty, value, *bits, i, &mut count);
        i += 1;
    }
    let declares: Vec<String> = declares.into_iter().collect();
    let text = format!(
        "target triple = \"x86_64-unknown-linux-gnu\"\n{}\n\ndefine i32 @main() {{\n{body}  ret i32 {count}\n}}\n",
        declares.join("\n")
    );
    let (_, code) = run(&text);
    assert_eq!(code, 0, "{text}");
    let m = ryvex_llvm::import(&text, Arch::X86_64).unwrap();
    let main = m.function("main").unwrap();
    let insts: Vec<&ryvex_ir::Inst> = main.blocks.iter().flat_map(|b| &b.insts).map(|&v| main.inst(v)).collect();
    assert!(!insts.iter().any(|i| matches!(i, ryvex_ir::Inst::Call(..))), "{main}");
    let vectors = insts
        .iter()
        .filter(|i| matches!(i, ryvex_ir::Inst::Unary(op, v) if op.is_rounding() && main.ty(*v).is_some_and(|t| t.is_vector())))
        .count();
    assert_eq!(vectors, 2, "{main}");
}

/// `llvm.fma` is the `fma` of the IR, rounded once, of scalars and of
/// vectors whole, lane by lane; `llvm.fmuladd` its `fmuladd`, of vectors
/// whole too (`llvm.fmuladd.v4f64`, as clang vectorizes `a * b + c`).
/// Neither calls the C library in the module: the backend whose target has
/// no instruction does.
#[test]
fn fused_multiplication_additions() {
    let text = r#"
declare double @llvm.fma.f64(double, double, double)
declare float @llvm.fma.f32(float, float, float)
declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)
declare double @llvm.fmuladd.f64(double, double, double)
declare <2 x double> @llvm.fmuladd.v2f64(<2 x double>, <2 x double>, <2 x double>)
declare <4 x double> @llvm.fmuladd.v4f64(<4 x double>, <4 x double>, <4 x double>)
declare <8 x float> @llvm.fma.v8f32(<8 x float>, <8 x float>, <8 x float>)

define double @f(double %a, double %b, double %c) {
  %r = call double @llvm.fma.f64(double %a, double %b, double %c)
  ret double %r
}

define i32 @main() {
  %x = call double @f(double 0x3FF0000000000001, double 0x3FEFFFFFFFFFFFFE, double -1.0)
  %bx = bitcast double %x to i64
  %ok1 = icmp eq i64 %bx, -5084563979301289984
  %y = call float @llvm.fma.f32(float 0x3FF0000020000000, float 0x3FEFFFFFC0000000, float -1.0)
  %by = bitcast float %y to i32
  %ok2 = icmp eq i32 %by, -1468006400
  %v = call <2 x double> @llvm.fma.v2f64(<2 x double> <double 0x3FB999999999999A, double 2.0>, <2 x double> <double 10.0, double 3.0>, <2 x double> <double -1.0, double 1.0>)
  %v0 = extractelement <2 x double> %v, i64 0
  %ok3 = fcmp oeq double %v0, 0x3C90000000000000
  %v1 = extractelement <2 x double> %v, i64 1
  %ok4 = fcmp oeq double %v1, 7.0
  %m = call double @llvm.fmuladd.f64(double 2.0, double 3.0, double 1.0)
  %ok5 = fcmp oeq double %m, 7.0
  %w = call <2 x double> @llvm.fmuladd.v2f64(<2 x double> <double 2.0, double 3.0>, <2 x double> <double 3.0, double 3.0>, <2 x double> <double 1.0, double 1.0>)
  %w1 = extractelement <2 x double> %w, i64 1
  %ok6 = fcmp oeq double %w1, 10.0
  %z = call <4 x double> @llvm.fmuladd.v4f64(<4 x double> <double 2.0, double 3.0, double 4.0, double 5.0>, <4 x double> <double 3.0, double 3.0, double 3.0, double 3.0>, <4 x double> <double 1.0, double 1.0, double 1.0, double 1.0>)
  %z3 = extractelement <4 x double> %z, i64 3
  %ok7 = fcmp oeq double %z3, 16.0
  %s = call <8 x float> @llvm.fma.v8f32(<8 x float> <float 0x3FF0000020000000, float 1.0, float 1.0, float 1.0, float 1.0, float 1.0, float 1.0, float 2.0>, <8 x float> <float 0x3FEFFFFFC0000000, float 1.0, float 1.0, float 1.0, float 1.0, float 1.0, float 1.0, float 3.0>, <8 x float> <float -1.0, float 0.0, float 0.0, float 0.0, float 0.0, float 0.0, float 0.0, float 1.0>)
  %s0 = extractelement <8 x float> %s, i64 0
  %bs = bitcast float %s0 to i32
  %ok8 = icmp eq i32 %bs, -1468006400
  %s7 = extractelement <8 x float> %s, i64 7
  %ok9 = fcmp oeq float %s7, 7.0
  %a1 = and i1 %ok1, %ok2
  %a2 = and i1 %a1, %ok3
  %a3 = and i1 %a2, %ok4
  %a4 = and i1 %a3, %ok5
  %a5 = and i1 %a4, %ok6
  %a6 = and i1 %a5, %ok7
  %a7 = and i1 %a6, %ok8
  %a8 = and i1 %a7, %ok9
  %r = zext i1 %a8 to i32
  ret i32 %r
}
"#;
    assert_eq!(run(text).1, 1);
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let printed = m.to_string();
    assert!(printed.contains(":f64 = fma v") && printed.contains(":f32 = fma v"), "{printed}");
    assert!(printed.contains(":f64 = fmuladd v"), "{printed}");
    for vector in [":f64x2 = fma v", ":f64x2 = fmuladd v", ":f64x4 = fmuladd v", ":f32x8 = fma v"] {
        assert!(printed.contains(vector), "{vector}: {printed}");
    }
    assert!(!printed.contains("call @fma") && !printed.contains("vfmul"), "{printed}");
    // On AArch64, those of 16 bytes (NEON).
    let printed = ryvex_llvm::import(text, Arch::Aarch64).unwrap().to_string();
    assert!(printed.contains(":f64x2 = fmuladd v") && printed.contains(":f64x2 = fma v"), "{printed}");
}

/// The fast-math flag `contract`: an `fmul contract` read once, by an
/// `fadd contract` or `fsub contract` of its block, is one `fmuladd` with it
/// (`a * b - c` with `c` negated, `c - a * b` with `a` negated), of scalars
/// and of vectors, as LLVM's selection of instructions fuses them; not
/// without the flag on both, not a product read twice, nor one of another
/// block. The results are those of the interpreter, which computes
/// `fmuladd` as two operations, on products that are exact.
#[test]
fn contract_flags_fuse() {
    let text = r#"
define double @madd(double %a, double %b, double %c) {
  %t = fmul contract double %a, %b
  %r = fadd contract double %t, %c
  ret double %r
}

define double @msub(double %a, double %b, double %c) {
  %t = fmul fast double %a, %b
  %r = fsub fast double %t, %c
  ret double %r
}

define float @nmadd(float %a, float %b, float %c) {
  %t = fmul contract float %a, %b
  %r = fsub contract float %c, %t
  ret float %r
}

define <2 x double> @vmadd(<2 x double> %a, <2 x double> %b, <2 x double> %c) {
  %t = fmul contract <2 x double> %a, %b
  %r = fadd contract <2 x double> %c, %t
  ret <2 x double> %r
}

define <2 x double> @vmsub(<2 x double> %a, <2 x double> %b, <2 x double> %c) {
  %t = fmul contract <2 x double> %a, %b
  %r = fsub contract <2 x double> %t, %c
  ret <2 x double> %r
}

define double @unflagged(double %a, double %b, double %c) {
  %t = fmul contract double %a, %b
  %r = fadd double %t, %c
  ret double %r
}

define double @twice(double %a, double %b, double %c) {
  %t = fmul contract double %a, %b
  %s = fadd contract double %t, %c
  %r = fmul contract double %s, %t
  ret double %r
}

define double @apart(double %a, double %b, double %c) {
  %t = fmul contract double %a, %b
  br label %next
next:
  %r = fadd contract double %t, %c
  ret double %r
}

define i32 @main() {
  %m = call double @madd(double 2.0, double 3.0, double 1.0)
  %ok1 = fcmp oeq double %m, 7.0
  %s = call double @msub(double 2.0, double 3.0, double 1.0)
  %ok2 = fcmp oeq double %s, 5.0
  %n = call float @nmadd(float 2.0, float 3.0, float 1.0)
  %ok3 = fcmp oeq float %n, -5.0
  %v = call <2 x double> @vmadd(<2 x double> <double 2.0, double 4.0>, <2 x double> <double 3.0, double 0.5>, <2 x double> <double 1.0, double -1.0>)
  %v1 = extractelement <2 x double> %v, i64 1
  %ok4 = fcmp oeq double %v1, 1.0
  %w = call <2 x double> @vmsub(<2 x double> <double 2.0, double 4.0>, <2 x double> <double 3.0, double 0.5>, <2 x double> <double 1.0, double -1.0>)
  %w0 = extractelement <2 x double> %w, i64 0
  %ok5 = fcmp oeq double %w0, 5.0
  %t = call double @twice(double 2.0, double 3.0, double 1.0)
  %ok6 = fcmp oeq double %t, 42.0
  %a1 = and i1 %ok1, %ok2
  %a2 = and i1 %a1, %ok3
  %a3 = and i1 %a2, %ok4
  %a4 = and i1 %a3, %ok5
  %a5 = and i1 %a4, %ok6
  %r = zext i1 %a5 to i32
  ret i32 %r
}
"#;
    assert_eq!(run(text).1, 1);
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let body = |name: &str| m.functions.iter().find(|f| f.name == name).unwrap().to_string();
    for (name, fused) in [
        ("madd", ":f64 = fmuladd v"),
        ("msub", ":f64 = fmuladd v"),
        ("nmadd", ":f32 = fmuladd v"),
        ("vmadd", ":f64x2 = fmuladd v"),
        ("vmsub", ":f64x2 = fmuladd v"),
    ] {
        let f = body(name);
        assert!(f.contains(fused) && !f.contains("fmul v") && !f.contains("vfmul"), "{name}: {f}");
    }
    assert!(body("msub").contains("fneg") && body("nmadd").contains("fneg"));
    for name in ["unflagged", "twice", "apart"] {
        let f = body(name);
        assert!(!f.contains("fmuladd") && f.contains("fmul v"), "{name}: {f}");
    }
}

/// What a load or a store says of the alignment of its address: kept for
/// the accesses it makes that are less aligned than their size (the pieces
/// of a structure, at their offsets), as are the `align` of the pointers of
/// `llvm.memcpy` (1 without one); nothing for the others.
#[test]
fn alignments_of_loads_and_stores() {
    let text = r#"
target triple = "riscv64-unknown-linux-gnu"

%struct.P = type <{ i8, i32, double }>
@bytes = global [32 x i8] c"\01\02\03\04\05\06\07\08\11\12\13\14\15\16\17\18\21\22\23\24\25\26\27\28\31\32\33\34\35\36\37\38", align 8

define i32 @main() {
  %p = getelementptr inbounds i8, ptr @bytes, i64 1
  %i = load i32, ptr %p, align 1
  %q = getelementptr inbounds i8, ptr @bytes, i64 2
  %l = load i64, ptr %q, align 2
  %s = load %struct.P, ptr %p, align 1
  %w = load i32, ptr @bytes, align 4
  %r = getelementptr inbounds i8, ptr @bytes, i64 17
  store i32 %i, ptr %r, align 1
  %t = getelementptr inbounds i8, ptr @bytes, i64 21
  call void @llvm.memcpy.p0.p0.i64(ptr %t, ptr align 2 %q, i64 8, i1 false)
  %d = extractvalue %struct.P %s, 2
  %x = fptosi double %d to i32
  %l32 = trunc i64 %l to i32
  %a = add i32 %i, %l32
  %b = add i32 %a, %w
  %c = add i32 %b, %x
  %e = getelementptr inbounds i8, ptr @bytes, i64 24
  %y = load i32, ptr %e, align 4
  %z = add i32 %c, %y
  ret i32 %z
}

declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
"#;
    let m = ryvex_llvm::import(text, Arch::Riscv64).unwrap_or_else(|e| panic!("import: {e}"));
    verify::module(&m).unwrap();
    let f = m.function("main").unwrap();
    let mut said = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        let (t, store) = match *f.inst(v) {
            ryvex_ir::Inst::Load(..) => (f.value_type(v), false),
            ryvex_ir::Inst::Store(x, ..) => (f.value_type(x), true),
            _ => continue,
        };
        said.push((store, t.to_string(), f.align(v).unwrap_or(0)));
    }
    let want: Vec<(bool, String, u32)> = [
        (false, "i32", 1),
        (false, "i64", 2),
        // The members of the packed structure: the byte, an `i32` at 1, a
        // `double` at 5.
        (false, "i8", 0),
        (false, "i32", 1),
        (false, "f64", 1),
        (false, "i32", 0),
        (true, "i32", 1),
        // `llvm.memcpy`: its loads are aligned to 2, its store to 1.
        (false, "i64", 2),
        (true, "i64", 1),
        (false, "i32", 0),
    ]
    .into_iter()
    .map(|(s, t, a)| (s, t.to_string(), a))
    .collect();
    assert_eq!(said, want, "{f}");
    // Each address is a multiple of what its access says (the interpreter
    // checks it), and the result is the bytes'.
    let out = interp::run_in(ryvex_ir::DataLayout::LP64, &m, "main", &[], 10_000).unwrap();
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    assert_eq!(interp::run_in(ryvex_ir::DataLayout::LP64, &opt, "main", &[], 10_000).unwrap().code, out.code);
}

/// The lanes of the loads and stores under a mask say the alignment the
/// call gives when it is below the size of an element: as an `i32`
/// argument, or as the `align` of the pointer in newer versions of LLVM.
#[test]
fn lanes_under_a_mask_say_their_alignment() {
    let text = r#"
target triple = "riscv64-unknown-linux-gnu"

@bytes = global [64 x i8] zeroinitializer, align 8

declare <4 x i32> @llvm.masked.load.v4i32.p0(ptr, i32, <4 x i1>, <4 x i32>)
declare void @llvm.masked.store.v4i32.p0(<4 x i32>, ptr, i32, <4 x i1>)

define i32 @main() {
  %p = getelementptr inbounds i8, ptr @bytes, i64 1
  %q = getelementptr inbounds i8, ptr @bytes, i64 32
  %a = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr %p, i32 1, <4 x i1> <i1 true, i1 false, i1 true, i1 true>, <4 x i32> zeroinitializer)
  call void @llvm.masked.store.v4i32.p0(<4 x i32> %a, ptr align 1 %p, <4 x i1> <i1 true, i1 true, i1 false, i1 true>)
  %b = call <4 x i32> @llvm.masked.load.v4i32.p0(ptr %q, i32 4, <4 x i1> <i1 true, i1 true, i1 true, i1 true>, <4 x i32> zeroinitializer)
  %x = extractelement <4 x i32> %b, i64 3
  ret i32 %x
}
"#;
    let m = ryvex_llvm::import(text, Arch::Riscv64).unwrap_or_else(|e| panic!("import: {e}"));
    verify::module(&m).unwrap();
    let f = m.function("main").unwrap();
    let mut said = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if matches!(f.inst(v), ryvex_ir::Inst::Load(..) | ryvex_ir::Inst::Store(..)) {
            said.push(f.align(v).unwrap_or(0));
        }
    }
    // Three lanes read at 1, three written at 1, four read at 4.
    assert_eq!(said, [1, 1, 1, 1, 1, 1, 0, 0, 0, 0], "{f}");
    assert_eq!(interp::run_in(ryvex_ir::DataLayout::LP64, &m, "main", &[], 10_000).unwrap().code, 0);
}

/// A call of memcpy, memmove or memset by name says the least `align` of
/// its pointers, nothing when one has none; the copies the optimizer makes
/// of it heed that alignment.
#[test]
fn alignments_of_calls_of_memcpy() {
    let text = r#"
target triple = "riscv64-unknown-linux-gnu"

@bytes = global [64 x i8] zeroinitializer, align 8

define i32 @main() {
  %a = getelementptr inbounds i8, ptr @bytes, i64 8
  %b = getelementptr inbounds i8, ptr @bytes, i64 36
  %c = getelementptr inbounds i8, ptr @bytes, i64 49
  call ptr @memset(ptr align 8 %a, i32 7, i64 16)
  call ptr @memcpy(ptr align 4 %b, ptr align 8 %a, i64 12)
  call ptr @memmove(ptr %c, ptr align 8 %a, i64 9)
  %x = load i32, ptr %b, align 4
  %y = load i8, ptr %c, align 1
  %z = zext i8 %y to i32
  %r = add i32 %x, %z
  ret i32 %r
}

declare ptr @memcpy(ptr, ptr, i64)
declare ptr @memmove(ptr, ptr, i64)
declare ptr @memset(ptr, i32, i64)
"#;
    let m = ryvex_llvm::import(text, Arch::Riscv64).unwrap_or_else(|e| panic!("import: {e}"));
    verify::module(&m).unwrap();
    let f = m.function("main").unwrap();
    let said: Vec<(String, Option<u32>)> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|&v| match f.inst(v) {
            ryvex_ir::Inst::Call(name, ..) => Some((name.clone(), f.call_align(v))),
            _ => None,
        })
        .collect();
    let want = [("memset", Some(8)), ("memcpy", Some(4)), ("memmove", None)];
    assert_eq!(said, want.map(|(n, a)| (n.to_string(), a)), "{f}");
    let printed = m.to_string();
    assert!(printed.contains("align 4\n") && printed.contains("align 8\n"), "{printed}");
    let out = interp::run_in(ryvex_ir::DataLayout::LP64, &m, "main", &[], 10_000).unwrap();
    assert_eq!(out.code, 0x0707_0707 + 7);
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    assert_eq!(interp::run_in(ryvex_ir::DataLayout::LP64, &opt, "main", &[], 10_000).unwrap().code, out.code);
}

/// `nsw` and `nuw` of `add`, `sub`, `mul` and `shl` come through, on the
/// integers of a type of the IR of their width; an `i1` or an `i24`,
/// computed in a wider type, wraps there, and drops them.
#[test]
fn flags_of_wrapping_come_through() {
    let text = "define i32 @f(i32 %x, i32 %y, i24 %z) {
entry:
  %a = add nsw i32 %x, %y
  %b = sub nuw nsw i32 %a, 1
  %c = mul nuw i32 %b, 3
  %d = shl nsw i32 %c, 2
  %e = add i32 %d, %x
  %w = add nsw i24 %z, 1
  %wz = zext i24 %w to i32
  %r = add nsw i32 %e, %wz
  ret i32 %r
}

define i32 @main() {
entry:
  %r = call i32 @f(i32 5, i32 7, i24 9)
  ret i32 %r
}
";
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let f = m.function("f").unwrap().to_string();
    for op in ["= add nsw ", "= sub nuw nsw ", "= mul nuw ", "= shl nsw "] {
        assert!(f.contains(op), "{op} in\n{f}");
    }
    assert_eq!(f.matches(" nsw ").count() + f.matches(" nuw ").count(), 6, "{f}");
    // ((5 + 7 - 1) * 3 << 2) + 5 + 10
    assert_eq!(run(text).1, 147);
}

/// The arithmetic of the indices of `getelementptr inbounds` (or `nusw`)
/// promises `nsw`, that of `nuw` promises `nuw`: the product of each index
/// by the size of its element, and the sum of the offsets chosen when the
/// program runs while no constant offset came before them. A plain
/// `getelementptr` promises nothing.
#[test]
fn indices_of_getelementptr_inbounds_do_not_wrap() {
    let text = "%struct.S = type { i32, [3 x i32] }

@grid = global [4 x [3 x i32]] zeroinitializer, align 4
@recs = global [2 x %struct.S] zeroinitializer, align 4

define i32 @at(i64 %i, i64 %j, i32 %k) {
entry:
  %p = getelementptr inbounds [4 x [3 x i32]], ptr @grid, i64 0, i64 %i, i64 %j
  store i32 7, ptr %p, align 4
  %q = getelementptr nuw [4 x [3 x i32]], ptr @grid, i64 0, i64 %i, i32 %k
  %a = load i32, ptr %q, align 4
  %r = getelementptr inbounds [2 x %struct.S], ptr @recs, i64 0, i64 %i, i32 1, i64 %j
  store i32 %a, ptr %r, align 4
  %s = getelementptr [4 x [3 x i32]], ptr @grid, i64 0, i64 %j, i64 %i
  %b = load i32, ptr %s, align 4
  %c = load i32, ptr %r, align 4
  %d = add i32 %b, %c
  ret i32 %d
}

define i32 @main() {
entry:
  %r = call i32 @at(i64 1, i64 2, i32 2)
  ret i32 %r
}
";
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    let f = m.function("at").unwrap().to_string();
    // @grid[i][j]: `mul nsw` by 12, `shl nsw` by 2 and their `add nsw`;
    // @grid[i][k] (`nuw`): `mul nuw`, `shl nuw`, `add nuw`, that of the
    // address too; @recs[i].f[j]:
    // `mul nsw` by 16 and `shl nsw`, their sum after the offset of the
    // field without a flag; @grid[j][i]: nothing.
    assert_eq!(f.matches("= mul nsw ").count() + f.matches("= shl nsw ").count(), 4, "{f}");
    assert_eq!(f.matches("= add nsw ").count(), 1, "{f}");
    assert_eq!(f.matches(" nuw ").count(), 4, "{f}");
    assert_eq!(f.matches(" nsw ").count() + f.matches(" nuw ").count(), 9, "{f}");
    // grid[1][2] = 7, then grid[1][2] (7) into recs[1].f[2], read back
    // beside grid[2][1] (0).
    assert_eq!(run(text).1, 7);
}

/// `freeze` of an operation that wraps in spite of its `nsw` is one number
/// for all its readers, whatever way the operation comes to it: at each
/// turn of these loops, the 32 bits of the counter, which passes `INT_MAX`
/// on the last one, extended, plus 2^31 is a number of 32 bits, whose top 4
/// bits are 15, 15, then 0 as the sum wraps. Read as the exact sum, the
/// last would be 16. The value frozen is the counter itself, a sum of it, a
/// selection, what a slot, a function called or its caller gives, a lane of
/// a vector, the address a `getelementptr` computes.
#[test]
fn a_frozen_operation_loses_its_promises() {
    let program = |helpers: &str, body: &str| {
        format!(
            "@cell = internal global i32 0
{helpers}
define i64 @f(i32 noundef %s, i32 noundef %k) noinline {{
entry:
  br label %loop
loop:
  %i = phi i32 [ %s, %entry ], [ %n, %loop ]
  %t = phi i32 [ 0, %entry ], [ %t1, %loop ]
  %h = phi i64 [ 0, %entry ], [ %h1, %loop ]
  %n = add nsw i32 %i, 1
{body}
  %y = add i64 %x, 2147483648
  %z = lshr i64 %y, 28
  %h0 = mul i64 %h, 100
  %h1 = add i64 %h0, %z
  %t1 = add i32 %t, 1
  %c = icmp slt i32 %t1, %k
  br i1 %c, label %loop, label %out
out:
  ret i64 %h1
}}
define i32 @main() {{
  %r = call i64 @f(i32 2147483645, i32 3)
  %t = trunc i64 %r to i32
  ret i32 %t
}}
"
        )
    };
    let wide = "  %fr = freeze i32 %m\n  %x = sext i32 %fr to i64";
    let cases: [(&str, &str, String); 8] = [
        ("itself", "", "  %fr = freeze i32 %n\n  %x = sext i32 %fr to i64".into()),
        ("a sum", "", format!("  %n0 = add nsw i32 %n, 7\n  %m = add i32 %n0, -7\n{wide}")),
        ("a selection", "", format!("  %q = icmp eq i32 %t, 9\n  %m = select i1 %q, i32 5, i32 %n\n{wide}")),
        ("memory", "", format!("  store i32 %n, ptr @cell\n  %m = load i32, ptr @cell\n{wide}")),
        (
            "a result",
            "define internal i32 @g(i32 %a) {\n  %b = add nsw i32 %a, 1\n  ret i32 %b\n}",
            format!("  %m = call i32 @g(i32 %i)\n{wide}"),
        ),
        (
            "an argument",
            "define internal i64 @g(i32 %m) {\n  %fr = freeze i32 %m\n  %x = sext i32 %fr to i64\n  ret i64 %x\n}",
            "  %x = call i64 @g(i32 %n)".into(),
        ),
        (
            "a vector",
            "",
            "  %v0 = insertelement <4 x i32> zeroinitializer, i32 %n, i64 1\n  %v = freeze <4 x i32> %v0
  %fr = extractelement <4 x i32> %v, i64 1\n  %x = sext i32 %fr to i64"
                .into(),
        ),
        (
            "an offset",
            "",
            "  %w = sext i32 %n to i64\n  %p = getelementptr inbounds i8, ptr null, i64 %w\n  %fr = freeze ptr %p
  %x = ptrtoint ptr %fr to i64"
                .into(),
        ),
    ];
    for (name, helpers, body) in &cases {
        let text = program(helpers, body);
        let m = ryvex_llvm::import(&text, Arch::X86_64).unwrap_or_else(|e| panic!("{name}: {e}\n{text}"));
        let f = m.function("f").unwrap().to_string();
        assert!(!f.contains(" nsw "), "{name}:\n{f}");
        assert_eq!(run(&text).1, 151500, "{name}");
    }
    // What does not reach a `freeze` keeps its promises.
    let text = program("", "  %a = add nsw i32 %t, 3\n  %fr = freeze i32 %a\n  %x = sext i32 %n to i64");
    let f = ryvex_llvm::import(&text, Arch::X86_64).unwrap().function("f").unwrap().to_string();
    assert_eq!(f.matches(" nsw ").count(), 1, "{f}");
}

/// The comparison of a frozen counter, made on 64 bits, and the index
/// computed from its 32 bits agree: the index is never past the table.
#[test]
fn a_frozen_counter_is_compared_as_it_is_read() {
    let text = "@t = global [8 x i64] [i64 1, i64 2, i64 3, i64 4, i64 5, i64 6, i64 7, i64 8]
@a = global [16 x i64] zeroinitializer
define i64 @f(i32 noundef %s, i32 noundef %k, i64 %b) noinline {
entry:
  br label %loop
loop:
  %i = phi i32 [ %s, %entry ], [ %n, %loop ]
  %j = phi i32 [ 0, %entry ], [ %t1, %loop ]
  %h = phi i64 [ 0, %entry ], [ %h1, %loop ]
  %e = sext i32 %i to i64
  %e1 = sub i64 %e, %b
  %p = getelementptr i64, ptr @a, i64 %e1
  store i64 %e, ptr %p
  %n = add nsw i32 %i, 1
  %fr = freeze i32 %n
  %neg = icmp slt i32 %fr, 0
  %top = lshr i32 %fr, 28
  %ix = select i1 %neg, i32 0, i32 %top
  %ixw = zext i32 %ix to i64
  %q = getelementptr i64, ptr @t, i64 %ixw
  %v = load i64, ptr %q
  %h0 = mul i64 %h, 10
  %h1 = add i64 %h0, %v
  %t1 = add i32 %j, 1
  %c = icmp slt i32 %t1, %k
  br i1 %c, label %loop, label %out
out:
  ret i64 %h1
}
define i32 @main() {
  %r = call i64 @f(i32 2147483645, i32 3, i64 2147483645)
  %t = trunc i64 %r to i32
  ret i32 %t
}
";
    assert_eq!(run(text).1, 881);
}

/// A `bitcast` between a vector and an `i128` keeps the bytes: the first
/// element is the low half on a little-endian target and the high one on a
/// big-endian one, which is also the first doubleword of the result there.
#[test]
fn a_vector_cast_to_an_integer_keeps_its_bytes() {
    let body = "define i128 @f(i64 %a, i64 %b) {\n\
                  %v = insertelement <2 x i64> poison, i64 %a, i64 0\n\
                  %w = insertelement <2 x i64> %v, i64 %b, i64 1\n\
                  %r = bitcast <2 x i64> %w to i128\n\
                  ret i128 %r\n}\n\
                define i64 @g(i128 %x) {\n\
                  %v = bitcast i128 %x to <2 x i64>\n\
                  %r = extractelement <2 x i64> %v, i64 0\n\
                  ret i64 %r\n}\n";
    let le = "target datalayout = \"e-m:e-Fn32-i64:64-i128:128-n32:64-S128-v256:256:256-v512:512:512\"\n\
              target triple = \"powerpc64le-unknown-linux-gnu\"\n";
    let be = "target datalayout = \"E-m:e-Fi64-i64:64-i128:128-n32:64-S128-v256:256:256-v512:512:512\"\n\
              target triple = \"powerpc64-unknown-linux-gnu\"\n";
    for (head, arch) in [(le, Arch::Ppc64le), (be, Arch::Ppc64)] {
        let mut m = ryvex_llvm::import(&format!("{head}{body}"), arch).unwrap();
        verify::module(&m).unwrap();
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        for (name, want) in [("f", &[0, 1][..]), ("g", &[0])] {
            let f = m.function(name).unwrap();
            let ryvex_ir::Term::Ret(values) = &f.blocks[0].term else { panic!("{f}") };
            let extra = f.insts.iter().filter_map(|i| match &i.inst {
                ryvex_ir::Inst::RetExtra(_, v) => Some(*v),
                _ => None,
            });
            let params: Vec<_> = values
                .iter()
                .copied()
                .chain(extra)
                .map(|v| match f.inst(v) {
                    ryvex_ir::Inst::Param(n) => *n,
                    other => panic!("{arch:?} {name}: {other:?} in\n{f}"),
                })
                .collect();
            assert_eq!(params, want, "{arch:?} {name}:\n{f}");
        }
    }
}

/// PowerPC64 ELFv2: past the 13 float registers a `float` goes where its
/// doubleword is, which the importer cannot say once a structure of two
/// floats has taken one doubleword for both: refused, not misplaced.
#[test]
fn floats_past_the_registers_after_a_pair_are_refused_on_ppc64le() {
    let head = "target datalayout = \"e-m:e-Fn32-i64:64-i128:128-n32:64-S128-v256:256:256-v512:512:512\"\n\
                target triple = \"powerpc64le-unknown-linux-gnu\"\n";
    let define = |first: &str, doubles: usize| {
        let rest: String = (0..doubles).map(|i| format!(", double %d{i}")).collect();
        format!("{head}define void @f({first} %p{rest}) {{\n  ret void\n}}\n")
    };
    let call = |doubles: usize| {
        let types = ", double".repeat(doubles);
        let given = ", double 1.0".repeat(doubles);
        format!(
            "{head}declare void @f([2 x float]{types})\ndefine void @g([2 x float] %p) {{\n  \
             call void @f([2 x float] %p{given})\n  ret void\n}}\n"
        )
    };
    for text in [define("[2 x float]", 11), define("double", 14), call(11)] {
        verify::module(&ryvex_llvm::import(&text, Arch::Ppc64le).unwrap()).unwrap();
    }
    for text in [define("[2 x float]", 12), call(12)] {
        let e = ryvex_llvm::import(&text, Arch::Ppc64le).expect_err("imported");
        assert!(e.message.contains("more than 13 floats with a structure of floats"), "{e}");
    }
}

/// The alignment of a stack object is kept or refused, never lowered; that
/// of a global is the one asked for.
#[test]
fn large_alignments_are_kept_or_refused() {
    let of = |align: u32| {
        format!(
            "@g = global i32 1, align 65536\ndeclare void @use(ptr)\ndefine void @f() {{\n  \
             %a = alloca i32, align {align}\n  call void @use(ptr %a)\n  ret void\n}}\n"
        )
    };
    let m = ryvex_llvm::import(&of(4096), Arch::X86_64).unwrap();
    assert_eq!(m.data.iter().find(|d| d.name == "g").unwrap().align, 65536);
    let f = m.function("f").unwrap();
    let slots: Vec<u32> = (f.blocks.iter().flat_map(|b| &b.insts))
        .filter_map(|&v| match f.inst(v) {
            ryvex_ir::Inst::Slot { align, .. } => Some(*align),
            _ => None,
        })
        .collect();
    assert_eq!(slots, [4096]);
    let e = error(&of(8192));
    assert!(e.message.contains("a stack object aligned to 8192 bytes is not supported: at most 4096"), "{e}");
}

/// Runs `main` as [`run`] and returns what it returns, after what it calls.
fn value(text: &str) -> i64 {
    run(text).1
}

/// What clang's programs return for operations on integers of odd widths,
/// each given here with the value clang computes.
#[test]
fn integers_of_odd_widths() {
    // The overflow of a product of 40 bits, whose operands are negative.
    let smul = |a: &str, b: &str| {
        value(&format!(
            "declare {{ i40, i1 }} @llvm.smul.with.overflow.i40(i40, i40)\n\
             define i32 @t(i40 %a, i40 %b) noinline {{\n  \
             %r = call {{ i40, i1 }} @llvm.smul.with.overflow.i40(i40 %a, i40 %b)\n  \
             %v = extractvalue {{ i40, i1 }} %r, 0\n  %o = extractvalue {{ i40, i1 }} %r, 1\n  \
             %w = trunc i40 %v to i8\n  %x = zext i8 %w to i32\n  %f = zext i1 %o to i32\n  \
             %s = shl i32 %f, 8\n  %z = or i32 %s, %x\n  ret i32 %z\n}}\n\
             define i32 @main() {{\n  %r = call i32 @t(i40 {a}, i40 {b})\n  ret i32 %r\n}}\n"
        ))
    };
    assert_eq!(smul("-1", "3"), 0xfd);
    assert_eq!(smul("-549755813888", "1"), 0);
    assert_eq!(smul("-549755813888", "-1"), 0x100);
    assert_eq!(smul("1048576", "524288"), 0x100);
    assert_eq!(smul("-1048576", "524288"), 0);
    assert_eq!(smul("549755813887", "549755813887"), 0x101);
    // Conversions that saturate to 24 bits, and a signed one of 40.
    let sat = |op: &str, ty: &str, x: &str, want: &str| {
        value(&format!(
            "declare {ty} @llvm.{op}.sat.{ty}.f64(double)\ndefine i32 @t(double %d) noinline {{\n  \
             %a = call {ty} @llvm.{op}.sat.{ty}.f64(double %d)\n  %b = icmp eq {ty} %a, {want}\n  \
             %r = zext i1 %b to i32\n  ret i32 %r\n}}\n\
             define i32 @main() {{\n  %r = call i32 @t(double {x})\n  ret i32 %r\n}}\n"
        ))
    };
    for (op, ty, x, want) in [
        ("fptosi", "i24", "1.0e9", "8388607"),
        ("fptosi", "i24", "-1.0e9", "-8388608"),
        ("fptosi", "i24", "1.0e30", "8388607"),
        ("fptosi", "i24", "-5.5", "-5"),
        ("fptosi", "i24", "0x7FF8000000000000", "0"),
        ("fptosi", "i40", "-1.0e30", "-549755813888"),
        ("fptoui", "i24", "1.0e9", "16777215"),
        ("fptoui", "i24", "-3.0", "0"),
        ("fptoui", "i24", "77.0", "77"),
        ("fptoui", "i1", "9.0", "true"),
        ("fptosi", "i32", "1.0e10", "2147483647"),
    ] {
        assert_eq!(sat(op, ty, x, want), 1, "{op} {x} to {ty}");
    }
    // The bytes above the 128th bit of a constant, of code and of data.
    for (constant, at, want) in [("-1", 24, 255), ("-2", 0, 254), ("-2", 31, 255), ("7", 16, 0), ("7", 0, 7)] {
        let text = format!(
            "@g = global i256 {constant}\ndefine void @t(ptr %q) noinline {{\n  store i256 {constant}, ptr %q\n  \
             ret void\n}}\ndefine i32 @main() {{\n  %q = alloca i256\n  call void @t(ptr %q)\n  \
             %w = getelementptr i8, ptr %q, i64 {at}\n  %x = load i8, ptr %w\n  \
             %h = getelementptr i8, ptr @g, i64 {at}\n  %y = load i8, ptr %h\n  %same = icmp eq i8 %x, %y\n  \
             %z = zext i8 %x to i32\n  %r = select i1 %same, i32 %z, i32 1000\n  ret i32 %r\n}}\n"
        );
        assert_eq!(value(&text), want, "byte {at} of i256 {constant}");
    }
}

/// Vectors: an index of an element is a number without sign, the operations
/// that tell their overflow give a vector of flags, and one of booleans is
/// the bits of a float.
#[test]
fn elements_of_vectors() {
    let text = "define internal i32 @t(<256 x i8> %v, i8 %i) noinline {
  %a = extractelement <256 x i8> %v, i8 %i
  %w = insertelement <256 x i8> %v, i8 5, i8 %i
  %b = extractelement <256 x i8> %w, i32 200
  %c = add i8 %a, %b
  %r = zext i8 %c to i32
  ret i32 %r
}
define i32 @main() {
  %v = insertelement <256 x i8> zeroinitializer, i8 7, i32 200
  %r = call i32 @t(<256 x i8> %v, i8 200)
  ret i32 %r
}
";
    assert_eq!(value(text), 12);
    let text = "declare { <2 x i32>, <2 x i1> } @llvm.uadd.with.overflow.v2i32(<2 x i32>, <2 x i32>)
define i32 @t(i32 %x, i32 %y) noinline {
  %a = insertelement <2 x i32> poison, i32 %x, i32 0
  %b = insertelement <2 x i32> %a, i32 %y, i32 1
  %r = call { <2 x i32>, <2 x i1> } @llvm.uadd.with.overflow.v2i32(<2 x i32> %b, <2 x i32> %b)
  %v = extractvalue { <2 x i32>, <2 x i1> } %r, 0
  %o = extractvalue { <2 x i32>, <2 x i1> } %r, 1
  %v1 = extractelement <2 x i32> %v, i32 1
  %o0 = extractelement <2 x i1> %o, i32 0
  %o1 = extractelement <2 x i1> %o, i32 1
  %z0 = zext i1 %o0 to i32
  %z1 = select i1 %o1, i32 20, i32 0
  %s = add i32 %z0, %z1
  %u = add i32 %s, %v1
  ret i32 %u
}
define i32 @main() {
  %r = call i32 @t(i32 -2, i32 50)
  ret i32 %r
}
";
    assert_eq!(value(text), 101);
    let text = "define internal float @t(<32 x i1> %v) noinline {
  %r = bitcast <32 x i1> %v to float
  ret float %r
}
define i32 @main() {
  %b = bitcast float 1.5 to <32 x i1>
  %f = call float @t(<32 x i1> %b)
  %m = fmul float %f, 10.0
  %r = fptosi float %m to i32
  ret i32 %r
}
";
    assert_eq!(value(text), 15);
    // Without padding between them in memory, as LLVM has them: refused.
    let (ty, item) = ("<4 x i24>", "i24 1, i24 2, i24 3, i24 4");
    for text in [
        format!("define internal void @t(ptr %q, {ty} %v) {{\n  store {ty} %v, ptr %q\n  ret void\n}}\n"),
        format!("@h = global {ty} <{item}>\n"),
        format!("@h = global {{ i8, {ty} }} {{ i8 1, {ty} <{item}> }}\n"),
    ] {
        let e = error(&text);
        assert!(e.message.contains("vectors of i24 in memory are not supported"), "{e}");
    }
}

/// A table of distances from itself to other objects, read by an ordinary
/// load and by `llvm.load.relative`.
#[test]
fn a_table_of_distances_is_kept() {
    let text = "@s = private constant [2 x i8] c\"b\\00\"
@u = private constant [2 x i8] c\"c\\00\"
@t = private constant [2 x i32] [i32 trunc (i64 sub (i64 ptrtoint (ptr @s to i64), i64 ptrtoint (ptr @t to i64)) to i32), i32 trunc (i64 sub (i64 ptrtoint (ptr @u to i64), i64 ptrtoint (ptr @t to i64)) to i32)]
declare ptr @llvm.load.relative.i64(ptr, i64)
define i32 @plain(i64 %i) noinline {
  %g = getelementptr i32, ptr @t, i64 %i
  %o = load i32, ptr %g
  %x = sext i32 %o to i64
  %q = getelementptr i8, ptr @t, i64 %x
  %c = load i8, ptr %q
  %z = zext i8 %c to i32
  ret i32 %z
}
define i32 @relative(i64 %i) noinline {
  %k = shl i64 %i, 2
  %q = call ptr @llvm.load.relative.i64(ptr @t, i64 %k)
  %c = load i8, ptr %q
  %z = zext i8 %c to i32
  ret i32 %z
}
define i32 @main() {
  %a = call i32 @plain(i64 0)
  %b = call i32 @relative(i64 1)
  %r = sub i32 %b, %a
  %s = mul i32 %r, 100
  %u = add i32 %s, %a
  ret i32 %u
}
";
    assert_eq!(value(text), 198);
}

/// The conventions of a call other than those of C that RYVEX has are
/// refused, not ignored; those where the callee keeps more registers can be
/// called, and defined where every caller is of the module.
#[test]
fn other_conventions_are_refused() {
    for convention in ["x86_vectorcallcc", "aarch64_vector_pcs", "cc 10", "preserve_nonecc", "ghccc"] {
        let e = error(&format!("define {convention} void @f() {{\n  ret void\n}}\n"));
        assert!(e.message.contains(&format!("functions `{convention}` are not supported")), "{e}");
        let call = format!(
            "declare {convention} void @f()\ndefine void @g() {{\n  call {convention} void @f()\n  ret void\n}}\n"
        );
        let e = error(&call);
        assert!(e.message.contains(&format!("calls `{convention}` are not supported")), "{e}");
    }
    let e = error("define preserve_mostcc void @f() {\n  ret void\n}\n");
    assert!(e.message.contains("functions `preserve_mostcc` are not supported"), "{e}");
    let text = "declare preserve_mostcc void @out()
define internal preserve_mostcc i32 @f(i32 %x) noinline {
  %r = add i32 %x, 1
  ret i32 %r
}
define fastcc i32 @h() {
  call preserve_mostcc void @out()
  %r = call preserve_mostcc i32 @f(i32 4)
  ret i32 %r
}
";
    ryvex_llvm::import(text, Arch::X86_64).unwrap();
}

/// `win64cc` and `x86_64_sysvcc` on x86-64: the convention of the function and
/// of the call in the IR where all that is passed is a scalar, else refused.
#[test]
fn the_two_conventions_of_x86_64() {
    let text = "define internal win64cc i64 @w(i32 %a, double %b, ptr %c) noinline {
  %x = sext i32 %a to i64
  %y = fptosi double %b to i64
  %r = add i64 %x, %y
  ret i64 %r
}
define internal x86_64_sysvcc i32 @s(i32 %a) noinline {
  ret i32 %a
}
define i32 @main() {
  %r = call win64cc i64 @w(i32 4, double 2.0, ptr null)
  %p = select i1 true, ptr @w, ptr null
  %q = call win64cc i64 %p(i32 5, double 3.0, ptr null)
  %s = call x86_64_sysvcc i32 @s(i32 7)
  %t = add i64 %r, %q
  %u = trunc i64 %t to i32
  %v = add i32 %u, %s
  ret i32 %v
}
";
    assert_eq!(value(text), 21);
    let ir = ryvex_llvm::import(text, Arch::X86_64).unwrap().to_string();
    assert!(ir.contains("win64 fn @w(") && ir.contains(" = win64call @w(") && ir.contains(" = win64call_ind "), "{ir}");
    assert!(!ir.contains("sysv"), "the convention of the target is that of C: {ir}");
    for (params, ret) in
        [("<4 x i32> %a", "void"), ("", "i128"), ("ptr byval(i64) %a", "void"), ("i32 %a, ...", "void")]
    {
        let zero = if ret == "void" { "" } else { " 0" };
        let e = error(&format!("define win64cc {ret} @f({params}) {{\n  ret {ret}{zero}\n}}\n"));
        assert!(e.message.contains("functions `win64cc`"), "{e}");
    }
    let e = error(
        "define void @f(<4 x i32> %a) {\n  call win64cc void @g(<4 x i32> %a)\n  ret void\n}\ndeclare void @g(<4 x i32>)\n",
    );
    assert!(e.message.contains("calls `win64cc` are not supported"), "{e}");
}

/// Vectors that LLVM passes in vector registers and RYVEX by its elements
/// are refused where the other side is of another module; so is a vector of
/// 32 bytes returned by a function made for AVX in a module that is not, and
/// a structure aligned to 32 given to another module.
#[test]
fn values_two_modules_would_not_pass_alike_are_refused() {
    let linux = "target triple = \"x86_64-unknown-linux-gnu\"\n";
    let split = |linkage: &str, ty: &str| {
        format!(
            "{linux}define {linkage} float @f({ty} %a, float %b) noinline {{\n  ret float %b\n}}\n\
                 define float @g({ty} %a) {{\n  ret float 1.0\n}}\n"
        )
    };
    let e = error(&split("internal", "<3 x float>"));
    assert!(e.message.contains("@g: an argument of type <3 x float> shared with another module"), "{e}");
    let ours = "define internal float @f(<3 x float> %a, float %b) noinline {\n  ret float %b\n}\n\
                define float @g(float %b) {\n  %r = call float @f(<3 x float> zeroinitializer, float %b)\n  \
                ret float %r\n}\n";
    ryvex_llvm::import(&format!("{linux}{ours}"), Arch::X86_64).unwrap();
    let call =
        "declare void @o(<3 x i32>)\ndefine void @g() {\n  call void @o(<3 x i32> zeroinitializer)\n  ret void\n}\n";
    let e = error(&format!("{linux}{call}"));
    assert!(e.message.contains("an argument of type <3 x i32> shared with another module"), "{e}");
    ryvex_llvm::import(&format!("{linux}{}", split("internal", "<4 x float>")), Arch::X86_64).unwrap();
    let avx = format!(
        "{linux}define <8 x float> @mk() #0 {{\n  ret <8 x float> zeroinitializer\n}}\n\
         define i32 @base() {{\n  ret i32 0\n}}\nattributes #0 = {{ \"target-features\"=\"+avx\" }}\n"
    );
    let e = error(&avx);
    assert!(e.message.contains("@mk: a vector of 32 bytes returned by a function made for AVX"), "{e}");
    let over = format!(
        "{linux}%struct.w = type {{ [4 x i64] }}\ndeclare void @o(ptr byval(%struct.w) align 32)\n\
         define void @g(ptr %p) {{\n  call void @o(ptr byval(%struct.w) align 32 %p)\n  ret void\n}}\n"
    );
    let e = error(&over);
    assert!(e.message.contains("a structure aligned to more than 16 bytes passed by value"), "{e}");
}

/// The module and the text of its function `name`.
fn imported(text: &str) -> ryvex_ir::Module {
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap_or_else(|e| panic!("import: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("verify: {e}\n{m}"));
    m
}

/// An explicit instantiation is a COMDAT section on Windows, where linkers
/// refuse two weak definitions, and stays when nothing names it.
#[test]
fn an_explicit_instantiation_is_one_section_on_windows() {
    use ryvex_codegen::{Os, Target};
    use ryvex_ir::Linkage;
    let text = r#"
$variable = comdat any
$function = comdat any
@variable = weak_odr global i32 3, comdat
define weak_odr i32 @function(i32 %x) comdat {
  ret i32 %x
}
"#;
    for (os, linkage) in [(Os::Windows, Linkage::Once), (Os::Linux, Linkage::Weak)] {
        let target = Target::new(ryvex_codegen::Arch::X86_64, os);
        let mut m = ryvex_llvm::import_for(text, target).unwrap().module;
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        let definitions: Vec<_> = m.definitions().collect();
        assert_eq!(definitions, [("function", linkage), ("variable", linkage)], "{os:?}");
    }
}

#[test]
fn the_alignment_of_a_function() {
    let m = imported(
        "define dso_local i32 @f() #0 align 64 {\n  ret i32 1\n}\n\ndefine i32 @g() {\n  ret i32 2\n}\n\n\
         attributes #0 = { noinline }\n",
    );
    let align = |name: &str| m.function(name).unwrap().code_align;
    assert_eq!((align("f"), align("g")), (64, 0));
}

#[test]
fn linkages_aliases_sections_and_symbols_that_may_be_absent() {
    use ryvex_ir::Linkage;
    let text = r#"
$inline = comdat any
@inline = linkonce_odr dso_local constant i32 5, comdat, align 4
@any = linkonce global i32 1
@weak_one = weak hidden global i32 2
@instance = weak_odr global [2 x i32] [i32 3, i32 4], align 4
@tentative = common global i32 0
@kept = linkonce_odr global i32 8
@only = internal global i32 9
@also = internal global i32 10
@llvm.used = appending global [2 x ptr] [ptr @kept, ptr @only], section "llvm.metadata"
@llvm.compiler.used = appending global [2 x ptr] [ptr @only, ptr @also], section "llvm.metadata"
@mine = internal global i32 6, section "records", align 4
@absent_data = extern_weak global i32
@table = global [3 x ptr] [ptr @absent, ptr @second, ptr @weak_name], section ".init_array.7"

@second = alias i32, getelementptr inbounds ([2 x i32], ptr @instance, i64 0, i64 1)
@of_f = alias i32 (i32), ptr @f
@of_of_f = hidden alias i32 (i32), ptr @of_f
@weak_name = weak alias i32 (i32), ptr @f

declare extern_weak i32 @absent(i32)
declare hidden i32 @elsewhere()

define i32 @f(i32 %x) section ".text.hot" {
  %r = mul i32 %x, 3
  ret i32 %r
}
define linkonce_odr i32 @once(i32 %x) comdat {
  ret i32 %x
}
define i32 @main() {
  %a = call i32 @of_of_f(i32 4)
  %b = call i32 @weak_name(i32 5)
  br i1 icmp ne (ptr @absent, ptr null), label %there, label %not
there:
  %c = call i32 @absent(i32 1)
  br label %not
not:
  %d = phi i32 [ 1, %0 ], [ %c, %there ]
  %e = load i32, ptr @second
  %n = icmp eq ptr @absent_data, null
  %z = zext i1 %n to i32
  %s = add i32 %a, %b
  %t = add i32 %s, %d
  %u = add i32 %t, %e
  %v = add i32 %u, %z
  ret i32 %v
}
"#;
    // 12 + 15 + 1 + 4 + 1.
    assert_eq!(run(text).1, 33);
    let m = imported(text);
    let linkage = |name: &str| m.definitions().find(|d| d.0 == name).unwrap_or_else(|| panic!("{name}")).1;
    for name in ["inline", "once", "kept"] {
        assert_eq!(linkage(name), Linkage::Once, "{name}");
    }
    let used: Vec<(&str, bool)> = m.used.iter().map(|u| (u.symbol.as_str(), u.retain)).collect();
    assert_eq!(used, [("also", false), ("kept", true), ("only", true)]);
    for name in ["any", "weak_one", "instance", "tentative", "weak_name"] {
        assert_eq!(linkage(name), Linkage::Weak, "{name}");
    }
    for name in ["table", "f", "main", "second", "of_f", "of_of_f"] {
        assert_eq!(linkage(name), Linkage::Export, "{name}");
    }
    assert_eq!(linkage("mine"), Linkage::Local);
    let target = |name: &str| m.alias(name).map(|a| (a.target.as_str(), a.offset)).unwrap();
    assert_eq!(target("second"), ("instance", 4));
    for name in ["of_f", "of_of_f", "weak_name"] {
        assert_eq!(target(name), ("f", 0), "{name}");
    }
    assert_eq!(m.weak_refs, ["absent", "absent_data"]);
    let section = |name: &str| m.data_object(name).unwrap().section.as_deref();
    assert_eq!((section("mine"), section("table")), (Some("records"), Some(".init_array.7")));
    assert_eq!(m.function("f").unwrap().section.as_deref(), Some(".text.hot"));
    let parsed = ryvex_llvm::parse(text).unwrap();
    assert_eq!(ryvex_llvm::hidden(&parsed), ["elsewhere", "of_of_f", "weak_one"]);
}

/// The address of a definition `available_externally` is that of the one of
/// another module, as this one takes it: only a function that is called and
/// no more has a copy.
#[test]
fn the_address_of_a_definition_of_another_module_is_its_own() {
    let m = imported(
        r#"
@table = available_externally constant [2 x i32] [i32 1, i32 2]
@pointer = global ptr @in_data
define available_externally i32 @called(i32 %x) {
  ret i32 %x
}
define available_externally i32 @taken(i32 %x) {
  ret i32 %x
}
define available_externally i32 @in_data(i32 %x) {
  ret i32 %x
}
define ptr @main() {
  %a = call i32 @called(i32 1)
  %b = call i32 @taken(i32 1)
  %c = load i32, ptr @table
  ret ptr @taken
}
"#,
    );
    assert_eq!(m.function("called").unwrap().linkage, ryvex_ir::Linkage::Local);
    assert!(!m.defines("taken") && !m.defines("in_data") && !m.defines("table"), "{m}");
    let main = m.function("main").unwrap().to_string();
    assert!(main.contains("call @taken(") && main.contains("addr @taken") && main.contains("addr @table"), "{main}");
}

/// Clang reads the guards of the thread-local variables of C++ by their
/// names, without `llvm.threadlocal.address`: those of the running thread all
/// the same.
#[test]
fn a_thread_local_variable_named_alone_is_that_of_the_thread() {
    let m = imported(
        r#"
@__tls_guard = internal thread_local global i8 0, align 1
@other = external thread_local global [4 x i32]
define i8 @main() {
  %a = load i8, ptr @__tls_guard, align 1
  store i8 1, ptr @__tls_guard, align 1
  store i32 1, ptr getelementptr inbounds ([4 x i32], ptr @other, i64 0, i64 2), align 4
  ret i8 %a
}
"#,
    );
    let main = m.function("main").unwrap().to_string();
    assert_eq!(main.matches("call @__ryvex_tls.__tls_guard()").count(), 2, "{main}");
    assert_eq!(main.matches("call @__ryvex_tls.other()").count(), 1, "{main}");
    assert!(!main.contains("addr @"), "{main}");
}

/// Another name of a thread-local variable is that of one too, wherever the
/// code reads it; where the library of the compiler keeps these variables, it
/// has no such name.
#[test]
fn an_alias_of_a_thread_local_variable_is_that_of_the_thread() {
    let text = r#"
@v = thread_local global [2 x i32] [i32 1, i32 2]
@name = thread_local alias i32, ptr @v
@second = weak thread_local alias i32, getelementptr ([2 x i32], ptr @v, i64 0, i64 1)
define i32 @main() {
  store i32 5, ptr @name, align 4
  %a = load i32, ptr @second, align 4
  ret i32 %a
}
"#;
    let main = imported(text).function("main").unwrap().to_string();
    assert!(main.contains("call @__ryvex_tls.name()") && main.contains("call @__ryvex_tls.second()"), "{main}");
    assert!(!main.contains("addr @"), "{main}");
    let e = error(&format!("{text}@p = global ptr @name\n"));
    assert!(e.message.contains("the address of the thread-local variable @name in its value"), "{e}");
    let old = ryvex_codegen::Target::android(Arch::X86_64, 21);
    let e = ryvex_llvm::import_for(text, old).err().unwrap();
    assert!(e.message.contains("an alias of a thread-local variable"), "{e}");
}

#[test]
fn what_no_object_says_of_a_symbol_is_refused() {
    let e = error("@a = alias i32, ptr @b\n@b = external global i32\n");
    assert!(e.message.contains("an alias of what the module does not define"), "{e}");
    let e = error("@t = extern_weak thread_local global i32\n");
    assert!(
        e.message.ends_with("may be absent (extern_weak) is not supported: its address would not be null then"),
        "{e}"
    );
    let e = error("@i = ifunc i32 (), ptr @r\ndefine ptr @r() {\n  ret ptr null\n}\n");
    assert!(e.message.contains("ifunc"), "{e}");
}

/// A volatile access is a call that the optimizer keeps, each time it is
/// written.
#[test]
fn volatile_accesses_stay() {
    let text = r#"
@v = global i32 1
@w = global i128 0
define i32 @main() {
  store volatile i32 5, ptr @v
  store volatile i32 6, ptr @v
  %a = load volatile i32, ptr @v
  %b = load volatile i32, ptr @v
  store volatile i128 7, ptr @w
  %c = load volatile i32, ptr @v, align 1
  call void @llvm.memset.p0.i64(ptr @v, i8 1, i64 4, i1 true)
  %d = load i32, ptr @v
  %s = add i32 %a, %c
  %t = add i32 %s, %d
  ret i32 %t
}
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
"#;
    assert_eq!(run(text).1, 0x0101_0101 + 12);
    let mut m = imported(text);
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    let main = m.function("main").unwrap().to_string();
    assert_eq!(main.matches("@volatile.store.i32(").count(), 2, "{main}");
    // The `memset`, of an address nothing says the alignment of.
    assert_eq!(main.matches("@volatile.store.i32.align1(").count(), 1, "{main}");
    assert_eq!(main.matches("@volatile.store.i64(").count(), 2, "{main}");
    assert_eq!(main.matches("@volatile.load.i32(").count(), 2, "{main}");
    assert_eq!(main.matches("@volatile.load.i32.align1(").count(), 1, "{main}");
}

/// Atomic operations are those of the backends, and what they have no
/// function for is refused.
#[test]
fn atomic_operations_are_calls() {
    let text = r#"
define i32 @f(ptr %p, i32 %x, ptr %q, i16 %h) {
  %a = load atomic i32, ptr %p acquire, align 4
  store atomic i32 %x, ptr %p release, align 4
  %b = atomicrmw add ptr %p, i32 %x monotonic, align 4
  %c = atomicrmw umax ptr %q, i16 %h seq_cst, align 2
  %d = cmpxchg weak ptr %p, i32 %a, i32 %x acq_rel monotonic, align 4
  fence syncscope("singlethread") seq_cst
  fence acquire
  fence seq_cst
  store atomic i32 %x, ptr %p seq_cst, align 4
  %e = extractvalue { i32, i1 } %d, 0
  ret i32 %e
}
"#;
    let f = imported(text).function("f").unwrap().to_string();
    for op in ["load_4", "put_4", "store_4", "add_4", "load_2", "cas_2", "cas_4", "fence", "order"] {
        assert!(f.contains(&format!("@__ryvex_atomic_{op}(")), "{op}: {f}");
    }
    // Those x86-64 has no instruction for are calls of libatomic.
    let body = |inst: &str| format!("define void @f(ptr %p) {{\n  {inst}\n  ret void\n}}\n");
    let calls = |inst: &str, function: &str| {
        let f = imported(&body(inst)).function("f").unwrap().to_string();
        assert!(f.contains(&format!("@{function}")), "{function}: {f}");
    };
    calls("%a = load atomic i128, ptr %p seq_cst, align 16", "__atomic_load");
    calls("%a = load atomic i32, ptr %p seq_cst, align 2", "__atomic_load");
    calls("%a = atomicrmw uinc_wrap ptr %p, i32 1 seq_cst, align 4", "__ryvex_atomic_cas_4");
}

/// The hint of a loop that waits on ARM, and `nop`: nothing to do. Those
/// that wait for an event or send one are refused.
#[test]
fn the_hints_of_arm() {
    for (arch, name) in [(Arch::Armv7, "arm"), (Arch::Aarch64, "aarch64")] {
        let import = |hint: u32| {
            let text = format!(
                "declare void @llvm.{name}.hint(i32)\ndefine void @f() {{\n  \
                 call void @llvm.{name}.hint(i32 {hint})\n  ret void\n}}\n"
            );
            ryvex_llvm::import(&text, arch).map(|_| ()).map_err(|e| e.to_string())
        };
        assert_eq!((import(0), import(1)), (Ok(()), Ok(())), "{name}");
        for hint in [2, 3, 4, 5] {
            assert!(import(hint).unwrap_err().contains(&format!("llvm.{name}.hint")), "{name} {hint}");
        }
    }
}

/// The intrinsics of funnel shifts, extremes and comparisons on integers of
/// two words, and the hint of a loop that waits, as rustc writes them.
#[test]
fn intrinsics_on_integers_of_two_words() {
    let run = |call: &str, word: u32| {
        let text = format!(
            "declare void @llvm.x86.sse2.pause()\n\
             define i64 @f(i128 %x, i128 %y, i128 %n) noinline {{\n  \
             call void @llvm.x86.sse2.pause()\n  {call}\n  %s = lshr i128 %r, {}\n  \
             %t = trunc i128 %s to i64\n  %u = and i64 %t, 4294967295\n  ret i64 %u\n}}\n\
             define i64 @main() {{\n  %r = call i64 @f(i128 {X}, i128 {Y}, i128 197)\n  ret i64 %r\n}}\n",
            32 * word
        );
        run(&text).1 as u32
    };
    const X: i128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
    const Y: i128 = -0x0f1e_2d3c_4b5a_6978_8796_a5b4_c3d2_e1f0;
    // 197 is 69 modulo 128.
    let left = (X << 69) | (Y as u128 >> 59) as i128;
    let right = (X << 59) | (Y as u128 >> 69) as i128;
    let two = |name: &str| format!("%r = call i128 @llvm.{name}.i128(i128 %x, i128 %y)");
    let three = |name: &str, n: &str| format!("%r = call i128 @llvm.{name}.i128(i128 %x, i128 %y, i128 {n})");
    for (call, want) in [
        (three("fshl", "%n"), left),
        (three("fshr", "%n"), right),
        (three("fshl", "128"), X),
        (three("fshr", "0"), Y),
        (two("smax"), X),
        (two("smin"), Y),
        (two("umax"), Y),
        (two("umin"), X),
        ("%r = call i128 @llvm.scmp.i128.i128(i128 %x, i128 %y)".into(), 1),
        ("%r = call i128 @llvm.ucmp.i128.i128(i128 %x, i128 %y)".into(), -1),
        ("%r = call i128 @llvm.scmp.i128.i128(i128 %x, i128 %x)".into(), 0),
    ] {
        for word in 0..4 {
            assert_eq!(run(&call, word), (want >> (32 * word)) as u32, "{call}, word {word}");
        }
    }
}

/// The code clang writes for the address of a virtual function in the ABI
/// of Microsoft, which gives on the arguments it does not know.
#[test]
fn variable_arguments_given_on_are_refused() {
    let e = error(
        "define void @f(ptr %this, ...) {\n  %v = load ptr, ptr %this\n  \
         musttail call void (ptr, ...) %v(ptr %this, ...)\n  ret void\n}\n",
    );
    assert_eq!(e.line, 3);
    assert!(e.message.contains("gives the variable arguments of its function"), "{}", e.message);
}

/// An intrinsic without an argument that RYVEX does not have is refused by
/// its name.
#[test]
fn an_intrinsic_without_an_argument_is_refused_by_its_name() {
    let e = error("define i32 @f() {\n  %r = call i32 @llvm.x86.xtest()\n  ret i32 %r\n}\n");
    assert!(e.message.contains("the intrinsic @llvm.x86.xtest is not supported"), "{}", e.message);
}

/// A module with a table of `count` objects local to it, the last of which
/// holds the two labels of `main`; what `main` does with the pointer `%o` it
/// reads there is `then`.
fn labels_in_a_large_table(count: usize, then: &str) -> String {
    let mut text = String::from("declare void @elsewhere(ptr)\n");
    for i in 0..count - 1 {
        text += &format!("@o{i} = internal global [2 x ptr] [ptr null, ptr @o{}]\n", (i * 7 + 3) % count);
    }
    text += &format!(
        "@o{} = internal global [2 x ptr] [ptr blockaddress(@main, %one), ptr blockaddress(@main, %two)]\n",
        count - 1
    );
    let names: Vec<String> = (0..count).map(|i| format!("ptr @o{i}")).collect();
    text += &format!("@table = internal global [{count} x ptr] [{}]\n", names.join(", "));
    text += &format!("define i32 @main() {{\n  %last = load i64, ptr @index\n  %at = getelementptr [{count} x ptr], ");
    text += &format!("ptr @table, i64 0, i64 %last\n  %o = load ptr, ptr %at\n{then}\n  ");
    text += "%p = getelementptr [2 x ptr], ptr %o, i64 0, i64 1\n  %l = load ptr, ptr %p\n  ";
    text += "indirectbr ptr %l, [label %one, label %two]\none:\n  ret i32 1\ntwo:\n  ret i32 2\n}\n";
    text + &format!("@index = internal global i64 {}\n", count - 1)
}

/// The objects a value may point to are followed as one past some number of
/// them: the labels one of them holds are found all the same, and refused
/// where they leave the module.
#[test]
fn labels_are_followed_through_large_tables() {
    for count in [3, 60, 64, 65, 66, 300, 3000] {
        assert_eq!(run(&labels_in_a_large_table(count, "")).1, 2, "{count}");
        for then in [
            "  call void @elsewhere(ptr %o)",
            "  %q = load ptr, ptr %o\n  call void @elsewhere(ptr %q)",
            "  %n = getelementptr [2 x ptr], ptr %o, i64 0, i64 1\n  %q = load ptr, ptr %n\n  store ptr %q, ptr @out",
            "  store ptr %o, ptr @out",
            "  store ptr @table, ptr @out",
        ] {
            let e = error(&format!("@out = global ptr null\n{}", labels_in_a_large_table(count, then)));
            assert!(e.message.contains("a label that leaves the module"), "{count} {then}: {e}");
        }
        // What the module gives away beside the table is not the labels.
        let beside = "  %x = alloca ptr\n  store ptr @given, ptr %x\n  %y = load ptr, ptr %x\n  store ptr %y, ptr @out";
        let text = format!(
            "@out = global ptr null\n@given = internal global i32 0\n{}",
            labels_in_a_large_table(count, beside)
        );
        assert_eq!(run(&text).1, 2, "{count}");
    }
}

/// Labels in the constants of any instruction: compared where they are, and
/// refused where a pointer made from a number leads them out of sight.
#[test]
fn labels_in_constants_and_through_numbers() {
    let compared = |cond: &str, other: &str| {
        run(&format!(
            "define i32 @main() {{
entry:
  br i1 icmp {cond} (ptr blockaddress(@main, %a), ptr {other}), label %a, label %b
a:
  ret i32 1
b:
  ret i32 2
}}"
        ))
        .1
    };
    assert_eq!(compared("eq", "blockaddress(@main, %a)"), 1);
    assert_eq!(compared("eq", "blockaddress(@main, %b)"), 2);
    assert_eq!(compared("ne", "null"), 1);

    for place in ["getelementptr i8, ptr null, i64 %n", "getelementptr i8, ptr %other, i64 %n"] {
        let e = error(&format!(
            "define i32 @main() {{
entry:
  %x = alloca ptr, align 8
  %other = alloca ptr, align 8
  %n = ptrtoint ptr %x to i64
  %q = {place}
  store ptr blockaddress(@main, %a), ptr %q, align 8
  %v = load i64, ptr %x, align 8
  %s = lshr i64 %v, 4
  %t = trunc i64 %s to i32
  ret i32 %t
a:
  ret i32 7
}}"
        ));
        assert!(e.message.contains("the address of a label"), "{e}");
    }
}

/// Types and constants one in the other go as deep as a program may have
/// them; deeper, or a structure that holds itself, is refused.
#[test]
fn what_is_nested_too_deep_is_refused() {
    let main = "define i64 @main() {\n  ret i64 7\n}\n";
    let array = |n: usize| format!("@a = global {}i32{} zeroinitializer\n{main}", "[1 x ".repeat(n), "]".repeat(n));
    let named = |n: usize| {
        let each: String = (0..n).map(|i| format!("%t{} = type {{ %t{i} }}\n", i + 1)).collect();
        format!("%t0 = type {{ i32 }}\n{each}@a = global %t{n} zeroinitializer\n{main}")
    };
    let sum = |n: usize| format!("@a = global i64 {}1{}\n{main}", "add (i64 ".repeat(n), ", i64 1)".repeat(n));
    assert_eq!(run(&array(100)).1, 7);
    assert_eq!(run(&named(400)).1, 7);
    assert_eq!(run(&sum(20)).1, 7);
    let itself = "%t = type { %t }\n@a = global %t zeroinitializer\n".to_owned() + main;
    let each_other =
        "%t = type { %u, i32 }\n%u = type { [2 x %t] }\n@a = global %t zeroinitializer\n".to_owned() + main;
    for text in [array(10_000), named(10_000), sum(10_000), itself, each_other] {
        let e = error(&text).to_string();
        assert!(e.contains("nested too deep"), "{e}");
    }
    // A pointer to itself is no structure in itself.
    let list = "%t = type { ptr, i32 }\n@a = global %t { ptr @a, i32 1 }\n".to_owned() + main;
    assert_eq!(run(&list).1, 7);
}

/// What a function of two `half`s gives, both read from memory so that the
/// importer cannot know them: `body` computes `%r` from `%a` and `%b`.
fn half(a: u16, b: u16, declares: &str, body: &str) -> u16 {
    let text = format!(
        "@a = global i16 {a}\n@b = global i16 {b}\n{declares}\ndefine i32 @main() {{\n  \
         %a = load volatile half, ptr @a\n  %b = load volatile half, ptr @b\n  {body}\n  \
         %bits = bitcast half %r to i16\n  %w = zext i16 %bits to i32\n  ret i32 %w\n}}\n"
    );
    value(&text) as u16
}

/// `half`: its constants in their three forms, arithmetic rounded to 16
/// bits after each operation, comparisons, conversions rounded once, and
/// what is done on the bits alone.
#[test]
fn floats_of_16_bits() {
    let op = |a, b, op: &str| half(a, b, "", &format!("%r = {op}"));
    // 1, 2, 1 / 3, the largest, the smallest.
    assert_eq!(op(0x3c00, 0x4000, "fadd half %a, %b"), 0x4200);
    assert_eq!(op(0x3c00, 0x4200, "fdiv half %a, %b"), 0x3555);
    assert_eq!(op(0x7bff, 0x4000, "fmul half %a, %b"), 0x7c00);
    assert_eq!(op(0x7bff, 0x5000, "fadd half %a, %b"), 0x7c00);
    assert_eq!(op(0x7bff, 0x4bff, "fadd half %a, %b"), 0x7bff);
    assert_eq!(op(0x0001, 0x3800, "fmul half %a, %b"), 0);
    assert_eq!(op(0x0003, 0x3800, "fmul half %a, %b"), 2);
    // 5 % 3, by the `fmodf` of the C library, here one for this alone.
    let fmodf = "define float @fmodf(float %x, float %y) {\n  %z = fsub float %x, %y\n  ret float %z\n}";
    assert_eq!(half(0x4500, 0x4200, fmodf, "%r = frem half %a, %b"), 0x4000);
    assert_eq!(op(0x3c00, 0x3c00, "fsub half %a, %b"), 0);
    // A signaling NaN is left as it is by what only changes the sign.
    assert_eq!(op(0x7d01, 0, "fneg half %a"), 0xfd01);
    assert_eq!(op(0x4000, 0, "fadd half %a, 0xH3C00"), 0x4200);
    assert_eq!(op(0x4000, 0, "fadd half %a, f0x3C00"), 0x4200);
    assert_eq!(op(0x4000, 0, "fadd half %a, 1.0"), 0x4200);
    let choice = "%c = fcmp oeq half %a, %b\n  %r = select i1 %c, half -inf, half +snan(0x12)";
    assert_eq!([half(0, 0, "", choice), half(0, 0x3c00, "", choice)], [0xfc00, 0x7c12]);
    assert_eq!(op(0x4000, 0, "fadd half %a, 1.500000e+00"), 0x4300);
    let to = |a, b, body: &str| half(a, b, "", body);
    // -0 and 0 are equal, a NaN is not itself.
    let equal = "%c = fcmp oeq half %a, %b\n  %r = select i1 %c, half 0xH0001, half 0xH0002";
    assert_eq!([(0x8000, 0), (0x7e00, 0x7e00), (0x3c01, 0x3c00)].map(|(a, b)| to(a, b, equal)), [1, 2, 2]);
    let less = "%c = fcmp olt half %a, %b\n  %r = select i1 %c, half 0xH0001, half 0xH0002";
    assert_eq!([(0xc000, 0x3c00), (0x3c00, 0xc000), (0xc000, 0xbc00)].map(|(a, b)| to(a, b, less)), [1, 2, 1]);
    // 2049 / 2048 + 2^-40: through a `float` it would be a tie, rounded to
    // the even one.
    let once = "%d = fpext half %a to double\n  %e = fadd double %d, 0x3F50040000000000\n  \
                %f = fadd double %e, 0x3D70000000000000\n  %r = fptrunc double %f to half";
    assert_eq!(to(0x3c00, 0, once), 0x3c01);
    assert_eq!(to(0xc500, 0, "%i = fptosi half %a to i32\n  %r = sitofp i32 %i to half"), 0xc500);
    assert_eq!(to(0x7bff, 0, "%i = fptoui half %a to i64\n  %r = uitofp i64 %i to half"), 0x7bff);
    let integer = |n: &str| {
        to(
            0,
            0,
            &format!(
                "%i = bitcast half %a to i16\n  %w = zext i16 %i to i32\n  \
                                               %n = add i32 %w, {n}\n  %r = sitofp i32 %n to half"
            ),
        )
    };
    // The integers around the ties of 2049, 2051 and 65520.
    assert_eq!(
        ["2049", "2050", "2051", "65519", "65520", "-65520"].map(integer),
        [0x6800, 0x6801, 0x6802, 0x7bff, 0x7c00, 0xfc00]
    );
    // In aggregates and in vectors.
    let pair = "%s = insertvalue { half, i8, half } undef, half %a, 2\n  %r = extractvalue { half, i8, half } %s, 2";
    assert_eq!(to(0x1234, 0, pair), 0x1234);
    let vector = "%v = insertelement <4 x half> <half 0xH3C00, half 2.0, half 0xH4200, half 0xH4400>, half %a, i32 3\n  \
                  %w = fadd <4 x half> %v, splat (half 0xH3C00)\n  %n = fneg <4 x half> %w\n  \
                  %d = fpext <4 x half> %n to <4 x double>\n  %h = fptrunc <4 x double> %d to <4 x half>\n  \
                  %x = extractelement <4 x half> %h, i32 1\n  %y = extractelement <4 x half> %h, i32 3\n  \
                  %r = fmul half %x, %y";
    assert_eq!(to(0x4400, 0, vector), 0x4b80);
}

/// The intrinsics of `half`: those of its bits, a fused multiplication and
/// addition rounded once, and the others as they are for `float`.
#[test]
fn intrinsics_of_floats_of_16_bits() {
    let one = |name: &str, a| {
        let declare = format!("declare half @llvm.{name}.f16(half)");
        half(a, 0, &declare, &format!("%r = call half @llvm.{name}.f16(half %a)"))
    };
    let two = |name: &str, a, b| {
        let declare = format!("declare half @llvm.{name}.f16(half, half)");
        half(a, b, &declare, &format!("%r = call half @llvm.{name}.f16(half %a, half %b)"))
    };
    assert_eq!(one("fabs", 0xfd01), 0x7d01);
    assert_eq!(one("floor", 0xc100), 0xc200);
    assert_eq!(one("ceil", 0xc100), 0xc000);
    assert_eq!(one("trunc", 0xc100), 0xc000);
    assert_eq!(one("roundeven", 0x4100), 0x4000);
    assert_eq!(two("copysign", 0x3c00, 0xfe00), 0xbc00);
    assert_eq!(two("maxnum", 0x3c00, 0x7e00), 0x3c00);
    assert_eq!(two("minnum", 0x3c00, 0xc000), 0xc000);
    assert_eq!(two("maximum", 0x8000, 0x0000), 0x0000);
    // 1.0009765625^2 = 1 + 2^-9 + 2^-20: less what it is rounded to.
    let three = |name: &str| {
        let declare = format!("declare half @llvm.{name}.f16(half, half, half)");
        half(0x3c01, 0xbc02, &declare, &format!("%r = call half @llvm.{name}.f16(half %a, half %a, half %b)"))
    };
    assert_eq!((three("fma"), three("fmuladd")), (0x0010, 0));
    let class = |a, mask| {
        let body = format!(
            "%c = call i1 @llvm.is.fpclass.f16(half %a, i32 {mask})\n  \
                            %r = select i1 %c, half 0xH0001, half 0xH0000"
        );
        half(a, 0, "declare i1 @llvm.is.fpclass.f16(half, i32)", &body)
    };
    // Signaling, quiet, -infinity, a positive denormal, a normal number.
    let values = [0x7d01, 0x7e00, 0xfc00, 0x0001, 0x3c00];
    for (i, mask) in [1, 2, 4, 128, 256].into_iter().enumerate() {
        for (j, a) in values.into_iter().enumerate() {
            assert_eq!(class(a, mask), (i == j) as u16, "{a:x} {mask}");
        }
    }
    let sum = "%v = insertelement <4 x half> splat (half 0xH3C00), half %a, i32 2\n  \
               %r = call half @llvm.vector.reduce.fadd.v4f16(half 0xH8000, <4 x half> %v)";
    // 1 + 1 + 2048 is 2050, and one more 2051, which is a tie.
    assert_eq!(half(0x6800, 0, "declare half @llvm.vector.reduce.fadd.v4f16(half, <4 x half>)", sum), 0x6802);
    let old = "%f = fpext half %a to double\n  %i = call i16 @llvm.convert.to.fp16.f64(double %f)\n  \
               %g = call float @llvm.convert.from.fp16.f32(i16 %i)\n  %r = fptrunc float %g to half";
    let declares = "declare i16 @llvm.convert.to.fp16.f64(double)\ndeclare float @llvm.convert.from.fp16.f32(i16)";
    assert_eq!(half(0x3c01, 0, declares, old), 0x3c01);
}

/// Where RYVEX does not know how a `half` is passed as LLVM does.
#[test]
fn halves_that_are_refused() {
    let error = |triple: &str, arch, text: &str| {
        let text = format!("target triple = \"{triple}\"\n{text}\n");
        ryvex_llvm::import(&text, arch).err().map(|e| e.message).unwrap_or_default()
    };
    let identity = "define half @f(half %x) {\n  ret half %x\n}";
    for (triple, arch) in [
        ("s390x-unknown-linux-gnu", Arch::S390x),
        ("powerpc64le-unknown-linux-gnu", Arch::Ppc64le),
        ("sparc64-unknown-linux-gnu", Arch::Sparc64),
        ("mips64el-unknown-linux-gnuabi64", Arch::Mips64el),
    ] {
        let e = error(triple, arch, identity);
        assert!(e.contains("half"), "{triple}: {e:?}");
    }
    for (triple, arch) in [("i686-unknown-linux-gnu", Arch::I686), ("armv7-unknown-linux-gnueabihf", Arch::Armv7)] {
        assert_eq!(error(triple, arch, identity), "", "{triple}");
        // Each is an argument of its own; not so among results.
        assert_eq!(error(triple, arch, "define void @f({ half, i32 } %x) {\n  ret void\n}"), "", "{triple}");
        let e = error(triple, arch, "define { half, i32 } @f() {\n  ret { half, i32 } zeroinitializer\n}");
        assert!(e.contains("half"), "{triple}: {e:?}");
    }
    let x64 = "x86_64-unknown-linux-gnu";
    // The vectors that LLVM cuts in pieces.
    let vector = |n: usize| format!("define <{n} x half> @f(<{n} x half> %x) {{\n  ret <{n} x half> %x\n}}");
    for (triple, arch, known) in [
        (x64, Arch::X86_64, &[1, 2, 3, 4, 8][..]),
        ("aarch64-unknown-linux-gnu", Arch::Aarch64, &[4, 8]),
        ("riscv64-unknown-linux-gnu", Arch::Riscv64, &[]),
        ("loongarch64-unknown-linux-gnu", Arch::Loongarch64, &[]),
    ] {
        for n in 1..=16 {
            assert_eq!(error(triple, arch, &vector(n)).contains("half"), !known.contains(&n), "{triple}: {n}");
        }
    }
    // clang makes a `double` of a variable one, and gives 2 bytes of the stack
    // to one past the registers.
    let mac = ryvex_codegen::Target::new(Arch::Aarch64, ryvex_codegen::Os::Macos);
    let stack = "declare void @g([8 x double], half)\ndefine void @f(half %x) {\n  \
                 call void @g([8 x double] zeroinitializer, half %x)\n  ret void\n}\n";
    for text in
        ["declare void @g(...)\ndefine void @f(half %x) {\n  call void (...) @g(half %x)\n  ret void\n}\n", stack]
    {
        let text = format!("target triple = \"arm64-apple-macosx14.0.0\"\n{text}");
        let e = ryvex_llvm::import_for(&text, mac).map(|_| ()).expect_err("refused").message;
        assert!(e.contains("half") && e.contains("Apple"), "{e:?}");
    }
    let e = error(x64, Arch::X86_64, "define bfloat @f(bfloat %x) {\n  ret bfloat %x\n}");
    assert!(e.contains("bfloat"), "{e:?}");
    let e = error(x64, Arch::X86_64, "define swiftcc half @f(half %x) {\n  ret half %x\n}");
    assert!(e.contains("half"), "{e:?}");
}

/// The infinities and the NaNs as LLVM 23 writes them, in the constants of
/// each type and as operands, with those bits; what is no such constant is
/// refused.
#[test]
fn infinities_and_nans_by_their_names() {
    let forms = ["+inf", "-inf", "+qnan", "-qnan", "+nan(0x1234)", "-nan(0xABCDE)", "+snan(0x1)", "-snan(0x12345)"];
    let floats: [u32; 8] =
        [0x7f80_0000, 0xff80_0000, 0x7fc0_0000, 0xffc0_0000, 0x7fc0_1234, 0xffca_bcde, 0x7f80_0001, 0xff81_2345];
    let doubles: [u64; 8] = [
        0x7ff0 << 48,
        0xfff0 << 48,
        0x7ff8 << 48,
        0xfff8 << 48,
        0x7ff8_0000_0000_1234,
        0xfff8_0000_000a_bcde,
        0x7ff0_0000_0000_0001,
        0xfff0_0000_0001_2345,
    ];
    let mut text = String::from("define i32 @main() {\n");
    let mut last = "0".to_string();
    let mut globals = String::new();
    for (i, form) in forms.iter().enumerate() {
        globals += &format!("@f{i} = global float {form}\n@d{i} = global {{ i8, double }} {{ i8 1, double {form} }}\n");
        let ways = [
            ("a", format!("load volatile i32, ptr @f{i}"), "i32", floats[i] as u64),
            ("b", format!("bitcast float {form} to i32"), "i32", floats[i] as u64),
            ("c", format!("load volatile i64, ptr getelementptr (i8, ptr @d{i}, i64 8)"), "i64", doubles[i]),
            ("d", format!("bitcast double {form} to i64"), "i64", doubles[i]),
        ];
        for (k, (name, inst, ty, want)) in ways.into_iter().enumerate() {
            let bit = 4 * i + k;
            text += &format!("  %{name}{i} = {inst}\n  %{name}e{i} = icmp ne {ty} %{name}{i}, {want}\n");
            text += &format!("  %{name}z{i} = zext i1 %{name}e{i} to i32\n");
            text += &format!("  %{name}s{i} = shl i32 %{name}z{i}, {bit}\n");
            text += &format!("  %{name}o{i} = or i32 {last}, %{name}s{i}\n");
            last = format!("%{name}o{i}");
        }
    }
    text += &format!("  ret i32 {last}\n}}\n");
    assert_eq!(value(&(globals + &text)), 0, "the bits set are those of the constants that are wrong");
    for bad in ["+nan", "+snan(0x0)", "+snan(0x400000)", "+nan(0x400000)", "-infinity", "+nan(0x1", "+qnan(0x1)", "+x"]
    {
        let text = format!("@f = global float {bad}\ndefine i32 @main() {{\n  ret i32 0\n}}\n");
        let said =
            ryvex_llvm::import(&text, Arch::X86_64).err().unwrap_or_else(|| panic!("{bad} is taken")).to_string();
        assert!(said.contains("bad `"), "{bad}: {said}");
    }
    let text = "@f = global i32 +inf\ndefine i32 @main() {\n  ret i32 0\n}\n";
    assert!(ryvex_llvm::import(text, Arch::X86_64).is_err());
}

/// The bytes of a constant, on a target.
fn bytes(constant: &str, arch: Arch, layout: &str) -> Vec<u8> {
    let text = format!("target datalayout = \"{layout}\"\n@x = global {constant}\n");
    let m = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("import: {e}"));
    let x = m.data.iter().find(|d| d.name == "x").expect("@x");
    [x.bytes.clone(), vec![0; x.zeros as usize]].concat()
}

/// The bits of the last byte that an integer does not have are zero, also in
/// a negative one: a load, of LLVM or of RYVEX, counts on it.
#[test]
fn negative_constants_of_odd_widths() {
    let (little, big) = ("e-i64:64-i128:128", "E-i64:64-i128:128");
    let x86 = |c: &str| bytes(c, Arch::X86_64, little);
    assert_eq!(x86("i13 -2047"), [0x01, 0x18]);
    assert_eq!(x86("{ i3, i8 } { i3 -1, i8 -1 }"), [7, 0xff]);
    assert_eq!(x86("i33 -1"), [0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0]);
    assert_eq!(x86("i24 -2"), [0xfe, 0xff, 0xff, 0]);
    assert_eq!(x86("i100 -1")[12..], [0x0f, 0, 0, 0]);
    assert_eq!(x86("i132 -1")[15..18], [0xff, 0x0f, 0]);
    let s390x = |c: &str| bytes(c, Arch::S390x, big);
    assert_eq!(s390x("i13 -2047"), [0x18, 0x01]);
    assert_eq!(s390x("i33 -1"), [1, 0xff, 0xff, 0xff, 0xff, 0, 0, 0]);
}

/// `v128:64`, of s390x and of ARM, is the alignment of the vectors of 128
/// bits alone: one of 192 bits takes 32 bytes there too.
#[test]
fn vectors_wider_than_128_bits_in_memory() {
    let elements = "<double 1.0, double 1.0, double 1.0>, <3 x double> <double 2.0, double 2.0, double 2.0>";
    let array = format!("[2 x <3 x double>] [<3 x double> {elements}]");
    for (layout, arch) in [("E-i64:64-f128:64-v128:64", Arch::S390x), ("e-i64:64-i128:128", Arch::Riscv64)] {
        let array = bytes(&array, arch, layout);
        assert_eq!(array.len(), 64, "{}", arch.name());
        assert_eq!(array[24..32], [0; 8], "{}", arch.name());
        assert_ne!(array[32..40], [0; 8], "{}", arch.name());
    }
    let fields = "{ i8, <2 x i64> } { i8 1, <2 x i64> splat (i64 1) }";
    assert_eq!(bytes(fields, Arch::S390x, "E-i64:64-f128:64-v128:64").len(), 24);
    assert_eq!(bytes(fields, Arch::Riscv64, "e-i64:64-i128:128").len(), 32);
}

/// Values that LLVM passes in registers RYVEX does not know, or that its
/// callers and its callees do not pass alike, are refused between two
/// modules, and taken within one; the others are taken.
#[test]
fn values_passed_otherwise_than_llvm_are_refused() {
    use Arch::*;
    let result = |ty: &str, linkage: &str| {
        format!(
            "define {linkage} {ty} @g(ptr %p) {{\n  %x = load {ty}, ptr %p\n  ret {ty} %x\n}}\n\
             define void @f(ptr %p) {{\n  %x = call {ty} @g(ptr %p)\n  store {ty} %x, ptr %p\n  ret void\n}}\n"
        )
    };
    let argument = |ty: &str, linkage: &str| {
        format!(
            "define {linkage} void @g(ptr %p, {ty} %x) {{\n  store {ty} %x, ptr %p\n  ret void\n}}\n\
             define void @f(ptr %p) {{\n  %x = load {ty}, ptr %p\n  call void @g(ptr %p, {ty} %x)\n  ret void\n}}\n"
        )
    };
    let refused: &[(bool, &str, &[Arch])] = &[
        (true, "{ double, double }", &[I686]),
        (true, "{ float, float }", &[I686]),
        (true, "{ float, i32, float }", &[I686, Armv7]),
        (true, "i192", &[S390x]),
        (false, "i192", &[Aarch64, S390x, Armv7]),
        (false, "{ i64, i128 }", &[S390x, Riscv32]),
        (false, "[1 x i128]", &[Aarch64]),
        (false, "[3 x i16]", &[Ppc64le, Armv7]),
        (false, "[2 x { float, i64, float }]", &[Ppc64le]),
    ];
    for (of, ty, archs) in refused {
        for &arch in *archs {
            let text = if *of { result(ty, "") } else { argument(ty, "") };
            let e = ryvex_llvm::import(&text, arch).err().unwrap_or_else(|| panic!("{} takes {text}", arch.name()));
            assert!(e.message.contains("shared with another module"), "{e}");
            let text = if *of { result(ty, "internal") } else { argument(ty, "internal") };
            ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name()));
        }
    }
    let every =
        [I686, Armv7, S390x, Riscv32, X86_64, Aarch64, Riscv64, Loongarch64, Ppc64le, Mips64el, Mips64, Sparc64];
    let taken: &[(bool, &str, &[Arch])] = &[
        (true, "{ i32, i32 }", &every),
        (true, "{ i8, i64 }", &every),
        (true, "{ i32, float }", &every),
        (true, "i128", &every),
        (true, "{ i64, i64 }", &every),
        (true, "{ i64, i128 }", &every),
        (true, "{ i64, i64, i64 }", &every),
        (true, "[9 x i64]", &every),
        (true, "[9 x double]", &every[..11]),
        (true, "{ i64, double, double }", &every[1..]),
        (true, "{ double, double }", &every[1..]),
        (true, "{ float, float }", &every[1..]),
        (false, "i128", &every),
        (false, "i256", &[Riscv64, Loongarch64]),
        (false, "{ i64, i128 }", &every[4..]),
        (false, "[2 x i64]", &every),
        (false, "[2 x i32]", &[Aarch64, Riscv64, S390x, Armv7]),
        (false, "[4 x float]", &every),
        (false, "{ i64, double }", &every),
    ];
    for (of, ty, archs) in taken {
        for &arch in *archs {
            let text = if *of { result(ty, "") } else { argument(ty, "") };
            ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name()));
        }
    }
    let windows = ryvex_codegen::Target::new(X86_64, ryvex_codegen::Os::Windows);
    for ty in ["{ double, double }", "{ float, float }", "<2 x double>", "<4 x double>"] {
        ryvex_llvm::import_for(&result(ty, ""), windows).unwrap();
    }
    // LLVM gives a narrow integer of an aggregate 1 byte of the stack on
    // Apple Silicon without optimization, and 4 with it.
    let apple = ryvex_codegen::Target::new(Aarch64, ryvex_codegen::Os::Macos);
    for ty in ["{ i64, i8 }", "[3 x i16]", "{ { double, i1 }, i64 }"] {
        assert!(ryvex_llvm::import_for(&argument(ty, ""), apple).is_err(), "{ty}");
        ryvex_llvm::import_for(&argument(ty, "internal"), apple).unwrap();
        ryvex_llvm::import_for(&result(ty, ""), apple).unwrap();
    }
    for ty in ["i8", "{ i64, i32 }", "{ i64, i128 }", "[2 x i64]", "[4 x float]"] {
        ryvex_llvm::import_for(&argument(ty, ""), apple).unwrap();
    }
}

/// The signatures of the values that LLVM passes by their address, or
/// returns through memory that the caller gives: the same for a function of
/// the module and for one it shares.
#[test]
fn values_through_memory_have_their_address_in_the_signature() {
    use Arch::*;
    use ryvex_ir::Type::{self, F64, I32, I64, Ptr};
    let signature = |result: &str, arguments: &str, linkage: &str, arch| {
        let text = format!(
            "define {linkage} {result} @g({arguments}) {{\n  ret {result} zeroinitializer\n}}\n\
             define ptr @f() {{\n  ret ptr @g\n}}\n"
        );
        let m = ryvex_llvm::import(&text, arch).unwrap_or_else(|e| panic!("{}: {e}\n{text}", arch.name()));
        let g = m.function("g").unwrap();
        let results: Vec<Type> = g.ret.iter().chain(&g.extra_rets).copied().collect();
        (results, g.params.clone(), g.sret)
    };
    type Case<'a> = (Arch, &'a str, &'a str, &'a [Type], &'a [Type], bool);
    let cases: &[Case] = &[
        (S390x, "i128", "i128 %x, i64 %y", &[], &[Ptr, Ptr, I64], false),
        (Riscv64, "{ i64, i64, i64 }", "i192 %x, double %y", &[], &[Ptr, Ptr, F64], false),
        (Riscv64, "{ i64, i64 }", "i128 %x", &[I64, I64], &[I64, I64], false),
        (Aarch64, "[9 x i64]", "double %y", &[], &[Ptr, F64], true),
        (X86_64, "{ i64, i64, i64, i64 }", "i32 %y", &[Ptr], &[Ptr, I32], false),
        (I686, "i128", "i32 %y", &[Ptr], &[Ptr, I32], true),
        (Riscv32, "i128", "i128 %x", &[], &[Ptr, Ptr], false),
    ];
    for &(arch, result, arguments, results, params, sret) in cases {
        for linkage in ["", "internal"] {
            let got = signature(result, arguments, linkage, arch);
            assert_eq!(got, (results.to_vec(), params.to_vec(), sret), "{} {linkage} {result}", arch.name());
        }
    }
}

/// An empty statement does nothing, but the optimizer may not know what is in
/// the memory after it, nor drop the calls of a function that has it.
#[test]
fn an_empty_statement_keeps_its_effects() {
    let text = "define i32 @f(i32 %x) {\n  %s = alloca i32\n  store i32 %x, ptr %s\n  \
        call void asm sideeffect \"\", \"r,~{memory},~{dirflag}\"(ptr %s)\n  call void @probe(i32 1)\n  \
        %v = load i32, ptr %s\n  ret i32 %v\n}\n\
        define void @probe(i32 %id) noinline {\n  call void asm sideeffect \"\", \"r\"(i32 %id)\n  ret void\n}\n";
    for arch in [Arch::X86_64, Arch::Riscv64, Arch::Loongarch64] {
        let mut m = ryvex_llvm::import(text, arch).unwrap();
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        let ir = m.to_string();
        assert!(ir.contains("asm volatile memory \"\" [in r v") && ir.contains("asm volatile \"\" []"), "{ir}");
        assert!(ir.contains("call @probe(") && ir.contains(" = load v"), "{ir}");
    }
}

/// The address of a structure that x86-64 gives back in rax is the one of the
/// call before the return, when both are the same: the call can be a jump.
/// Not where the function asks for calls.
#[test]
fn a_structure_returned_by_the_last_call() {
    let text = "define void @f(ptr sret([4 x i64]) %out, i64 %x) {\n  \
        call void @g(ptr sret([4 x i64]) %out, i64 %x)\n  ret void\n}\n\
        define void @other(ptr sret([4 x i64]) %out, ptr %x) \"disable-tail-calls\"=\"true\" {\n  \
        call void @g(ptr sret([4 x i64]) %x, i64 1)\n  ret void\n}\n\
        declare void @g(ptr sret([4 x i64]), i64)\n";
    let mut m = ryvex_llvm::import(text, Arch::X86_64).unwrap();
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    let ir = m.to_string();
    assert!(
        ir.contains("fn @f(ptr, i64) -> ptr siblings {") && ir.contains("  v2:ptr = call @g(v0, v1)\n  ret v2\n"),
        "{ir}"
    );
    assert!(ir.contains("fn @other(ptr, ptr) -> ptr nosiblings {") && ir.contains("\n  ret v0\n"), "{ir}");
}

/// A function whose small integer is extended cannot leave by a call of one
/// that does not say so: it extends what that gives.
#[test]
fn an_integer_that_nothing_extended() {
    let text = "define signext i32 @f() {\n  %1 = call i32 @g()\n  ret i32 %1\n}\n\
        define signext i32 @same() {\n  %1 = call signext i32 @h()\n  ret i32 %1\n}\n\
        define i32 @plain() {\n  %1 = call i32 @g()\n  ret i32 %1\n}\n\
        declare i32 @g()\ndeclare signext i32 @h()\n";
    for arch in [Arch::Loongarch64, Arch::Aarch64] {
        let mut m = ryvex_llvm::import(text, arch).unwrap();
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        let leaves = |name| m.functions.iter().find(|f| f.name == name).unwrap().siblings;
        use ryvex_ir::Siblings::{May, Never};
        assert_eq!(["f", "same", "plain"].map(leaves), [Never, May, May], "{arch:?}");
    }
}

/// The functions that are assembly alone are not in the module, but in the
/// text joined to it.
#[test]
fn naked_functions_are_text() {
    let text = "@g = internal global i32 3\n\
        @other = alias i32 (i32), ptr @f\n\
        define linkonce_odr hidden i32 @f(i32 %0) naked section \".text.a\" align 32 {\n  \
        call void asm sideeffect \"movl $0, %eax; addl ${1}, %eax\", \"*m,i\"(ptr elementtype(i32) @g, i32 4)\n  \
        call void asm sideeffect inteldialect \"ret\", \"\"()\n  unreachable\n}\n\
        define i32 @h() {\n  %r = call i32 @f(i32 1)\n  ret i32 %r\n}\n";
    let module = ryvex_llvm::parse(text).unwrap();
    let target = ryvex_codegen::Target::new(Arch::X86_64, ryvex_codegen::Os::Linux);
    let got = ryvex_llvm::translate_for(&module, target).unwrap();
    let names: Vec<&str> = got.module.functions.iter().map(|f| &*f.name).collect();
    assert_eq!((names, got.module.aliases.len()), (vec!["h"], 0));
    assert!(got.module.used.iter().any(|u| u.symbol == "g"));
    let wanted = "\t.pushsection .text.a,\"axG\",@progbits,f,comdat\n\t.balign 32\n\t.weak f\n\t.type f, @function\n\
        \t.hidden f\n\t.globl other\n\t.type other, @function\nf:\n\t.cfi_startproc\n\
        \tmovl g(%rip), %eax; addl $4, %eax\n\t.intel_syntax noprefix\n\tret\n\t.att_syntax prefix\n\
        \t.cfi_endproc\n\t.size f, .-f\n\t.set other, f\n\t.popsection\n";
    assert_eq!(got.assembly, wanted);
    assert!(ryvex_llvm::import(text, Arch::X86_64).is_err());
    // The one of Crystal that goes from a fiber to another returns by itself.
    let text = "define void @\"*Fiber::swap<A(B), C>:Nil\"(ptr %a, ptr %b) naked {\n  \
        call void asm \"movq %rsp, (%rdi) // kept\\0A movq (%rsi), %rsp\", \"\"()\n  ret void\n}\n";
    let got = ryvex_llvm::translate_for(&ryvex_llvm::parse(text).unwrap(), target).unwrap();
    assert!(got.assembly.contains("movq (%rsi), %rsp\n\tret\n\t.cfi_endproc"), "{}", got.assembly);
    assert!(got.assembly.contains("\t.globl \"*Fiber::swap<A(B), C>:Nil\"\n"), "{}", got.assembly);
    let text = "define i32 @f() naked {\n  call void asm \"nop\", \"\"()\n  ret i32 1\n}\n";
    let said = ryvex_llvm::translate_for(&ryvex_llvm::parse(text).unwrap(), target).err().unwrap().to_string();
    assert!(said.contains("not assembly alone"), "{said}");
}

/// `"probe-stack"`, which rustc writes on every function.
#[test]
fn a_function_that_touches_its_pages() {
    let probes = |text: &str| ryvex_llvm::stack_probes(&ryvex_llvm::parse(text).unwrap());
    assert!(!probes("define void @f() {\n  ret void\n}\n"));
    assert!(probes("define void @f() \"probe-stack\"=\"inline-asm\" {\n  ret void\n}\n"));
}

/// `"zero-call-used-regs"`: all those that a function of the module asks
/// for, none where none does; the floats, which RYVEX does not make 0, are
/// an error and not left as they are in silence.
#[test]
fn the_registers_to_make_zero() {
    let which = |names: &[&str]| {
        let one = |(i, name): (usize, &&str)| {
            format!("define void @f{i}() \"zero-call-used-regs\"=\"{name}\" {{\n  ret void\n}}\n")
        };
        let text: String = names.iter().enumerate().map(one).collect();
        let module = ryvex_llvm::parse(&(text + "define void @g() {\n  ret void\n}\n")).unwrap();
        ryvex_llvm::zero_regs(&module).map(|w| w.map(|w| w.name())).map_err(|e| e.message)
    };
    assert_eq!(which(&[]), Ok(None));
    assert_eq!(which(&["used-gpr"]), Ok(Some("used-gpr")));
    assert_eq!(which(&["skip", "used-gpr-arg"]), Ok(Some("used-gpr-arg")));
    assert_eq!(which(&["used-gpr", "all-gpr-arg"]), Ok(Some("all-gpr")));
    assert!(which(&["all"]).unwrap_err().contains("general registers"));
}

/// The flags that clang writes for `-fcf-protection` and
/// `-mbranch-protection=`, on the systems of ELF, and the attribute of
/// `-fno-jump-tables`.
#[test]
fn what_the_processor_checks() {
    use ryvex_codegen::{Target, branch_protection::Protection};
    let made = |target: &str, flags: &[(&str, u32)]| {
        let mut text = String::from("define void @f() {\n  ret void\n}\n");
        let list: Vec<String> = (0..flags.len()).map(|i| format!("!{i}")).collect();
        text += &format!("!llvm.module.flags = !{{{}}}\n", list.join(", "));
        for (i, (name, value)) in flags.iter().enumerate() {
            text += &format!("!{i} = !{{i32 8, !\"{name}\", i32 {value}}}\n");
        }
        let module = ryvex_llvm::parse(&text).unwrap();
        ryvex_llvm::branch_protection(&module, Target::parse(target).unwrap()).map_err(|e| e.message)
    };
    let x86 = [("cf-protection-return", 1), ("cf-protection-branch", 1)];
    assert_eq!(made("x86_64-linux", &x86), Ok(Protection::of_x86("full").unwrap()));
    assert_eq!(made("i686-linux", &x86[1..]), Ok(Protection::of_x86("branch").unwrap()));
    assert_eq!(made("x86_64-windows", &x86), Ok(Protection::default()));
    assert_eq!(made("aarch64-linux", &x86), Ok(Protection::default()));
    let arm = [("branch-target-enforcement", 1), ("sign-return-address", 1), ("guarded-control-stack", 1)];
    assert_eq!(made("aarch64-linux", &arm), Protection::of_aarch64("standard"));
    assert_eq!(made("aarch64-linux", &[("branch-target-enforcement", 0)]), Ok(Protection::default()));
    let all = [("sign-return-address", 1), ("sign-return-address-all", 1)];
    assert_eq!(made("aarch64-linux", &all), Protection::of_aarch64("pac-ret+leaf"));
    let other = [("sign-return-address", 1), ("sign-return-address-with-bkey", 1)];
    assert!(made("aarch64-linux", &other).unwrap_err().contains("key B"));
    let tables = |text: &str| ryvex_llvm::jump_tables(&ryvex_llvm::parse(text).unwrap());
    assert!(tables("define void @f() {\n  ret void\n}\n"));
    assert!(!tables("define void @f() \"no-jump-tables\"=\"true\" {\n  ret void\n}\n"));
}

/// `noredzone` of one function, as the kernels in Rust have it, is for the
/// module.
#[test]
fn a_function_without_the_red_zone() {
    let zone = |text: &str| ryvex_llvm::red_zone(&ryvex_llvm::parse(text).unwrap());
    assert!(zone("define void @f() {\n  ret void\n}\ndeclare void @g() noredzone\n"));
    assert!(!zone("define void @f() #0 {\n  ret void\n}\nattributes #0 = { noredzone nounwind }\n"));
}

/// The functions that the processor calls: an entry that saves the registers
/// and goes back, on the architectures that have one.
#[test]
fn functions_the_processor_calls() {
    let frame = "ptr noundef byval([5 x i64]) align 8 %f";
    let x86 = |params: &str, attributes: &str| {
        format!("define hidden x86_intrcc void @f({params}) {attributes} {{\n  store i32 1, ptr %f\n  ret void\n}}\n")
    };
    let bare = "\"target-features\"=\"+x87,-sse,-sse2,+soft-float\"";
    let made = |text: &str, arch| {
        let target = ryvex_codegen::Target::new(arch, ryvex_codegen::Os::Linux);
        ryvex_llvm::translate_for(&ryvex_llvm::parse(text).unwrap(), target)
    };
    let assembly = |text: &str, arch| made(text, arch).unwrap().assembly;
    let plain = assembly(&x86(frame, bare), Arch::X86_64);
    assert!(plain.contains(".hidden f\n") && plain.contains("call f.handler\n"), "{plain}");
    assert!(plain.ends_with("\tiretq\n\t.cfi_endproc\n\t.size f, .-f\n\t.popsection\n"), "{plain}");
    let coded = assembly(&x86(&format!("{frame}, i64 %code"), bare), Arch::X86_64);
    assert!(coded.contains("movq 80(%rsp), %rsi\n\tleaq 88(%rsp), %rdi\n") && !plain.contains("%rsi\n\tleaq"));
    assert!(error(&x86(frame, "")).to_string().contains("would change the registers of SSE"));
    let said = error(&x86(&format!("{frame}, i32 %code"), bare)).to_string();
    assert!(said.contains("other parameters"), "{said}");

    let riscv = |mode: &str| format!("define void @f() \"interrupt\"=\"{mode}\" {{\n  ret void\n}}\n");
    assert!(assembly(&riscv("machine"), Arch::Riscv64).contains("\tmret\n"));
    assert!(assembly(&riscv("supervisor"), Arch::Riscv64).contains("\tsret\n"));
    for (mode, arch) in [("user", Arch::Riscv64), ("machine", Arch::Loongarch64)] {
        let said = made(&riscv(mode), arch).err().unwrap().to_string();
        assert!(said.contains("not supported"), "{said}");
    }
}

/// What the code of a function would need and RYVEX does not do is an error,
/// not code without it; so is an architecture that is none of its targets,
/// whatever the target asked.
#[test]
fn what_would_be_left_out_is_refused() {
    let refused = |text: &str| error(text).to_string();
    let body = "{\n  store i32 1, ptr null\n  ret void\n}\n";
    for (attributes, what) in [
        ("naked", "naked"),
        ("\"no_caller_saved_registers\"", "saves every register"),
        ("shadowcallstack", "second stack"),
        ("speculative_load_hardening", "loads are hardened"),
        ("\"zero-call-used-regs\"=\"all\"", "clears the registers"),
        ("\"instrument-function-entry-inlined\"=\"__cyg_profile_func_enter\"", "when it starts"),
        ("\"target-features\"=\"+sse2,+retpoline-indirect-calls\"", "speculation"),
    ] {
        let direct = refused(&format!("define void @f() {attributes} {body}"));
        let group = refused(&format!("define void @f() #0 {body}attributes #0 = {{ noinline {attributes} }}\n"));
        assert!(direct.contains("@f") && direct.contains(what), "{direct}");
        assert_eq!(direct, group);
    }
    let nothing = "\"zero-call-used-regs\"=\"skip\" \"patchable-function-entry\"=\"0\" \"fentry-call\"=\"false\"";
    assert!(ryvex_llvm::import(&format!("define void @f() {nothing} {body}"), Arch::X86_64).is_ok());
    let triple = |t: &str| format!("target triple = \"{t}\"\ndefine void @f() {body}");
    for t in ["hexagon-unknown-linux-musl", "aarch64_be-linux-gnu", "nvptx64-nvidia-cuda"] {
        let said = refused(&triple(t));
        assert!(said.contains(t) && said.contains("does not compile for"), "{said}");
    }
    for t in ["", "unknown-unknown-unknown", "x86_64-pc-linux-gnu"] {
        assert!(ryvex_llvm::import(&triple(t), Arch::X86_64).is_ok(), "{t}");
    }
}

/// What a function starts with for a tracer, where the backend writes it.
#[test]
fn what_a_function_starts_with() {
    use ryvex_codegen::{Os, Target};
    let entry = |words: &str, arch: Arch, os: Os| {
        let text = format!("define void @f() {words} {{\n  ret void\n}}\n");
        ryvex_llvm::import_for(&text, Target::new(arch, os))
            .map(|m| m.module.functions[0].entry)
            .map_err(|e| e.to_string())
    };
    let room = "\"patchable-function-entry\"=\"3\" \"patchable-function-prefix\"=\"2\"";
    let call = "\"fentry-call\"=\"true\"";
    let made = |before, after, fentry| Ok(ryvex_ir::Entry { before, after, fentry });
    assert_eq!(entry(room, Arch::X86_64, Os::Linux), made(2, 3, false));
    assert_eq!(entry(room, Arch::Aarch64, Os::Linux), made(2, 3, false));
    assert_eq!(entry(call, Arch::X86_64, Os::Linux), made(0, 0, true));
    let no = "\"patchable-function-entry\"=\"0\" \"fentry-call\"=\"false\"";
    assert_eq!(entry(no, Arch::Riscv64, Os::Linux), made(0, 0, false));
    for (words, arch, os, what) in [
        (room, Arch::Riscv64, Os::Linux, "room at its entry"),
        (room, Arch::X86_64, Os::Windows, "room at its entry"),
        (room, Arch::Aarch64, Os::Macos, "room at its entry"),
        (call, Arch::Aarch64, Os::Linux, "__fentry__"),
        ("\"patchable-function-entry\"=\"many\"", Arch::X86_64, Os::Linux, "many"),
    ] {
        let said = entry(words, arch, os).unwrap_err();
        assert!(said.contains("@f") && said.contains(what), "{said}");
    }
}

/// The functions of other modules that no call gives variable arguments.
#[test]
fn functions_without_variable_arguments() {
    let m = imported(
        "declare i32 @printf(ptr, ...)
declare i32 @puts(ptr)
declare i32 @both(i32)
define internal i32 @in(i32 %x) {
  ret i32 %x
}
define i32 @f(ptr %p) {
  %a = call i32 (ptr, ...) @printf(ptr %p, i32 1)
  %b = call i32 @puts(ptr %p)
  %c = call i32 @both(i32 %b)
  %d = call i32 (i32, ...) @both(i32 %c, i32 %a)
  %e = call i32 @in(i32 %d)
  ret i32 %e
}
",
    );
    assert_eq!(m.fixed, ["puts"]);
}

/// clang 21 writes a structure of seven halves by two registers of four
/// (`va_arg` on x86-64 at -O0): its object has the room.
#[test]
fn structures_of_halves_have_room_for_registers() {
    let m = imported(
        "%struct.h7 = type { [7 x half] }
%struct.s7 = type { [7 x i16] }
declare void @g(ptr, ptr, ptr)
define void @f(<4 x half> %a, <4 x half> %b) {
  %1 = alloca %struct.h7, align 2
  %2 = alloca %struct.s7, align 2
  %3 = alloca half, align 2
  %4 = getelementptr { <4 x half>, <4 x half> }, ptr %1, i32 0, i32 1
  store <4 x half> %b, ptr %4, align 2
  call void @g(ptr %1, ptr %2, ptr %3)
  ret void
}
",
    );
    let f = m.function("f").unwrap();
    let slots = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match f.inst(v) {
        ryvex_ir::Inst::Slot { size, .. } => Some(*size),
        _ => None,
    });
    assert_eq!(slots.collect::<Vec<_>>(), [16, 14, 2]);
}
