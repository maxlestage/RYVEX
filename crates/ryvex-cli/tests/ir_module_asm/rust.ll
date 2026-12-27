source_filename = "r.5e0ae05343f9133b-cgu.0"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

module asm(target_cpu: "x86-64")
    ".intel_syntax"
    ".globl through"
    ".type through,@function"
    "through:"
    "mov rax, [rip + _RNvCs84AkmGh31wZ_1r4BASE]"
    "add rdi, rax"
    "jmp _RNvCs84AkmGh31wZ_1r5twice"
    ".size through, . - through"
    ".att_syntax"
    ".att_syntax"
    ".globl raw_table"
    "raw_table: .quad 5, 7"
module asm(target_features: "+fxsr,+sse,+sse2,+x87", target_cpu: "x86-64")
    ".intel_syntax"
    ".pushsection .text._RNvCs84AkmGh31wZ_1r4add3,\22ax\22, @progbits"
    ".balign 4"
    ".globl _RNvCs84AkmGh31wZ_1r4add3"
    ".hidden _RNvCs84AkmGh31wZ_1r4add3"
    ".type _RNvCs84AkmGh31wZ_1r4add3, @function"
    "_RNvCs84AkmGh31wZ_1r4add3:"
    "lea rax, [rdi + rsi]"
    "add rax, rdx"
    "ret"
    ".Lfunc_end__RNvCs84AkmGh31wZ_1r4add3:"
    ".size _RNvCs84AkmGh31wZ_1r4add3, . - _RNvCs84AkmGh31wZ_1r4add3"
    ".popsection"
    ""
    ".att_syntax"

@_RNvCs84AkmGh31wZ_1r4BASE = internal constant [8 x i8] c"\14\00\00\00\00\00\00\00", align 8, !guid !0
@alloc_5160907eaa8da75b2f765cd29173ac72 = private unnamed_addr constant [5 x i8] c"%lu\0A\00", align 1, !guid !1
@raw_table = external local_unnamed_addr global [2 x i64]
@llvm.compiler.used = appending global [2 x ptr] [ptr @_RNvCs84AkmGh31wZ_1r4BASE, ptr @_RNvCs84AkmGh31wZ_1r5twice], section "llvm.metadata", !guid !2

; __rustc::rust_begin_unwind
; Function Attrs: nofree norecurse noreturn nosync nounwind nonlazybind memory(none) uwtable
define hidden void @_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind(ptr noalias nofree noundef readonly align 8 captures(none) dereferenceable(24) %_1) unnamed_addr #0 !guid !8 {
start:
  br label %bb1

bb1:                                              ; preds = %bb1, %start
  br label %bb1
}

; r::twice
; Function Attrs: mustprogress nofree norecurse nosync nounwind nonlazybind willreturn memory(none) uwtable
define internal noundef range(i64 0, -1) i64 @_RNvCs84AkmGh31wZ_1r5twice(i64 noundef %x) unnamed_addr #1 !guid !9 {
start:
  %_0 = shl i64 %x, 1
  ret i64 %_0
}

; Function Attrs: nounwind nonlazybind uwtable
define dso_local noundef i32 @main() unnamed_addr #2 !guid !10 {
start:
  %_7 = tail call noundef i64 @through(i64 noundef 1) #5
  %_8 = load i64, ptr @raw_table, align 8, !noundef !11
  %_6 = add i64 %_8, %_7
  %_10 = load i64, ptr getelementptr inbounds nuw (i8, ptr @raw_table, i64 8), align 8, !noundef !11
  %_5 = add i64 %_6, %_10
; call r::add3
  %_11 = tail call noundef i64 @_RNvCs84AkmGh31wZ_1r4add3(i64 noundef 1, i64 noundef 2, i64 noundef 3) #5
  %_4 = add i64 %_5, %_11
  %_1 = tail call noundef i32 (ptr, ...) @printf(ptr noundef nonnull dereferenceable(1) @alloc_5160907eaa8da75b2f765cd29173ac72, i64 noundef %_4) #5
  ret i32 0
}

; r::add3
; Function Attrs: noinline nounwind nonlazybind uwtable
declare hidden noundef i64 @_RNvCs84AkmGh31wZ_1r4add3(i64 noundef, i64 noundef, i64 noundef) unnamed_addr #3

; Function Attrs: nounwind nonlazybind uwtable
declare noundef i64 @through(i64 noundef) unnamed_addr #2

; Function Attrs: nofree nounwind nonlazybind uwtable
declare noundef i32 @printf(ptr noundef readonly captures(none), ...) unnamed_addr #4

attributes #0 = { nofree norecurse noreturn nosync nounwind nonlazybind memory(none) uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #1 = { mustprogress nofree norecurse nosync nounwind nonlazybind willreturn memory(none) uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #2 = { nounwind nonlazybind uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #3 = { noinline nounwind nonlazybind uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #4 = { nofree nounwind nonlazybind uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #5 = { nounwind }

!llvm.module.flags = !{!3, !4, !5, !6}

!0 = !{i64 4846633519905268339}
!1 = !{i64 3302623229761894870}
!2 = !{i64 -8836116302723813610}
!3 = !{i32 8, !"PIC Level", i32 2}
!4 = !{i32 7, !"PIE Level", i32 2}
!5 = !{i32 2, !"RtLibUseGOT", i32 1}
!6 = !{i32 7, !"uwtable", i32 2}
!8 = !{i64 -3818515216363539307}
!9 = !{i64 1574510799187506689}
!10 = !{i64 -2624081020897602054}
!11 = !{}
