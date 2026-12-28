/* Functions that are assembly alone (`naked`): their operands are constants,
   what they name is kept, and their symbols are as those of the others. */
#include <stdio.h>
#define NAKED __attribute__((naked))
enum { STEP = 7 };
static int table[4] = {10, 20, 30, 40};
static __attribute__((used)) int helper(int x) { return x * 3 + table[1]; }
int plus(int a, int b);
/* Named by the text alone: clang drops it without `used`. */
static __attribute__((used)) int only_in_text(int x) { return x - 1; }
#if defined __x86_64__
NAKED int plus(int a, int b) { asm("leal (%rdi,%rsi), %eax"); asm volatile("addl %0, %%eax\n\tret" : : "i"(STEP)); }
static NAKED int calls(int a) { asm("subq $8, %rsp\n\tcall only_in_text\n\tmovl %eax, %edi\n\tcall helper\n\taddq $8, %rsp\n\tret"); }
NAKED int at(void) { asm("movl %0, %%eax\n\tret" :: "m"(table[2])); }
NAKED __attribute__((section(".text.apart"), aligned(64), visibility("hidden"))) int loop(int n) {
  asm("xorl %eax, %eax\n.Lagain:\n\taddl %edi, %eax\n\tdecl %edi\n\tjnz .Lagain\n\tret");
}
NAKED __attribute__((weak)) int weak(void) { asm("movl $5, %eax; ret"); }
#elif defined __i386__
NAKED int plus(int a, int b) { asm("movl 4(%esp), %eax\n\taddl 8(%esp), %eax"); asm volatile("addl %0, %%eax\n\tret" : : "i"(STEP)); }
static NAKED int calls(int a) { asm("pushl 4(%esp)\n\tcall only_in_text\n\tmovl %eax, (%esp)\n\tcall helper\n\taddl $4, %esp\n\tret"); }
NAKED int at(void) { asm("movl %0, %%eax\n\tret" :: "i"(sizeof table + 14)); }
NAKED __attribute__((section(".text.apart"), aligned(64), visibility("hidden"))) int loop(int n) {
  asm("xorl %eax, %eax\n\tmovl 4(%esp), %ecx\n.Lagain:\n\taddl %ecx, %eax\n\tdecl %ecx\n\tjnz .Lagain\n\tret");
}
NAKED __attribute__((weak)) int weak(void) { asm("movl $5, %eax; ret"); }
#elif defined __aarch64__
NAKED int plus(int a, int b) { asm("add w0, w0, w1"); asm volatile("add w0, w0, %0\n\tret" : : "i"(STEP)); }
static NAKED int calls(int a) { asm("stp x29, x30, [sp, #-16]!\n\tbl only_in_text\n\tbl helper\n\tldp x29, x30, [sp], #16\n\tret"); }
NAKED int at(void) { asm("adrp x0, %0\n\tldr w0, [x0, :lo12:%0]\n\tret" :: "S"(&table[2])); }
NAKED __attribute__((section(".text.apart"), aligned(64), visibility("hidden"))) int loop(int n) {
  asm("mov w1, #0\n.Lagain:\n\tadd w1, w1, w0\n\tsubs w0, w0, #1\n\tb.ne .Lagain\n\tmov w0, w1\n\tret");
}
NAKED __attribute__((weak)) int weak(void) { asm("mov w0, #5\n\tret"); }
#elif defined __riscv
NAKED int plus(int a, int b) { asm("add a0, a0, a1"); asm volatile("addi a0, a0, %0\n\tret" : : "i"(STEP)); }
static NAKED int calls(int a) { asm("addi sp, sp, -16\n\tsw ra, 8(sp)\n\tcall only_in_text\n\tcall helper\n\tlw ra, 8(sp)\n\taddi sp, sp, 16\n\tret"); }
NAKED int at(void) { asm("lla a0, %0\n\tlw a0, 0(a0)\n\tret" :: "i"(&table[2])); }
NAKED __attribute__((section(".text.apart"), aligned(64), visibility("hidden"))) int loop(int n) {
  asm("li a1, 0\n.Lagain:\n\tadd a1, a1, a0\n\taddi a0, a0, -1\n\tbnez a0, .Lagain\n\tmv a0, a1\n\tret");
}
NAKED __attribute__((weak)) int weak(void) { asm("li a0, 5\n\tret"); }
#endif
int other(int, int) __attribute__((alias("plus")));
/* Nothing calls it: it is not there. */
static NAKED void unused(void) { asm("call nowhere_defined"); }
static int bad;
static void check(const char *what, long got, long wanted) {
  if (got != wanted) {
    printf("%s: %ld, not %ld\n", what, got, wanted);
    bad++;
  }
}
int main(void) {
  int (*volatile through)(int) = calls;
  check("plus", plus(1, 2), 10);
  check("calls", calls(5), 32);
  check("through", through(6), 35);
  check("other", other(30, 4), 41);
  check("at", at(), 30);
  check("loop", loop(4), 10);
  check("weak", weak(), 5);
  check("aligned", (long)loop & 63, 0);
  check("helper", helper(0) + only_in_text(0), 19);
  printf("%d bad\n", bad);
  return bad != 0;
}
