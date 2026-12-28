// Functions that the processor calls. The program does what the processor
// does, with every register known, and looks at them when it goes on: on
// x86-64 the return of an interruption works in a program too; on RISC-V it
// is an instruction that a program may not run, where the signal says that
// the registers are those of before. (With OUTSIDE, the functions are those
// of rustc_codegen_ryvex/tests/kernel/code.rs.)
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <ucontext.h>

static int bad;
static void check(const char *what, long got, long wanted) {
    if (got != wanted) {
        printf("%s: %ld, not %ld\n", what, got, wanted);
        bad++;
    }
}

#ifdef __x86_64__

struct frame { unsigned long ip, cs, flags, sp, ss; };
#define HANDLER __attribute__((interrupt, target("general-regs-only")))
static int unaligned;
__attribute__((noinline)) int work(unsigned long code) {
    if ((unsigned long)__builtin_frame_address(0) % 16) unaligned++;
    __asm__ volatile("mov $-1,%%rax; mov %%rax,%%rcx; mov %%rax,%%rdx; mov %%rax,%%rsi; mov %%rax,%%rdi; mov %%rax,%%r8; mov %%rax,%%r9; mov %%rax,%%r10; mov %%rax,%%r11" ::: "rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11");
    return code != 0;
}

#ifdef OUTSIDE // of another file, in another language
extern void (*const table[3])(void);
extern unsigned long seen[4];
#else
unsigned long seen[4];
static int calls;
HANDLER void plain(struct frame *f) {
    calls++;
    seen[0] = f->ip;
    calls += work(0);
    ((volatile struct frame *)f)->flags |= 1;
}
HANDLER static void coded(struct frame *f, unsigned long code) {
    static int n;
    n++;
    seen[1] = f->ip;
    seen[2] = code;
    calls += work(code);
    seen[3] = calls + n;
}
HANDLER __attribute__((weak, section(".text.entries"))) void nothing(struct frame *f) {}
static void (*const table[])(void) = {(void (*)(void))plain, (void (*)(void))coded, (void (*)(void))nothing};
#endif

/* What the processor does: the stack aligned, then ss, rsp, rflags, cs, rip, and a code. */
void enter(void (*h)(void), long code, unsigned long *r);
__asm__(".text\nenter:\n push %rbx\n push %rbp\n push %r12\n push %r13\n push %r14\n push %r15\n push %rcx\n"
 " mov %rdi, target(%rip)\n mov %rsi, code(%rip)\n mov %rsp, kept(%rip)\n mov %rdx, %rbx\n"
 " mov $0x101,%eax\n mov $0x102,%ecx\n mov $0x103,%edx\n mov $0x104,%esi\n mov $0x105,%edi\n mov $0x106,%r8d\n mov $0x107,%r9d\n mov $0x108,%r10d\n mov $0x109,%r11d\n"
 " mov %rsp, (%rbx)\n"
 " and $-16, %rsp\n mov %rax, spare(%rip)\n mov %ss, %rax\n push %rax\n push kept(%rip)\n pushfq\n mov %cs, %rax\n push %rax\n lea 1f(%rip), %rax\n push %rax\n mov spare(%rip), %rax\n"
 " cmpq $0, code(%rip)\n je 2f\n push code(%rip)\n2: jmp *target(%rip)\n"
 "1: mov %rax, 8(%rbx)\n setc 88(%rbx)\n mov %rcx, 16(%rbx)\n mov %rdx, 24(%rbx)\n mov %rsi, 32(%rbx)\n mov %rdi, 40(%rbx)\n mov %r8, 48(%rbx)\n mov %r9, 56(%rbx)\n mov %r10, 64(%rbx)\n mov %r11, 72(%rbx)\n mov %rsp, 80(%rbx)\n"
 " pop %rcx\n pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rbp\n pop %rbx\n ret\n .data\ntarget: .quad 0\ncode: .quad 0\nkept: .quad 0\nspare: .quad 0\n.text\n");

int main(void) {
    for (int k = 0; k < 3; k++) {
        unsigned long r[12] = {0};
        enter(table[k], k == 1 ? 0x77 : 0, r);
        check("rsp", r[0] - r[10], 0);
        check("carry", r[11] & 1, k == 0);
        for (int i = 1; i < 10; i++) check("a register", r[i], 0x100 + i);
    }
    check("the code", seen[2], 0x77);
    check("the calls", seen[3], 3);
    check("rip", seen[0] - seen[1], 0);
    check("the stack", unaligned, 0);

#else

long seen;
double d;
__attribute__((noinline)) long work(long x);
__attribute__((interrupt)) void machine(void) { seen += work(3); }
__attribute__((interrupt("supervisor"))) void super(void) { seen += 5; }
__attribute__((interrupt("machine"))) void twice(void) { d = d * 2 + 1; }
extern char ends[];
static int goes_back;
long work(long x) {
    __asm__ volatile("li t0,-1\n li t1,-1\n li t2,-1\n li t3,-1\n li t4,-1\n li t5,-1\n li t6,-1\n li a1,-1\n li a2,-1\n li a7,-1\n fmv.d.x ft0,t0\n fmv.d.x fa0,t0\n fmv.d.x fa7,t0\n fmv.d.x ft11,t0\n fsflags t0"
      ::: "t0","t1","t2","t3","t4","t5","t6","a1","a2","a7","ft0","fa0","fa7","ft11");
    return x;
}
/* What the processor does of `mret` and `sret`. */
static void back(int s, siginfo_t *i, void *p) {
    ucontext_t *u = p; unsigned *pc = (unsigned *)u->uc_mcontext.__gregs[0];
    goes_back = *pc == 0x30200073 ? 1 : *pc == 0x10200073 ? 2 : 0;
    u->uc_mcontext.__gregs[0] = (unsigned long)ends;
}
/* Stops the program at `ends` with every register known, and says how many changed. */
long stop(void (*h)(void));
__asm__(".text\nstop:\n addi sp,sp,-16\n sd ra,8(sp)\n sd s0,0(sp)\n mv s0,a0\n"
 " li ra,1\n li t0,5\n li t1,6\n li t2,7\n li a0,10\n li a1,11\n li a2,12\n li a3,13\n li a4,14\n li a5,15\n li a6,16\n li a7,17\n li t3,28\n li t4,29\n li t5,30\n li t6,31\n"
 " fcvt.d.l ft0,t0\n fcvt.d.l fa0,t1\n fcvt.d.l fa7,t2\n fcvt.d.l ft11,a7\n fsflags zero\n jr s0\n .globl ends\nends:\n"
 " addi ra,ra,-1\n addi t0,t0,-5\n addi t1,t1,-6\n addi t2,t2,-7\n addi a0,a0,-10\n addi a1,a1,-11\n addi a2,a2,-12\n addi a3,a3,-13\n addi a4,a4,-14\n addi a5,a5,-15\n addi a6,a6,-16\n addi a7,a7,-17\n addi t3,t3,-28\n addi t4,t4,-29\n addi t5,t5,-30\n addi t6,t6,-31\n"
 " or a0,a0,ra\n or a0,a0,t0\n or a0,a0,t1\n or a0,a0,t2\n or a0,a0,a1\n or a0,a0,a2\n or a0,a0,a3\n or a0,a0,a4\n or a0,a0,a5\n or a0,a0,a6\n or a0,a0,a7\n or a0,a0,t3\n or a0,a0,t4\n or a0,a0,t5\n or a0,a0,t6\n"
 " frflags t0\n or a0,a0,t0\n fcvt.l.d t0,ft0\n addi t0,t0,-5\n or a0,a0,t0\n fcvt.l.d t0,fa0\n addi t0,t0,-6\n or a0,a0,t0\n fcvt.l.d t0,fa7\n addi t0,t0,-7\n or a0,a0,t0\n fcvt.l.d t0,ft11\n addi t0,t0,-17\n or a0,a0,t0\n"
 " ld ra,8(sp)\n ld s0,0(sp)\n addi sp,sp,16\n ret\n");

int main(void) {
    struct sigaction a = {0};
    a.sa_sigaction = back;
    a.sa_flags = SA_SIGINFO;
    sigaction(SIGILL, &a, 0);
    void (*h[])(void) = {machine, super, twice};
    for (int i = 0; i < 3; i++) {
        check("a register", stop(h[i]), 0);
        check("how it goes back", goes_back, i == 1 ? 2 : 1);
    }
    check("the sum", seen, 8);
    check("the float", d, 1);
#endif
    printf("%d bad\n", bad);
    return bad != 0;
}
