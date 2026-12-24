/* What the processor has (`__builtin_cpu_supports`) with answers of `cpuid`
   and of `xgetbv` that this program makes itself: Linux on x86-64, where a
   program may ask that `cpuid` be refused to it (77: this processor or
   this kernel does not). It checks itself. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *vendor;
static uint32_t one, xcr0, most, leaf1[4], leaf7[4];

static void answer(int signal, siginfo_t *info, void *context) {
    greg_t *g = ((ucontext_t *)context)->uc_mcontext.gregs;
    const unsigned char *at = (void *)g[REG_RIP];
    if (signal == SIGSEGV && at[0] == 0x0f && at[1] == 0xa2) {
        uint32_t leaf = g[REG_RAX], part = g[REG_RCX], r[4] = {0};
        if (leaf == 0) r[0] = most, memcpy(r + 1, vendor, 4), memcpy(r + 3, vendor + 4, 4), memcpy(r + 2, vendor + 8, 4);
        if (leaf == 1) memcpy(r, leaf1, 16), r[0] = one;
        if (leaf == 7 && part == 0) memcpy(r, leaf7, 16);
        /* A part that the leaf says it does not have. */
        if (leaf == 7 && part > leaf7[0] || leaf > most && leaf < 0x80000000u) memset(r, 0xff, 16);
        g[REG_RAX] = r[0], g[REG_RBX] = r[1], g[REG_RCX] = r[2], g[REG_RDX] = r[3], g[REG_RIP] += 2;
        return;
    }
    if (signal == SIGILL && at[0] == 0x0f && at[1] == 0x0b && at[2] == 0x90) {
        g[REG_RAX] = xcr0, g[REG_RDX] = 0, g[REG_RIP] += 3;
        return;
    }
    _exit(99);
}

/* `xgetbv` made an instruction that is refused. */
extern char __executable_start, etext;
static void rewrite(void) {
    uintptr_t from = (uintptr_t)&__executable_start & ~(uintptr_t)4095, to = (uintptr_t)&etext;
    mprotect((void *)from, to - from + 4095 & ~(uintptr_t)4095, PROT_READ | PROT_WRITE | PROT_EXEC);
    unsigned char *p = (void *)from, xgetbv[] = {0x0f, 0x01, 0xd0 ^ 0x55}, ud2[] = {0x0f, 0x0b, 0x90};
    for (xgetbv[2] ^= 0x55; p + 3 <= (unsigned char *)to; p++)
        if (!memcmp(p, xgetbv, 3)) memcpy(p, ud2, 3);
}

#define AVX2 1
#define AVX512 2
#define FMA 4
#define SSE42 8
#define XSAVE 16
#define NEWER 32
#define HASWELL 64
#define SKYLAKE 128
#define CASCADELAKE 256
#define COREI7 512
#define ZNVER3 1024
static int has(void) {
    return (__builtin_cpu_supports("avx2") ? AVX2 : 0) | (__builtin_cpu_supports("avx512f") ? AVX512 : 0)
         | (__builtin_cpu_supports("fma") ? FMA : 0) | (__builtin_cpu_supports("sse4.2") ? SSE42 : 0)
         | (__builtin_cpu_supports("xsave") ? XSAVE : 0) | (__builtin_cpu_supports("avxvnni") ? NEWER : 0)
         | (__builtin_cpu_is("haswell") ? HASWELL : 0) | (__builtin_cpu_is("skylake-avx512") ? SKYLAKE : 0)
         | (__builtin_cpu_is("cascadelake") ? CASCADELAKE : 0) | (__builtin_cpu_is("corei7") ? COREI7 : 0)
         | (__builtin_cpu_is("znver3") ? ZNVER3 : 0);
}

static int bad;
static void check(const char *what, int wanted) {
    int status, pipes[2], got = -1;
    pipe(pipes);
    if (!fork()) {
        syscall(SYS_arch_prctl, 0x1012, 0);
        __builtin_cpu_init();
        got = has();
        write(pipes[1], &got, sizeof got);
        _exit(0);
    }
    wait(&status);
    if (status == 0) read(pipes[0], &got, sizeof got);
    close(pipes[0]), close(pipes[1]);
    if (got != wanted) bad++, printf("%s: %x, not %x (status %x)\n", what, got, wanted, status);
}

int main(void) {
    if (syscall(SYS_arch_prctl, 0x1012, 0) != 0) return 77;
    syscall(SYS_arch_prctl, 0x1012, 1);
    struct sigaction action = {0};
    action.sa_sigaction = answer, action.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &action, 0), sigaction(SIGILL, &action, 0);
    rewrite();
    vendor = "GenuineIntel", most = 13, one = 0x000306c3, xcr0 = 7;
    leaf1[2] = 1u << 12 | 1u << 20 | 3u << 26 | 1u << 28, leaf7[1] = 1u << 5;
    check("haswell", AVX2 | FMA | SSE42 | XSAVE | HASWELL | COREI7);
    xcr0 = 3;
    check("a system that keeps the registers of SSE alone", SSE42 | XSAVE | HASWELL | COREI7);
    leaf1[2] &= ~(1u << 27);
    check("a system that does not know xsave", SSE42 | HASWELL | COREI7);
    leaf1[2] |= 1u << 27, xcr0 = 0xe7, one = 0x00050654, leaf7[1] |= 1u << 16;
    check("skylake-avx512", AVX2 | AVX512 | FMA | SSE42 | XSAVE | SKYLAKE | COREI7);
    leaf7[2] = 1u << 11;
    check("cascadelake", AVX2 | AVX512 | FMA | SSE42 | XSAVE | CASCADELAKE | COREI7);
    xcr0 = 7;
    check("a system that does not keep those of AVX-512", AVX2 | FMA | SSE42 | XSAVE | CASCADELAKE | COREI7);
    most = 5;
    check("a processor whose leaves end before", FMA | SSE42 | XSAVE | SKYLAKE | COREI7);
    vendor = "AuthenticAMD", most = 13, one = 0x00a20f10;
    check("znver3", AVX2 | FMA | SSE42 | XSAVE | ZNVER3);
    vendor = "SomeoneElse!", one = 0x000306c3;
    check("another vendor", AVX2 | FMA | SSE42 | XSAVE);
    printf("%d bad\n", bad);
    return 0;
}
