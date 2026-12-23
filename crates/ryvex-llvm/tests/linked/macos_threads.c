/* A program of Linux on ARM64 or on x86-64 that runs the code of an
   executable of macOS which defines `long long probe(int)` and needs nothing
   of libSystem but its thread-local variables: it reads the file on its
   standard input, places its segments at the addresses the file gives, puts
   its own function in the first word of each thread-local variable, as the
   loader of macOS puts its own, and calls `probe` as threads would, each with
   its own copy of the first values. It prints what each call gives. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned u32;
typedef unsigned long u64;

#ifdef __aarch64__
enum { READ = 63, WRITE = 64, MMAP = 222, EXIT = 93 };
static long sys(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
/* The address of the words of a variable in x0, its own in x0; x16 is the
   linker's, and the only other register that changes. */
__asm__("get_variable:\n"
        "  ldr x0, [x0, #16]\n  adrp x16, block\n  ldr x16, [x16, #:lo12:block]\n  add x0, x0, x16\n  ret\n"
        ".globl _start\n_start: bl run\n");
#else
enum { READ = 0, WRITE = 1, MMAP = 9, EXIT = 60 };
static long sys(long nr, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return nr;
}
/* The address of the words of a variable in rdi, its own in rax; no other
   register changes. */
__asm__("get_variable:\n"
        "  movq block(%rip), %rax\n  addq 16(%rdi), %rax\n  ret\n"
        ".globl _start\n_start: call run\n");
#endif
void get_variable(void);
/* The copy of the running thread. */
__attribute__((used)) u8 *block;

static void leave(int status) {
    for (;;)
        sys(EXIT, status, 0, 0, 0, 0, 0);
}

void *memcpy(void *to, const void *from, u64 n) {
    for (u64 i = 0; i < n; i++)
        ((volatile u8 *)to)[i] = ((const u8 *)from)[i];
    return to;
}

static u8 *map(u64 at, u64 size) {
    long p = sys(MMAP, at, size, 7, 0x22 | (at ? 0x10 : 0), -1, 0);
    if (p < 0 && p > -4096)
        leave(101);
    return (u8 *)p;
}

static u32 word(const u8 *p) { return *(const u32 *)p; }
static u64 wide(const u8 *p) { return *(const u64 *)p; }

static int same(const char *a, const char *b) {
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static void print(long long value) {
    char line[17];
    for (int i = 0; i < 16; i++)
        line[i] = "0123456789abcdef"[(u64)value >> (60 - 4 * i) & 15];
    line[16] = '\n';
    sys(WRITE, 1, (long)line, 17, 0, 0, 0);
}

#define THREADS 3

__attribute__((used)) void run(void) {
    u8 *file = map(0, 1 << 24);
    long size = 0, got;
    while ((got = sys(READ, 0, (long)file + size, (1 << 24) - size, 0, 0, 0)) > 0)
        size += got;
    long long (*probe)(int) = 0;
    u64 first = ~0ul, end = 0, variables = 0;
    u8 *command = file + 32;
    for (u32 i = 0; i < word(file + 16); i++, command += word(command + 4)) {
        if (word(command) == 0x19 && wide(command + 48) != 0) { /* a segment, with bytes in the file */
            u64 at = wide(command + 24);
            map(at, (wide(command + 32) + 0x3fff) & ~0x3ffful);
            memcpy((void *)at, file + wide(command + 40), wide(command + 48));
            u8 *section = command + 72;
            for (u32 s = 0; s < word(command + 64); s++, section += 80) {
                u64 start = wide(section + 32), length = wide(section + 40);
                u32 type = word(section + 64) & 0xff;
                if (type == 0x11 || type == 0x12) { /* first values, zeros */
                    first = start < first ? start : first;
                    end = start + length > end ? start + length : end;
                } else if (type == 0x13) { /* three words for each variable */
                    for (u64 v = start; v < start + length; v += 24, variables++) {
                        *(u64 *)v = (u64)get_variable;
                    }
                }
            }
        } else if (word(command) == 2) { /* the symbols */
            u8 *symbol = file + word(command + 8);
            for (u32 s = 0; s < word(command + 12); s++, symbol += 16)
                if (same((char *)file + word(command + 16) + word(symbol), "_probe"))
                    probe = (long long (*)(int))wide(symbol + 8);
        }
    }
    if (!probe || variables < 10 || first >= end)
        leave(102);
    u8 *blocks[THREADS];
    for (int i = 0; i < THREADS; i++) {
        blocks[i] = map(0, end - first + 4096);
        memcpy(blocks[i], (void *)first, end - first);
    }
    for (int i = 0; i < THREADS; i++) {
        block = blocks[i];
        print(probe(i));
    }
    /* The first thread again, whose variables have changed. */
    block = blocks[0];
    print(probe(3));
    leave(0);
}
