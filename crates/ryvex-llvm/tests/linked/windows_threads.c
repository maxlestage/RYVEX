/* A program of Linux on ARM64 that runs the code of an image of Windows whose
   entry is `long long probe(int)`, without imports: it reads the file on its
   standard input, places its sections at the address the image asks for, and
   calls the entry as threads would, each with a block of its own in x18 and
   its own copy of the first values of the thread-local variables, as the
   loader of Windows makes them. It prints what each call gives. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned u32;
typedef unsigned long u64;

static long sys(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static void leave(int status) {
    for (;;)
        sys(93, status, 0, 0, 0, 0, 0);
}

void *memcpy(void *to, const void *from, u64 n) {
    for (u64 i = 0; i < n; i++)
        ((volatile u8 *)to)[i] = ((const u8 *)from)[i];
    return to;
}

static u8 *map(u64 at, u64 size) {
    /* Readable, writable and executable; private, anonymous, and at the
       address when one is asked. */
    long p = sys(222, at, size, 7, 0x22 | (at ? 0x10 : 0), -1, 0);
    if (p < 0 && p > -4096)
        leave(101);
    return (u8 *)p;
}

static u32 word(const u8 *p) { return *(const u32 *)p; }

/* Calls the code of Windows: it keeps x19 to x29 and the low halves of v8 to
   v15, as Linux wants. */
static long long enter(u64 code, int n, void *block) {
    register long x0 __asm__("x0") = n;
    register u64 x9 __asm__("x9") = code;
    __asm__ volatile("mov x18, %2\n blr x9\n"
                     : "+r"(x0), "+r"(x9)
                     : "r"(block)
                     : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
                       "x17", "x30", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19",
                       "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "memory",
                       "cc");
    return x0;
}

static void print(long long value) {
    char line[17];
    for (int i = 0; i < 16; i++)
        line[i] = "0123456789abcdef"[(u64)value >> (60 - 4 * i) & 15];
    line[16] = '\n';
    sys(64, 1, (long)line, 17, 0, 0, 0);
}

#define THREADS 3
static u64 blocks[THREADS][32], tables[THREADS][8];

__attribute__((noinline, used)) static void run(void) {
    u8 *file = map(0, 1 << 24);
    long size = 0, got;
    while ((got = sys(63, 0, (long)file + size, (1 << 24) - size, 0, 0, 0)) > 0)
        size += got;
    u8 *pe = file + word(file + 0x3c), *optional = pe + 24;
    u64 base = *(u64 *)(optional + 24);
    map(base, word(optional + 56));
    u8 *headers = optional + *(u16 *)(pe + 20);
    for (int i = 0; i < *(u16 *)(pe + 6); i++, headers += 40) {
        u32 kept = word(headers + 16), used = word(headers + 8);
        memcpy((void *)(base + word(headers + 12)), file + word(headers + 20), kept < used ? kept : used);
    }
    /* The ninth directory: where the first values are, and the index, which
       is not 0 here. */
    if (word(optional + 112 + 9 * 8 + 4) != 40)
        leave(102);
    u64 *tls = (u64 *)(base + word(optional + 112 + 9 * 8));
    u64 length = tls[1] - tls[0], align = 1ul << (((u32 *)tls)[9] >> 20) >> 1;
    if (align != 64)
        leave(103);
    *(u32 *)tls[2] = 5;
    for (int i = 0; i < THREADS; i++) {
        u8 *copy = map(0, length + 4096);
        memcpy(copy, (void *)tls[0], length);
        tables[i][5] = (u64)copy;
        blocks[i][11] = (u64)tables[i];
    }
    u64 code = base + word(optional + 16);
    for (int i = 0; i < THREADS; i++)
        print(enter(code, i, blocks[i]));
    /* The first thread again, whose variables have changed. */
    print(enter(code, 3, blocks[0]));
    leave(0);
}

__asm__(".globl _start\n_start: bl run\n");
