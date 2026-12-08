/* Output for the programs that need no C library: they run as static
   executables and in the interpreter of RYVEX, and through the system's C
   compiler for reference. */
#ifdef __RYVEX__
#define sys_write(fd, p, n) __ryvex_write(fd, p, n)
#else
long write(int, const void *, unsigned long);
#define sys_write(fd, p, n) write(fd, p, n)
#endif

static char out_buf[4096];
static int out_len;

static void flush(void) {
    if (out_len) sys_write(1, out_buf, out_len);
    out_len = 0;
}

static void put_char(char c) {
    if (out_len == sizeof out_buf) flush();
    out_buf[out_len++] = c;
}

static void put_str(const char *s) {
    while (*s) put_char(*s++);
}

static void put_long(long v) {
    char tmp[24];
    int n = 0;
    unsigned long u = v < 0 ? -(unsigned long)v : (unsigned long)v;
    do tmp[n++] = (char)('0' + u % 10); while (u /= 10);
    if (v < 0) put_char('-');
    while (n) put_char(tmp[--n]);
}

static void put_hex(unsigned long v) {
    const char *digits = "0123456789abcdef";
    char tmp[16];
    int n = 0;
    do tmp[n++] = digits[v & 15]; while (v >>= 4);
    put_str("0x");
    while (n) put_char(tmp[--n]);
}
