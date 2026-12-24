/* The C side of the tests of the Windows calling convention (see win64.rs,
   which adds to this file the assembly routines, the generated functions and
   their calls).

   It is compiled two ways:
   - for Linux, where the functions marked MS follow the Windows convention
     (`ms_abi`), and are linked with RYVEX code for Windows written in an ELF
     object;
   - for Windows (`_WIN32`), without any library but kernel32.dll, linked
     with RYVEX code in a PE/COFF object and run by wine. */

typedef long long i64;
typedef unsigned long long u64;

#ifdef _WIN32
#define MS
typedef __builtin_va_list ms_va_list;
#define ms_va_start(ap, last) __builtin_va_start(ap, last)
#define ms_va_end(ap) __builtin_va_end(ap)
void *GetStdHandle(unsigned);
int WriteFile(void *, const void *, unsigned, unsigned *, void *);
void ExitProcess(unsigned);
/* The registers of a thread (CONTEXT), and what walks a stack with the
   tables of the image, as the system does when an exception crosses it. */
struct context {
  _Alignas(16) unsigned char bytes[0x4d0];
};
void RtlCaptureContext(struct context *);
void *RtlLookupFunctionEntry(u64 pc, u64 *base, void *history);
void *RtlVirtualUnwind(unsigned type, u64 base, u64 pc, void *entry, struct context *, void **data, u64 *frame,
                       void *pointers);
/* What the compiler expects of a C library. */
int _fltused = 1;
void *memset(void *p, int c, u64 n) {
  char *d = p;
  while (n--) *d++ = (char)c;
  return p;
}
void *memcpy(void *p, const void *q, u64 n) {
  char *d = p;
  const char *s = q;
  while (n--) *d++ = *s++;
  return p;
}
static void put(const char *s, u64 n) {
  unsigned written;
  WriteFile(GetStdHandle((unsigned)-11), s, (unsigned)n, &written, 0);
}
static void leave(int code) { ExitProcess((unsigned)code); }
#else
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define MS __attribute__((ms_abi))
typedef __builtin_ms_va_list ms_va_list;
#define ms_va_start(ap, last) __builtin_ms_va_start(ap, last)
#define ms_va_end(ap) __builtin_ms_va_end(ap)
static void put(const char *s, u64 n) {
  if (write(1, s, n) < 0) _exit(98);
}
static void leave(int code) { _exit(code); }
/* kernel32.dll, for the requests to the system of RYVEX code: the handles
   of the standard files are their descriptors plus 100. */
MS void *GetStdHandle(unsigned which) {
  unsigned fd = (unsigned)-10 - which;
  return (void *)(u64)(fd < 3 ? 100 + fd : (unsigned)-1);
}
MS int WriteFile(void *handle, const void *bytes, unsigned n, unsigned *written, void *overlapped) {
  u64 fd = (u64)handle - 100;
  long r;
  if (fd > 2 || overlapped) return 0;
  r = write((int)fd, bytes, n);
  if (r < 0) return 0;
  *written = (unsigned)r;
  return 1;
}
MS void ExitProcess(unsigned code) { _exit((int)code); }
#endif

static int checks, failures;

static void put_str(const char *s) {
  u64 n = 0;
  while (s[n]) n++;
  put(s, n);
}

static void put_num(i64 v) {
  char buf[24];
  int at = 24;
  u64 u = v < 0 ? 0 - (u64)v : (u64)v;
  do {
    buf[--at] = (char)('0' + u % 10);
    u /= 10;
  } while (u);
  if (v < 0) buf[--at] = '-';
  put(buf + at, (u64)(24 - at));
}

static void check(const char *what, int ok) {
  checks++;
  if (!ok) {
    failures++;
    put_str("FAIL ");
    put_str(what);
    put_str("\n");
  }
}

/* The values of these tests are multiples of 1/8: shown times 8. */
static void check_d(const char *what, double got, double want) {
  checks++;
  if (!(got == want)) {
    failures++;
    put_str("FAIL ");
    put_str(what);
    put_str(": got ");
    put_num((i64)(got * 8));
    put_str("/8, want ");
    put_num((i64)(want * 8));
    put_str("/8\n");
  }
}

static void check_i(const char *what, i64 got, i64 want) {
  checks++;
  if (got != want) {
    failures++;
    put_str("FAIL ");
    put_str(what);
    put_str(": got ");
    put_num(got);
    put_str(", want ");
    put_num(want);
    put_str("\n");
  }
}

/* ---- Assembly routines (written by win64.rs). ---- */

/* Calls fn(callback, x, y) with a known value in every register a function
   must keep, puts its result in *result, and gives one bit per register that
   came back changed: rbx, rsi, rdi, r12 to r15 (bits 0 to 6), xmm6 to xmm15
   (bits 7 to 16), rsp (bit 17). */
MS unsigned check_saved(void *fn, void *callback, i64 x, double y, double *result);
/* 2x + 1, and every register a call may change is changed, as are the 32
   bytes above the return address, which belong to the callee. */
MS i64 scramble(i64 x);
/* x in the low 8 bits (c_ret8) or the low 32 bits (c_ret32) of rax, the
   other bits set: what a function returning a small integer may leave. */
MS signed char c_ret8(i64 x);
MS int c_ret32(i64 x);
/* A function that breaks the convention: it changes rdi and xmm7. */
MS double breaks_saved(void *callback, i64 x, double y);

/* ---- Functions compiled by RYVEX. ---- */

struct big {
  i64 a;
  double b;
  i64 c, d, e;
};
MS struct big make_big(i64 a, double b, i64 c, i64 d, i64 e);
MS double use_big(i64 a, double b);
MS double use_big_ind(void *f, i64 a, double b);
MS double keep(void *callback, i64 x, double y);
MS double big_frame(void *callback, i64 x, double y);
/* keep, in a frame of more than a megabyte. */
MS double huge_frame(void *callback, i64 x, double y);
/* keep, below memory taken while the function runs: x + 9000 bytes, twice. */
MS double moving_frame(void *callback, i64 x, double y);
MS double call_variadic(i64 x, double y);
MS double call_variadic_ind(void *f, i64 x, double y);
MS double call_vfirst(double y);
MS i64 narrow_results(void *f8, void *f32, i64 x);
MS i64 say(const char *text, i64 length, int fd);
MS void quit(int code);
MS i64 fact(i64 n);
extern void *fn_table[2];

/* ---- Functions RYVEX code calls. ---- */

MS struct big c_big(i64 a, double b) {
  struct big r;
  r.a = a + 1;
  r.b = b * 2;
  r.c = a * 3;
  r.d = a - 4;
  r.e = 5;
  return r;
}

/* The arguments named by `format`: `d` a double, `i` an integer. Each is
   multiplied by its position, from 1. */
MS double c_vsum(const char *format, ...) {
  ms_va_list ap;
  double sum = 0;
  int i;
  ms_va_start(ap, format);
  for (i = 1; *format; format++, i++) {
    if (*format == 'd')
      sum += i * __builtin_va_arg(ap, double);
    else
      sum += i * (double)__builtin_va_arg(ap, i64);
  }
  ms_va_end(ap);
  return sum;
}

/* A float before the variable arguments, five doubles after it. */
MS double c_vfirst(double first, ...) {
  ms_va_list ap;
  double sum = first;
  int i;
  ms_va_start(ap, first);
  for (i = 2; i <= 6; i++) sum += i * __builtin_va_arg(ap, double);
  ms_va_end(ap);
  return sum;
}

static double keep_expected(i64 x, double y) {
  double sum = (double)(2 * x + 1);
  i64 ints = 0;
  int k;
  for (k = 1; k <= 9; k++) ints += (x + k) * k;
  for (k = 1; k <= 12; k++) sum += (y + k) * k;
  return sum + (double)ints;
}

#ifdef _WIN32
/* ---- The stack, walked through RYVEX functions. ---- */

static u64 reg(const struct context *c, int at) { return *(const u64 *)(c->bytes + at); }
enum { RBX = 0x90, RSP = 0x98, RBP = 0xa0, RSI = 0xa8, RDI = 0xb0, R12 = 0xd8, RIP = 0xf8, XMM6 = 0x200 };

static struct context walked;
static int walk_steps;
static u64 walked_rsp;

/* scramble, as a function that first walks out of itself, then out of its
   caller, with the tables of the image: `walked` is then what the caller of
   its caller had in its registers at its call. */
static i64 walk(i64 x) {
  struct context c;
  u64 base, frame;
  void *data;
  RtlCaptureContext(&c);
  for (walk_steps = 0; walk_steps < 2; walk_steps++) {
    void *entry = RtlLookupFunctionEntry(reg(&c, RIP), &base, 0);
    if (!entry) break;
    RtlVirtualUnwind(0, base, reg(&c, RIP), entry, &c, &data, &frame, 0);
  }
  walked = c;
  /* check_saved keeps its rsp at rbp - 80, as long as it runs. */
  walked_rsp = walk_steps == 2 ? *(u64 *)(reg(&c, RBP) - 80) : 0;
  return 2 * x + 1;
}

/* check_saved calls fn, which calls walk: the registers found by walking
   out of fn are those check_saved set. */
static void walk_test(const char *what, void *fn, double expected) {
  double result = 0;
  u64 pattern = 0x1111111111111111ull;
  int i, wrong = 0, failed = failures;
  walk_steps = 0;
  check_i(" registers changed", check_saved(fn, (void *)walk, 6, 1.5, &result), 0);
  check_d(" result", result, expected);
  check_i(" functions with tables", walk_steps, 2);
  check(" rip is in check_saved", reg(&walked, RIP) > (u64)check_saved && reg(&walked, RIP) < (u64)scramble);
  check(" rsp and rbp", reg(&walked, RSP) == walked_rsp);
  check_i(" rbx", (i64)reg(&walked, RBX), (i64)pattern);
  check_i(" rsi", (i64)reg(&walked, RSI), (i64)(2 * pattern));
  check_i(" rdi", (i64)reg(&walked, RDI), (i64)(3 * pattern));
  for (i = 0; i < 4; i++) wrong += reg(&walked, R12 + 8 * i) != (4 + i) * pattern;
  check_i(" r12 to r15", wrong, 0);
  for (i = 6; i < 16; i++) {
    u64 want = 0x0101010101010101ull * (u64)i;
    wrong += reg(&walked, XMM6 + 16 * (i - 6)) != want || reg(&walked, XMM6 + 16 * (i - 6) + 8) != want;
  }
  check_i(" xmm6 to xmm15", wrong, 0);
  if (failures != failed) {
    put_str("FAIL: all of that, ");
    put_str(what);
    put_str("\n");
  }
}

static void walk_tests(void) {
  walk_test("walking out of keep", (void *)keep, keep_expected(6, 1.5));
  walk_test("walking out of big_frame", (void *)big_frame, 6 + 1.5 + 13);
  walk_test("walking out of huge_frame", (void *)huge_frame, keep_expected(6, 1.5));
  walk_test("walking out of moving_frame", (void *)moving_frame, keep_expected(6, 1.5));
}
#endif

#ifndef _WIN32
/* A stack as Windows gives it: memory comes one page at a time, when the
   page right below the used ones is touched. Touching a page further down
   is counted in `skipped` (Windows would end the program). */
static char *stack_bottom, *stack_committed;
static volatile int stack_faults, stack_skipped;

static void stack_fault(int sig, siginfo_t *info, void *context) {
  char *page = (char *)((u64)info->si_addr & ~4095ull);
  (void)sig;
  (void)context;
  if (page < stack_bottom || page >= stack_committed) _exit(97);
  if (page != stack_committed - 4096) stack_skipped++;
  stack_faults++;
  mprotect(page, (u64)(stack_committed - page), PROT_READ | PROT_WRITE);
  stack_committed = page;
}

struct stack_run {
  int far;
  double result;
  int faults;
  double moving;
};

static void *on_guarded_stack(void *arg) {
  struct stack_run *run = arg;
  static char handler_stack[65536];
  stack_t alt;
  struct sigaction action, old;
  char *here = (char *)__builtin_frame_address(0);
  alt.ss_sp = handler_stack;
  alt.ss_size = sizeof handler_stack;
  alt.ss_flags = 0;
  sigaltstack(&alt, 0);
  memset(&action, 0, sizeof action);
  action.sa_sigaction = stack_fault;
  action.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigaction(SIGSEGV, &action, &old);
  /* Everything below the page in use is still to be asked for. */
  stack_committed = (char *)((u64)here & ~4095ull);
  mprotect(stack_bottom, (u64)(stack_committed - stack_bottom), PROT_NONE);
  if (run->far) {
    /* What code that does not ask page by page does. */
    volatile char *far = here - 70000;
    *far = 1;
  } else {
    run->result = big_frame((void *)scramble, 7, 1.5);
    run->faults = stack_faults;
    run->moving = moving_frame((void *)scramble, 100000, 1.5);
  }
  sigaction(SIGSEGV, &old, 0);
  return 0;
}

static void run_on_guarded_stack(struct stack_run *run) {
  u64 size = 1 << 20;
  pthread_attr_t attr;
  pthread_t thread;
  stack_bottom = mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  stack_faults = stack_skipped = 0;
  pthread_attr_init(&attr);
  pthread_attr_setstack(&attr, stack_bottom, size);
  pthread_create(&thread, &attr, on_guarded_stack, run);
  pthread_join(thread, 0);
  munmap(stack_bottom, size);
}

static void stack_tests(void) {
  struct stack_run run = {1, 0, 0, 0};
  /* The test itself: a far touch is seen. */
  run_on_guarded_stack(&run);
  check("guarded stack: a far touch is seen", stack_skipped == 1);
  run.far = 0;
  run_on_guarded_stack(&run);
  check_d("big_frame on a guarded stack", run.result, 7 + 1.5 + 15);
  check_i("the pages touched out of order", stack_skipped, 0);
  check("big_frame: its 70000 bytes were asked for page by page", run.faults >= 17);
  check_d("moving_frame on a guarded stack", run.moving, keep_expected(100000, 1.5));
  check("moving_frame: its 218000 bytes were asked for page by page", stack_faults >= 52);
}
#endif

static void fixed_tests(void) {
  struct big b = make_big(11, 2.5, 33, 4, 5);
  char raw[40];
  void *out;
  double result = 0;
  unsigned changed;
  check("make_big", b.a == 11 && b.b == 2.5 && b.c == 33 && b.d == 45 && b.e == 5);
  /* The address of the result comes back in rax. */
  out = ((MS void *(*)(void *, i64, double, i64, i64, i64))(void *)make_big)(raw, 1, 2, 3, 4, 5);
  check("make_big returns the address of its result", out == (void *)raw);
  check_d("use_big", use_big(10, 1.25), 11 + 2.5 + 30 + 6 + 5);
  check_d("use_big_ind", use_big_ind((void *)c_big, -3, 0.5), -2 + 1.0 - 9 - 7 + 5);

  check_i("scramble", scramble(20), 41);
  check_d("keep", keep((void *)scramble, 5, 0.5), keep_expected(5, 0.5));
  changed = check_saved((void *)keep, (void *)scramble, -9, 2.25, &result);
  check_d("keep, registers watched", result, keep_expected(-9, 2.25));
  check_i("keep: registers changed", changed, 0);
  changed = check_saved((void *)big_frame, (void *)scramble, 3, 0.75, &result);
  check_d("big_frame", result, 3 + 0.75 + 7);
  check_i("big_frame: registers changed", changed, 0);
  changed = check_saved((void *)huge_frame, (void *)scramble, -4, 0.125, &result);
  check_d("huge_frame", result, keep_expected(-4, 0.125));
  check_i("huge_frame: registers changed", changed, 0);
  changed = check_saved((void *)moving_frame, (void *)scramble, -4, 0.125, &result);
  check_d("moving_frame", result, keep_expected(-4, 0.125));
  check_i("moving_frame: registers changed", changed, 0);
  changed = check_saved((void *)moving_frame, (void *)scramble, 200000, 0.5, &result);
  check_d("moving_frame, larger", result, keep_expected(200000, 0.5));
  check_i("moving_frame, larger: registers changed", changed, 0);
  /* The watch itself: a function that changes registers is seen. */
  changed = check_saved((void *)breaks_saved, (void *)0, 0, 0, &result);
  check_i("check_saved sees rdi and xmm7 change", changed, (1 << 2) | (1 << 8));

  check_d("call_variadic", call_variadic(3, 0.5), c_vsum("didiidd", 0.5, (i64)3, 1.5, (i64)4, (i64)5, 2.5, 3.5));
  check_d("call_variadic value", call_variadic(3, 0.5), 0.5 + 2 * 3 + 3 * 1.5 + 4 * 4 + 5 * 5 + 6 * 2.5 + 7 * 3.5);
  check_d("call_variadic_ind", call_variadic_ind((void *)c_vsum, -2, 4.0),
          4.0 + 2 * -2 + 3 * 5.0 + 4 * -1 + 5 * 0 + 6 * 6.0 + 7 * 7.0);
  check_d("call_vfirst", call_vfirst(1.5), 1.5 + 2 * 2.5 + 3 * 3.5 + 4 * 4.5 + 5 * 5.5 + 6 * 6.5);

  check_i("c_ret8", c_ret8(0x1f0), (signed char)0xf0);
  check_i("narrow_results", narrow_results((void *)c_ret8, (void *)c_ret32, 0x1234567890abcdf0ll),
          (i64)(signed char)0xf0 + (i64)(int)0x90abcdf0);

  check("fn_table[0]", fn_table[0] == (void *)fact);
  check("fn_table[1]", *(const char *)fn_table[1] == 'i');
  check_i("fact through fn_table", ((MS i64 (*)(i64))fn_table[0])(10), 3628800);

  check_i("say", say("sys write from RYVEX\n", 21, 1), 21);
  check_i("say to no file", say("nothing\n", 8, 7), -9);
#ifdef _WIN32
  walk_tests();
#else
  stack_tests();
#endif
}

static void generated_tests(void);

#ifdef _WIN32
void start(void) {
#else
int main(void) {
#endif
  fixed_tests();
  generated_tests();
  put_str("checked ");
  put_num(checks);
  put_str(", failed ");
  put_num(failures);
  put_str("\n");
  /* `sys exit` of RYVEX code ends the program. */
  quit(failures ? 1 : 0);
  leave(99);
#ifndef _WIN32
  return 99;
#endif
}
