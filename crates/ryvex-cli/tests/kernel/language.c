/* What the sources of a kernel ask of the language: built with
 * -fms-anonymous-structs. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int bad;
#define CHECK(c) do { if (!(c)) { bad++; printf("%d: %s\n", __LINE__, #c); } } while (0)

/* The members of a structure named elsewhere, without a name of their own. */
struct point { int x, y; };
typedef struct { short k; } alone;
struct shape { char kind; struct point; const alone; union { long area; struct { char a, b; }; }; };

/* Keywords in the spellings of GNU. */
static __inline__ int added(__const__ int *__restrict__ a, __volatile__ __signed__ int *b) { return *a + *b; }
__extension__ typedef long long wide;

/* An enumeration named before its constants. */
enum mode;
enum mode mode_of(int);
struct modes { int (*of)(enum mode, int); };
enum mode { LOW, MIDDLE, HIGH };
enum mode mode_of(int x) { return x > 2 ? HIGH : LOW; }
static int plus(enum mode m, int n) { return m + n; }

/* Ranges of cases, large ones too. */
static int range(int x) {
  switch ((unsigned)x) {
  case 0x70000000 ... 0x7fffffff: return 1;
  case 1 ... 100000: return 2;
  case 0x60000000 ... 0x6fffffff: return 4;
  default: return 3;
  }
}

/* Constants that the linker gives, as integers. */
union stack { long words[4]; char bytes[4096]; } the_stack;
unsigned long top = (unsigned long)&the_stack + sizeof(the_stack) - 16;
extern const void code_starts;
__asm__(".pushsection .rodata\n.globl code_starts\ncode_starts: .asciz \"abc\"\n.popsection");

/* The value of a compound literal in what is there from the start. */
typedef struct { } nothing;
typedef struct { nothing n; } lock;
typedef struct { int v; short w; } pair;
struct object { int a; lock l; pair p; void *self; struct { pair p; union { int i; char c[4]; }; } deep[2]; };
struct object objects[2] = {
  [0] = (struct object){ .a = 1, .l = (lock){ { } }, .p = { 4 }, .self = &objects,
                         .deep = { [1] = { .p = (pair){ 5, 6 }, .c = "abc" } } },
  [1].p = (pair){ 7, 8 }, [1].p.w = 9,
};
pair pairs[] = { (pair){ 1, 2 }, (pair){ 3, 4 }, { 5, 6 } };

/* Pragmas from macros. */
#define SAID_1(s) #s
#define SAID(s) _Pragma(SAID_1(GCC diagnostic s))
SAID(push)
SAID(ignored "-Wunused")
SAID(pop)

/* Constants that the compiler knows of strings. */
_Static_assert(!__builtin_strcmp("<=", "<=") && __builtin_strcmp("a", "b") < 0, "");
_Static_assert(__builtin_strncmp("abc", "abd", 2) == 0 && __builtin_memcmp("abc", "abb", 3) > 0, "");
_Static_assert(__builtin_isdigit('0') && !__builtin_isdigit('a') && __builtin_strlen("four") == 4, "");

/* Functions that do not return, and what is not one of them. */
static int reached;
static void set(void (*handler)(void) __attribute__((noreturn))) { reached += handler != 0; }
void stop(int) __attribute__((noreturn));
int stops(int x) { if (x > 5) stop(x); return x * 2; }

static __attribute__((noinline)) long sum(int n, ...) {
  va_list l;
  long s = 0;
  va_start(l, n);
  while (n--) s = s * 3 + va_arg(l, long);
  va_end(l);
  return s;
}

/* The cases that a condition leaves, and those that every way to a switch
 * gives: nothing calls the function that is not there, but without the passes
 * that say so (-DNOWHERE). */
void nowhere(void);
#ifdef NOWHERE
void nowhere(void) { bad++; }
#endif
static __attribute__((noinline)) int cases(int x) {
  if (x > 3) switch (x) { case 3: nowhere(); return 1; case 4: return 2; case 9: return 11; }
  if (x == 2) switch (x) { case 2: return 5; case 4: nowhere(); }
  return 0;
}
static __attribute__((noinline)) int from_states(int x) {
  enum { DONE, LOCKED, FREE } state = x & 1 ? LOCKED : FREE;
  if (x > 100) state = state == LOCKED ? FREE : LOCKED;
  switch (state) {
  case DONE: nowhere(); return 0;
  case LOCKED: return 1;
  case FREE: return 2;
  }
  return 9;
}

/* Where a constant is wanted, what is not one is known at once. */
#define FIELD(x) \
  __builtin_choose_expr(__builtin_constant_p(x), (x) << 16 | (x), ({ __typeof__(x) once = (x); once << 16 | once; }))
struct width { int w : __builtin_constant_p(bad) + 3; };

static int __attribute__((noinline)) constants(int x) {
  static int c = __builtin_constant_p(x) + 4;
  int a[__builtin_constant_p(x) ? 7 : 3];
  _Static_assert(__builtin_choose_expr(__builtin_constant_p(4) && __builtin_constant_p(x), 1, 2) == 2, "");
  return FIELD(8) + FIELD(x++) + c * 100 + (int)sizeof a + x;
}

int main(int argc, char **argv) {
  struct shape s = { .kind = 1, .x = 2, .y = 3, .k = 4, .b = 5 };
  CHECK(s.x + s.y == 5 && s.k == 4 && s.b == 5 && offsetof(struct shape, x) == sizeof(int));
  int a = 1;
  __volatile__ __signed__ int b = 2;
  __typeof__(a) c = __extension__({ 3; });
  CHECK(added(&a, &b) == 3 && c == 3 && sizeof(wide) == 8);

  struct modes modes = { .of = plus };
  CHECK(mode_of(3) == HIGH && modes.of(MIDDLE, 2) == 3);
  CHECK(range(0x70000001) == 1 && range(100000) == 2 && range(100001) == 3 && range(-5) == 3);
  CHECK(range(0x65000000) == 4 && range(0) == 3 && range(1) == 2);

  CHECK(top == (unsigned long)&the_stack.bytes[4096 - 16]);
  CHECK(!memcmp(&code_starts, "abc", 4));
  CHECK(objects[0].a == 1 && objects[0].p.v == 4 && objects[0].self == objects && objects[0].deep[1].p.w == 6);
  CHECK(!strcmp(objects[0].deep[1].c, "abc") && objects[1].p.v == 7 && objects[1].p.w == 9 && !objects[1].a);
  CHECK(pairs[1].v == 3 && pairs[2].w == 6);
  static struct object kept = (struct object){ .a = 2, .deep = { { .i = 9 } } };
  CHECK(kept.a == 2 && kept.deep[0].i == 9 && !kept.deep[1].i);

  /* The place of an element whose number is known when the program runs. */
  CHECK(offsetof(struct object, deep[argc].p.w) == offsetof(struct object, deep[1].p.w));

  set((void *)main);
  CHECK(reached == 1 && stops(argc) == 2);
  CHECK(sum(9, 1L, 2L, 3L, 4L, 5L, 6L, 7L, 8L, 9L) == 14757 && sum(2, 5L, 7L) == 22);
  CHECK(cases(4) == 2 && cases(9) == 11 && cases(3) == 0 && cases(2) == 5 && cases(7) == 0);
  CHECK(from_states(1) == 1 && from_states(2) == 2 && from_states(101) == 2 && from_states(102) == 1);
  struct width width = { 3 };
  CHECK(constants(1) == 0x80008 + 0x10001 + 400 + 12 + 2 && width.w == 3);
  printf("%d bad\n", bad);
  return bad != 0;
}

/* Reached when `stops` returns from a function that does not. */
void stop(int x) { printf("stopped by %d\n", x); for (;;) __builtin_trap(); }
