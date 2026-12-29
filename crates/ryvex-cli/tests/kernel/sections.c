/* What the statements of a kernel write in other sections than that of their
 * function: tables of places in the code, of files and lines, the code that a
 * processor with an instruction more has written over the first, strings.
 * Built with -DALONE without its counterpart in C. */
#include <stdio.h>
#include <string.h>

static int bad;
#define CHECK(c) do { if (!(c)) { bad++; printf("%d: %s\n", __LINE__, #c); } } while (0)

/* A place that may fault, and where to go then. */
struct entry { int where, to; };
extern const struct entry __start_faults[], __stop_faults[];

struct bug { int where, file; unsigned short line, flags; };
extern struct bug __start_bugs[], __stop_bugs[];

static __attribute__((noinline)) int loads(const int *p) {
  int v;
#if defined(__x86_64__) || defined(__i386__)
  __asm__ volatile("1: movl %1, %0\n2:\n"
                   ".pushsection faults,\"a\"\n.balign 4\n.long 1b - ., 2b - .\n.popsection"
                   : "=r"(v) : "m"(*p));
#elif defined(__aarch64__)
  __asm__ volatile("1: ldr %w0, %1\n2:\n"
                   ".pushsection faults,\"a\"\n.balign 4\n.long 1b - ., 2b - .\n.popsection"
                   : "=r"(v) : "m"(*p));
#else
  __asm__ volatile("1: lw %0, %1\n2:\n"
                   ".pushsection faults,\"a\"\n.balign 4\n.long 1b - ., 2b - .\n.popsection"
                   : "=r"(v) : "m"(*p));
#endif
  return v;
}

/* Inlined in several places, but at -O0: each has its own entry. */
static inline __attribute__((always_inline)) void warn(int on) {
  if (__builtin_expect(on, 0))
    __asm__ volatile("1: nop\n"
                     ".pushsection bugs,\"aw\"\n"
                     "2:\t.long 1b - .\n\t.long %c0 - .\n\t.short %c1\n\t.short %c2\n\t.org 2b + %c3\n"
                     ".popsection"
                     : : "i"(__FILE__), "i"(__LINE__), "i"(5), "i"(sizeof(struct bug)));
}

__attribute__((noinline)) int warns(int x) {
  warn(x > 3);
  if (x > 5) warn(x > 7);
  return x * 2;
}

/* Two sections, one after the other, the second named by the first. */
struct text { int at; };
extern const struct text __start_texts[], __stop_texts[];
__attribute__((noinline)) void names(void) {
  __asm__ volatile(".pushsection words,\"aMS\",%progbits,1\n7: .asciz \"from here\"\n.popsection\n"
                   ".pushsection texts,\"a\"\n.balign 4\n.long 7b - .\n.popsection");
}

/* A subsection: code that is not where the statement is, but after the
   functions of the section, and that comes back. */
#if defined(__x86_64__) || defined(__i386__)
#define GO "jmp "
#define ADD_TO(n) "addl $" #n ", %0\n"
#elif defined(__aarch64__)
#define GO "b "
#define ADD_TO(n) "add %w0, %w0, #" #n "\n"
#else
#define GO "j "
#define ADD_TO(n) "addi %0, %0, " #n "\n"
#endif
__attribute__((noinline)) int apart(int x) {
  __asm__ volatile(GO "1f\n2:\n.subsection 2\n" ADD_TO(1000) GO "2b\n.subsection 1\n1: " ADD_TO(100) ".previous\n.subsection 0"
                   : "+r"(x));
  return x + 1;
}
__attribute__((noinline)) int apart_too(int x) {
  __asm__ volatile goto("701:\n.pushsection words,\"aMS\",%%progbits,1\n.popsection\n.subsection 1\n702: " GO "%l[there]\n.previous\n"
                        ".pushsection texts,\"a\"\n.popsection" : : : : there);
  return x;
there:
  return -x;
}

/* A label that the rest of the program sees. */
__attribute__((noinline)) int marked(int x) {
  __asm__ volatile("middle_of_marked:\n.globl end_of_marked\nend_of_marked:" : "+r"(x));
  return x + 1;
}
extern const char middle_of_marked[], end_of_marked[];

#if defined(__x86_64__) || defined(__i386__)
/* As long as what may be written over it: a size from labels that follow. */
struct other { int old, new; unsigned char bytes, long_as; } __attribute__((packed));
extern const struct other __start_others[], __stop_others[];
__attribute__((noinline)) int other(int x) {
  __asm__("771: addl $1, %0\n772:\n"
          ".skip -(((775f - 774f) - (772b - 771b)) > 0) * ((775f - 774f) - (772b - 771b)), 0x90\n773:\n"
          ".pushsection others,\"a\"\n.long 771b - .\n.long 774f - .\n.byte 773b - 771b\n.byte 775f - 774f\n"
          ".popsection\n"
          ".pushsection .replacement,\"ax\"\n774: addl $0x12345678, %0\n775:\n.popsection"
          : "+r"(x));
  return x;
}
/* Macros, repetitions, the address of a label pushed. */
__attribute__((noinline)) int macros(int x) {
  __asm__(".macro twice reg\naddl \\reg, \\reg\n.endm\ntwice %0\n.rept 2\nincl %0\n.endr\n.purgem twice" : "+r"(x));
  return x;
}
#endif

static const char *place(const int *p) { return (const char *)p + *p; }

int main(void) {
  int v = 42;
  CHECK(loads(&v) == 42);
  CHECK(__stop_faults - __start_faults == 1);
  CHECK(place(&__start_faults->to) - place(&__start_faults->where) >= 2);
  CHECK(place(&__start_faults->where) >= (const char *)loads);

  CHECK(apart(5) == 1106);
  CHECK(apart_too(8) == 8);
  CHECK(warns(9) == 18);
  CHECK(__stop_bugs - __start_bugs >= 1);
  int lines = 0;
  for (struct bug *b = __start_bugs; b < __stop_bugs; b++) {
    CHECK(!strcmp(place(&b->file), __FILE__) && b->flags == 5);
    CHECK(place(&b->where) != 0);
    lines += b->line;
  }
  CHECK(lines > 0);

  names();
  CHECK(__stop_texts - __start_texts == 1 && !strcmp(place(&__start_texts->at), "from here"));

  CHECK(marked(4) == 5);
  CHECK(middle_of_marked == end_of_marked && middle_of_marked >= (const char *)marked);

#if defined(__x86_64__) || defined(__i386__)
  CHECK(other(2) == 3 && macros(5) == 12);
  const struct other *o = __start_others;
  CHECK(__stop_others - o == 1 && o->bytes == o->long_as && o->bytes >= 5);
  CHECK(!memcmp(place(&o->new) + o->long_as - 4, "\x78\x56\x34\x12", 4));
#endif
  printf("%d bad\n", bad);
  return bad != 0;
}
