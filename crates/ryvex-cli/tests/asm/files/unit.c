// A unit with assembly out of its functions: code, data, macros and
// sections that the rest of the unit uses, and that use it.
#include <stdio.h>

static int bad;

static void check(const char *what, long got, long wanted) {
    if (got != wanted) {
        printf("%s: %ld, not %ld\n", what, got, wanted);
        bad++;
    }
}

#if defined(__x86_64__)
#define POINTER ".quad"
#define CODE "@progbits"
#define FUNCTION "@function"
#define RETURN(value) "movl $" value ", %eax\n ret\n"
#define JUMP(name) "jmp " name "\n"
#define LOAD(name) "movl " name "(%rip), %eax\n ret\n"
#elif defined(__i386__)
#define POINTER ".long"
#define CODE "@progbits"
#define FUNCTION "@function"
#define RETURN(value) "movl $" value ", %eax\n ret\n"
#define JUMP(name) "jmp " name "\n"
#define LOAD(name) "movl " name ", %eax\n ret\n"
#elif defined(__riscv)
#define POINTER ".dword"
#define CODE "@progbits"
#define FUNCTION "@function"
#define RETURN(value) "li a0, " value "\n ret\n"
#define JUMP(name) "tail " name "\n"
#define LOAD(name) "lw a0, " name "\n ret\n"
#else
#define POINTER ".xword"
#define CODE "%progbits"
#define FUNCTION "%function"
#define RETURN(value) "mov w0, #" value "\n ret\n"
#define JUMP(name) "b " name "\n"
#define LOAD(name) "adrp x0, " name "\n ldr w0, [x0, #:lo12:" name "]\n ret\n"
#endif

// A macro that the next texts use; `%` is itself there.
asm(".macro function name\n"
    " .globl \\name\n .hidden \\name\n .type \\name, " FUNCTION "\n .p2align 4\n"
    "\\name:\n"
    ".endm\n"
    ".macro end name\n .size \\name, . - \\name\n.endm");

int answer(void);
asm(".text\nfunction answer\n" RETURN("42") "end answer");

// What only the assembly uses of the unit.
static int twice(int n) { return 2 * n; }
static int counter = 5;
extern int through(int);
__asm__("function through\n" JUMP("twice") "end through");
extern int count(void);
asm volatile("function count; " LOAD("counter") "end count");

// A table that several texts make, each a line of it, with its bounds.
#define LINE(name, value) \
    static const char name##_text[] = #value; \
    asm(".pushsection lines, \"aw\", " CODE "\n .balign 8\n " POINTER " " #name "_text, " #value "\n .popsection")
struct line {
    const char *text;
    long value;
};
extern const struct line first_line[], last_line[];
asm(".pushsection lines, \"aw\"\n .balign 8\n first_line:\n .popsection");
LINE(one, 11);
LINE(two, 22);
LINE(three, 33);
asm(".section lines\n last_line:\n .text");

// A weak definition here, and what is said of a function of C.
int soft(void);
asm(".weak soft\nsoft: " RETURN("7"));
int hard(void) { return 8; }
asm(".weak hard; .globl other_name; .set other_name, hard");
int other_name(void);

int main(void) {
    check("answer", answer(), 42);
    check("through", through(21), 42);
    counter++;
    check("count", count(), 6);
    int lines = 0;
    for (const struct line *l = first_line; l < last_line; l++) {
        char text[8];
        snprintf(text, sizeof text, "%ld", l->value);
        check("text", l->text[0] == text[0] && l->text[1] == text[1] && !l->text[2], 1);
        check("value", l->value, 11 * ++lines);
    }
    check("lines", lines, 3);
    check("soft", soft(), 7);
    check("other", other_name(), 8);
    printf("%d bad\n", bad);
    return bad != 0;
}
