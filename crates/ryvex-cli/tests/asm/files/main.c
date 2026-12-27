/* The functions of the files of assembly beside, called and checked. */
#include <stdio.h>
#include <string.h>

long asm_sum(const int *p, long n);
int asm_abs_sum(int a, int b);
int asm_count(void);
const char *asm_name(int i);
int asm_of_c(void);
int asm_weak(void);
extern _Thread_local int asm_slot;
extern int asm_started, asm_table[];
extern const unsigned char asm_size;
int c_value = 41;

int c_square(int x) { return x * x; }

static int bad;

static void check(int right, const char *what) {
    if (!right) {
        printf("bad: %s\n", what);
        bad++;
    }
}

int main(void) {
    int numbers[] = {1, -2, 3000000, 4, 5};
    check(asm_sum(numbers, 5) == 3000008 && asm_sum(numbers, 0) == 0, "sum");
    check(asm_abs_sum(-3, 4) == 7, "abs through the table of the linker");
    check(asm_count() == 8 && asm_count() == 9 && asm_slot == 9, "a variable of the thread");
    asm_slot = 20;
    check(asm_count() == 21, "the same, written by C");
    check(!strcmp(asm_name(0), "zero") && !strcmp(asm_name(1), "one") && !strcmp(asm_name(2), "many; # of them"), "names");
    check(asm_name(7) == 0, "no name");
    c_value = 5;
    check(asm_of_c() == 5 + 49, "a variable and a function of C");
    check(asm_started == 1, "run before main");
    check(asm_weak() == 3, "a weak function");
    check(asm_table[0] == 1 && asm_table[1] == 4 && asm_table[2] == 9 && asm_table[3] == 99, "a table made by a macro");
    check(asm_size == 12, "a size");
    printf("%d bad\n", bad);
    return bad;
}
