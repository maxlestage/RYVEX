/* Constructors and destructors of several priorities in a program that
   needs no C library, as windows/c/constructors.c has them: on Linux the
   startup code calls the constructors by priority, the lowest first, the
   default last, before main; then the destructors in the other order: the
   default priority first, the lowest last. Those of one priority run in
   the order of their declarations, in the order of the objects. The tests
   compile the two halves apart (FIRST, SECOND) to link two objects;
   without either, the program is whole. With EXIT, main ends the program
   with exit (__ryvex_exit for RYVEX) instead of returning: the destructors
   run all the same. */
#ifdef __RYVEX__
#define sys_write(p, n) __ryvex_write(1, p, n)
#define sys_exit(n) __ryvex_exit(n)
#else
long write(int, const void *, unsigned long);
void exit(int);
#define sys_write(p, n) write(1, p, n)
#define sys_exit(n) exit(n)
#endif

static void say(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    sys_write(s, n);
}

static void say_number(const char *before, int v, const char *after) {
    char digits[16];
    int n = sizeof digits;
    unsigned u = v < 0 ? -(unsigned)v : (unsigned)v;
    do digits[--n] = (char)('0' + u % 10); while (u /= 10);
    if (v < 0) digits[--n] = '-';
    say(before);
    sys_write(digits + n, sizeof digits - n);
    say(after);
}

#ifndef SECOND
int steps;

__attribute__((constructor)) static void first_default(void) {
    steps += 1;
    say("first: constructor\n");
}

__attribute__((constructor(150))) static void first_150(void) { say("first: constructor 150\n"); }

__attribute__((constructor(400))) static void first_400(void) {
    steps += 10;
    say("first: constructor 400\n");
}

__attribute__((destructor(300))) static void first_end_300(void) { say("first: destructor 300\n"); }

__attribute__((destructor)) static void first_end(void) { say_number("first: destructor, ", steps, " steps\n"); }

int main(void) {
    say_number("main: ", steps, " steps\n");
    steps = -1;
#ifdef EXIT
    sys_exit(3);
#endif
    return 0;
}
#endif

#ifndef FIRST
extern int steps;

__attribute__((constructor(101))) static void second_101(void) {
    steps += 100;
    say("second: constructor 101\n");
}

__attribute__((constructor)) void second_default(void) {
    steps += 1000;
    say("second: constructor\n");
}

__attribute__((constructor(200))) static void second_200(void) { say("second: constructor 200\n"); }

__attribute__((constructor(65535), used)) static void second_65535(void) { say("second: constructor 65535\n"); }

__attribute__((destructor(200))) static void second_end_200(void) { say("second: destructor 200\n"); }

__attribute__((destructor)) void second_end(void) { say("second: destructor\n"); }
#endif
