/* Constructors and destructors of several priorities. The C library of
   Windows calls the constructors by priority, the lowest first, before
   main; then, once the functions given to atexit have run, the destructors
   in the same order. Those of one priority run in the order of their
   declarations, in the order of the objects. On Linux the destructors run
   in the other order: the default priority first, the lowest last (the
   tests of ryvex-c for Linux, cross.rs, and of ryvex-llvm, programs.rs,
   run it too). The tests compile the two halves apart (FIRST, SECOND) to
   mix the objects of two compilers; without either, the program is
   whole. */
#include <stdio.h>
#include <stdlib.h>

#ifndef SECOND
int steps;

static void given_to_atexit(void) { printf("atexit: given by a constructor\n"); }

__attribute__((constructor)) static void first_default(void) {
    steps += 1;
    printf("first: constructor\n");
}

__attribute__((constructor(150))) static void first_150(void) {
    printf("first: constructor 150\n");
    atexit(given_to_atexit);
}

__attribute__((constructor(400))) static void first_400(void) {
    steps += 10;
    printf("first: constructor 400\n");
}

__attribute__((destructor(300))) static void first_end_300(void) { printf("first: destructor 300\n"); }

__attribute__((destructor)) static void first_end(void) { printf("first: destructor, %d steps\n", steps); }

int main(void) {
    printf("main: %d steps\n", steps);
    steps = -1;
    return 0;
}
#endif

#ifndef FIRST
extern int steps;

__attribute__((constructor(101))) static void second_101(void) {
    steps += 100;
    printf("second: constructor 101\n");
}

__attribute__((constructor)) void second_default(void) {
    steps += 1000;
    printf("second: constructor\n");
}

__attribute__((constructor(200))) static void second_200(void) { printf("second: constructor 200\n"); }

__attribute__((constructor(65535), used)) static void second_65535(void) {
    printf("second: constructor 65535\n");
}

__attribute__((destructor(200))) static void second_end_200(void) { printf("second: destructor 200\n"); }

__attribute__((destructor)) void second_end(void) { printf("second: destructor\n"); }
#endif
