/* The macros of <math.h> that tell the class of a float: the program of
   float_classes.c with those the headers of the C library give. */
#include <math.h>
#include <stdio.h>

/* Functions in the headers of these systems. */
#if defined _WIN32 || defined __APPLE__ || defined __FreeBSD__
#define NOT_CONSTANT
#endif
#define main classes
#include "float_classes.c"
#undef main

int main(void) {
    printf("%d %d\n", FP_NAN == FP_ZERO, math_errhandling != 0);
    fflush(stdout);
    return classes();
}
