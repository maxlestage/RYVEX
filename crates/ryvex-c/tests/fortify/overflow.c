/* A copy past the end of an object, of a length the compiler does not
   know: with _FORTIFY_SOURCE=2 the C library stops the program, as it
   does for clang's. An array of the frame (ON_STACK) is checked at every
   level with bionic, from -O1 on with glibc; memory of malloc only once
   optimized, the size of the object being known then. Without the checks,
   the program prints (the memory of malloc has room past the 8 bytes). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    (void)argv;
    char text[32];
    memset(text, 'z', sizeof text);
    text[8 + argc] = 0;
#ifdef ON_STACK
    char small[8];
#else
    char *small = malloc(8);
#endif
    strcpy(small, text);
    printf("copied %zu\n", strlen(small));
    return 0;
}
