/* <errno.h>: errno is an object each thread has, the library sets it, and
   the three numbers of C are apart. */
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int *where = &errno;
    char text[256];
    FILE *f;
    long v;
    errno = 0;
    printf("cleared: %d\n", errno);
    *where = 5;
    printf("through its address: %d\n", errno);
    errno = 0;
    v = strtol("999999999999999999999999999999", NULL, 10);
    printf("strtol: range %d, the largest long %d\n", errno == ERANGE, v == (long)(~0UL >> 1));
    errno = 0;
    f = fopen("no such directory/no such file", "r");
    printf("fopen: %d, no entry %d\n", f != NULL, errno == ENOENT);
    errno = 0;
    printf("strtod: %d", strtod("1e99999", NULL) == HUGE_VAL);
    printf(", range %d\n", errno == ERANGE);
    printf("apart: %d, positive: %d\n", EDOM != ERANGE && ERANGE != EILSEQ && EDOM != EILSEQ,
           EDOM > 0 && ERANGE > 0 && EILSEQ > 0);
    /* The text of an error may be written over by the next one. */
    strcpy(text, strerror(EDOM));
    printf("texts: %d\n", strlen(text) > 0 && strcmp(text, strerror(ERANGE)) != 0);
#if EDOM == ERANGE || !defined EILSEQ
#error the numbers are for #if too
#endif
    return 0;
}
