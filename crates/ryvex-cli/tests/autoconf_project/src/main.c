#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include "probe.h"

int main(int argc, char **argv)
{
    char *s = probe_join(PACKAGE_NAME, argc > 1 ? argv[1] : "none");
    printf("%s %d %d %d\n", s, SIZEOF_INT, SIZEOF_LONG, SIZEOF_VOID_P);
#ifdef WORDS_BIGENDIAN
    puts("big-endian");
#else
    puts("little-endian");
#endif
#if defined HAVE_STRDUP && !defined HAVE_NO_SUCH_FUNCTION && !defined HAVE_NO_SUCH_HEADER_H
    puts("functions and headers as expected");
#endif
    printf("%.3f %lu %d\n", probe_norm(3, 4), probe_mix(14695981039346656037UL, s) % 1000003, PROBE_BUFSIZ > 0);
    free(s);
    return 0;
}
