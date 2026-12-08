/* Variables of the C library, reached from the code without a call:
   stdin, stdout, stderr, optind, optarg, environ; read, written, their
   addresses taken in code and in data. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static FILE **streams[] = {&stdin, &stdout, &stderr};
static int *index_of_getopt = &optind;

int main(void) {
    fputs("fputs to stdout\n", stdout);
    fprintf(stdout, "fprintf %d %s\n", 42, "to stdout");
    fprintf(stderr, "to stderr, not compared\n");
    printf("streams %d %d %d\n", stdin != NULL, stdout != NULL, stderr != NULL);
    printf("in data %d %d %d\n", *streams[0] == stdin, *streams[1] == stdout, *streams[2] == stderr);
    printf("distinct %d\n", stdin != stdout && stdout != stderr);
    printf("optind %d opterr %d same %d\n", optind, opterr, index_of_getopt == &optind);
    int *p = &optind;
    *p = 7;
    printf("optind written %d\n", optind);
    optind = 1;
    char *args[] = {"prog", "-a", "-b", "value", "rest", NULL};
    int c;
    while ((c = getopt(5, args, "ab:")) != -1) printf("option %c %s\n", c, optarg ? optarg : "-");
    printf("optind after %d: %s\n", optind, args[optind]);
    int n = 0;
    for (char **e = environ; *e; e++) n++;
    printf("environ %d\n", n > 0 && environ != NULL);
    setenv("RYVEX_EXTERNS", "set", 1);
    int found = 0;
    for (char **e = environ; *e; e++) found |= strcmp(*e, "RYVEX_EXTERNS=set") == 0;
    printf("environ sees setenv %d\n", found);
    fflush(stdout);
    FILE *saved = stdout;
    stdout = stderr;
    stdout = saved;
    puts("stdout restored");
    return 0;
}
