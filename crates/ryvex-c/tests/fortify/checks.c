/* The functions the headers of the C library check with _FORTIFY_SOURCE,
   called within the sizes of their objects: what the program prints is
   the same whatever compiles it, with or without the checks.
   WITHOUT_SOCKETS leaves out <sys/socket.h> and <poll.h>, for the C
   libraries of other machines unpacked without the headers of Linux. */
#include <fcntl.h>
#ifndef WITHOUT_SOCKETS
#include <poll.h>
#include <sys/socket.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

struct record {
    char name[8];
    int count;
    char tail[12];
};

static int formatted(char *out, size_t n, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(out, n, fmt, ap);
    va_end(ap);
    return r;
}

static int printed(char *out, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsprintf(out, fmt, ap);
    va_end(ap);
    return r;
}

/* Through a pointer whose object the compiler does not see. */
static void __attribute__((noinline)) fill(char *p, size_t n, int c) {
    memset(p, c, n);
    p[n - 1] = 0;
}

int main(int argc, char **argv) {
    (void)argv;
    char buf[16];
    char big[64];
    struct record r;
    int k = argc + 2;

    memset(buf, 'x', sizeof buf);
    memcpy(buf, "abcdef", 7);
    memmove(buf + 1, buf, 4);
    printf("memcpy/memmove: %s\n", buf);
    strcpy(buf, "hello");
    strcat(buf, ", you");
    strncat(buf, "!!!!!!!!", 2);
    printf("strcpy/strcat: %s %zu\n", buf, strlen(buf));
    strncpy(big, "short", sizeof big);
    printf("strncpy: %s %d\n", big, big[40]);
    char *end = stpcpy(big, "stp");
    printf("stpcpy: %s %td\n", big, end - big);
    snprintf(buf, sizeof buf, "%d-%s-%d", k, "snprintf", 12345);
    printf("snprintf: %s\n", buf);
    sprintf(big, "%s=%d", "sprintf", k);
    printf("sprintf: %s\n", big);
    formatted(buf, sizeof buf, "%s %d", "vsnprintf", k * 1000);
    printf("vsnprintf: %s\n", buf);
    printed(big, "%s %x", "vsprintf", 255);
    printf("vsprintf: %s\n", big);
    printf("memchr/strchr/strrchr: %s %s %s\n", (char *)memchr(big, 'p', strlen(big)), strchr(big, 's'),
           strrchr(big, 's'));

    memset(&r, 0, sizeof r);
    strcpy(r.name, "seven..");
    memcpy(r.tail, "tail", 5);
    snprintf(r.tail, sizeof r.tail, "%s:%d", r.name, k);
    printf("members: %s %s\n", r.name, r.tail);
    fill(big + k, 10, 'q');
    printf("fill: %s\n", big + k);
    char *heap = malloc(24);
    strcpy(heap, "on the heap");
    memcpy(heap + 11, "!", 2);
    printf("heap: %s\n", heap);
    free(heap);
    bzero(buf, sizeof buf);
    bcopy("bcopy", buf, 6);
    printf("bzero/bcopy: %s\n", buf);

    /* Files, descriptors, sockets. */
    char name[] = "/tmp/fortifyXXXXXX";
    int fd = mkstemp(name);
    if (fd < 0)
        return 1;
    if (write(fd, "0123456789", 10) != 10)
        return 2;
    close(fd);
    fd = open(name, O_RDONLY);
    ssize_t got = read(fd, buf, 4);
    buf[got] = 0;
    printf("open/read: %zd %s\n", got, buf);
    got = pread(fd, buf, 3, 6);
    buf[got] = 0;
    printf("pread: %zd %s\n", got, buf);
    close(fd);
    fd = open(name, O_WRONLY | O_TRUNC | O_CREAT, 0600);
    FILE *f = fdopen(fd, "w");
    fwrite("line one\nline two\n", 1, 18, f);
    fclose(f);
    f = fopen(name, "r");
    fgets(buf, sizeof buf, f);
    printf("fgets: %s", buf);
    size_t n = fread(big, 1, sizeof big, f);
    big[n] = 0;
    printf("fread: %zu %s", n, big);
    fclose(f);
    unlink(name);
    if (getcwd(big, sizeof big) == NULL && getcwd(NULL, 0) == NULL)
        return 3;
    printf("getcwd: %s\n", big[0] == '/' ? "absolute" : "?");
    printf("readlink: %zd\n", readlink("/nonexistent-link", buf, sizeof buf));
    char *real = realpath("/", NULL);
    printf("realpath: %s\n", real);
    free(real);
    mode_t old = umask(022);
    umask(old);
    printf("umask: done\n");

#ifndef WITHOUT_SOCKETS
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return 4;
    send(sv[0], "ping", 5, 0);
    recv(sv[1], buf, sizeof buf, 0);
    printf("send/recv: %s\n", buf);
    struct pollfd fds[2] = {{sv[0], POLLOUT, 0}, {sv[1], POLLIN, 0}};
    int ready = poll(fds, 2, 0);
    printf("poll: %d %d\n", ready, fds[0].revents & POLLOUT ? 1 : 0);
    close(sv[0]);
    close(sv[1]);
#endif
    return 0;
}
