/* Each case, by the number of its first argument, uses a function of the C
   library that _FORTIFY_SOURCE checks: within its object, or past it when
   there is a second argument. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <wchar.h>
#include <syslog.h>
#include <poll.h>
#include <sys/socket.h>
#include <errno.h>
struct T { char a[8]; char b[8]; };
__attribute__((noinline)) char *keep(char *p) { __asm__ volatile("" : "+r"(p) : : "memory"); return p; }
__attribute__((noinline)) int num(int n) { __asm__ volatile("" : "+r"(n)); return n; }
int main(int argc, char **argv) {
  int k = argc > 1 ? atoi(argv[1]) : 0, bad = argc > 2;
  char buf[8]; wchar_t w[8]; struct T t; char *h = malloc(num(8)); char *big = keep(argc > 3 ? argv[3] : "0123456789abcdef");
  char fmt[8]; int n = bad ? 9 : 8, m = bad ? 8 : 7; char small[8]; strcpy(small, keep("abcdefg"));
  n = num(n); m = num(m);
  const char *src = bad ? big : small;
  int fd = open("/dev/zero", O_RDONLY);
  errno = 0;
  switch (k) {
  case 0: memcpy(buf, big, n); buf[7] = 0; puts(buf); break;
  case 1: strcpy(buf, src); puts(buf); break;
  case 2: sprintf(buf, "%s", src); puts(buf); break;
  case 3: snprintf(buf, n, "%s", big); puts(buf); break;
  case 4: strcpy(t.a, src); puts(t.a); break;
  case 5: memcpy(h, big, n); h[7] = 0; puts(h); break;
  case 6: printf("%d\n", (int)read(fd, buf, n)); break;
  case 7: strcpy(fmt, bad ? "%n" : "%%"); int x = 0; printf(fmt, &x); puts(""); break;
  case 8: swprintf(w, n, L"%d", 12345); printf("%ls\n", w); break;
  case 9: strcpy(buf, "abc"); strncat(buf, big, bad ? 5 : 4); puts(buf); break;
  case 10: { int fl = num(bad ? O_RDWR | O_CREAT : O_RDONLY); int g = open("/dev/null", fl); printf("%d\n", g > 0); break; }
  case 11: memset(h, 'x', n); h[7] = 0; puts(h); break;
  case 12: { struct pollfd p[1] = {{fd, POLLIN, 0}}; printf("%d\n", poll(p, num(bad ? 2 : 1), 0)); break; }
  case 13: { char *d = alloca(num(8)); memcpy(d, big, n); d[7] = 0; puts(d); break; }
  case 14: { va_list ap; (void)ap; stpcpy(stpcpy(buf, "ab"), bad ? big : "cd"); puts(buf); break; }
  case 15: { char *d = malloc(num(4) * 2); d = realloc(d, num(16)); memset(d, 'y', num(bad ? 17 : 16)); d[7] = 0; puts(d); break; }
  default: return 77;
  }
  return 0;
}
