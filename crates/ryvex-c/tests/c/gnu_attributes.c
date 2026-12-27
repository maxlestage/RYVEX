/* GNU C where the headers of the GNU C library put it: attributes after
   declarators and parameter lists, before names and in statements; labels
   of asm, which with large files rename the functions of the library
   (`stat` is `stat64`); `__restrict`, `__extension__`, `__inline`; what
   those headers only give GCC and clang (`strdupa`, `register_t`). */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern int print(const char *__restrict __fmt, ...) __asm__("printf") __attribute__((__format__(__printf__, 1, 2)));
extern char *copy(char *__restrict __dest, const char *__restrict __src) __asm__("strcpy")
    __attribute__((__nothrow__)) __attribute__((__nonnull__(1, 2)));
extern size_t length(const char *__s) __asm__("strlen") __attribute__((__pure__));
extern int pure_square(int) __attribute__((const)) __attribute__((nothrow));
int pure_square(int x) { return x * x; }
int __attribute__((noinline)) plus_one(int x) { return x + 1; }
__attribute__((always_inline)) static __inline int twice(int x) { return x * 2; }
static __inline__ int minus_one(int x) __attribute__((unused));
static __inline__ int minus_one(int x) { return x - 1; }
int aligned __attribute__((aligned(16))) = 3;
int __attribute__((aligned(8))) two = 4, three __attribute__((unused)) = 5;
__extension__ typedef long long wide;
__extension__ long long big = 1LL << 40;
struct __attribute__((packed)) packed { char c; int i; } packed = { 1, 2 };
struct member { char c; int i __attribute__((packed)); } __attribute__((aligned(4)));
typedef int aligned_int __attribute__((aligned(4)));
int unused_parameter(int a, int b __attribute__((unused)));
int unused_parameter(int a __attribute__((unused)), int b) { return b * 7; }
int (*__attribute__((unused)) pointer)(int) = plus_one;
int restricted(int *__restrict p, int *__restrict__ q) { return *p + *q; }
int expression(int x) { return __extension__({ int t = x; t * 6; }); }
__attribute__((visibility("default"))) int visible(void) { return 11; }
char buffer[16] __asm__("renamed_buffer");
static int __attribute__((__used__, __cold__)) cold(void) { return 13; }

static int fall(int x) {
    switch (x) {
    case 1:
        x += 10;
        __attribute__((fallthrough));
    case 2:
        x += 100;
    }
    return x;
}

int main(void) {
    copy(buffer, "renamed");
    print("%d %d %d %d %d %zu\n", pure_square(5), plus_one(1), twice(2), minus_one(3), aligned + two + three,
          length(buffer));
    print("%zu %zu %d %lld\n", sizeof(struct packed), _Alignof(struct member), packed.i, (wide)big);
    int a = 1, b = 2;
    print("%d %d %d %d %d %d %d %s\n", unused_parameter(1, 2), pointer(4), restricted(&a, &b), expression(2),
          visible(), cold(), fall(1), buffer);
    /* The functions of large files, through labels of asm. */
    struct stat st;
    int r = stat("/", &st);
    glob_t g;
    int none = glob("/no such directory/*", 0, 0, &g) == GLOB_NOMATCH;
    int fd = open("/", O_RDONLY | O_DIRECTORY);
    off_t end = lseek(fd, 0, SEEK_CUR);
    close(fd);
    /* Right after a label: its own, those of the empty statement, those of
       a declaration. */
    int labels = 0;
    for (int i = 0; i < 4; i++)
        switch (i) {
        case 0: __attribute__((__fallthrough__));
        case 1: __attribute__((fallthrough));
        case 2: case 3: __attribute__((unused)) int here = i; labels = labels * 10 + here;
        default: ;
        }
again: __attribute__((__unused__)); if (labels < 1000) { labels = labels * 10 + 7; goto again; }
    print("labels %d\n", labels);
    DIR *d = opendir("/");
    struct dirent *e = d ? readdir(d) : 0;
    if (d) closedir(d);
    print("%d %d %zu %d %lld %d\n", r, S_ISDIR(st.st_mode), sizeof st.st_size, none, (long long)end, e != 0);
    /* What the headers of glibc give GCC and clang only: the integer of a
       register, copies of strings in the stack. */
#ifdef __GLIBC__
    char *whole = strdupa("a copy of a string"), *part = strndupa(whole + 2, 4);
    whole[0] = 'A';
    print("%d %s %s\n", sizeof(register_t) == sizeof(void *), whole, part);
#endif
    return 0;
}
