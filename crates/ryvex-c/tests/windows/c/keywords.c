/* The words of the Microsoft compiler that the headers and programs of
   Windows use. */
#include <stdio.h>
#include <string.h>

/* Functions and variables of the C library, with and without dllimport. */
__declspec(dllimport) int __cdecl abs(int);
__declspec(dllimport) size_t __cdecl strspn(const char *, const char *);
__declspec(dllimport) extern FILE _iob[];
__declspec(dllimport) extern int _fmode;
__declspec(dllimport) extern char **_environ;
__declspec(dllimport) extern int __argc;
__declspec(dllimport) extern char **__argv;

__declspec(dllexport) int exported(int v) { return v + 1; }
__declspec(dllexport) int exported_value = 41;

static int __cdecl by_cdecl(int a, int b) { return a - b; }
static int __stdcall by_stdcall(int a, int b) { return a * b; }
static int __fastcall by_fastcall(int a, int b) { return a + b; }
static int _cdecl old_cdecl(int a) { return -a; }
__declspec(noinline) static int kept(int v) { return v * 3; }
static __forceinline int forced(int v) { return v + 7; }
static __inline int plain(int v) { return v ^ 1; }
__declspec(noreturn) static void leave(int code);

typedef int(__cdecl *compare)(const void *, const void *);
typedef int(__stdcall *binary)(int, int);
__declspec(dllimport) void __cdecl qsort(void *, size_t, size_t, compare);

/* The address of a function of the library, in data. */
static int (*print)(const char *, ...) = printf;

static int __cdecl descending(const void *a, const void *b) { return *(const int *)b - *(const int *)a; }

struct __declspec(align(16)) aligned {
    char c;
};
__declspec(align(32)) static char block[3];

typedef unsigned __int8 byte;
typedef __int16 word;
typedef unsigned __int32 dword;
typedef unsigned __int64 qword;

int main(int argc, char **argv) {
    printf("imported %d %d\n", abs(-5), (int)strspn("aabbc", "ab"));
    printf("streams %d %d\n", &_iob[1] == stdout, &_iob[2] == stderr);
    printf("variables %d %d %d %d\n", _fmode == 0 || _fmode != 0, _environ != 0, __argc == argc, __argv == argv);
    int *mode = &_fmode;
    printf("address %d\n", mode == &_fmode);
    printf("exported %d %d\n", exported(1), exported_value);
    binary f = by_stdcall;
    printf("conventions %d %d %d %d %d\n", by_cdecl(7, 2), by_stdcall(7, 2), by_fastcall(7, 2), old_cdecl(7), f(3, 4));
    printf("inline %d %d %d\n", kept(2), forced(2), plain(2));
    int values[] = {3, 9, 1, 7, 5};
    qsort(values, 5, sizeof values[0], descending);
    printf("sorted %d %d %d %d %d\n", values[0], values[1], values[2], values[3], values[4]);
    print("through data %d %d\n", print == printf, (int)sizeof print);
    printf("aligned %d %d %d\n", (int)sizeof(struct aligned), (int)_Alignof(struct aligned),
           (int)((unsigned long long)block % 32));
    printf("sized %d %d %d %d\n", (int)sizeof(byte), (int)sizeof(word), (int)sizeof(dword), (int)sizeof(qword));
    byte b = (byte)300;
    word w = (word)40000;
    qword q = (qword)1 << 40;
    printf("values %d %d %I64u\n", b, w, q);
#ifdef _WIN64
    printf("macros %d %d\n", _WIN32, _INTEGRAL_MAX_BITS);
#endif
#if defined(_M_X64) && defined(_M_AMD64) && defined(__x86_64__) && !defined(__linux__) && !defined(__unix__)
    puts("x64");
#endif
    fflush(stdout);
    leave(argc + 30);
}

static void leave(int code) {
    void __cdecl exit(int);
    exit(code);
}
