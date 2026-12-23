// What the runtime of Microsoft links into a program: its entry, which runs
// the initializers, `atexit`, `new` and `delete`, and the table of the
// virtual functions of `type_info`.
typedef void (*Function)(void);
__declspec(dllimport) void exit(int);
__declspec(dllimport) void *malloc(unsigned long long);
__declspec(dllimport) void free(void *);
int main(void);

const void *const type_info_table[1] __asm__("??_7type_info@@6B@") = {0};
int _fltused = 1;
__attribute__((section(".CRT$XCA"))) Function first[] = {0};
__attribute__((section(".CRT$XCZ"))) Function last[] = {0};
int atexit(Function f) { return f == 0; }
void entry(void) {
  for (Function *f = first; f < last; f++)
    if (*f) (*f)();
  exit(main());
}
void *new_(unsigned long long n) __asm__("??2@YAPEAX_K@Z");
void *new_(unsigned long long n) { return malloc(n); }
void delete_(void *p, unsigned long long n) __asm__("??3@YAXPEAX_K@Z");
void delete_(void *p, unsigned long long n) { free(p); }
