// What the programs of these tests need besides the run-time library of
// Microsoft: no header and no library of C++ is there, only the functions of
// vcruntime140.dll and msvcrt.dll, declared here.
extern "C" {
int _fltused = 0x9875;
void exit(int);
void *malloc(unsigned long long);
void free(void *);
int program();
void start() { exit(program()); }
// The table of the virtual functions of `type_info`, which the types an
// exception may have name and nothing here reads.
void *type_info_table[2] __asm__("??_7type_info@@6B@") = {0, 0};
}
void *operator new(unsigned long long n) { return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, unsigned long long) noexcept { free(p); }
