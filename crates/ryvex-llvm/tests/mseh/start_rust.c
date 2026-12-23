// What a program of Rust for the triples of Microsoft needs of the library
// of C, besides the functions of ucrtbase.dll and vcruntime140.dll: its
// start, and the directory of its thread-local variables.
typedef unsigned long long word;
int main(int, char **);
__declspec(dllimport) void ExitProcess(unsigned);

int _fltused = 0x9875;
// The table of the virtual functions of `type_info`, which the type of the
// exceptions of Rust names and nothing reads.
void *type_info_table[2] __asm__("??_7type_info@@6B@") = {0, 0};

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLZ", read)
#pragma section(".rdata$T", read)
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
__declspec(allocate(".CRT$XLA")) void *const __xl_a = 0;
__declspec(allocate(".CRT$XLZ")) void *const __xl_z = 0;
unsigned _tls_index = 0;
__declspec(allocate(".rdata$T")) const struct {
    void *start, *end, *index, *callbacks;
    unsigned zeros, characteristics;
} _tls_used = {&_tls_start, &_tls_end, &_tls_index, (void *)(&__xl_a + 1), 0, 0};
#pragma comment(linker, "/include:_tls_used")

void start(void) {
    static char *args[] = {"program", 0};
    ExitProcess(main(1, args));
}
