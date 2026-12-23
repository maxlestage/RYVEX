/* The arrays of the startup code filled by their section: .preinit_array,
   which only a program has, and .ctors and .dtors, which GNU ld and RYVEX
   put into .init_array and .fini_array backwards, those of .ctors.N by
   their priority (65535 - N). With ARRAYS, two addresses are in one array,
   which x86-64 aligns to both: RYVEX leaves no space before it, where a
   program linked by GNU ld would call the zeros there. */
#ifdef __RYVEX__
#define sys_write(p, n) __ryvex_write(1, p, n)
#else
long write(int, const void *, unsigned long);
#define sys_write(p, n) write(1, p, n)
#endif

typedef void hook(void);

#define SAY(name) \
    static void name(void) { sys_write(#name " ", sizeof #name); }
SAY(first)
SAY(second)
SAY(prioritized)
SAY(before_all)
SAY(end)

#ifdef ARRAYS
static hook *constructors[] __attribute__((section(".ctors"), used)) = {second, first};
static hook *destructors[] __attribute__((section(".dtors"), used)) = {end, second};
#else
static hook *constructor_2 __attribute__((section(".ctors"), used)) = second;
static hook *constructor_1 __attribute__((section(".ctors"), used)) = first;
static hook *destructor_1 __attribute__((section(".dtors"), used)) = end;
static hook *destructor_2 __attribute__((section(".dtors"), used)) = second;
#endif
static hook *with_priority __attribute__((section(".ctors.65000"), used)) = prioritized;
static hook *earliest __attribute__((section(".preinit_array"), used)) = before_all;

int main(void) {
    sys_write("main ", 5);
    return 3;
}
