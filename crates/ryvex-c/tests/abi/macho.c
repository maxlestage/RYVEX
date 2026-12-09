/* A program whose Mach-O object is compared with the one clang writes for
   it: sections, symbols, kinds of relocations, the bytes of the data. No
   object is const and no text is without a name: ryvex-c keeps every object
   in writable data and gives each string literal a symbol, where clang has
   sections of its own for them. */
extern long ext_var;
/* A label is the symbol itself, underscore included. */
extern long labelled(long) __asm__("_ext_fn");
extern long write(int, const void *, unsigned long);
extern void exit(int);
extern int printf(const char *, ...);

long counter = 5;
long *ptr_to_counter = &counter + 1;
char msg[6] = "hello";
/* The alignment is said: without it clang gives 16 to an array of 16 bytes
   on x86-64. */
_Alignas(8) long *table[2] = {&counter, &ext_var};
short narrow = -2;
double real = 1.5;
/* The last one: clang writes the objects other files cannot see after the
   others. */
static long hidden = 7;

/* ryvex-c at -O2 calls it in line, and then has no symbol for it. */
__attribute__((noinline)) static long local_fn(long x) { return x + hidden; }

long bump(long x) {
    counter += x;
    hidden++;
    return counter + ext_var + labelled(x) + local_fn(x) + *table[1] + narrow;
}

int main(void) {
    write(1, msg, 5);
    printf(msg, 3, real, msg);
    exit(0);
}
