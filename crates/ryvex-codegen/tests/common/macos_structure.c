/* The program of macos_structure.ry-ir, for clang: its object and the one
   RYVEX writes hold the same sections, symbols and kinds of relocations. */
extern long ext_var;
extern long ext_fn(long);
extern long write(int, const void *, unsigned long);
extern void exit(int);
extern int printf(const char *, ...);

long counter = 5;
long *ptr_to_counter = &counter + 1;
static long hidden = 7;
const char msg[6] = "hello";
/* The alignment is said: without it clang gives 16 to an array of 16 bytes
   on x86-64. */
_Alignas(8) const long *const table[2] = {&counter, &ext_var};

__attribute__((noinline)) static long local_fn(long x) { return x + hidden; }

long bump(long x) {
    counter += x;
    hidden++;
    return counter + ext_var + ext_fn(x) + local_fn(x);
}

int main(void) {
    write(1, msg, 5);
    printf(msg, 3, 1.5, msg);
    exit(0);
}
