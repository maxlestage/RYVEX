/* What the options of a kernel change in the code: compiled only. */
void fill(char *); extern int (*table[])(int); extern int zero_or(int);
struct ops { long a; void (*idle)(void); }; extern struct ops ops;
int zeros[100]; int zeros2[4] = { 0 };
int guard(void) { char b[64]; fill(b); return b[3]; }
int by_table(int i) { return table[i](i) + 1; }
void idle(void) { __asm__ volatile("call *%0" : : "m"(ops.idle)); }
struct ops *address(void) { return &ops; }
int many(int x) { switch (x) { case 0: return 5; case 1: return 77; case 2: return 9; case 3: return 41; case 4: return 3; case 5: return zero_or(8); case 6: return zero_or(9); case 7: return zero_or(1);} return 0; }
static int small(int x) { return x * 3 + 1; }
int calls_small(int x) { return small(x) + small(x + 1); }
/* A number that the bits of the operand hold once cut, as those of `endbr64` complemented. */
unsigned endbr(void) { unsigned e; __asm__("mov $~0xfa1e0ff3, %0\n\tnot %0" : "=r"(e)); return e; }
void *warn(const char *format, ...) { return __builtin_return_address(0); }
