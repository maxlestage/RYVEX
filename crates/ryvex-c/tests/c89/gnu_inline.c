/* `inline` as GNU C89 has it: an `inline` definition is an ordinary one, an
   `extern inline` one is only there to be inlined, the function being
   defined elsewhere, here further down the file. */
extern int printf(const char *, ...);

inline int ordinary(int x) { return x + 1; }
static inline int local(int x) { return x + 2; }

extern inline int elsewhere(int x) { return x + 3; }
int before(int x) { return elsewhere(x); }
int elsewhere(int x) { return x + 3; }

/* The attribute says the same in every edition. */
extern __inline__ __attribute__((gnu_inline, always_inline)) int hint(int x) { return x + 4; }
int through_hint(int x) { return hint(x); }

int (*pointer)(int) = ordinary;

int main(void) {
    int (*other)(int) = elsewhere;
    printf("%d %d %d %d %d %d\n", ordinary(1), local(1), before(1), through_hint(1), pointer(2), other(2));
    return 0;
}
