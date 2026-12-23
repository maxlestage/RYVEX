// `__try`, `__except` and `__finally` of C: a function that throws an
// exception of the system, one that reads where no memory is, filters that
// read and write the variables of their function, nested blocks.
int printf(const char *, ...);
void RaiseException(unsigned long, unsigned long, unsigned long, const void *);

__declspec(noinline) void fail(int k) {
    if (k) RaiseException(0xE0000000u + k, 0, 0, 0);
}

__declspec(noinline) int reads(int *p) { return *p; }

__declspec(noinline) int any(int k) {
    int r = k * 2;
    __try {
        fail(k);
        r++;
    } __except (1) {
        r = (int)(_exception_code() & 0xffff) + 100;
    }
    return r;
}

struct Pair {
    int a, b;
};

static int wanted(unsigned code, int k, struct Pair *p) {
    p->a += 1;
    printf("filter %x %d\n", code, k);
    return code == 0xE0000000u + k ? 1 : 0;
}

__declspec(noinline) int filtered(int k, int only) {
    struct Pair p = {k, only};
    int x = k + only;
    __try {
        __try {
            p.b = 5;
            fail(k);
            x += 1;
        } __except (wanted(_exception_code(), only, &p)) {
            x += 1000 * p.a;
            fail(k + 1);
        }
        x += 7;
    } __except (_exception_code() != 0xE0000009u) {
        x = -x - p.b;
    }
    return x;
}

__declspec(noinline) int finally(int k) {
    int n = 0;
    __try {
        __try {
            n = 1;
            fail(k);
            n = 2;
        } __finally {
            n = n * 10 + (_abnormal_termination() ? 1 : 2);
            printf("finally %d\n", n);
        }
        n += 100;
    } __except (1) {
        n = -n;
    }
    return n;
}

__declspec(noinline) int memory(int *p) {
    int code = 0;
    __try {
        return reads(p);
    } __except (code = _exception_code(), code == 0xC0000005 ? 1 : 0) {
        return code == 0xC0000005 ? -5 : -6;
    }
}

__declspec(noinline) int turns(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        __try {
            __try {
                fail(i % 3);
                if (i == 6) break;
                sum += 1;
            } __finally {
                sum += 10;
            }
        } __except ((_exception_code() & 15) == 1) {
            sum += 100;
            continue;
        }
        sum += 1000;
    }
    return sum;
}

int program(void) {
    int x = 31;
    printf("any %d %d\n", any(0), any(3));
    printf("filtered %d\n", filtered(0, 2));
    printf("filtered %d\n", filtered(4, 4));
    printf("filtered %d\n", filtered(4, 5));
    printf("finally %d\n", finally(0));
    printf("finally %d\n", finally(2));
    printf("memory %d %d\n", memory(&x), memory((int *)8));
    printf("turns %d\n", turns(2));
    __try {
        printf("turns %d\n", turns(9));
    } __except (1) {
        printf("out %x\n", (unsigned)_exception_code());
    }
    return 0;
}
