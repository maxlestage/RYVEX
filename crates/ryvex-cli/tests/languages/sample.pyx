# cython: language_level=3
from libc.math cimport sqrt
cdef class P:
    cdef public double x
    def __init__(self, x): self.x = x
    def __add__(self, o): return P(self.x + o.x)
    def __repr__(self): return f"P({self.x})"
cpdef long fib(int n): return n if n < 2 else fib(n-1) + fib(n-2)
def primes(int n):
    cdef int p[1000]
    cdef int c = 0, k = 2, i
    while c < n:
        for i in range(c):
            if k % p[i] == 0: break
        else:
            p[c] = k; c += 1
        k += 1
    return [p[i] for i in range(c)]
def gen(n):
    for i in range(n):
        try: yield 10 // (i - 2)
        except GeneratorExit: raise
def run():
    out = [repr(P(1) + P(2.5)), fib(25), sum(primes(300)), sqrt(2.0), {k: v for k, v in zip("abc", range(3))}]
    try: list(gen(5))
    except ZeroDivisionError as e: out.append(type(e).__name__)
    try: P(1) + 3
    except AttributeError as e: out.append(type(e).__name__)
    return out
