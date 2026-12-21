"""RYVEX from Python, through the C API and ctypes.

Builds `fn @collatz(i64) -> i64` (the number of steps of the Collatz sequence
from n down to 1: a loop with phis and a select), verifies and prints it, runs
it in the interpreter, optimizes it, calls it through the JIT (x86-64 hosts
and AArch64 Linux), and compiles it to WebAssembly. Then reads a buffer at an
odd offset, once with a load that says the alignment of its address
(ryvex_build_load_aligned) and once with one that only hints an alignment it
does not promise (ryvex_build_load_hinted).

    python3 ryvex_demo.py [path/to/libryvex_capi.so]

Without an argument, the library is taken from $RYVEX_LIB, or found by the
system loader (LD_LIBRARY_PATH...).
"""

import ctypes
import os
import sys
from ctypes import POINTER, byref, c_char_p, c_double, c_int64, c_size_t, c_uint32, c_uint64, c_void_p

# The values of include/ryvex.h.
RYVEX_OK = 0
RYVEX_ERR_INVALID = 2
RYVEX_ERR_UNSUPPORTED = 9
RYVEX_TYPE_I8, RYVEX_TYPE_I32, RYVEX_TYPE_I64 = 1, 3, 4
RYVEX_BINOP_ADD, RYVEX_BINOP_MUL, RYVEX_BINOP_UDIV, RYVEX_BINOP_AND = 0, 2, 4, 7
RYVEX_ICMP_EQ, RYVEX_ICMP_UGT = 0, 8
RYVEX_CAST_ZEXT = 0
RYVEX_LINKAGE_EXPORT, RYVEX_LINKAGE_LOCAL = 0, 1
RYVEX_ARCH_WASM32 = 3
RYVEX_O0, RYVEX_O2 = 0, 2
RYVEX_OUTPUT_EXECUTABLE = 0


class Buffer(ctypes.Structure):
    _fields_ = [("data", POINTER(ctypes.c_uint8)), ("len", c_size_t)]


class RyvexError(Exception):
    pass


def load(path):
    lib = ctypes.CDLL(path)
    status = c_uint32
    handle = c_void_p
    ids = POINTER(c_uint32)
    signatures = {
        "ryvex_version": (c_char_p, []),
        "ryvex_last_error": (c_char_p, []),
        "ryvex_status_name": (c_char_p, [status]),
        "ryvex_string_free": (None, [c_void_p]),
        "ryvex_buffer_free": (None, [POINTER(Buffer)]),
        "ryvex_module_create": (status, [POINTER(handle)]),
        "ryvex_module_free": (None, [handle]),
        "ryvex_module_parse": (status, [c_char_p, POINTER(handle)]),
        "ryvex_module_print": (status, [handle, POINTER(c_void_p)]),
        "ryvex_module_verify": (status, [handle]),
        "ryvex_module_optimize": (status, [handle, c_uint32]),
        "ryvex_module_add_data": (
            status,
            [handle, c_char_p, c_uint32, ctypes.c_int, c_uint32, POINTER(ctypes.c_uint8), c_size_t, POINTER(c_uint32)],
        ),
        "ryvex_module_add_function": (
            status,
            [handle, c_char_p, c_uint32, ids, c_size_t, ids, c_size_t, POINTER(c_uint32)],
        ),
        "ryvex_function_param": (status, [handle, c_uint32, c_uint32, POINTER(c_uint32)]),
        "ryvex_function_append_block": (status, [handle, c_uint32, POINTER(c_uint32)]),
        "ryvex_phi_add_incoming": (status, [handle, c_uint32, c_uint32, c_uint32, c_uint32]),
        "ryvex_builder_create": (status, [handle, POINTER(handle)]),
        "ryvex_builder_free": (None, [handle]),
        "ryvex_builder_position": (status, [handle, c_uint32, c_uint32]),
        "ryvex_build_iconst": (status, [handle, c_uint32, c_int64, POINTER(c_uint32)]),
        "ryvex_build_fconst": (status, [handle, c_uint32, c_double, POINTER(c_uint32)]),
        "ryvex_build_bin": (status, [handle, c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_icmp": (status, [handle, c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_cast": (status, [handle, c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_select": (status, [handle, c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_phi": (status, [handle, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_jump": (status, [handle, c_uint32]),
        "ryvex_build_br": (status, [handle, c_uint32, c_uint32, c_uint32]),
        "ryvex_build_ret": (status, [handle, c_uint32]),
        "ryvex_build_addr": (status, [handle, c_char_p, POINTER(c_uint32)]),
        "ryvex_build_load_aligned": (status, [handle, c_uint32, c_uint32, ctypes.c_int32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_store_aligned": (status, [handle, c_uint32, c_uint32, ctypes.c_int32, c_uint32]),
        "ryvex_build_load_hinted": (status, [handle, c_uint32, c_uint32, ctypes.c_int32, c_uint32, POINTER(c_uint32)]),
        "ryvex_build_store_hinted": (status, [handle, c_uint32, c_uint32, ctypes.c_int32, c_uint32]),
        "ryvex_interpret": (
            status,
            [handle, c_char_p, POINTER(c_uint64), c_size_t, POINTER(c_uint64), POINTER(Buffer)],
        ),
        "ryvex_compile": (status, [handle, c_uint32, c_uint32, c_uint32, POINTER(Buffer)]),
        "ryvex_jit_create": (
            status,
            [handle, c_uint32, POINTER(c_char_p), POINTER(c_void_p), c_size_t, POINTER(handle)],
        ),
        "ryvex_jit_free": (None, [handle]),
        "ryvex_jit_function": (status, [handle, c_char_p, POINTER(c_void_p)]),
    }
    for name, (restype, argtypes) in signatures.items():
        f = getattr(lib, name)
        f.restype = restype
        f.argtypes = argtypes
    return lib


class Ryvex:
    """Calls of the library that raise RyvexError when they fail."""

    def __init__(self, lib):
        self.lib = lib

    def __getattr__(self, name):
        f = getattr(self.lib, "ryvex_" + name)

        def call(*args):
            status = f(*args)
            if status not in (None, RYVEX_OK):
                message = (self.lib.ryvex_last_error() or b"").decode()
                raise RyvexError(f"ryvex_{name}: {self.lib.ryvex_status_name(status).decode()}: {message}")
            return status

        return call

    def value(self, build, *args):
        """Calls a ryvex_build_* function and returns the value it makes."""
        v = c_uint32()
        getattr(self, "build_" + build)(*args, byref(v))
        return v.value


def build_collatz(r):
    """fn @collatz(n: i64) -> i64: steps = 0; while n > 1 { n = n even ? n / 2 : 3n + 1; steps++ }"""
    m = c_void_p()
    r.module_create(byref(m))
    i64 = (c_uint32 * 1)(RYVEX_TYPE_I64)
    f, n = c_uint32(), c_uint32()
    r.module_add_function(m, b"collatz", RYVEX_LINKAGE_EXPORT, i64, 1, i64, 1, byref(f))
    r.function_param(m, f, 0, byref(n))
    head, body, done = c_uint32(), c_uint32(), c_uint32()
    for blk in (head, body, done):
        r.function_append_block(m, f, byref(blk))

    b = c_void_p()
    r.builder_create(m, byref(b))
    r.builder_position(b, f, 0)
    zero = r.value("iconst", b, RYVEX_TYPE_I64, 0)
    one = r.value("iconst", b, RYVEX_TYPE_I64, 1)
    two = r.value("iconst", b, RYVEX_TYPE_I64, 2)
    three = r.value("iconst", b, RYVEX_TYPE_I64, 3)
    r.build_jump(b, head)

    r.builder_position(b, f, head)
    x = r.value("phi", b, RYVEX_TYPE_I64)
    steps = r.value("phi", b, RYVEX_TYPE_I64)
    more = r.value("icmp", b, RYVEX_ICMP_UGT, x, one)
    r.build_br(b, more, body, done)

    r.builder_position(b, f, body)
    low = r.value("bin", b, RYVEX_BINOP_AND, x, one)
    even = r.value("icmp", b, RYVEX_ICMP_EQ, low, zero)
    half = r.value("bin", b, RYVEX_BINOP_UDIV, x, two)
    triple = r.value("bin", b, RYVEX_BINOP_MUL, x, three)
    up = r.value("bin", b, RYVEX_BINOP_ADD, triple, one)
    nxt = r.value("select", b, even, half, up)
    steps2 = r.value("bin", b, RYVEX_BINOP_ADD, steps, one)
    r.build_jump(b, head)

    r.builder_position(b, f, done)
    r.build_ret(b, steps)
    r.builder_free(b)

    r.phi_add_incoming(m, f, x, 0, n)
    r.phi_add_incoming(m, f, x, body, nxt)
    r.phi_add_incoming(m, f, steps, 0, zero)
    r.phi_add_incoming(m, f, steps, body, steps2)
    return m


def build_unaligned(r):
    """fn @unaligned() -> i64: a u32 of a buffer read at offset 1 by a load
    that says its address is aligned to 1 byte only, written at offset 5 by
    a store that says the same, read there again by a load that hints an
    alignment of 4 without promising it. Gives that u32."""
    m = c_void_p()
    r.module_create(byref(m))
    data = (ctypes.c_uint8 * 12)(*range(1, 13))
    r.module_add_data(m, b"buffer", RYVEX_LINKAGE_LOCAL, 1, 8, data, len(data), None)
    i64 = (c_uint32 * 1)(RYVEX_TYPE_I64)
    f = c_uint32()
    r.module_add_function(m, b"unaligned", RYVEX_LINKAGE_EXPORT, None, 0, i64, 1, byref(f))
    b = c_void_p()
    r.builder_create(m, byref(b))
    r.builder_position(b, f, 0)
    p = r.value("addr", b, b"buffer")
    # The address of a member of a packed structure: SPARC64, RISC-V and
    # ARM before ARMv7 read it in pieces, as clang does.
    x = r.value("load_aligned", b, RYVEX_TYPE_I32, p, 1, 1)
    r.build_store_aligned(b, x, p, 5, 1)
    # Most often aligned, not always: SPARC64 tests the address when the
    # program runs, the others read it whole.
    y = r.value("load_hinted", b, RYVEX_TYPE_I32, p, 5, 4)
    w = r.value("cast", b, RYVEX_CAST_ZEXT, y, RYVEX_TYPE_I64)
    r.build_ret(b, w)
    # An alignment or a hint is 0 or a power of two.
    v = c_uint32()
    assert r.lib.ryvex_build_load_hinted(b, RYVEX_TYPE_I32, p, 0, 3, byref(v)) == RYVEX_ERR_INVALID
    assert r.lib.ryvex_build_load_aligned(b, RYVEX_TYPE_I32, p, 0, 6, byref(v)) == RYVEX_ERR_INVALID
    r.builder_free(b)
    return m


def collatz(n):
    steps = 0
    while n > 1:
        n = n // 2 if n % 2 == 0 else 3 * n + 1
        steps += 1
    return steps


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RYVEX_LIB", "libryvex_capi.so")
    lib = load(path)
    r = Ryvex(lib)
    print("RYVEX", lib.ryvex_version().decode(), "from Python", sys.version.split()[0])

    m = build_collatz(r)
    r.module_verify(m)
    text = c_void_p()
    r.module_print(m, byref(text))
    print(ctypes.string_at(text).decode(), end="")
    lib.ryvex_string_free(text)

    ret = c_uint64()
    for n in (1, 6, 27, 97):
        arg = (c_uint64 * 1)(n)
        r.interpret(m, b"collatz", arg, 1, byref(ret), None)
        assert ret.value == collatz(n), (n, ret.value)
        print(f"interpret: collatz({n}) = {ret.value}")

    r.module_optimize(m, RYVEX_O2)
    r.module_verify(m)

    jit = c_void_p()
    status = lib.ryvex_jit_create(m, RYVEX_O2, None, None, 0, byref(jit))
    if status == RYVEX_ERR_UNSUPPORTED:
        print("jit: neither an x86-64 host nor AArch64 Linux, skipped")
    else:
        if status != RYVEX_OK:
            raise RyvexError(lib.ryvex_last_error().decode())
        fn = c_void_p()
        r.jit_function(jit, b"collatz", byref(fn))
        native = ctypes.CFUNCTYPE(c_int64, c_int64)(fn.value)
        for n in (27, 871, 77031):
            assert native(n) == collatz(n), n
            print(f"jit: collatz({n}) = {native(n)}")
        lib.ryvex_jit_free(jit)

    wasm = Buffer()
    r.compile(m, RYVEX_ARCH_WASM32, RYVEX_OUTPUT_EXECUTABLE, RYVEX_O2, byref(wasm))
    head = ctypes.string_at(wasm.data, 4)
    assert head == b"\0asm", head
    print(f"wasm: {wasm.len} bytes")
    lib.ryvex_buffer_free(byref(wasm))

    u = build_unaligned(r)
    r.module_verify(u)
    r.module_print(u, byref(text))
    for line in ctypes.string_at(text).decode().splitlines():
        if " align 1" in line or " hint " in line:
            print("ir:", line.strip())
    lib.ryvex_string_free(text)
    r.interpret(u, b"unaligned", None, 0, byref(ret), None)
    want = int.from_bytes(bytes(range(2, 6)), "little")
    assert ret.value == want, hex(ret.value)
    print(f"interpret: unaligned() = {ret.value:#x}")
    lib.ryvex_module_free(u)

    # Errors come back as statuses, with a message.
    bad = c_void_p()
    status = lib.ryvex_module_parse(b"fn @f( {", byref(bad))
    print("parse error:", lib.ryvex_status_name(status).decode(), "-", lib.ryvex_last_error().decode())
    assert status != RYVEX_OK and not bad.value

    lib.ryvex_module_free(m)
    print("python: ok")


if __name__ == "__main__":
    main()
