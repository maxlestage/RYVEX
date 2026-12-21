# ryvex-capi

The C API of RYVEX: one library, `libryvex_capi.so` / `libryvex_capi.a`, and one
header, [`include/ryvex.h`](include/ryvex.h). Through it, C, C++, Go (cgo), Zig,
Swift, Python (ctypes) and every language that can call C build or parse
modules of the RYVEX IR, verify, optimize and interpret them, compile them
for x86-64, AArch64, RISC-V 64 or WebAssembly, or run them in the JIT
(x86-64 hosts and AArch64 Linux).

`RYVEX_ARCH_PPC64` is big-endian PowerPC64 in ELFv2, the convention of musl,
linked by RYVEX itself; `RYVEX_ARCH_PPC64_ELFV1` gives objects in the ELFv1
of glibc (function descriptors), for GNU ld, and no executables.

## Build

```sh
cargo build -p ryvex-capi --release
```

gives, in `target/release/`:

- `libryvex_capi.so`: the shared library;
- `libryvex_capi.a`: the static library;
- `libryvex_capi.rlib`: the same functions, for Rust programs and tests.

The library is named `ryvex_capi`, not `ryvex`: the `ryvex` binary of
`ryvex-cli` lives in the same target directory, and `ryvex_c` is the C
front-end (`ryvex-c`).

## Link

```sh
# Shared:
cc -std=c99 -I crates/ryvex-capi/include prog.c -L target/release -lryvex_capi \
   -Wl,-rpath,"$PWD/target/release" -o prog

# Static: the library, then the system libraries of the Rust standard library.
cc -std=c99 -I crates/ryvex-capi/include prog.c target/release/libryvex_capi.a \
   -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc -o prog
```

The header is C99 and also valid C++ (`extern "C"`). Do not build with
`-fshort-enums`: enums cross the boundary as 32-bit integers.

## Errors

Every function that can fail returns a `ryvex_status_t`: `RYVEX_OK` (0), or an
error code (`RYVEX_ERR_NULL`, `RYVEX_ERR_INVALID`, `RYVEX_ERR_PARSE`,
`RYVEX_ERR_VERIFY`, `RYVEX_ERR_CODEGEN`, ...). `ryvex_last_error()` gives the
message of the last failure of the calling thread, `ryvex_status_name()` the
name of a code. Output parameters are written only on success.

A NULL handle is an error, never a crash. No panic of RYVEX crosses the
boundary: an internal failure becomes `RYVEX_ERR_PANIC`.

## Ownership

| What | Made by | Freed by |
|------|---------|----------|
| `ryvex_module_t *` | `ryvex_module_create`, `ryvex_module_parse`, `ryvex_module_clone` | `ryvex_module_free` |
| `ryvex_builder_t *` | `ryvex_builder_create` | `ryvex_builder_free` (before its module) |
| `ryvex_jit_t *` | `ryvex_jit_create` | `ryvex_jit_free` (its function pointers die with it) |
| `char *` output | `ryvex_module_print`, `ryvex_function_name` | `ryvex_string_free` |
| `ryvex_buffer_t` output | `ryvex_compile`, `ryvex_interpret` | `ryvex_buffer_free` |
| `const char *` result | `ryvex_version`, `ryvex_last_error`, `ryvex_status_name` | never (owned by the library) |

Strings and arrays passed in are copied; freeing NULL does nothing. Functions,
data objects, blocks and values are plain `uint32_t` ids;
`ryvex_module_optimize` may renumber them (find functions again by name).

## Example

```c
#include "ryvex.h"
#include <stdio.h>

int main(void) {
    ryvex_module_t *m;
    ryvex_builder_t *b;
    ryvex_function_t f;
    ryvex_value_t x, y;
    ryvex_buffer_t obj = {0};
    const ryvex_type_t i64[] = {RYVEX_TYPE_I64};
    uint64_t arg = 21, ret;

    ryvex_module_create(&m);
    ryvex_module_add_function(m, "twice", RYVEX_LINKAGE_EXPORT, i64, 1, i64, 1, &f);
    ryvex_function_param(m, f, 0, &x);
    ryvex_builder_create(m, &b);
    ryvex_builder_position(b, f, 0);
    ryvex_build_bin(b, RYVEX_BINOP_ADD, x, x, &y);
    ryvex_build_ret(b, y);
    ryvex_builder_free(b);

    if (ryvex_module_verify(m) != RYVEX_OK) {
        fprintf(stderr, "%s\n", ryvex_last_error());
        return 1;
    }
    ryvex_interpret(m, "twice", &arg, 1, &ret, NULL);
    printf("twice(21) = %llu\n", (unsigned long long)ret);

    if (ryvex_compile(m, RYVEX_ARCH_AARCH64, RYVEX_OUTPUT_OBJECT, RYVEX_O2, &obj) == RYVEX_OK)
        printf("an AArch64 object of %zu bytes\n", obj.len);
    ryvex_buffer_free(&obj);
    ryvex_module_free(m);
    return 0;
}
```

More: [`tests/c/test_ryvex.c`](tests/c/test_ryvex.c) (loops with phis, data
objects, the JIT with a callback into C, executables for three
architectures, loads and stores that say or hint the alignment of their
address), and [`examples/python/ryvex_demo.py`](examples/python/ryvex_demo.py)
(the same API from Python, through ctypes, with a buffer read at an odd
offset by `ryvex_build_load_aligned` and `ryvex_build_load_hinted`):

```sh
python3 crates/ryvex-capi/examples/python/ryvex_demo.py target/release/libryvex_capi.so
```

## Tests

```sh
cargo test -p ryvex-capi
```

runs the Rust tests of the API, then builds the C program with `cc` (linked
statically and dynamically) and runs it, and runs the Python example; each is
skipped, with a message, when `cc` or `python3` is missing. Executables for
AArch64 and RISC-V 64 run under `qemu-aarch64` and `qemu-riscv64` when present.
On x86-64 Linux, the Rust tests of the API are also built for
`aarch64-unknown-linux-musl` (linked by `rust-lld`) and run under
`qemu-aarch64`, the JIT included, when both are installed. Objects of
`RYVEX_ARCH_PPC64_ELFV1` are linked by GNU ld with glibc and run under
`qemu-ppc64` when the cross binutils and C library of `powerpc64-linux-gnu`
are under `/usr` or `$RYVEX_CROSS_ROOT/usr`.
