/*
 * The C API of RYVEX, used from C.
 *
 * Builds, through the API, an iterative factorial (a loop with two phis), a
 * recursive one, and a main that calls a factorial and writes a message from
 * a data object; then verifies, prints, parses back, interprets, optimizes,
 * runs it in the JIT (x86-64 hosts and AArch64 Linux), and compiles
 * executables for x86-64, AArch64 and RISC-V 64 and runs them (natively, or
 * under qemu-aarch64 and qemu-riscv64 when they exist), an object and a
 * WebAssembly module.
 *
 * Usage: test_ryvex WORK_DIR
 */

#define _POSIX_C_SOURCE 200809L

#include "ryvex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>

/* The JIT runs on x86-64, and on AArch64 under Linux. */
#ifdef __linux__
#define ON_LINUX 1
#else
#define ON_LINUX 0
#endif

static int failures = 0;

/* Stops at the first call that fails, with its message. */
#define CHECK(call)                                                                                          \
    do {                                                                                                     \
        ryvex_status_t s_ = (call);                                                                          \
        if (s_ != RYVEX_OK) {                                                                                \
            fprintf(stderr, "%s:%d: %s gave %s: %s\n", __FILE__, __LINE__, #call, ryvex_status_name(s_),     \
                    ryvex_last_error() ? ryvex_last_error() : "(no message)");                               \
            exit(1);                                                                                         \
        }                                                                                                    \
    } while (0)

#define EXPECT(cond)                                                                                         \
    do {                                                                                                     \
        if (!(cond)) {                                                                                       \
            fprintf(stderr, "%s:%d: expected %s\n", __FILE__, __LINE__, #cond);                              \
            failures++;                                                                                      \
        }                                                                                                    \
    } while (0)

static const ryvex_type_t I64[] = {RYVEX_TYPE_I64};

/* fn @fact(i64 n) -> i64: acc = 1; for (i = 1; i <= n; i++) acc *= i; */
static void build_fact(ryvex_module_t *m, ryvex_builder_t *b) {
    ryvex_function_t f;
    ryvex_value_t n, one, i, acc, more, acc2, i2;
    ryvex_block_t entry, head, body, exit_block;

    CHECK(ryvex_module_add_function(m, "fact", RYVEX_LINKAGE_EXPORT, I64, 1, I64, 1, &f));
    CHECK(ryvex_function_param(m, f, 0, &n));
    CHECK(ryvex_function_entry_block(m, f, &entry));
    CHECK(ryvex_function_append_block(m, f, &head));
    CHECK(ryvex_function_append_block(m, f, &body));
    CHECK(ryvex_function_append_block(m, f, &exit_block));

    CHECK(ryvex_builder_position(b, f, entry));
    CHECK(ryvex_build_iconst(b, RYVEX_TYPE_I64, 1, &one));
    CHECK(ryvex_build_jump(b, head));

    /* The phis are created first; their incoming values are added once the
     * body defines them. */
    CHECK(ryvex_builder_position(b, f, head));
    CHECK(ryvex_build_phi(b, RYVEX_TYPE_I64, &i));
    CHECK(ryvex_build_phi(b, RYVEX_TYPE_I64, &acc));
    CHECK(ryvex_build_icmp(b, RYVEX_ICMP_SLE, i, n, &more));
    CHECK(ryvex_build_br(b, more, body, exit_block));

    CHECK(ryvex_builder_position(b, f, body));
    CHECK(ryvex_build_bin(b, RYVEX_BINOP_MUL, acc, i, &acc2));
    /* The counter does not wrap: an add nsw. */
    CHECK(ryvex_build_bin_wrap(b, RYVEX_BINOP_ADD, i, one, RYVEX_WRAP_NSW, &i2));
    CHECK(ryvex_build_jump(b, head));

    CHECK(ryvex_builder_position(b, f, exit_block));
    CHECK(ryvex_build_ret(b, acc));

    CHECK(ryvex_phi_add_incoming(m, f, i, entry, one));
    CHECK(ryvex_phi_add_incoming(m, f, i, body, i2));
    CHECK(ryvex_phi_add_incoming(m, f, acc, entry, one));
    CHECK(ryvex_phi_add_incoming(m, f, acc, body, acc2));
}

/* fn @fact_rec(i64 n) -> i64: n <= 1 ? 1 : n * fact_rec(n - 1), with a phi
 * at the join. */
static void build_fact_rec(ryvex_module_t *m, ryvex_builder_t *b) {
    ryvex_function_t f;
    ryvex_value_t n, one, small, n1, r, prod, result;
    ryvex_block_t entry, rec, join;

    CHECK(ryvex_module_add_function(m, "fact_rec", RYVEX_LINKAGE_EXPORT, I64, 1, I64, 1, &f));
    CHECK(ryvex_function_param(m, f, 0, &n));
    CHECK(ryvex_function_entry_block(m, f, &entry));
    CHECK(ryvex_function_append_block(m, f, &rec));
    CHECK(ryvex_function_append_block(m, f, &join));

    CHECK(ryvex_builder_position(b, f, entry));
    CHECK(ryvex_build_iconst(b, RYVEX_TYPE_I64, 1, &one));
    CHECK(ryvex_build_icmp(b, RYVEX_ICMP_SLE, n, one, &small));
    CHECK(ryvex_build_br(b, small, join, rec));

    CHECK(ryvex_builder_position(b, f, rec));
    CHECK(ryvex_build_bin(b, RYVEX_BINOP_SUB, n, one, &n1));
    CHECK(ryvex_build_call(b, "fact_rec", &n1, 1, RYVEX_TYPE_I64, &r));
    CHECK(ryvex_build_bin(b, RYVEX_BINOP_MUL, n, r, &prod));
    CHECK(ryvex_build_jump(b, join));

    CHECK(ryvex_builder_position(b, f, join));
    CHECK(ryvex_build_phi(b, RYVEX_TYPE_I64, &result));
    CHECK(ryvex_phi_add_incoming(m, f, result, entry, one));
    CHECK(ryvex_phi_add_incoming(m, f, result, rec, prod));
    CHECK(ryvex_build_ret(b, result));
}

static const char MESSAGE[] = "ryvex from C\n";

/* @message, and fn @main() -> i64: writes the message, returns fact(5). */
static void build_main(ryvex_module_t *m, ryvex_builder_t *b) {
    ryvex_function_t f;
    ryvex_value_t addr, fd, len, five, r, args[3];

    CHECK(ryvex_module_add_data(m, "message", RYVEX_LINKAGE_LOCAL, 0, 1, (const uint8_t *)MESSAGE,
                                strlen(MESSAGE), NULL));
    CHECK(ryvex_module_add_function(m, "main", RYVEX_LINKAGE_EXPORT, NULL, 0, I64, 1, &f));
    CHECK(ryvex_builder_position(b, f, 0));
    CHECK(ryvex_build_addr(b, "message", &addr));
    CHECK(ryvex_build_iconst(b, RYVEX_TYPE_I32, 1, &fd));
    CHECK(ryvex_build_iconst(b, RYVEX_TYPE_I64, (int64_t)strlen(MESSAGE), &len));
    args[0] = fd;
    args[1] = addr;
    args[2] = len;
    CHECK(ryvex_build_sys(b, RYVEX_SYS_WRITE, args, 3, NULL));
    CHECK(ryvex_build_iconst(b, RYVEX_TYPE_I64, 5, &five));
    CHECK(ryvex_build_call(b, "fact", &five, 1, RYVEX_TYPE_I64, &r));
    CHECK(ryvex_build_ret(b, r));
}

static uint64_t interpret(const ryvex_module_t *m, const char *entry, uint64_t arg) {
    uint64_t ret = 0;
    CHECK(ryvex_interpret(m, entry, &arg, 1, &ret, NULL));
    return ret;
}

/* A function of this program, called from the JIT. */
static int64_t c_callback(int64_t x) {
    return x * 1000 + 7;
}

static void jit(const ryvex_module_t *m) {
    ryvex_arch_t host;
    ryvex_jit_t *jit = NULL;
    ryvex_fn_t fn;
    int64_t (*fact)(int64_t);
    int64_t (*fact_rec)(int64_t);

    if (ryvex_host_arch(&host) != RYVEX_OK
        || !(host == RYVEX_ARCH_X86_64 || (host == RYVEX_ARCH_AARCH64 && ON_LINUX))) {
        EXPECT(ryvex_jit_create(m, RYVEX_O2, NULL, NULL, 0, &jit) == RYVEX_ERR_UNSUPPORTED);
        printf("jit: neither an x86-64 host nor AArch64 Linux, skipped\n");
        return;
    }
    CHECK(ryvex_jit_create(m, RYVEX_O2, NULL, NULL, 0, &jit));
    CHECK(ryvex_jit_function(jit, "fact", &fn));
    fact = (int64_t (*)(int64_t))fn;
    CHECK(ryvex_jit_function(jit, "fact_rec", &fn));
    fact_rec = (int64_t (*)(int64_t))fn;
    EXPECT(fact(15) == 1307674368000LL);
    EXPECT(fact_rec(15) == 1307674368000LL);
    EXPECT(ryvex_jit_function(jit, "missing", &fn) == RYVEX_ERR_NOT_FOUND);
    ryvex_jit_free(jit);

    /* A module calling back into this program. */
    {
        ryvex_module_t *cb = NULL;
        ryvex_builder_t *b = NULL;
        ryvex_function_t f;
        ryvex_value_t x, r;
        const char *names[] = {"c_callback"};
        void *addresses[1];
        int64_t (*twice_cb)(int64_t);

        /* Function pointers and data pointers have the same representation on
         * the hosts of the JIT; memcpy keeps the conversion within ISO C. */
        int64_t (*callback)(int64_t) = c_callback;
        memcpy(&addresses[0], &callback, sizeof addresses[0]);

        CHECK(ryvex_module_create(&cb));
        CHECK(ryvex_builder_create(cb, &b));
        CHECK(ryvex_module_add_function(cb, "call_back", RYVEX_LINKAGE_EXPORT, I64, 1, I64, 1, &f));
        CHECK(ryvex_function_param(cb, f, 0, &x));
        CHECK(ryvex_builder_position(b, f, 0));
        CHECK(ryvex_build_call(b, "c_callback", &x, 1, RYVEX_TYPE_I64, &r));
        CHECK(ryvex_build_bin(b, RYVEX_BINOP_ADD, r, r, &r));
        CHECK(ryvex_build_ret(b, r));
        CHECK(ryvex_jit_create(cb, RYVEX_O1, names, addresses, 1, &jit));
        CHECK(ryvex_jit_function(jit, "call_back", &fn));
        twice_cb = (int64_t (*)(int64_t))fn;
        EXPECT(twice_cb(4) == 2 * 4007);
        ryvex_jit_free(jit);
        ryvex_builder_free(b);
        ryvex_module_free(cb);
    }
    printf("jit: ok\n");
}

/* Writes an executable and runs it (through `runner` when not NULL): its
 * exit status and standard output are checked. */
static void run_executable(const ryvex_buffer_t *exe, const char *dir, const char *name, const char *runner) {
    char path[4096], command[8400], out[256];
    FILE *f;
    size_t n;
    int status;

    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "wb");
    if (!f || fwrite(exe->data, 1, exe->len, f) != exe->len || fclose(f) != 0) {
        fprintf(stderr, "cannot write %s\n", path);
        exit(1);
    }
    chmod(path, 0755);
    snprintf(command, sizeof command, "%s%s'%s'", runner ? runner : "", runner ? " " : "", path);
    f = popen(command, "r");
    if (!f) {
        fprintf(stderr, "cannot run %s\n", command);
        exit(1);
    }
    n = fread(out, 1, sizeof out - 1, f);
    out[n] = 0;
    status = pclose(f);
    EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 120);
    EXPECT(strcmp(out, MESSAGE) == 0);
    printf("%s: exit %d, %s", name, WIFEXITED(status) ? WEXITSTATUS(status) : -1, out);
}

static int have(const char *tool) {
    char command[256];
    snprintf(command, sizeof command, "command -v %s >/dev/null 2>&1", tool);
    return system(command) == 0;
}

static void compile(const ryvex_module_t *m, const char *dir) {
    static const struct {
        ryvex_arch_t arch;
        const char *name;
        const char *qemu;
    } targets[] = {
        {RYVEX_ARCH_X86_64, "fact-x86_64", "qemu-x86_64"},
        {RYVEX_ARCH_AARCH64, "fact-aarch64", "qemu-aarch64"},
        {RYVEX_ARCH_RISCV64, "fact-riscv64", "qemu-riscv64"},
    };
    ryvex_arch_t host;
    ryvex_buffer_t buf = {NULL, 0};
    size_t i;
    int known = ryvex_host_arch(&host) == RYVEX_OK;

    for (i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        CHECK(ryvex_compile(m, targets[i].arch, RYVEX_OUTPUT_EXECUTABLE, RYVEX_O2, &buf));
        EXPECT(buf.len > 64 && memcmp(buf.data, "\177ELF", 4) == 0);
        if (known && host == targets[i].arch) {
            run_executable(&buf, dir, targets[i].name, NULL);
        } else if (have(targets[i].qemu)) {
            run_executable(&buf, dir, targets[i].name, targets[i].qemu);
        } else {
            printf("%s: %s is missing, not run\n", targets[i].name, targets[i].qemu);
        }
        ryvex_buffer_free(&buf);
        EXPECT(buf.data == NULL && buf.len == 0);

        CHECK(ryvex_compile(m, targets[i].arch, RYVEX_OUTPUT_OBJECT, RYVEX_O1, &buf));
        EXPECT(memcmp(buf.data, "\177ELF", 4) == 0 && buf.data[16] == 1);
        ryvex_buffer_free(&buf);
    }
    CHECK(ryvex_compile(m, RYVEX_ARCH_WASM32, RYVEX_OUTPUT_EXECUTABLE, RYVEX_O2, &buf));
    EXPECT(buf.len > 8 && memcmp(buf.data, "\0asm", 4) == 0);
    ryvex_buffer_free(&buf);
    printf("compile: ok\n");
}

/* A u32 read at an odd offset of a buffer and written back at another,
 * each access saying the alignment of its address. */
static void aligned(void) {
    static const uint8_t BYTES[12] = {0, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0};
    ryvex_module_t *m = NULL;
    ryvex_builder_t *b = NULL;
    ryvex_function_t f;
    ryvex_value_t p, x, y, w, v;
    char *text = NULL;
    uint64_t ret = 0;

    CHECK(ryvex_module_create(&m));
    CHECK(ryvex_builder_create(m, &b));
    CHECK(ryvex_module_add_data(m, "buffer", RYVEX_LINKAGE_LOCAL, 1, 8, BYTES, sizeof BYTES, NULL));
    CHECK(ryvex_module_add_function(m, "main", RYVEX_LINKAGE_EXPORT, NULL, 0, I64, 1, &f));
    CHECK(ryvex_builder_position(b, f, 0));
    CHECK(ryvex_build_addr(b, "buffer", &p));
    CHECK(ryvex_build_load_aligned(b, RYVEX_TYPE_I32, p, 1, 1, &x));
    CHECK(ryvex_build_store_aligned(b, x, p, 7, 1));
    CHECK(ryvex_build_load_aligned(b, RYVEX_TYPE_I16, p, 8, 2, &y));
    CHECK(ryvex_build_cast(b, RYVEX_CAST_ZEXT, y, RYVEX_TYPE_I64, &w));
    CHECK(ryvex_build_ret(b, w));
    EXPECT(ryvex_build_load_aligned(b, RYVEX_TYPE_I32, p, 0, 3, &v) == RYVEX_ERR_INVALID);
    EXPECT(ryvex_build_store_aligned(b, x, p, 0, 12) == RYVEX_ERR_INVALID);
    CHECK(ryvex_module_verify(m));
    CHECK(ryvex_module_print(m, &text));
    EXPECT(strstr(text, "+1 align 1\n") != NULL && strstr(text, "+8 align 2\n") != NULL);
    ryvex_string_free(text);
    CHECK(ryvex_interpret(m, "main", NULL, 0, &ret, NULL));
    EXPECT(ret == 0x3322);
    ryvex_builder_free(b);
    ryvex_module_free(m);
    printf("aligned: ok\n");
}

/* The same u32 read at an odd offset and written back at another, each
 * access hinting an alignment of 4 that its address does not have: a hint
 * is no promise, and the interpreter runs them. */
static void hinted(void) {
    static const uint8_t BYTES[12] = {0, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0};
    ryvex_module_t *m = NULL;
    ryvex_builder_t *b = NULL;
    ryvex_function_t f;
    ryvex_value_t p, x, y, w, v;
    char *text = NULL;
    uint64_t ret = 0;

    CHECK(ryvex_module_create(&m));
    CHECK(ryvex_builder_create(m, &b));
    CHECK(ryvex_module_add_data(m, "buffer", RYVEX_LINKAGE_LOCAL, 1, 8, BYTES, sizeof BYTES, NULL));
    CHECK(ryvex_module_add_function(m, "main", RYVEX_LINKAGE_EXPORT, NULL, 0, I64, 1, &f));
    CHECK(ryvex_builder_position(b, f, 0));
    CHECK(ryvex_build_addr(b, "buffer", &p));
    CHECK(ryvex_build_load_hinted(b, RYVEX_TYPE_I32, p, 1, 4, &x));
    CHECK(ryvex_build_store_hinted(b, x, p, 7, 4));
    CHECK(ryvex_build_load_hinted(b, RYVEX_TYPE_I16, p, 9, 2, &y));
    CHECK(ryvex_build_cast(b, RYVEX_CAST_ZEXT, y, RYVEX_TYPE_I64, &w));
    CHECK(ryvex_build_ret(b, w));
    EXPECT(ryvex_build_load_hinted(b, RYVEX_TYPE_I32, p, 0, 3, &v) == RYVEX_ERR_INVALID);
    EXPECT(ryvex_build_store_hinted(b, x, p, 0, 12) == RYVEX_ERR_INVALID);
    CHECK(ryvex_module_verify(m));
    CHECK(ryvex_module_print(m, &text));
    EXPECT(strstr(text, "+1 hint 4\n") != NULL && strstr(text, "+9 hint 2\n") != NULL);
    ryvex_string_free(text);
    CHECK(ryvex_interpret(m, "main", NULL, 0, &ret, NULL));
    EXPECT(ret == 0x4433);
    ryvex_builder_free(b);
    ryvex_module_free(m);
    printf("hinted: ok\n");
}

static void errors(void) {
    ryvex_module_t *m = NULL;
    ryvex_value_t v;

    EXPECT(ryvex_module_verify(NULL) == RYVEX_ERR_NULL);
    EXPECT(ryvex_last_error() != NULL && strstr(ryvex_last_error(), "NULL") != NULL);
    EXPECT(ryvex_module_parse("fn @f( {", &m) == RYVEX_ERR_PARSE && m == NULL);
    EXPECT(strcmp(ryvex_status_name(RYVEX_ERR_PARSE), "RYVEX_ERR_PARSE") == 0);
    EXPECT(ryvex_build_iconst(NULL, RYVEX_TYPE_I64, 1, &v) == RYVEX_ERR_NULL);
    EXPECT(ryvex_module_parse("export fn @f() -> i64 {\nb0:\n  v0:i8 = iconst 1\n  ret v0\n}\n", &m) == RYVEX_OK);
    EXPECT(ryvex_module_verify(m) == RYVEX_ERR_VERIFY);
    EXPECT(ryvex_interpret(m, "f", NULL, 0, NULL, NULL) == RYVEX_ERR_VERIFY);
    ryvex_module_free(m);
    ryvex_module_free(NULL);
    ryvex_string_free(NULL);
    ryvex_buffer_free(NULL);
    printf("errors: ok\n");
}

int main(int argc, char **argv) {
    ryvex_module_t *m = NULL, *copy = NULL, *parsed = NULL;
    ryvex_builder_t *b = NULL;
    char *text = NULL, *text2 = NULL;
    ryvex_buffer_t out = {NULL, 0};
    uint64_t ret = 0;
    size_t count = 0;
    const char *dir = argc > 1 ? argv[1] : ".";

    printf("RYVEX %s\n", ryvex_version());
    CHECK(ryvex_module_create(&m));
    CHECK(ryvex_builder_create(m, &b));
    build_fact(m, b);
    build_fact_rec(m, b);
    build_main(m, b);
    ryvex_builder_free(b);
    CHECK(ryvex_module_verify(m));

    /* Text, and back. */
    CHECK(ryvex_module_print(m, &text));
    EXPECT(strstr(text, "phi [b0: v1], [b2: v") != NULL);
    CHECK(ryvex_module_parse(text, &parsed));
    CHECK(ryvex_module_verify(parsed));
    CHECK(ryvex_module_print(parsed, &text2));
    EXPECT(strcmp(text, text2) == 0);
    ryvex_string_free(text);
    ryvex_string_free(text2);
    ryvex_module_free(parsed);

    /* The interpreter. */
    EXPECT(interpret(m, "fact", 10) == 3628800);
    EXPECT(interpret(m, "fact_rec", 10) == 3628800);
    CHECK(ryvex_interpret(m, "main", NULL, 0, &ret, &out));
    EXPECT(ret == 120);
    EXPECT(out.len == strlen(MESSAGE) && memcmp(out.data, MESSAGE, out.len) == 0);
    ryvex_buffer_free(&out);
    printf("interpret: ok\n");

    /* The optimizer, on a copy. */
    CHECK(ryvex_module_clone(m, &copy));
    CHECK(ryvex_module_optimize(copy, RYVEX_O2));
    CHECK(ryvex_module_verify(copy));
    CHECK(ryvex_module_function_count(copy, &count));
    EXPECT(count >= 1);
    EXPECT(interpret(copy, "fact", 12) == 479001600);
    ryvex_module_free(copy);
    printf("optimize: ok\n");

    jit(m);
    compile(m, dir);
    aligned();
    hinted();
    errors();
    ryvex_module_free(m);

    if (failures) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("all C tests passed\n");
    return 0;
}
