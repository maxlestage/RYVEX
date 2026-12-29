/*
 * ryvex.h - the C API of RYVEX.
 *
 * RYVEX is a compiler infrastructure: an SSA intermediate representation (IR),
 * an optimizer, backends for x86-64, AArch64, RISC-V 64 and WebAssembly, a
 * reference interpreter and a JIT for x86-64 and AArch64 Linux. This header
 * gives C, and every language that can call C, the whole path: build or
 * parse a module, verify it, optimize it, interpret it, compile it to an
 * executable, an object or a WebAssembly module, or run it in the JIT.
 *
 * Link with -lryvex_capi (libryvex_capi.so or libryvex_capi.a). A static link
 * also needs the system libraries of the Rust standard library:
 *     -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
 *
 * C99. Every name starts with ryvex_ or RYVEX_.
 *
 *
 * ERRORS
 *
 * Almost every function returns a ryvex_status_t: RYVEX_OK (0) on success, an
 * error code otherwise. After an error, ryvex_last_error() gives a message for
 * this thread. Output parameters are written only on success.
 *
 * A NULL handle, or a NULL pointer where a value is required, gives
 * RYVEX_ERR_NULL; an id or an enum value out of range gives RYVEX_ERR_INVALID.
 * No call aborts the process on bad input: an internal failure of RYVEX is
 * reported as RYVEX_ERR_PANIC (the handles it was given may then be left half
 * changed: free them).
 *
 *
 * OWNERSHIP
 *
 * - ryvex_module_t: created by ryvex_module_create, ryvex_module_parse or
 *   ryvex_module_clone; freed by ryvex_module_free.
 * - ryvex_builder_t: created by ryvex_builder_create, freed by
 *   ryvex_builder_free. A builder refers to its module without owning it:
 *   do not use a builder after its module is freed.
 * - ryvex_jit_t: created by ryvex_jit_create, freed by ryvex_jit_free. It owns
 *   a copy of the module's code; the module may be freed at once. Function
 *   pointers taken from a JIT are valid until the JIT is freed.
 * - char * returned through an output parameter (ryvex_module_print,
 *   ryvex_function_name): owned by the caller, freed by ryvex_string_free.
 * - ryvex_buffer_t filled by ryvex_compile or ryvex_interpret: owned by the
 *   caller, freed by ryvex_buffer_free.
 * - const char * returned directly (ryvex_version, ryvex_last_error,
 *   ryvex_status_name): owned by the library; never free them.
 * - Strings and arrays given to the library are only read during the call;
 *   the library keeps copies.
 *
 * Freeing NULL is allowed and does nothing, for every *_free function.
 *
 *
 * IDS
 *
 * Functions, data objects, blocks and values are plain numbers
 * (ryvex_function_t, ryvex_data_t, ryvex_block_t, ryvex_value_t), valid in
 * their module (blocks and values: in their function). ryvex_module_optimize
 * may remove, renumber or rewrite functions, blocks and values: ids taken
 * before it are not valid after it; find functions again by name with
 * ryvex_module_get_function.
 *
 *
 * THREADS
 *
 * A handle may be used by one thread at a time. Different handles may be used
 * from different threads at once. The last error is kept per thread.
 */

#ifndef RYVEX_H
#define RYVEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------ */
/* Enumerations. Their values are part of the ABI and never change.        */
/* ------------------------------------------------------------------------ */

/* What a call gives. */
typedef enum ryvex_status {
    RYVEX_OK = 0,
    /* A required pointer or handle is NULL. */
    RYVEX_ERR_NULL = 1,
    /* An argument is out of range: an unknown enum value, an id that does
     * not exist, a string that is not UTF-8, a misplaced instruction. */
    RYVEX_ERR_INVALID = 2,
    /* No function or symbol of this name. */
    RYVEX_ERR_NOT_FOUND = 3,
    /* The text of a module does not parse. */
    RYVEX_ERR_PARSE = 4,
    /* The module is not well formed (see ryvex_module_verify). */
    RYVEX_ERR_VERIFY = 5,
    /* The interpreter stopped on an error (bad memory access, division by
     * zero, out of fuel...). */
    RYVEX_ERR_INTERP = 6,
    /* A backend could not compile the module. */
    RYVEX_ERR_CODEGEN = 7,
    /* The JIT could not compile or map the module. */
    RYVEX_ERR_JIT = 8,
    /* Not available here: the JIT on a host that is neither x86-64 nor
     * AArch64 Linux, or an executable of RYVEX_ARCH_PPC64_ELFV1. */
    RYVEX_ERR_UNSUPPORTED = 9,
    /* An internal failure of RYVEX, caught at the boundary. */
    RYVEX_ERR_PANIC = 10
} ryvex_status_t;

/* The types of values. RYVEX_TYPE_VOID means "no value" and is accepted only
 * where the documentation says so (the result of a call). */
typedef enum ryvex_type {
    RYVEX_TYPE_VOID = 0,
    RYVEX_TYPE_I8 = 1,
    RYVEX_TYPE_I16 = 2,
    RYVEX_TYPE_I32 = 3,
    RYVEX_TYPE_I64 = 4,
    RYVEX_TYPE_F32 = 5,
    RYVEX_TYPE_F64 = 6,
    /* An address, 64 bits wide. */
    RYVEX_TYPE_PTR = 7
} ryvex_type_t;

/* Operations on two values of the same type, giving that type. Integers have
 * no sign: the operation says how it reads them. */
typedef enum ryvex_binop {
    RYVEX_BINOP_ADD = 0,
    RYVEX_BINOP_SUB = 1,
    RYVEX_BINOP_MUL = 2,
    RYVEX_BINOP_SDIV = 3,
    RYVEX_BINOP_UDIV = 4,
    RYVEX_BINOP_SREM = 5,
    RYVEX_BINOP_UREM = 6,
    RYVEX_BINOP_AND = 7,
    RYVEX_BINOP_OR = 8,
    RYVEX_BINOP_XOR = 9,
    RYVEX_BINOP_SHL = 10,
    RYVEX_BINOP_LSHR = 11,
    RYVEX_BINOP_ASHR = 12,
    RYVEX_BINOP_FADD = 13,
    RYVEX_BINOP_FSUB = 14,
    RYVEX_BINOP_FMUL = 15,
    RYVEX_BINOP_FDIV = 16,
    /* The high half of the product of two i64, without or with a sign. */
    RYVEX_BINOP_UMULH = 17,
    RYVEX_BINOP_SMULH = 18
} ryvex_binop_t;

/* Operations on one value, giving its type. FSQRT is the square root of a
 * float, correctly rounded. FFLOOR, FCEIL, FTRUNC, FNEAREST (to the even
 * integer between two) and FROUND (away from zero between two) round a
 * float, or each lane of a vector of floats, to an integer, exactly, the
 * sign of the operand kept (ceil(-0.5) is -0.0); FRINT in the rounding
 * mode of the processor when it runs (C's rint). Of an i32 or an i64: CTZ
 * and CLZ count the zeros below the lowest bit set and above the highest
 * one (the number of bits of the type for 0), BSWAP gives the bytes in the
 * other order. */
typedef enum ryvex_unop {
    RYVEX_UNOP_NEG = 0,
    RYVEX_UNOP_NOT = 1,
    RYVEX_UNOP_FNEG = 2,
    RYVEX_UNOP_FSQRT = 3,
    RYVEX_UNOP_FFLOOR = 4,
    RYVEX_UNOP_FCEIL = 5,
    RYVEX_UNOP_FTRUNC = 6,
    RYVEX_UNOP_FNEAREST = 7,
    RYVEX_UNOP_FROUND = 8,
    RYVEX_UNOP_FRINT = 9,
    RYVEX_UNOP_CTZ = 10,
    RYVEX_UNOP_CLZ = 11,
    RYVEX_UNOP_BSWAP = 12
} ryvex_unop_t;

/* The multiplication-additions a * b + c of three floats of one type (f32 or
 * f64), giving that type. FMA is fused: the exact a * b + c rounded once, as
 * C's fma computes it; a target without the instruction calls fma (fmaf) of
 * the C library. FMULADD is either that or the product rounded then the sum
 * rounded, whichever the target computes faster (llvm.fmuladd): fused where
 * the target has the instruction. */
typedef enum ryvex_fma {
    RYVEX_FMA_FMA = 0,
    RYVEX_FMA_FMULADD = 1
} ryvex_fma_t;

/* Integer comparisons; the result is an i8, 0 or 1. */
typedef enum ryvex_icond {
    RYVEX_ICMP_EQ = 0,
    RYVEX_ICMP_NE = 1,
    RYVEX_ICMP_SLT = 2,
    RYVEX_ICMP_SLE = 3,
    RYVEX_ICMP_SGT = 4,
    RYVEX_ICMP_SGE = 5,
    RYVEX_ICMP_ULT = 6,
    RYVEX_ICMP_ULE = 7,
    RYVEX_ICMP_UGT = 8,
    RYVEX_ICMP_UGE = 9
} ryvex_icond_t;

/* Float comparisons: ordered (false when one side is NaN), except UNE. The
 * result is an i8, 0 or 1. */
typedef enum ryvex_fcond {
    RYVEX_FCMP_OEQ = 0,
    RYVEX_FCMP_UNE = 1,
    RYVEX_FCMP_OLT = 2,
    RYVEX_FCMP_OLE = 3,
    RYVEX_FCMP_OGT = 4,
    RYVEX_FCMP_OGE = 5
} ryvex_fcond_t;

/* Conversions; the target type is given to ryvex_build_cast. */
typedef enum ryvex_cast {
    RYVEX_CAST_ZEXT = 0,
    RYVEX_CAST_SEXT = 1,
    RYVEX_CAST_TRUNC = 2,
    RYVEX_CAST_BITCAST = 3,
    RYVEX_CAST_FPTOSI = 4,
    RYVEX_CAST_FPTOUI = 5,
    RYVEX_CAST_SITOFP = 6,
    RYVEX_CAST_UITOFP = 7,
    RYVEX_CAST_FPEXT = 8,
    RYVEX_CAST_FPTRUNC = 9
} ryvex_cast_t;

/* Requests to the operating system, mapped by each backend to its system
 * calls (or to host functions, for WebAssembly).
 * Those that give an i64 give a negative number when the system fails.
 *   WRITE:  (i32 fd, ptr bytes, i64 len) -> i64 written
 *   EXIT:   (i32 status), no value
 *   READ:   (i32 fd, ptr bytes, i64 len) -> i64 read, 0 at the end
 *   CLOCK:  (i32 clock, ptr time) -> i64; writes two i64, seconds and
 *           nanoseconds; clock 0 is the real time, 1 is monotonic, 2 the
 *           processor time of the process, 3 that of the thread
 *   SLEEP:  (ptr duration) -> i64; reads two i64, seconds and nanoseconds
 *   RANDOM: (ptr bytes, i64 len) -> i64 written */
typedef enum ryvex_sysop {
    RYVEX_SYS_WRITE = 0,
    RYVEX_SYS_EXIT = 1,
    RYVEX_SYS_READ = 2,
    RYVEX_SYS_CLOCK = 3,
    RYVEX_SYS_SLEEP = 4,
    RYVEX_SYS_RANDOM = 5
} ryvex_sysop_t;

/* Whether a symbol is seen from other modules, and which definition the
 * linker takes when several modules have one:
 *   WEAK: this one unless another module has one that is not weak; nothing is
 *     concluded from its contents
 *   ONCE: any, every module that needs it has the same (an inline function of
 *     C++); left out of a module that does not use it */
typedef enum ryvex_linkage {
    RYVEX_LINKAGE_EXPORT = 0,
    RYVEX_LINKAGE_LOCAL = 1,
    RYVEX_LINKAGE_WEAK = 2,
    RYVEX_LINKAGE_ONCE = 3
} ryvex_linkage_t;

/* The instruction sets RYVEX generates code for. */
typedef enum ryvex_arch {
    RYVEX_ARCH_X86_64 = 0,
    RYVEX_ARCH_AARCH64 = 1,
    RYVEX_ARCH_RISCV64 = 2,
    RYVEX_ARCH_WASM32 = 3,
    RYVEX_ARCH_LOONGARCH64 = 4,
    RYVEX_ARCH_PPC64LE = 5,
    RYVEX_ARCH_MIPS64EL = 6,
    RYVEX_ARCH_S390X = 7,
    RYVEX_ARCH_MIPS64 = 8,
    RYVEX_ARCH_PPC64 = 9,
    RYVEX_ARCH_SPARC64 = 10,
    /* 32-bit x86 (ELF32, the System V i386 convention): pointers are 4
     * bytes in memory and addresses are computed modulo 2^32. */
    RYVEX_ARCH_I686 = 11,
    /* 32-bit RISC-V (RV32IMAFD, ELF32, the ILP32D convention): pointers are
     * 4 bytes in memory and addresses are computed modulo 2^32. */
    RYVEX_ARCH_RISCV32 = 12,
    /* ARMv7-A (A32, VFPv3-D16, ELF32, the AAPCS-VFP convention of the
     * hard-float EABI): pointers are 4 bytes in memory and addresses are
     * computed modulo 2^32. */
    RYVEX_ARCH_ARMV7 = 13,
    /* Big-endian PowerPC64 in the ELFv1 of glibc (function descriptors in
     * .opd, the TOC saved at 40(r1)): objects only (RYVEX_OUTPUT_OBJECT), to
     * be linked by GNU ld; an executable gives RYVEX_ERR_UNSUPPORTED.
     * RYVEX_ARCH_PPC64 is the ELFv2 of musl, linked by RYVEX itself. */
    RYVEX_ARCH_PPC64_ELFV1 = 14
} ryvex_arch_t;

/* How hard the optimizer works. */
typedef enum ryvex_opt_level {
    /* Nothing. */
    RYVEX_O0 = 0,
    /* Cheap passes, function by function. */
    RYVEX_O1 = 1,
    /* Everything, inlining included, to a fixed point. */
    RYVEX_O2 = 2
} ryvex_opt_level_t;

/* What ryvex_compile writes. RYVEX_ARCH_WASM32 always gives a .wasm module. */
typedef enum ryvex_output {
    /* A static Linux executable; the module defines main. The value main
     * returns is the exit status. */
    RYVEX_OUTPUT_EXECUTABLE = 0,
    /* A relocatable ELF object, for a system linker. */
    RYVEX_OUTPUT_OBJECT = 1
} ryvex_output_t;

/* Arrays of enums (ryvex_type_t parameter lists) are read as 32-bit
 * integers: the library is not usable with -fshort-enums. */
typedef char ryvex_enum_size_check[sizeof(ryvex_type_t) == 4 ? 1 : -1];

/* ------------------------------------------------------------------------ */
/* Handles, ids and buffers.                                                */
/* ------------------------------------------------------------------------ */

/* A module: functions and data objects. */
typedef struct ryvex_module ryvex_module_t;
/* Appends instructions at the end of a block of a function. */
typedef struct ryvex_builder ryvex_builder_t;
/* A module compiled into the memory of this process. */
typedef struct ryvex_jit ryvex_jit_t;

/* A function of a module, by index. */
typedef uint32_t ryvex_function_t;
/* A data object of a module, by index. */
typedef uint32_t ryvex_data_t;
/* A block of a function; block 0 is the entry. */
typedef uint32_t ryvex_block_t;
/* A value of a function: the instruction that defines it. */
typedef uint32_t ryvex_value_t;

/* A generic function pointer, to be cast to the real signature. */
typedef void (*ryvex_fn_t)(void);

/* Bytes owned by the caller once filled; free with ryvex_buffer_free. */
typedef struct ryvex_buffer {
    uint8_t *data;
    size_t len;
} ryvex_buffer_t;

/* ------------------------------------------------------------------------ */
/* Library, errors, memory.                                                 */
/* ------------------------------------------------------------------------ */

/* The version of RYVEX, as "0.6.0". Static: never free it. */
const char *ryvex_version(void);

/* The message of the last call that failed on this thread, or NULL if none
 * failed yet. Valid until the next call that fails on this thread. */
const char *ryvex_last_error(void);

/* The name of a status, as "RYVEX_ERR_VERIFY"; "RYVEX_ERR_UNKNOWN" for a
 * value that is not a status. Static: never free it. */
const char *ryvex_status_name(ryvex_status_t status);

/* Frees a string returned by the library. NULL does nothing. */
void ryvex_string_free(char *s);

/* Frees the bytes of a buffer filled by the library and sets it to
 * {NULL, 0}. NULL, or a buffer already {NULL, 0}, does nothing. */
void ryvex_buffer_free(ryvex_buffer_t *buf);

/* The architecture of this machine; RYVEX_ERR_UNSUPPORTED when RYVEX does
 * not generate code for it. */
ryvex_status_t ryvex_host_arch(ryvex_arch_t *out);

/* ------------------------------------------------------------------------ */
/* Modules.                                                                 */
/* ------------------------------------------------------------------------ */

/* An empty module. */
ryvex_status_t ryvex_module_create(ryvex_module_t **out);

/* Frees a module. NULL does nothing. */
void ryvex_module_free(ryvex_module_t *m);

/* A copy of a module. */
ryvex_status_t ryvex_module_clone(const ryvex_module_t *m, ryvex_module_t **out);

/* Reads a module in the text format (.ry-ir), NUL-terminated UTF-8. The module
 * is not verified: call ryvex_module_verify. */
ryvex_status_t ryvex_module_parse(const char *text, ryvex_module_t **out);

/* Writes a module in the text format; free *out with ryvex_string_free. */
ryvex_status_t ryvex_module_print(const ryvex_module_t *m, char **out);

/* Checks that a module is well formed: types agree, values are defined before
 * their uses, phis list the predecessors of their block, calls to functions
 * of the module match their signatures... RYVEX_ERR_VERIFY with the reason
 * otherwise. */
ryvex_status_t ryvex_module_verify(const ryvex_module_t *m);

/* Verifies the module, then optimizes it in place. Ids taken before are no
 * longer valid (see IDS above). The optimizer reads the bytes of constant
 * data as a little-endian target does: a module meant for a big-endian
 * target (RYVEX_ARCH_S390X, RYVEX_ARCH_MIPS64, RYVEX_ARCH_PPC64 or
 * RYVEX_ARCH_SPARC64), or for one of 32-bit pointers (RYVEX_ARCH_I686,
 * RYVEX_ARCH_RISCV32 or RYVEX_ARCH_ARMV7), is given to ryvex_compile as it is, which optimizes a copy for the byte order
 * and the pointers of its target. */
ryvex_status_t ryvex_module_optimize(ryvex_module_t *m, ryvex_opt_level_t level);

/* The number of functions of the module; their ids are 0 to count - 1. */
ryvex_status_t ryvex_module_function_count(const ryvex_module_t *m, size_t *out);

/* The function of this name; RYVEX_ERR_NOT_FOUND if there is none. */
ryvex_status_t ryvex_module_get_function(const ryvex_module_t *m, const char *name, ryvex_function_t *out);

/* Says that no module may define `symbol`, which this one names (a weak
 * declaration of C): its address is then 0, and the program compares it with
 * 0 before it uses it. */
ryvex_status_t ryvex_module_add_weak_ref(ryvex_module_t *m, const char *symbol);

/* Gives another name to `target`, a function or a data object of the module:
 * a symbol `offset` bytes from its start (0 for a function). */
ryvex_status_t ryvex_module_add_alias(ryvex_module_t *m, const char *name, ryvex_linkage_t linkage,
                                      const char *target, uint64_t offset);

/* ------------------------------------------------------------------------ */
/* Data objects.                                                            */
/* ------------------------------------------------------------------------ */

/* Adds a data object of `len` bytes (copied; `bytes` may be NULL when len is
 * 0), aligned to `align` (a power of two), writable if `writable` is not 0. */
ryvex_status_t ryvex_module_add_data(ryvex_module_t *m, const char *name, ryvex_linkage_t linkage, int writable,
                                     uint32_t align, const uint8_t *bytes, size_t len, ryvex_data_t *out);

/* Writes, at `offset` in a data object, the 8-byte address of `symbol` (a
 * function or a data object) plus `addend`, when the module is loaded. */
ryvex_status_t ryvex_data_add_reloc(ryvex_module_t *m, ryvex_data_t data, uint32_t offset, const char *symbol,
                                    int64_t addend);

/* The section of the object file a data object is in; NULL for the common
 * ones. */
ryvex_status_t ryvex_data_set_section(ryvex_module_t *m, ryvex_data_t data, const char *section);

/* ------------------------------------------------------------------------ */
/* Functions.                                                               */
/* ------------------------------------------------------------------------ */

/* Adds a function to the module, with an entry block (block 0) that holds its
 * parameters. `results` lists the types of its results: none (nresults 0),
 * one, or several (the first is returned by ret, the others are set by
 * ryvex_build_retx and read by the caller with ryvex_build_result). VOID is
 * not allowed in `params` or `results`; either array may be NULL when its
 * count is 0.
 *
 * Functions outside the module are not declared: a call names them, and the
 * linker (or ryvex_jit_create) resolves them. */
ryvex_status_t ryvex_module_add_function(ryvex_module_t *m, const char *name, ryvex_linkage_t linkage,
                                         const ryvex_type_t *params, size_t nparams, const ryvex_type_t *results,
                                         size_t nresults, ryvex_function_t *out);

/* The section of the object file a function is in; NULL for the common
 * one. A function of a section is kept when nothing names it. */
ryvex_status_t ryvex_function_set_section(ryvex_module_t *m, ryvex_function_t f, const char *section);

/* The name of a function; free *out with ryvex_string_free. */
ryvex_status_t ryvex_function_name(const ryvex_module_t *m, ryvex_function_t f, char **out);

/* The number of parameters of a function. */
ryvex_status_t ryvex_function_param_count(const ryvex_module_t *m, ryvex_function_t f, size_t *out);

/* The value of the parameter `index` (from 0) of a function: its `param`
 * instruction in the entry block. RYVEX_ERR_NOT_FOUND if the optimizer has
 * removed it (the parameter is not used). */
ryvex_status_t ryvex_function_param(const ryvex_module_t *m, ryvex_function_t f, uint32_t index,
                                    ryvex_value_t *out);

/* The entry block of a function (always 0 once it has one). */
ryvex_status_t ryvex_function_entry_block(const ryvex_module_t *m, ryvex_function_t f, ryvex_block_t *out);

/* Adds an empty block to a function. It ends with `trap` until a terminator
 * is built in it. */
ryvex_status_t ryvex_function_append_block(ryvex_module_t *m, ryvex_function_t f, ryvex_block_t *out);

/* The number of blocks of a function. */
ryvex_status_t ryvex_function_block_count(const ryvex_module_t *m, ryvex_function_t f, size_t *out);

/* The type of a value; RYVEX_TYPE_VOID for an instruction without a value
 * (store, retx, a call of nothing...). */
ryvex_status_t ryvex_value_type(const ryvex_module_t *m, ryvex_function_t f, ryvex_value_t v, ryvex_type_t *out);

/* Adds to a phi the value it takes when coming from block `from`. A phi must
 * list each predecessor of its block exactly once. */
ryvex_status_t ryvex_phi_add_incoming(ryvex_module_t *m, ryvex_function_t f, ryvex_value_t phi, ryvex_block_t from,
                                      ryvex_value_t value);

/* ------------------------------------------------------------------------ */
/* Builders.                                                                */
/*                                                                          */
/* A builder appends instructions at the end of its current block. Each      */
/* ryvex_build_* function that makes a value writes it to *out; `out` may    */
/* be NULL when the value is not needed. Operands are checked to exist; the  */
/* rest (types, placement) is checked by ryvex_module_verify.               */
/* ------------------------------------------------------------------------ */

/* A builder on a module, with no current block yet. */
ryvex_status_t ryvex_builder_create(ryvex_module_t *m, ryvex_builder_t **out);

/* Frees a builder (not its module). NULL does nothing. */
void ryvex_builder_free(ryvex_builder_t *b);

/* Moves the builder to the end of block `block` of function `f`. */
ryvex_status_t ryvex_builder_position(ryvex_builder_t *b, ryvex_function_t f, ryvex_block_t block);

/* The function and the block of the builder; RYVEX_ERR_INVALID if it has no
 * position yet. Either pointer may be NULL. */
ryvex_status_t ryvex_builder_get_position(const ryvex_builder_t *b, ryvex_function_t *f, ryvex_block_t *block);

/* Constants. An integer constant keeps the low bits of `x` for its type; an
 * f32 constant is `x` rounded to f32. */
ryvex_status_t ryvex_build_iconst(ryvex_builder_t *b, ryvex_type_t ty, int64_t x, ryvex_value_t *out);
ryvex_status_t ryvex_build_fconst(ryvex_builder_t *b, ryvex_type_t ty, double x, ryvex_value_t *out);

/* `op a, c`, of the type of `a`. */
ryvex_status_t ryvex_build_bin(ryvex_builder_t *b, ryvex_binop_t op, ryvex_value_t a, ryvex_value_t c,
                               ryvex_value_t *out);

/* What an ADD, a SUB, a MUL or a SHL of integers (not of a PTR) may promise
 * of its result, as LLVM's flags: NSW, that it does not leave the signed
 * numbers of its type; NUW, the unsigned ones. The optimizer may assume the
 * promise holds (a 32-bit index that grows by 1 then becomes one of 64 bits
 * in a loop); a result that breaks it is undefined. */
enum {
    RYVEX_WRAP_NSW = 1,
    RYVEX_WRAP_NUW = 2
};

/* ryvex_build_bin with the flags `flags` (0, RYVEX_WRAP_NSW, RYVEX_WRAP_NUW,
 * or both): RYVEX_ERR_INVALID for flags on another operation or type. The
 * text of the IR writes them `add nuw nsw v0, v1`. */
ryvex_status_t ryvex_build_bin_wrap(ryvex_builder_t *b, ryvex_binop_t op, ryvex_value_t a, ryvex_value_t c,
                                    uint32_t flags, ryvex_value_t *out);

/* `op a`, of the type of `a`. */
ryvex_status_t ryvex_build_unary(ryvex_builder_t *b, ryvex_unop_t op, ryvex_value_t a, ryvex_value_t *out);

/* Comparisons, giving an i8 that is 0 or 1. */
ryvex_status_t ryvex_build_icmp(ryvex_builder_t *b, ryvex_icond_t cond, ryvex_value_t a, ryvex_value_t c,
                                ryvex_value_t *out);
ryvex_status_t ryvex_build_fcmp(ryvex_builder_t *b, ryvex_fcond_t cond, ryvex_value_t a, ryvex_value_t c,
                                ryvex_value_t *out);

/* Converts `a` to type `ty`. */
ryvex_status_t ryvex_build_cast(ryvex_builder_t *b, ryvex_cast_t op, ryvex_value_t a, ryvex_type_t ty,
                                ryvex_value_t *out);

/* `a * b + c` of floats, fused or not as `op` says, of the type of `a`. */
ryvex_status_t ryvex_build_fma(ryvex_builder_t *b, ryvex_fma_t op, ryvex_value_t a, ryvex_value_t x, ryvex_value_t c,
                               ryvex_value_t *out);

/* `cond != 0 ? a : c`, of the type of `a`. */
ryvex_status_t ryvex_build_select(ryvex_builder_t *b, ryvex_value_t cond, ryvex_value_t a, ryvex_value_t c,
                                  ryvex_value_t *out);

/* Reads a value of type `ty` at `addr + offset` (`addr` is a ptr). */
ryvex_status_t ryvex_build_load(ryvex_builder_t *b, ryvex_type_t ty, ryvex_value_t addr, int32_t offset,
                                ryvex_value_t *out);

/* Writes `value` at `addr + offset`. No value. */
ryvex_status_t ryvex_build_store(ryvex_builder_t *b, ryvex_value_t value, ryvex_value_t addr, int32_t offset);

/* ryvex_build_load and ryvex_build_store at an address `addr + offset`
 * aligned to `align` bytes only: 0 (says nothing, as ryvex_build_load) or a
 * power of two, else RYVEX_ERR_INVALID. An access that says nothing is taken
 * as aligned on its size (8 bytes for a ptr); say less for the members of a
 * packed structure, a buffer read at any offset... The backends of the
 * processors that refuse a misaligned access (SPARC64, RISC-V, ARM before
 * ARMv7) then make it of narrower accesses, as clang does; the others read
 * it whole. The text of the IR writes it `load v0+3 align 1`. */
ryvex_status_t ryvex_build_load_aligned(ryvex_builder_t *b, ryvex_type_t ty, ryvex_value_t addr, int32_t offset,
                                        uint32_t align, ryvex_value_t *out);
ryvex_status_t ryvex_build_store_aligned(ryvex_builder_t *b, ryvex_value_t value, ryvex_value_t addr, int32_t offset,
                                         uint32_t align);

/* ryvex_build_load and ryvex_build_store at an address `addr + offset` that
 * is probably aligned to `hint` bytes, without a promise: 0 (hints nothing,
 * as ryvex_build_load) or a power of two, else RYVEX_ERR_INVALID. For a
 * buffer most often aligned that may not be (the memarg of WebAssembly, the
 * words of a copy of memory): the access runs at any address, in the
 * interpreter too. x86-64, i686, AArch64, LoongArch64, PowerPC64, s390x,
 * ARMv7 and RISC-V read it whole, SPARC64 tests its address when the program
 * runs (one instruction when it is aligned, bytes otherwise), MIPS64 reads it
 * with lwl/lwr, ARM before ARMv7 in bytes. An access hints an alignment or
 * says one (ryvex_build_load_aligned), not both. The text of the IR writes it
 * `load v0+3 hint 8`. */
ryvex_status_t ryvex_build_load_hinted(ryvex_builder_t *b, ryvex_type_t ty, ryvex_value_t addr, int32_t offset,
                                       uint32_t hint, ryvex_value_t *out);
ryvex_status_t ryvex_build_store_hinted(ryvex_builder_t *b, ryvex_value_t value, ryvex_value_t addr, int32_t offset,
                                        uint32_t hint);

/* The address (a ptr) of `size` bytes in the frame of the function, aligned
 * to `align` (a power of two). */
ryvex_status_t ryvex_build_slot(ryvex_builder_t *b, uint32_t size, uint32_t align, ryvex_value_t *out);

/* The address (a ptr) of a function or a data object, by name. */
ryvex_status_t ryvex_build_addr(ryvex_builder_t *b, const char *symbol, ryvex_value_t *out);

/* Calls a function by name. `ret` is the type of its (first) result, or
 * RYVEX_TYPE_VOID; *out is the call itself, whose value is that result.
 * `args` may be NULL when nargs is 0. */
ryvex_status_t ryvex_build_call(ryvex_builder_t *b, const char *callee, const ryvex_value_t *args, size_t nargs,
                                ryvex_type_t ret, ryvex_value_t *out);

/* Calls the function at address `callee` (a ptr). As ryvex_build_call. */
ryvex_status_t ryvex_build_call_ind(ryvex_builder_t *b, ryvex_value_t callee, const ryvex_value_t *args,
                                    size_t nargs, ryvex_type_t ret, ryvex_value_t *out);

/* Result number `n` (from 1) of `call`, a call of a function with several
 * results, of type `ty`. It must come right after the call (or after other
 * results of it), in the same block. */
ryvex_status_t ryvex_build_result(ryvex_builder_t *b, ryvex_value_t call, uint32_t n, ryvex_type_t ty,
                                  ryvex_value_t *out);

/* A phi of type `ty` with no incoming value yet, placed after the phis at the
 * start of the current block. Add its incoming values with
 * ryvex_phi_add_incoming, once the values exist. */
ryvex_status_t ryvex_build_phi(ryvex_builder_t *b, ryvex_type_t ty, ryvex_value_t *out);

/* A request to the system (see ryvex_sysop_t). *out is the value of WRITE;
 * for EXIT, the instruction (without a value). */
ryvex_status_t ryvex_build_sys(ryvex_builder_t *b, ryvex_sysop_t op, const ryvex_value_t *args, size_t nargs,
                               ryvex_value_t *out);

/* A copy of `a`. */
ryvex_status_t ryvex_build_copy(ryvex_builder_t *b, ryvex_value_t a, ryvex_value_t *out);

/* Sets result number `n` (from 1) of the function, for functions with several
 * results; each block that ends with ret sets every further result once. */
ryvex_status_t ryvex_build_retx(ryvex_builder_t *b, uint32_t n, ryvex_value_t value);

/* Terminators: they replace how the current block ends. */
ryvex_status_t ryvex_build_ret(ryvex_builder_t *b, ryvex_value_t value);
ryvex_status_t ryvex_build_ret_void(ryvex_builder_t *b);
ryvex_status_t ryvex_build_jump(ryvex_builder_t *b, ryvex_block_t to);
/* Goes to `then_block` when `cond != 0`, else to `else_block`. */
ryvex_status_t ryvex_build_br(ryvex_builder_t *b, ryvex_value_t cond, ryvex_block_t then_block,
                              ryvex_block_t else_block);
/* Goes to targets[i] when `value == keys[i]`, else to `default_block`. Both
 * arrays have `ncases` elements and may be NULL when ncases is 0. */
ryvex_status_t ryvex_build_switch(ryvex_builder_t *b, ryvex_value_t value, const uint64_t *keys,
                                  const ryvex_block_t *targets, size_t ncases, ryvex_block_t default_block);
/* Stops the program (unreachable code, a failed check). */
ryvex_status_t ryvex_build_trap(ryvex_builder_t *b);

/* ------------------------------------------------------------------------ */
/* Compiling and running.                                                   */
/* ------------------------------------------------------------------------ */

/* Verifies the module, optimizes a copy at `level`, and compiles it for
 * `arch`: an executable or an object (see ryvex_output_t), or a .wasm module
 * for RYVEX_ARCH_WASM32. The module is not changed. Free *out with
 * ryvex_buffer_free. */
ryvex_status_t ryvex_compile(const ryvex_module_t *m, ryvex_arch_t arch, ryvex_output_t output,
                             ryvex_opt_level_t level, ryvex_buffer_t *out);

/* Verifies the module and runs function `entry` in the reference interpreter
 * with integer arguments (the bits of floats for float parameters), within a
 * budget of a billion instructions. Its memory is little-endian.
 *
 * *ret receives the result: an integer sign-extended from its width, the bits
 * of a float (an f32 in the low 32 bits), 0 for a function without result, or
 * the status given to sys exit. `ret` may be NULL. If `output` is not NULL it
 * receives what the program wrote to its standard output (free it with
 * ryvex_buffer_free). `args` may be NULL when nargs is 0. */
ryvex_status_t ryvex_interpret(const ryvex_module_t *m, const char *entry, const uint64_t *args, size_t nargs,
                               uint64_t *ret, ryvex_buffer_t *output);

/* Verifies the module, optimizes a copy at `level`, and compiles it into the
 * memory of this process (x86-64 hosts and AArch64 Linux;
 * RYVEX_ERR_UNSUPPORTED elsewhere).
 *
 * The module may call functions outside itself: give their names and
 * addresses in `names` and `addresses` (`nsymbols` of each, NULL when 0).
 * The functions RYVEX provides itself (memcpy, memset...) need not be given.
 * Calls follow the C convention of the host: i8 to i64 are integers of that
 * width, f32/f64 are float/double, ptr is a pointer. */
ryvex_status_t ryvex_jit_create(const ryvex_module_t *m, ryvex_opt_level_t level, const char *const *names,
                                void *const *addresses, size_t nsymbols, ryvex_jit_t **out);

/* Frees a JIT and its code. NULL does nothing. */
void ryvex_jit_free(ryvex_jit_t *jit);

/* A function of the JIT, to be cast to its real type, for example
 *     int64_t (*fact)(int64_t) = (int64_t (*)(int64_t))fn;
 * RYVEX_ERR_NOT_FOUND if the module defines no symbol of this name. */
ryvex_status_t ryvex_jit_function(const ryvex_jit_t *jit, const char *name, ryvex_fn_t *out);

/* The address of a function or a data object of the JIT. */
ryvex_status_t ryvex_jit_address(const ryvex_jit_t *jit, const char *name, void **out);

#ifdef __cplusplus
}
#endif

#endif /* RYVEX_H */
