/* bits/wordsize.h for a target compiled with the headers of the C library
   of another architecture (the host's), when the target has none: 32 bits
   for an ILP32 target (i686, RISC-V 32), whose size_t and ptrdiff_t are
   int types, 64 for the others. */
#ifdef __ILP32__
#define __WORDSIZE 32
#define __WORDSIZE32_SIZE_ULONG 0
#define __WORDSIZE32_PTRDIFF_LONG 0
#define __WORDSIZE_TIME64_COMPAT32 0
#else
#define __WORDSIZE 64
#define __WORDSIZE_TIME64_COMPAT32 0
#define __SYSCALL_WORDSIZE 64
#endif
