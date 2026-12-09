/* setjmp.h for macOS: provided by RYVEX, for libSystem. */
#ifndef __RYVEX_SETJMP_H
#define __RYVEX_SETJMP_H

/* The registers a function must keep, as 32-bit words: on Apple Silicon
   ten integer registers, the frame, the return address, the stack and
   eight vector registers, with the signals blocked; on x86-64 nine 64-bit
   words, the state of the floating-point unit and the signals. sigjmp_buf
   has one word more, which tells whether the signals were kept. */
#if defined __aarch64__
typedef int jmp_buf[48];
typedef int sigjmp_buf[49];
#else
typedef int jmp_buf[37];
typedef int sigjmp_buf[38];
#endif

int setjmp(jmp_buf);
_Noreturn void longjmp(jmp_buf, int);

/* Of the system, not of C: the first pair leaves the signals alone. */
int _setjmp(jmp_buf);
_Noreturn void _longjmp(jmp_buf, int);
int sigsetjmp(sigjmp_buf, int);
_Noreturn void siglongjmp(sigjmp_buf, int);

#endif
