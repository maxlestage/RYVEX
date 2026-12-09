/* setjmp.h for Windows on x86-64: provided by RYVEX, for msvcrt.dll. */
#ifndef __RYVEX_SETJMP_H
#define __RYVEX_SETJMP_H

/* 256 bytes aligned on 16: the registers a function must keep, the ten
   vector registers among them, which the library stores whole. */
typedef struct {
    _Alignas(16) unsigned long long __part[2];
} __ryvex_jmp_part;
typedef __ryvex_jmp_part jmp_buf[16];

/* The second argument is the frame longjmp unwinds the stack to, with the
   tables the Microsoft compiler writes for each function. RYVEX writes no
   such table: with no frame, longjmp only puts the registers back, which is
   all a C program needs. */
int _setjmp(jmp_buf, void *);
_Noreturn void longjmp(jmp_buf, int);

#define setjmp(env) _setjmp((env), (void *)0)

#endif
