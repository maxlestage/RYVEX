/* signal.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   The system has no signals: the library calls the functions for the
   interruptions of the console, for the faults of the processor and for
   raise. */
#ifndef __RYVEX_SIGNAL_H
#define __RYVEX_SIGNAL_H

typedef int sig_atomic_t;

#define SIGINT 2
#define SIGILL 4
#define SIGFPE 8
#define SIGSEGV 11
#define SIGTERM 15
#define SIGBREAK 21
#define SIGABRT 22

#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)
#define SIG_ERR ((void (*)(int))-1)

void (*signal(int, void (*)(int)))(int);
int raise(int);

#endif
