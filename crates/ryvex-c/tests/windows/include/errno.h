/* <errno.h>, as msvcrt.dll has it. */
#ifndef TEST_ERRNO_H
#define TEST_ERRNO_H

int *_errno(void);
#define errno (*_errno())

#define ENOENT 2
#define ENOMEM 12
#define EINVAL 22
#define EDOM 33
#define ERANGE 34

#endif
