/* stdarg.h: provided by RYVEX for its C front-end. The type of va_list and
   the work of the macros are those of the target's calling convention. */
#ifndef __RYVEX_GNUC_VA_LIST
#define __RYVEX_GNUC_VA_LIST
typedef __builtin_va_list __gnuc_va_list;
#endif

#ifdef __need___va_list
#undef __need___va_list
#else
#ifndef __RYVEX_STDARG_H
#define __RYVEX_STDARG_H
typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_arg(ap, type) __builtin_va_arg(ap, type)
#define va_end(ap) __builtin_va_end(ap)
#define va_copy(dest, src) __builtin_va_copy(dest, src)
#define __va_copy(dest, src) __builtin_va_copy(dest, src)
#endif
#endif
