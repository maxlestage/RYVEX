# A small project of autoconf and automake. The tests of ryvex-cli run its
# configure with CC="ryvex cc" and with the system's compiler, then build
# it and run its tests with make check: the same header, the same output.
# The project of tests/cmake_project builds the same sources.
AC_INIT([ryvex-probe], [1.0])
AC_CONFIG_SRCDIR([src/main.c])
AC_CONFIG_AUX_DIR([build-aux])
AM_INIT_AUTOMAKE([foreign subdir-objects no-dist])
AC_PROG_CC
AC_PROG_RANLIB
AM_PROG_AR
AC_CHECK_HEADERS([stdint.h unistd.h sys/time.h no_such_header.h])
AC_CHECK_FUNCS([strdup snprintf gettimeofday no_such_function])
AC_CHECK_DECLS([strndup], [], [], [[#include <string.h>]])
AC_CHECK_SIZEOF([int])
AC_CHECK_SIZEOF([long])
AC_CHECK_SIZEOF([void *])
AC_CHECK_TYPES([long long, ptrdiff_t])
AC_C_BIGENDIAN
AC_C_CONST
AC_C_INLINE
AC_SEARCH_LIBS([cos], [m])
AC_COMPUTE_INT([buffer_size], [BUFSIZ], [[#include <stdio.h>]])
AC_DEFINE_UNQUOTED([PROBE_BUFSIZ], [$buffer_size], [BUFSIZ, as configure computed it.])
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_FILES([Makefile])
AC_OUTPUT
