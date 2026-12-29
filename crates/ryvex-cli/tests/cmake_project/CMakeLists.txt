# A small CMake project. The tests of ryvex-cli configure it with
# CC="ryvex cc" and with the system's compiler, build it and run its
# tests with ctest: the same header, the same output. The sources are those
# of tests/autoconf_project. CMake takes RYVEX for GCC 14.2 (__GNUC__), and
# passes it the options of GCC.
cmake_minimum_required(VERSION 3.10)
project(ryvex_probe VERSION 1.0 LANGUAGES C)

# Refused to a compiler that is known not to have it.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(CheckIncludeFile)
include(CheckSymbolExists)
include(CheckFunctionExists)
include(CheckTypeSize)
include(CheckCSourceCompiles)
include(CheckCSourceRuns)
include(CheckLibraryExists)
include(TestBigEndian)

check_include_file(stdint.h HAVE_STDINT_H)
check_include_file(unistd.h HAVE_UNISTD_H)
check_include_file(no_such_header.h HAVE_NO_SUCH_HEADER_H)
check_symbol_exists(snprintf stdio.h HAVE_SNPRINTF)
check_function_exists(strdup HAVE_STRDUP)
check_function_exists(no_such_function HAVE_NO_SUCH_FUNCTION)
check_type_size(int SIZEOF_INT)
check_type_size(long SIZEOF_LONG)
check_type_size("void *" SIZEOF_VOID_P)
check_library_exists(m cos "" HAVE_LIBM)
check_c_source_compiles("static inline int f(int x) { return x; } int main(void) { return f(0); }" HAVE_INLINE)
check_c_source_runs("int main(void) { return sizeof(int) == 4 ? 0 : 1; }" INT_IS_32_BITS)
test_big_endian(WORDS_BIGENDIAN)

set(SRC ${CMAKE_CURRENT_SOURCE_DIR}/../autoconf_project/src)
configure_file(config.h.in config.h)
add_library(probe STATIC ${SRC}/probe.c)
target_include_directories(probe PUBLIC ${CMAKE_CURRENT_BINARY_DIR} ${SRC})
target_compile_definitions(probe PUBLIC HAVE_CONFIG_H)
target_compile_features(probe PUBLIC c_std_11)
if(COMMAND target_precompile_headers)
  target_precompile_headers(probe PRIVATE ${SRC}/probe.h <string.h>)
endif()
if(HAVE_LIBM)
  target_link_libraries(probe PUBLIC m)
endif()

add_executable(probe_main ${SRC}/main.c)
set_property(TARGET probe_main PROPERTY C_STANDARD 99)
target_link_libraries(probe_main probe)

enable_testing()
add_executable(selftest ${SRC}/selftest.c)
target_link_libraries(selftest probe)
add_test(NAME selftest COMMAND selftest)
