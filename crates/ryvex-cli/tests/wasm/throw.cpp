// The libraries of C++ for WASI are made without exceptions: what throws
// stops the program.
#include <cstdlib>
extern "C" void *__cxa_allocate_exception(std::size_t) { std::abort(); }
extern "C" void __cxa_throw(void *, void *, void (*)(void *)) { std::abort(); }
