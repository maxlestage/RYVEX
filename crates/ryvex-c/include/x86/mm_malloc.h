#ifndef __RYVEX_MM_MALLOC_H
#define __RYVEX_MM_MALLOC_H

#include <stdlib.h>

#ifdef _WIN32
extern void *_aligned_malloc(size_t, size_t);
extern void _aligned_free(void *);
#else
extern int posix_memalign(void **, size_t, size_t);
#endif

/* Memory at a multiple of `__align`, a power of two; `_mm_free` gives it
   back. */
static __inline void *_mm_malloc(size_t __size, size_t __align) {
#ifdef _WIN32
    return _aligned_malloc(__size, __align);
#else
    void *__p;
    if (__align < sizeof(void *)) __align = sizeof(void *);
    return posix_memalign(&__p, __align, __size) == 0 ? __p : (void *)0;
#endif
}

static __inline void _mm_free(void *__p) {
#ifdef _WIN32
    _aligned_free(__p);
#else
    free(__p);
#endif
}

#endif
