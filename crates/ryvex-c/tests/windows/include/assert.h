/* <assert.h>, as msvcrt.dll has it. */
#undef assert
#ifdef NDEBUG
#define assert(e) ((void)0)
#else
void _assert(const char *, const char *, unsigned);
#define assert(e) ((e) ? (void)0 : _assert(#e, __FILE__, __LINE__))
#endif
