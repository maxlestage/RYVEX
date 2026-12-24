/* The conversions of floats of 16 bits that the code of clang calls from
   its library, which some targets here do not have: those of RYVEX. */
#ifdef __arm__
static unsigned short bits(_Float16 h) { return ((union { _Float16 h; unsigned short u; }){ h }).u; }

/* The run-time ABI of ARM has its arguments in general registers. */
unsigned short __aeabi_d2h(unsigned long long d) {
    return bits((_Float16)((union { unsigned long long u; double d; }){ d }).d);
}
unsigned short __aeabi_f2h(unsigned f) { return bits((_Float16)((union { unsigned u; float f; }){ f }).f); }
unsigned __aeabi_h2f(unsigned short h) {
    float f = ((union { unsigned short u; _Float16 h; }){ h }).h;
    return ((union { float f; unsigned u; }){ f }).u;
}
unsigned short __gnu_f2h_ieee(unsigned f) { return __aeabi_f2h(f); }
unsigned __gnu_h2f_ieee(unsigned short h) { return __aeabi_h2f(h); }
#else
float __extendhfsf2(_Float16 x) { return x; }
_Float16 __truncsfhf2(float x) { return (_Float16)x; }
_Float16 __truncdfhf2(double x) { return (_Float16)x; }
#if __LDBL_MANT_DIG__ == 113
_Float16 __trunctfhf2(long double x) { return (_Float16)x; }
#elif __LDBL_MANT_DIG__ == 64
_Float16 __truncxfhf2(long double x) { return (_Float16)x; }
#endif
#endif
