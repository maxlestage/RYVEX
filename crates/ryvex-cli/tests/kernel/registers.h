/* Functions whose first arguments are in EAX, EDX and ECX on i686: by an
 * attribute, or by -mregparm=3 with -DOPTION. */
typedef long long wide;
typedef unsigned char byte;
struct one { int a; };
struct two { short a, b; int c; };
struct three { int a[3]; };
struct big { int a[7]; };
#ifdef OPTION
#define IN
#define STACK __attribute__((regparm(0)))
#else
#define IN __attribute__((regparm(3)))
#define STACK
#endif
IN int f1(int a);
IN int f2(int a, int b);
IN int f3(int a, int b, int c);
IN int f4(int a, int b, int c, int d);
IN int f5(wide a, int b, int c);
IN int f6(int a, wide b, int c);
IN int f7(int a, int b, wide c, int d);
IN int f8(byte a, short b, signed char c, byte d);
IN int f9(double a, int b, float c, int d, int e, int f);
IN wide f10(wide a, wide b);
IN double f11(int a, double b, int c);
IN struct big f12(int a, int b, int c);
IN int f13(struct one a, int b);
IN int f14(struct two a, int b, int c);
IN int f15(struct three a, int b);
IN int f16(struct big a, int b);
IN struct two f17(int a, struct one b, int c);
IN void f18(int *a, int b);
IN int f19(int n, ...);
__attribute__((regparm(1))) int one_in(int a, int b, int c);
__attribute__((regparm(2))) int two_in(int a, wide b, int c);
STACK int none_in(int a, int b);
