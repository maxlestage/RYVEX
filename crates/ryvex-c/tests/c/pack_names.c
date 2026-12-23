/* `#pragma pack` with a stack: a `push` may have a name and a number, a
   `pop` goes back to the last `push`, or to the last one of a name, with all
   those since. */
int printf(const char *, ...);

#define SHOW(type) printf("%s %d %d\n", #type, (int)sizeof(struct type), (int)_Alignof(struct type))
#define FIELDS                                                                                                         \
    {                                                                                                                  \
        char c;                                                                                                        \
        long long wide;                                                                                                \
        short s;                                                                                                       \
    }

struct plain FIELDS;
#pragma pack(push, outer, 1)
struct one FIELDS;
#pragma pack(push, 2)
struct two FIELDS;
#pragma pack(push, inner)
struct still_two FIELDS;
#pragma pack(4)
struct four FIELDS;
#pragma pack(pop, inner)
struct two_again FIELDS;
#pragma pack(push, unused, 8)
#pragma pack(push)
#pragma pack(1)
#pragma pack(pop, outer)
struct plain_again FIELDS;
#pragma pack()
struct natural FIELDS;
/* Nothing is left to pop, and none of these is a packing. */
#pragma pack(2)
#pragma pack(pop)
#pragma pack(3)
#pragma pack(push, 5)
#pragma pack 1
struct two_kept FIELDS;
#pragma pack(0)
struct reset FIELDS;

/* What GCC reads otherwise: clang expands the macros on every target, takes
   a number with `pop`, and goes nowhere for a name no `push` gave. */
#if defined __RYVEX__ || defined __clang__
#define BYTES(bits) ONE_OF_##bits
#define ONE_OF_16 2
#define SAVE push, saved
#pragma pack(SAVE, BYTES(16))
struct by_macros FIELDS;
_Static_assert(sizeof(struct by_macros) == 12, "");
_Pragma("pack(BYTES(16))") struct by_operator FIELDS;
_Static_assert(sizeof(struct by_operator) == 12, "");
#pragma pack(pop, no_such_name)
struct kept FIELDS;
_Static_assert(sizeof(struct kept) == 12, "");
#pragma pack(pop, saved, 1)
struct popped_and_set FIELDS;
_Static_assert(sizeof(struct popped_and_set) == 11, "");
#pragma pack()
/* An operator among the arguments of a macro acts where the macro puts it,
   also through a second macro and when the argument is there twice. */
#define SAME_TOKENS(...) __VA_ARGS__
#define PACKED(...) _Pragma("pack(push, 1)") __VA_ARGS__ _Pragma("pack(pop)")
#define TWICE(p, a, b) p a p b
SAME_TOKENS(_Pragma("pack(push, 1)") struct in_argument FIELDS; _Pragma("pack(pop)")) struct after_argument FIELDS;
_Static_assert(sizeof(struct in_argument) == 11 && sizeof(struct after_argument) == sizeof(struct plain), "");
SAME_TOKENS(PACKED(struct in_two FIELDS;)) struct after_two FIELDS;
_Static_assert(sizeof(struct in_two) == 11 && sizeof(struct after_two) == sizeof(struct plain), "");
TWICE(_Pragma("pack(push, 2)"), struct first FIELDS;, struct second FIELDS;)
#pragma pack(pop)
#pragma pack(pop)
_Static_assert(sizeof(struct first) == 12 && sizeof(struct second) == 12, "");
#endif
struct last FIELDS;

int main(void) {
    SHOW(plain);
    SHOW(one);
    SHOW(two);
    SHOW(still_two);
    SHOW(four);
    SHOW(two_again);
    SHOW(plain_again);
    SHOW(natural);
    SHOW(two_kept);
    SHOW(reset);
    SHOW(last);
    return 0;
}
