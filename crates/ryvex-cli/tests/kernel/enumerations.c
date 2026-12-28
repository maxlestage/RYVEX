/* The types of the constants of enumerations: ints where all are, else that
 * of the enumeration; between the braces, that of each so far. The block
 * layer of Linux compares an int that is -1 with one written -1U. */
#include <stdio.h>
#if __SIZEOF_LONG__ == 8
#define WIDE long
#else
#define WIDE long long
#endif
#define IS(x, t) _Generic((x), t: 1, default: 0)
static int bad;
#define CHECK(c) do { if (!(c)) { bad++; printf("%d: %s\n", __LINE__, #c); } } while (0)

enum tags { NONE = -1U, FIRST = 1, LAST = NONE - 1 };
enum { LOW = -1, HIGH = 0xffffffff };
enum large { LARGE = 1ULL << 40, ONE = 1 };
enum { UP_TO = 0xffffffffU, OVER };
enum { SMALL = 1U, OF_A_LONG = 3L, SIGN = 1ULL << 31 };
enum { ALL = -1ULL };
enum { LESS = -5, MOST = 0x7fffffff, MORE };
enum { INTS = 5U, LETTER = 'a', CHOSEN = 0 ? 1U : 2 };
enum { TOP = 0x7fffffff, NEXT, SIZE_OF_NEXT = sizeof NEXT, WORD = 0xffffffff, WORD_ABOVE,
       SIZE_ABOVE = sizeof WORD_ABOVE, OF_WORD = sizeof WORD, NOT_BELOW = WORD > 0 };
enum { MANY = 200, BELOW = MANY - 201, SEEN = IS(MANY, int) };
enum __attribute__((packed)) bytes { B0, B200 = 200 };
enum __attribute__((packed)) words { W0, W1 = -1U };

static __attribute__((noinline)) int is_none(int tag) { return tag == NONE; }

int main(void) {
  volatile int minus = -1;
  CHECK(is_none(minus) && !is_none(4) && minus == W1 && minus != HIGH && minus == ALL);
  CHECK(IS(NONE, unsigned) && IS(FIRST, unsigned) && IS(LAST, unsigned) && sizeof(enum tags) == 4);
  CHECK(LAST == 0xfffffffe && IS(LOW, WIDE) && IS(HIGH, WIDE) && HIGH > LOW);
  CHECK(IS(LARGE, unsigned WIDE) && IS(ONE, unsigned WIDE) && sizeof(enum large) == 8);
  CHECK(IS(OVER, unsigned WIDE) && OVER == 1ULL << 32 && IS(OF_A_LONG, unsigned) && IS(SIGN, unsigned));
  CHECK(IS(ALL, unsigned WIDE) && ALL > 0 && IS(MORE, WIDE) && MORE == 2147483648LL && IS(LESS, WIDE));
  CHECK(IS(INTS, int) && IS(LETTER, int) && IS(CHOSEN, int));
  CHECK(SIZE_OF_NEXT == 8 && SIZE_ABOVE == 8 && OF_WORD == 4 && NOT_BELOW == 1);
  CHECK(BELOW == -1 && SEEN == 1 && sizeof(enum bytes) == 1 && sizeof(enum words) == 4);
  CHECK(IS(B200, int) && IS(W0, unsigned));
  printf("%d bad\n", bad);
  return bad != 0;
}
