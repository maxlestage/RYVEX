#include "symbols.h"
int replaced(void) { return 2; }
static int plus(int x) { return x + 1; }
ENTRY(plus, plus);
ENTRY(twice, doubled);
// wasm-ld gives them to weak references alone.
__attribute__((weak)) extern const struct entry __start_entries[], __stop_entries[];
static int *inside = numbers + 5;
static const char *const text = tail + 9;
int main(void) {
  printf("%d %d %d\n", *third, *inside, third[-1]);
  printf("%s %d\n", text, address_of_doubled() == doubled);
  printf("%d %d %d\n", replaced(), hidden(), same_as_doubled(21));
  printf("%d %d\n", &absent == 0, absent_function ? absent_function(1) : -1);
  common_of_both += 3;
  int sum = 0, count = 0;
  for (const struct entry *e = __start_entries; e != __stop_entries; e++) {
    struct entry copy = pair_of(e);
    sum += copy.call(10) * (int)strlen(copy.name);
    count++;
  }
  printf("%d %d %d\n", count, sum, common_of_both);
  int n = by_buffer("%d %s %lld %.3f %c", -1, "text", 1LL << 40, 2.5, 'x');
  return n;
}
