#include "symbols.h"
#include <stdarg.h>
int numbers[8] = {1, 2, 3, 4, 5, 6, 7, 8};
int *third = &numbers[2];
char tail[] = "head and tail";
int common_of_both;
int doubled(int x) { return x * 2; }
int same_as_doubled(int) __attribute__((alias("doubled")));
int (*address_of_doubled(void))(int) { return same_as_doubled; }
__attribute__((weak)) int replaced(void) { return 1; }
int hidden(void) { return numbers[7]; }
static int minus(int x) { return -x; }
ENTRY(minus, minus);
int by_buffer(const char *format, ...) {
  va_list l;
  va_start(l, format);
  char text[80];
  int n = vsnprintf(text, sizeof text, format, l);
  va_end(l);
  puts(text);
  return n;
}
