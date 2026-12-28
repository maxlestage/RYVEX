// The symbols two files share, of every kind.
#include <stdio.h>
#include <string.h>
struct entry {
  const char *name;
  int (*call)(int);
};
#define ENTRY(name, f) __attribute__((used, retain, section("entries"))) static const struct entry entry_##name = {#name, f}
extern int numbers[8];
extern int *third;
extern char tail[];
int doubled(int);
int same_as_doubled(int);
int (*address_of_doubled(void))(int);
int replaced(void);
__attribute__((visibility("hidden"))) int hidden(void);
extern int common_of_both;
__attribute__((weak)) extern int absent;
__attribute__((weak)) int absent_function(int);
int by_buffer(const char *format, ...);
static inline struct entry pair_of(const struct entry *e) { return (struct entry){e->name, e->call}; }
