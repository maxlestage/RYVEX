/* Runs `half` of half.c in the code of 16 bits, in a segment of 16 bits that
 * starts at that code: a jump there keeps 16 bits of its address. The other
 * segments cover all of the memory. Then the same function in 32 bits. */
#include <asm/ldt.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char into_half[];
extern unsigned half_of_32(void);
__asm__(".text\n.code16gcc\n.globl into_half\ninto_half:\n calll half\n lretl\n.code32\n");

int main(void) {
  unsigned base = (unsigned)into_half & ~15u, result;
  struct user_desc d = { .base_addr = base, .limit = 0xfffff, .limit_in_pages = 1, .contents = 2 };
  if (syscall(SYS_modify_ldt, 1, &d, sizeof d)) {
    puts("no segments of 16 bits here");
    return 0;
  }
  struct { unsigned at; unsigned short segment; } far = { (unsigned)into_half - base, 7 };
  __asm__ volatile("lcall *%1" : "=a"(result) : "m"(far) : "ecx", "edx", "memory", "cc");
  printf(result == half_of_32() ? "the same\n" : "%x\n", result);
  return 0;
}
