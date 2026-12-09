/* Linked with the object of macho.c: defines what it needs, and uses what
   it defines. */
extern long counter, *ptr_to_counter;
extern long *table[2];
extern char msg[6];
extern short narrow;
extern long bump(long);

long ext_var = 11;

long ext_fn(long x) { return 2 * x; }

long partner(void) { return bump(counter) + *table[1] + (ptr_to_counter - &counter) + msg[0] + narrow; }
