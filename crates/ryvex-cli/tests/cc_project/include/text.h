#ifndef TEXT_H
#define TEXT_H

#include <stddef.h>

/* Splits text into its words (letters only, lowered): their number. */
int text_words(const char *text, char words[][16], int max);
/* Sorts words in alphabetical order. */
void text_sort(char words[][16], int n);
unsigned long text_hash(const char *s);

#endif
