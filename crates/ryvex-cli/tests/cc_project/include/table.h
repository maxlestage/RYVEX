#ifndef TABLE_H
#define TABLE_H

/* Counts of words, in a table of TABLE_SLOTS slots (config.h). */
struct table;

struct table *table_new(void);
void table_add(struct table *t, const char *word);
int table_count(const struct table *t, const char *word);
int table_size(const struct table *t);
/* Calls f on each word, in the order of the slots. */
void table_each(const struct table *t, void (*f)(const char *word, int count, void *data), void *data);
void table_free(struct table *t);

#endif
