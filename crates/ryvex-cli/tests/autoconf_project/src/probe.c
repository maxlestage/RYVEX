#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "probe.h"

char *probe_join(const char *a, const char *b)
{
    size_t n = strlen(a) + strlen(b) + 2;
    char *out = malloc(n);
#ifdef HAVE_SNPRINTF
    snprintf(out, n, "%s-%s", a, b);
#else
    sprintf(out, "%s-%s", a, b);
#endif
    return out;
}

double probe_norm(double x, double y)
{
    return sqrt(x * x + y * y) + cos(0.0) - 1.0;
}

static inline unsigned long step(unsigned long h, unsigned char c)
{
    return (h ^ c) * 1099511628211UL;
}

unsigned long probe_mix(unsigned long h, const char *s)
{
    while (*s)
        h = step(h, (unsigned char)*s++);
    return h;
}
