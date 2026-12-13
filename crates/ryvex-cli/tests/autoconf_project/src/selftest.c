#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdlib.h>
#include <string.h>
#include "probe.h"

int main(void)
{
    char *s = probe_join("a", "b");
    int bad = strcmp(s, "a-b") != 0;
    bad |= probe_norm(6, 8) != 10.0;
    bad |= probe_mix(0, "") != 0;
    bad |= probe_mix(1, "a") == probe_mix(1, "b");
    free(s);
    return bad;
}
