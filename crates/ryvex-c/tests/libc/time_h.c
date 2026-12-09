/* <time.h>: times as numbers and as dates. Only what does not depend on
   the time zone of the machine is printed. */
#include <stdio.h>
#include <string.h>
#include <time.h>

static void show(const char *what, const struct tm *t) {
    printf("%s: %04d-%02d-%02d %02d:%02d:%02d, day %d of the week, %d of the year\n", what, t->tm_year + 1900,
           t->tm_mon + 1, t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec, t->tm_wday, t->tm_yday);
}

int main(void) {
    time_t moment = 1000000000, zero = 0, far = (time_t)4102444800LL, now, again;
    struct tm date, *local;
    struct timespec precise;
    char text[64];
    clock_t ticks;
    int n;

    show("a billion", gmtime(&moment));
    show("zero", gmtime(&zero));
    printf("%s", asctime(gmtime(&zero)));
    show("after 2038", gmtime(&far));
    printf("time_t has %d bits\n", (int)sizeof(time_t) * 8);

    date = *gmtime(&moment);
    n = (int)strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S", &date);
    printf("%d [%s]\n", n, text);
    strftime(text, sizeof text, "%a %A %b %B %d %j %y %%", &date);
    printf("[%s]\n", text);
    strftime(text, sizeof text, "%I %p %M %S %U %w %W", &date);
    printf("[%s]\n", text);
    printf("too small: %d\n", (int)strftime(text, 4, "%Y-%m-%d", &date));

    /* A date that is not normal: the 40th of the 14th month. */
    memset(&date, 0, sizeof date);
    date.tm_year = 99;
    date.tm_mon = 13;
    date.tm_mday = 40;
    date.tm_hour = 12;
    date.tm_isdst = -1;
    again = mktime(&date);
    printf("%d: ", again != (time_t)-1);
    show("normal", &date);

    now = time(NULL);
    printf("after 2020: %d, the same through its address: %d\n", now > 1577836800, time(&again) - now < 2);
    local = localtime(&now);
    printf("local and back: %d\n", mktime(local) == now);
    printf("ctime: %d\n", strcmp(ctime(&now), asctime(localtime(&now))) == 0);
    printf("%g %g\n", difftime(moment, zero), difftime(zero, (time_t)86400));
    ticks = clock();
    printf("clock: %d, %d a second\n", ticks != (clock_t)-1, CLOCKS_PER_SEC >= 1000);
    n = timespec_get(&precise, TIME_UTC);
    printf("timespec: %d, %d, %d\n", n == TIME_UTC, precise.tv_sec - now < 2 && precise.tv_sec >= now,
           precise.tv_nsec >= 0 && precise.tv_nsec < 1000000000L);
    return 0;
}
