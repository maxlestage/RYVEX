/* time.h for macOS: provided by RYVEX, for libSystem. */
#ifndef __RYVEX_TIME_H
#define __RYVEX_TIME_H

#include <stddef.h>

typedef unsigned long clock_t;
typedef long time_t;

#define CLOCKS_PER_SEC ((clock_t)1000000)
#define TIME_UTC 1

/* After the members of C: the seconds east of Greenwich and the name of
   the time zone. */
struct tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
    long tm_gmtoff;
    char *tm_zone;
};

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};

clock_t clock(void);
double difftime(time_t, time_t);
time_t mktime(struct tm *);
time_t time(time_t *);
int timespec_get(struct timespec *, int);
char *asctime(const struct tm *);
char *ctime(const time_t *);
struct tm *gmtime(const time_t *);
struct tm *localtime(const time_t *);
size_t strftime(char *restrict, size_t, const char *restrict, const struct tm *restrict);

/* Of the system, not of C. */
void tzset(void);
time_t timegm(struct tm *);
struct tm *gmtime_r(const time_t *restrict, struct tm *restrict);
struct tm *localtime_r(const time_t *restrict, struct tm *restrict);
char *strptime(const char *restrict, const char *restrict, struct tm *restrict);

#endif
