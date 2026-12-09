/* time.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   Times are 64-bit numbers of seconds. strftime reads the conversions of C89;
   those C99 added (%e, %F, %T, %z and others) are not in the library.
   asctime and ctime are defined here: those of the library write the day
   of the month with a zero where C wants a space. */
#ifndef __RYVEX_TIME_H
#define __RYVEX_TIME_H

#include <stddef.h>

typedef long clock_t;
typedef long long time_t;

#define CLOCKS_PER_SEC 1000
#define TIME_UTC 1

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
};

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};

clock_t clock(void);
double difftime(time_t, time_t);
time_t mktime(struct tm *);
time_t time(time_t *);
struct tm *gmtime(const time_t *);
struct tm *localtime(const time_t *);
size_t strftime(char *restrict, size_t, const char *restrict, const struct tm *restrict);

/* Names of the library that are not of C. _mkgmtime is mktime for a time
   that is not local. */
void _tzset(void);
time_t _mkgmtime(struct tm *);
char *_strdate(char *);
char *_strtime(char *);

/* The time with its milliseconds, as _ftime64 gives it. */
struct __ryvex_timeb {
    time_t time;
    unsigned short millitm;
    short timezone;
    short dstflag;
};
void _ftime64(struct __ryvex_timeb *);

/* The text C gives for a date, in an array of this file: as the one of
   the library, it is written over by the next call. */
int sprintf(char *restrict, const char *restrict, ...);
static inline char *asctime(const struct tm *t) {
    static const char days[7][4] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char months[12][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    static char text[48];
    if (t->tm_wday < 0 || t->tm_wday > 6 || t->tm_mon < 0 || t->tm_mon > 11) return 0;
    if (t->tm_year < -1900 - 999 || t->tm_year > 9999 - 1900) return 0;
    sprintf(text, "%.3s %.3s%3d %.2d:%.2d:%.2d %d\n", days[t->tm_wday], months[t->tm_mon], t->tm_mday % 100,
            t->tm_hour % 100, t->tm_min % 100, t->tm_sec % 100, 1900 + t->tm_year);
    return text;
}

static inline char *ctime(const time_t *t) {
    struct tm *local = localtime(t);
    return local ? asctime(local) : 0;
}

/* Of C11, over _ftime64: to the millisecond. */
static inline int timespec_get(struct timespec *ts, int base) {
    struct __ryvex_timeb now;
    if (base != TIME_UTC) return 0;
    _ftime64(&now);
    ts->tv_sec = now.time;
    ts->tv_nsec = now.millitm * 1000000L;
    return base;
}

#endif
