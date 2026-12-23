#include "sv_clock.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static const struct {
    const char *name;
    const char *tz;
} k_zones[] = {
    { "UTC",            "UTC0" },
    { "US Eastern",     "EST5EDT,M3.2.0,M11.1.0" },
    { "US Central",     "CST6CDT,M3.2.0,M11.1.0" },
    { "US Mountain",    "MST7MDT,M3.2.0,M11.1.0" },
    { "Arizona",        "MST7" },
    { "US Pacific",     "PST8PDT,M3.2.0,M11.1.0" },
    { "Alaska",         "AKST9AKDT,M3.2.0,M11.1.0" },
    { "Hawaii",         "HST10" },
    { "UK / Ireland",   "GMT0BST,M3.5.0/1,M10.5.0" },
    { "Central Europe", "CET-1CEST,M3.5.0,M10.5.0/3" },
    { "Eastern Europe", "EET-2EEST,M3.5.0/3,M10.5.0/4" },
    { "Japan",          "JST-9" },
    { "Australia East", "AEST-10AEDT,M10.1.0,M4.1.0/3" },
};

#define N_ZONES ((int)(sizeof(k_zones) / sizeof(k_zones[0])))

static int s_zone;

int sv_clock_zone_count(void)
{
    return N_ZONES;
}

const char *sv_clock_zone_name(int idx)
{
    return idx >= 0 && idx < N_ZONES ? k_zones[idx].name : "?";
}

int sv_clock_zone(void)
{
    return s_zone;
}

void sv_clock_apply(int idx)
{
    if (idx < 0 || idx >= N_ZONES) {
        idx = 0;
    }
    s_zone = idx;
    setenv("TZ", k_zones[idx].tz, 1);
    tzset();
}

bool sv_clock_set(void)
{
    return time(NULL) >= 1704067200;
}

bool sv_clock_fmt(char *buf, size_t n, uint32_t utc, bool date)
{
    buf[0] = 0;
    if (!utc) {
        return false;
    }
    const time_t t = (time_t)utc, now = time(NULL);
    struct tm a, b;
    localtime_r(&t, &a);
    localtime_r(&now, &b);
    if (!date && a.tm_year == b.tm_year && a.tm_yday == b.tm_yday) {
        strftime(buf, n, "%H:%M %Z", &a);
    } else {
        strftime(buf, n, "%b %d %H:%M %Z", &a);
    }
    return true;
}

bool sv_clock_now(char *buf, size_t n, const char *fmt)
{
    buf[0] = 0;
    if (!sv_clock_set()) {
        return false;
    }
    const time_t now = time(NULL);
    struct tm t;
    localtime_r(&now, &t);
    strftime(buf, n, fmt, &t);
    return true;
}
