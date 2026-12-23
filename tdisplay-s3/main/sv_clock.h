#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int         sv_clock_zone_count(void);
const char *sv_clock_zone_name(int idx);
int         sv_clock_zone(void);

void sv_clock_apply(int idx);

bool sv_clock_set(void);

bool sv_clock_fmt(char *buf, size_t n, uint32_t utc, bool date);

bool sv_clock_now(char *buf, size_t n, const char *fmt);
