#pragma once

#include <stdbool.h>
#include <stdint.h>

void tds3_sleep_init(void);

bool tds3_sleep_asleep(void);

bool tds3_sleep_wake(void);

void tds3_sleep_now(void);

uint32_t tds3_sleep_timeout_s(void);
void tds3_sleep_set_timeout_s(uint32_t s);
