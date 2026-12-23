#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "lvgl.h"

void tds3_scantimer_init(void);

void tds3_scantimer_start(uint32_t secs, const char *label);

void tds3_scantimer_stop(void);

bool     tds3_scantimer_active(void);
uint32_t tds3_scantimer_left(void);

int tds3_scantimer_reserve_px(void);

void tds3_scantimer_node_idle(bool idle);
