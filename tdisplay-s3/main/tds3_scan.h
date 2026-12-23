#pragma once

#include <stdbool.h>
#include <stdint.h>

void tds3_scan_page_open(void);

void tds3_scan_adv_open(void);
void tds3_scan_timed_open(void);
void tds3_scan_targeted_open(void);

void tds3_scan_push_plan(void);

uint32_t tds3_scan_eta_s(uint8_t mode);
