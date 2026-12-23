#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define RX_MHZ_LOW_MIN   2130u
#define RX_MHZ_LOW_MAX   2730u
#define RX_MHZ_HIGH_MIN  4790u
#define RX_MHZ_HIGH_MAX  5990u

esp_err_t rx_init(void);

bool     rx_tune(unsigned mhz, int khz);
unsigned rx_mhz(void);
uint32_t rx_last_tune_us(void);

unsigned rx_gain_max(void);
bool     rx_gain_manual(unsigned code);
void     rx_gain_auto(void);
int      rx_gain(void);
