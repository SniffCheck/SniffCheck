#pragma once

#include <stdbool.h>
#include "esp_err.h"
esp_err_t sc_batt_init(int sda, int scl);

int  sc_batt_percent(void);
bool sc_batt_charging(void);
const char *sc_batt_chip(void);
