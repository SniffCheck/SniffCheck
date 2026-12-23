#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t tds3_webap_start(void);
esp_err_t tds3_webap_stop(void);
bool tds3_webap_running(void);

const char *tds3_webap_ssid(void);
const char *tds3_webap_pass(void);
int  tds3_webap_clients(void);
