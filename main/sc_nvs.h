#pragma once

#include "nvs.h"
#include "esp_err.h"

esp_err_t sc_nvs_init(void);

esp_err_t sc_nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *h);

const char *sc_nvs_part(void);
