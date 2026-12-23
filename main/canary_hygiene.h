
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

void canary_hygiene_make_mac(uint8_t out[6], uint32_t r0, uint32_t r1);

esp_err_t canary_hygiene_apply(void);

void canary_hygiene_restore(void);

bool canary_hygiene_active(void);

const uint8_t *canary_hygiene_mac(void);

const char *canary_hygiene_residual(void);
