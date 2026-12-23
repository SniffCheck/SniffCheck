#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_lcd_touch.h"

esp_err_t tds3_touch_init(void);

bool tds3_touch_read(uint16_t *x, uint16_t *y);

esp_lcd_touch_handle_t tds3_touch_handle(void);
