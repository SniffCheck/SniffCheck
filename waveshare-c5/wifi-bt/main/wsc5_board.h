#pragma once

#include "driver/i2c_master.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

esp_err_t wsc5_board_init(void);

i2c_master_bus_handle_t wsc5_board_i2c(void);

bool wsc5_board_battery_mv(uint16_t *mv);

esp_err_t wsc5_board_touch_reset(void);
