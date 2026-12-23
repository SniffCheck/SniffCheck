#pragma once

#include "driver/spi_master.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

esp_err_t sc_board_touch_init(spi_host_device_t host);

bool sc_board_touch_position(int *x, int *y);

void sc_board_touch_raw(uint16_t *x, uint16_t *y, uint16_t *pressure);
