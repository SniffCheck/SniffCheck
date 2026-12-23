#pragma once

#include "sc_profile.h"

#if SC_HAS_BOARD_PINS
#include "sc_board_pins.h"
#endif

#include "driver/spi_master.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

#ifndef SC_PIN_SCK
#define SC_PIN_SCK        6
#endif
#ifndef SC_PIN_MOSI
#define SC_PIN_MOSI       2
#endif
#ifndef SC_PIN_MISO
#define SC_PIN_MISO       7
#endif

#ifndef SC_PIN_LCD_CS
#define SC_PIN_LCD_CS     10
#endif
#ifndef SC_PIN_LCD_DC
#define SC_PIN_LCD_DC      3
#endif

#ifndef SC_PIN_LCD_RST
#define SC_PIN_LCD_RST     1
#endif
#ifndef SC_PIN_LCD_BL
#define SC_PIN_LCD_BL      0
#endif

#ifndef SC_LCD_BL_ACTIVE_LOW
#define SC_LCD_BL_ACTIVE_LOW 1
#endif

#ifndef SC_PANEL_ST7789
#define SC_PANEL_ST7789    0
#endif
#ifndef SC_PANEL_RGB_ORDER_RGB
#define SC_PANEL_RGB_ORDER_RGB 0
#endif
#ifndef SC_PANEL_INVERT
#define SC_PANEL_INVERT    1
#endif
#ifndef SC_PANEL_SWAP_XY
#define SC_PANEL_SWAP_XY   1
#endif
#ifndef SC_PANEL_MIRROR_X
#define SC_PANEL_MIRROR_X  1
#endif
#ifndef SC_PANEL_MIRROR_Y
#define SC_PANEL_MIRROR_Y  0
#endif

#ifndef SC_PANEL_GAP_X
#define SC_PANEL_GAP_X     1
#endif
#ifndef SC_PANEL_GAP_Y
#define SC_PANEL_GAP_Y    26
#endif

#ifndef SC_PIN_SD_CS
#define SC_PIN_SD_CS      23
#endif

#ifndef SC_PANEL_BL_VIA_BOARD
#define SC_PANEL_BL_VIA_BOARD    0
#endif
#ifndef SC_PANEL_RESET_VIA_BOARD
#define SC_PANEL_RESET_VIA_BOARD 0
#endif

#if SC_PANEL_BL_VIA_BOARD

esp_err_t sc_board_backlight_init(void);

void      sc_board_backlight_set(uint8_t percent);
#endif

#if SC_PANEL_RESET_VIA_BOARD

esp_err_t sc_board_panel_reset(void);
#endif

#if SC_HAS_TOUCH

esp_err_t sc_board_touch_init(spi_host_device_t host);

bool sc_board_touch_position(int *x, int *y);

void sc_board_touch_raw(uint16_t *x, uint16_t *y, uint16_t *pressure);
#endif
