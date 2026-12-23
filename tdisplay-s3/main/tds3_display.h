#pragma once

#include <stdint.h>
#include "esp_err.h"
#include "esp_lcd_types.h"

esp_err_t tds3_display_init(void);

esp_lcd_panel_handle_t tds3_display_panel(void);
esp_lcd_panel_io_handle_t tds3_display_io(void);

void tds3_display_backlight(int percent);

esp_err_t tds3_display_blit(int x0, int y0, int x1, int y1, const uint16_t *px);

esp_err_t tds3_display_fill(uint16_t rgb565);

esp_err_t tds3_display_test_pattern(void);

esp_err_t tds3_display_rect(int x, int y, int w, int h, uint16_t rgb565);

esp_err_t tds3_display_text(int x, int y, const char *str, int scale,
                            uint16_t fg, uint16_t bg);
