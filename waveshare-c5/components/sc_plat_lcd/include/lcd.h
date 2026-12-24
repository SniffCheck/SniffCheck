#pragma once
#include <stdint.h>
#include "esp_err.h"
#include "sc_plat_style.h"

#define LCD_W SCP_W
#define LCD_H SCP_H
_Static_assert(LCD_W < LCD_H, "the launcher is portrait-locked");

static inline uint16_t lcd_rgb(uint8_t r, uint8_t g, uint8_t b)
{
    uint16_t c = (uint16_t)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
    return (uint16_t)((c >> 8) | (c << 8));
}

void lcd_keep(const void *dog);
esp_err_t lcd_init(void);
void lcd_fill(int x, int y, int w, int h, uint16_t colour);

int  lcd_text(int x, int y, const char *s, int scale, uint16_t fg, uint16_t bg);

#define LCD_STRIP_ROWS 16
#define LCD_STRIP_PX   (LCD_W * LCD_STRIP_ROWS)
uint16_t *lcd_strip(int w, int h);
void      lcd_strip_push(int x, int y, int w, int h);

uint32_t lcd_stat_pushes(void);
uint32_t lcd_stat_timeouts(void);
