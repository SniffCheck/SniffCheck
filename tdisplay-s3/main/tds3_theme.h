#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "lvgl.h"

typedef enum {
    TDS3_THEME_DARK = 0,
    TDS3_THEME_MIDNIGHT,
    TDS3_THEME_LIGHT,
    TDS3_THEME_CONTRAST,
    TDS3_THEME_COUNT,
} tds3_theme_id_t;

typedef struct {
    const char *name;

    uint32_t bg;
    uint32_t panel;
    uint32_t panel_alt;
    uint32_t border;
    uint32_t border2;
    uint32_t text;
    uint32_t muted;

    uint32_t accent;
    uint32_t accent2;
    uint32_t on_accent;
    uint32_t shadow;

    uint32_t good;
    uint32_t warn;
    uint32_t caution;
    uint32_t bad;
    uint32_t dead;

    uint32_t wifi;
    uint32_t ble;
    uint32_t track;
    uint32_t drone;

    uint32_t series[6];
} tds3_theme_t;

const tds3_theme_t *tds3_theme(void);

bool tds3_theme_set(tds3_theme_id_t id);

tds3_theme_id_t tds3_theme_id(void);
const char *tds3_theme_name(tds3_theme_id_t id);

static inline lv_color_t tds3_col(uint32_t rgb)
{
    return lv_color_hex(rgb);
}
