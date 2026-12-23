#pragma once

#include "lvgl.h"
#include "tds3_icons.h"
#include "tds3_pins.h"
#include "tds3_theme.h"

#define TDS3_ICON_NONE TDS3_ICON_COUNT

#define TDS3_ROW_W   (TDS3_LCD_H_RES - 16 - 18)
#define TDS3_TILE_W  (TDS3_LCD_H_RES - 16 - 20 - (TDS3_ICON_SIZE + 8))

void tds3_w_fit(lv_obj_t *label, int32_t width);

lv_obj_t *tds3_w_icon(lv_obj_t *parent, tds3_icon_id_t id, lv_color_t colour);

lv_obj_t *tds3_w_label(lv_obj_t *parent);

lv_obj_t *tds3_w_card(lv_obj_t *parent, const char *title, tds3_icon_id_t icon);

lv_obj_t *tds3_w_card_text(lv_obj_t *parent, const char *title, tds3_icon_id_t icon);

lv_obj_t *tds3_w_tile(lv_obj_t *parent, tds3_icon_id_t icon, const char *title,
                      const char *sub, lv_event_cb_t cb, void *data);

lv_obj_t *tds3_w_tile_sub(lv_obj_t *tile);

lv_obj_t *tds3_w_button(lv_obj_t *parent, const char *text, lv_color_t colour,
                        lv_event_cb_t cb, void *data);

void tds3_w_bar(lv_obj_t *parent, const char *label, const char *value,
                int pct, lv_color_t colour);

void tds3_w_row(lv_obj_t *parent, const char *label, const char *value,
                lv_color_t value_colour);
