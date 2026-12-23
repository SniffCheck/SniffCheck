#pragma once

#include <stdbool.h>
#include "lvgl.h"

lv_obj_t *tds3_popup_open(const char *title);

lv_obj_t *tds3_popup_menu(void);

void tds3_popup_close(void);

bool tds3_popup_active(void);

void tds3_popup_kv(lv_obj_t *parent, const char *key, const char *value);

void tds3_popup_heading(lv_obj_t *parent, const char *text);

void tds3_popup_note(lv_obj_t *parent, const char *text);
