#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "lvgl.h"

esp_err_t tds3_nav_init(void);

void tds3_nav_set_home(lv_obj_t *scr);
lv_obj_t *tds3_nav_home(void);

lv_obj_t *tds3_nav_page(const char *title);

lv_obj_t *tds3_nav_open(const char *title);

typedef void (*tds3_nav_open_fn)(void);
void tds3_nav_reopen(tds3_nav_open_fn fn);

void tds3_nav_push(lv_obj_t *scr);

void tds3_nav_relayout_header(void);

void tds3_nav_watch_scroll(lv_obj_t *content);

void tds3_nav_replace_home(lv_obj_t *scr);

void tds3_nav_back(void);

void tds3_nav_home_reset(void);

bool tds3_nav_at_home(void);
int  tds3_nav_depth(void);
