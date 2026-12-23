#pragma once

#include <stdint.h>
#include "lvgl.h"

void sv_ui_home(lv_obj_t *status);
void sv_ui_home_results(lv_obj_t *page);
void sv_ui_home_last(lv_obj_t *page);
void sv_ui_home_release(void);

void sv_ui_init(void);

void sv_ui_detections_open(uint8_t cat);
void sv_ui_session_open(uint8_t which, uint8_t cat);
void sv_ui_detail_open(const uint8_t mac[6], uint8_t src);
void sv_ui_locate_open(const uint8_t mac[6], uint8_t src);
void sv_ui_catalog_open(void);

void sv_ui_sleep_build(lv_obj_t *veil);
