#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "lvgl.h"

bool tds3_sprites_init(void);

bool tds3_sprites_ready(void);

int         tds3_sprites_breeds(void);
const char *tds3_sprites_breed_name(int breed);

int  tds3_sprites_breed(void);
void tds3_sprites_set_breed(int breed);

int tds3_sprites_cell(void);

const lv_image_dsc_t *tds3_sprite_frame(const char *pose, int i);

int tds3_sprite_frames(const char *pose);

lv_obj_t *tds3_sprite_anim(lv_obj_t *parent, const char *pose,
                           uint32_t period_ms, int px);

void tds3_sprite_anim_set(lv_obj_t *img, const char *pose, uint32_t period_ms);

const lv_image_dsc_t *tds3_logo_image(void);
