#pragma once

#include <stdbool.h>
#include "lvgl.h"
#include "tds3_icons.h"

typedef struct {
    const char *id;
    const char *label;
    tds3_icon_id_t icon;
    bool def;
    bool cluster;

    bool (*render)(lv_obj_t *parent);
    const char *needs;
} tds3_block_t;

int  tds3_blocks_count(void);
const tds3_block_t *tds3_block_at(int i);
const tds3_block_t *tds3_block_by_id(const char *id);
int  tds3_block_index(const char *id);

bool tds3_block_is_stub(const tds3_block_t *b);
