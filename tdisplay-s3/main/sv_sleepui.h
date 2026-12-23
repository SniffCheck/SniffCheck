#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "lvgl.h"

#define SLV_GROUPS  6
#define SLV_CELLS   16

typedef struct {
    uint8_t  icon;
    uint16_t n;
    bool     here;
} slv_cell_t;

typedef struct {
    char       name[24];
    uint16_t   total, here;
    uint8_t    ncells;
    slv_cell_t cells[SLV_CELLS];
} slv_group_t;

typedef struct {
    char        time[8];
    char        info[40];
    char        place[32];
    uint16_t    here, seen, seen_min;
    bool        scanning;
    uint8_t     ngroups;
    slv_group_t groups[SLV_GROUPS];
} slv_t;

void sv_sleepui_build(lv_obj_t *veil);

void sv_sleepui_paint(const slv_t *v);

void sv_sleepui_gone(void);
