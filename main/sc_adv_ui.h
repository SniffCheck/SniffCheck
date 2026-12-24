#pragma once

#include "sc_icons.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    const char *text;
    uint16_t    colour;
} sc_para_t;

typedef struct sc_page {
    const char *title;

    uint8_t (*row_count)(void);

    void (*row_text)(uint8_t idx, char *buf, uint8_t buflen, uint16_t *colour);

    const struct sc_page *(*on_row)(uint8_t idx);

    sc_icon_id_t (*row_icon)(uint8_t idx);

    bool no_wrap;

    void (*render_custom)(uint8_t page);
    uint8_t (*page_count)(void);

    bool (*on_tap)(int x, int y);

    bool (*on_back)(void);

    uint8_t (*paras)(const sc_para_t **out);
} sc_page_t;

void sc_adv_open(const sc_page_t *home);

void sc_adv_render(void);

bool sc_adv_tap(int x, int y);

bool sc_adv_next(void);
bool sc_adv_select(void);

bool sc_adv_pop_to(const sc_page_t *p);

bool sc_adv_back(void);

bool sc_adv_active(void);

void sc_adv_close(void);

int sc_adv_levels_above(const sc_page_t *p);

uint8_t sc_adv_page_index(void);
const sc_page_t *sc_adv_top_page(void);
void sc_adv_set_page_index(uint8_t page);

void sc_adv_push_page(const sc_page_t *p);

const sc_page_t *sc_adv_device_page_for(const uint8_t mac[6]);

const sc_page_t *sc_adv_home_page(void);
