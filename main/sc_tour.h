#pragma once

#include "sc_adv_ui.h"

#include <stdbool.h>
#include <stdint.h>

const sc_page_t *sc_tour_page(void);

bool sc_tour_showing(void);

void sc_tour_did_it(void);
void sc_tour_scan_done(void);

int  sc_tour_strip_height(void);
void sc_tour_draw_strip(void);
bool sc_tour_strip_tap(int x, int y);
bool sc_tour_card_next(void);
bool sc_tour_back(void);

void sc_tour_init(void);
bool sc_tour_done(void);
void sc_tour_reset(void);
