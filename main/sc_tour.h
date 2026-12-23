#pragma once

#include "sc_adv_ui.h"

#include <stdbool.h>
#include <stdint.h>

bool sc_tour_showing(void);

void sc_tour_next_step(void);

const sc_page_t *sc_tour_page(void);

void sc_tour_init(void);
bool sc_tour_done(void);

void sc_tour_mark_done(void);

void sc_tour_reset(void);

uint8_t sc_tour_steps(void);
