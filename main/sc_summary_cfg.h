#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SUM_BLOCK_MAX  11

void sc_summary_cfg_init(void);

bool sc_summary_cfg_enabled(uint8_t block);

void sc_summary_cfg_set_enabled(uint8_t block, bool on);
void sc_summary_cfg_toggle(uint8_t block);

uint8_t sc_summary_cfg_shown(void);
uint8_t sc_summary_cfg_hidden(void);

uint8_t sc_summary_cfg_at(uint8_t slot);

uint8_t sc_summary_cfg_order_at(uint8_t pos);

uint8_t sc_summary_cfg_hidden_at(uint8_t n);

bool sc_summary_cfg_move_up(uint8_t pos);

void sc_summary_cfg_reset(void);

bool sc_summary_cfg_is_default(void);
