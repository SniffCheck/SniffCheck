#pragma once

#include "sc_views.h"
#include <stdint.h>

uint8_t sc_summary_pages(const sc_view_data_t *d);

void    sc_summary_render(const sc_view_data_t *d, uint8_t page);

const char *sc_summary_block_title(uint8_t block);

uint8_t sc_summary_block_count(void);
