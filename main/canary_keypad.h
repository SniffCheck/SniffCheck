
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sc_adv_ui.h"

const sc_page_t *canary_keypad_open(void);

bool canary_keypad_committed(void);

void canary_keypad_reset(void);
