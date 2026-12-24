
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sc_adv_ui.h"

const sc_page_t *canary_keypad_open(void);

const sc_page_t *keypad_open_text(const char *title, uint8_t max,
                                  void (*commit)(const char *text));

bool canary_keypad_committed(void);

void canary_keypad_reset(void);
