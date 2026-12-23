#pragma once

#include <stdbool.h>

typedef enum {
    SC_BTN_NONE   = 0,
    SC_BTN_SINGLE = 1,
    SC_BTN_DOUBLE = 2,
    SC_BTN_LONG   = 3,
} sc_button_t;

bool sc_input_inject(sc_button_t ev);

bool sc_input_pointer(int *x, int *y);

void sc_input_tap(int x, int y);

void sc_input_tap_at(int x, int y);
