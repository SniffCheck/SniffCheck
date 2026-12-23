#pragma once

#include <stdbool.h>

#define TDS3_STATUSBAR_H 18

void tds3_statusbar_init(void);

void tds3_statusbar_rebuild(void);

void tds3_statusbar_set_radio_failed(bool failed);
