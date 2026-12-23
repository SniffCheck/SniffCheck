#pragma once

#include "esp_err.h"

#define SV_SEGRUN_SNAP_S    600

esp_err_t sv_segrun_start(void);

void sv_segrun_cut(void);

void sv_segrun_wipe(void);
