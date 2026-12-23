#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sv_detect.h"

#define SV_SESS_BYTES   (4u * 64u * 1024u)
#define SV_SESS_ROWS    SV_HITS_MAX

typedef enum {
    SV_SESS_LAST = 0,
    SV_SESS_KEPT,
} sv_sess_which_t;

typedef struct {
    bool     valid;
    bool     readable;
    bool     kept;
    uint32_t boot;
    uint32_t start_utc, end_utc;
    uint32_t up_s;
    uint16_t rows;
} sv_sess_info_t;

esp_err_t sv_sess_init(void);

void sv_sess_tick(void);

bool sv_sess_info(sv_sess_which_t w, sv_sess_info_t *out);

int  sv_sess_rows(sv_sess_which_t w, sv_hit_t *out, int max);

bool sv_sess_keep(void);

bool sv_sess_clear(sv_sess_which_t w);
