#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    TDS3_ID_WIFI = 1,
    TDS3_ID_BLE  = 2,
} tds3_id_kind_t;

uint32_t tds3_idhash(const uint8_t mac[6], tds3_id_kind_t kind);

typedef struct {
    uint32_t *keys;
    uint16_t *hits;
    uint32_t  mask;
    uint32_t  used;
    bool      full;
} tds3_idset_t;

bool tds3_idset_init(tds3_idset_t *s, uint32_t capacity, bool with_hits);
void tds3_idset_free(tds3_idset_t *s);
void tds3_idset_clear(tds3_idset_t *s);

bool tds3_idset_add(tds3_idset_t *s, uint32_t key);

uint16_t tds3_idset_hits(const tds3_idset_t *s, uint32_t key);
