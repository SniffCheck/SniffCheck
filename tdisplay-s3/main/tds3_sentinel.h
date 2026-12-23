#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    TDS3_SENT_PWNAGOTCHI = 0,
    TDS3_SENT_MINIGOTCHI,
    TDS3_SENT_MARAUDER,
    TDS3_SENT_HAK5,
    TDS3_SENT_FLIPPER,
    TDS3_SENT_FLOCK,
    TDS3_SENT_LAW,
    TDS3_SENT_DEAUTHER,
    TDS3_SENT_OMG,
    TDS3_SENT_UBERTOOTH,
    TDS3_SENT_WARDRIVER,
    TDS3_SENT_BETTERCAP,
    TDS3_SENT_SNIFFCHECK,
    TDS3_SENT_RAGNAR,
    TDS3_SENT_COUNT
} tds3_sent_cat_t;

#define TDS3_SENT_MASK_ALL ((uint16_t)((1u << TDS3_SENT_COUNT) - 1))

typedef enum {
    TDS3_SENT_CONF_NONE = 0,
    TDS3_SENT_CONF_LOW,
    TDS3_SENT_CONF_HIGH,
} tds3_sent_conf_t;

const char *tds3_sent_cat_label(int cat);
const char *tds3_sent_cat_key(int cat);

#define TDS3_WATCH_MAX 24

typedef struct __attribute__((packed)) {
    uint8_t mac[6];
    uint8_t pref_len;
    uint8_t _pad;
    char    name[24];
} tds3_watch_t;

#define TDS3_HITS_MAX 32

typedef struct {
    uint8_t  mac[6];
    int8_t   rssi;
    uint8_t  cat;
    uint8_t  conf;
    uint8_t  is_ble;
    uint32_t uptime_s;
    uint16_t seen;
    char     name[24];
    char     evidence[32];
} tds3_hit_t;

esp_err_t tds3_sentinel_init(void);

void tds3_sentinel_scan(void);

bool tds3_sentinel_armed(void);
void tds3_sentinel_set_armed(bool on);

uint16_t tds3_sentinel_mask(void);
void tds3_sentinel_set_mask(uint16_t mask);

int  tds3_sentinel_watch_count(void);
const tds3_watch_t *tds3_sentinel_watch_at(int i);
esp_err_t tds3_sentinel_watch_add(const uint8_t mac[6], uint8_t pref_len,
                                  const char *name);
void tds3_sentinel_watch_remove(int i);

int tds3_sentinel_hit_count(void);
const tds3_hit_t *tds3_sentinel_hit_at(int i);
void tds3_sentinel_hits_clear(void);

int  tds3_sentinel_unread(void);
void tds3_sentinel_mark_read(void);

uint16_t tds3_sentinel_match(const char *name, const char *vendor,
                             uint8_t conf[TDS3_SENT_COUNT]);
