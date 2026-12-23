#pragma once

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IDENT_MAX        24

#define IDENT_PNL_MAX    8

#define IDENT_NAME_MAX   24

#define IDENT_F_UNIVERSAL   0x01u
#define IDENT_F_RANDOMIZED  0x02u
#define IDENT_F_PINNED      0x04u

void ident_init(uint32_t boot_count);

void ident_fold_scan(int8_t env_idx, bool env_known);

typedef struct {
    uint32_t ie_hash;
    uint8_t  mac_last[6];
    uint8_t  mac_universal[6];
    char     name[IDENT_NAME_MAX];
    uint16_t nets;
    uint16_t addrs;
    uint16_t scans;
    uint16_t sessions;
    uint32_t first_boot;
    uint32_t last_boot;
    uint8_t  env_mask;
    uint8_t  flags;
} ident_record_t;

uint8_t               ident_count(void);
const ident_record_t *ident_at(uint8_t idx);

int8_t ident_of_mac(const uint8_t mac[6]);

typedef struct {
    uint8_t  count;
    uint16_t matched;
    uint16_t created;
    uint16_t unlinkable;

    uint16_t dropped_full;
    uint16_t recurring;
    uint16_t multi_env;
    bool     at_capacity;
} ident_stats_t;

void ident_stats(ident_stats_t *out);

int ident_in_env(int8_t env_idx, const ident_record_t **out, int max);

void ident_forget(uint8_t idx);
void ident_pin(uint8_t idx, bool pin);
void ident_reset(void);

#ifdef __cplusplus
}
#endif
