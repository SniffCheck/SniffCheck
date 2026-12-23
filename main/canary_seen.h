
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define CANARY_SEEN_MAX  48

typedef enum {
    CANARY_SEEN_NONE = 0,
    CANARY_SEEN_CLEAN,
    CANARY_SEEN_CONCERN,
    CANARY_SEEN_FAILED,
} canary_seen_t;

typedef struct {
    uint8_t  verdict;
    bool     got_ip;
    bool     dns_ran;
    bool     dns_rewrites;
    bool     http_ran;
    uint8_t  portal;
    int16_t  http_status;
    bool     tls_ran;
    bool     tls_ok;
    bool     tls_no_clock;
    uint32_t ip, gateway, dns1;
} canary_seen_rec_t;

const canary_seen_rec_t *canary_seen_find(const uint8_t bssid[6]);

void canary_seen_init(void);

void canary_seen_mark(const uint8_t bssid[6], canary_seen_t verdict);

void canary_seen_record(const uint8_t bssid[6], const canary_seen_rec_t *r);

canary_seen_t canary_seen_get(const uint8_t bssid[6]);

uint16_t canary_seen_count(void);

void canary_seen_clear(void);
