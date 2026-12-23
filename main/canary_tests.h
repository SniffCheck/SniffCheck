
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    CANARY_PORTAL_UNKNOWN = 0,
    CANARY_PORTAL_NONE,
    CANARY_PORTAL_POSSIBLE,
    CANARY_PORTAL_DETECTED,
} canary_portal_t;

typedef struct canary_tests_result {

    bool     dns_ran;
    bool     dns_known_ok;
    uint32_t dns_known_ip;
    bool     dns_invalid_answered;
    uint32_t dns_invalid_ip;
    bool     dns_rewrites;

    bool     http_ran;
    int      http_status;
    char     http_location[96];
    char     http_date[40];
    canary_portal_t portal;

    bool     tls_ran;
    bool     tls_ok;
    int      tls_err;
    bool     tls_no_trusted_clock;

    uint32_t elapsed_ms;
} canary_tests_result_t;

esp_err_t canary_tests_run(canary_tests_result_t *out, uint32_t timeout_ms);

const char *canary_portal_str(canary_portal_t p);
