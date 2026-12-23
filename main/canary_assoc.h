
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "canary.h"
#include "esp_err.h"

typedef enum {
    CANARY_ASSOC_IDLE = 0,
    CANARY_ASSOC_VERIFYING,
    CANARY_ASSOC_JOINING,
    CANARY_ASSOC_DHCP,
    CANARY_ASSOC_UP,
    CANARY_ASSOC_FAILED,
} canary_assoc_state_t;

typedef struct canary_assoc_result {
    canary_assoc_state_t state;

    bool    verified;
    bool    joined;
    bool    bssid_matched;
    bool    got_ip;

    uint8_t actual_bssid[6];
    uint8_t actual_channel;
    int8_t  rssi;

    uint32_t ip, netmask, gateway, dns1, dns2;

    bool     join_timed_out;
    uint8_t  disconnect_reason;
    uint32_t elapsed_ms;
} canary_assoc_result_t;

const char *canary_disc_reason_str(uint8_t reason);

esp_err_t canary_assoc_run(const canary_target_t *t, const char *pass,
                           uint32_t timeout_ms, canary_assoc_result_t *out);

typedef struct canary_disconnect_proof {
    bool     checked;
    bool     ap_info_gone;
    bool     ip_released;
    bool     radio_returned;
    uint32_t at_ms;
} canary_disconnect_proof_t;

void canary_assoc_verify_gone(canary_disconnect_proof_t *out);

void canary_assoc_teardown(void);

void canary_assoc_cancel(void);

const char *canary_assoc_state_str(canary_assoc_state_t s);
