#pragma once

#include <stdint.h>

#include "analyzer.h"
#include "ble_scanner.h"

#define THREAT_AP_KNOWN_MALICIOUS   (1u << 0)
#define THREAT_AP_OPEN_CLONE        (1u << 1)
#define THREAT_AP_KARMA             (1u << 2)
#define THREAT_AP_DEAUTH_BURST      (1u << 3)
#define THREAT_AP_PWNAGOTCHI        (1u << 4)
#define THREAT_AP_INVESTIGATION     (1u << 5)
#define THREAT_AP_TWIN              (1u << 6)
#define THREAT_AP_SURVEIL_VENDOR    (1u << 7)
#define THREAT_AP_VENDOR_MISMATCH   (1u << 8)
#define THREAT_AP_SURVEIL_OUI       (1u << 9)
#define THREAT_AP_WPS_ACTIVE        (1u << 10)
#define THREAT_AP_MFP_OFF           (1u << 11)
#define THREAT_AP_RULE_COUNT        12

#define THREAT_BLE_KNOWN_MALICIOUS  (1u << 0)
#define THREAT_BLE_INVESTIGATION    (1u << 1)
#define THREAT_BLE_ATTACK_SIGNAL    (1u << 2)
#define THREAT_BLE_SURVEIL_VENDOR   (1u << 3)
#define THREAT_BLE_SURVEIL_OUI      (1u << 4)
#define THREAT_BLE_FIND_MY_SEP      (1u << 5)
#define THREAT_BLE_AIRDROP          (1u << 6)
#define THREAT_BLE_RULE_COUNT       7

#define THREAT_RULES_MAX            THREAT_AP_RULE_COUNT

typedef struct {
    uint16_t    bit;
    const char *rule_id;
    const char *severity;
    const char *target_kind;
    const char *message;
} threat_rule_t;

uint16_t threat_rules_ap_mask(const ap_score_t *ap);
uint8_t  threat_rules_ble_mask(const ble_device_t *d);

int threat_rules_ap_expand(uint16_t mask, threat_rule_t *out, int max);
int threat_rules_ble_expand(uint8_t mask, threat_rule_t *out, int max);

static inline int threat_rules_ap(const ap_score_t *ap, threat_rule_t *out, int max)
{
    return threat_rules_ap_expand(threat_rules_ap_mask(ap), out, max);
}

static inline int threat_rules_ble(const ble_device_t *d, threat_rule_t *out, int max)
{
    return threat_rules_ble_expand(threat_rules_ble_mask(d), out, max);
}
