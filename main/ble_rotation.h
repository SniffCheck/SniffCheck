#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifndef BLE_ROT_MAX
#define BLE_ROT_MAX  96
#endif

#define BLE_ROT_NOTABLE_MS   (20u * 60u * 1000u)
#define BLE_ROT_CONCERN_MS   (60u * 60u * 1000u)

typedef enum {

    BLE_ROT_UNKNOWN = 0,

    BLE_ROT_NOTABLE,

    BLE_ROT_CONCERN,

    BLE_ROT_FIXED_BY_TYPE,
} ble_rot_verdict_t;

typedef struct {
    ble_rot_verdict_t verdict;
    uint32_t held_ms;
    uint16_t sightings;
} ble_rot_t;

void ble_rotation_reset(void);

void ble_rotation_observe(const uint8_t addr[6], bool is_random,
                          bool rotates_by_design, uint32_t now_ms);

void ble_rotation_get(const uint8_t addr[6], uint32_t now_ms, ble_rot_t *out);

const char *ble_rotation_finding(const ble_rot_t *r);

bool ble_rotation_is_exposure(const ble_rot_t *r);

void ble_rotation_stats(uint16_t *tracked, uint16_t *dropped);
