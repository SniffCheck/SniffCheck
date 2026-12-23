#include "ble_rotation.h"

#include <string.h>

typedef struct {
    uint8_t  addr[6];
    bool     used;
    bool     rotates_by_design;
    uint32_t first_ms;
    uint32_t last_ms;
    uint16_t sightings;
} slot_t;

static slot_t   s_tab[BLE_ROT_MAX];
static uint16_t s_used;
static uint16_t s_dropped;

void ble_rotation_reset(void)
{
    memset(s_tab, 0, sizeof(s_tab));
    s_used = 0;
    s_dropped = 0;
}

static slot_t *find(const uint8_t addr[6])
{
    for (uint16_t i = 0; i < BLE_ROT_MAX; i++)
        if (s_tab[i].used && memcmp(s_tab[i].addr, addr, 6) == 0)
            return &s_tab[i];
    return NULL;
}

static slot_t *evict_oldest(void)
{
    slot_t *worst = &s_tab[0];
    for (uint16_t i = 1; i < BLE_ROT_MAX; i++)
        if (s_tab[i].last_ms < worst->last_ms) worst = &s_tab[i];
    return worst;
}

void ble_rotation_observe(const uint8_t addr[6], bool is_random,
                          bool rotates_by_design, uint32_t now_ms)
{
    if (!addr) return;

    if (!is_random) return;

    slot_t *s = find(addr);
    if (s) {
        s->last_ms = now_ms;
        if (s->sightings < 0xFFFF) s->sightings++;

        s->rotates_by_design = rotates_by_design;
        return;
    }

    if (s_used < BLE_ROT_MAX) {
        s = &s_tab[s_used++];
    } else {
        s = evict_oldest();
        if (s_dropped < 0xFFFF) s_dropped++;
    }

    memset(s, 0, sizeof(*s));
    memcpy(s->addr, addr, 6);
    s->used = true;
    s->rotates_by_design = rotates_by_design;
    s->first_ms = now_ms;
    s->last_ms = now_ms;
    s->sightings = 1;
}

void ble_rotation_get(const uint8_t addr[6], uint32_t now_ms, ble_rot_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!addr) return;

    const slot_t *s = find(addr);
    if (!s) return;

    out->sightings = s->sightings;

    if (!s->rotates_by_design) {
        out->verdict = BLE_ROT_FIXED_BY_TYPE;
        out->held_ms = (now_ms >= s->first_ms) ? (now_ms - s->first_ms) : 0;
        return;
    }

    uint32_t held = (s->last_ms >= s->first_ms) ? (s->last_ms - s->first_ms) : 0;
    out->held_ms = held;

    if (held >= BLE_ROT_CONCERN_MS)      out->verdict = BLE_ROT_CONCERN;
    else if (held >= BLE_ROT_NOTABLE_MS) out->verdict = BLE_ROT_NOTABLE;
    else                                 out->verdict = BLE_ROT_UNKNOWN;
}

bool ble_rotation_is_exposure(const ble_rot_t *r)
{
    if (!r) return false;

    return r->verdict == BLE_ROT_NOTABLE || r->verdict == BLE_ROT_CONCERN;
}

const char *ble_rotation_finding(const ble_rot_t *r)
{
    if (!r) return "Nothing to report.";
    switch (r->verdict) {
    case BLE_ROT_CONCERN:
        return "This private address has not changed in over an hour. A "
               "private address is meant to change every fifteen minutes or "
               "so; one that does not can be followed exactly like a permanent "
               "one.";
    case BLE_ROT_NOTABLE:
        return "This private address has stayed the same longer than the "
               "period most devices use to change it. Worth watching; not yet "
               "conclusive.";
    case BLE_ROT_FIXED_BY_TYPE:
        return "A fixed random address. It does not change until the device "
               "restarts, which is what this address type means - it is not a "
               "device failing to rotate.";
    case BLE_ROT_UNKNOWN:
    default:

        return "Not heard for long enough to say whether this address "
               "changes.";
    }
}

void ble_rotation_stats(uint16_t *tracked, uint16_t *dropped)
{
    if (tracked) *tracked = s_used;
    if (dropped) *dropped = s_dropped;
}
