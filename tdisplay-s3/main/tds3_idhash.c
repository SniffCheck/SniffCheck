#include "tds3_idhash.h"

#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"

static const char *TAG = "tds3_idh";

uint32_t tds3_idhash(const uint8_t mac[6], tds3_id_kind_t kind)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) {
        h = (h ^ mac[i]) * 16777619u;
    }
    h = (h ^ (uint32_t)kind) * 16777619u;

    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;

    return h ? h : 1u;
}

static uint32_t round_pow2(uint32_t n)
{
    uint32_t p = 16;
    while (p < n && p < (1u << 20)) {
        p <<= 1;
    }
    return p;
}

bool tds3_idset_init(tds3_idset_t *s, uint32_t capacity, bool with_hits)
{
    memset(s, 0, sizeof(*s));
    const uint32_t cap = round_pow2(capacity);

    s->keys = heap_caps_calloc(cap, sizeof(uint32_t),
                               MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s->keys) {
        s->keys = heap_caps_calloc(cap, sizeof(uint32_t), MALLOC_CAP_8BIT);
    }
    if (!s->keys) {
        ESP_LOGE(TAG, "no memory for %u slots", (unsigned)cap);
        return false;
    }

    if (with_hits) {
        s->hits = heap_caps_calloc(cap, sizeof(uint16_t),
                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s->hits) {
            s->hits = heap_caps_calloc(cap, sizeof(uint16_t), MALLOC_CAP_8BIT);
        }
        if (!s->hits) {
            heap_caps_free(s->keys);
            s->keys = NULL;
            ESP_LOGE(TAG, "no memory for %u counters", (unsigned)cap);
            return false;
        }
    }

    s->mask = cap - 1;
    ESP_LOGI(TAG, "idset: %u slots, %u B", (unsigned)cap,
             (unsigned)(cap * (sizeof(uint32_t) + (with_hits ? sizeof(uint16_t) : 0))));
    return true;
}

void tds3_idset_free(tds3_idset_t *s)
{
    if (s->keys) {
        heap_caps_free(s->keys);
    }
    if (s->hits) {
        heap_caps_free(s->hits);
    }
    memset(s, 0, sizeof(*s));
}

void tds3_idset_clear(tds3_idset_t *s)
{
    if (!s->keys) {
        return;
    }
    memset(s->keys, 0, (size_t)(s->mask + 1) * sizeof(uint32_t));
    if (s->hits) {
        memset(s->hits, 0, (size_t)(s->mask + 1) * sizeof(uint16_t));
    }
    s->used = 0;
    s->full = false;
}

bool tds3_idset_add(tds3_idset_t *s, uint32_t key)
{
    if (!s->keys || !key) {
        return false;
    }

    uint32_t i = key & s->mask;
    for (uint32_t probe = 0; probe <= s->mask; probe++, i = (i + 1) & s->mask) {
        if (s->keys[i] == key) {
            if (s->hits && s->hits[i] < 0xFFFF) {
                s->hits[i]++;
            }
            return false;
        }
        if (s->keys[i] == 0) {

            if (s->used >= ((s->mask + 1) * 3) / 4) {
                if (!s->full) {
                    s->full = true;
                    ESP_LOGW(TAG, "idset full at %u keys - new ones not counted",
                             (unsigned)s->used);
                }
                return false;
            }
            s->keys[i] = key;
            if (s->hits) {
                s->hits[i] = 1;
            }
            s->used++;
            return true;
        }
    }
    s->full = true;
    return false;
}

uint16_t tds3_idset_hits(const tds3_idset_t *s, uint32_t key)
{
    if (!s->keys || !s->hits || !key) {
        return 0;
    }
    uint32_t i = key & s->mask;
    for (uint32_t probe = 0; probe <= s->mask; probe++, i = (i + 1) & s->mask) {
        if (s->keys[i] == key) {
            return s->hits[i];
        }
        if (s->keys[i] == 0) {
            return 0;
        }
    }
    return 0;
}
