
#include "sc_compare.h"

#include "esp_attr.h"

#include <string.h>

static EXT_RAM_BSS_ATTR sc_cmp_dev_t s_dev[SC_CMP_MAX];
static uint16_t                      s_n;
static sc_cmp_stats_t                s_st;

static uint32_t addr_key(const uint8_t mac[6], uint8_t kind)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) { h ^= mac[i]; h *= 16777619u; }

    h ^= kind; h *= 16777619u;
    return h;
}

static sc_cmp_dev_t *find_or_add(const uint8_t mac[6], uint8_t kind,
                                 const char *label, bool *capped)
{
    uint32_t k = addr_key(mac, kind);
    for (uint16_t i = 0; i < s_n; i++)
        if (s_dev[i].key == k) return &s_dev[i];

    if (s_n >= SC_CMP_MAX) { if (capped) *capped = true; return NULL; }

    sc_cmp_dev_t *d = &s_dev[s_n++];
    memset(d, 0, sizeof(*d));
    d->key  = k;
    d->kind = kind;
    memcpy(d->mac, mac, 6);
    if (label && label[0]) {
        strncpy(d->label, label, SC_CMP_LABEL - 1);
        d->label[SC_CMP_LABEL - 1] = '\0';
    }
    return d;
}

void sc_compare_begin(void)
{
    s_n = 0;
    memset(&s_st, 0, sizeof(s_st));
}

void sc_compare_add_side(bool is_b,
                         const ap_score_t *scores, uint16_t n_scores,
                         const ble_results_t *ble,
                         bool replay_wifi_full, bool replay_ble_full)
{
    bool *capped = is_b ? &s_st.b_capped : &s_st.a_capped;
    uint16_t seen = 0;

    for (uint16_t i = 0; scores && i < n_scores; i++) {
        sc_cmp_dev_t *d = find_or_add(scores[i].bssid, SC_CMP_WIFI,
                                      scores[i].ssid, capped);
        seen++;
        if (!d) continue;
        if (is_b) d->in_b = true; else d->in_a = true;

        if (!d->label[0] && scores[i].ssid[0]) {
            strncpy(d->label, scores[i].ssid, SC_CMP_LABEL - 1);
            d->label[SC_CMP_LABEL - 1] = '\0';
        }
    }

    for (uint16_t i = 0; ble && i < ble->count; i++) {
        sc_cmp_dev_t *d = find_or_add(ble->devices[i].addr, SC_CMP_BLE,
                                      ble->devices[i].name, capped);
        seen++;
        if (!d) continue;
        if (is_b) d->in_b = true; else d->in_a = true;
        if (!d->label[0] && ble->devices[i].name[0]) {
            strncpy(d->label, ble->devices[i].name, SC_CMP_LABEL - 1);
            d->label[SC_CMP_LABEL - 1] = '\0';
        }
    }

    if (is_b) { s_st.b_total = seen; s_st.b_short = replay_wifi_full || replay_ble_full; }
    else      { s_st.a_total = seen; s_st.a_short = replay_wifi_full || replay_ble_full; }
}

void sc_compare_finish(void)
{
    s_st.both = s_st.only_a = s_st.only_b = 0;
    for (uint16_t i = 0; i < s_n; i++) {
        if (s_dev[i].in_a && s_dev[i].in_b)  s_st.both++;
        else if (s_dev[i].in_a)              s_st.only_a++;
        else if (s_dev[i].in_b)              s_st.only_b++;
    }
}

void sc_compare_stats(sc_cmp_stats_t *out) { if (out) *out = s_st; }

uint16_t sc_compare_count(void) { return s_n; }

const sc_cmp_dev_t *sc_compare_at(uint16_t idx)
{
    return idx < s_n ? &s_dev[idx] : NULL;
}

static bool matches(const sc_cmp_dev_t *d, uint8_t which)
{
    switch (which) {
    case 0:  return d->in_a && d->in_b;
    case 1:  return d->in_a && !d->in_b;
    default: return d->in_b && !d->in_a;
    }
}

uint16_t sc_compare_count_of(uint8_t which)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < s_n; i++) if (matches(&s_dev[i], which)) n++;
    return n;
}

const sc_cmp_dev_t *sc_compare_nth_of(uint8_t which, uint16_t n)
{
    for (uint16_t i = 0; i < s_n; i++)
        if (matches(&s_dev[i], which) && n-- == 0) return &s_dev[i];
    return NULL;
}
