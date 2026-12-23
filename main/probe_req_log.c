
#include "probe_req_log.h"
#include "esp_attr.h"
#include "sc_profile.h"
#include <ctype.h>
#include <string.h>

#define SSID_DETAIL_CAP    SC_SSID_DETAIL_CAP

#define SSID_BEACON_CAP    SC_SSID_BEACON_CAP

static probe_req_log_aggregate_t s_agg;

static EXT_RAM_BSS_ATTR probe_req_log_entry_t s_detail[SSID_DETAIL_CAP];
static uint16_t                 s_detail_count;
static uint16_t                 s_scan_index;
static bool                     s_retain_detail;

static EXT_RAM_BSS_ATTR char    s_beacon_ssids[SSID_BEACON_CAP][33];
static uint8_t  s_beacon_count;

static inline void inc_capped(uint16_t *c);

void probe_req_log_init(void)
{
    memset(&s_agg, 0, sizeof(s_agg));
    memset(s_detail, 0, sizeof(s_detail));
    memset(s_beacon_ssids, 0, sizeof(s_beacon_ssids));
    s_detail_count   = 0;
    s_scan_index     = 0;
    s_retain_detail  = false;
    s_beacon_count   = 0;
}

void probe_req_log_set_retention_mode(bool retain_detail)
{
    s_retain_detail = retain_detail;
}

void probe_req_log_begin_scan(void)
{
    s_scan_index++;

    s_beacon_count = 0;
}

void probe_req_log_add_beacon_ssid(const char *ssid)
{
    if (!ssid || !ssid[0]) return;
    if (s_beacon_count >= SSID_BEACON_CAP) return;
    for (uint8_t i = 0; i < s_beacon_count; i++) {
        if (strncmp(s_beacon_ssids[i], ssid, sizeof(s_beacon_ssids[0])) == 0) {
            return;
        }
    }
    strncpy(s_beacon_ssids[s_beacon_count], ssid,
            sizeof(s_beacon_ssids[0]) - 1);
    s_beacon_ssids[s_beacon_count][sizeof(s_beacon_ssids[0]) - 1] = '\0';
    s_beacon_count++;
}

static bool ssid_in_beacon_set(const char *ssid)
{
    if (!ssid || !ssid[0]) return false;
    for (uint8_t i = 0; i < s_beacon_count; i++) {
        if (strncmp(s_beacon_ssids[i], ssid, sizeof(s_beacon_ssids[0])) == 0) {
            return true;
        }
    }
    return false;
}

void probe_req_log_finalize(void)
{
    s_agg.local_visible_probes = 0;
    s_agg.remote_saved_probes  = 0;
    if (!s_retain_detail) return;

    for (uint16_t i = 0; i < s_detail_count; i++) {
        if (!s_detail[i].used) continue;
        if (s_detail[i].category == SSID_CAT_HIDDEN || !s_detail[i].ssid[0]) {
            s_detail[i].local_visible = false;
            continue;
        }
        bool local = ssid_in_beacon_set(s_detail[i].ssid);
        s_detail[i].local_visible = local;
        if (local) inc_capped(&s_agg.local_visible_probes);
        else       inc_capped(&s_agg.remote_saved_probes);
    }
}

static inline void inc_capped(uint16_t *c)
{
    if (c && *c < UINT16_MAX) (*c)++;
}

static probe_req_log_entry_t *find_or_evict(const char *ssid,
                                           const uint8_t mac[6])
{
    for (uint16_t i = 0; i < s_detail_count; i++) {
        if (!s_detail[i].used) continue;
        if (strncmp(s_detail[i].ssid, ssid, sizeof(s_detail[i].ssid)) == 0 &&
            memcmp(s_detail[i].src_mac, mac, 6) == 0) {
            return &s_detail[i];
        }
    }
    if (s_detail_count < SSID_DETAIL_CAP) {
        return &s_detail[s_detail_count++];
    }

    uint16_t victim = 0;
    uint16_t oldest = s_detail[0].last_seen_scan;
    for (uint16_t i = 1; i < SSID_DETAIL_CAP; i++) {
        if (s_detail[i].last_seen_scan < oldest) {
            oldest = s_detail[i].last_seen_scan;
            victim = i;
        }
    }
    inc_capped(&s_agg.detail_dropped);
    return &s_detail[victim];
}

void probe_req_log_observe(const char *ssid, const uint8_t src_mac[6],
                           const char *device_name)
{
    inc_capped(&s_agg.total_probe_reqs);

    ssid_category_t cat;
    bool hidden = (!ssid || !ssid[0]);

    if (hidden) {
        cat = SSID_CAT_HIDDEN;
        inc_capped(&s_agg.counts[SSID_CAT_HIDDEN]);
    } else {
        inc_capped(&s_agg.directed_probe_reqs);
        cat = pii_classify(ssid);
        inc_capped(&s_agg.counts[cat]);
    }

    if (!s_retain_detail) return;
    if (!src_mac) return;

    const char *ssid_key = hidden ? "" : ssid;

    probe_req_log_entry_t *e = find_or_evict(ssid_key, src_mac);
    if (!e) return;

    if (!e->used || e->hit_count == 0) {
        memset(e, 0, sizeof(*e));
        e->used = true;
        strncpy(e->ssid, ssid_key, sizeof(e->ssid) - 1);
        e->ssid[sizeof(e->ssid) - 1] = '\0';
        memcpy(e->src_mac, src_mac, 6);
        e->category        = cat;
        e->first_seen_scan = s_scan_index;
    }
    e->last_seen_scan = s_scan_index;
    inc_capped(&e->hit_count);

    if (device_name && device_name[0] && !e->device_name[0]) {
        strncpy(e->device_name, device_name, sizeof(e->device_name) - 1);
        e->device_name[sizeof(e->device_name) - 1] = '\0';
        inc_capped(&s_agg.device_names);
    }

    s_agg.detail_entries = 0;
    for (uint16_t i = 0; i < s_detail_count; i++) {
        if (s_detail[i].used) s_agg.detail_entries++;
    }
}

const probe_req_log_aggregate_t *probe_req_log_get(void)
{
    return &s_agg;
}

uint16_t probe_req_log_entry_count(void)
{
    return s_agg.detail_entries;
}

const probe_req_log_entry_t *probe_req_log_entry_at(uint16_t idx)
{
    uint16_t seen = 0;
    for (uint16_t i = 0; i < s_detail_count; i++) {
        if (!s_detail[i].used) continue;
        if (seen == idx) return &s_detail[i];
        seen++;
    }
    return NULL;
}
