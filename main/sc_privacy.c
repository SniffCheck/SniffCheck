
#include "sc_privacy.h"
#include "esp_attr.h"
#include "display.h"
#include "probe_req_log.h"
#include "seq_analyzer.h"
#include "ie_signature.h"
#include "anqp_analyzer.h"
#include "device_identity.h"
#include "env_learn.h"
#include "eui_db.h"

#include <stdio.h>
#include <string.h>

typedef enum {
    PRIV_PROBE = 0,
    PRIV_SEQ,
    PRIV_IE,
    PRIV_ANQP,
    PRIV_N,

    PRIV_STATION_LOG = PRIV_N,
    PRIV_CSI,
    PRIV_ROWS
} priv_kind_t;

typedef struct {
    const char *title;
    const char *why;
} priv_absent_t;

#define ABSENT_N  (PRIV_ROWS - PRIV_N)

static const priv_absent_t s_absent[ABSENT_N] = {
    { "STATION LOG",
      "Which clients are talking to which access point. It needs a second "
      "radio listening while this one scans, so it runs on a cluster and not "
      "on a single board." },
    { "CSI",
      "Channel state — motion and presence sensing from the radio itself. It "
      "is a cluster-side analyzer and has no producer in this firmware." },
};

typedef struct {
    const char *title;
    const char *what;
    const char *act;
    uint16_t  (*count)(void);

    uint16_t  (*flagged)(void);
} priv_analyzer_t;

static uint16_t probe_count(void) { return probe_req_log_entry_count(); }
static uint16_t seq_count(void)   { return seq_analyzer_entry_count(); }
static uint16_t ie_count(void)    { return ie_signature_entry_count(); }
static uint16_t anqp_count(void)  { return anqp_analyzer_entry_count(); }

static uint16_t probe_flagged(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (e && e->ssid[0] && !e->local_visible) n++;
    }
    return n;
}

static uint16_t seq_flagged(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < seq_analyzer_entry_count(); i++) {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(i);
        if (e && e->linked_into) n++;
    }
    return n;
}

static uint16_t ie_flagged(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < ie_signature_entry_count(); i++) {
        const ie_signature_entry_t *e = ie_signature_entry_at(i);
        if (e && e->mismatch) n++;
    }
    return n;
}

static uint16_t anqp_flagged(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < anqp_analyzer_entry_count(); i++) {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(i);
        if (e && e->universal) n++;
    }
    return n;
}

static const priv_analyzer_t s_priv[PRIV_N] = {
    [PRIV_PROBE] = {
        .title   = "PROBE REQUESTS",
        .what    = "Devices broadcast the names of Wi-Fi networks they "
                   "remember. Each name hints at a place that device has "
                   "connected before.",
        .act     = "On your own phone, forget Wi-Fi networks you no longer "
                   "use, so it stops broadcasting their names.",
        .count   = probe_count,
        .flagged = probe_flagged,
    },
    [PRIV_SEQ] = {
        .title   = "SEQUENCE FPRINT",
        .what    = "Even with a randomized MAC, a device's 802.11 sequence "
                   "counter can chain its frames together over time, "
                   "defeating the randomization.",
        .act     = "This is a firmware trait you cannot change from here. If "
                   "a linkable device concerns you, watch it and locate it.",
        .count   = seq_count,
        .flagged = seq_flagged,
    },
    [PRIV_IE] = {
        .title   = "IE SIGNATURES",
        .what    = "The set of capability tags a device advertises forms a "
                   "fingerprint. When the tags imply a different vendor than "
                   "the MAC does, that is worth a look.",
        .act     = "A mismatch is not proof of anything on its own. Treat it "
                   "as a reason to identify the device, not as a verdict.",
        .count   = ie_count,
        .flagged = ie_flagged,
    },
    [PRIV_ANQP] = {
        .title   = "ANQP / GAS",
        .what    = "Pre-association queries a device sends to ask a network "
                   "about itself. Sent from a universal (real) address, they "
                   "identify the hardware.",
        .act     = "Querying from a real address is the device's own choice. "
                   "It marks hardware that is not hiding its identity.",
        .count   = anqp_count,
        .flagged = anqp_flagged,
    },
};

static uint8_t s_priv_kind;
static uint8_t s_priv_row;

static void mac_str(const uint8_t m[6], char *out, size_t len)
{
    snprintf(out, len, "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
}

static uint8_t priv_what_paras(const sc_para_t **out)
{
    static sc_para_t pa[2];
    const priv_analyzer_t *a = &s_priv[s_priv_kind < PRIV_N ? s_priv_kind : 0];

    pa[0].text   = a->what;
    pa[0].colour = UI_THEME_INK;
    pa[1].text   = a->act;
    pa[1].colour = UI_THEME_MUTED;

    *out = pa;
    return 2;
}

static sc_page_t page_priv_what = {
    .title = "WHAT THIS MEANS",
    .paras = priv_what_paras,
};

static uint8_t priv_detail_pages(void) { return 1; }

static const sc_page_t *priv_detail_tap(uint8_t idx)
{
    (void)idx;
    return &page_priv_what;
}

static void priv_detail_render(uint8_t page)
{
    (void)page;
    const priv_analyzer_t *a = &s_priv[s_priv_kind < PRIV_N ? s_priv_kind : 0];

    display_page_begin();
    display_draw_title(a->title, NULL);

    const int x = UI_WIN_X;
    int y = UI_WIN_Y + 1;

    char buf[48], mac[20];

    switch (s_priv_kind) {
    case PRIV_PROBE: {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(s_priv_row);
        if (!e) break;

        y = display_draw_wrapped(x, y,
                                 e->ssid[0] ? e->ssid : "(any network)",
                                 UI_THEME_TITLE, UI_THEME_BG,
                                 UI_COLS_FROM(x), 2, 10);
        mac_str(e->src_mac, mac, sizeof(mac));
        display_draw_string(x, y, mac, UI_THEME_INK, UI_THEME_BG, 1); y += 10;

        if (e->device_name[0]) {
            snprintf(buf, sizeof(buf), "from \"%.28s\"", e->device_name);
            display_draw_string(x, y, buf, UI_THEME_CAUTION, UI_THEME_BG, 1);
            y += 10;
        }
        snprintf(buf, sizeof(buf), "category %s",
                 ssid_category_label(e->category));
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 9;
        snprintf(buf, sizeof(buf), "hits %u   scans %u-%u",
                 (unsigned)e->hit_count,
                 (unsigned)e->first_seen_scan, (unsigned)e->last_seen_scan);
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 9;

        display_draw_string(x, y,
                            e->local_visible ? "network is visible here"
                                             : "remembered, not seen here",
                            e->local_visible ? UI_THEME_MUTED : UI_THEME_CAUTION,
                            UI_THEME_BG, 1);
        break;
    }
    case PRIV_SEQ: {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(s_priv_row);
        if (!e) break;
        mac_str(e->mac, mac, sizeof(mac));
        display_draw_string(x, y, mac, UI_THEME_TITLE, UI_THEME_BG, 1); y += 12;
        snprintf(buf, sizeof(buf), "seq %u-%u", (unsigned)e->first_seq,
                 (unsigned)e->last_seq);
        display_draw_string(x, y, buf, UI_THEME_INK, UI_THEME_BG, 1); y += 10;
        snprintf(buf, sizeof(buf), "hits %u", (unsigned)e->hit_count);
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 10;
        display_draw_string(x, y,
                            e->linked_into ? "LINKABLE across MACs"
                                           : "no link found",
                            e->linked_into ? UI_THEME_CAUTION : UI_THEME_MUTED,
                            UI_THEME_BG, 1);
        break;
    }
    case PRIV_IE: {
        const ie_signature_entry_t *e = ie_signature_entry_at(s_priv_row);
        if (!e) break;
        mac_str(e->mac, mac, sizeof(mac));
        display_draw_string(x, y, mac, UI_THEME_TITLE, UI_THEME_BG, 1); y += 12;
        snprintf(buf, sizeof(buf), "IE %08lX", (unsigned long)e->ie_hash);
        display_draw_string(x, y, buf, UI_THEME_INK, UI_THEME_BG, 1); y += 10;
        snprintf(buf, sizeof(buf), "IE says %.14s",
                 e->ie_vendor ? e->ie_vendor : "unknown");
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 9;
        snprintf(buf, sizeof(buf), "MAC says %.13s",
                 e->mac_vendor ? e->mac_vendor : "unknown");
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 9;
        display_draw_string(x, y,
                            e->mismatch ? "VENDOR MISMATCH" : "vendors agree",
                            e->mismatch ? UI_THEME_CAUTION : UI_THEME_MUTED,
                            UI_THEME_BG, 1);
        break;
    }
    default: {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(s_priv_row);
        if (!e) break;
        mac_str(e->mac, mac, sizeof(mac));
        display_draw_string(x, y, mac, UI_THEME_TITLE, UI_THEME_BG, 1); y += 12;
        snprintf(buf, sizeof(buf), "queries %u", (unsigned)e->hit_count);
        display_draw_string(x, y, buf, UI_THEME_INK, UI_THEME_BG, 1); y += 10;
        snprintf(buf, sizeof(buf), "scans %u-%u",
                 (unsigned)e->first_seen_scan, (unsigned)e->last_seen_scan);
        display_draw_string(x, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 10;
        display_draw_string(x, y,
                            e->universal ? "REAL (universal) address"
                                         : "randomized address",
                            e->universal ? UI_THEME_CAUTION : UI_THEME_MUTED,
                            UI_THEME_BG, 1);
        break;
    }
    }

    display_draw_string(x, UI_WIN_Y1 - 9, "Tap: what this means",
                        UI_THEME_NUM, UI_THEME_BG, 1);
}

static sc_page_t page_priv_detail = {
    .title         = "PRIVACY",
    .render_custom = priv_detail_render,
    .page_count    = priv_detail_pages,

    .on_row        = priv_detail_tap,
};

static uint8_t priv_list_rows(void)
{
    uint16_t n = s_priv[s_priv_kind].count();
    return n > 255 ? 255 : (uint8_t)n;
}

static void priv_list_row_text(uint8_t idx, char *buf, uint8_t len,
                               uint16_t *colour)
{
    char mac[20];

    switch (s_priv_kind) {
    case PRIV_PROBE: {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(idx);
        if (!e) return;
        snprintf(buf, len, "%s", e->ssid[0] ? e->ssid : "(any network)");

        if (e->ssid[0] && !e->local_visible) *colour = UI_THEME_CAUTION;
        break;
    }
    case PRIV_SEQ: {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(idx);
        if (!e) return;
        mac_str(e->mac, mac, sizeof(mac));
        snprintf(buf, len, "%s", mac);
        if (e->linked_into) *colour = UI_THEME_CAUTION;
        break;
    }
    case PRIV_IE: {
        const ie_signature_entry_t *e = ie_signature_entry_at(idx);
        if (!e) return;
        snprintf(buf, len, "%.14s %02X%02X",
                 e->mac_vendor ? e->mac_vendor : "unknown", e->mac[4], e->mac[5]);
        if (e->mismatch) *colour = UI_THEME_CAUTION;
        break;
    }
    default: {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(idx);
        if (!e) return;
        mac_str(e->mac, mac, sizeof(mac));
        snprintf(buf, len, "%s", mac);
        if (e->universal) *colour = UI_THEME_CAUTION;
        break;
    }
    }
}

static const sc_page_t *priv_list_tap(uint8_t idx)
{
    s_priv_row = idx;
    return &page_priv_detail;
}

static const char *priv_list_title(void) { return s_priv[s_priv_kind].title; }

static sc_page_t page_priv_list = {
    .title     = "ANALYZER",
    .row_count = priv_list_rows,
    .row_text  = priv_list_row_text,
    .on_row    = priv_list_tap,
};

#define ROLLUP_MAX      48

typedef struct {
    uint8_t  mac[6];

    char     name[33];
    uint16_t ssid_n;
    uint16_t probe_n;
    uint16_t probe_hits;
    bool     seq_linked;
    bool     ie_mismatch;

    bool     seq_seen;
    bool     ie_seen;
    bool     anqp_seen;
    bool     anqp_universal;
    bool     randomized;
} priv_device_t;

static EXT_RAM_BSS_ATTR priv_device_t s_roll[ROLLUP_MAX];
static uint8_t       s_roll_n;
static uint8_t       s_roll_sel;

static priv_device_t *roll_find(const uint8_t mac[6])
{
    for (uint8_t i = 0; i < s_roll_n; i++)
        if (memcmp(s_roll[i].mac, mac, 6) == 0) return &s_roll[i];

    if (s_roll_n >= ROLLUP_MAX) return NULL;
    priv_device_t *e = &s_roll[s_roll_n++];
    memset(e, 0, sizeof(*e));
    memcpy(e->mac, mac, 6);
    e->randomized = mac_is_laa(mac);
    return e;
}

static void roll_build(void)
{
    s_roll_n = 0;

    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e) continue;
        priv_device_t *d = roll_find(e->src_mac);
        if (!d) continue;
        d->probe_n++;
        d->probe_hits = (uint16_t)(d->probe_hits + e->hit_count);

        if (e->device_name[0] && !d->name[0]) {
            strncpy(d->name, e->device_name, sizeof(d->name) - 1);
            d->name[sizeof(d->name) - 1] = '\0';
        }

        if (!e->ssid[0] || e->local_visible) continue;
        d->ssid_n++;
    }

    for (uint16_t i = 0; i < seq_analyzer_entry_count(); i++) {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(i);
        if (!e) continue;
        priv_device_t *d = roll_find(e->mac);
        if (!d) continue;
        d->seq_seen = true;
        if (e->linked_into) d->seq_linked = true;
    }

    for (uint16_t i = 0; i < ie_signature_entry_count(); i++) {
        const ie_signature_entry_t *e = ie_signature_entry_at(i);
        if (!e) continue;
        priv_device_t *d = roll_find(e->mac);
        if (!d) continue;
        d->ie_seen = true;
        if (e->mismatch) d->ie_mismatch = true;
    }

    for (uint16_t i = 0; i < anqp_analyzer_entry_count(); i++) {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(i);
        if (!e) continue;
        priv_device_t *d = roll_find(e->mac);
        if (!d) continue;
        d->anqp_seen = true;
        if (e->universal) d->anqp_universal = true;
    }
}

static bool roll_leaks(const priv_device_t *d)
{
    return d->ssid_n || d->seq_linked || d->ie_mismatch || d->anqp_universal;
}

static uint8_t roll_leaking_count(void)
{
    roll_build();
    uint8_t n = 0;
    for (uint8_t i = 0; i < s_roll_n; i++) if (roll_leaks(&s_roll[i])) n++;
    return n;
}

static priv_device_t *roll_nth_leaking(uint8_t n)
{
    uint8_t seen = 0;
    for (uint8_t i = 0; i < s_roll_n; i++) {
        if (!roll_leaks(&s_roll[i])) continue;
        if (seen == n) return &s_roll[i];
        seen++;
    }
    return NULL;
}

static const char *roll_verdict(const priv_device_t *d, uint16_t *colour)
{
    bool linkable = d->seq_linked || d->ie_mismatch;

    if (d->randomized && linkable) {
        *colour = UI_THEME_AVOID;
        return "Randomizes MAC, still trackable";
    }
    if (!d->randomized) {
        *colour = UI_THEME_CAUTION;
        return "Real (universal) address - no MAC privacy";
    }
    if (d->randomized && d->ssid_n) {
        *colour = UI_THEME_CAUTION;
        return "MAC randomized, but names its networks";
    }
    *colour = UI_THEME_SAFE;
    return "MAC randomized, no linking evidence";
}

static const char *roll_verdict_short(const priv_device_t *d, uint16_t *colour)
{
    bool linkable = d->seq_linked || d->ie_mismatch;

    if (d->randomized && linkable) {
        *colour = UI_THEME_AVOID;
        return "Random, trackable";
    }
    if (!d->randomized) {
        *colour = UI_THEME_CAUTION;
        return "Real MAC";
    }
    if (d->randomized && d->ssid_n) {
        *colour = UI_THEME_CAUTION;
        return "Random, names nets";
    }
    *colour = UI_THEME_SAFE;
    return "Randomized, no link";
}

static const char *roll_evidence(const priv_device_t *d)
{
    if (d->seq_linked && d->ie_mismatch) return "sequence continuity + IE fingerprint";
    if (d->seq_linked)                   return "sequence-counter continuity";
    if (d->ie_mismatch)                  return "IE fingerprint vs MAC vendor";
    return NULL;
}

static const char *roll_evidence_short(const priv_device_t *d)
{
    if (d->seq_linked && d->ie_mismatch) return "Seq + IE fingerprint";
    if (d->seq_linked)                   return "Seq continuity";
    if (d->ie_mismatch)                  return "IE fingerprint";
    return "No evidence";
}

static const uint8_t *roll_sel_mac(void)
{
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    return d ? d->mac : NULL;
}

static int roll_net_idx(uint8_t n)
{
    const uint8_t *mac = roll_sel_mac();
    if (!mac) return -1;

    uint16_t seen = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e || !e->ssid[0] || e->local_visible) continue;
        if (memcmp(e->src_mac, mac, 6) != 0) continue;
        if (seen == n) return (int)i;
        seen++;
    }
    return -1;
}

static uint8_t roll_net_rows(void)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    if (!d) return 0;
    return d->ssid_n > 255 ? 255 : (uint8_t)d->ssid_n;
}

static void roll_net_row_text(uint8_t idx, char *buf, uint8_t len,
                              uint16_t *colour)
{
    int i = roll_net_idx(idx);
    if (i < 0) return;
    const probe_req_log_entry_t *e = probe_req_log_entry_at((uint16_t)i);
    if (!e) return;

    snprintf(buf, len, "%s", e->ssid);
    *colour = UI_THEME_INK;
}

static sc_icon_id_t roll_net_icon(uint8_t idx) { (void)idx; return SC_IC_WIFI; }

static const sc_page_t *roll_net_tap(uint8_t idx)
{
    int i = roll_net_idx(idx);
    if (i < 0) return NULL;

    s_priv_kind = PRIV_PROBE;
    s_priv_row  = (uint8_t)i;
    return &page_priv_detail;
}

static const sc_page_t page_leak_nets = {
    .title     = "NETWORKS",
    .row_count = roll_net_rows,
    .row_text  = roll_net_row_text,
    .on_row    = roll_net_tap,
    .row_icon  = roll_net_icon,
};

enum {
    LK_NAME = 0,
    LK_VERDICT,
    LK_EVIDENCE,
    LK_MAC,
    LK_HISTORY,
    LK_NETS,
    LK_PROBE_HITS,
    LK_SEQ,
    LK_IE,
    LK_ANQP,
    LK_FIXED_N
};

static uint8_t roll_dev_rows(void)
{
    roll_build();
    return roll_nth_leaking(s_roll_sel) ? LK_FIXED_N : 1;
}

static void roll_dev_row_text(uint8_t idx, char *buf, uint8_t len,
                              uint16_t *colour)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    if (!d) {
        snprintf(buf, len, "Gone since the last scan.");
        *colour = UI_THEME_MUTED;
        return;
    }

    switch (idx) {
    case LK_NAME:
        if (d->name[0]) {
            snprintf(buf, len, "%s", d->name);

            *colour = display_pii_colour(pii_classify(d->name));
        } else {
            snprintf(buf, len, "Did not name itself");
            *colour = UI_THEME_DEAD;
        }
        return;
    case LK_VERDICT: {
        uint16_t c = UI_THEME_MUTED;

        snprintf(buf, len, "%s", roll_verdict_short(d, &c));
        *colour = c;
        return;
    }
    case LK_EVIDENCE:
        snprintf(buf, len, "%s", roll_evidence_short(d));
        *colour = roll_evidence(d) ? UI_THEME_CAUTION : UI_THEME_MUTED;
        return;
    case LK_MAC:
        snprintf(buf, len, "%02X:%02X:%02X:%02X:%02X:%02X",
                 d->mac[0], d->mac[1], d->mac[2],
                 d->mac[3], d->mac[4], d->mac[5]);

        *colour = sc_adv_device_page_for(d->mac) ? UI_THEME_NUM
                                                 : UI_THEME_INK;
        return;

    case LK_HISTORY: {

        int8_t id = ident_of_mac(d->mac);
        if (id < 0) {
            snprintf(buf, len, "Not seen before");
            *colour = UI_THEME_DEAD;
            return;
        }
        const ident_record_t *r = ident_at((uint8_t)id);
        if (!r) { snprintf(buf, len, "Not seen before"); *colour = UI_THEME_DEAD; return; }

        if (r->addrs > 1) {
            snprintf(buf, len, "%u addrs, %u scans",
                     (unsigned)r->addrs, (unsigned)r->scans);
            *colour = UI_THEME_AVOID;
            return;
        }
        snprintf(buf, len, "Seen %ux, %u sess",
                 (unsigned)r->scans, (unsigned)r->sessions);
        *colour = (r->sessions > 1) ? UI_THEME_CAUTION : UI_THEME_INK;
        return;
    }
    case LK_NETS:
        snprintf(buf, len, "Networks named: %u", (unsigned)d->ssid_n);
        *colour = d->ssid_n ? UI_THEME_CAUTION : UI_THEME_DEAD;
        return;
    case LK_PROBE_HITS:
        snprintf(buf, len, "Probes heard: %u", (unsigned)d->probe_hits);
        *colour = d->probe_n ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    case LK_SEQ:
        snprintf(buf, len, "Seq linking: %s",
                 d->seq_linked ? "YES" : d->seq_seen ? "no" : "not seen");
        *colour = d->seq_linked ? UI_THEME_AVOID
                : d->seq_seen   ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    case LK_IE:
        if (!d->ie_seen)         snprintf(buf, len, "IE fprint: not seen");
        else if (d->ie_mismatch) snprintf(buf, len, "IE fprint: MISMATCH");
        else                     snprintf(buf, len, "IE fprint: consistent");
        *colour = d->ie_mismatch ? UI_THEME_AVOID
                : d->ie_seen     ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    default:
        if (!d->anqp_seen)            snprintf(buf, len, "ANQP: none seen");
        else if (d->anqp_universal)   snprintf(buf, len, "ANQP: real address");
        else                          snprintf(buf, len, "ANQP: queries seen");
        *colour = d->anqp_universal ? UI_THEME_CAUTION
                : d->anqp_seen      ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    }
}

static sc_icon_id_t roll_dev_icon(uint8_t idx)
{
    switch (idx) {
    case LK_NAME:       return SC_IC_PHONE;
    case LK_VERDICT:    return SC_IC_ALERT;
    case LK_EVIDENCE:   return SC_IC_CHAIN;
    case LK_MAC:        return SC_IC_NIC;
    case LK_HISTORY:    return SC_IC_ROTATE;
    case LK_NETS:       return SC_IC_WIFI;
    case LK_PROBE_HITS: return SC_IC_WIFI;
    case LK_SEQ:        return SC_IC_CHAIN;
    case LK_IE:         return SC_IC_NIC;
    case LK_ANQP:       return SC_IC_SIGNAL;
    default:            return SC_ICON_COUNT;
    }
}

static int roll_probe_idx(uint8_t n)
{
    const uint8_t *mac = roll_sel_mac();
    if (!mac) return -1;

    uint16_t seen = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e || memcmp(e->src_mac, mac, 6) != 0) continue;
        if (seen == n) return (int)i;
        seen++;
    }
    return -1;
}

static uint8_t roll_probe_rows(void)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    if (!d) return 0;
    return d->probe_n > 255 ? 255 : (uint8_t)d->probe_n;
}

static void roll_probe_row_text(uint8_t idx, char *buf, uint8_t len,
                                uint16_t *colour)
{
    int i = roll_probe_idx(idx);
    if (i < 0) return;
    const probe_req_log_entry_t *e = probe_req_log_entry_at((uint16_t)i);
    if (!e) return;

    snprintf(buf, len, "%s", e->ssid[0] ? e->ssid : "(any network)");
    *colour = (e->ssid[0] && !e->local_visible) ? UI_THEME_CAUTION
                                                : UI_THEME_MUTED;
}

static sc_icon_id_t roll_probe_icon(uint8_t idx) { (void)idx; return SC_IC_WIFI; }

static const sc_page_t *roll_probe_tap(uint8_t idx)
{
    int i = roll_probe_idx(idx);
    if (i < 0) return NULL;
    s_priv_kind = PRIV_PROBE;
    s_priv_row  = (uint8_t)i;
    return &page_priv_detail;
}

static const sc_page_t page_leak_probes = {
    .title     = "PROBES",
    .row_count = roll_probe_rows,
    .row_text  = roll_probe_row_text,
    .on_row    = roll_probe_tap,
    .row_icon  = roll_probe_icon,
};

static char s_why_addr[64];
static char s_why_ev[80];

static uint8_t roll_why_paras(const sc_para_t **out)
{
    static sc_para_t pa[5];

    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    uint8_t n = 0;

    if (!d) {
        pa[0].text   = "Gone since the last scan.";
        pa[0].colour = UI_THEME_MUTED;
        *out = pa;
        return 1;
    }

    uint16_t c = UI_THEME_MUTED;
    pa[n].text   = roll_verdict(d, &c);
    pa[n].colour = c;
    n++;

    const char *ev = roll_evidence(d);
    snprintf(s_why_ev, sizeof(s_why_ev), "Evidence: %s",
             ev ? ev : "none. Nothing seen here links this address to another.");
    pa[n].text   = s_why_ev;
    pa[n].colour = ev ? UI_THEME_INK : UI_THEME_MUTED;
    n++;

    snprintf(s_why_addr, sizeof(s_why_addr),
             "Address: %02X:%02X:%02X:%02X:%02X:%02X (%s)",
             d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5],
             d->randomized ? "randomized" : "real, universal");
    pa[n].text   = s_why_addr;
    pa[n].colour = UI_THEME_MUTED;
    n++;

    pa[n].text   = "Every figure here describes this one address. What the "
                   "device has done across its address changes is on the "
                   "History row.";
    pa[n].colour = UI_THEME_MUTED;
    n++;

    *out = pa;
    return n;
}

static const sc_page_t page_leak_why = {
    .title = "VERDICT",
    .paras = roll_why_paras,
};

static char s_hist_line[80];
static char s_hist_when[80];
static char s_hist_env[96];

static uint8_t roll_hist_paras(const sc_para_t **out)
{
    static sc_para_t pa[6];

    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    uint8_t n = 0;

    if (!d) {
        pa[0].text   = "Gone since the last scan.";
        pa[0].colour = UI_THEME_MUTED;
        *out = pa;
        return 1;
    }

    int8_t id = ident_of_mac(d->mac);
    const ident_record_t *r = (id >= 0) ? ident_at((uint8_t)id) : NULL;

    if (!r) {
        pa[n].text   = "This device has no history here.";
        pa[n].colour = UI_THEME_INK;
        n++;

        if (d->randomized) {
            pa[n].text = "Its address is randomized and it has not named a "
                         "network it remembers, so there is nothing to "
                         "recognise it by on a later scan. That is the "
                         "randomization working.";
            pa[n].colour = UI_THEME_SAFE;
        } else {
            pa[n].text = "It has a real address, so it will be recognised the "
                         "next time it is heard. This is the first scan that "
                         "has heard it.";
            pa[n].colour = UI_THEME_MUTED;
        }
        n++;

        *out = pa;
        return n;
    }

    if (r->addrs > 1) {
        snprintf(s_hist_line, sizeof(s_hist_line),
                 "Seen under %u different addresses, and recognised each "
                 "time.", (unsigned)r->addrs);
        pa[n].colour = UI_THEME_AVOID;
    } else if (r->flags & IDENT_F_UNIVERSAL) {
        snprintf(s_hist_line, sizeof(s_hist_line),
                 "Seen under one real address, which never changes.");
        pa[n].colour = UI_THEME_CAUTION;
    } else {
        snprintf(s_hist_line, sizeof(s_hist_line),
                 "Seen under one address so far.");
        pa[n].colour = UI_THEME_INK;
    }
    pa[n].text = s_hist_line;
    n++;

    snprintf(s_hist_when, sizeof(s_hist_when),
             "%u scan%s across %u session%s.",
             (unsigned)r->scans, r->scans == 1 ? "" : "s",
             (unsigned)r->sessions, r->sessions == 1 ? "" : "s");
    pa[n].text   = s_hist_when;
    pa[n].colour = UI_THEME_MUTED;
    n++;

    if (r->flags & IDENT_F_UNIVERSAL) {
        pa[n].text = "Recognised by its real address. It publishes a "
                     "permanent identifier, so following it takes no "
                     "inference at all.";
        pa[n].colour = UI_THEME_MUTED;
    } else {
        pa[n].text = "Recognised by the networks it asks for together with "
                     "the capability tags it advertises. Neither is enough "
                     "alone: the tags identify the software, which thousands "
                     "of identical handsets share, and the network names "
                     "identify where it has been.";
        pa[n].colour = UI_THEME_MUTED;
    }
    n++;

    if (r->env_mask) {
        env_entry_t e[ENV_MAX];
        int en = env_learn_list(e, ENV_MAX);
        int w = snprintf(s_hist_env, sizeof(s_hist_env), "Seen at: ");
        uint8_t named = 0;
        for (int i = 0; i < en && w < (int)sizeof(s_hist_env) - 1; i++) {
            if (!(r->env_mask & (1u << e[i].idx))) continue;
            w += snprintf(s_hist_env + w, sizeof(s_hist_env) - w, "%s%s",
                          named ? ", " : "",
                          e[i].label[0] ? e[i].label : "an unnamed place");
            named++;
        }
        if (named) {
            pa[n].text   = s_hist_env;
            pa[n].colour = (named > 1) ? UI_THEME_AVOID : UI_THEME_MUTED;
            n++;
        }
        if (named > 1) {
            pa[n].text = "A device that turns up in more than one of the "
                         "places this scanner knows travels with someone.";
            pa[n].colour = UI_THEME_MUTED;
            n++;
        }
    }

    *out = pa;
    return n;
}

static const sc_page_t page_leak_history = {
    .title = "HISTORY",
    .paras = roll_hist_paras,
};

static char s_name_line[64];
static char s_name_class[128];

static uint8_t roll_name_paras(const sc_para_t **out)
{
    static sc_para_t pa[4];

    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);

    if (!d || !d->name[0]) {
        pa[0].text   = "This device did not name itself.";
        pa[0].colour = UI_THEME_DEAD;
        pa[1].text   = "Its probe requests carried no WPS or Wi-Fi Direct "
                       "device name. That is the common case and it is the "
                       "better one — most probes carry no such field at all, "
                       "and iOS does not send one.";
        pa[1].colour = UI_THEME_INK;
        pa[2].text   = "The check ran. This is a result, not a gap.";
        pa[2].colour = UI_THEME_MUTED;
        *out = pa;
        return 3;
    }

    snprintf(s_name_line, sizeof(s_name_line), "This device calls itself \"%s\".",
             d->name);
    pa[0].text   = s_name_line;
    pa[0].colour = display_pii_colour(pii_classify(d->name));

    {
        ssid_category_t nc = pii_classify(d->name);
        const char *note = pii_severity_note(nc);
        if (note) {
            snprintf(s_name_class, sizeof(s_name_class), "%s %s",
                     ssid_category_label(nc), note);
        } else {
            snprintf(s_name_class, sizeof(s_name_class),
                     "Nothing in it matches a name this device recognises - "
                     "which does not make it harmless.");
        }
    }

    pa[1].text   = "It broadcast that name in a probe request, to the whole "
                   "room, without being asked and without connecting to "
                   "anything. Probe requests are sent constantly while Wi-Fi "
                   "is on.";
    pa[1].colour = UI_THEME_INK;
    pa[2].text   = "The name comes from a WPS field that Windows and Android "
                   "fill in from the device's own settings. On your own "
                   "device, renaming it to something that is not your name "
                   "stops the disclosure being personal; turning Wi-Fi off "
                   "when you are not using it stops it entirely.";
    pa[2].colour = UI_THEME_MUTED;

    pa[3].text   = s_name_class;
    pa[3].colour = display_pii_colour(pii_classify(d->name));

    *out = pa;
    return 4;
}

static const sc_page_t page_leak_name = {
    .title = "DEVICE NAME",
    .paras = roll_name_paras,
};

static uint8_t no_link_paras(const sc_para_t **out)
{
    static sc_para_t pa[2];

    pa[0].text   = "This address is not in the Wi-Fi or Bluetooth lists from "
                   "this scan, so there is no device page to open.";
    pa[0].colour = UI_THEME_INK;
    pa[1].text   = "That is normal. A device that probes is a station looking "
                   "for a network, not an access point announcing one, so it "
                   "appears here and nowhere else. A phone's Wi-Fi and "
                   "Bluetooth addresses are different addresses too, so the "
                   "same handset can be in both lists under neither of them.";
    pa[1].colour = UI_THEME_MUTED;

    *out = pa;
    return 2;
}

static const sc_page_t page_no_link = {
    .title = "ADDRESS",
    .paras = no_link_paras,
};

static int find_seq_row(const uint8_t mac[6])
{
    for (uint16_t i = 0; i < seq_analyzer_entry_count(); i++) {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(i);
        if (e && memcmp(e->mac, mac, 6) == 0) return (int)i;
    }
    return -1;
}

static int find_ie_row(const uint8_t mac[6])
{
    for (uint16_t i = 0; i < ie_signature_entry_count(); i++) {
        const ie_signature_entry_t *e = ie_signature_entry_at(i);
        if (e && memcmp(e->mac, mac, 6) == 0) return (int)i;
    }
    return -1;
}

static int find_anqp_row(const uint8_t mac[6])
{
    for (uint16_t i = 0; i < anqp_analyzer_entry_count(); i++) {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(i);
        if (e && memcmp(e->mac, mac, 6) == 0) return (int)i;
    }
    return -1;
}

static const sc_page_t *roll_dev_tap(uint8_t idx)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(s_roll_sel);
    if (!d) return NULL;

    int row;

    switch (idx) {
    case LK_NAME:       return &page_leak_name;
    case LK_VERDICT:
    case LK_EVIDENCE:   return &page_leak_why;
    case LK_MAC: {
        const sc_page_t *p = sc_adv_device_page_for(d->mac);
        return p ? p : &page_no_link;
    }
    case LK_HISTORY:    return &page_leak_history;
    case LK_NETS:       return d->ssid_n  ? &page_leak_nets   : NULL;
    case LK_PROBE_HITS: return d->probe_n ? &page_leak_probes : NULL;
    case LK_SEQ:
        row = find_seq_row(d->mac);
        if (row < 0) return NULL;
        s_priv_kind = PRIV_SEQ; s_priv_row = (uint8_t)row;
        return &page_priv_detail;
    case LK_IE:
        row = find_ie_row(d->mac);
        if (row < 0) return NULL;
        s_priv_kind = PRIV_IE; s_priv_row = (uint8_t)row;
        return &page_priv_detail;
    case LK_ANQP:
        row = find_anqp_row(d->mac);
        if (row < 0) return NULL;
        s_priv_kind = PRIV_ANQP; s_priv_row = (uint8_t)row;
        return &page_priv_detail;
    default:            return NULL;
    }
}

static const sc_page_t page_roll_detail = {
    .title     = "DEVICE",
    .row_count = roll_dev_rows,
    .row_text  = roll_dev_row_text,
    .on_row    = roll_dev_tap,
    .row_icon  = roll_dev_icon,
};

static uint8_t roll_rows(void) { return roll_leaking_count(); }

static void roll_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(idx);
    if (!d) return;

    if (d->name[0] && d->ssid_n)
        snprintf(buf, len, "%u  %s", (unsigned)d->ssid_n, d->name);
    else if (d->name[0])
        snprintf(buf, len, "%s", d->name);
    else if (d->ssid_n)
        snprintf(buf, len, "%u nets  %02X%02X", (unsigned)d->ssid_n,
                 d->mac[4], d->mac[5]);
    else
        snprintf(buf, len, "%02X:%02X:%02X:%02X:%02X:%02X",
                 d->mac[0], d->mac[1], d->mac[2],
                 d->mac[3], d->mac[4], d->mac[5]);

    uint16_t vcol = UI_THEME_MUTED;
    (void)roll_verdict(d, &vcol);
    *colour = vcol;
}

static sc_icon_id_t roll_icon(uint8_t idx)
{
    roll_build();
    const priv_device_t *d = roll_nth_leaking(idx);
    if (!d) return SC_ICON_COUNT;

    return (d->seq_linked || d->ie_mismatch) ? SC_IC_CHAIN : SC_IC_PHONE;
}

static const sc_page_t *roll_tap(uint8_t idx)
{
    s_roll_sel = idx;
    return &page_roll_detail;
}

static const sc_page_t page_leaks = {
    .title     = "LEAKS",
    .row_count = roll_rows,
    .row_text  = roll_row_text,
    .on_row    = roll_tap,
    .row_icon  = roll_icon,
};

static uint16_t probe_names_dropped(void);

static uint8_t probe_dropped_paras(const sc_para_t **out)
{
    static sc_para_t pa[2];
    static char line[64];

    snprintf(line, sizeof(line), "%u probe names were seen and then dropped.",
             (unsigned)probe_names_dropped());
    pa[0].text   = line;
    pa[0].colour = UI_THEME_CAUTION;
    pa[1].text   = "The probe log holds a fixed number of names and evicts "
                   "the oldest to make room. The list above is what is still "
                   "held, not everything that was heard. This row is here so "
                   "a full buffer cannot be mistaken for a quiet room.";
    pa[1].colour = UI_THEME_MUTED;

    *out = pa;
    return 2;
}

static const sc_page_t page_probe_dropped = {
    .title = "DROPPED",
    .paras = probe_dropped_paras,
};

static int probe_name_idx(uint8_t n)
{
    uint16_t seen = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e || !e->ssid[0]) continue;
        if (seen == n) return (int)i;
        seen++;
    }
    return -1;
}

static uint16_t probe_name_count(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (e && e->ssid[0]) n++;
    }
    return n;
}

static uint16_t probe_names_dropped(void)
{
    const probe_req_log_aggregate_t *pa = probe_req_log_get();
    return pa ? pa->detail_dropped : 0;
}

static uint8_t probe_name_rows(void)
{
    uint16_t n = probe_name_count();
    if (probe_names_dropped()) n++;
    return n > 255 ? 255 : (uint8_t)n;
}

static void probe_name_row_text(uint8_t idx, char *buf, uint8_t len,
                                uint16_t *colour)
{
    if (idx >= probe_name_count()) {
        snprintf(buf, len, "+%u older, dropped",
                 (unsigned)probe_names_dropped());
        *colour = UI_THEME_MUTED;
        return;
    }

    int i = probe_name_idx(idx);
    if (i < 0) return;
    const probe_req_log_entry_t *e = probe_req_log_entry_at((uint16_t)i);
    if (!e) return;

    snprintf(buf, len, "%s", e->ssid);

    *colour = e->local_visible ? UI_THEME_MUTED : UI_THEME_CAUTION;
}

static sc_icon_id_t probe_name_icon(uint8_t idx)
{
    return idx >= probe_name_count() ? SC_IC_ALERT : SC_IC_WIFI;
}

static const sc_page_t *probe_name_tap(uint8_t idx)
{
    if (idx >= probe_name_count()) return &page_probe_dropped;

    int i = probe_name_idx(idx);
    if (i < 0) return NULL;
    s_priv_kind = PRIV_PROBE;
    s_priv_row  = (uint8_t)i;
    return &page_priv_detail;
}

static const sc_page_t page_probe_names = {
    .title     = "PROBE NAMES",
    .row_count = probe_name_rows,
    .row_text  = probe_name_row_text,
    .on_row    = probe_name_tap,
    .row_icon  = probe_name_icon,
};

static uint8_t linkable_scan(uint8_t want, uint8_t mac_out[6],
                             bool *seq_out, bool *ie_out)
{
    uint8_t n = 0;

    for (uint16_t i = 0; i < seq_analyzer_entry_count(); i++) {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(i);
        if (!e || !e->linked_into) continue;

        if (n == want) {
            if (mac_out) memcpy(mac_out, e->mac, 6);
            if (seq_out) *seq_out = true;

            if (ie_out) {
                *ie_out = false;
                for (uint16_t j = 0; j < ie_signature_entry_count(); j++) {
                    const ie_signature_entry_t *g = ie_signature_entry_at(j);
                    if (g && g->mismatch && memcmp(g->mac, e->mac, 6) == 0)
                        { *ie_out = true; break; }
                }
            }
            return 1;
        }
        n++;
    }

    for (uint16_t i = 0; i < ie_signature_entry_count(); i++) {
        const ie_signature_entry_t *e = ie_signature_entry_at(i);
        if (!e || !e->mismatch) continue;

        bool dup = false;
        for (uint16_t j = 0; j < seq_analyzer_entry_count() && !dup; j++) {
            const seq_analyzer_entry_t *g = seq_analyzer_entry_at(j);
            if (g && g->linked_into && memcmp(g->mac, e->mac, 6) == 0) dup = true;
        }
        if (dup) continue;

        if (n == want) {
            if (mac_out) memcpy(mac_out, e->mac, 6);
            if (seq_out) *seq_out = false;
            if (ie_out)  *ie_out  = true;
            return 1;
        }
        n++;
    }
    return 0;
}

static uint16_t linkable_count(void)
{
    uint16_t n = 0;
    while (n < 255 && linkable_scan((uint8_t)n, NULL, NULL, NULL)) n++;
    return n;
}

static uint8_t linkable_rows(void)
{
    uint16_t n = linkable_count();
    return n ? (uint8_t)n : 1;
}

static void linkable_row_text(uint8_t idx, char *buf, uint8_t len,
                              uint16_t *colour)
{
    uint8_t mac[6];
    bool seq = false, ie = false;

    if (!linkable_scan(idx, mac, &seq, &ie)) {
        snprintf(buf, len, "None linkable here");
        *colour = UI_THEME_DEAD;
        return;
    }

    const char *ev = (seq && ie) ? "Seq+IE" : seq ? "Seq" : "IE";

    roll_build();
    const char *name = NULL;
    for (uint8_t k = 0; k < s_roll_n; k++)
        if (memcmp(s_roll[k].mac, mac, 6) == 0 && s_roll[k].name[0])
            { name = s_roll[k].name; break; }

    if (name) snprintf(buf, len, "%s %s", ev, name);
    else      snprintf(buf, len, "%s %02X:%02X:%02X", ev, mac[3], mac[4], mac[5]);

    *colour = UI_THEME_AVOID;
}

static sc_icon_id_t linkable_icon(uint8_t idx)
{
    return idx < linkable_count() ? SC_IC_CHAIN : SC_IC_PRIVACY;
}

static uint8_t linkable_none_paras(const sc_para_t **out)
{
    static sc_para_t pa[3];
    pa[0].text   = "Nothing here is linkable.";
    pa[0].colour = UI_THEME_SAFE;
    pa[1].text   = "A device that randomizes its MAC address can still be "
                   "followed if something else about it stays the same — the "
                   "802.11 sequence counter running on across an address "
                   "change, or a capability fingerprint that does not match "
                   "the vendor the address claims.";
    pa[1].colour = UI_THEME_INK;
    pa[2].text   = "Both checks ran and neither found a device it could chain. "
                   "That is a result, not a gap.";
    pa[2].colour = UI_THEME_MUTED;
    *out = pa;
    return 3;
}

static const sc_page_t page_linkable_none = {

    .title = "NO LINKS FOUND",
    .paras = linkable_none_paras,
};

static const sc_page_t *linkable_tap(uint8_t idx)
{
    uint8_t mac[6];
    bool seq = false, ie = false;

    if (!linkable_scan(idx, mac, &seq, &ie)) return &page_linkable_none;

    roll_build();
    for (uint8_t k = 0; k < roll_leaking_count(); k++) {
        const priv_device_t *d = roll_nth_leaking(k);
        if (d && memcmp(d->mac, mac, 6) == 0) {
            s_roll_sel = k;
            return &page_roll_detail;
        }
    }

    if (seq) {
        for (uint16_t i = 0; i < seq_analyzer_entry_count(); i++) {
            const seq_analyzer_entry_t *e = seq_analyzer_entry_at(i);
            if (e && memcmp(e->mac, mac, 6) == 0) {
                s_priv_kind = PRIV_SEQ; s_priv_row = (uint8_t)i;
                return &page_priv_detail;
            }
        }
    }
    for (uint16_t i = 0; i < ie_signature_entry_count(); i++) {
        const ie_signature_entry_t *e = ie_signature_entry_at(i);
        if (e && memcmp(e->mac, mac, 6) == 0) {
            s_priv_kind = PRIV_IE; s_priv_row = (uint8_t)i;
            return &page_priv_detail;
        }
    }
    return NULL;
}

static const sc_page_t page_linkable = {
    .title     = "LINKABLE",
    .row_count = linkable_rows,
    .row_text  = linkable_row_text,
    .on_row    = linkable_tap,
    .row_icon  = linkable_icon,
};

static int named_idx(uint8_t n)
{
    uint16_t seen = 0;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e || !e->device_name[0]) continue;

        bool dup = false;
        for (uint16_t j = 0; j < i && !dup; j++) {
            const probe_req_log_entry_t *p = probe_req_log_entry_at(j);
            if (p && p->device_name[0] && memcmp(p->src_mac, e->src_mac, 6) == 0)
                dup = true;
        }
        if (dup) continue;

        if (seen == n) return (int)i;
        seen++;
    }
    return -1;
}

static uint16_t named_device_count(void)
{
    uint16_t n = 0;
    while (named_idx((uint8_t)n) >= 0 && n < 255) n++;
    return n;
}

static uint8_t named_rows(void) { return (uint8_t)named_device_count(); }

static void named_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    int i = named_idx(idx);
    if (i < 0) return;
    const probe_req_log_entry_t *e = probe_req_log_entry_at((uint16_t)i);
    if (!e) return;

    snprintf(buf, len, "%s", e->device_name);
    *colour = UI_THEME_CAUTION;
}

static sc_icon_id_t named_icon(uint8_t idx) { (void)idx; return SC_IC_PHONE; }

static const sc_page_t *named_tap(uint8_t idx)
{
    int i = named_idx(idx);
    if (i < 0) return NULL;
    const probe_req_log_entry_t *e = probe_req_log_entry_at((uint16_t)i);
    if (!e) return NULL;

    roll_build();
    for (uint8_t k = 0; k < roll_leaking_count(); k++) {
        const priv_device_t *d = roll_nth_leaking(k);
        if (d && memcmp(d->mac, e->src_mac, 6) == 0) {
            s_roll_sel = k;
            return &page_roll_detail;
        }
    }

    s_priv_kind = PRIV_PROBE;
    s_priv_row  = (uint8_t)i;
    return &page_priv_detail;
}

static const sc_page_t page_self_named = {
    .title     = "SELF-NAMED",
    .row_count = named_rows,
    .row_text  = named_row_text,
    .on_row    = named_tap,
    .row_icon  = named_icon,
};

static uint8_t s_absent_sel;

static uint8_t priv_absent_paras(const sc_para_t **out)
{
    static sc_para_t pa[3];
    const priv_absent_t *a =
        &s_absent[s_absent_sel < ABSENT_N ? s_absent_sel : 0];

    pa[0].text   = "Not on this device.";
    pa[0].colour = UI_THEME_DEAD;
    pa[1].text   = a->why;
    pa[1].colour = UI_THEME_INK;
    pa[2].text   = "It is listed here rather than hidden so you can see what "
                   "this scan did NOT check. A missing row and a row that "
                   "found nothing are different things, and only one of them "
                   "is a result.";
    pa[2].colour = UI_THEME_MUTED;

    *out = pa;
    return 3;
}

static sc_page_t page_priv_absent = {
    .title = "NOT AVAILABLE",
    .paras = priv_absent_paras,
};

static uint8_t leaking_device_count(void);

enum {
    PH_LEAKING = 0,
    PH_PROBE_NAMES,
    PH_SELF_NAMED,
    PH_LINKABLE,
    PH_BY_DEVICE,
    PRIV_HOME_SUMMARY
};

static uint8_t priv_home_rows(void)
{

    return PRIV_HOME_SUMMARY + PRIV_ROWS;
}

static void priv_home_row_text(uint8_t idx, char *buf, uint8_t len,
                               uint16_t *colour)
{
    if (idx < PRIV_HOME_SUMMARY) {
        uint16_t linkable = linkable_count();

        switch (idx) {
        case PH_LEAKING: {
            uint16_t leaking = 0;
            for (int i = 0; i < PRIV_N; i++) leaking += s_priv[i].flagged();
            snprintf(buf, len, "Leaking: %u", (unsigned)leaking);
            *colour = leaking ? UI_THEME_CAUTION : UI_THEME_SAFE;
            return;
        }
        case PH_PROBE_NAMES:

            snprintf(buf, len, "Probe names: %u", (unsigned)probe_name_count());
            *colour = probe_name_count() ? UI_THEME_INK : UI_THEME_MUTED;
            return;
        case PH_SELF_NAMED:

            snprintf(buf, len, "Self-named: %u", (unsigned)named_device_count());
            *colour = named_device_count() ? UI_THEME_CAUTION : UI_THEME_MUTED;
            return;
        case PH_LINKABLE:

            snprintf(buf, len, "Linkable: %u", (unsigned)linkable);
            *colour = linkable ? UI_THEME_AVOID : UI_THEME_MUTED;
            return;
        default:

            snprintf(buf, len, "Leaks by device: %u",
                     (unsigned)leaking_device_count());
            *colour = UI_THEME_TITLE;
            return;
        }
    }

    uint8_t k = (uint8_t)(idx - PRIV_HOME_SUMMARY);

    if (k >= PRIV_N) {

        snprintf(buf, len, "%s -", s_absent[k - PRIV_N].title);
        *colour = UI_THEME_DEAD;
        return;
    }

    const priv_analyzer_t *a = &s_priv[k];
    uint16_t n = a->count(), f = a->flagged();

    if (f) snprintf(buf, len, "%s %u/%u", a->title, (unsigned)f, (unsigned)n);
    else   snprintf(buf, len, "%s %u", a->title, (unsigned)n);
    *colour = f ? UI_THEME_CAUTION : n ? UI_THEME_INK : UI_THEME_MUTED;
}

static sc_icon_id_t priv_home_icon(uint8_t idx)
{
    switch (idx) {
    case PH_PROBE_NAMES: return SC_IC_WIFI;
    case PH_SELF_NAMED:  return SC_IC_PHONE;
    case PH_LINKABLE:    return SC_IC_CHAIN;
    case PH_BY_DEVICE:   return SC_IC_CHAIN;
    default: break;
    }
    if (idx < PRIV_HOME_SUMMARY) return SC_IC_PRIVACY;
    switch (idx - PRIV_HOME_SUMMARY) {
    case PRIV_PROBE: return SC_IC_WIFI;
    case PRIV_SEQ:   return SC_IC_CHAIN;
    case PRIV_IE:    return SC_IC_NIC;
    case PRIV_ANQP:  return SC_IC_SIGNAL;

    default:         return SC_IC_PRIVACY;
    }
}

static const sc_page_t *priv_home_tap(uint8_t idx)
{

    if (idx == PH_PROBE_NAMES) return &page_probe_names;
    if (idx == PH_SELF_NAMED)  return &page_self_named;
    if (idx == PH_LINKABLE)    return &page_linkable;
    if (idx == PH_BY_DEVICE)   return &page_leaks;
    if (idx < PRIV_HOME_SUMMARY) return NULL;

    uint8_t k = (uint8_t)(idx - PRIV_HOME_SUMMARY);

    if (k >= PRIV_N) {
        s_absent_sel = (uint8_t)(k - PRIV_N);
        page_priv_absent.title = s_absent[s_absent_sel].title;
        return &page_priv_absent;
    }

    s_priv_kind = k;
    s_priv_row  = 0;
    page_priv_list.title = priv_list_title();
    return &page_priv_list;
}

static const sc_page_t page_privacy = {
    .title     = "PRIVACY",
    .row_count = priv_home_rows,
    .row_text  = priv_home_row_text,
    .on_row    = priv_home_tap,
    .row_icon  = priv_home_icon,
};

const sc_page_t *sc_privacy_page(void) { return &page_privacy; }

static uint8_t leaking_device_count(void)
{

    roll_build();

    _Static_assert(IDENT_MAX <= 32, "seen-mask is 32 bits wide");

    uint8_t  n = 0;
    uint32_t seen = 0;

    for (uint8_t i = 0; i < s_roll_n; i++) {
        if (!roll_leaks(&s_roll[i])) continue;

        int8_t id = ident_of_mac(s_roll[i].mac);
        if (id >= 0 && id < 32) {
            if (seen & (1u << id)) continue;
            seen |= (1u << id);
        }
        if (n < 255) n++;
    }
    return n;
}

uint8_t sc_privacy_flagged_devices(void) { return leaking_device_count(); }
