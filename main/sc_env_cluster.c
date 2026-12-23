
#include "sc_env_cluster.h"

#include "display.h"
#include "device_identity.h"
#include "env_learn.h"
#include "infra_cluster.h"
#include "sc_views.h"

#include <stdio.h>
#include <string.h>

static uint8_t s_env_idx;
static uint8_t s_var_idx;

static int env_list(env_entry_t *out)
{
    return env_learn_list(out, ENV_MAX);
}

uint8_t sc_env_cluster_count(void)
{
    env_entry_t e[ENV_MAX];
    return (uint8_t)env_list(e);
}

extern sc_view_data_t sc_adv_view_data(void);

static uint8_t lm_rows(void)
{
    env_landmark_t lm[ENV_LM_MAX];
    return (uint8_t)env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
}

static void lm_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    env_landmark_t lm[ENV_LM_MAX];
    int n = env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
    if (idx >= n) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }

    const char *mark = (lm[idx].flags & ENV_LM_PINNED)    ? "*"
                     : (lm[idx].flags & ENV_LM_CONFIRMED) ? "+"
                                                          : " ";
    snprintf(buf, len, "%s%s", mark, lm[idx].name);
    *colour = (lm[idx].flags & ENV_LM_PINNED)    ? UI_THEME_NUM
            : (lm[idx].flags & ENV_LM_CONFIRMED) ? UI_THEME_INK
                                                 : UI_THEME_MUTED;
}

static sc_icon_id_t lm_icon(uint8_t idx)
{
    env_landmark_t lm[ENV_LM_MAX];
    int n = env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
    if (idx >= n) return SC_ICON_COUNT;

    return SC_IC_ROUTER;
}

static uint64_t s_lm_unit;
static char     s_lm_title[ENV_LM_NAME + 4];

enum { LME_PIN = 0, LME_REMOVE, LME_N };

static bool lm_edit_find(env_landmark_t *out)
{
    env_landmark_t lm[ENV_LM_MAX];
    int n = env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
    for (int i = 0; i < n; i++)
        if (lm[i].unit == s_lm_unit) { if (out) *out = lm[i]; return true; }
    return false;
}

static uint8_t lm_edit_rows(void) { return LME_N; }

static void lm_edit_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    env_landmark_t l;
    if (!lm_edit_find(&l)) {

        snprintf(buf, len, idx == 0 ? "Removed." : "");
        *colour = UI_THEME_MUTED;
        return;
    }
    bool pinned = (l.flags & ENV_LM_PINNED) != 0;

    if (idx == LME_PIN) {

        snprintf(buf, len, pinned ? "Pinned - tap to unpin" : "Pin this landmark");
        *colour = pinned ? UI_THEME_NUM : UI_THEME_INK;
    } else {
        snprintf(buf, len, "Remove from this place");
        *colour = UI_THEME_CAUTION;
    }
}

static const sc_page_t *lm_edit_tap(uint8_t idx)
{
    env_landmark_t l;
    if (!lm_edit_find(&l)) return NULL;

    if (idx == LME_PIN) {
        env_learn_landmark_pin(s_env_idx, s_lm_unit,
                               !(l.flags & ENV_LM_PINNED));
        return NULL;
    }
    env_learn_landmark_delete(s_env_idx, s_lm_unit);

    return NULL;
}

static const sc_page_t page_lm_edit = {
    .title     = s_lm_title,
    .row_count = lm_edit_rows,
    .row_text  = lm_edit_row_text,
    .on_row    = lm_edit_tap,
};

static uint8_t add_rows(void)
{
    sc_view_data_t d = sc_adv_view_data();
    return (uint8_t)(d.score_count > 200 ? 200 : d.score_count);
}

static void add_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }
    const ap_score_t *a = &d.scores[idx];

    env_landmark_t lm[ENV_LM_MAX];
    int n = env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
    uint64_t u = infra_place_key(a->bssid);
    bool already = false;
    for (int i = 0; i < n; i++) if (lm[i].unit == u) { already = true; break; }

    snprintf(buf, len, "%s%.16s  %ddBm", already ? "*" : " ",
             a->ssid[0] ? a->ssid : "(hidden)", (int)a->rssi);
    *colour = already ? UI_THEME_NUM
            : (a->rssi >= ENV_LM_RSSI_FLOOR) ? UI_THEME_INK : UI_THEME_MUTED;
}

static const sc_page_t *add_tap(uint8_t idx)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) return NULL;
    const ap_score_t *a = &d.scores[idx];
    env_learn_landmark_add(s_env_idx, a->bssid, a->ssid, a->rssi);

    return NULL;
}

static const sc_page_t page_lm_add = {
    .title     = "ADD LANDMARK",
    .row_count = add_rows,
    .row_text  = add_row_text,
    .on_row    = add_tap,
};

static const sc_page_t *lm_tap(uint8_t idx)
{
    env_landmark_t lm[ENV_LM_MAX];
    int n = env_learn_detail(s_env_idx, lm, ENV_LM_MAX);
    if (idx >= n) return NULL;
    s_lm_unit = lm[idx].unit;
    snprintf(s_lm_title, sizeof(s_lm_title), "%.20s", lm[idx].name);
    return &page_lm_edit;
}

static const sc_page_t page_env_landmarks = {
    .title     = "LANDMARKS",
    .row_count = lm_rows,
    .row_text  = lm_row_text,
    .row_icon  = lm_icon,
    .on_row    = lm_tap,
};

static uint8_t var_rows(void)
{
    env_entry_t v[ENV_MAX];
    return (uint8_t)env_learn_variants(s_env_idx, v, ENV_MAX);
}

static void var_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    env_entry_t v[ENV_MAX];
    int n = env_learn_variants(s_env_idx, v, ENV_MAX);
    if (idx >= n) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }
    snprintf(buf, len, "#%u  %u scans", (unsigned)v[idx].idx, (unsigned)v[idx].scans);
    *colour = UI_THEME_MUTED;
}

static sc_icon_id_t var_icon(uint8_t idx) { (void)idx; return SC_IC_ROTATE; }

static const sc_page_t *var_tap(uint8_t idx)
{
    env_entry_t v[ENV_MAX];
    int n = env_learn_variants(s_env_idx, v, ENV_MAX);
    if (idx >= n) return NULL;
    s_var_idx = v[idx].idx;

    env_learn_detach(s_var_idx);
    return NULL;
}

static const sc_page_t page_env_variants = {
    .title     = "VARIANTS",
    .row_count = var_rows,
    .row_text  = var_row_text,
    .row_icon  = var_icon,
    .on_row    = var_tap,
};

static uint8_t s_dev_row;

static uint8_t env_dev_rows(void)
{
    const ident_record_t *r[IDENT_MAX];
    return (uint8_t)ident_in_env((int8_t)s_env_idx, r, IDENT_MAX);
}

static void env_dev_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const ident_record_t *r[IDENT_MAX];
    int n = ident_in_env((int8_t)s_env_idx, r, IDENT_MAX);
    if (idx >= n) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }

    if (r[idx]->name[0])
        snprintf(buf, len, "%s %ux", r[idx]->name, (unsigned)r[idx]->scans);
    else
        snprintf(buf, len, "%02X:%02X:%02X %ux",
                 r[idx]->mac_last[0], r[idx]->mac_last[1], r[idx]->mac_last[2],
                 (unsigned)r[idx]->scans);

    uint8_t m = r[idx]->env_mask, bits = 0;
    while (m) { bits += (uint8_t)(m & 1u); m >>= 1; }
    *colour = (bits > 1)            ? UI_THEME_CAUTION
            : (r[idx]->sessions > 1) ? UI_THEME_INK
                                     : UI_THEME_MUTED;
}

static sc_icon_id_t env_dev_icon(uint8_t idx) { (void)idx; return SC_IC_PHONE; }

static char s_dev_line[80];
static char s_dev_where[96];

static uint8_t env_dev_paras(const sc_para_t **out)
{
    static sc_para_t pa[4];
    const ident_record_t *r[IDENT_MAX];
    int n = ident_in_env((int8_t)s_env_idx, r, IDENT_MAX);
    uint8_t k = 0;

    if (s_dev_row >= n) {
        pa[0].text   = "Gone since the last scan.";
        pa[0].colour = UI_THEME_MUTED;
        *out = pa;
        return 1;
    }
    const ident_record_t *d = r[s_dev_row];

    snprintf(s_dev_line, sizeof(s_dev_line),
             "Seen %u time%s here, across %u session%s.",
             (unsigned)d->scans, d->scans == 1 ? "" : "s",
             (unsigned)d->sessions, d->sessions == 1 ? "" : "s");
    pa[k].text = s_dev_line; pa[k].colour = UI_THEME_INK; k++;

    uint8_t m = d->env_mask, bits = 0;
    while (m) { bits += (uint8_t)(m & 1u); m >>= 1; }

    if (bits > 1) {

        env_entry_t e[ENV_MAX];
        int en = env_learn_list(e, ENV_MAX);
        int w = snprintf(s_dev_where, sizeof(s_dev_where), "Also seen at: ");
        bool first = true;
        for (int i = 0; i < en && w < (int)sizeof(s_dev_where) - 1; i++) {
            if (e[i].idx == s_env_idx) continue;
            if (!(d->env_mask & (1u << e[i].idx))) continue;
            w += snprintf(s_dev_where + w, sizeof(s_dev_where) - w, "%s%s",
                          first ? "" : ", ",
                          e[i].label[0] ? e[i].label : "an unnamed place");
            first = false;
        }
        pa[k].text = s_dev_where; pa[k].colour = UI_THEME_CAUTION; k++;

        pa[k].text = "A device that turns up in more than one of the places "
                     "this scanner knows travels with someone. That is a "
                     "stronger statement than anything a single scan can make.";
        pa[k].colour = UI_THEME_MUTED; k++;
    } else {
        pa[k].text = "Only ever seen here. As far as this scanner knows it "
                     "belongs to this place.";
        pa[k].colour = UI_THEME_MUTED; k++;
    }

    if (d->addrs > 1) {
        pa[k].text = "It has changed its address and was recognised anyway.";
        pa[k].colour = UI_THEME_AVOID; k++;
    }

    *out = pa;
    return k;
}

static const sc_page_t page_env_dev_one = {
    .title = "DEVICE",
    .paras = env_dev_paras,
};

static const sc_page_t *env_dev_tap(uint8_t idx)
{
    const ident_record_t *r[IDENT_MAX];
    if (idx >= ident_in_env((int8_t)s_env_idx, r, IDENT_MAX)) return NULL;
    s_dev_row = idx;
    return &page_env_dev_one;
}

static const sc_page_t page_env_devices = {
    .title     = "REGULARS",
    .row_count = env_dev_rows,
    .row_text  = env_dev_row_text,
    .row_icon  = env_dev_icon,
    .on_row    = env_dev_tap,
};

enum { EV_SCANS = 0, EV_QUALITY, EV_LANDMARKS, EV_ADD, EV_DEVICES,
       EV_VARIANTS, EV_N };

static uint8_t env_rows(void) { return EV_N; }

static void env_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    env_entry_t e[ENV_MAX];
    int n = env_list(e), me = -1;
    for (int i = 0; i < n; i++) if (e[i].idx == s_env_idx) { me = i; break; }
    if (me < 0) { snprintf(buf, len, "Gone."); *colour = UI_THEME_MUTED; return; }

    switch (idx) {
    case EV_SCANS:
        snprintf(buf, len, "Scans: %u", (unsigned)e[me].scans);
        *colour = UI_THEME_INK;
        return;
    case EV_QUALITY:
        snprintf(buf, len, "Confidence: %u%%", (unsigned)e[me].quality);
        *colour = e[me].known ? UI_THEME_SAFE : UI_THEME_MUTED;
        return;
    case EV_LANDMARKS:
        snprintf(buf, len, "Landmarks: %u", (unsigned)e[me].landmarks);
        *colour = e[me].landmarks ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    case EV_ADD:

        snprintf(buf, len, "Add from this scan");
        *colour = UI_THEME_OK;
        return;
    case EV_DEVICES: {

        const ident_record_t *r[IDENT_MAX];
        uint8_t n2 = (uint8_t)ident_in_env((int8_t)s_env_idx, r, IDENT_MAX);
        snprintf(buf, len, "Regulars: %u", (unsigned)n2);
        *colour = n2 ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    }
    default:

        snprintf(buf, len, "Variants: %u", (unsigned)e[me].variants);
        *colour = e[me].variants ? UI_THEME_CAUTION : UI_THEME_DEAD;
        return;
    }
}

static sc_icon_id_t env_icon(uint8_t idx)
{
    switch (idx) {
    case EV_SCANS:     return SC_IC_SCAN;
    case EV_QUALITY:   return SC_IC_SIGNAL;
    case EV_LANDMARKS: return SC_IC_ROUTER;
    case EV_ADD:       return SC_IC_ROUTER;
    case EV_DEVICES:   return SC_IC_PHONE;
    default:           return SC_IC_ROTATE;
    }
}

static const sc_page_t *env_tap(uint8_t idx)
{
    env_entry_t e[ENV_MAX];
    int n = env_list(e), me = -1;
    for (int i = 0; i < n; i++) if (e[i].idx == s_env_idx) { me = i; break; }
    if (me < 0) return NULL;

    if (idx == EV_LANDMARKS) return e[me].landmarks ? &page_env_landmarks : NULL;
    if (idx == EV_ADD)       return &page_lm_add;
    if (idx == EV_DEVICES) {
        const ident_record_t *r[IDENT_MAX];
        return ident_in_env((int8_t)s_env_idx, r, IDENT_MAX) ? &page_env_devices : NULL;
    }
    if (idx == EV_VARIANTS)  return e[me].variants  ? &page_env_variants  : NULL;
    return NULL;
}

static char s_env_title[ENV_LABEL_MAX + 4];

static sc_page_t page_env_one = {
    .title     = "ENVIRONMENT",
    .row_count = env_rows,
    .row_text  = env_row_text,
    .row_icon  = env_icon,
    .on_row    = env_tap,
};

static uint8_t home_rows(void) { return sc_env_cluster_count(); }

static void home_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    env_entry_t e[ENV_MAX];
    int n = env_list(e);
    if (idx >= n) return;

    if (e[idx].variants)
        snprintf(buf, len, "%s%s +%u",
                 e[idx].current ? "> " : "",
                 e[idx].label[0] ? e[idx].label : "unnamed",
                 (unsigned)e[idx].variants);
    else
        snprintf(buf, len, "%s%s %u",
                 e[idx].current ? "> " : "",
                 e[idx].label[0] ? e[idx].label : "unnamed",
                 (unsigned)e[idx].scans);

    *colour = e[idx].current ? UI_THEME_NUM
            : e[idx].known   ? UI_THEME_INK : UI_THEME_MUTED;
}

static sc_icon_id_t home_icon(uint8_t idx) { (void)idx; return SC_IC_HOME; }

static const sc_page_t *home_tap(uint8_t idx)
{
    env_entry_t e[ENV_MAX];
    int n = env_list(e);
    if (idx >= n) return NULL;
    s_env_idx = e[idx].idx;
    snprintf(s_env_title, sizeof(s_env_title), "%s",
             e[idx].label[0] ? e[idx].label : "ENVIRONMENT");
    page_env_one.title = s_env_title;
    return &page_env_one;
}

static const sc_page_t page_env_home = {
    .title     = "ENVIRONMENTS",
    .row_count = home_rows,
    .row_text  = home_row_text,
    .row_icon  = home_icon,
    .on_row    = home_tap,
};

const sc_page_t *sc_env_cluster_page(void) { return &page_env_home; }
