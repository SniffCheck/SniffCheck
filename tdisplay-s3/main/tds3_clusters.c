#include "tds3_clusters.h"

#include "tds3_devices.h"
#include "tds3_model.h"
#include "tds3_nav.h"
#include "tds3_popup.h"
#include "tds3_theme.h"
#include "tds3_widgets.h"

#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"

static const char *TAG = "tds3_clus";

#define TH tds3_theme()

static tds3_ap_t      *s_aps;
static tds3_ble_t     *s_bles;
static tds3_cluster_t  s_cl[TDS3_MODEL_CLUSTERS];
static int s_nap, s_nble, s_ncl;

#define PF_STABLE_ADDR   (1u << 0)
#define PF_NAME_STABLE   (1u << 1)
#define PF_FINDMY_SEP    (1u << 2)
#define PF_AIRDROP       (1u << 3)
#define PF_SCANNABLE     (1u << 4)
#define PF_SUPPRESSED    (1u << 5)
#define PF_WPS           (1u << 6)
#define PF_NO_PMF        (1u << 7)
#define PF_TWIN          (1u << 8)
#define PF_MULTIBAND     (1u << 9)
#define PF_OPEN          (1u << 10)
#define PF_COUNT         11

static const char *pf_text(int bit)
{
    switch (bit) {
    case 0:  return "Global address - the same device is recognisable here "
                    "tomorrow, and anywhere else it is heard.";
    case 1:  return "Rotates its address but advertises a fixed name, which "
                    "follows it across every rotation.";
    case 2:  return "Broadcasting separated-from-owner: a tracker away from "
                    "whoever owns it.";
    case 3:  return "AirDrop discoverable - answering to strangers in range.";
    case 4:  return "Scannable: replies to a scan request with more about "
                    "itself than it broadcasts.";
    case 5:  return "Noise-suppressed by the analyzer and shown here anyway.";
    case 6:  return "WPS enabled and reachable.";
    case 7:  return "Encrypted but not requiring management-frame protection, "
                    "so it can still be deauthenticated.";
    case 8:  return "Matches another network's name from a different radio.";
    case 9:  return "Same vendor prefix on 2.4 and 5 GHz - one box, locatable "
                    "on two channels.";
    case 10: return "Open network: everything on it is in the clear.";
    default: return "?";
    }
}

static const char *pf_short(int bit)
{
    switch (bit) {
    case 0:  return "stable address";
    case 1:  return "fixed name";
    case 2:  return "separated tracker";
    case 3:  return "airdrop open";
    case 4:  return "scannable";
    case 5:  return "suppressed";
    case 6:  return "wps on";
    case 7:  return "no pmf";
    case 8:  return "twin";
    case 9:  return "both bands";
    case 10: return "open";
    default: return "?";
    }
}

static lv_color_t pf_colour(uint16_t f)
{
    if (f & (PF_FINDMY_SEP | PF_TWIN | PF_OPEN | PF_WPS)) {
        return tds3_col(TH->bad);
    }
    if (f & (PF_NAME_STABLE | PF_AIRDROP | PF_NO_PMF)) {
        return tds3_col(TH->caution);
    }
    return tds3_col(TH->warn);
}

#define PRIV_MAX 48

typedef struct {
    uint8_t  mac[6];
    uint8_t  layer;
    uint16_t findings;
    char     name[24];
} priv_t;

static priv_t s_priv[PRIV_MAX];
static int s_npriv;

#define AGG_NODES  (TDS3_MODEL_CLUSTERS + PRIV_MAX)
#define AGG_MAX    16

typedef struct {
    uint8_t src;
    uint8_t si;
    uint8_t nmac;
    uint8_t mac[NR_CL_MEMBERS][6];
    uint8_t nap;
    uint8_t api[NR_CL_MEMBERS];
} agg_node_t;

static agg_node_t s_anode[AGG_NODES];
static int s_nanode;

typedef struct {
    uint8_t n;
    uint8_t node[10];
    bool    by_addr;
    bool    by_ssid;
} agg_t;

static agg_t s_agg[AGG_MAX];
static int s_nagg;

static int ap_by_mac(const uint8_t mac[6])
{
    for (int i = 0; i < s_nap; i++) {
        if (memcmp(s_aps[i].bssid, mac, 6) == 0) {
            return i;
        }
    }
    return -1;
}

static int ble_by_mac(const uint8_t mac[6])
{
    for (int i = 0; i < s_nble; i++) {
        if (memcmp(s_bles[i].addr, mac, 6) == 0) {
            return i;
        }
    }
    return -1;
}

static void mac_str(char *out, size_t n, const uint8_t a[6])
{
    snprintf(out, n, "%02X:%02X:%02X:%02X:%02X:%02X",
             a[0], a[1], a[2], a[3], a[4], a[5]);
}

static void note(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static bool cluster_has_wifi(const tds3_cluster_t *c)
{
    for (int m = 0; m < c->member_count; m++) {
        if (c->members[m].layer == NR_CL_LAYER_WIFI) {
            return true;
        }
    }
    return false;
}

static bool cluster_is_nic(const tds3_cluster_t *c)
{
    return c->kind == NR_CL_VEHICLE || cluster_has_wifi(c);
}

static void priv_add(const uint8_t mac[6], uint8_t layer, uint16_t findings,
                     const char *name)
{
    if (!findings || s_npriv >= PRIV_MAX) {
        return;
    }
    priv_t *p = &s_priv[s_npriv++];
    memcpy(p->mac, mac, 6);
    p->layer = layer;
    p->findings = findings;
    snprintf(p->name, sizeof(p->name), "%s", name ? name : "");
}

static void build_privacy(void)
{
    s_npriv = 0;

    for (int i = 0; i < s_nap; i++) {
        const tds3_ap_t *a = &s_aps[i];
        uint16_t f = 0;

        if (a->scored) {
            if (a->ap_flags & NR_APF_WPS)        f |= PF_WPS;
            if (a->ap_flags & NR_APF_TWIN)       f |= PF_TWIN;
            if (a->ap_flags & NR_APF_SUPPRESSED) f |= PF_SUPPRESSED;
            if (a->ap_flags & NR_APF_MULTIBAND)  f |= PF_MULTIBAND;
            if ((a->ap_flags & NR_APF_RSN) && !(a->ap_flags & NR_APF_PMF_REQ)) {
                f |= PF_NO_PMF;
            }
            if (a->auth == 0)                    f |= PF_OPEN;
        }
        priv_add(a->bssid, NR_CL_LAYER_WIFI, f,
                 a->ssid_len ? a->ssid : (a->vendor[0] ? a->vendor : NULL));
    }

    for (int i = 0; i < s_nble; i++) {
        const tds3_ble_t *b = &s_bles[i];
        uint16_t f = 0;
        const bool random_addr = (b->addr[0] & 0x02) != 0;

        if (!random_addr) {
            f |= PF_STABLE_ADDR;
        } else if (b->name_len) {

            f |= PF_NAME_STABLE;
        }
        if (b->scored) {
            if (b->ble_flags & NR_BLEF_FINDMY_SEP)  f |= PF_FINDMY_SEP;
            if (b->ble_flags & NR_BLEF_SCANNABLE)   f |= PF_SCANNABLE;
            if (b->ble_flags & NR_BLEF_SUPPRESSED)  f |= PF_SUPPRESSED;
            if (b->rules & NR_BLE_RULE_AIRDROP)     f |= PF_AIRDROP;
        }
        priv_add(b->addr, NR_CL_LAYER_BLE, f,
                 b->name_len ? b->name : (b->vendor[0] ? b->vendor : NULL));
    }

    for (int i = 0; i < s_npriv; i++) {
        int best = i;
        for (int j = i + 1; j < s_npriv; j++) {
            if (__builtin_popcount(s_priv[j].findings) >
                __builtin_popcount(s_priv[best].findings)) {
                best = j;
            }
        }
        if (best != i) {
            const priv_t t = s_priv[i];
            s_priv[i] = s_priv[best];
            s_priv[best] = t;
        }
    }
}

static agg_node_t *agg_node_new(uint8_t src, uint8_t si)
{
    if (s_nanode >= AGG_NODES) {
        return NULL;
    }
    agg_node_t *n = &s_anode[s_nanode++];
    memset(n, 0, sizeof(*n));
    n->src = src;
    n->si = si;
    return n;
}

static void agg_node_mac(agg_node_t *n, const uint8_t mac[6])
{
    if (!n || n->nmac >= NR_CL_MEMBERS) {
        return;
    }
    memcpy(n->mac[n->nmac++], mac, 6);
    const int ai = ap_by_mac(mac);
    if (ai >= 0 && s_aps[ai].ssid_len && n->nap < NR_CL_MEMBERS) {
        n->api[n->nap++] = (uint8_t)ai;
    }
}

static const char *agg_linked(const agg_node_t *a, const agg_node_t *b)
{
    for (int i = 0; i < a->nmac; i++) {
        for (int j = 0; j < b->nmac; j++) {
            if (memcmp(a->mac[i], b->mac[j], 6) == 0) {
                return "addr";
            }
        }
    }
    for (int i = 0; i < a->nap; i++) {
        for (int j = 0; j < b->nap; j++) {
            const tds3_ap_t *x = &s_aps[a->api[i]];
            const tds3_ap_t *y = &s_aps[b->api[j]];
            if (strcmp(x->ssid, y->ssid) != 0) {
                continue;
            }

            if (memcmp(x->bssid, y->bssid, 3) == 0) {
                return "ssid";
            }
        }
    }
    return "";
}

static uint8_t s_parent[AGG_NODES];

static uint8_t uf_find(uint8_t x)
{
    while (s_parent[x] != x) {
        s_parent[x] = s_parent[s_parent[x]];
        x = s_parent[x];
    }
    return x;
}

static void build_aggregates(void)
{
    s_nanode = 0;
    s_nagg = 0;

    for (int i = 0; i < s_ncl; i++) {
        agg_node_t *n = agg_node_new(0, (uint8_t)i);
        for (int m = 0; m < s_cl[i].member_count && m < NR_CL_MEMBERS; m++) {
            agg_node_mac(n, s_cl[i].members[m].mac);
        }
    }
    for (int i = 0; i < s_npriv; i++) {
        agg_node_mac(agg_node_new(1, (uint8_t)i), s_priv[i].mac);
    }

    for (int i = 0; i < s_nanode; i++) {
        s_parent[i] = (uint8_t)i;
    }
    for (int a = 0; a < s_nanode; a++) {
        for (int b = a + 1; b < s_nanode; b++) {
            if (agg_linked(&s_anode[a], &s_anode[b])[0]) {
                const uint8_t ra = uf_find((uint8_t)a), rb = uf_find((uint8_t)b);
                if (ra != rb) {
                    s_parent[ra] = rb;
                }
            }
        }
    }

    for (int i = 0; i < s_nanode && s_nagg < AGG_MAX; i++) {
        if (uf_find((uint8_t)i) != (uint8_t)i) {
            continue;
        }
        agg_t g = {0};
        for (int j = 0; j < s_nanode; j++) {
            if (uf_find((uint8_t)j) != (uint8_t)i) {
                continue;
            }
            if (g.n < (uint8_t)(sizeof(g.node) / sizeof(g.node[0]))) {
                g.node[g.n++] = (uint8_t)j;
            }
        }
        if (g.n < 2) {
            continue;
        }
        for (int x = 0; x < g.n; x++) {
            for (int y = x + 1; y < g.n; y++) {
                const char *l = agg_linked(&s_anode[g.node[x]],
                                           &s_anode[g.node[y]]);
                if (l[0] == 'a') {
                    g.by_addr = true;
                } else if (l[0] == 's') {
                    g.by_ssid = true;
                }
            }
        }
        s_agg[s_nagg++] = g;
    }
}

static bool scratch_ready(void)
{
    if (!s_aps) {
        s_aps = heap_caps_malloc(TDS3_MODEL_APS * sizeof(*s_aps),
                                 MALLOC_CAP_SPIRAM);
    }
    if (!s_bles) {
        s_bles = heap_caps_malloc(TDS3_MODEL_BLES * sizeof(*s_bles),
                                  MALLOC_CAP_SPIRAM);
    }
    if (!s_aps || !s_bles) {
        ESP_LOGE(TAG, "no PSRAM for the cluster tables");
        return false;
    }
    return true;
}

static void load(void)
{
    if (!scratch_ready()) {
        s_nap = s_nble = s_ncl = 0;
        s_npriv = 0;
        s_nagg = 0;
        return;
    }
    s_nap = tds3_model_copy_aps(s_aps, TDS3_MODEL_APS);
    s_nble = tds3_model_copy_bles(s_bles, TDS3_MODEL_BLES);
    s_ncl = tds3_model_copy_clusters(s_cl, TDS3_MODEL_CLUSTERS);
    build_privacy();
    build_aggregates();
    ESP_LOGI(TAG, "clusters: %d groups, %d privacy rows, %d aggregates",
             s_ncl, s_npriv, s_nagg);
}

static int family_count(tds3_clf_t f)
{
    int n = 0;
    switch (f) {
    case TDS3_CLF_NIC:
        for (int i = 0; i < s_ncl; i++) {
            n += cluster_is_nic(&s_cl[i]) ? 1 : 0;
        }
        break;
    case TDS3_CLF_BLE:
        for (int i = 0; i < s_ncl; i++) {
            n += cluster_is_nic(&s_cl[i]) ? 0 : 1;
        }
        break;
    case TDS3_CLF_AGG:
        n = s_nagg;
        break;
    case TDS3_CLF_PRIV:
        n = s_npriv;
        break;
    default:
        break;
    }
    return n;
}

static void cluster_name(const tds3_cluster_t *c, char *out, size_t n)
{
    for (int m = 0; m < c->member_count; m++) {
        if (c->members[m].layer != NR_CL_LAYER_WIFI) {
            continue;
        }
        const int i = ap_by_mac(c->members[m].mac);
        if (i >= 0 && s_aps[i].ssid_len) {
            snprintf(out, n, "%s", s_aps[i].ssid);
            return;
        }
    }
    for (int m = 0; m < c->member_count; m++) {
        if (c->members[m].layer != NR_CL_LAYER_BLE) {
            continue;
        }
        const int i = ble_by_mac(c->members[m].mac);
        if (i >= 0 && s_bles[i].name_len) {
            snprintf(out, n, "%s", s_bles[i].name);
            return;
        }
    }
    for (int m = 0; m < c->member_count; m++) {
        const int i = c->members[m].layer == NR_CL_LAYER_WIFI
                    ? ap_by_mac(c->members[m].mac)
                    : ble_by_mac(c->members[m].mac);
        const char *v = i < 0 ? NULL
                      : c->members[m].layer == NR_CL_LAYER_WIFI
                        ? s_aps[i].vendor : s_bles[i].vendor;
        if (v && v[0]) {
            snprintf(out, n, "%s", v);
            return;
        }
    }
    mac_str(out, n, c->members[0].mac);
}

static uint8_t s_pick[6];

static void member_tap(lv_event_t *e)
{
    const uint8_t layer = (uint8_t)(uintptr_t)lv_event_get_user_data(e);

    lv_obj_t *tile = lv_event_get_current_target_obj(e);
    const uint8_t *mac = lv_obj_get_user_data(tile);
    if (!mac) {
        return;
    }
    memcpy(s_pick, mac, 6);
    if (layer == NR_CL_LAYER_WIFI) {
        tds3_devices_wifi_detail_mac(s_pick);
    } else {
        tds3_devices_ble_detail_mac(s_pick);
    }
}

#define MEMBER_MACS 64
static uint8_t s_member_mac[MEMBER_MACS][6];
static int s_nmember;

static void member_tile(lv_obj_t *p, uint8_t layer, const uint8_t mac[6])
{
    if (s_nmember >= MEMBER_MACS) {
        return;
    }
    uint8_t *slot = s_member_mac[s_nmember++];
    memcpy(slot, mac, 6);

    char title[40], sub[56], v[24];
    mac_str(v, sizeof(v), mac);

    if (layer == NR_CL_LAYER_WIFI) {
        const int i = ap_by_mac(mac);
        if (i < 0) {

            snprintf(title, sizeof(title), "%s", v);
            tds3_w_tile(p, TDS3_IC_WIFI, title, "Wi-Fi - no record here",
                        NULL, NULL);
            s_nmember--;
            return;
        }
        snprintf(title, sizeof(title), "%s",
                 s_aps[i].ssid_len ? s_aps[i].ssid : "(hidden)");
        snprintf(sub, sizeof(sub), "ch %u %s  %d dBm",
                 (unsigned)s_aps[i].channel, s_aps[i].band_5g ? "5G" : "2.4",
                 (int)s_aps[i].rssi);
    } else {
        const int i = ble_by_mac(mac);
        if (i < 0) {
            snprintf(title, sizeof(title), "%s", v);
            tds3_w_tile(p, TDS3_IC_BLE, title, "BLE - no record here",
                        NULL, NULL);
            s_nmember--;
            return;
        }
        snprintf(title, sizeof(title), "%s",
                 s_bles[i].name_len ? s_bles[i].name
                 : (s_bles[i].vendor[0] ? s_bles[i].vendor : v));
        snprintf(sub, sizeof(sub), "BLE  %d dBm", (int)s_bles[i].rssi);
    }

    lv_obj_t *t = tds3_w_tile(p, layer == NR_CL_LAYER_WIFI ? TDS3_IC_WIFI
                                                           : TDS3_IC_BLE,
                              title, sub, member_tap,
                              (void *)(uintptr_t)layer);
    lv_obj_set_user_data(t, slot);
}

static int s_open_cluster = -1;

static void cluster_page(void)
{
    if (s_open_cluster < 0 || s_open_cluster >= s_ncl) {
        return;
    }
    const tds3_cluster_t *c = &s_cl[s_open_cluster];

    char title[40];
    cluster_name(c, title, sizeof(title));
    lv_obj_t *page = tds3_nav_open(title);
    s_nmember = 0;

    char v[48];
    lv_obj_t *card = tds3_w_card(page,
                                 c->kind == NR_CL_VEHICLE ? "Vehicle group"
                                                          : "One physical device",
                                 c->kind == NR_CL_VEHICLE ? TDS3_IC_CAR
                                                          : TDS3_IC_NIC);

    tds3_w_row(card, "grouping", c->merged ? "one device" : "related",
               tds3_col(c->merged ? TH->good : TH->caution));
    tds3_w_row(card, "linked by", nr_cl_evidence_short(c->evidence),
               tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)c->confidence);
    tds3_w_row(card, "confidence", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)c->total_members);
    tds3_w_row(card, "members", v, tds3_col(TH->text));
    tds3_w_row(card, "evidence class", nr_cl_class_short(c->evclass),
               tds3_col(TH->muted));
    note(card, nr_cl_evidence_text(c->evidence));

    if (!c->merged) {
        note(card, "Related, not merged. Nothing here is being presented as "
                   "one unit on this evidence alone.");
    }
    if (c->total_members > c->member_count) {

        char msg[96];
        snprintf(msg, sizeof(msg), "Showing %u of %u members - the link carries "
                                   "the first %u.",
                 (unsigned)c->member_count, (unsigned)c->total_members,
                 (unsigned)NR_CL_MEMBERS);
        note(card, msg);
    }

    for (int m = 0; m < c->member_count; m++) {
        member_tile(page, c->members[m].layer, c->members[m].mac);
    }
    note(page, "Tap a member for its full result.");
}

static void cluster_open_cb(lv_event_t *e)
{
    s_open_cluster = (int)(intptr_t)lv_event_get_user_data(e);
    cluster_page();
}

bool tds3_clusters_has(const uint8_t mac[6])
{
    return tds3_model_cluster_of(mac) >= 0;
}

void tds3_clusters_open_for(const uint8_t mac[6])
{
    const int i = tds3_model_cluster_of(mac);
    if (i < 0) {
        return;
    }

    load();
    if (i >= s_ncl) {
        return;
    }
    s_open_cluster = i;
    cluster_page();
}

static int s_open_priv = -1;

static void priv_page(void)
{
    if (s_open_priv < 0 || s_open_priv >= s_npriv) {
        return;
    }
    const priv_t *p = &s_priv[s_open_priv];

    char v[48];
    mac_str(v, sizeof(v), p->mac);
    lv_obj_t *page = tds3_nav_open(p->name[0] ? p->name : v);
    s_nmember = 0;

    lv_obj_t *card = tds3_w_card(page, "What this gives away", TDS3_IC_PRIVACY);
    tds3_w_row(card, "address", v, tds3_col(TH->text));
    tds3_w_row(card, "layer",
               p->layer == NR_CL_LAYER_WIFI ? "Wi-Fi" : "BLE",
               tds3_col(TH->text));

    for (int bit = 0; bit < PF_COUNT; bit++) {
        if (!(p->findings & (1u << bit))) {
            continue;
        }
        lv_obj_t *l = tds3_w_label(card);
        lv_obj_set_style_text_color(l, pf_colour(1u << bit), 0);
        lv_label_set_text(l, pf_text(bit));
    }

    member_tile(page, p->layer, p->mac);
    note(page, "Built from the per-device privacy fields the link carries - "
               "addresses, advertising flags and the analyzer's radio flags. "
               "The report's version of this page also has the per-frame logs, "
               "which do not cross the link.");
}

static void priv_open_cb(lv_event_t *e)
{
    s_open_priv = (int)(intptr_t)lv_event_get_user_data(e);
    priv_page();
}

static int s_open_agg = -1;

static void agg_page(void)
{
    if (s_open_agg < 0 || s_open_agg >= s_nagg) {
        return;
    }
    const agg_t *g = &s_agg[s_open_agg];

    lv_obj_t *page = tds3_nav_open("Aggregate");
    s_nmember = 0;

    char v[64];
    lv_obj_t *card = tds3_w_card(page, "Combined across families", TDS3_IC_CHAIN);
    snprintf(v, sizeof(v), "%u", (unsigned)g->n);
    tds3_w_row(card, "source clusters", v, tds3_col(TH->text));
    if (g->by_addr && g->by_ssid) {
        tds3_w_row(card, "linked by", "address + SSID", tds3_col(TH->text));
    } else if (g->by_addr) {
        tds3_w_row(card, "linked by", "address", tds3_col(TH->text));
    } else {
        tds3_w_row(card, "linked by", "SSID + OUI", tds3_col(TH->text));
    }
    note(card, g->by_addr
               ? "These groups name at least one address in common, which is "
                 "the same radio appearing in two of them."
               : "These groups share a network name AND a vendor prefix. The "
                 "prefix is what stops a chain cafe's SSID joining a hundred "
                 "unrelated boxes into one.");

    for (int i = 0; i < g->n; i++) {
        const agg_node_t *n = &s_anode[g->node[i]];
        if (n->src == 0 && n->si < s_ncl) {
            char nm[40];
            cluster_name(&s_cl[n->si], nm, sizeof(nm));
            snprintf(v, sizeof(v), "%s cluster - %u members",
                     cluster_is_nic(&s_cl[n->si]) ? "NIC" : "BLE",
                     (unsigned)s_cl[n->si].member_count);
            tds3_w_tile(page, TDS3_IC_NIC, nm, v, cluster_open_cb,
                        (void *)(intptr_t)n->si);
        } else if (n->src == 1 && n->si < s_npriv) {
            const priv_t *p = &s_priv[n->si];
            char nm[40];
            if (p->name[0]) {
                snprintf(nm, sizeof(nm), "%s", p->name);
            } else {
                mac_str(nm, sizeof(nm), p->mac);
            }
            snprintf(v, sizeof(v), "Privacy - %d findings",
                     __builtin_popcount(p->findings));
            tds3_w_tile(page, TDS3_IC_PRIVACY, nm, v, priv_open_cb,
                        (void *)(intptr_t)n->si);
        }
    }
}

static void agg_open_cb(lv_event_t *e)
{
    s_open_agg = (int)(intptr_t)lv_event_get_user_data(e);
    agg_page();
}

static const char *fam_title(tds3_clf_t f)
{
    switch (f) {
    case TDS3_CLF_NIC:  return "NIC Clusters";
    case TDS3_CLF_BLE:  return "BLE Clusters";
    case TDS3_CLF_AGG:  return "Aggregate";
    case TDS3_CLF_PRIV: return "Privacy Clusters";
    default:            return "Clusters";
    }
}

static tds3_clf_t s_open_fam = TDS3_CLF_NIC;

static void family_page(void)
{
    lv_obj_t *page = tds3_nav_open(fam_title(s_open_fam));
    char title[40], sub[64];
    int drawn = 0;

    switch (s_open_fam) {
    case TDS3_CLF_NIC:
    case TDS3_CLF_BLE: {
        const bool nic = s_open_fam == TDS3_CLF_NIC;
        for (int i = 0; i < s_ncl; i++) {
            if (cluster_is_nic(&s_cl[i]) != nic) {
                continue;
            }
            cluster_name(&s_cl[i], title, sizeof(title));
            snprintf(sub, sizeof(sub), "%u members  %s  conf %u",
                     (unsigned)s_cl[i].total_members,
                     nr_cl_evidence_short(s_cl[i].evidence),
                     (unsigned)s_cl[i].confidence);
            tds3_w_tile(page,
                        s_cl[i].kind == NR_CL_VEHICLE ? TDS3_IC_CAR
                        : nic ? TDS3_IC_NIC : TDS3_IC_BLE,
                        title, sub, cluster_open_cb, (void *)(intptr_t)i);
            drawn++;
        }
        if (!drawn) {
            note(page, nic
                 ? "No group with a Wi-Fi radio in it. The clusterer needs two "
                   "devices with evidence linking them - one AP on its own is "
                   "not a cluster."
                 : "No BLE-only group. These appear when two advertisers share "
                   "a Fast Pair model, a service set or a local name.");
        }
        note(page, nic
             ? "Groups the node's clusterer built where at least one member is "
               "a Wi-Fi radio. Vehicle groups are here too, as they are in the "
               "report."
             : "Groups made only of BLE advertisers.");
        break;
    }
    case TDS3_CLF_AGG:
        for (int i = 0; i < s_nagg; i++) {
            const agg_node_t *first = &s_anode[s_agg[i].node[0]];
            if (first->src == 0 && first->si < s_ncl) {
                cluster_name(&s_cl[first->si], title, sizeof(title));
            } else if (first->src == 1 && first->si < s_npriv) {
                snprintf(title, sizeof(title), "%s",
                         s_priv[first->si].name[0] ? s_priv[first->si].name
                                                   : "device");
            } else {
                snprintf(title, sizeof(title), "group %d", i + 1);
            }
            snprintf(sub, sizeof(sub), "%u clusters  linked by %s",
                     (unsigned)s_agg[i].n,
                     s_agg[i].by_addr && s_agg[i].by_ssid ? "address + SSID"
                     : s_agg[i].by_addr ? "address" : "SSID + OUI");
            tds3_w_tile(page, TDS3_IC_CHAIN, title, sub, agg_open_cb,
                        (void *)(intptr_t)i);
            drawn++;
        }
        if (!drawn) {
            note(page, "Nothing combines across families yet. An aggregate "
                       "needs two source clusters that share an address, or "
                       "share an SSID and a vendor prefix.");
        }
        note(page, "The report also folds merged-radio groups in here. Those "
                   "come from a per-AP sibling list the link does not carry, "
                   "so this set is clusters and privacy entries.");
        break;

    case TDS3_CLF_PRIV:
        for (int i = 0; i < s_npriv; i++) {
            const priv_t *p = &s_priv[i];
            if (p->name[0]) {
                snprintf(title, sizeof(title), "%s", p->name);
            } else {
                mac_str(title, sizeof(title), p->mac);
            }

            sub[0] = 0;
            size_t used = 0;
            for (int bit = 0; bit < PF_COUNT && used < sizeof(sub) - 1; bit++) {
                if (!(p->findings & (1u << bit))) {
                    continue;
                }
                used += (size_t)snprintf(sub + used, sizeof(sub) - used, "%s%s",
                                         used ? ", " : "", pf_short(bit));
            }
            tds3_w_tile(page, TDS3_IC_PRIVACY, title, sub, priv_open_cb,
                        (void *)(intptr_t)i);
            drawn++;
        }
        if (!drawn) {
            note(page, "Nothing to report. Every device seen this session "
                       "rotates its address, keeps no fixed name and has no "
                       "radio flag against it.");
        }
        break;

    default:
        break;
    }
}

static void family_cb(lv_event_t *e)
{
    s_open_fam = (tds3_clf_t)(intptr_t)lv_event_get_user_data(e);
    family_page();
}

void tds3_clusters_family_open(tds3_clf_t fam)
{
    if (fam < 0 || fam >= TDS3_CLF_COUNT) {
        return;
    }
    load();
    s_open_fam = fam;
    family_page();
}

void tds3_clusters_open(void)
{
    lv_obj_t *page = tds3_nav_open("Clusters");
    load();

    static const struct {
        tds3_clf_t fam;
        tds3_icon_id_t icon;
        const char *label;
        const char *what;
    } k_fams[] = {
        { TDS3_CLF_NIC,  TDS3_IC_NIC,     "NIC Clusters",
          "radios the clusterer put on one device" },
        { TDS3_CLF_BLE,  TDS3_IC_BLE,     "BLE Clusters",
          "advertisers grouped without a Wi-Fi radio" },
        { TDS3_CLF_AGG,  TDS3_IC_CHAIN,   "Aggregate Clusters",
          "groups that combine across families" },
        { TDS3_CLF_PRIV, TDS3_IC_PRIVACY, "Privacy Clusters",
          "one entry per address, and what it leaks" },
    };

    char sub[72];
    for (size_t i = 0; i < sizeof(k_fams) / sizeof(k_fams[0]); i++) {
        const int n = family_count(k_fams[i].fam);
        snprintf(sub, sizeof(sub), "%d - %s", n, k_fams[i].what);
        tds3_w_tile(page, k_fams[i].icon, k_fams[i].label, sub, family_cb,
                    (void *)(intptr_t)k_fams[i].fam);
    }

    if (!s_aps || !s_bles) {
        note(page, "No PSRAM for the cluster tables - the four counts above "
                   "are zero because nothing could be read, not because "
                   "nothing was found.");
        return;
    }
    if (!s_ncl && !s_npriv) {
        note(page, "Nothing seen yet. Run a scan.");
        return;
    }
    if (!s_ncl) {
        note(page, "The node has not sent a cluster this session. Groups come "
                   "from its physical-device clusterer, which needs two "
                   "devices with evidence linking them.");
    }
    note(page, "The groups are the node's - the same clusterer the report "
               "draws. The head arranges them; it does not decide them.");
}
