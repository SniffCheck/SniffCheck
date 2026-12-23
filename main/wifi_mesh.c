#include "wifi_mesh.h"

#include <string.h>
#include "esp_attr.h"
#include "eui_db.h"
#include "infra_cluster.h"
#include "wifi_sniffer.h"

static EXT_RAM_BSS_ATTR wmesh_t s_mesh[WMESH_MAX];
static unsigned s_n;
static uint8_t  s_ord[WMESH_MAX];

#define UNIT_MAX 48
typedef struct {
    uint64_t key;
    char     name[33];
    char     mesh_id[33];
    uint8_t  oui[3];
    bool     multiap, ft_all, hidden, named;
    uint8_t  profile, peerings;
    wmesh_node_t node;
    bool     used;
} unit_t;
static EXT_RAM_BSS_ATTR unit_t s_unit[UNIT_MAX];

static uint8_t role_of(const sniffer_rec_t *r)
{
    if (r->has_multiap && r->multiap_ext) {
        bool f = r->multiap_ext & MULTIAP_FRONTHAUL_BSS, b = r->multiap_ext & MULTIAP_BACKHAUL_BSS;
        if (f && b) return WMESH_ROLE_BOTH;
        if (b) return WMESH_ROLE_BACKHAUL;
    }
    return r->ssid[0] ? WMESH_ROLE_CLIENTS : WMESH_ROLE_HIDDEN;
}

static unsigned build_units(void)
{
    unsigned nu = 0;
    uint16_t n = wifi_sniffer_bssid_count();
    for (uint16_t i = 0; i < n; i++) {
        const sniffer_rec_t *r = wifi_sniffer_at(i);
        if (!r || !r->valid || !r->beacon_seen) continue;
        uint64_t k = infra_place_key(r->bssid);
        unit_t *u = NULL;
        for (unsigned j = 0; j < nu; j++) if (s_unit[j].key == k) { u = &s_unit[j]; break; }
        if (!u) {
            if (nu >= UNIT_MAX) continue;
            u = &s_unit[nu++];
            memset(u, 0, sizeof(*u));
            u->key = k;
            memcpy(u->oui, r->bssid, 3);
            u->oui[0] &= (uint8_t)~0x02;
            u->ft_all = true;
            u->peerings = 0xFF;
            u->node.rssi = -127;
        }
        if (r->ssid[0]) {
            u->named = true;
            if (!u->name[0]) strlcpy(u->name, r->ssid, sizeof(u->name));
        } else {
            u->hidden = true;
        }
        if (r->has_mesh_id && !u->mesh_id[0]) strlcpy(u->mesh_id, r->mesh_id, sizeof(u->mesh_id));
        if (r->has_multiap) { u->multiap = true; if (r->multiap_profile) u->profile = r->multiap_profile; }
        if (r->mesh_peerings != 0xFF) u->peerings = r->mesh_peerings;
        if (!r->has_mobility_dom) u->ft_all = false;
        if (u->node.n_bss < WMESH_BSS_MAX) {
            wmesh_bss_t *b = &u->node.bss[u->node.n_bss++];
            memcpy(b->bssid, r->bssid, 6);
            strlcpy(b->ssid, r->ssid, sizeof(b->ssid));
            b->ch = r->channel;
            b->rssi = r->rssi;
            b->role = role_of(r);
            b->multiap_ext = r->has_multiap ? r->multiap_ext : 0;
        }
        if (r->rssi > u->node.rssi) u->node.rssi = r->rssi;
    }
    return nu;
}

static bool same_system(const unit_t *a, const unit_t *b)
{
    if (a->mesh_id[0] || b->mesh_id[0]) return !strcmp(a->mesh_id, b->mesh_id);
    return a->name[0] && !strcmp(a->name, b->name) && !memcmp(a->oui, b->oui, 3);
}

static bool band5(uint8_t ch) { return ch > 14; }

static uint8_t score(wmesh_t *m)
{
    uint8_t ev = m->evidence;
    if (m->n_nodes >= 2) ev |= WMESH_EV_NODES;

    for (unsigned a = 0; a < m->n_nodes; a++)
        for (unsigned b = a + 1; b < m->n_nodes; b++)
            for (unsigned i = 0; i < m->node[a].n_bss; i++)
                for (unsigned j = 0; j < m->node[b].n_bss; j++) {
                    uint8_t ca = m->node[a].bss[i].ch, cb = m->node[b].bss[j].ch;
                    if (ca && cb && ca != cb && band5(ca) == band5(cb)) ev |= WMESH_EV_CHANNELS;
                }
    m->evidence = ev;
    if (ev & (WMESH_EV_MULTIAP | WMESH_EV_80211S)) return WMESH_CONFIRMED;
    if ((ev & WMESH_EV_NODES) && (ev & (WMESH_EV_HIDDEN | WMESH_EV_FT))) return WMESH_LIKELY;
    return WMESH_SYSTEM;
}

void wifi_mesh_build(void)
{
    unsigned nu = build_units();
    s_n = 0;
    for (unsigned i = 0; i < nu && s_n < WMESH_MAX; i++) {
        unit_t *u = &s_unit[i];
        if (u->used) continue;
        wmesh_t *m = &s_mesh[s_n];
        memset(m, 0, sizeof(*m));
        strlcpy(m->ssid, u->name, sizeof(m->ssid));
        strlcpy(m->mesh_id, u->mesh_id, sizeof(m->mesh_id));
        memcpy(m->oui, u->oui, 3);
        m->peerings = 0xFF;
        m->rssi = -127;
        bool ft_all = true;
        for (unsigned j = i; j < nu; j++) {
            unit_t *v = &s_unit[j];
            if (v->used || (j != i && !same_system(u, v))) continue;
            v->used = true;
            if (m->n_nodes < WMESH_NODE_MAX) m->node[m->n_nodes++] = v->node;
            m->n_bss += v->node.n_bss;
            if (v->multiap) m->evidence |= WMESH_EV_MULTIAP;
            if (v->mesh_id[0]) m->evidence |= WMESH_EV_80211S;
            if (v->hidden && v->named) m->evidence |= WMESH_EV_HIDDEN;
            for (unsigned b = 0; b < v->node.n_bss; b++)
                if (v->node.bss[b].role == WMESH_ROLE_BACKHAUL || v->node.bss[b].role == WMESH_ROLE_BOTH)
                    m->evidence |= WMESH_EV_BACKHAUL;
            if (!v->ft_all) ft_all = false;
            if (v->profile) m->profile = v->profile;
            if (v->peerings != 0xFF) m->peerings = v->peerings;
            if (v->node.rssi > m->rssi) m->rssi = v->node.rssi;
        }
        if (ft_all && m->n_nodes >= 2) m->evidence |= WMESH_EV_FT;
        m->level = score(m);

        if (m->n_nodes < 2 && !(m->evidence & (WMESH_EV_MULTIAP | WMESH_EV_80211S))) continue;
        uint16_t f = 0; uint8_t c = 0;
        uint8_t mac[6] = { m->oui[0], m->oui[1], m->oui[2], 0, 0, 0 };
        m->vendor = eui_lookup(mac, &f, &c);
        s_n++;
    }

    for (unsigned i = 0; i < s_n; i++) s_ord[i] = (uint8_t)i;
    for (unsigned a = 1; a < s_n; a++) {
        uint8_t t = s_ord[a];
        unsigned b = a;
        while (b > 0 && (s_mesh[s_ord[b - 1]].level < s_mesh[t].level ||
                         (s_mesh[s_ord[b - 1]].level == s_mesh[t].level &&
                          s_mesh[s_ord[b - 1]].rssi < s_mesh[t].rssi))) {
            s_ord[b] = s_ord[b - 1];
            b--;
        }
        s_ord[b] = t;
    }
}

unsigned wifi_mesh_count(void) { return s_n; }
const wmesh_t *wifi_mesh_at(unsigned i) { return i < s_n ? &s_mesh[s_ord[i]] : NULL; }

const char *wifi_mesh_level_name(uint8_t level)
{
    return level == WMESH_CONFIRMED ? "Mesh" : level == WMESH_LIKELY ? "Likely mesh" : "Multi-AP network";
}

const char *wifi_mesh_role_name(uint8_t role)
{
    switch (role) {
    case WMESH_ROLE_BACKHAUL: return "node link";
    case WMESH_ROLE_HIDDEN:   return "hidden";
    case WMESH_ROLE_BOTH:     return "clients+link";
    default:                  return "clients";
    }
}
