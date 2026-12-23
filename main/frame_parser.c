#include "frame_parser.h"
#include "eui_db.h"
#include "drone_rid.h"
#include <string.h>
#include <stdio.h>

#define FC_TYPE_MGMT         0x00
#define FC_SUBTYPE_ASSOC_REQ   0x00
#define FC_SUBTYPE_REASSOC_REQ 0x02
#define FC_SUBTYPE_PROBE_REQ  0x04
#define FC_SUBTYPE_PROBE_RESP 0x05
#define FC_SUBTYPE_BEACON     0x08
#define FC_SUBTYPE_DISASSOC   0x0A
#define FC_SUBTYPE_DEAUTH     0x0C
#define FC_SUBTYPE_ACTION     0x0D

#define ACTION_CATEGORY_PUBLIC  4
#define PUBLIC_ACTION_GAS_INIT_REQ  10

#define PUBLIC_ACTION_VENDOR_SPECIFIC  9

#define IE_SSID       0
#define IE_RATES      1
#define IE_DS_PARAM   3
#define IE_TIM        5
#define IE_COUNTRY    7
#define IE_BSS_LOAD  11
#define IE_HT_CAP    45
#define IE_RSN       48
#define IE_EXT_RATES 50
#define IE_MOBILITY  54
#define IE_OP_CLASS  59
#define IE_HT_OPER   61
#define IE_INTERWORK 107
#define IE_ROAM_CONS 111
#define IE_EXT_CAP   127
#define IE_VHT_CAP   191
#define IE_VHT_OPER  192
#define IE_VENDOR   221

#define IE_EXTENSION 255
#define EXT_HE_CAP    35
#define EXT_HE_OPER   36

#define MGMT_HDR    24

#define BCN_FIX     12

#define ASSOC_FIX   4
#define REASSOC_FIX 10

#define RSN_MFPR    0x40
#define RSN_MFPC    0x80

static const uint8_t WPS_OUI_TYPE[4] = { 0x00, 0x50, 0xf2, 0x04 };

static const uint8_t MS_OUI[3] = { 0x00, 0x50, 0xf2 };

static const uint8_t WFA_OUI[3] = { 0x50, 0x6f, 0x9a };
#define WFA_TYPE_P2P   0x09
#define WFA_TYPE_NAN   0x13
#define WFA_TYPE_MULTIAP 0x1B
#define IE_MESH_CFG  113
#define IE_MESH_ID   114

#define P2P_ATTR_DEVICE_INFO  13

#define WPS_SUBEL_DEVICE_NAME    0x1011
#define WPS_SUBEL_MANUFACTURER   0x1021
#define WPS_SUBEL_MODEL_NAME     0x1023

static const uint8_t RSN_OUI[3] = { 0x00, 0x0F, 0xAC };
static const uint8_t WPA1_OUI_TYPE[4] = { 0x00, 0x50, 0xF2, 0x01 };

static bool take_suites(const uint8_t *v, uint16_t len, uint32_t *off,
                        const uint8_t oui[3],
                        uint8_t *out, uint8_t *count, uint8_t *total)
{
    if (*off + 2 > len) return false;
    uint32_t n = (uint32_t)v[*off] | ((uint32_t)v[*off + 1] << 8);
    *off += 2;

    if (*off + n * 4 > len) return false;

    *total = n > 255 ? 255 : (uint8_t)n;
    *count = 0;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *sel = &v[*off + i * 4];
        if (*count < RSN_SUITE_MAX)
            out[(*count)++] = (memcmp(sel, oui, 3) == 0) ? sel[3] : SUITE_VENDOR;
    }
    *off += n * 4;
    return true;
}

static bool ie_hash_skip(uint8_t id)
{
    switch (id) {
    case IE_TIM:
    case IE_BSS_LOAD:
    case 35:
    case 37:
    case 40:
        return true;
    default:
        return false;
    }
}

static inline uint32_t fnv1a_step(uint32_t h, uint8_t b)
{
    return (h ^ b) * 16777619u;
}

static void copy_wps_string(char *out, const uint8_t *src, uint16_t src_len)
{
    if (src_len > 32) src_len = 32;
    memcpy(out, src, src_len);
    out[src_len] = '\0';
}

static void parse_p2p_attrs(const uint8_t *p, uint16_t len, parsed_mgmt_t *out)
{
    uint16_t pos = 0;
    while (pos + 3 <= len) {
        uint8_t  id      = p[pos];
        uint16_t alen    = (uint16_t)p[pos + 1] | ((uint16_t)p[pos + 2] << 8);
        pos += 3;
        if (pos + alen > len) break;

        if (id == P2P_ATTR_DEVICE_INFO) {

            if (alen >= 18) {
                uint16_t off = 17;
                uint16_t sec = p[pos + 16];
                off += (uint16_t)(sec * 8);

                if (off + 4 <= alen) {
                    uint16_t t = ((uint16_t)p[pos + off] << 8) | p[pos + off + 1];
                    uint16_t l = ((uint16_t)p[pos + off + 2] << 8) | p[pos + off + 3];
                    if (t == WPS_SUBEL_DEVICE_NAME && off + 4 + l <= alen &&
                        !out->p2p_device_name[0])
                        copy_wps_string(out->p2p_device_name, p + pos + off + 4, l);
                }
            }
        }
        pos += alen;
    }
}

static void parse_wps_subelements(const uint8_t *p, uint16_t len, parsed_mgmt_t *out)
{
    uint16_t pos = 0;
    while (pos + 4 <= len) {
        uint16_t type    = ((uint16_t)p[pos]     << 8) | p[pos + 1];
        uint16_t sub_len = ((uint16_t)p[pos + 2] << 8) | p[pos + 3];
        pos += 4;
        if (pos + sub_len > len) break;
        switch (type) {
        case WPS_SUBEL_DEVICE_NAME:
            if (!out->wps_device_name[0])
                copy_wps_string(out->wps_device_name, p + pos, sub_len);
            break;
        case WPS_SUBEL_MANUFACTURER:
            if (!out->wps_manufacturer[0])
                copy_wps_string(out->wps_manufacturer, p + pos, sub_len);
            break;
        case WPS_SUBEL_MODEL_NAME:
            if (!out->wps_model_name[0])
                copy_wps_string(out->wps_model_name, p + pos, sub_len);
            break;
        default: break;
        }
        pos += sub_len;
    }
}

static void parse_multiap(const uint8_t *p, uint16_t len, parsed_mgmt_t *out)
{
    out->has_multiap = true;
    uint16_t i = 0;
    while (i + 2 <= len) {
        uint8_t id = p[i], l = p[i + 1];
        if (i + 2 + l > len) break;
        if (id == 0x06 && l >= 1) out->multiap_ext = p[i + 2];
        else if (id == 0x07 && l >= 1) out->multiap_profile = p[i + 2];
        i += 2 + l;
    }
}

static void parse_ies(const uint8_t *ie, uint16_t ie_len, parsed_mgmt_t *out)
{
    uint16_t pos = 0;
    uint32_t pattern = 2166136261u;
    uint32_t order   = 2166136261u;

    while (pos + 2 <= ie_len) {
        uint8_t id  = ie[pos];
        uint8_t len = ie[pos + 1];
        pos += 2;
        if (pos + len > ie_len) break;
        const uint8_t *v = &ie[pos];

        order = fnv1a_step(order, id);

        if (!ie_hash_skip(id)) {

        pattern = fnv1a_step(pattern, id);

        if (id == IE_VENDOR) {

            for (uint8_t k = 0; k < 4 && k < len; k++)
                pattern = fnv1a_step(pattern, v[k]);
        } else {

            pattern = fnv1a_step(pattern, len);
        }

        }

        switch (id) {
        case IE_SSID:
            if (len <= 32) {
                memcpy(out->ssid, v, len);
                out->ssid[len] = '\0';
            }
            break;

        case IE_DS_PARAM:
            if (len == 1) out->ds_channel = v[0];
            break;

        case IE_COUNTRY:
            if (len >= 2) {
                out->country_code[0] = (char)v[0];
                out->country_code[1] = (char)v[1];
                out->country_code[2] = '\0';
            }
            break;

        case IE_RSN: {
            out->has_rsn = true;

            if (len < 8) { out->rsn_malformed = true; break; }
            uint16_t ver = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
            if (ver != 1) { out->rsn_malformed = true; break; }

            memcpy(out->rsn_group_oui, v + 2, 3);
            out->rsn_group_suite = v[5];

            uint32_t off = 6;

            if (!take_suites(v, len, &off, RSN_OUI, out->rsn_pair,
                             &out->rsn_pair_count, &out->rsn_pair_total)) {
                out->rsn_malformed = true;
                break;
            }
            if (off == len) break;

            if (!take_suites(v, len, &off, RSN_OUI, out->rsn_akm,
                             &out->rsn_akm_count, &out->rsn_akm_total)) {
                out->rsn_malformed = true;
                break;
            }
            if (off == len) break;
            if (off + 2 > len) { out->rsn_malformed = true; break; }

            out->rsn_pmf_required = (v[off] & RSN_MFPR) != 0;
            out->rsn_pmf_capable  = (v[off] & RSN_MFPC) != 0;
            break;
        }

        case IE_HT_CAP:
            out->has_ht = true;
            break;

        case IE_HT_OPER:
            out->has_ht = true;

            if (len >= 2) {
                out->ht_sec_offset = v[1] & 0x03;
                out->ht_40mhz = (v[1] & 0x04) && out->ht_sec_offset;
            }
            break;

        case IE_VHT_CAP:
            out->has_vht = true;
            break;

        case IE_VHT_OPER:
            out->has_vht = true;
            if (len >= 1) out->vht_chan_width = v[0];
            break;

        case IE_EXTENSION:

            if (len >= 1 && (v[0] == EXT_HE_CAP || v[0] == EXT_HE_OPER))
                out->has_he = true;
            break;

        case IE_EXT_CAP:
            out->has_ext_cap = true;

            out->ext_cap_len = len > sizeof(out->ext_cap)
                             ? (uint8_t)sizeof(out->ext_cap) : len;
            memcpy(out->ext_cap, v, out->ext_cap_len);
            break;

        case IE_BSS_LOAD:

            if (len >= 5) {
                out->has_bss_load = true;
                out->bss_stations = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
                out->bss_util     = v[2];
            }
            break;

        case IE_MOBILITY:
            if (len >= 2) {
                out->has_mobility_dom = true;
                out->mobility_dom_id  = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
            }
            break;

        case IE_INTERWORK:
            out->has_interworking = true;
            if (len >= 1) out->access_net_type = v[0] & 0x0F;
            break;

        case IE_ROAM_CONS:
            out->has_roam_consort = true;
            break;

        case IE_OP_CLASS:
            out->has_op_classes = true;
            if (len >= 1) out->op_class = v[0];
            break;

        case IE_TIM:

            if (len >= 2) out->dtim_period = v[1];
            break;

        case IE_RATES:
        case IE_EXT_RATES:

            for (uint8_t k = 0; k < len; k++) {
                uint8_t mbps = (uint8_t)((v[k] & 0x7F) / 2);
                if (mbps > out->max_rate_mbps) out->max_rate_mbps = mbps;
            }
            break;

        case IE_MESH_ID:
            out->has_mesh_id = true;
            {
                uint8_t n = len > 32 ? 32 : len;
                memcpy(out->mesh_id, v, n);
                out->mesh_id[n] = 0;
            }
            break;

        case IE_MESH_CFG:
            if (len >= 7) { out->has_mesh_cfg = true; memcpy(out->mesh_cfg, v, 7); }
            break;

        case IE_VENDOR:

            if (len >= 4 && memcmp(v, WFA_OUI, 3) == 0 && v[3] == WFA_TYPE_MULTIAP)
                parse_multiap(v + 4, (uint16_t)(len - 4), out);
            if (len >= 4 && memcmp(v, WPS_OUI_TYPE, 4) == 0) {
                out->has_wps = true;
                if (len > 4)
                    parse_wps_subelements(v + 4, len - 4, out);
            } else if (!out->has_rid &&
                       drone_rid_decode_wifi_beacon(v, len, &out->rid)) {

                out->has_rid = true;
            } else if (len >= 4 && memcmp(v, WFA_OUI, 3) == 0
                       && v[3] == WFA_TYPE_P2P) {
                out->has_p2p = true;
                parse_p2p_attrs(v + 4, (uint16_t)(len - 4), out);

            } else if (len >= 4 && memcmp(v, WFA_OUI, 3) == 0
                       && v[3] == WFA_TYPE_NAN) {

                out->has_nan = true;

            } else if (len >= 4 && memcmp(v, WPA1_OUI_TYPE, 4) == 0) {

                out->has_wpa1 = true;
                if (len >= 12) {
                    uint32_t off = 4 + 2;
                    out->wpa1_group = (memcmp(&v[off], MS_OUI, 3) == 0)
                                    ? v[off + 3] : SUITE_VENDOR;
                    off += 4;

                    uint8_t pair[RSN_SUITE_MAX], pc = 0, pt = 0;
                    if (take_suites(v, len, &off, MS_OUI, pair, &pc, &pt))
                        take_suites(v, len, &off, MS_OUI, out->wpa1_akm,
                                    &out->wpa1_akm_count, &out->wpa1_akm_total);
                }

            } else if (len >= 3 && memcmp(v, MS_OUI, 3) != 0
                       && out->vendor_ie_count < 4) {

                bool dup = false;
                for (uint8_t k = 0; k < out->vendor_ie_count; k++) {
                    if (memcmp(out->vendor_ie_ouis[k], v, 3) == 0) { dup = true; break; }
                }
                if (!dup) {
                    uint8_t idx = out->vendor_ie_count++;
                    memcpy(out->vendor_ie_ouis[idx], v, 3);

                    out->vendor_ie_subtypes[idx] = (len >= 4) ? v[3] : 0;
                    out->vendor_ie_lens[idx]     = len;
                    uint16_t f = 0; uint8_t c = 0;
                    out->vendor_ie_names[idx] = eui_lookup_vendor_ie(v, &f, &c);
                }
            }
            break;

        default:
            break;
        }

        pos += len;
    }
    out->ie_pattern_hash = pattern;
    out->ie_order_hash   = order;
    out->ie_sig_version  = IE_SIG_VERSION;

    if (out->has_he)       { out->likely_wifi_generation = 6; out->wifi_generation_conf = 90; }
    else if (out->has_vht) { out->likely_wifi_generation = 5; out->wifi_generation_conf = 90; }
    else if (out->has_ht)  { out->likely_wifi_generation = 4; out->wifi_generation_conf = 90; }
    else if (out->max_rate_mbps) {

        out->likely_wifi_generation = 3;
        out->wifi_generation_conf   = 50;
    }
}

void ie_sig_str(uint32_t hash, char *out, size_t len)
{
    if (!out || len == 0) return;
    snprintf(out, len, "%04X-%04X",
             (unsigned)((hash >> 16) & 0xFFFF), (unsigned)(hash & 0xFFFF));
}

static const char *num_label(const char *kind, uint8_t n)
{
    static char buf[2][16];
    static uint8_t slot;
    slot ^= 1;
    snprintf(buf[slot], sizeof(buf[slot]), "%s %u", kind, (unsigned)n);
    return buf[slot];
}

const char *akm_label(uint8_t akm)
{
    switch (akm) {
    case AKM_8021X:            return "802.1X";
    case AKM_PSK:              return "PSK";
    case AKM_FT_8021X:         return "FT-802.1X";
    case AKM_FT_PSK:           return "FT-PSK";
    case AKM_8021X_SHA256:     return "802.1X-SHA256";
    case AKM_PSK_SHA256:       return "PSK-SHA256";
    case AKM_SAE:              return "SAE";
    case AKM_FT_SAE:           return "FT-SAE";
    case AKM_8021X_SUITEB:     return "SuiteB";
    case AKM_8021X_SUITEB_192: return "SuiteB-192";
    case AKM_FT_8021X_SHA384:  return "FT-802.1X-SHA384";
    case AKM_OWE:              return "OWE";
    case SUITE_VENDOR:         return "vendor AKM";
    default:                   return num_label("AKM", akm);
    }
}

const char *cipher_label(uint8_t cipher)
{
    switch (cipher) {
    case CIPHER_USE_GROUP:   return "use-group";
    case CIPHER_WEP40:       return "WEP-40";
    case CIPHER_TKIP:        return "TKIP";
    case CIPHER_CCMP128:     return "CCMP-128";
    case CIPHER_WEP104:      return "WEP-104";
    case CIPHER_BIP_CMAC128: return "BIP-CMAC-128";
    case CIPHER_GCMP128:     return "GCMP-128";
    case CIPHER_GCMP256:     return "GCMP-256";
    case CIPHER_CCMP256:     return "CCMP-256";
    case SUITE_VENDOR:       return "vendor cipher";
    default:                 return num_label("cipher", cipher);
    }
}

static bool has_akm(const parsed_mgmt_t *p, uint8_t akm)
{
    for (uint8_t i = 0; i < p->rsn_akm_count; i++)
        if (p->rsn_akm[i] == akm) return true;
    return false;
}

void security_profile_str(const parsed_mgmt_t *p, char *out, size_t len)
{
    if (!out || len == 0) return;
    out[0] = '\0';
    if (!p) return;

    const char *gen;
    bool sae  = has_akm(p, AKM_SAE) || has_akm(p, AKM_FT_SAE);
    bool psk  = has_akm(p, AKM_PSK) || has_akm(p, AKM_FT_PSK) ||
                has_akm(p, AKM_PSK_SHA256);
    bool eap  = has_akm(p, AKM_8021X) || has_akm(p, AKM_FT_8021X) ||
                has_akm(p, AKM_8021X_SHA256) || has_akm(p, AKM_8021X_SUITEB) ||
                has_akm(p, AKM_8021X_SUITEB_192) ||
                has_akm(p, AKM_FT_8021X_SHA384);
    bool owe  = has_akm(p, AKM_OWE);

    if (!p->has_rsn && p->has_wpa1)      gen = "WPA1";
    else if (!p->has_rsn)                gen = p->privacy ? "WEP" : "Open";
    else if (sae && psk)                 gen = "WPA2/WPA3 transition";
    else if (sae)                        gen = "WPA3";
    else if (owe)                        gen = "OWE";
    else if (eap)                        gen = "WPA2-Enterprise";
    else if (psk)                        gen = "WPA2";
    else if (p->rsn_akm_count == 0)      gen = "RSN";
    else                                 gen = "RSN";

    size_t n = 0;
    n += (size_t)snprintf(out + n, len - n, "%s", gen);

    for (uint8_t i = 0; i < p->rsn_akm_count && n < len - 1; i++)
        n += (size_t)snprintf(out + n, len - n, "%s%s", i ? "+" : " / ",
                              akm_label(p->rsn_akm[i]));
    if (p->rsn_akm_total > p->rsn_akm_count && n < len - 1)
        n += (size_t)snprintf(out + n, len - n, "+%u more",
                              (unsigned)(p->rsn_akm_total - p->rsn_akm_count));

    if (p->rsn_pair_count && n < len - 1)
        n += (size_t)snprintf(out + n, len - n, ", %s",
                              cipher_label(p->rsn_pair[0]));

    if (p->has_rsn && n < len - 1)
        snprintf(out + n, len - n, ", PMF %s",
                 p->rsn_pmf_required ? "required"
                 : p->rsn_pmf_capable ? "optional" : "off");

    if (p->has_rsn && p->has_wpa1 && n < len - 1) {
        size_t m = strlen(out);
        snprintf(out + m, len - m, " (+WPA1)");
    }
}

bool frame_parse_mgmt(const uint8_t *data, uint16_t len, parsed_mgmt_t *out)
{
    if (!data || !out || len < MGMT_HDR) return false;

    memset(out, 0, sizeof(*out));
    out->type = MGMT_NOT_MGMT;

    uint8_t fc0      = data[0];
    uint8_t fc_type  = (fc0 >> 2) & 0x03;
    uint8_t fc_sub   = (fc0 >> 4) & 0x0F;

    if (fc_type != FC_TYPE_MGMT) return false;

    memcpy(out->bssid, &data[10], 6);

    switch (fc_sub) {
    case FC_SUBTYPE_BEACON:     out->type = MGMT_BEACON;     break;
    case FC_SUBTYPE_PROBE_RESP: out->type = MGMT_PROBE_RESP; break;
    case FC_SUBTYPE_PROBE_REQ:  out->type = MGMT_PROBE_REQ;  break;
    case FC_SUBTYPE_ASSOC_REQ:   out->type = MGMT_ASSOC_REQ;   break;
    case FC_SUBTYPE_REASSOC_REQ: out->type = MGMT_REASSOC_REQ; break;
    case FC_SUBTYPE_DEAUTH:     out->type = MGMT_DEAUTH;     break;
    case FC_SUBTYPE_DISASSOC:   out->type = MGMT_DISASSOC;   break;
    case FC_SUBTYPE_ACTION:

        if (len >= MGMT_HDR + 2
            && data[MGMT_HDR + 0] == ACTION_CATEGORY_PUBLIC
            && data[MGMT_HDR + 1] == PUBLIC_ACTION_GAS_INIT_REQ) {
            out->type = MGMT_ANQP;
            return true;
        }

        if (len >= MGMT_HDR + 2
            && data[MGMT_HDR + 0] == ACTION_CATEGORY_PUBLIC
            && data[MGMT_HDR + 1] == PUBLIC_ACTION_VENDOR_SPECIFIC
            && drone_rid_decode_wifi_nan(data, len, &out->rid)) {
            out->has_rid = true;
        }
        out->type = MGMT_OTHER;
        return true;
    default:                    out->type = MGMT_OTHER;       return true;
    }

    if (out->type == MGMT_BEACON || out->type == MGMT_PROBE_RESP) {
        if (len < MGMT_HDR + BCN_FIX) return true;
        out->beacon_interval = (uint16_t)data[MGMT_HDR + 8]
                             | ((uint16_t)data[MGMT_HDR + 9] << 8);

        out->privacy = (data[MGMT_HDR + 10] & 0x10) != 0;
        uint16_t ie_off = MGMT_HDR + BCN_FIX;
        parse_ies(&data[ie_off], len - ie_off, out);
    } else if (out->type == MGMT_ASSOC_REQ || out->type == MGMT_REASSOC_REQ) {

        memcpy(out->target_ap, &data[4], 6);

        uint16_t seq_ctrl = (uint16_t)data[22] | ((uint16_t)data[23] << 8);
        out->seq_num = seq_ctrl >> 4;

        uint16_t fix = (out->type == MGMT_ASSOC_REQ) ? ASSOC_FIX : REASSOC_FIX;
        if (len < MGMT_HDR + fix) return true;

        if (out->type == MGMT_REASSOC_REQ) {
            memcpy(out->prev_ap, &data[MGMT_HDR + 4], 6);

            static const uint8_t zero[6] = { 0 };
            out->has_prev_ap = memcmp(out->prev_ap, zero, 6) != 0;
        }

        parse_ies(&data[MGMT_HDR + fix], (uint16_t)(len - MGMT_HDR - fix), out);

    } else if (out->type == MGMT_PROBE_REQ) {

        uint16_t seq_ctrl = (uint16_t)data[22] | ((uint16_t)data[23] << 8);
        out->seq_num = seq_ctrl >> 4;
        parse_ies(&data[MGMT_HDR], len - MGMT_HDR, out);
    }

    return true;
}
