#include "tds3_devices.h"
#include "tds3_blocks.h"
#include "tds3_clusters.h"
#include "tds3_model.h"
#include "tds3_nav.h"
#include "tds3_popup.h"
#include "tds3_sentinel.h"
#include "tds3_theme.h"
#include "tds3_widgets.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"

static const char *TAG = "tds3_dev";

#define TH tds3_theme()

static tds3_ap_t  *s_aps;
static tds3_ble_t *s_bles;

static bool scratch_ready(void)
{
    if (!s_aps) {
        s_aps = heap_caps_malloc(TDS3_MODEL_APS * sizeof(*s_aps), MALLOC_CAP_SPIRAM);
    }
    if (!s_bles) {
        s_bles = heap_caps_malloc(TDS3_MODEL_BLES * sizeof(*s_bles), MALLOC_CAP_SPIRAM);
    }
    if (!s_aps || !s_bles) {
        ESP_LOGE(TAG, "no PSRAM for the device list");
        return false;
    }
    return true;
}

static void note(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static bool randomised(const uint8_t a[6])
{
    return (a[0] & 0x02) != 0;
}

static tds3_icon_id_t threat_icon(bool scored, uint8_t threat,
                                  tds3_icon_id_t plain)
{
    if (!scored || threat == 0) {
        return plain;
    }
    return TDS3_IC_ALERT;
}

static uint8_t s_link_mac[6];

static void cluster_jump(lv_event_t *e)
{
    (void)e;
    tds3_clusters_open_for(s_link_mac);
}

static void cluster_link(lv_obj_t *body, const uint8_t mac[6])
{
    if (!tds3_clusters_has(mac)) {
        return;
    }
    memcpy(s_link_mac, mac, 6);
    tds3_w_tile(body, TDS3_IC_CHAIN, "In a cluster",
                "See what this is grouped with", cluster_jump, NULL);
}

static lv_color_t severity_colour(nr_severity_t sev)
{
    return tds3_col(sev == NR_SEV_HIGH ? TH->bad
                  : sev == NR_SEV_MEDIUM ? TH->caution
                  : TH->warn);
}

static void rules_card(lv_obj_t *body, bool scored, uint16_t rules,
                       uint8_t threat, bool ap)
{
    lv_obj_t *card = tds3_w_card(body, "Why this reading", TDS3_IC_ALERT);

    if (!scored) {

        tds3_w_row(card, "threat level", "not analysed", tds3_col(TH->muted));
        note(card, "Sent before it was scored. Signal and channel are true; there "
                   "is no verdict.");
        return;
    }

    tds3_w_row(card, "threat level", nr_threat_name(threat),
               tds3_col(threat >= 3 ? TH->bad
                      : threat == 2 ? TH->caution
                      : threat == 1 ? TH->warn : TH->good));

    const int count = ap ? NR_AP_RULE_COUNT : NR_BLE_RULE_COUNT;
    int fired = 0;
    for (int bit = 0; bit < count; bit++) {
        if (!(rules & (1u << bit))) {
            continue;
        }
        fired++;
        const nr_severity_t sev = ap ? nr_ap_rule_severity(bit)
                                     : nr_ble_rule_severity(bit);

        lv_obj_t *l = tds3_w_label(card);
        lv_obj_set_style_text_color(l, severity_colour(sev), 0);
        lv_label_set_text(l, ap ? nr_ap_rule_text(bit) : nr_ble_rule_text(bit));

        char idline[64];
        snprintf(idline, sizeof(idline), "%s  [%s]",
                 ap ? nr_ap_rule_id(bit) : nr_ble_rule_id(bit),
                 nr_severity_name(sev));
        note(card, idline);
    }

    if (!fired) {
        note(card, "No threat rule matched this device.");
    }
}

static void mac_str(char *out, size_t n, const uint8_t a[6])
{
    snprintf(out, n, "%02X:%02X:%02X:%02X:%02X:%02X",
             a[0], a[1], a[2], a[3], a[4], a[5]);
}

static const char *auth_name(uint8_t a, char *buf, size_t n)
{
    switch (a) {
    case 0: return "open";
    case 1: return "WEP";
    case 2: return "WPA-PSK";
    case 3: return "WPA2-PSK";
    case 4: return "WPA/WPA2-PSK";
    case 5: return "enterprise";
    case 6: return "WPA3-SAE";
    case 7: return "WPA2/WPA3-SAE";
    case 8: return "WAPI-PSK";
    default:
        snprintf(buf, n, "mode %u", (unsigned)a);
        return buf;
    }
}

static void wifi_detail_show(const tds3_ap_t *src)
{
    if (!src) {
        return;
    }
    const tds3_ap_t ap = *src;

    lv_obj_t *body = tds3_popup_open(ap.ssid_len ? ap.ssid : "(hidden)");
    char v[48];

    cluster_link(body, ap.bssid);

    rules_card(body, ap.scored, ap.rules, ap.threat_level, true);

    lv_obj_t *card = tds3_w_card(body, "Access point", TDS3_IC_ROUTER);
    mac_str(v, sizeof(v), ap.bssid);
    tds3_w_row(card, "BSSID", v, tds3_col(TH->text));
    tds3_w_row(card, "vendor", ap.vendor[0] ? ap.vendor : "unknown",
               tds3_col(ap.vendor[0] ? TH->text : TH->muted));
    snprintf(v, sizeof(v), "%u", (unsigned)ap.channel);
    tds3_w_row(card, "channel", v, tds3_col(TH->text));
    tds3_w_row(card, "band", ap.band_5g ? "5 GHz" : "2.4 GHz", tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d dBm", (int)ap.rssi);
    tds3_w_row(card, "signal", v, tds3_col(TH->text));
    if (ap.scored) {
        char ab[16];
        tds3_w_row(card, "security", auth_name(ap.auth, ab, sizeof(ab)),
                   tds3_col(ap.auth == 0 ? TH->caution : TH->text));
        snprintf(v, sizeof(v), "%u / 100", (unsigned)ap.identity_score);
        tds3_w_row(card, "identity", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%u / 100", (unsigned)ap.identity_conf);
        tds3_w_row(card, "confidence", v, tds3_col(TH->text));
    }
    snprintf(v, sizeof(v), "%u", (unsigned)ap.seen);
    tds3_w_row(card, "sightings", v, tds3_col(TH->text));
    tds3_w_row(card, "address", randomised(ap.bssid) ? "randomised" : "stable",
               tds3_col(randomised(ap.bssid) ? TH->good : TH->text));
    if (!ap.ssid_len) {
        note(card, "No SSID in any beacon seen.");
    }

    if (ap.scored) {
        lv_obj_t *rc = tds3_w_card(body, "Radio", TDS3_IC_SIGNAL);
        tds3_w_row(rc, "WPS", (ap.ap_flags & NR_APF_WPS) ? "enabled" : "off",
                   tds3_col((ap.ap_flags & NR_APF_WPS) ? TH->caution : TH->good));
        tds3_w_row(rc, "RSN", (ap.ap_flags & NR_APF_RSN) ? "yes" : "no",
                   tds3_col(TH->text));
        tds3_w_row(rc, "PMF required",
                   (ap.ap_flags & NR_APF_PMF_REQ) ? "yes" : "no",
                   tds3_col((ap.ap_flags & NR_APF_PMF_REQ) ? TH->good : TH->caution));
        if (ap.ap_flags & NR_APF_MULTIBAND) {
            tds3_w_row(rc, "same OUI", "2.4 + 5 GHz", tds3_col(TH->text));
        }
        if (ap.radio_count) {
            snprintf(v, sizeof(v), "%u", (unsigned)ap.radio_count);
            tds3_w_row(rc, "radios", v, tds3_col(TH->text));
        }
        if (ap.ap_flags & NR_APF_SUPPRESSED) {
            note(rc, "Noise-suppressed: hidden from the short list, shown here.");
        }

        lv_obj_t *raw = tds3_w_card(body, "Raw record", TDS3_IC_FILE);
        snprintf(v, sizeof(v), "%u", (unsigned)ap.device_class);
        tds3_popup_kv(raw, "device_class", v);
        snprintf(v, sizeof(v), "%u", (unsigned)ap.threat_level);
        tds3_popup_kv(raw, "threat_level", v);
        snprintf(v, sizeof(v), "0x%04X", (unsigned)ap.rules);
        tds3_popup_kv(raw, "threat_rules", v);
        snprintf(v, sizeof(v), "0x%04X", (unsigned)ap.eui_flags);
        tds3_popup_kv(raw, "eui_flags", v);
        snprintf(v, sizeof(v), "0x%02X", (unsigned)ap.ap_flags);
        tds3_popup_kv(raw, "ap_flags", v);
        snprintf(v, sizeof(v), "%u", (unsigned)ap.hit_count);
        tds3_popup_kv(raw, "hit_count", v);
    }
}

static void wifi_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= TDS3_MODEL_APS || !s_aps) {
        return;
    }
    wifi_detail_show(&s_aps[i]);
}

void tds3_devices_wifi_detail_mac(const uint8_t bssid[6])
{
    if (!bssid || !scratch_ready()) {
        return;
    }

    const int n = tds3_model_copy_aps(s_aps, TDS3_MODEL_APS);
    for (int i = 0; i < n; i++) {
        if (memcmp(s_aps[i].bssid, bssid, 6) == 0) {
            wifi_detail_show(&s_aps[i]);
            return;
        }
    }
}

void tds3_devices_wifi_open(void)
{
    lv_obj_t *c = tds3_nav_open("Wi-Fi");
    if (!scratch_ready()) {
        note(c, "No PSRAM for the list.");
        return;
    }

    const int n = tds3_model_copy_aps(s_aps, TDS3_MODEL_APS);
    if (!n) {
        note(c, "Nothing seen yet.");
        return;
    }

    char sub[56];
    for (int i = 0; i < n; i++) {

        snprintf(sub, sizeof(sub), "ch %u %s  %d dBm%s%s",
                 (unsigned)s_aps[i].channel,
                 s_aps[i].band_5g ? "5G" : "2.4",
                 (int)s_aps[i].rssi,
                 s_aps[i].vendor[0] ? "  " : "",
                 s_aps[i].vendor[0] ? s_aps[i].vendor : "");
        tds3_w_tile(c, threat_icon(s_aps[i].scored, s_aps[i].threat_level,
                                   TDS3_IC_WIFI),
                    s_aps[i].ssid_len ? s_aps[i].ssid : "(hidden)",
                    sub, wifi_detail, (void *)(intptr_t)i);
    }
}

static void ble_detail_show(const tds3_ble_t *src)
{
    if (!src) {
        return;
    }
    const tds3_ble_t d = *src;

    char title[34];
    if (d.name_len) {
        snprintf(title, sizeof(title), "%s", d.name);
    } else {
        snprintf(title, sizeof(title), "%02X:%02X:%02X", d.addr[3], d.addr[4], d.addr[5]);
    }

    lv_obj_t *body = tds3_popup_open(title);
    char v[48];

    cluster_link(body, d.addr);

    rules_card(body, d.scored, d.rules, d.threat_level, false);

    lv_obj_t *card = tds3_w_card(body, "BLE device", TDS3_IC_BLE);
    mac_str(v, sizeof(v), d.addr);
    tds3_w_row(card, "address", v, tds3_col(TH->text));
    tds3_w_row(card, "type", randomised(d.addr) ? "randomised" : "stable",
               tds3_col(randomised(d.addr) ? TH->good : TH->caution));
    tds3_w_row(card, "vendor", d.vendor[0] ? d.vendor : "unknown",
               tds3_col(d.vendor[0] ? TH->text : TH->muted));
    snprintf(v, sizeof(v), "%d dBm", (int)d.rssi);
    tds3_w_row(card, "signal", v, tds3_col(TH->text));
    if (d.tx_power) {
        snprintf(v, sizeof(v), "%d dBm", (int)d.tx_power);
        tds3_w_row(card, "tx power", v, tds3_col(TH->text));
    }
    if (d.distance_dm) {
        snprintf(v, sizeof(v), "~%u.%u m", (unsigned)(d.distance_dm / 10),
                 (unsigned)(d.distance_dm % 10));
        tds3_w_row(card, "distance", v, tds3_col(TH->text));
    }
    snprintf(v, sizeof(v), "%u", (unsigned)d.seen);
    tds3_w_row(card, "sightings", v, tds3_col(TH->text));

    if (d.scored) {
        snprintf(v, sizeof(v), "%u / 100", (unsigned)d.identity_score);
        tds3_w_row(card, "identity", v, tds3_col(TH->text));
        if (d.company_id) {
            snprintf(v, sizeof(v), "0x%04X", (unsigned)d.company_id);
            tds3_w_row(card, "company id", v, tds3_col(TH->text));
        }

        lv_obj_t *obs = tds3_w_card(body, "What was heard", TDS3_IC_SIGNAL);
        snprintf(v, sizeof(v), "%u", (unsigned)d.adv_frames);
        tds3_w_row(obs, "adverts heard", v, tds3_col(TH->text));
        if (d.adv_frames >= 2) {
            snprintf(v, sizeof(v), "%d to %d dBm", (int)d.rssi_min, (int)d.rssi_max);
            tds3_w_row(obs, "signal range", v, tds3_col(TH->text));
        }
        if (d.itvl_mean_ms) {
            snprintf(v, sizeof(v), "%u ms", (unsigned)d.itvl_mean_ms);
            tds3_w_row(obs, "observed interval", v, tds3_col(TH->text));
        }

        note(obs, "Intervals are what was heard, not the configured rate. The "
                  "count above is the sample size.");

        lv_obj_t *raw = tds3_w_card(body, "Raw record", TDS3_IC_FILE);
        snprintf(v, sizeof(v), "%u", (unsigned)d.device_class);
        tds3_popup_kv(raw, "device_class", v);
        snprintf(v, sizeof(v), "%u", (unsigned)d.class_source);
        tds3_popup_kv(raw, "class_source", v);
        snprintf(v, sizeof(v), "%u", (unsigned)d.threat_level);
        tds3_popup_kv(raw, "threat_level", v);
        snprintf(v, sizeof(v), "0x%02X", (unsigned)d.rules);
        tds3_popup_kv(raw, "threat_rules", v);
        snprintf(v, sizeof(v), "0x%04X", (unsigned)d.eui_flags);
        tds3_popup_kv(raw, "eui_flags", v);
        snprintf(v, sizeof(v), "0x%02X", (unsigned)d.ble_flags);
        tds3_popup_kv(raw, "ble_flags", v);
        snprintf(v, sizeof(v), "%u / 100", (unsigned)d.vendor_conf);
        tds3_popup_kv(raw, "vendor_conf", v);
    }

    if (d.name_len && !randomised(d.addr)) {
        note(body, "Named and stable - followable between places.");
    }
}

static void ble_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= TDS3_MODEL_BLES || !s_bles) {
        return;
    }
    ble_detail_show(&s_bles[i]);
}

void tds3_devices_ble_detail_mac(const uint8_t addr[6])
{
    if (!addr || !scratch_ready()) {
        return;
    }
    const int n = tds3_model_copy_bles(s_bles, TDS3_MODEL_BLES);
    for (int i = 0; i < n; i++) {
        if (memcmp(s_bles[i].addr, addr, 6) == 0) {
            ble_detail_show(&s_bles[i]);
            return;
        }
    }
}

void tds3_devices_ble_open(void)
{
    lv_obj_t *c = tds3_nav_open("BLE");
    if (!scratch_ready()) {
        note(c, "No PSRAM for the list.");
        return;
    }

    const int n = tds3_model_copy_bles(s_bles, TDS3_MODEL_BLES);
    if (!n) {
        note(c, "Nothing seen yet.");
        return;
    }

    char title[34], sub[56];
    for (int i = 0; i < n; i++) {
        if (s_bles[i].name_len) {
            snprintf(title, sizeof(title), "%s", s_bles[i].name);
        } else if (s_bles[i].vendor[0]) {

            snprintf(title, sizeof(title), "%s", s_bles[i].vendor);
        } else {
            snprintf(title, sizeof(title), "%02X:%02X:%02X",
                     s_bles[i].addr[3], s_bles[i].addr[4], s_bles[i].addr[5]);
        }
        snprintf(sub, sizeof(sub), "%d dBm  %s", (int)s_bles[i].rssi,
                 randomised(s_bles[i].addr) ? "randomised" : "stable");
        tds3_w_tile(c, threat_icon(s_bles[i].scored, s_bles[i].threat_level,
                                   TDS3_IC_BLE),
                    title, sub, ble_detail, (void *)(intptr_t)i);
    }
}

void tds3_devices_channels_open(void)
{
    lv_obj_t *c = tds3_nav_open("Channels");
    const tds3_block_t *b = tds3_block_by_id("channels");
    lv_obj_t *card = tds3_w_card(c, "Wi-Fi channels", TDS3_IC_WIFI);
    if (!b->render(card)) {
        note(card, b->needs);
    }

    const tds3_block_t *pr = tds3_block_by_id("chanpress");
    lv_obj_t *card2 = tds3_w_card(c, "Channel pressure", TDS3_IC_SIGNAL);
    if (!pr->render(card2)) {
        note(card2, pr->needs);
    }
}

void tds3_devices_clusters_open(void)
{
    tds3_clusters_open();
}

void tds3_devices_privacy_open(void)
{
    lv_obj_t *c = tds3_nav_open("Privacy");

    tds3_sniff_t sn;
    tds3_model_sniff(&sn);

    if (!sn.seen) {
        lv_obj_t *wc = tds3_w_card(c, "Nothing heard yet", TDS3_IC_SCAN);
        note(wc, "All four leaks come from one listening window, which runs "
                 "once per scan. This fills in on the next pass.");
        return;
    }

    char v[32], dw[40];
    snprintf(dw, sizeof(dw), "window: %u ms per scan", (unsigned)sn.dwell_ms);

    lv_obj_t *top = tds3_w_card(c, "Leaked this window", TDS3_IC_PRIVACY);
    snprintf(v, sizeof(v), "%u", (unsigned)sn.probe_directed);
    tds3_w_row(top, "networks named", v,
               tds3_col(sn.probe_directed ? TH->caution : TH->good));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.seq_linked);
    tds3_w_row(top, "addresses linked", v,
               tds3_col(sn.seq_linked ? TH->bad : TH->good));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.ie_mismatched);
    tds3_w_row(top, "vendor disagrees", v,
               tds3_col(sn.ie_mismatched ? TH->bad : TH->good));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.anqp_universal);
    tds3_w_row(top, "named queries", v,
               tds3_col(sn.anqp_universal ? TH->bad : TH->good));
    note(top, dw);

    lv_obj_t *pc = tds3_w_card(c, "Probe requests", TDS3_IC_SCAN);
    note(pc, "Devices broadcast networks they remember. Each name is a place "
             "that device has been.");
    snprintf(v, sizeof(v), "%u", (unsigned)sn.probe_total);
    tds3_w_row(pc, "heard", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.probe_directed);
    tds3_w_row(pc, "named a network", v,
               tds3_col(sn.probe_directed ? TH->caution : TH->text));
    if (sn.probe_total) {
        static const char *const k_cat[8] = {
            "personal name", "corporate", "hotel", "airport",
            "ISP default", "generic", "hidden", "other",
        };
        for (int i = 0; i < 8; i++) {
            if (!sn.probe_cat[i]) {
                continue;
            }
            snprintf(v, sizeof(v), "%u", (unsigned)sn.probe_cat[i]);

            tds3_w_row(pc, k_cat[i], v,
                       tds3_col(i == 0 ? TH->bad : TH->text));
        }
    }
    note(pc, sn.probe_total
             ? "Forget networks you no longer use."
             : "Nothing probed. Phones probe rarely, mostly with the screen on.");

    lv_obj_t *qc = tds3_w_card(c, "Sequence fingerprints", TDS3_IC_CHAIN);
    note(qc, "The 802.11 sequence counter chains a device's frames together "
             "behind a randomised address.");
    snprintf(v, sizeof(v), "%u", (unsigned)sn.seq_macs);
    tds3_w_row(qc, "addresses", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.seq_linked);
    tds3_w_row(qc, "linked pairs", v,
               tds3_col(sn.seq_linked ? TH->bad : TH->good));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.seq_devices);
    tds3_w_row(qc, "actual devices", v, tds3_col(TH->accent));
    note(qc, sn.seq_linked
             ? "Fewer devices than addresses. That gap is the finding."
             : "Nothing linked. Either they randomise properly, or too few "
               "frames were heard to try.");

    lv_obj_t *ic = tds3_w_card(c, "IE fingerprints", TDS3_IC_NIC);
    note(ic, "The capability tags a device advertises are a fingerprint. When "
             "they disagree with the vendor its address claims, the address is "
             "spoofed or cloned.");
    snprintf(v, sizeof(v), "%u", (unsigned)sn.ie_macs);
    tds3_w_row(ic, "fingerprinted", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.ie_hashes);
    tds3_w_row(ic, "distinct", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.ie_top_macs);
    tds3_w_row(ic, "on the commonest", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.ie_mismatched);
    tds3_w_row(ic, "vendor disagrees", v,
               tds3_col(sn.ie_mismatched ? TH->bad : TH->good));
    note(ic, "Several addresses on one fingerprint is usually one device "
             "randomising, not several devices.");

    lv_obj_t *ac = tds3_w_card(c, "ANQP / Hotspot 2.0", TDS3_IC_CLOUD);
    note(ac, "Hotspot 2.0 queries can leak a device's identity and its home "
             "networks to anyone listening.");
    snprintf(v, sizeof(v), "%u", (unsigned)sn.anqp_queries);
    tds3_w_row(ac, "queries", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.anqp_macs);
    tds3_w_row(ac, "from addresses", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)sn.anqp_universal);
    tds3_w_row(ac, "not randomised", v,
               tds3_col(sn.anqp_universal ? TH->bad : TH->good));
    note(ac, sn.anqp_universal
             ? "A query from a real address ties everything it asks for to one "
               "permanent device."
             : "No queries from a permanent address.");

    note(c, "Counts over one window. The per-device detail stays on the node.");
}

void tds3_devices_compare_open(void)
{
    lv_obj_t *c = tds3_nav_open("Compare scans");
    const tds3_block_t *b = tds3_block_by_id("crossscan");
    lv_obj_t *card = tds3_w_card(c, "Scan timeline", TDS3_IC_ROTATE);
    if (!b->render(card)) {
        note(card, b->needs);
    }
}

static void open_wifi(lv_event_t *e)     { (void)e; tds3_devices_wifi_open(); }
static void open_ble(lv_event_t *e)      { (void)e; tds3_devices_ble_open(); }
static void open_chan(lv_event_t *e)     { (void)e; tds3_devices_channels_open(); }
static void open_clusters(lv_event_t *e) { (void)e; tds3_devices_clusters_open(); }
static void open_privacy(lv_event_t *e)  { (void)e; tds3_devices_privacy_open(); }
static void open_compare(lv_event_t *e)  { (void)e; tds3_devices_compare_open(); }
static void open_trackers(lv_event_t *e) { (void)e; tds3_devices_trackers_open(); }
static void open_drones(lv_event_t *e)   { (void)e; tds3_devices_drones_open(); }
static void open_alerts(lv_event_t *e)   { (void)e; tds3_devices_alerts_open(); }

static tds3_tracker_t s_trk[TDS3_MODEL_TRACKERS];

static void tracker_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= TDS3_MODEL_TRACKERS) {
        return;
    }
    const tds3_tracker_t t = s_trk[i];

    lv_obj_t *body = tds3_popup_open(t.name[0] ? t.name
                                               : nr_tracker_kind_name(t.kind));
    char v[48];

    lv_obj_t *card = tds3_w_card(body, "Tracker", TDS3_IC_TRACKER);
    tds3_w_row(card, "family", nr_tracker_kind_name(t.kind), tds3_col(TH->text));
    tds3_w_row(card, "state", t.separated ? "away from owner" : "with owner",
               tds3_col(t.separated ? TH->bad : TH->good));
    mac_str(v, sizeof(v), t.addr);
    tds3_w_row(card, "address", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d dBm", (int)t.rssi);
    tds3_w_row(card, "signal", v, tds3_col(TH->text));
    if (t.distance_dm) {
        snprintf(v, sizeof(v), "~%u.%u m", (unsigned)(t.distance_dm / 10),
                 (unsigned)(t.distance_dm % 10));
        tds3_w_row(card, "distance", v, tds3_col(TH->text));
    }
    snprintf(v, sizeof(v), "%u", (unsigned)t.seen);
    tds3_w_row(card, "adverts heard", v, tds3_col(TH->text));

    lv_obj_t *raw = tds3_w_card(body, "Raw record", TDS3_IC_FILE);
    snprintf(v, sizeof(v), "0x%02X", (unsigned)t.apple_state);
    tds3_popup_kv(raw, "apple_state", v);
    tds3_popup_kv(raw, "evidence", t.evidence[0] ? t.evidence : "-");

    if (t.separated) {
        note(body, "Away from its owner - a following tracker's state, and a "
                   "left-behind tag's.");
    } else {
        note(body, "Advertising as maintained: it is with its owner, and its "
                   "owner is nearby. Detection only.");
    }
}

void tds3_devices_trackers_open(void)
{
    lv_obj_t *c = tds3_nav_open("Trackers");

    const int n = tds3_model_copy_trackers(s_trk, TDS3_MODEL_TRACKERS);
    if (!n) {
        note(c, "No trackers seen this session.");
        note(c, "Only what the node decodes from the advertisement. Never "
                "guessed from a name.");
        return;
    }

    char sub[56];
    int separated = 0;
    for (int i = 0; i < n; i++) {
        if (s_trk[i].separated) {
            separated++;
        }
    }

    lv_obj_t *sum = tds3_w_card(c, "This session", TDS3_IC_TRACKER);
    snprintf(sub, sizeof(sub), "%d", n);
    tds3_w_row(sum, "trackers seen", sub, tds3_col(TH->text));
    snprintf(sub, sizeof(sub), "%d", separated);
    tds3_w_row(sum, "away from owner", sub,
               tds3_col(separated ? TH->bad : TH->good));

    if (separated) {
        note(sum, "Its owner is not nearby - a following tracker's state, and "
                  "a left-behind tag's. The test is movement: walk a few "
                  "hundred metres and scan again.");
    } else {
        note(sum, "All with their owners. Detection only.");
    }

    for (int pass = 1; pass >= 0; pass--) {
        for (;;) {
            int best = -1;
            for (int i = 0; i < n; i++) {
                if ((int)s_trk[i].separated != pass || s_trk[i].rssi == INT8_MIN) {
                    continue;
                }
                if (best < 0 || s_trk[i].rssi > s_trk[best].rssi) {
                    best = i;
                }
            }
            if (best < 0) {
                break;
            }
            snprintf(sub, sizeof(sub), "%s  %d dBm  %u advert%s",
                     s_trk[best].separated ? "away from owner" : "with owner",
                     (int)s_trk[best].rssi, (unsigned)s_trk[best].seen,
                     s_trk[best].seen == 1 ? "" : "s");
            tds3_w_tile(c, TDS3_IC_TRACKER,
                        s_trk[best].name[0] ? s_trk[best].name
                                            : nr_tracker_kind_name(s_trk[best].kind),
                        sub, tracker_detail, (void *)(intptr_t)best);

            s_trk[best].rssi = INT8_MIN;
        }
    }
}

static tds3_drone_t s_drn[TDS3_MODEL_DRONES];

static const char *drone_ua_name(uint8_t t)
{
    switch (t) {
    case 0:  return "undeclared";
    case 1:  return "aeroplane";
    case 2:  return "multirotor";
    case 3:  return "gyroplane";
    case 4:  return "hybrid VTOL";
    case 5:  return "ornithopter";
    case 6:  return "glider";
    case 7:  return "kite";
    case 8:  return "free balloon";
    case 9:  return "captive balloon";
    case 10: return "airship";
    case 11: return "parachute";
    case 12: return "rocket";
    case 13: return "tethered";
    case 14: return "ground obstacle";
    default: return "other";
    }
}

static void drone_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= TDS3_MODEL_DRONES) {
        return;
    }
    const tds3_drone_t d = s_drn[i];

    lv_obj_t *body = tds3_popup_open(d.uas_id[0] ? d.uas_id : "Remote ID");
    char v[48];

    lv_obj_t *card = tds3_w_card(body, "Aircraft", TDS3_IC_DRONE);
    tds3_popup_kv(card, "UAS id", d.uas_id[0] ? d.uas_id : "-");
    tds3_w_row(card, "type", drone_ua_name(d.ua_type), tds3_col(TH->text));
    tds3_w_row(card, "bearer",
               d.bearer == 1 ? "BLE" : d.bearer == 2 ? "Wi-Fi beacon"
                                                     : "Wi-Fi NAN",
               tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d dBm", (int)d.rssi);
    tds3_w_row(card, "signal", v, tds3_col(TH->text));

    lv_obj_t *pos = tds3_w_card(body, "Position", TDS3_IC_HOME);
    if (d.msg_mask & (1u << 1)) {
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(d.lat_e7 / 10000000),
                 (long)labs(d.lat_e7 % 10000000));
        tds3_w_row(pos, "latitude", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(d.lon_e7 / 10000000),
                 (long)labs(d.lon_e7 % 10000000));
        tds3_w_row(pos, "longitude", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%ld m", (long)d.alt_m);
        tds3_w_row(pos, "altitude", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%d", (int)d.speed);
        tds3_w_row(pos, "speed", v, tds3_col(TH->text));
    } else {
        note(pos, "No LOCATION message received - this broadcast carried "
                  "identity only.");
    }

    if (d.has_op_loc) {
        lv_obj_t *op = tds3_w_card(body, "Operator", TDS3_IC_HOME);
        tds3_popup_kv(op, "operator id", d.op_id[0] ? d.op_id : "-");
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(d.op_lat_e7 / 10000000),
                 (long)labs(d.op_lat_e7 % 10000000));
        tds3_w_row(op, "latitude", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(d.op_lon_e7 / 10000000),
                 (long)labs(d.op_lon_e7 % 10000000));
        tds3_w_row(op, "longitude", v, tds3_col(TH->text));
    }

    lv_obj_t *raw = tds3_w_card(body, "Raw record", TDS3_IC_FILE);
    mac_str(v, sizeof(v), d.addr);
    tds3_popup_kv(raw, "source", v);
    snprintf(v, sizeof(v), "0x%02X", (unsigned)d.msg_mask);
    tds3_popup_kv(raw, "msg_mask", v);
    snprintf(v, sizeof(v), "%u", (unsigned)d.id_type);
    tds3_popup_kv(raw, "id_type", v);
}

void tds3_devices_drones_open(void)
{
    lv_obj_t *c = tds3_nav_open("Drones");

    const int n = tds3_model_copy_drones(s_drn, TDS3_MODEL_DRONES);
    if (!n) {
        note(c, "No Remote ID broadcasts seen this session.");
        note(c, "Decoded from Remote ID. An aircraft that does not broadcast "
                "one does not appear.");
        return;
    }

    char sub[64];
    int with_pos = 0, with_op = 0;
    for (int i = 0; i < n; i++) {
        if (s_drn[i].msg_mask & (1u << 1)) {
            with_pos++;
        }
        if (s_drn[i].has_op_loc) {
            with_op++;
        }
    }

    lv_obj_t *sum = tds3_w_card(c, "This session", TDS3_IC_DRONE);
    snprintf(sub, sizeof(sub), "%d", n);
    tds3_w_row(sum, "aircraft heard", sub, tds3_col(TH->text));
    snprintf(sub, sizeof(sub), "%d of %d", with_pos, n);
    tds3_w_row(sum, "reporting position", sub, tds3_col(TH->text));
    snprintf(sub, sizeof(sub), "%d of %d", with_op, n);
    tds3_w_row(sum, "reporting an operator", sub, tds3_col(TH->text));

    for (int i = 0; i < n; i++) {
        snprintf(sub, sizeof(sub), "%s  %s  %d dBm",
                 drone_ua_name(s_drn[i].ua_type),
                 (s_drn[i].msg_mask & (1u << 1)) ? "position" : "identity only",
                 (int)s_drn[i].rssi);
        tds3_w_tile(c, TDS3_IC_DRONE,
                    s_drn[i].uas_id[0] ? s_drn[i].uas_id : "(no id)",
                    sub, drone_detail, (void *)(intptr_t)i);
    }

    note(c, "Position only when a LOCATION message arrived.");
}

static const char *first_rule(uint16_t rules, bool ap)
{
    const int count = ap ? NR_AP_RULE_COUNT : NR_BLE_RULE_COUNT;
    for (int bit = 0; bit < count; bit++) {
        if (rules & (1u << bit)) {
            return ap ? nr_ap_rule_id(bit) : nr_ble_rule_id(bit);
        }
    }
    return "";
}

static void severity_heading(lv_obj_t *c, int level, int n)
{
    char t[40];
    snprintf(t, sizeof(t), "%s - %d device%s", nr_threat_name((uint8_t)level), n,
             n == 1 ? "" : "s");

    lv_obj_t *l = tds3_w_label(c);
    lv_obj_set_style_text_color(l,
        tds3_col(level >= 3 ? TH->bad : level == 2 ? TH->caution : TH->warn), 0);
    lv_label_set_text(l, t);
}

void tds3_devices_alerts_open(void)
{
    lv_obj_t *c = tds3_nav_open("Alerts");
    if (!scratch_ready()) {
        note(c, "No PSRAM for the list.");
        return;
    }

    const int na = tds3_model_copy_aps(s_aps, TDS3_MODEL_APS);
    const int nb = tds3_model_copy_bles(s_bles, TDS3_MODEL_BLES);

    bool any_scored = false;
    for (int i = 0; i < na && !any_scored; i++) {
        any_scored = s_aps[i].scored;
    }
    for (int i = 0; i < nb && !any_scored; i++) {
        any_scored = s_bles[i].scored;
    }
    if (!any_scored) {
        note(c, "Nothing scored yet. The node decides threat levels.");
        return;
    }

    tds3_counts_t counts;
    tds3_model_counts(&counts);

    lv_obj_t *sum = tds3_w_card(c, "This session", TDS3_IC_ALERT);
    char v[40];
    snprintf(v, sizeof(v), "%u", (unsigned)counts.flagged);
    tds3_w_row(sum, "flagged devices", v,
               tds3_col(counts.flagged ? TH->caution : TH->good));
    tds3_w_row(sum, "worst level", nr_threat_name(counts.worst_threat),
               tds3_col(counts.worst_threat >= 3 ? TH->bad
                      : counts.worst_threat == 2 ? TH->caution
                      : counts.worst_threat == 1 ? TH->warn : TH->good));
    if (tds3_sentinel_hit_count()) {
        snprintf(v, sizeof(v), "%d", tds3_sentinel_hit_count());
        tds3_w_row(sum, "guard dog hits", v, tds3_col(TH->bad));
    }
    if (counts.trackers_separated) {
        snprintf(v, sizeof(v), "%u", (unsigned)counts.trackers_separated);
        tds3_w_row(sum, "trackers away from owner", v, tds3_col(TH->bad));
    }

    char sub[64];
    int shown = 0;

    for (int level = 3; level >= 1; level--) {
        int n = 0;
        for (int i = 0; i < na; i++) {
            if (s_aps[i].scored && s_aps[i].threat_level == level) {
                n++;
            }
        }
        for (int i = 0; i < nb; i++) {
            if (s_bles[i].scored && s_bles[i].threat_level == level) {
                n++;
            }
        }
        if (!n) {
            continue;
        }
        severity_heading(c, level, n);

        for (int i = 0; i < na; i++) {
            if (!s_aps[i].scored || s_aps[i].threat_level != level) {
                continue;
            }
            snprintf(sub, sizeof(sub), "Wi-Fi  %s  %d dBm",
                     first_rule(s_aps[i].rules, true), (int)s_aps[i].rssi);
            tds3_w_tile(c, TDS3_IC_ALERT,
                        s_aps[i].ssid_len ? s_aps[i].ssid : "(hidden)",
                        sub, wifi_detail, (void *)(intptr_t)i);
            shown++;
        }
        for (int i = 0; i < nb; i++) {
            if (!s_bles[i].scored || s_bles[i].threat_level != level) {
                continue;
            }
            snprintf(sub, sizeof(sub), "BLE  %s  %d dBm",
                     first_rule(s_bles[i].rules, false), (int)s_bles[i].rssi);
            tds3_w_tile(c, TDS3_IC_ALERT,
                        s_bles[i].name_len ? s_bles[i].name
                            : (s_bles[i].vendor[0] ? s_bles[i].vendor : "(unnamed)"),
                        sub, ble_detail, (void *)(intptr_t)i);
            shown++;
        }
    }

    if (!shown) {
        note(c, "Nothing flagged. Every scored device this session came back "
                "at threat level none.");
    } else {
        note(c, "Tap any row for the rules that fired and what each one means. "
                "A level always has named findings behind it.");
    }
}

void tds3_devices_menu_open(void)
{
    lv_obj_t *c = tds3_nav_open("Data");

    tds3_counts_t n;
    tds3_model_counts(&n);
    char sub[32];

    snprintf(sub, sizeof(sub), "%u seen", (unsigned)n.aps);
    tds3_w_tile(c, TDS3_IC_WIFI, "Wi-Fi", sub, open_wifi, NULL);
    snprintf(sub, sizeof(sub), "%u seen", (unsigned)n.bles);
    tds3_w_tile(c, TDS3_IC_BLE, "BLE", sub, open_ble, NULL);
    snprintf(sub, sizeof(sub), "%u in use", (unsigned)n.channels_used);
    tds3_w_tile(c, TDS3_IC_SIGNAL, "Channels", sub, open_chan, NULL);
    tds3_w_tile(c, TDS3_IC_CHAIN, "Clusters", "grouped networks", open_clusters, NULL);
    tds3_w_tile(c, TDS3_IC_PRIVACY, "Privacy", "what devices leak", open_privacy, NULL);
    snprintf(sub, sizeof(sub), "%u scans", (unsigned)n.sessions);
    tds3_w_tile(c, TDS3_IC_ROTATE, "Compare scans", sub, open_compare, NULL);
    snprintf(sub, sizeof(sub), "%u seen", (unsigned)n.trackers);
    tds3_w_tile(c, TDS3_IC_TRACKER, "Trackers", sub, open_trackers, NULL);
    snprintf(sub, sizeof(sub), "%u seen", (unsigned)n.drones);
    tds3_w_tile(c, TDS3_IC_DRONE, "Drones", sub, open_drones, NULL);
    if (n.flagged) {
        snprintf(sub, sizeof(sub), "%u flagged, worst %s", (unsigned)n.flagged,
                 nr_threat_name(n.worst_threat));
    } else {
        snprintf(sub, sizeof(sub), "nothing flagged");
    }
    tds3_w_tile(c, TDS3_IC_ALERT, "Alerts", sub, open_alerts, NULL);
}
