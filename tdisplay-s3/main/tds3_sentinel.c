#include "tds3_sentinel.h"
#include "tds3_model.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs.h"

static const char *TAG = "tds3_sent";

#define NVS_NS "sc_sent"

static const struct {
    const char *key;
    const char *label;
} CAT[TDS3_SENT_COUNT] = {
    [TDS3_SENT_PWNAGOTCHI] = { "pwnagotchi", "Pwnagotchi" },
    [TDS3_SENT_MINIGOTCHI] = { "minigotchi", "Minigotchi" },
    [TDS3_SENT_MARAUDER]   = { "marauder",   "ESP32 Marauder" },
    [TDS3_SENT_HAK5]       = { "hak5",       "Hak5 gear" },
    [TDS3_SENT_FLIPPER]    = { "flipper",    "Flipper Zero" },
    [TDS3_SENT_FLOCK]      = { "flock",      "Flock ALPR" },
    [TDS3_SENT_LAW]        = { "law",        "Law enforcement" },
    [TDS3_SENT_DEAUTHER]   = { "deauther",   "WiFi Deauther" },
    [TDS3_SENT_OMG]        = { "omg",        "O.MG cable" },
    [TDS3_SENT_UBERTOOTH]  = { "ubertooth",  "Ubertooth" },
    [TDS3_SENT_WARDRIVER]  = { "wardriver",  "Wardriver" },
    [TDS3_SENT_BETTERCAP]  = { "bettercap",  "Bettercap" },
    [TDS3_SENT_SNIFFCHECK] = { "sniffcheck", "SniffCheck unit" },
    [TDS3_SENT_RAGNAR]     = { "ragnar",     "Ragnar / Bjorn" },
};

const char *tds3_sent_cat_label(int cat)
{
    return (cat >= 0 && cat < TDS3_SENT_COUNT) ? CAT[cat].label : "?";
}

const char *tds3_sent_cat_key(int cat)
{
    return (cat >= 0 && cat < TDS3_SENT_COUNT) ? CAT[cat].key : "?";
}

static bool ci_has(const char *hay, const char *needle_lc)
{
    if (!hay || !*hay) {
        return false;
    }
    const size_t nl = strlen(needle_lc);
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k] && (char)tolower((unsigned char)p[k]) == needle_lc[k]) {
            k++;
        }
        if (k == nl) {
            return true;
        }
    }
    return false;
}

static uint16_t match_haystack(const char *hay)
{
    uint16_t m = 0;
    if (!hay || !*hay) {
        return 0;
    }
    if (ci_has(hay, "pwnagotchi") || ci_has(hay, "pwngrid")) {
        m |= 1u << TDS3_SENT_PWNAGOTCHI;
    }
    if (ci_has(hay, "minigotchi")) {
        m |= 1u << TDS3_SENT_MINIGOTCHI;
    }
    if (ci_has(hay, "marauder")) {
        m |= 1u << TDS3_SENT_MARAUDER;
    }
    if (ci_has(hay, "flipper")) {
        m |= 1u << TDS3_SENT_FLIPPER;
    }

    if (ci_has(hay, "hak5") || ci_has(hay, "wifi pineapple") ||
        ci_has(hay, "wifipineapple") || ci_has(hay, "pineapple_") ||
        ci_has(hay, "bash bunny") || ci_has(hay, "bashbunny") ||
        ci_has(hay, "lan turtle") || ci_has(hay, "shark jack")) {
        m |= 1u << TDS3_SENT_HAK5;
    }

    if (ci_has(hay, "flock safety") || ci_has(hay, "flocksafety")) {
        m |= 1u << TDS3_SENT_FLOCK;
    }
    if (ci_has(hay, "deauth") || ci_has(hay, "spacehuhn")) {
        m |= 1u << TDS3_SENT_DEAUTHER;
    }
    if (ci_has(hay, "o.mg") || ci_has(hay, "omg cable") || ci_has(hay, "ductnut")) {
        m |= 1u << TDS3_SENT_OMG;
    }
    if (ci_has(hay, "ubertooth")) {
        m |= 1u << TDS3_SENT_UBERTOOTH;
    }
    if (ci_has(hay, "wigle") || ci_has(hay, "wardriv")) {
        m |= 1u << TDS3_SENT_WARDRIVER;
    }
    if (ci_has(hay, "bettercap")) {
        m |= 1u << TDS3_SENT_BETTERCAP;
    }
    if (ci_has(hay, "sniffcheck")) {
        m |= 1u << TDS3_SENT_SNIFFCHECK;
    }
    if (ci_has(hay, "ragnar") || ci_has(hay, "bjorn")) {
        m |= 1u << TDS3_SENT_RAGNAR;
    }
    return m;
}

uint16_t tds3_sentinel_match(const char *name, const char *vendor,
                             uint8_t conf[TDS3_SENT_COUNT])
{
    if (conf) {
        memset(conf, TDS3_SENT_CONF_NONE, TDS3_SENT_COUNT);
    }

    const uint16_t high = match_haystack(vendor);
    const uint16_t low = match_haystack(name);

    if (conf) {
        for (int c = 0; c < TDS3_SENT_COUNT; c++) {
            if (high & (1u << c)) {
                conf[c] = TDS3_SENT_CONF_HIGH;
            } else if (low & (1u << c)) {
                conf[c] = TDS3_SENT_CONF_LOW;
            }
        }
    }
    return (uint16_t)(high | low);
}

static bool s_armed;
static uint16_t s_mask = TDS3_SENT_MASK_ALL;
static tds3_watch_t s_watch[TDS3_WATCH_MAX];
static uint8_t s_nwatch;
static tds3_hit_t s_hits[TDS3_HITS_MAX];
static uint8_t s_nhits;
static uint8_t s_read;

static void store(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_set_u16(h, "mask", s_mask);
    nvs_set_u8(h, "armed", s_armed ? 1 : 0);
    nvs_set_blob(h, "watch", s_watch, (size_t)s_nwatch * sizeof(s_watch[0]));
    nvs_commit(h);
    nvs_close(h);
}

esp_err_t tds3_sentinel_init(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u16(h, "mask", &s_mask);
        uint8_t a = 0;
        nvs_get_u8(h, "armed", &a);
        s_armed = a != 0;

        size_t len = sizeof(s_watch);
        if (nvs_get_blob(h, "watch", s_watch, &len) == ESP_OK) {
            s_nwatch = (uint8_t)(len / sizeof(s_watch[0]));
        }
        nvs_close(h);
    }

    s_mask &= TDS3_SENT_MASK_ALL;

    ESP_LOGI(TAG, "guard dog: %s, %u signatures on, %u watched",
             s_armed ? "armed" : "disarmed",
             (unsigned)__builtin_popcount(s_mask), (unsigned)s_nwatch);
    return ESP_OK;
}

bool tds3_sentinel_armed(void)
{
    return s_armed;
}

void tds3_sentinel_set_armed(bool on)
{
    s_armed = on;
    store();
}

uint16_t tds3_sentinel_mask(void)
{
    return s_mask;
}

void tds3_sentinel_set_mask(uint16_t mask)
{
    s_mask = mask & TDS3_SENT_MASK_ALL;
    store();
}

int tds3_sentinel_watch_count(void)
{
    return s_nwatch;
}

const tds3_watch_t *tds3_sentinel_watch_at(int i)
{
    return (i >= 0 && i < s_nwatch) ? &s_watch[i] : NULL;
}

esp_err_t tds3_sentinel_watch_add(const uint8_t mac[6], uint8_t pref_len,
                                  const char *name)
{
    if (s_nwatch >= TDS3_WATCH_MAX) {
        return ESP_ERR_NO_MEM;
    }
    if (pref_len < 1 || pref_len > 6) {
        return ESP_ERR_INVALID_ARG;
    }

    tds3_watch_t *w = &s_watch[s_nwatch];
    memset(w, 0, sizeof(*w));
    memcpy(w->mac, mac, 6);
    w->pref_len = pref_len;
    snprintf(w->name, sizeof(w->name), "%s", (name && name[0]) ? name : "flagged");
    s_nwatch++;
    store();
    return ESP_OK;
}

void tds3_sentinel_watch_remove(int i)
{
    if (i < 0 || i >= s_nwatch) {
        return;
    }
    memmove(&s_watch[i], &s_watch[i + 1],
            (size_t)(s_nwatch - i - 1) * sizeof(s_watch[0]));
    s_nwatch--;
    store();
}

int tds3_sentinel_hit_count(void)
{
    return s_nhits;
}

const tds3_hit_t *tds3_sentinel_hit_at(int i)
{
    return (i >= 0 && i < s_nhits) ? &s_hits[i] : NULL;
}

void tds3_sentinel_hits_clear(void)
{
    s_nhits = 0;
    s_read = 0;
}

int tds3_sentinel_unread(void)
{
    return s_nhits > s_read ? s_nhits - s_read : 0;
}

void tds3_sentinel_mark_read(void)
{
    s_read = s_nhits;
}

static int find_hit(const uint8_t mac[6], uint8_t cat)
{
    for (int i = 0; i < s_nhits; i++) {
        if (s_hits[i].cat == cat && memcmp(s_hits[i].mac, mac, 6) == 0) {
            return i;
        }
    }
    return -1;
}

static void note_hit(const uint8_t mac[6], uint8_t cat, uint8_t conf, bool is_ble,
                     int8_t rssi, const char *name, const char *evidence)
{
    const int at = find_hit(mac, cat);
    if (at >= 0) {

        s_hits[at].seen++;
        if (rssi > s_hits[at].rssi) {
            s_hits[at].rssi = rssi;
        }
        if (conf > s_hits[at].conf) {
            s_hits[at].conf = conf;
        }
        return;
    }
    if (s_nhits >= TDS3_HITS_MAX) {

        return;
    }

    tds3_hit_t *h = &s_hits[s_nhits++];
    memset(h, 0, sizeof(*h));
    memcpy(h->mac, mac, 6);
    h->cat = cat;
    h->conf = conf;
    h->is_ble = is_ble ? 1 : 0;
    h->rssi = rssi;
    h->seen = 1;
    h->uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
    snprintf(h->name, sizeof(h->name), "%s", name && name[0] ? name : "(unnamed)");
    snprintf(h->evidence, sizeof(h->evidence), "%s", evidence ? evidence : "");

    ESP_LOGW(TAG, "hit: %s %02X:%02X:%02X:%02X:%02X:%02X \"%s\" (%s)",
             cat == 0xFF ? "watchlist" : tds3_sent_cat_key(cat),
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
             h->name, conf == TDS3_SENT_CONF_HIGH ? "vendor" : "name");
}

static bool watch_check(const uint8_t mac[6], bool is_ble, int8_t rssi,
                        const char *name)
{
    for (int i = 0; i < s_nwatch; i++) {
        if (memcmp(s_watch[i].mac, mac, s_watch[i].pref_len) != 0) {
            continue;
        }
        char ev[32];
        snprintf(ev, sizeof(ev), "%s you flagged",
                 s_watch[i].pref_len >= 6 ? "device" : "vendor prefix");
        note_hit(mac, 0xFF, TDS3_SENT_CONF_HIGH, is_ble, rssi,
                 s_watch[i].name[0] ? s_watch[i].name : name, ev);
        return true;
    }
    return false;
}

static void check_one(const uint8_t mac[6], bool is_ble, int8_t rssi,
                      const char *name, const char *vendor)
{
    watch_check(mac, is_ble, rssi, name);

    uint8_t conf[TDS3_SENT_COUNT];
    const uint16_t m = tds3_sentinel_match(name, vendor, conf);
    if (!m) {
        return;
    }

    for (int c = 0; c < TDS3_SENT_COUNT; c++) {
        if (!(m & (1u << c)) || !(s_mask & (1u << c))) {
            continue;
        }

        char ev[32];
        snprintf(ev, sizeof(ev), "matched %s",
                 conf[c] == TDS3_SENT_CONF_HIGH ? "vendor" : "broadcast name");
        note_hit(mac, (uint8_t)c, conf[c], is_ble, rssi, name, ev);
    }
}

EXT_RAM_BSS_ATTR static tds3_ap_t  s_sweep_aps[TDS3_MODEL_APS];
EXT_RAM_BSS_ATTR static tds3_ble_t s_sweep_bles[TDS3_MODEL_BLES];

void tds3_sentinel_scan(void)
{
    tds3_ap_t *aps = s_sweep_aps;
    tds3_ble_t *bles = s_sweep_bles;

    const int na = tds3_model_copy_aps(aps, TDS3_MODEL_APS);
    for (int i = 0; i < na; i++) {
        check_one(aps[i].bssid, false, aps[i].rssi,
                  aps[i].ssid_len ? aps[i].ssid : "", aps[i].vendor);
    }

    const int nb = tds3_model_copy_bles(bles, TDS3_MODEL_BLES);
    for (int i = 0; i < nb; i++) {
        check_one(bles[i].addr, true, bles[i].rssi,
                  bles[i].name_len ? bles[i].name : "", bles[i].vendor);
    }
}
