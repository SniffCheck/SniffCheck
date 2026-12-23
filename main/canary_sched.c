#include "canary_sched.h"
#include "canary.h"
#include "canary_assoc.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "wifi_owner.h"
#include <string.h>

static const char *TAG = "canary_sch";

typedef struct {
    uint8_t bssid[6];
    int64_t tested_us;
} tested_t;

static EXT_RAM_BSS_ATTR tested_t s_tested[CANARY_SCHED_TRACKED];
static uint8_t   s_tested_n;
static uint16_t  s_runs;
static const char *s_note = "not run yet";

static bool s_boot_scan_done;

void canary_sched_init(void)
{
    memset(s_tested, 0, sizeof(s_tested));
    s_tested_n = 0;
    s_runs = 0;
    s_note = "not run yet";
    s_boot_scan_done = false;
}

void canary_sched_reset(void)
{
    memset(s_tested, 0, sizeof(s_tested));
    s_tested_n = 0;
    s_note = "cooldowns cleared";
    ESP_LOGI(TAG, "cooldown table cleared");
}

uint16_t canary_sched_runs(void) { return s_runs; }

uint16_t canary_sched_remaining(void)
{
    return (s_runs >= CANARY_SCHED_MAX_PER_BOOT)
         ? 0 : (uint16_t)(CANARY_SCHED_MAX_PER_BOOT - s_runs);
}

const char *canary_sched_last_note(void) { return s_note; }

static bool in_cooldown(const uint8_t bssid[6], int64_t now)
{
    const int64_t window = (int64_t)CANARY_SCHED_COOLDOWN_MIN * 60 * 1000000LL;
    for (uint8_t i = 0; i < s_tested_n; i++) {
        if (memcmp(s_tested[i].bssid, bssid, 6) == 0)
            return (now - s_tested[i].tested_us) < window;
    }
    return false;
}

static void mark_tested(const uint8_t bssid[6], int64_t now)
{
    for (uint8_t i = 0; i < s_tested_n; i++) {
        if (memcmp(s_tested[i].bssid, bssid, 6) == 0) {
            s_tested[i].tested_us = now;
            return;
        }
    }
    if (s_tested_n < CANARY_SCHED_TRACKED) {
        memcpy(s_tested[s_tested_n].bssid, bssid, 6);
        s_tested[s_tested_n].tested_us = now;
        s_tested_n++;
        return;
    }

    uint8_t oldest = 0;
    for (uint8_t i = 1; i < s_tested_n; i++)
        if (s_tested[i].tested_us < s_tested[oldest].tested_us) oldest = i;
    memcpy(s_tested[oldest].bssid, bssid, 6);
    s_tested[oldest].tested_us = now;
}

bool canary_sched_would_pick(const ap_score_t *scores, uint16_t count,
                             canary_target_t *out)
{
    if (!scores || count == 0 || !out) { s_note = "no scan results"; return false; }

    const int64_t now = esp_timer_get_time();
    const ap_score_t *best = NULL;
    unsigned open_seen = 0, cooling = 0;

    for (uint16_t i = 0; i < count; i++) {
        const ap_score_t *ap = &scores[i];
        canary_target_t t = {0};
        memcpy(t.bssid, ap->bssid, 6);
        snprintf(t.ssid, sizeof(t.ssid), "%s", ap->ssid);
        t.channel  = ap->channel;
        t.band_5g  = ap->band_5g;
        t.authmode = (uint32_t)ap->auth;

        if (!canary_target_is_open(&t)) continue;
        open_seen++;
        if (canary_eligible(&t, CANARY_LAUNCH_AUTO, false) != CANARY_ELIGIBLE) continue;
        if (in_cooldown(ap->bssid, now)) { cooling++; continue; }
        if (!best || ap->rssi > best->rssi) best = ap;
    }

    if (!best) {
        if (!open_seen)              s_note = "no open networks here";
        else if (!canary_is_enabled()) s_note = "Canary is off";
        else if (!canary_auto_is_enabled()) s_note = "auto testing is off";
        else if (cooling)            s_note = "every open network is in cooldown";
        else                         s_note = "no open network is eligible";
        return false;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->bssid, best->bssid, 6);
    snprintf(out->ssid, sizeof(out->ssid), "%s", best->ssid);
    out->channel  = best->channel;
    out->band_5g  = best->band_5g;
    out->authmode = (uint32_t)best->auth;
    s_note = "would run";
    return true;
}

bool canary_sched_after_scan(const ap_score_t *scores, uint16_t count)
{

    if (!canary_is_enabled()) { s_note = "Canary is off"; return false; }

    if (!canary_auto_is_enabled()) { s_note = "auto testing is off"; return false; }

    if (!s_boot_scan_done) {
        s_boot_scan_done = true;
        s_note = "skipped the boot scan";
        ESP_LOGI(TAG, "armed, but not on the first scan after boot");
        return false;
    }

    if (canary_state() != CANARY_IDLE) { s_note = "a session is already live"; return false; }
    if (wifi_owner_current() != WIFI_OWNER_SCANNER) {
        s_note = "the radio is busy";
        return false;
    }
    if (s_runs >= CANARY_SCHED_MAX_PER_BOOT) {
        s_note = "run limit reached for this boot";
        return false;
    }
    if (!scores || count == 0) { s_note = "no scan results"; return false; }

    canary_target_t t = {0};
    if (!canary_sched_would_pick(scores, count, &t)) return false;

    ESP_LOGW(TAG, "auto run %u/%u: \"%s\" %02X:%02X:%02X:%02X:%02X:%02X ch=%u",
             (unsigned)(s_runs + 1), (unsigned)CANARY_SCHED_MAX_PER_BOOT,
             t.ssid[0] ? t.ssid : "<hidden>",
             t.bssid[0], t.bssid[1], t.bssid[2], t.bssid[3], t.bssid[4], t.bssid[5],
             (unsigned)t.channel);

    mark_tested(t.bssid, esp_timer_get_time());
    s_runs++;

    esp_err_t r = canary_enter(&t, CANARY_LAUNCH_AUTO, 3000);
    if (r != ESP_OK) {
        s_note = "could not start (radio or policy)";
        ESP_LOGW(TAG, "auto enter refused: %s", esp_err_to_name(r));
        return false;
    }

    r = canary_associate(20000);
    if (r == ESP_OK) {
        s_note = "joined";

    } else {
        s_note = "could not join";
    }

    canary_exit(r == ESP_OK ? CANARY_END_DONE : CANARY_END_JOIN_FAILED);
    return true;
}
