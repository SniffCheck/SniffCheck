#include "freertos/FreeRTOS.h"
#include "sc_nvs.h"
#include "wifi_owner.h"
#include "sc_motion.h"
#include "sc_tour.h"
#include "sc_summary_cfg.h"
#include "canary.h"
#include "canary_assoc.h"
#include "canary_sched.h"
#include "canary_seen.h"
#include "canary_tests.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_heap_caps.h"
#include "esp_chip_info.h"
#include "esp_attr.h"
#include "sdkconfig.h"
#if CONFIG_SPIRAM
#include "esp_psram.h"
#endif
#include <string.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

#include "led.h"
#include "display.h"

#include "sniffcheck_safe_lg.h"
#include "sc_profile.h"
#include "sc_input.h"
#include "sc_views.h"
#include "sc_adv_ui.h"
#include "sc_board.h"
#include "usb_console.h"
#include "session_replay.h"
#include "wifi_scanner.h"
#include "eui_db.h"
#include "wifi_sniffer.h"
#include "probe_req_log.h"
#include "flock_detect.h"
#include "public_safety_detect.h"
#include "medical_responder_detect.h"
#include "sta_tracker.h"
#include "wifi_csi_probe.h"
#include "seq_analyzer.h"
#include "ie_signature.h"
#include "anqp_analyzer.h"
#include "probe_frame_ring.h"
#include "ble_adv_ring.h"
#include "analyzer.h"
#include "physical_device_cluster.h"
#include "ble_scanner.h"
#include "apple_continuity.h"
#include "ble_advise.h"
#include "vetter.h"
#include "capture_ring.h"
#include "sd_store.h"
#include "env_learn.h"
#include "device_identity.h"
#include "sc_compare.h"
#include "passive_correlation.h"
#include "tracker_sound.h"
#include "capture_writer.h"
#include "pcap_capture.h"
#include "download_mode.h"
#include "app_settings.h"
#include "self_test.h"
#include "virtual_pup.h"
#include "virtual_pup_walk.h"
#include "ui_activity.h"
#include "pup_trophy.h"
#if SC_PLATFORM_CYD
#include "sc_gps.h"
#include "sc_batt.h"
#endif
#if SC_ON_PLATFORM
#include "wsc5_survey.h"
#include "wifi_mesh.h"
extern const sc_page_t *sc_adv_survey_report_page(void);
#endif
#include "pup_trophy_icons.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "qrcode.h"

#define SPI_HOST       SPI2_HOST
#define PIN_MOSI       SC_PIN_MOSI
#define PIN_MISO       SC_PIN_MISO
#define PIN_SCK        SC_PIN_SCK

#define SNIFF_DWELL_MS 600

#define WIFI_STAGE_MS  1500
#define BLE_STAGE_MS   1500
#define SCORE_STAGE_MS 1500

#define WIFI_ADV_MAX_MS   60000

#define WIFI_ADV_ACTIVE_SWEEPS  4
#define BLE_ADV_SCAN_MS   30000

#define WIFI_UI_MAX_APS   32

#define PIN_BOOT            28
#define LONG_HOLD_MS        1500
#define DOUBLE_CLICK_GAP_MS 450

#define SCREENSAVER_MS      45000
#define LOGO_HOLD_FRAME     9

#define CFG_NS "uicfg"

static const char *TAG = "sc_adv";

static SemaphoreHandle_t s_state_mutex;

typedef enum {
    RESULT_SRC_LIVE = 0,
    RESULT_SRC_SESSION,
} sc_result_source_t;

static sc_result_source_t s_result_src;
static char               s_result_src_id[SD_SESSION_ID_MAX];

static EXT_RAM_BSS_ATTR ap_score_t    s_play_scores[ANALYZER_MAX_APS];
static EXT_RAM_BSS_ATTR ble_results_t s_play_ble;
static uint16_t                       s_play_count;
static replay_stats_t                 s_play_stats;

static EXT_RAM_BSS_ATTR ap_score_t      s_scores[ANALYZER_MAX_APS];
static uint16_t        s_score_count = 0;
static EXT_RAM_BSS_ATTR ble_results_t   s_ble;
static uint8_t         s_n_2g   = 0;
static uint8_t         s_n_5g   = 0;
static bool            s_scan_valid   = false;
static uint16_t        s_capture_scan_idx = 0;

static volatile bool   s_regular_scan_override = false;

static volatile bool   s_tour_resume = false;

static volatile bool   s_tour_scan_quick = false;

static bool            s_sleep_enabled = false;

#define TOUR_SCAN_DWELL_MS  45
#define TOUR_SCAN_BLE_MS    2000

typedef enum {
    ADVISOR_MODE_LITE = 0,
    ADVISOR_MODE_ADV  = 1,
} advisor_mode_t;

static const uint8_t s_brightness_steps[] = {25, 50, 75, 100};
#define BRIGHTNESS_STEPS_COUNT (sizeof(s_brightness_steps) / sizeof(s_brightness_steps[0]))

#define SC_ADV_UI_ENABLED 1

#define SC_TOUCH_TASK_ENABLED 1

static advisor_mode_t s_advisor_mode = ADVISOR_MODE_ADV;
static uint8_t        s_screen_brightness_idx = BRIGHTNESS_STEPS_COUNT - 1;
static bool           s_led_enabled = true;

static bool           s_auto_ap_enabled = false;

static bool           s_boot_scan_enabled = true;

static int8_t         s_tour_at_boot = -1;

static ui_theme_mode_t s_theme_mode = UI_THEME_LIGHT;

typedef enum {
    UI_MODE_MAIN = 0,
    UI_MODE_SCANNING,
    UI_MODE_ENV_SUMMARY,
    UI_MODE_PUP,

    UI_MODE_PUP_INTERACT,
    UI_MODE_PUP_DIG,
    UI_MODE_PUP_TROPHIES,
    UI_MODE_PUP_TROPHY_DETAIL,
    UI_MODE_OPTIONS,

    UI_MODE_CREDITS,
    UI_MODE_WIFI_LIST,
    UI_MODE_BLE_LIST,
    UI_MODE_DETAILS_WIFI,
    UI_MODE_DETAILS_BLE,
    UI_MODE_BLE_CLASSES,
    UI_MODE_PROBE_LOG,
    UI_MODE_SEQ_LINK,
    UI_MODE_IE_SIG,
    UI_MODE_ANQP_LEAK,

    UI_MODE_PROBE_EXPLORE,
    UI_MODE_PROBE_DIG,

    UI_MODE_BLE_EXPLORE,
    UI_MODE_BLE_DIG,
    UI_MODE_DOWNLOAD_CONFIRM,
    UI_MODE_DOWNLOAD_ACTIVE,
    UI_MODE_WALK,

    UI_MODE_LEARN_CONFIRM,
    UI_MODE_LEARN_WAIT,

    UI_MODE_SCAN_PICK,

    UI_MODE_DATA_VIEW,

    UI_MODE_ADV,

    UI_MODE_MENU,
} ui_mode_t;

static ui_mode_t s_ui_mode = UI_MODE_MAIN;

static volatile bool s_anim_dig = false;
static uint8_t   s_results_pane = 0;
static uint8_t   s_main_sel = 0;
static uint8_t   s_dl_sel = 0;
static uint32_t  s_boot_count = 0;
static uint8_t   s_credit_index = 0;
static uint16_t  s_wifi_index = 1;
static uint16_t  s_ble_index  = 1;

#define BLE_CLASS_FILTER_NONE     0x00
#define BLE_CLASS_FILTER_UNKNOWN  0xFF
static uint8_t   s_ble_class_filter = BLE_CLASS_FILTER_NONE;

static uint8_t   s_details_page  = 0;
static uint8_t   s_details_total = 1;

typedef enum { EXP_PROBE = 0, EXP_SEQ, EXP_IE, EXP_ANQP } explore_panel_t;
static explore_panel_t s_explore_panel  = EXP_PROBE;
static uint16_t        s_explore_cursor = 0;
static uint16_t        s_dig_frame      = 0;

static uint16_t        s_ble_explore_cursor = 0;
static uint16_t        s_ble_dig_frame      = 0;

static uint16_t        s_trophy_cursor      = 0;

static uint8_t   s_dl_last_drawn_state = 0xFF;

static uint8_t   s_dl_last_drawn_joined = 0xFF;

static volatile bool s_rescan_after_dl = false;

static volatile bool s_web_ap_relaunch = false;

static volatile bool s_force_rescan = false;

enum { SM_WIFI = 1, SM_BLE = 2, SM_SDR = 4, SM_154 = 8, SM_DEEP = 16 };
#define SM_LOCAL  (SM_WIFI | SM_BLE)
#define SM_RADIOS (SM_SDR | SM_154)
#define SC_PRESETS 3
static uint8_t s_scan_mask = SM_LOCAL;
static uint8_t s_preset[SC_PRESETS];
static bool    s_boot_ask;

static void scan_cfg_save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open("sccfg", NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_u8(h, "smask", s_scan_mask);
    nvs_set_u8(h, "boot_ask", s_boot_ask);
    nvs_set_blob(h, "spre", s_preset, sizeof(s_preset));
    nvs_commit(h); nvs_close(h);
}

static void scan_cfg_load(void)
{
    nvs_handle_t h; uint8_t v;
    if (sc_nvs_open("sccfg", NVS_READONLY, &h) != ESP_OK) return;
    if (nvs_get_u8(h, "smask", &v) == ESP_OK && v) s_scan_mask = v;
    if (nvs_get_u8(h, "boot_ask", &v) == ESP_OK) s_boot_ask = v != 0;
    size_t n = sizeof(s_preset);
    nvs_get_blob(h, "spre", s_preset, &n);
    nvs_close(h);
}

#define REDACT_PLACES 8
static char s_redact_place[REDACT_PLACES][ENV_LABEL_MAX];

static size_t redact_tok(const char *p, const char *name)
{
    if (!name || name[0] == 0 || name[0] == '<' || name[1] == 0) return 0;
    if (strncmp(p, "WIFI ", 5) == 0) return 0;

    for (int i = 0; i < UI_THEME_COUNT; i++)
        if (strcmp(p, display_theme_name((ui_theme_mode_t)i)) == 0) return 0;
    size_t k = 0;
    while (name[k] && p[k] && p[k] == name[k]) k++;
    if (name[k] == 0 || (k >= 4 && (p[k] == 0 || p[k] == '.' || p[k] == '~' || p[k] == ' '))) {
        while (p[k] == '.' || p[k] == '~') k++;
        return k;
    }
    return 0;
}

static size_t redact_match(const char *p)
{
    size_t best = 0, k;
    if ((k = redact_tok(p, download_mode_get_ssid())) > best) best = k;
    if ((k = redact_tok(p, download_mode_get_passphrase())) > best) best = k;
    for (uint16_t i = 0; i < s_score_count; i++)
        if ((k = redact_tok(p, s_scores[i].ssid)) > best) best = k;
    uint16_t sn = wifi_sniffer_bssid_count();
    for (uint16_t i = 0; i < sn; i++) {
        const sniffer_rec_t *r = wifi_sniffer_at(i);
        if (r && (k = redact_tok(p, r->ssid)) > best) best = k;
    }
    for (uint16_t i = 0; i < s_ble.count; i++)
        if ((k = redact_tok(p, s_ble.devices[i].name)) > best) best = k;
    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (e && (k = redact_tok(p, e->ssid)) > best) best = k;
    }
    for (int i = 0; i < REDACT_PLACES; i++)
        if ((k = redact_tok(p, s_redact_place[i])) > best) best = k;
    return best;
}

static void redact_refresh_places(void)
{
    static env_entry_t e[REDACT_PLACES];
    memset(s_redact_place, 0, sizeof(s_redact_place));
    int n = env_learn_list(e, REDACT_PLACES);
    for (int i = 0; i < n; i++) strlcpy(s_redact_place[i], e[i].label, sizeof(s_redact_place[i]));
}

static const char *scan_mask_desc(uint8_t m, char *buf, size_t n)
{
    if ((m & (SM_LOCAL | SM_RADIOS)) == (SM_LOCAL | SM_RADIOS)) {
        snprintf(buf, n, "All radios%s", (m & SM_DEEP) ? ", deep" : "");
        return buf;
    }
    snprintf(buf, n, "%s%s%s%s%s",
             (m & SM_WIFI) ? "WiFi " : "", (m & SM_BLE) ? "BLE " : "",
             (m & SM_SDR) ? "SDR " : "", (m & SM_154) ? "Zigbee " : "",
             (m & SM_DEEP) ? "deep" : "");
    size_t l = strlen(buf);
    while (l && buf[l - 1] == ' ') buf[--l] = 0;
    if (!l) snprintf(buf, n, "nothing");
    return buf;
}

static volatile bool     s_capture_after_dl = false;
static volatile uint8_t  s_capture_kind = 0;
static volatile uint8_t  s_capture_channel = 6;
static volatile uint16_t s_capture_secs = 5;
static TaskHandle_t      s_capture_task_handle = NULL;

static uint8_t           s_pcap_channels[PCAP_MAX_CHANNELS];
static uint8_t           s_pcap_channel_count = 0;

static volatile bool s_walk_requested = false;
static volatile bool s_walk_after_dl = false;
static volatile bool s_walk_end_requested = false;

#define LEARN_MAX_SCANS      8
#define LEARN_MOVE_SECONDS   20

static struct {
    bool     active;
    bool     reposition;
    bool     fresh;
    uint8_t  want;
    uint8_t  done;
    uint16_t countdown;
    char     name[ENV_LABEL_MAX];
} s_learn;

static volatile bool s_learn_after_dl = false;
#define WALK_MAX_SEC      (30 * 60)

#define WALK_BLE_WINDOW_MS 3000

#define WIFI_WARDRIVE_5G_EVERY 4

static bool icontains(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               (char)tolower((unsigned char)h[i]) == (char)tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static uint8_t env_threat_level(void);

static const char *lite_rf_threat_status(void)
{
    bool banned = false;
    bool pwnagotchi = false;
    bool evil_twin = false;
    bool attack_tool = false;
    bool deauth = false;
    bool lost_tracker = false;
    bool surveillance = false;

    for (uint16_t i = 0; i < s_score_count; i++) {
        const ap_score_t *ap = &s_scores[i];
        if (ap->eui_flags & EUI_FLAG_KNOWN_MALICIOUS) banned = true;
        if (ap->pwnagotchi ||
            icontains(ap->ssid, "Pwnagotchi") || icontains(ap->vendor, "Pwnagotchi")) pwnagotchi = true;
        if (ap->deauth_flood) deauth = true;

        if (ap->eui_flags & EUI_FLAG_INVESTIGATION) attack_tool = true;

        if (ap->twin_detected || ap->open_clone || ap->karma_suspect) evil_twin = true;

        if ((ap->eui_flags & EUI_FLAG_SURVEILLANCE) ||
            ap->device_class == EUI_CLASS_SURVEILLANCE_CAM ||
            icontains(ap->ssid, "hikvision") || icontains(ap->ssid, "dahua") ||
            icontains(ap->ssid, "reolink")   || icontains(ap->ssid, "wyzecam") ||
            icontains(ap->ssid, "eufycam")   || icontains(ap->ssid, "amcrest") ||
            icontains(ap->ssid, "lorex")     || icontains(ap->ssid, "arlo")) {
            surveillance = true;
        }
    }

    for (uint16_t i = 0; i < s_ble.count; i++) {
        const ble_device_t *d = &s_ble.devices[i];
        uint16_t flags = d->eui_flags | d->bt_company_flags | d->mfg_rule_flags
                       | d->uuid128_flags | d->name_rule_flags;
        const char *vendor = d->vendor[0] ? d->vendor : d->company_name;
        const char *name = d->name;

        if (flags & EUI_FLAG_KNOWN_MALICIOUS) banned = true;
        if (icontains(vendor, "Pwnagotchi") || icontains(name, "Pwnagotchi")) pwnagotchi = true;

        if ((flags & EUI_FLAG_INVESTIGATION) ||
            d->uuid128_class == EUI_CLASS_INVESTIGATION ||
            d->name_rule_class == EUI_CLASS_INVESTIGATION ||
            icontains(vendor, "Hak5") || icontains(name, "Pineapple") ||
            icontains(name, "Flipper") || icontains(name, "Marauder") ||
            icontains(name, "Bjorn") || icontains(name, "Biscuit")) {
            attack_tool = true;
        }

        if (d->is_airtag || d->apple_subtype == APPLE_SUB_FIND_MY_SEP) lost_tracker = true;
        if (flags & EUI_FLAG_SURVEILLANCE) surveillance = true;
    }

    if (sta_tracker_camera_count() > 0) surveillance = true;

    if (banned) return "RF Threat: Banned Device";
    if (pwnagotchi) return "RF Threat: Pwnagotchi";
    if (deauth) return "RF Threat: Deauth Flood";
    if (evil_twin) return "RF Threat: Evil Twin";
    if (attack_tool) return "RF Threat: Attack Tool";

    if (lost_tracker) return "Watch: Lost Tracker";

    if (surveillance) return "Watch: Camera Device";
    if (flock_detect_distinct() > 0) return "Watch: Possible Flock";

    switch (env_threat_level()) {
    case THREAT_HIGH:   return "RF Threat: See Results";
    case THREAT_MEDIUM: return "Caution: See Results";
    default:            return "No RF Threats Detected";
    }
}

static uint16_t lite_best_index(void)
{
    if (s_score_count == 0) return 1;
    for (uint16_t i = 0; i < s_score_count; i++) {
        const ap_score_t *ap = &s_scores[i];
        if (ap->suppressed) continue;
        if (ap->threat_level < THREAT_MEDIUM) return (uint16_t)(i + 1);
    }
    return 1;
}

static uint16_t wifi_disp_count(void)
{
    return (s_score_count < WIFI_UI_MAX_APS) ? s_score_count : WIFI_UI_MAX_APS;
}

static uint16_t lite_next_index(uint16_t current_1based)
{
    uint16_t n = wifi_disp_count();
    if (n == 0) return 1;

    if (current_1based == 0 || current_1based > n) {
        return lite_best_index();
    }

    return (uint16_t)(current_1based % n) + 1;
}

static uint8_t s_led_r, s_led_g, s_led_b, s_led_bri;

static void led_apply(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness)
{
    s_led_r = r; s_led_g = g; s_led_b = b; s_led_bri = brightness;
    if (!s_led_enabled) {
        led_off();
        return;
    }
    led_set(r, g, b, brightness);
}

static void led_reassert(void)
{
    led_apply(s_led_r, s_led_g, s_led_b, s_led_bri);
}

static volatile bool s_led_sd_dirty;

static void led_post_blit_guard(void)
{
    if (!s_led_enabled) {
        led_off();
        s_led_sd_dirty = false;
    } else if (s_led_sd_dirty) {
        s_led_sd_dirty = false;
        led_reassert();
    }
}

static void sd_post_write_guard(void)
{
#if !SC_LED_ON_SPI_BUS

#else
    s_led_sd_dirty = true;
#endif
}

static sd_session_summary_t s_archive_sum;

static void archive_session_note(uint16_t wifi_n, uint16_t ble_n,
                                 uint16_t trackers, uint8_t worst_threat,
                                 uint16_t scans)
{
    s_archive_sum.wifi_aps     = wifi_n;
    s_archive_sum.ble_devices  = ble_n;
    s_archive_sum.trackers     = trackers;
    s_archive_sum.scans        = scans;
    if (worst_threat > s_archive_sum.worst_threat)
        s_archive_sum.worst_threat = worst_threat;

    env_status_t env;
    env_learn_status(&env);
    if (env.label[0])
        snprintf(s_archive_sum.env_label, sizeof(s_archive_sum.env_label), "%s", env.label);

    sd_store_session_summary(&s_archive_sum);
}

static void archive_session_finish(const char *reason)
{
    sd_store_session_summary(&s_archive_sum);
    sd_store_session_close(reason);
}

static uint8_t s_archive_seg;

static bool archive_rotate(const char *kind, const char *end_reason,
                           char *id_out, size_t id_sz)
{
    if (id_out && id_sz) id_out[0] = '\0';
    if (!sd_store_ok()) return false;

    archive_session_finish(end_reason);

    const char *tag = "c";
    if (kind && strcmp(kind, "learn_env") == 0) tag = "env";
    else if (kind && strcmp(kind, "walk") == 0) tag = "walk";

    char id[SD_SESSION_ID_MAX];
    snprintf(id, sizeof(id), "%s-%s%u", capture_writer_session_id(), tag,
             (unsigned)(++s_archive_seg));

    if (sd_store_session_open(id, kind, capture_writer_fw_version(),
                              capture_writer_schema_version()) != ESP_OK) {
        ESP_LOGW(TAG, "archive: could not open %s segment %s", kind, id);
        return false;
    }
    memset(&s_archive_sum, 0, sizeof(s_archive_sum));

    capture_emit_header();
    capture_emit_codebook();
    sd_store_session_mark_preamble_end();

    if (id_out && id_sz) snprintf(id_out, id_sz, "%s", id);
    return true;
}

static void led_for_verdict(uint8_t verdict)
{
    switch (verdict) {
    case VERDICT_GREEN:  led_apply(  0, 200,  83, 8); break;
    case VERDICT_YELLOW: led_apply(255, 214,   0, 8); break;
    case VERDICT_ORANGE: led_apply(255, 109,   0, 8); break;
    default:             led_apply(213,   0,   0, 4); break;
    }
}

static void dl_assert_led_locked(void)
{
    led_apply(0, 0, 255, 8);
}

static void boot_assert_led(void)
{
    led_apply(128, 0, 128, 8);
}

static void settings_apply(void)
{

    display_theme_set(s_theme_mode);

    if (s_screen_brightness_idx >= BRIGHTNESS_STEPS_COUNT) {
        s_screen_brightness_idx = BRIGHTNESS_STEPS_COUNT - 1;
    }
    display_set_brightness_percent(s_brightness_steps[s_screen_brightness_idx]);
    if (!s_led_enabled) {
        led_off();
    }
}

static void led_state_preload(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    uint8_t led = s_led_enabled ? 1 : 0;
    if (nvs_get_u8(h, "led_en", &led) == ESP_OK) {
        s_led_enabled = (led != 0);
    }
    nvs_close(h);
}

static void settings_load(void)
{
    nvs_handle_t h;
    esp_err_t err = sc_nvs_open(CFG_NS, NVS_READONLY, &h);
    if (err != ESP_OK) {
        settings_apply();
        return;
    }

    uint8_t mode = (uint8_t)s_advisor_mode;
    uint8_t bri  = s_screen_brightness_idx;
    uint8_t led  = s_led_enabled ? 1 : 0;

    if (nvs_get_u8(h, "advisor_mode", &mode) == ESP_OK) {
        s_advisor_mode = (mode == 0) ? ADVISOR_MODE_LITE : ADVISOR_MODE_ADV;
    }
    if (nvs_get_u8(h, "screen_bri", &bri) == ESP_OK && bri < BRIGHTNESS_STEPS_COUNT) {
        s_screen_brightness_idx = bri;
    }
    if (nvs_get_u8(h, "led_en", &led) == ESP_OK) {
        s_led_enabled = (led != 0);
    }
    uint8_t auto_ap = s_auto_ap_enabled ? 1 : 0;
    if (nvs_get_u8(h, "auto_ap", &auto_ap) == ESP_OK) {
        s_auto_ap_enabled = (auto_ap != 0);
    }

    uint8_t boot_scan = s_boot_scan_enabled ? 1 : 0;
    if (nvs_get_u8(h, "boot_scan", &boot_scan) == ESP_OK) {
        s_boot_scan_enabled = (boot_scan != 0);
    }
    uint8_t tour_boot;
    if (nvs_get_u8(h, "tour_boot", &tour_boot) == ESP_OK) {
        s_tour_at_boot = tour_boot > 2 ? 1 : (int8_t)tour_boot;
    }

    uint8_t theme = (uint8_t)s_theme_mode;
    if (nvs_get_u8(h, "ui_theme", &theme) == ESP_OK && theme < UI_THEME_COUNT) {
        s_theme_mode = (ui_theme_mode_t)theme;
    }

    nvs_close(h);
    settings_apply();
}

static void settings_save(void)
{
    nvs_handle_t h;
    esp_err_t err = sc_nvs_open(CFG_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "settings save open failed: %s", esp_err_to_name(err));
        return;
    }

    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "advisor_mode", (uint8_t)s_advisor_mode));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "screen_bri", s_screen_brightness_idx));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "led_en", s_led_enabled ? 1 : 0));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "auto_ap", s_auto_ap_enabled ? 1 : 0));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "boot_scan", s_boot_scan_enabled ? 1 : 0));
    if (s_tour_at_boot >= 0)
        ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "tour_boot", (uint8_t)s_tour_at_boot));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u8(h, "ui_theme", (uint8_t)s_theme_mode));
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_commit(h));
    nvs_close(h);
}

void app_settings_get_json(char *buf, size_t buflen)
{
    if (!buf || buflen == 0) return;

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    const char *mode = (s_advisor_mode == ADVISOR_MODE_LITE) ? "lite" : "adv";
    uint8_t idx = (s_screen_brightness_idx < BRIGHTNESS_STEPS_COUNT)
                      ? s_screen_brightness_idx : (BRIGHTNESS_STEPS_COUNT - 1);
    unsigned pct = s_brightness_steps[idx];
    bool led = s_led_enabled;
    bool boot_scan = s_boot_scan_enabled;
    xSemaphoreGive(s_state_mutex);

    snprintf(buf, buflen,
        "{\"advisor_mode\":\"%s\",\"brightness_pct\":%u,\"led_enabled\":%s,"
        "\"boot_scan_enabled\":%s,"
        "\"download_timeout_min\":%u,\"pup_name\":\"%s\"}",
        mode, pct, led ? "true" : "false", boot_scan ? "true" : "false",
        (unsigned)download_mode_get_timeout_minutes(),
        virtual_pup_name());
}

bool app_settings_set_mode(bool adv)
{
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_advisor_mode = adv ? ADVISOR_MODE_ADV : ADVISOR_MODE_LITE;
    settings_save();
    xSemaphoreGive(s_state_mutex);

    ESP_LOGI(TAG, "WebAP: mode -> %s (applies next scan)", adv ? "Adv" : "Lite");
    return true;
}

bool app_settings_set_brightness_pct(int pct)
{
    int idx = -1;
    for (int i = 0; i < (int)BRIGHTNESS_STEPS_COUNT; i++) {
        if (s_brightness_steps[i] == pct) { idx = i; break; }
    }
    if (idx < 0) return false;

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_screen_brightness_idx = (uint8_t)idx;
    settings_apply();
    settings_save();
    xSemaphoreGive(s_state_mutex);
    ESP_LOGI(TAG, "WebAP: brightness -> %d%%", pct);
    return true;
}

bool app_settings_set_led(bool enabled)
{
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_led_enabled = enabled;
    settings_save();
    if (!s_led_enabled) led_off();
    xSemaphoreGive(s_state_mutex);
    ESP_LOGI(TAG, "WebAP: LED -> %s", enabled ? "on" : "off");
    return true;
}

static uint16_t verdict_band_color(uint8_t verdict)
{
    switch (verdict) {
    case VERDICT_GREEN:  return UI_THEME_SAFE;
    case VERDICT_YELLOW: return UI_THEME_OK;
    case VERDICT_ORANGE: return UI_THEME_CAUTION;
    default:             return UI_THEME_AVOID;
    }
}

static const char *verdict_label(uint8_t verdict)
{
    switch (verdict) {
    case VERDICT_GREEN:  return "SAFE";
    case VERDICT_YELLOW: return "OK";
    case VERDICT_ORANGE: return "CAUTION";
    default:             return "AVOID";
    }
}

static void draw_line_clip(int y, const char *text, uint16_t fg, uint16_t bg)
{
#if SC_PANEL_LARGE
    const int x = UI_WIN_X;
#else
    const int x = 2;
#endif
    char line[40];
    strlcpy(line, text ? text : "", sizeof(line));
    display_fit_cols(line, sizeof(line), UI_COLS_FROM(x));
    display_draw_string(x, y, line, fg, bg, 1);
}

#if SC_PANEL_LARGE

#define STAT_COL0_W   (UI_WIN_W * 5 / 9)
#define STAT_COL1_W   (UI_WIN_W - STAT_COL0_W)
#define STAT_COL0_X   UI_WIN_X
#define STAT_COL1_X   (UI_WIN_X + STAT_COL0_W)
#define STAT_PITCH    (UI_WIN_H / STAT_ROWS)
#define STAT_TOP_Y    (UI_WIN_Y + (STAT_PITCH - 8) / 2)
#else
#define STAT_COL0_W   (DISPLAY_W / 2 - 4)
#define STAT_COL1_W   (DISPLAY_W / 2 - 4)
#define STAT_COL0_X   4
#define STAT_COL1_X   (DISPLAY_W / 2 + 2)
#define STAT_PITCH    8
#define STAT_TOP_Y    22
#endif
#define STAT_ROWS     4
#define STAT_ROW_Y(r) (STAT_TOP_Y + (r) * STAT_PITCH)

#define STAT_COL_W_AT(r) ((r) < STAT_ROWS ? STAT_COL0_W : STAT_COL1_W)

static void draw_stat_cell(int x, int w, int y, const char *label,
                           const char *value, uint16_t lcol, uint16_t vcol,
                           uint16_t bg)
{
    const int cols  = w / 6;
    const int vlen  = (int)strlen(value ? value : "");
    int       lcols = cols - vlen - 1;
    if (lcols < 2) lcols = 2;

    char lbuf[24];
    snprintf(lbuf, sizeof(lbuf), "%s", label ? label : "");
    display_fit_cols(lbuf, sizeof(lbuf), lcols);
    display_draw_string(x, y, lbuf, lcol, bg, 1);

    if (vlen) {
        int vx = x + w - vlen * 6;
        int min_x = x + ((int)strlen(lbuf) + 1) * 6;
        if (vx < min_x) vx = min_x;
        display_draw_string(vx, y, value, vcol, bg, 1);
    }
}

static void draw_stat_count(int x, int w, int y, const char *label,
                            unsigned count, uint16_t lcol, uint16_t vcol)
{
    char v[12];
    snprintf(v, sizeof(v), "%u", count);
    draw_stat_cell(x, w, y, label, v, lcol, vcol, UI_THEME_BG);
}

static void draw_stat_count_on(int x, int w, int y, const char *label,
                               unsigned count, uint16_t fg, uint16_t bg)
{
    char v[12];
    snprintf(v, sizeof(v), "%u", count);
    draw_stat_cell(x, w, y, label, v, fg, fg, bg);
}

static void draw_center_clip(int y, const char *text, uint16_t fg, uint16_t bg, uint8_t scale)
{
    if (scale < 1) scale = 1;
    if (scale > 2) scale = 2;

    int px_per_char = (scale == 2) ? 12 : 6;
    int max_chars   = UI_WIN_W / px_per_char;
    if (max_chars < 1)  max_chars = 1;

    char line[40];
    if (max_chars > (int)sizeof(line) - 1) max_chars = (int)sizeof(line) - 1;
    strlcpy(line, text ? text : "", (size_t)max_chars + 1);

#if SC_PANEL_PORTRAIT

    if (scale == 1) { display_draw_centered_flow(UI_WIN_X, UI_WIN_W, y, text ? text : "", fg, bg); return; }
#endif
    int width = (int)strlen(line) * px_per_char;
    int x = UI_WIN_X + (UI_WIN_W - width) / 2;
    if (x < UI_WIN_X) x = UI_WIN_X;

    display_draw_string(x, y, line, fg, bg, scale);
}

static int __attribute__((unused)) draw_center_wrap(int y, const char *text, uint16_t fg, uint16_t bg, int line_h)
{
    int max_chars = UI_WIN_W / 6;
    if (!text) text = "";
    int n = (int)strlen(text);
    if (n <= max_chars) { draw_center_clip(y, text, fg, bg, 1); return 1; }
    int cut = max_chars;
    while (cut > 0 && text[cut] != ' ') cut--;
    if (cut == 0) cut = max_chars;
    char first[40];
    strlcpy(first, text, (size_t)(cut < (int)sizeof(first) ? cut + 1 : sizeof(first)));
    draw_center_clip(y, first, fg, bg, 1);
    const char *rest = text + cut;
    while (*rest == ' ') rest++;
    draw_center_clip(y + line_h, rest, fg, bg, 1);
    return 2;
}

#if SC_PANEL_LARGE
#define CONTENT_X   UI_WIN_X
#define CONTENT_W   UI_WIN_W
#else
#define CONTENT_X   2
#define CONTENT_W   (DISPLAY_W - 4)
#endif

#if SC_PANEL_LARGE
#define EMPTY_MSG_Y  (UI_WIN_Y + (UI_WIN_H - 8) / 2)
#else
#define EMPTY_MSG_Y  30
#endif

#if SC_PANEL_LARGE

static void draw_center_kv(int y, const char *label, const char *value,
                           uint16_t lcol, uint16_t vcol)
{
    const char *l = label ? label : "";
    const char *v = value ? value : "";
    int lw = (int)strlen(l) * 6;
    int vw = (int)strlen(v) * 6;
    int gap = (lw && vw) ? 6 : 0;
    int x = UI_WIN_X + (UI_WIN_W - (lw + gap + vw)) / 2;
    if (x < UI_WIN_X) x = UI_WIN_X;
    if (lw) display_draw_string(x, y, l, lcol, UI_THEME_BG, 1);
    if (vw) display_draw_string(x + lw + gap, y, v, vcol, UI_THEME_BG, 1);
}
#endif

static void draw_menu_header(const char *title)
{
    display_draw_title(title, NULL);
}

static void draw_menu_header_plain(const char *title)
{
    display_draw_title(title, NULL);
}

#if SC_PANEL_LARGE

static void draw_menu_header_badge(const char *title, const char *badge)
{
    display_draw_title(title, badge);
}
#endif

#if !SC_HAS_TOUCH
static uint16_t action_btn_color(const char *btn)
{
    if (!btn) return UI_THEME_INK;
    if (icontains(btn, "1"))    return UI_THEME_SAFE;
    if (icontains(btn, "2"))    return UI_THEME_OK;
    if (icontains(btn, "hold")) return UI_THEME_CAUTION;
    return UI_THEME_TITLE;
}
#endif

#define FOOTER_Y_UPPER  (DISPLAY_H - 18)
#define FOOTER_Y_MID    (DISPLAY_H - 12)
#define FOOTER_Y_BOTTOM (DISPLAY_H -  8)

#if SC_HAS_TOUCH

static uint16_t abar_face_for(int slot)
{
#if SC_PANEL_PORTRAIT

    switch (slot) {
    case 0:  return UI_THEME_SAFE;
    case 1:  return UI_THEME_OK;
    default: return UI_THEME_CAUTION;
    }
#endif
    switch (slot) {
    case 0:  return rgb565be(0,   80, 33);
    case 1:  return rgb565be(102, 86,  0);
    default: return rgb565be(102, 44,  0);
    }
}

static uint16_t abar_edge_for(int slot)
{
#if SC_PANEL_PORTRAIT
    (void)slot;
    return UI_THEME_ONACC;
#endif
    switch (slot) {
    case 0:  return UI_THEME_SAFE;
    case 1:  return UI_THEME_OK;
    default: return UI_THEME_CAUTION;
    }
}

#define ABAR_LABEL   UI_THEME_ONACC

static void abar_slot_rect(int slot, int *x, int *w)
{
    const int base = DISPLAY_W / ABAR_SLOTS;
    *x = slot * base;
    *w = (slot == ABAR_SLOTS - 1) ? (DISPLAY_W - *x) : base;
}

static void abar_draw_slot(int slot, const char *label)
{
    if (slot < 0 || slot >= ABAR_SLOTS) return;

    int x, w;
    abar_slot_rect(slot, &x, &w);

    const int fx = x + ABAR_GAP;
    const int fw = w - ABAR_GAP * 2;
    if (fw <= 2) return;

    const uint16_t face = abar_face_for(slot);
    const uint16_t edge = abar_edge_for(slot);

    display_fill_rect(fx, ABAR_Y + 1, fw, ABAR_H - 2, face);

    display_fill_rect(fx, ABAR_Y + 1,          fw, 1, edge);
    display_fill_rect(fx, ABAR_Y + ABAR_H - 2, fw, 1, edge);
    display_fill_rect(fx,          ABAR_Y + 1, 1, ABAR_H - 2, edge);
    display_fill_rect(fx + fw - 1, ABAR_Y + 1, 1, ABAR_H - 2, edge);

    if (!label) return;

    int max_chars = (fw - 2) / 6;
#if SC_PANEL_PORTRAIT

    max_chars = (fw - 6) / 6;
#endif
    if (max_chars < 1) return;

#if SC_PANEL_PORTRAIT

    static const char *const shorter[][2] = {
        { "details", "info" }, { "dig more", "dig" }, { "explore", "look" },
        { "interact", "play" }, { "results", "result" }, { "trophies", "trophy" },
        { "settings", "setup" }, { "end walk", "end" }, { "previous", "prev" },
    };
    if ((int)strlen(label) > max_chars)
        for (size_t i = 0; i < sizeof(shorter) / sizeof(shorter[0]); i++)
            if (!strcmp(label, shorter[i][0])) { label = shorter[i][1]; break; }
#endif

    char fitted[16];
    strlcpy(fitted, label, sizeof(fitted));
    if ((int)strlen(fitted) > max_chars) fitted[max_chars] = '\0';

    int px = (int)strlen(fitted) * 6;
    int tx = fx + (fw - px) / 2;
    if (tx < fx + 2) tx = fx + 2;

    display_draw_string(tx, ABAR_Y + (ABAR_H - 7) / 2, fitted,
                        ABAR_LABEL, face, 1);
}

static int abar_slot_at(int x, int y)
{
    if (y < ABAR_Y || y >= DISPLAY_H) return -1;

    for (int slot = 0; slot < ABAR_SLOTS; slot++) {
        int sx, sw;
        abar_slot_rect(slot, &sx, &sw);

        int lo = (slot == 0)              ? 0         : sx + ABAR_GAP;
        int hi = (slot == ABAR_SLOTS - 1) ? DISPLAY_W : sx + sw - ABAR_GAP;

        if (x >= lo && x < hi) return slot;
    }
    return -1;
}

#endif

void sc_abar_draw(const char *slot0, const char *slot1, const char *slot2)
{
#if SC_HAS_TOUCH
    if (slot0) abar_draw_slot(0, slot0);
    if (slot1) abar_draw_slot(1, slot1);
    if (slot2) abar_draw_slot(2, slot2);
#else
    (void)slot0; (void)slot1; (void)slot2;
#endif
}

#if !SC_HAS_TOUCH
static void draw_action_pair_region(int x, int w, int y, const char *btn, const char *action)
{
    if (!btn || !action) return;
    int btn_px = (int)strlen(btn) * 6;
    int act_px = (int)strlen(action) * 6;
    int total_px = btn_px + 6 + act_px;
    int sx = x + (w - total_px) / 2;
    if (sx < x) sx = x;

    display_draw_string(sx, y, btn, action_btn_color(btn), UI_THEME_BG, 1);
    display_draw_string(sx + btn_px + 6, y, action, UI_THEME_INK, UI_THEME_BG, 1);
}
#endif

static void draw_action_footer_two(int y, const char *btn1, const char *action1,
                                   const char *btn2, const char *action2)
{
#if SC_HAS_TOUCH

    (void)y; (void)btn1; (void)btn2;
    abar_draw_slot(0, action1);
    abar_draw_slot(1, action2);
    abar_draw_slot(2, "back");
#else
    draw_action_pair_region(0, DISPLAY_W / 2, y, btn1, action1);
    draw_action_pair_region(DISPLAY_W / 2, DISPLAY_W / 2, y, btn2, action2);
#endif
}

static void draw_action_footer_one(int y, const char *btn, const char *action)
{
#if SC_HAS_TOUCH

    (void)y; (void)btn;
    abar_draw_slot(2, action);
#else
    draw_action_pair_region(0, DISPLAY_W, y, btn, action);
#endif
}

#define ACTION_BTN_X      8
#define ACTION_ARROW_X   52
#define ACTION_TEXT_X    64
#define ACTION_ROW1_Y    44
#define ACTION_ROW2_Y    56
#define ACTION_ROW3_Y    68

static void draw_action_row(int y, const char *btn, const char *action)
{
#if SC_HAS_TOUCH
    (void)btn;
    int slot = (y <= ACTION_ROW1_Y) ? 0 : (y <= ACTION_ROW2_Y) ? 1 : 2;
    abar_draw_slot(slot, action);
#else
    display_draw_string(ACTION_BTN_X,  y, btn,    action_btn_color(btn), UI_THEME_BG, 1);
    display_draw_string(ACTION_ARROW_X, y, ">",   UI_THEME_MUTED, UI_THEME_BG, 1);
    display_draw_string(ACTION_TEXT_X, y, action, UI_THEME_INK, UI_THEME_BG, 1);
#endif
}

static const char *wifi_signal_word(int8_t rssi)
{
    if (rssi >= -55) return "Strong";
    if (rssi >= -70) return "Good";
    if (rssi >= -80) return "Fair";
    return "Weak";
}

static void format_distance_line(char *out, size_t out_sz, int8_t rssi, uint16_t distance_dm)
{

    snprintf(out, out_sz, "RSSI:%ddBm  %s",
             (int)rssi, ble_proximity_label(distance_dm));
}

static uint8_t env_threat_level(void)
{
    uint8_t t = THREAT_NONE;
    for (uint16_t i = 0; i < s_score_count; i++) {
        if (s_scores[i].suppressed) continue;
        if (s_scores[i].threat_level > t) t = s_scores[i].threat_level;
    }
    for (uint16_t i = 0; i < s_ble.count; i++) {
        if (s_ble.devices[i].suppressed) continue;
        if (s_ble.devices[i].threat_level > t) t = s_ble.devices[i].threat_level;
    }
    return t;
}

static const char *env_verdict_label(void)
{
    if (!s_scan_valid) return "PENDING";
    if (s_score_count == 0 && s_ble.count == 0) return "PENDING";
    return verdict_label(analyzer_threat_to_verdict(env_threat_level()));
}

static void draw_env_mode_row(int y)
{
    const char *verdict = env_verdict_label();
    const char *mode_val = (s_advisor_mode == ADVISOR_MODE_LITE) ? "LITE" : "ADV";
    const uint16_t verdict_col =
        (strcmp(verdict, "SAFE") == 0)    ? UI_THEME_SAFE :
        (strcmp(verdict, "OK") == 0)      ? UI_THEME_OK :
        (strcmp(verdict, "CAUTION") == 0) ? UI_THEME_CAUTION :
        (strcmp(verdict, "AVOID") == 0)   ? UI_THEME_AVOID :
                                            UI_THEME_INK;

    int mode_total_px = (int)strlen(mode_val) * 6;
    int mode_x = UI_WIN_X1 - mode_total_px - 2;
    if (mode_x < UI_WIN_X) mode_x = UI_WIN_X;

    const char *audit_lbl = "RF Audit:";
    int audit_lbl_px = (int)strlen(audit_lbl) * 6;
    int verdict_x    = UI_WIN_X + audit_lbl_px + 6;

    int verdict_max_px = mode_x - verdict_x - 6;
    int verdict_max_chars = verdict_max_px / 6;
    if (verdict_max_chars < 1) verdict_max_chars = 1;
    if (verdict_max_chars > 12) verdict_max_chars = 12;

    char verdict_clip[13];
    strlcpy(verdict_clip, verdict, sizeof(verdict_clip));
    verdict_clip[verdict_max_chars] = '\0';

    display_draw_string(UI_WIN_X, y, audit_lbl, UI_THEME_WIFI, UI_THEME_BG, 1);
    display_draw_string(verdict_x, y, verdict_clip, verdict_col, UI_THEME_BG, 1);
    display_draw_string(mode_x, y, mode_val, UI_THEME_OK, UI_THEME_BG, 1);
}

static void draw_menu_footer(void);

#if SC_HAS_TOUCH
static const char *const s_main_rows[] = { "Results", "Settings", "Rescan", "Learn Env" };
#else
static const char *const s_main_rows[] = { "Results", "Settings", "Rescan", "Learn Env", "Data" };
#endif

static uint8_t s_view_idx;
static uint8_t s_view_page;
#define MAIN_ROW_COUNT (sizeof(s_main_rows) / sizeof(s_main_rows[0]))

typedef struct { const char *label; uint8_t scans; bool reposition; } learn_preset_t;
static const learn_preset_t s_learn_presets[] = {
    { "Walk around x4", 4, true  },
    { "Stay put x3",    3, false },
};
#define LEARN_PRESET_COUNT (sizeof(s_learn_presets) / sizeof(s_learn_presets[0]))
#define LEARN_ROW_COUNT    (LEARN_PRESET_COUNT + 1)
static uint8_t s_learn_sel = 0;

static void render_learn_confirm_locked(void)
{
    display_page_begin();
    display_draw_title("LEARN ENV", NULL);

    env_status_t env;
    env_learn_status(&env);
    char head[32];
    if (env.cur >= 0 && env.label[0])
        snprintf(head, sizeof(head), "here: %s", env.label);
    else if (env.cur >= 0)
        snprintf(head, sizeof(head), "here: place %d", (int)env.cur + 1);
    else
        snprintf(head, sizeof(head), "%u places known", (unsigned)env.count);
#if SC_ON_PLATFORM
    {
        char d[28];
        snprintf(head, sizeof(head), "Radios: %s", scan_mask_desc(s_scan_mask, d, sizeof(d)));
    }
#endif
    display_fit_cols(head, sizeof(head), UI_COLS_FROM(UI_WIN_X));
    display_draw_string(UI_WIN_X + 2, UI_WIN_Y + 1, head,
                        UI_THEME_MUTED, UI_THEME_BG, 1);

    if (s_learn_sel >= LEARN_ROW_COUNT) s_learn_sel = 0;
    int y = UI_WIN_Y + 10;
    for (uint8_t i = 0; i < LEARN_ROW_COUNT && y + UI_ROW_H <= UI_WIN_Y1; i++) {

        const char  *label = (i < LEARN_PRESET_COUNT) ? s_learn_presets[i].label
                                                      : "Back";
        sc_icon_id_t icon  = (i >= LEARN_PRESET_COUNT) ? SC_IC_CARET
                           : (s_learn_presets[i].reposition ? SC_IC_ROTATE
                                                            : SC_IC_HOME);
        display_draw_row(y, label, NULL, icon, UI_THEME_INK, i == s_learn_sel);
        y += UI_ROW_H;
    }
#if SC_HAS_TOUCH
    draw_menu_footer();
#endif
}

#if SC_ON_PLATFORM

enum { PK_REPEAT, PK_FULL, PK_LOCAL, PK_WIFI, PK_BLE, PK_RADIOS,
       PK_PRESET0, PK_PRESET1, PK_PRESET2, PK_CUSTOM, PK_LEARN, PK_BACK };

enum { CU_WIFI, CU_BLE, CU_SDR, CU_154, CU_DEEP, CU_START, CU_SAVE, CU_BACK, CU_ROWS };
static uint8_t s_pick_sel;
static bool    s_pick_custom;
static bool    s_pick_learn;
static uint8_t s_custom_mask = SM_LOCAL;
static bool    s_learn_extra;
static bool    s_pick_failed;
static void    render_ui_locked(void);

static uint8_t pick_rows(uint8_t *k)
{
    uint8_t n = 0;
    k[n++] = PK_REPEAT; k[n++] = PK_FULL; k[n++] = PK_LOCAL;
    k[n++] = PK_WIFI;   k[n++] = PK_BLE;  k[n++] = PK_RADIOS;
    for (uint8_t i = 0; i < SC_PRESETS; i++) if (s_preset[i]) k[n++] = (uint8_t)(PK_PRESET0 + i);
    k[n++] = PK_CUSTOM;
    if (!s_pick_learn) k[n++] = PK_LEARN;
    k[n++] = PK_BACK;
    return n;
}

static void survey_handoff(uint8_t action)
{
    const bool sdr = s_scan_mask & SM_SDR, zb = s_scan_mask & SM_154;
    ESP_LOGW(TAG, "SCAN: handing off to %s%s(action %u)", sdr ? "SDR " : "", zb ? "802.15.4 " : "", action);
    s_ui_mode = UI_MODE_SCANNING;
    display_scan_stage_static(sdr ? "SDR" : "ZIGBEE");
    display_scan_walk_frame(display_scan_walk_x_min(), false, 0);
    display_flush();
    led_apply(128, 0, 128, 8);
    display_keep_for_hop();
    s_pick_failed = !wsc5_survey_start_sel(action, sdr, zb);
    display_keep_undo();
    display_set_brightness_percent(s_brightness_steps[s_screen_brightness_idx]);
    s_pick_custom = false;
    s_ui_mode = UI_MODE_SCAN_PICK;
    render_ui_locked();
}

static void scan_run_mask(uint8_t m)
{
    if (!(m & (SM_LOCAL | SM_RADIOS))) m |= SM_LOCAL;
    s_scan_mask = m;
    scan_cfg_save();
    if (s_pick_learn) {

        s_pick_learn = false;
        s_pick_custom = false;
        s_learn_extra = (m & SM_RADIOS) != 0;
        s_learn_sel = 0;
        s_ui_mode = UI_MODE_LEARN_CONFIRM;
        render_ui_locked();
        return;
    }
    char d[32];
    ESP_LOGI(TAG, "SCAN_PICK: run %s", scan_mask_desc(m, d, sizeof(d)));
    if (m & SM_RADIOS) { survey_handoff(SC_SURVEY_ACT_ADV); return; }
    s_force_rescan = true;
    s_ui_mode = UI_MODE_SCANNING;
    display_scan_stage_static((m & SM_WIFI) ? "WiFi" : "BLUETOOTH");
    led_apply(128, 0, 128, 8);
}

static void scan_pick_open(void)
{
    s_pick_learn = false;
    s_pick_sel = 0;
    s_pick_custom = false;
    s_pick_failed = false;
    s_ui_mode = UI_MODE_SCAN_PICK;
    render_ui_locked();
}

static void render_scan_pick_locked(void)
{
    char d[32], lab[40];
    display_page_begin();
    display_draw_title(s_pick_custom ? "CUSTOM SCAN" : s_pick_learn ? "LEARN ENV" : "PICK A SCAN", NULL);
    display_draw_string(UI_WIN_X + 2, UI_WIN_Y + 1,
                        s_pick_failed ? "Other radios missing" :
                        s_pick_custom ? scan_mask_desc(s_custom_mask, d, sizeof(d)) :
                        s_pick_learn ? "Which radios to learn with?" : "What should it listen to?",
                        s_pick_failed ? UI_THEME_CAUTION : UI_THEME_MUTED, UI_THEME_BG, 1);
    uint8_t k[16], n;
    if (s_pick_custom) { n = CU_ROWS; for (uint8_t i = 0; i < n; i++) k[i] = i; }
    else n = pick_rows(k);
    if (s_pick_sel >= n) s_pick_sel = 0;
    const int top = UI_WIN_Y + 10;
    const int fit = (UI_WIN_Y1 - top) / UI_ROW_H;
    int first = s_pick_sel >= fit ? s_pick_sel - fit + 1 : 0;
    int y = top;
    for (int i = first; i < n && y + UI_ROW_H <= UI_WIN_Y1; i++) {
        const char *label = lab, *val = NULL;
        sc_icon_id_t icon = SC_IC_SCAN;
        if (s_pick_custom) {
            static const char *const cl[CU_ROWS] = { "Wi-Fi", "Bluetooth", "SDR", "Zigbee/Thread",
                                                     "Deep scan", "Start", "Save as preset", "Back" };
            static const uint8_t cb[CU_ROWS] = { SM_WIFI, SM_BLE, SM_SDR, SM_154, SM_DEEP, 0, 0, 0 };
            label = cl[k[i]];
            if (cb[k[i]]) val = (s_custom_mask & cb[k[i]]) ? "ON" : "OFF";
            icon = k[i] == CU_BACK ? SC_IC_CARET : k[i] >= CU_START ? SC_IC_SCAN : SC_IC_RADIO;
        } else {
            switch (k[i]) {
            case PK_REPEAT: snprintf(lab, sizeof(lab), "Again: %s", scan_mask_desc(s_scan_mask, d, sizeof(d))); break;
            case PK_FULL:   label = "Full RF scan";    icon = SC_IC_SIGNAL; break;
            case PK_LOCAL:  label = "WiFi + Bluetooth"; break;
            case PK_WIFI:   label = "WiFi only";       break;
            case PK_BLE:    label = "Bluetooth only";  break;
            case PK_RADIOS: label = "SDR + Zigbee";    icon = SC_IC_RADIO; break;
            case PK_PRESET0: case PK_PRESET1: case PK_PRESET2:
                snprintf(lab, sizeof(lab), "P%d %s", k[i] - PK_PRESET0 + 1,
                         scan_mask_desc(s_preset[k[i] - PK_PRESET0], d, sizeof(d)));
                break;
            case PK_CUSTOM: label = "Custom...";       icon = SC_IC_RADIO; break;
            case PK_LEARN:  label = "Learn env";       icon = SC_IC_HOME;  break;
            default:        label = "Back";            icon = SC_IC_CARET; break;
            }
        }
        display_draw_row(y, label, val, icon, UI_THEME_INK, i == s_pick_sel);
        y += UI_ROW_H;
    }
    draw_menu_footer();
}

static void scan_pick_select(void)
{
    uint8_t k[16], n;
    if (s_pick_custom) {
        static const uint8_t cb[CU_ROWS] = { SM_WIFI, SM_BLE, SM_SDR, SM_154, SM_DEEP, 0, 0, 0 };
        uint8_t r = s_pick_sel;
        if (r < CU_ROWS && cb[r]) { s_custom_mask ^= cb[r]; render_ui_locked(); return; }
        if (r == CU_START) { scan_run_mask(s_custom_mask); return; }
        if (r == CU_SAVE) {

            uint8_t i = 0;
            while (i < SC_PRESETS && s_preset[i]) i++;
            if (i == SC_PRESETS) {
                memmove(s_preset, s_preset + 1, SC_PRESETS - 1);
                i = SC_PRESETS - 1;
            }
            s_preset[i] = s_custom_mask ? s_custom_mask : SM_LOCAL;
            scan_cfg_save();
            ESP_LOGI(TAG, "SCAN_PICK: saved preset %u", (unsigned)(i + 1));
        }
        s_pick_custom = false;
        s_pick_sel = 0;
        render_ui_locked();
        return;
    }
    n = pick_rows(k);
    if (s_pick_sel >= n) s_pick_sel = 0;
    switch (k[s_pick_sel]) {
    case PK_REPEAT: scan_run_mask(s_scan_mask); break;
    case PK_FULL:   scan_run_mask(SM_LOCAL | SM_RADIOS | SM_DEEP); break;
    case PK_LOCAL:  scan_run_mask(SM_LOCAL); break;
    case PK_WIFI:   scan_run_mask(SM_WIFI); break;
    case PK_BLE:    scan_run_mask(SM_BLE); break;
    case PK_RADIOS: scan_run_mask(SM_RADIOS); break;
    case PK_PRESET0: case PK_PRESET1: case PK_PRESET2:
        scan_run_mask(s_preset[k[s_pick_sel] - PK_PRESET0]); break;
    case PK_CUSTOM:
        s_custom_mask = s_scan_mask;
        s_pick_custom = true;
        s_pick_sel = 0;
        render_ui_locked();
        break;
    case PK_LEARN:
        s_pick_learn = true;
        s_pick_sel = 0;
        render_ui_locked();
        ESP_LOGI(TAG, "SCAN_PICK: sel -> learn radios");
        break;
    default:
        s_pick_learn = false;
        s_ui_mode = UI_MODE_MAIN;
        render_ui_locked();
        break;
    }
}
#endif

static void render_learn_wait_locked(void)
{
    char line[32];

    display_page_begin();
    draw_center_clip(2, "LEARN ENV", UI_THEME_TITLE, UI_THEME_BG, 2);

    snprintf(line, sizeof(line), "Scan %u of %u done",
             (unsigned)s_learn.done, (unsigned)s_learn.want);
    draw_center_clip(24, line, UI_THEME_INK, UI_THEME_BG, 1);

    draw_center_clip(36, s_learn.reposition ? "Move a few steps" : "Hold still",
                     UI_THEME_OK, UI_THEME_BG, 1);

    snprintf(line, sizeof(line), "Next scan in %us", (unsigned)s_learn.countdown);
    draw_center_clip(48, line, UI_THEME_MUTED, UI_THEME_BG, 1);

#if !SC_HAS_TOUCH

    draw_center_clip(58, "hold = stop", UI_THEME_MUTED, UI_THEME_BG, 1);
#else

    sc_abar_draw("Now", NULL, "Stop");
#endif
}

static void render_learn_done_locked(void)
{
    env_status_t env;
    env_learn_status(&env);

    char line[32];
    display_page_begin();
    draw_center_clip(2, "LEARN ENV", UI_THEME_TITLE, UI_THEME_BG, 2);

    draw_center_clip(24, env.label[0] ? env.label : "Unnamed place",
                     UI_THEME_OK, UI_THEME_BG, 1);

    snprintf(line, sizeof(line), "%u scans  %u%% conf",
             (unsigned)s_learn.done, (unsigned)env.quality);
    draw_center_clip(36, line, UI_THEME_INK, UI_THEME_BG, 1);

    draw_center_clip(46, s_learn.reposition ? "moved between scans"
                                            : "one spot only",
                     UI_THEME_MUTED, UI_THEME_BG, 1);
    draw_center_clip(58, "saved to card", UI_THEME_MUTED, UI_THEME_BG, 1);
}

static sc_icon_id_t main_row_icon(uint8_t i)
{
    switch (i) {
    case 0:  return SC_IC_SCAN;
    case 1:  return SC_IC_TABS;
    case 2:  return SC_IC_ROTATE;
    default: return SC_IC_GEAR;
    }
}

static void render_main_locked(void)
{
    ESP_LOGI(TAG, "SPLASH: MAIN mode=%s scan_valid=%d nets=%u ble=%u",
             s_advisor_mode == ADVISOR_MODE_LITE ? "Lite" : "Adv",
             s_scan_valid ? 1 : 0, (unsigned)s_score_count, (unsigned)s_ble.count);

    display_page_begin();

    display_draw_title("SNIFFCHECK", NULL);
    draw_env_mode_row(UI_WIN_Y);

    if (s_main_sel >= MAIN_ROW_COUNT) s_main_sel = 0;

    int y = UI_WIN_Y + 10;
    for (uint8_t i = 0; i < MAIN_ROW_COUNT && y + UI_ROW_H <= UI_WIN_Y1; i++) {
        display_draw_row(y, s_main_rows[i], NULL, main_row_icon(i),
                         UI_THEME_INK, i == s_main_sel);
        y += UI_ROW_H;
    }

    draw_menu_footer();
}

static environment_indicators_t s_env_ind;

const environment_indicators_t *app_env_indicators(void) { return &s_env_ind; }

static void draw_env_badges_locked(void)
{
    char strip[24];
    int p = 0;
    if (s_env_ind.camera_count)
        p += snprintf(strip + p, sizeof(strip) - p, "%sC%u",
                      p ? " " : "", (unsigned)s_env_ind.camera_count);
    if (s_env_ind.public_safety_high)
        p += snprintf(strip + p, sizeof(strip) - p, "%sL~%u",
                      p ? " " : "", (unsigned)s_env_ind.public_safety_high);
    if (s_env_ind.phone_like_count)
        p += snprintf(strip + p, sizeof(strip) - p, "%sP~%u",
                      p ? " " : "", (unsigned)s_env_ind.phone_like_count);
    if (s_env_ind.medical_count)
        p += snprintf(strip + p, sizeof(strip) - p, "%sM~%u",
                      p ? " " : "", (unsigned)s_env_ind.medical_count);
    if (p <= 0) return;

    display_fit_cols(strip, sizeof(strip), UI_COLS_FROM(UI_WIN_X));
    int w = (int)strlen(strip) * 6;
    int x = UI_WIN_X1 - w - 1;
    if (x < UI_WIN_X) x = UI_WIN_X;
    display_draw_string(x, UI_WIN_Y + 1, strip, UI_THEME_MUTED, UI_THEME_BG, 1);
}

static void render_env_summary_locked(void)
{
    const char *verdict   = env_verdict_label();
    const char *rf_threat = lite_rf_threat_status();

    ESP_LOGI(TAG, "SPLASH: ENV_SUMMARY verdict=%s threat=\"%s\" nets=%u ble=%u",
             verdict, rf_threat, (unsigned)s_score_count, (unsigned)s_ble.count);

    display_page_begin();

    uint8_t env_verdict = (strcmp(verdict, "OK") == 0)      ? VERDICT_YELLOW
                        : (strcmp(verdict, "CAUTION") == 0) ? VERDICT_ORANGE
                        : (strcmp(verdict, "AVOID") == 0)   ? VERDICT_RED
                                                            : VERDICT_GREEN;
    uint16_t radios = 0;
    for (uint16_t i = 0; i < s_score_count; i++)
        radios += s_scores[i].radio_count ? s_scores[i].radio_count : 1;

#if SC_PANEL_LARGE

#if SC_PANEL_PORTRAIT

    const int env_threat_lines = ((int)strlen(rf_threat) > UI_WIN_W / 6) ? 2 : 1;
    const int env_block_h = SNIFFCHECK_SAFE_LG_H + 4 + 9 * (env_threat_lines + 2);
    const int env_badge_y = UI_WIN_Y + (UI_WIN_H > env_block_h ? (UI_WIN_H - env_block_h) / 2 : 0);
    const int env_line1_y = env_badge_y + SNIFFCHECK_SAFE_LG_H + 4;
    const int env_line2_y = env_line1_y + 9 * env_threat_lines;
    const int env_line3_y = env_line2_y + 9;
#else
    const int env_badge_y = UI_WIN_Y;
    const int env_line1_y = env_badge_y + SNIFFCHECK_SAFE_LG_H + 4;
    const int env_line2_y = env_line1_y + 9;
    const int env_line3_y = env_line2_y + 9;
#endif
#else

    const int env_badge_y = 0;
    const int env_line1_y = 42 + (DISPLAY_H - 80) / 2;
    const int env_line2_y = env_line1_y + 10;
#endif

    display_blit_verdict_lg(env_badge_y, env_verdict);

    draw_env_badges_locked();

#if SC_PANEL_PORTRAIT
    draw_center_wrap(env_line1_y, rf_threat,
                     (rf_threat[0] == 'R') ? UI_THEME_CAUTION : UI_THEME_INK,
                     UI_THEME_BG, 9);
#else
    draw_center_clip(env_line1_y, rf_threat,
                     (rf_threat[0] == 'R') ? UI_THEME_CAUTION : UI_THEME_INK,
                     UI_THEME_BG, 1);
#endif

#if SC_PANEL_LARGE
    char count_val[16];
    if (radios > s_score_count)
        snprintf(count_val, sizeof(count_val), "%u/%u",
                 (unsigned)s_score_count, (unsigned)radios);
    else
        snprintf(count_val, sizeof(count_val), "%u", (unsigned)s_score_count);
    draw_center_kv(env_line2_y,
                   (radios > s_score_count) ? "Nets/radios" : "Networks",
                   count_val, UI_THEME_INK, UI_THEME_NUM);

    snprintf(count_val, sizeof(count_val), "%u", (unsigned)s_ble.count);
    draw_center_kv(env_line3_y, "BLE devices", count_val,
                   UI_THEME_INK, UI_THEME_NUM);
#else
    char count_line[40];
    if (radios > s_score_count)
        snprintf(count_line, sizeof(count_line), "%u Nets/%u rad  %u BLE",
                 (unsigned)s_score_count, (unsigned)radios, (unsigned)s_ble.count);
    else
        snprintf(count_line, sizeof(count_line), "%u Networks  %u BLE",
                 (unsigned)s_score_count, (unsigned)s_ble.count);
    draw_center_clip(env_line2_y, count_line, UI_THEME_MUTED, UI_THEME_BG, 1);
#endif

    draw_action_footer_two(FOOTER_Y_UPPER, "[1]", "menu", "[2]", "pup");
    draw_action_footer_one(FOOTER_Y_BOTTOM, "[hold]", "rescan");
}

static uint16_t pup_title_color(vp_title_t t)
{
    switch (t) {
    case VP_TITLE_PUPPY:   return UI_THEME_WIFI;
    case VP_TITLE_YOUNG:   return UI_THEME_SAFE;
    case VP_TITLE_ADULT:   return UI_THEME_OK;
    case VP_TITLE_VETERAN: return UI_THEME_CAUTION;
    case VP_TITLE_LEGEND:  return UI_THEME_BLE;
    default:               return UI_THEME_INK;
    }
}

#if SC_PANEL_PORTRAIT
#define PY(y) ((y) + (DISPLAY_H - 100) / 2)
#else
#define PY(y) (y)
#endif

static void render_pup_locked(void)
{
    vp_status_t st;
    virtual_pup_get(&st);

    char line[56];
    uint16_t tcol = pup_title_color(st.title);
    uint32_t age  = (s_boot_count > st.birth_boot)
                        ? (s_boot_count - st.birth_boot) : 0;

    ESP_LOGI(TAG, "SPLASH: PUP L%u xp_into=%llu/%llu wifi=%u ble=%u age=%u",
             (unsigned)st.level,
             (unsigned long long)st.xp_into_level,
             (unsigned long long)st.xp_for_level,
             (unsigned)st.lifetime_wifi, (unsigned)st.lifetime_ble,
             (unsigned)age);

    display_page_begin();
    display_blit_sitting(PY(1));

    snprintf(line, sizeof(line), "Lv %u  %s",
             (unsigned)st.level, virtual_pup_title_label(st.title));
    draw_center_clip(PY(24), line, tcol, UI_THEME_BG, 1);

    const int bx = 20, by = PY(35), bw = 120, bh = 6;
    display_fill_rect(bx, by, bw, bh, UI_THEME_MUTED);
    int fill = 0;
    if (st.xp_for_level > 0) {

        uint64_t num = st.xp_into_level * (uint64_t)(bw - 2);
        fill = (int)(num / st.xp_for_level);
        if (fill > bw - 2) fill = bw - 2;
    }
    if (fill > 0) display_fill_rect(bx + 1, by + 1, fill, bh - 2, tcol);

    if (st.xp_for_level > 0) {
        snprintf(line, sizeof(line), "%llu / %llu to next",
                 (unsigned long long)st.xp_into_level,
                 (unsigned long long)st.xp_for_level);
    } else {
        snprintf(line, sizeof(line), "xp %llu", (unsigned long long)st.total_xp);
    }
    draw_center_clip(PY(43), line, UI_THEME_MUTED, UI_THEME_BG, 1);

    uint8_t env_t = env_threat_level();
    if (env_t > THREAT_NONE) {
        draw_center_clip(PY(53), lite_rf_threat_status(),
                         verdict_band_color(analyzer_threat_to_verdict(env_t)),
                         UI_THEME_BG, 1);
    } else {
        snprintf(line, sizeof(line), "%u WiFi  %u BLE  age %u",
                 (unsigned)st.lifetime_wifi, (unsigned)st.lifetime_ble,
                 (unsigned)age);
        draw_center_clip(PY(53), line, UI_THEME_MUTED, UI_THEME_BG, 1);
    }

    draw_action_footer_two(FOOTER_Y_UPPER, "[1]", "interact", "[2]", "back");
#if SC_HAS_TOUCH

    abar_draw_slot(2, "walk");
#endif
}

static void render_pup_levelup(uint16_t level, vp_title_t title)
{
    char line[48];
    display_page_begin();
    display_blit_sitting(PY(2));
    draw_center_clip(PY(26), "LEVEL UP!", UI_THEME_OK, UI_THEME_BG, 2);
    snprintf(line, sizeof(line), "%s reached Lv %u",
             virtual_pup_name(), (unsigned)level);
    draw_center_clip(PY(50), line, UI_THEME_INK, UI_THEME_BG, 1);
    draw_center_clip(PY(60), virtual_pup_title_label(title),
                     pup_title_color(title), UI_THEME_BG, 1);
}

static uint16_t pup_weight_color(uint8_t w)
{
    switch (w) {
    case 2:  return UI_THEME_WIFI;
    case 3:  return UI_THEME_SAFE;
    case 4:  return UI_THEME_CAUTION;
    case 5:  return UI_THEME_BLE;
    default: return UI_THEME_INK;
    }
}

static void render_pup_interact_locked(void)
{
    char line[36];
    ESP_LOGI(TAG, "SPLASH: PUP_INTERACT trophies=%u scents=%u",
             (unsigned)pup_trophy_earned_count(),
             (unsigned)pup_trophy_scent_count());

    display_page_begin();
    draw_menu_header("SUZ");

    snprintf(line, sizeof(line), "Trophies %u/%u  Scents %u",
             (unsigned)pup_trophy_earned_count(), PUP_TROPHY_COUNT,
             (unsigned)pup_trophy_scent_count());
    draw_center_clip(26, line, UI_THEME_MUTED, UI_THEME_BG, 1);

    draw_action_row(ACTION_ROW1_Y, "[1]",    "dig");
    draw_action_row(ACTION_ROW2_Y, "[2]",    "trophies");
    draw_action_row(ACTION_ROW3_Y, "[hold]", "back");
}

typedef struct {
    const char *label;
    char        value[28];
} pup_dig_find_t;

static bool pup_dig_pick(pup_dig_find_t *out)
{
    enum { K_STRONG, K_HIDDEN, K_5G, K_CLOSE, K_NAMED, K_VENDOR, K_MAX };
    uint8_t kinds[K_MAX];
    uint8_t nk = 0;

    uint16_t n_hidden = 0, n_5g = 0, n_close = 0, n_named = 0, n_vendor = 0;
    for (uint16_t i = 0; i < s_score_count; i++) {
        if (!s_scores[i].ssid[0]) n_hidden++;
        if (s_scores[i].band_5g)  n_5g++;
        if (s_scores[i].vendor[0]) n_vendor++;
    }
    for (uint16_t i = 0; i < s_ble.count; i++) {
        const ble_device_t *d = &s_ble.devices[i];
        if (d->suppressed) continue;
        if (d->distance_dm != 0xFFFF && d->distance_dm <= 20) n_close++;
        if (d->name[0])   n_named++;
        if (d->vendor[0]) n_vendor++;
    }

    if (s_score_count) kinds[nk++] = K_STRONG;
    if (n_hidden)      kinds[nk++] = K_HIDDEN;
    if (n_5g)          kinds[nk++] = K_5G;
    if (n_close)       kinds[nk++] = K_CLOSE;
    if (n_named)       kinds[nk++] = K_NAMED;
    if (n_vendor)      kinds[nk++] = K_VENDOR;
    if (!nk) return false;

    switch (kinds[esp_random() % nk]) {
    case K_STRONG: {
        const ap_score_t *best = &s_scores[0];
        for (uint16_t i = 1; i < s_score_count; i++) {
            if (s_scores[i].rssi > best->rssi) best = &s_scores[i];
        }
        out->label = "Strongest scent:";
        snprintf(out->value, sizeof(out->value), "%.20s %d",
                 best->ssid[0] ? best->ssid : "<hidden>", (int)best->rssi);
        return true;
    }
    case K_HIDDEN: {
        uint16_t pick = esp_random() % n_hidden;
        for (uint16_t i = 0; i < s_score_count; i++) {
            if (s_scores[i].ssid[0]) continue;
            if (pick--) continue;
            out->label = "Buried bone:";
            snprintf(out->value, sizeof(out->value), "<hidden> ch%u %d",
                     (unsigned)s_scores[i].channel, (int)s_scores[i].rssi);
            return true;
        }
        break;
    }
    case K_5G: {
        uint16_t pick = esp_random() % n_5g;
        for (uint16_t i = 0; i < s_score_count; i++) {
            if (!s_scores[i].band_5g) continue;
            if (pick--) continue;
            out->label = "High band find:";
            snprintf(out->value, sizeof(out->value), "%.20s 5GHz",
                     s_scores[i].ssid[0] ? s_scores[i].ssid : "<hidden>");
            return true;
        }
        break;
    }
    case K_CLOSE: {
        uint16_t pick = esp_random() % n_close;
        for (uint16_t i = 0; i < s_ble.count; i++) {
            const ble_device_t *d = &s_ble.devices[i];
            if (d->suppressed) continue;
            if (d->distance_dm == 0xFFFF || d->distance_dm > 20) continue;
            if (pick--) continue;
            out->label = "Right under my nose:";
            snprintf(out->value, sizeof(out->value), "%.26s",
                     d->name[0] ? d->name
                                : (d->vendor[0] ? d->vendor : "BLE device"));
            return true;
        }
        break;
    }
    case K_NAMED: {
        uint16_t pick = esp_random() % n_named;
        for (uint16_t i = 0; i < s_ble.count; i++) {
            const ble_device_t *d = &s_ble.devices[i];
            if (d->suppressed || !d->name[0]) continue;
            if (pick--) continue;
            out->label = "Dug this up:";
            snprintf(out->value, sizeof(out->value), "%.26s", d->name);
            return true;
        }
        break;
    }
    case K_VENDOR: {
        uint16_t pick = esp_random() % n_vendor;
        for (uint16_t i = 0; i < s_score_count; i++) {
            if (!s_scores[i].vendor[0]) continue;
            if (pick--) continue;
            out->label = "Fresh trail:";
            snprintf(out->value, sizeof(out->value), "%.26s", s_scores[i].vendor);
            return true;
        }
        for (uint16_t i = 0; i < s_ble.count; i++) {
            const ble_device_t *d = &s_ble.devices[i];
            if (d->suppressed || !d->vendor[0]) continue;
            if (pick--) continue;
            out->label = "Fresh trail:";
            snprintf(out->value, sizeof(out->value), "%.26s", d->vendor);
            return true;
        }
        break;
    }
    }
    return false;
}

static void render_pup_dig_locked(void)
{
    pup_dig_find_t find;
    bool got = pup_dig_pick(&find);

    ESP_LOGI(TAG, "SPLASH: PUP_DIG %s%s", got ? find.label : "(nothing)",
             got ? find.value : "");

    display_page_begin();

    display_score_dig_frame(0);

    if (got) {
        draw_center_clip(PY(44), find.label, UI_THEME_MUTED, UI_THEME_BG, 1);
        draw_center_clip(PY(54), find.value, UI_THEME_INK, UI_THEME_BG, 1);
    } else {
#if SC_PANEL_PORTRAIT
        draw_center_clip(PY(44), "Nothing buried here", UI_THEME_MUTED, UI_THEME_BG, 1);
#else
        display_draw_empty("Nothing buried here", UI_THEME_MUTED);
#endif
        draw_center_clip(PY(54), "scan to bury more", UI_THEME_MUTED, UI_THEME_BG, 1);
    }
    draw_action_footer_two(FOOTER_Y_MID, "[1]", "dig more", "[2]", "back");
}

#define TROPHY_VISIBLE_ROWS SC_UI_LIST_ROWS

static void render_pup_trophies_locked(void)
{
    uint16_t total = pup_trophy_earned_count();
    char line[36];

    ESP_LOGI(TAG, "SPLASH: PUP_TROPHIES cursor=%u/%u",
             (unsigned)s_trophy_cursor, (unsigned)total);

    snprintf(line, sizeof(line), "TROPHIES %u/%u",
             (unsigned)total, PUP_TROPHY_COUNT);
    display_page_begin();
    draw_menu_header_plain(line);

    if (total == 0) {
        display_draw_empty("No trophies yet", UI_THEME_INK);
        draw_center_clip(46, "every scan counts", UI_THEME_MUTED, UI_THEME_BG, 1);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[hold]", "back");
        return;
    }
    if (s_trophy_cursor >= total) s_trophy_cursor = 0;

    uint16_t page  = s_trophy_cursor / TROPHY_VISIBLE_ROWS;
    uint16_t start = page * TROPHY_VISIBLE_ROWS;
    const int row_h  = 9;
    const int body_y = 22;

    for (uint16_t r = 0; r < TROPHY_VISIBLE_ROWS; r++) {
        uint16_t n = start + r;
        if (n >= total) break;
        uint16_t id = pup_trophy_earned_at(n);
        if (id == 0xFFFF) break;

        uint8_t  wgt = pup_trophy_weight(id);
        uint16_t col = pup_weight_color(wgt);
        int y = body_y + r * row_h;

        char stars[6];
        memset(stars, '*', wgt);
        stars[wgt] = '\0';
        int spx = (int)wgt * 6;

        snprintf(line, sizeof(line), "%.20s", pup_trophy_name(id));
        if (n == s_trophy_cursor) {
            display_fill_rect(2, y - 1, DISPLAY_W - 4, row_h, col);
            display_draw_string(4, y, line, UI_THEME_BG, col, 1);
            display_draw_string(DISPLAY_W - 4 - spx, y, stars, UI_THEME_BG, col, 1);
        } else {
            display_draw_string(4, y, line, col, UI_THEME_BG, 1);
            display_draw_string(DISPLAY_W - 4 - spx, y, stars, UI_THEME_MUTED,
                                UI_THEME_BG, 1);
        }
    }

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "view");
}

static void render_pup_trophy_detail_locked(void)
{
    uint16_t total = pup_trophy_earned_count();
    if (total == 0) {
        s_ui_mode = UI_MODE_PUP_TROPHIES;
        render_pup_trophies_locked();
        return;
    }
    if (s_trophy_cursor >= total) s_trophy_cursor = 0;
    uint16_t id = pup_trophy_earned_at(s_trophy_cursor);
    if (id == 0xFFFF) {
        s_ui_mode = UI_MODE_PUP_TROPHIES;
        render_pup_trophies_locked();
        return;
    }

    ESP_LOGI(TAG, "SPLASH: PUP_TROPHY_DETAIL id=%u \"%s\"",
             (unsigned)id, pup_trophy_name(id));

    char line[36];
    uint8_t icon = pup_trophy_icon(id);

    display_page_begin();
    display_draw_image_masked_scaled((DISPLAY_W - PUP_ICON_W * 2) / 2, PY(4),
                                     PUP_ICON_W, PUP_ICON_H,
                                     PUP_ICON_PX[icon], PUP_ICON_MASK[icon], 2);

    draw_center_clip(PY(42), pup_trophy_name(id),
                     pup_weight_color(pup_trophy_weight(id)), UI_THEME_BG, 1);
    snprintf(line, sizeof(line), "earned @ boot %u",
             (unsigned)pup_trophy_boot_earned(id));
    draw_center_clip(PY(54), line, UI_THEME_MUTED, UI_THEME_BG, 1);

    draw_action_footer_two(FOOTER_Y_MID, "[1]", "next", "[2]", "back");
}

static void render_pup_trophy_award(uint16_t id)
{
    char line[36];
    uint8_t icon = pup_trophy_icon(id);

    display_page_begin();
    draw_center_clip(PY(4), "TROPHY!", COLOR_AMBER, UI_THEME_BG, 2);
    display_draw_image_masked_scaled((DISPLAY_W - PUP_ICON_W * 2) / 2, PY(24),
                                     PUP_ICON_W, PUP_ICON_H,
                                     PUP_ICON_PX[icon], PUP_ICON_MASK[icon], 2);
    draw_center_clip(PY(58), pup_trophy_name(id),
                     pup_weight_color(pup_trophy_weight(id)), UI_THEME_BG, 1);
    snprintf(line, sizeof(line), "+%u xp", (unsigned)pup_trophy_xp(id));
    draw_center_clip(PY(70), line, UI_THEME_MUTED, UI_THEME_BG, 1);
}

static void draw_menu_footer(void);
typedef enum { RPANE_WIFI, RPANE_BLE, RPANE_PROBES, RPANE_MESH, RPANE_RF, RPANE_PUP, RPANE_MAIN,
               RPANE_MAX } results_pane_t;

static uint8_t results_panes(results_pane_t *panes)
{
    uint8_t n = 0;
    panes[n++] = RPANE_WIFI;
    if (s_advisor_mode == ADVISOR_MODE_ADV) {
        panes[n++] = RPANE_BLE;
        panes[n++] = RPANE_PROBES;
    }
#if SC_ON_PLATFORM

    panes[n++] = RPANE_MESH;
    if (wsc5_survey_has_rf())         panes[n++] = RPANE_RF;
#endif
    panes[n++] = RPANE_PUP;
    panes[n++] = RPANE_MAIN;
    return n;
}

static void render_options_locked(void)
{
    char line[32];

    ESP_LOGI(TAG, "SPLASH: RESULTS_MENU mode=%s nets=%u ble=%u",
             s_advisor_mode == ADVISOR_MODE_LITE ? "Lite" : "Adv",
             (unsigned)s_score_count, (unsigned)s_ble.count);

    display_page_begin();
    draw_menu_header("RESULTS");

    results_pane_t panes[RPANE_MAX];
    uint8_t n = results_panes(panes);
    if (s_results_pane >= n) s_results_pane = 0;

    vp_status_t vpst;
    virtual_pup_get(&vpst);

    int y = UI_WIN_Y;
    for (uint8_t i = 0; i < n && y + UI_ROW_H <= UI_WIN_Y1; i++) {
        bool focus = (i == s_results_pane);
        const char *name; int count = -1;
        sc_icon_id_t icon = SC_ICON_COUNT;
        switch (panes[i]) {
        case RPANE_WIFI:   name = "WiFi";   count = s_score_count;
                           icon = SC_IC_WIFI;    break;
        case RPANE_BLE:    name = "BLE";    count = s_ble.count;
                           icon = SC_IC_BLE;     break;
        case RPANE_PROBES: name = "Probes"; count = probe_req_log_entry_count();
                           icon = SC_IC_SIGNAL;  break;
        case RPANE_PUP:    name = "Pup";    count = vpst.level;
                           icon = SC_IC_HOME;    break;
#if SC_ON_PLATFORM
        case RPANE_MESH:   name = "Mesh";
                           count = (int)wifi_mesh_count() + (wsc5_survey_mesh_nets() > 0 ? wsc5_survey_mesh_nets() : 0);
                           icon = SC_IC_RADIO;   break;
        case RPANE_RF:     name = "RF energy";
                           icon = SC_IC_SIGNAL;  break;
#endif
        default:           name = "Main Menu";
                           icon = SC_IC_TABS;    break;
        }

        if (panes[i] == RPANE_PUP)
            snprintf(line, sizeof(line), "Lv%u", (unsigned)count);
        else if (count >= 0)
            snprintf(line, sizeof(line), "%u", (unsigned)count);
        else
            line[0] = '\0';

        display_draw_row_v(y, name, line[0] ? line : NULL, icon,
                           UI_THEME_INK, UI_THEME_NUM, focus);
        y += UI_ROW_H;
    }
    draw_menu_footer();
}

static void render_wifi_locked(void)
{
    char line[32];

    const char *two_label = "results";

    if (!s_scan_valid) {
        ESP_LOGI(TAG, "SPLASH: WIFI_RESULTS no_scan");
        display_page_begin();
        draw_menu_header_plain("WIFI RESULTS");
        display_draw_empty("No scan yet", UI_THEME_INK);
        draw_action_footer_one(FOOTER_Y_MID, "[hold]", two_label);
        return;
    }

    if (s_score_count == 0) {
        ESP_LOGI(TAG, "SPLASH: WIFI_RESULTS no_safe");
        display_advisor_no_safe(s_score_count, s_n_2g, s_n_5g, s_ble.count);

        display_fill_rect(UI_WIN_X, 64, UI_WIN_W, 16, UI_THEME_BG);
        draw_action_footer_one(FOOTER_Y_MID, "[hold]", two_label);
        return;
    }

    uint16_t disp_count = wifi_disp_count();
    if (s_wifi_index == 0 || s_wifi_index > disp_count) s_wifi_index = 1;

    const ap_score_t *ap = &s_scores[s_wifi_index - 1];

    ESP_LOGI(TAG, "SPLASH: WIFI_RESULTS mode=%s idx=%u/%u ssid=%s",
             s_advisor_mode == ADVISOR_MODE_LITE ? "Lite" : "Adv",
             (unsigned)s_wifi_index, (unsigned)disp_count, ap->ssid);

    if (s_advisor_mode == ADVISOR_MODE_LITE) {
        uint16_t verdict_col = verdict_band_color(analyzer_threat_to_verdict(ap->threat_level));

#if SC_PANEL_LARGE

        display_page_begin();
        snprintf(line, sizeof(line), "%u/%u",
                 (unsigned)s_wifi_index, (unsigned)disp_count);
        draw_menu_header_badge("WIFI RESULTS", line);

        const int wl_pitch = UI_WIN_H / 5;
        const int wl_top   = UI_WIN_Y + (wl_pitch - 8) / 2;

        bool short_ssid = (strlen(ap->ssid) <= (size_t)(UI_WIN_W / 12));
        if (short_ssid) {
            draw_center_clip(wl_top - 3, ap->ssid, UI_THEME_INK, UI_THEME_BG, 2);
        } else {
            draw_center_clip(wl_top, ap->ssid, UI_THEME_INK, UI_THEME_BG, 1);
        }

        display_blit_verdict(wl_top + wl_pitch,
                             analyzer_threat_to_verdict(ap->threat_level));

        draw_center_clip(wl_top + 3 * wl_pitch,
                         ap->vendor[0] ? ap->vendor : "Vendor unknown",
                         verdict_col, UI_THEME_BG, 1);

        {
            char dbm[12];
            snprintf(dbm, sizeof(dbm), "%d dBm", (int)ap->rssi);
            draw_center_kv(wl_top + 4 * wl_pitch,
                           wifi_signal_word(ap->rssi), dbm,
                           UI_THEME_INK, UI_THEME_NUM);
        }

#else

        const uint16_t lite_accent = UI_THEME_TITLE;
        bool short_ssid = (strlen(ap->ssid) <= 13);

        display_page_begin();
        draw_center_clip(6, "WIFI RESULTS", lite_accent, UI_THEME_BG, 1);

        snprintf(line, sizeof(line), "%u/%u",
                 (unsigned)s_wifi_index, (unsigned)disp_count);
        display_draw_string(2, 4, line, lite_accent, UI_THEME_BG, 1);

        const char *sig = wifi_signal_word(ap->rssi);
        display_draw_string(DISPLAY_W - ((int)strlen(sig) * 6) - 2, 4, sig,
                            lite_accent, UI_THEME_BG, 1);

        if (short_ssid) {
            snprintf(line, sizeof(line), "%.13s", ap->ssid);
            draw_center_clip(20, line, UI_THEME_INK, UI_THEME_BG, 2);
        } else {
            snprintf(line, sizeof(line), "%.26s", ap->ssid);
            draw_center_clip(24, line, UI_THEME_INK, UI_THEME_BG, 1);
        }

        display_blit_verdict(40, analyzer_threat_to_verdict(ap->threat_level));

        snprintf(line, sizeof(line), "%.26s",
                 ap->vendor[0] ? ap->vendor : "Vendor unknown");
        draw_center_clip(62, line, verdict_col, UI_THEME_BG, 1);
#endif
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "details");
    } else {

        display_advisor_recommend(ap, (uint8_t)s_wifi_index,
                                  disp_count, s_n_2g, s_n_5g, s_ble.count);
        display_fill_rect(UI_WIN_X, 70, UI_WIN_W, 10, UI_THEME_BG);
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "details");
    }
}

typedef struct {
    uint8_t     class_id;
    const char *label;
} ble_class_row_t;

static const ble_class_row_t s_ble_class_rows[] = {
    { EUI_CLASS_PHONE,            "Phones"    },
    { EUI_CLASS_TABLET,           "Tablets"   },
    { EUI_CLASS_LAPTOP,           "Laptops"   },
    { EUI_CLASS_WEARABLE,         "Wearables" },
    { EUI_CLASS_SMART_GLASSES,    "Glasses"   },
    { EUI_CLASS_AUDIO,            "Audio"     },
    { EUI_CLASS_TRACKER,          "Trackers"  },
    { EUI_CLASS_DRONE,            "Drones"    },
    { EUI_CLASS_IOT_LEAF,         "IoT sens"  },
    { EUI_CLASS_IOT_HUB,          "IoT app"   },
    { EUI_CLASS_ACCESS_CONTROL,   "Access"    },
    { EUI_CLASS_INFRASTRUCTURE,   "Infra"     },
    { EUI_CLASS_SURVEILLANCE_CAM, "Surveil"   },
    { EUI_CLASS_VEHICLE,          "Vehicle"   },
    { EUI_CLASS_MEDICAL,          "Medical"   },
    { EUI_CLASS_POS_PAYMENT,      "POS"       },
    { EUI_CLASS_MAKER_BOARD,      "Devboards" },
    { EUI_CLASS_ATTACK_SIGNAL,    "Pentest"   },
};
#define BLE_CLASS_ROW_COUNT  ((uint8_t)(sizeof(s_ble_class_rows) / sizeof(s_ble_class_rows[0])))

static uint8_t s_ble_class_focus = 0;

static uint16_t ble_class_row_color(uint8_t class_id)
{
    switch (class_id) {
        case EUI_CLASS_ATTACK_SIGNAL:    return UI_THEME_AVOID;
        case EUI_CLASS_SURVEILLANCE_CAM: return UI_THEME_AVOID;
        case EUI_CLASS_TRACKER:          return UI_THEME_CAUTION;
        case EUI_CLASS_DRONE:            return UI_THEME_CAUTION;
        case EUI_CLASS_MAKER_BOARD:      return UI_THEME_CAUTION;
        case EUI_CLASS_ACCESS_CONTROL:   return UI_THEME_OK;
        default:                         return UI_THEME_INK;
    }
}

static bool ble_passes_filter(uint16_t i)
{

    if (s_ble.devices[i].suppressed && s_advisor_mode != ADVISOR_MODE_ADV)
        return false;
    if (s_ble_class_filter == BLE_CLASS_FILTER_NONE) return true;
    uint8_t c = ble_effective_class(&s_ble.devices[i]);
    if (s_ble_class_filter == BLE_CLASS_FILTER_UNKNOWN) {
        for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
            if (s_ble_class_rows[b].class_id == c) return false;
        }
        return true;
    }
    return c == s_ble_class_filter;
}

static uint16_t ble_filter_count(void)
{
    uint16_t n = 0;
    for (uint16_t i = 0; i < s_ble.count; i++) {
        if (ble_passes_filter(i)) n++;
    }
    return n;
}

static uint16_t ble_filter_at(uint16_t filtered_idx)
{
    if (filtered_idx == 0) return 0xFFFF;
    uint16_t n = 0;
    for (uint16_t i = 0; i < s_ble.count; i++) {
        if (ble_passes_filter(i)) {
            n++;
            if (n == filtered_idx) return i;
        }
    }
    return 0xFFFF;
}

static const char *ble_filter_label(void)
{
    if (s_ble_class_filter == BLE_CLASS_FILTER_NONE) return NULL;
    if (s_ble_class_filter == BLE_CLASS_FILTER_UNKNOWN) return "Unknown";
    for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
        if (s_ble_class_rows[b].class_id == s_ble_class_filter) {
            return s_ble_class_rows[b].label;
        }
    }
    return NULL;
}

static void render_ble_locked(void)
{

    const char *two_label = (s_advisor_mode == ADVISOR_MODE_ADV) ? "classes" : "results";

    if (!s_scan_valid) {
        ESP_LOGI(TAG, "SPLASH: BLE_RESULTS no_scan");
        display_page_begin();
        draw_menu_header("BLE RESULTS");
        display_draw_empty("No scan yet", UI_THEME_INK);
        draw_action_footer_one(FOOTER_Y_MID, "[hold]", two_label);
        return;
    }

    uint16_t filtered_total = ble_filter_count();
    const char *filter_label = ble_filter_label();

    if (s_ble.count == 0 || filtered_total == 0) {
        ESP_LOGI(TAG, "SPLASH: BLE_RESULTS none filter=%s",
                 filter_label ? filter_label : "(none)");
        display_page_begin();
        draw_menu_header("BLE RESULTS");
        if (filter_label) {
            char msg[40];
            snprintf(msg, sizeof(msg), "No %s devices", filter_label);
            display_draw_empty(msg, UI_THEME_CAUTION);
        } else {
            display_draw_empty("No devices", UI_THEME_AVOID);
        }
        draw_action_footer_one(FOOTER_Y_MID, "[hold]", two_label);
        return;
    }

    if (s_ble_index == 0 || s_ble_index > filtered_total) s_ble_index = 1;

    uint16_t raw_idx = ble_filter_at(s_ble_index);
    if (raw_idx == 0xFFFF) {

        s_ble_index = 1;
        raw_idx = ble_filter_at(1);
        if (raw_idx == 0xFFFF) return;
    }
    const ble_device_t *d = &s_ble.devices[raw_idx];
    uint16_t band = verdict_band_color(analyzer_threat_to_verdict(d->threat_level));
    char line[40];

    ESP_LOGI(TAG, "SPLASH: BLE_RESULTS mode=%s filter=%s idx=%u/%u name=%s",
             s_advisor_mode == ADVISOR_MODE_LITE ? "Lite" : "Adv",
             filter_label ? filter_label : "(none)",
             (unsigned)s_ble_index, (unsigned)filtered_total,
             d->name[0] ? d->name : "(no local name)");

    display_page_begin();

    if (s_advisor_mode == ADVISOR_MODE_LITE) {
        uint16_t hidden = 0;
        for (uint16_t k = 0; k < s_ble.count; k++)
            if (s_ble.devices[k].suppressed) hidden++;

#if SC_PANEL_LARGE

        display_page_begin();
        snprintf(line, sizeof(line), "%u/%u",
                 (unsigned)s_ble_index, (unsigned)filtered_total);
        draw_menu_header_badge("BLE RESULTS", line);

        const int bl_pitch = UI_WIN_H / 5;
        const int bl_top   = UI_WIN_Y + (bl_pitch - 8) / 2;

        display_blit_verdict(bl_top - 1,
                             analyzer_threat_to_verdict(d->threat_level));

        draw_center_clip(bl_top + 2 * bl_pitch,
                         d->name[0] ? d->name : "(no local name)",
                         UI_THEME_INK, UI_THEME_BG, 1);

        draw_center_clip(bl_top + 3 * bl_pitch,
                         d->vendor[0] ? d->vendor : "Vendor unknown",
                         band, UI_THEME_BG, 1);

        format_distance_line(line, sizeof(line), d->rssi, d->distance_dm);
        {
            const int dy = bl_top + 4 * bl_pitch;
            char anon[16] = "";
            if (hidden > 0)
                snprintf(anon, sizeof(anon), "+%u anon", (unsigned)hidden);
            int dw = (int)strlen(line) * 6;
            int aw = anon[0] ? ((int)strlen(anon) + 1) * 6 : 0;
            int dx = UI_WIN_X + (UI_WIN_W - dw - aw) / 2;
            if (dx < UI_WIN_X) dx = UI_WIN_X;
            display_draw_string(dx, dy, line, UI_THEME_NUM, UI_THEME_BG, 1);
            if (anon[0])
                display_draw_string(dx + dw + 6, dy, anon,
                                    UI_THEME_MUTED, UI_THEME_BG, 1);
        }
#else
        const uint16_t lite_accent = UI_THEME_TITLE;

        display_page_begin();

        display_blit_verdict(2, analyzer_threat_to_verdict(d->threat_level));
        draw_center_clip(24, "BLE RESULTS", lite_accent, UI_THEME_BG, 2);

        snprintf(line, sizeof(line), "%u/%u",
                 (unsigned)s_ble_index, (unsigned)filtered_total);
        display_draw_string(DISPLAY_W - ((int)strlen(line) * 6) - 2, 4, line,
                            lite_accent, UI_THEME_BG, 1);

        if (hidden > 0) {
            snprintf(line, sizeof(line), "+%u anon", (unsigned)hidden);
            display_draw_string(DISPLAY_W - ((int)strlen(line) * 6) - 2, 13, line,
                                UI_THEME_MUTED, UI_THEME_BG, 1);
        }

        snprintf(line, sizeof(line), "%.26s", d->name[0] ? d->name : "(no local name)");
        draw_center_clip(42, line, UI_THEME_INK, UI_THEME_BG, 1);

        snprintf(line, sizeof(line), "%.26s",
                 d->vendor[0] ? d->vendor : "Vendor unknown");
        draw_center_clip(50, line, band, UI_THEME_BG, 1);

        format_distance_line(line, sizeof(line), d->rssi, d->distance_dm);

        draw_center_clip(58, line, UI_THEME_WIFI, UI_THEME_BG, 1);
#endif
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "details");
        return;
    }

    draw_line_clip(4, d->name[0] ? d->name : "(no local name)",
                   UI_THEME_WIFI, UI_THEME_BG);

    if (filter_label) {
        snprintf(line, sizeof(line), "%s %u/%u",
                 filter_label, (unsigned)s_ble_index, (unsigned)filtered_total);
    } else {
        snprintf(line, sizeof(line), "%u/%u",
                 (unsigned)s_ble_index, (unsigned)filtered_total);
    }
    display_draw_string(DISPLAY_W - (int)strlen(line) * 6 - 2, 4, line,
                        filter_label ? UI_THEME_OK : UI_THEME_MUTED, UI_THEME_BG, 1);

    draw_line_clip(22, verdict_label(analyzer_threat_to_verdict(d->threat_level)), band, UI_THEME_BG);
    snprintf(line, sizeof(line), "Ident:%u/100", (unsigned)d->identity_score);
    display_draw_string(DISPLAY_W - (int)strlen(line) * 6 - 2, 22, line,
                        band, UI_THEME_BG, 1);
    draw_line_clip(31, d->company_name[0] ? d->company_name : "company unknown",
                   UI_THEME_INK, UI_THEME_BG);

    {
        uint8_t eff_cls = ble_effective_class_certain(d);
        const char *cls_label = eui_class_label(eff_cls);
        if (cls_label && cls_label[0]) {
            if (d->vendor[0]) {
                snprintf(line, sizeof(line), "%s [%c] - %.20s",
                         cls_label, ble_class_conf_letter(d), d->vendor);
            } else {
                snprintf(line, sizeof(line), "%s [%c]",
                         cls_label, ble_class_conf_letter(d));
            }
            draw_line_clip(40, line, ble_class_row_color(eff_cls), UI_THEME_BG);
        } else {
            draw_line_clip(40, d->vendor[0] ? d->vendor : "vendor unknown",
                           UI_THEME_MUTED, UI_THEME_BG);
        }
    }

    format_distance_line(line, sizeof(line), d->rssi, d->distance_dm);

    draw_center_clip(49, line, UI_THEME_WIFI, UI_THEME_BG, 1);

    snprintf(line, sizeof(line), "%02X:%02X:%02X:%02X:%02X:%02X",
             d->addr[0], d->addr[1], d->addr[2], d->addr[3], d->addr[4], d->addr[5]);
    draw_line_clip(58, line, rgb565be(160, 160, 160), UI_THEME_BG);

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "details");
}

static void render_details_wifi_locked(void)
{
    if (wifi_disp_count() == 0 || s_wifi_index == 0 ||
        s_wifi_index > wifi_disp_count()) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }
    const ap_score_t *ap = &s_scores[s_wifi_index - 1];

    vetter_result_t vr;
    vetter_run(ap, &s_ble, &vr);

    uint8_t total = display_details_wifi_lite(ap, &vr, s_details_page);
    if (total == 0) total = 1;
    s_details_total = total;
    if (s_details_page >= total) {
        s_details_page = 0;
        display_details_wifi_lite(ap, &vr, 0);
    }
}

static void render_details_ble_locked(void)
{
    uint16_t total_filtered = ble_filter_count();
    if (total_filtered == 0 || s_ble_index == 0 || s_ble_index > total_filtered) {
        s_ui_mode = UI_MODE_MAIN;
        s_ble_class_filter = BLE_CLASS_FILTER_NONE;
        render_main_locked();
        return;
    }
    uint16_t raw_idx = ble_filter_at(s_ble_index);
    if (raw_idx == 0xFFFF) {
        s_ui_mode = UI_MODE_MAIN;
        s_ble_class_filter = BLE_CLASS_FILTER_NONE;
        render_main_locked();
        return;
    }
    const ble_device_t *d = &s_ble.devices[raw_idx];

    uint8_t total = display_details_ble_lite(d, s_details_page);
    if (total == 0) total = 1;
    s_details_total = total;
    if (s_details_page >= total) {
        s_details_page = 0;
        display_details_ble_lite(d, 0);
    }
}

static void render_ble_classes_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    uint16_t counts[BLE_CLASS_ROW_COUNT];
    memset(counts, 0, sizeof(counts));
    uint16_t unknown_count = 0;

    for (uint16_t i = 0; i < s_ble.count; i++) {
        if (s_ble.devices[i].suppressed) continue;
        uint8_t c = ble_effective_class(&s_ble.devices[i]);
        bool bucketed = false;
        for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
            if (s_ble_class_rows[b].class_id == c) {
                counts[b]++;
                bucketed = true;
                break;
            }
        }
        if (!bucketed) unknown_count++;
    }

    struct { const char *label; uint16_t count; uint8_t cls; } visible[BLE_CLASS_ROW_COUNT + 1];
    uint8_t n_visible = 0;
    for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
        if (counts[b] > 0) {
            visible[n_visible].label = s_ble_class_rows[b].label;
            visible[n_visible].count = counts[b];
            visible[n_visible].cls   = s_ble_class_rows[b].class_id;
            n_visible++;
        }
    }
    if (unknown_count > 0) {
        visible[n_visible].label = "Unknown";
        visible[n_visible].count = unknown_count;
        visible[n_visible].cls   = EUI_CLASS_UNKNOWN;
        n_visible++;
    }

    if (s_ble_class_focus >= n_visible) s_ble_class_focus = 0;

    ESP_LOGI(TAG, "SPLASH: BLE_CLASSES rows=%u total=%u focus=%u",
             (unsigned)n_visible, (unsigned)s_ble.count, (unsigned)s_ble_class_focus);

    display_page_begin();
    draw_menu_header("CLASSES");

    if (n_visible == 0) {
        display_draw_empty("No devices", UI_THEME_AVOID);
        draw_action_footer_one(FOOTER_Y_MID, "[hold]", "results");
        return;
    }

    const uint8_t max_visible = STAT_ROWS * 2;
    uint8_t shown = n_visible > max_visible ? max_visible : n_visible;

    for (uint8_t r = 0; r < shown; r++) {
        int x = (r < STAT_ROWS) ? STAT_COL0_X : STAT_COL1_X;
        int y = STAT_ROW_Y(r % STAT_ROWS);
        bool focused = (r == s_ble_class_focus);
        uint16_t class_col = ble_class_row_color(visible[r].cls);

        if (focused) {
            display_fill_rect(x - 2, y - (STAT_PITCH - 8) / 2 - 1,
                              STAT_COL_W_AT(r), STAT_PITCH, class_col);
        }

        if (focused) {
            draw_stat_count_on(x, STAT_COL_W_AT(r), y, visible[r].label,
                               (unsigned)visible[r].count,
                               UI_THEME_BG, class_col);
        } else {
            draw_stat_count(x, STAT_COL_W_AT(r), y, visible[r].label,
                            (unsigned)visible[r].count,
                            class_col, UI_THEME_NUM);
        }
    }

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "explore");
}

static uint16_t ssid_category_color(ssid_category_t cat)
{
    switch (cat) {
        case SSID_CAT_PII:       return UI_THEME_AVOID;
        case SSID_CAT_CORPORATE: return UI_THEME_CAUTION;
        case SSID_CAT_HOTEL:
        case SSID_CAT_AIRPORT:   return UI_THEME_OK;
        case SSID_CAT_ISP:
        case SSID_CAT_GENERIC:   return UI_THEME_WIFI;
        case SSID_CAT_HIDDEN:
        case SSID_CAT_OTHER:     return UI_THEME_MUTED;
        default:                 return UI_THEME_MUTED;
    }
}

static void render_probe_log_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    const probe_req_log_aggregate_t *sl = probe_req_log_get();

    ESP_LOGI(TAG, "SPLASH: PROBE_LOG total=%u directed=%u",
             (unsigned)sl->total_probe_reqs,
             (unsigned)sl->directed_probe_reqs);

    display_page_begin();
    draw_menu_header("PROBE LOG");

    uint16_t entries = probe_req_log_entry_count();

    if (sl->total_probe_reqs == 0) {
        display_draw_empty("No probes seen", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_MID, "[2]", "seq");
        return;
    }

    for (uint8_t i = 0; i < SSID_CAT_COUNT; i++) {
        int x = (i < STAT_ROWS) ? STAT_COL0_X : STAT_COL1_X;
        int y = STAT_ROW_Y(i % STAT_ROWS);

        bool seen = (sl->counts[i] > 0);
        uint16_t lcol = seen ? ssid_category_color((ssid_category_t)i)
                             : UI_THEME_MUTED;
        uint16_t vcol = seen ? UI_THEME_NUM : UI_THEME_MUTED;

        draw_stat_count(x, STAT_COL_W_AT(i), y,
                        ssid_category_label((ssid_category_t)i),
                        (unsigned)sl->counts[i], lcol, vcol);
    }

    if (entries > 0) {
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "explore", "[2]", "seq");
    } else {
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "seq");
    }
}

static void render_seq_link_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    const seq_analyzer_aggregate_t *sa = seq_analyzer_get();
    uint16_t entries = seq_analyzer_entry_count();

    ESP_LOGI(TAG, "SPLASH: SEQ_LINK total=%u distinct=%u linked=%u apparent=%u entries=%u",
             (unsigned)sa->total_probe_reqs, (unsigned)sa->distinct_macs,
             (unsigned)sa->linked_pairs, (unsigned)sa->apparent_devices,
             (unsigned)entries);

    display_page_begin();
    draw_menu_header("SEQ");

    if (sa->total_probe_reqs == 0) {
        display_draw_empty("No probes seen", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "ie");
        return;
    }

    uint16_t linked_col = sa->linked_pairs   > 0 ? UI_THEME_CAUTION : UI_THEME_NUM;
    uint16_t drop_col   = sa->entries_dropped > 0 ? UI_THEME_CAUTION : UI_THEME_NUM;

    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(0), "Total",
                    (unsigned)sa->total_probe_reqs, UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(1), "Distinct",
                    (unsigned)sa->distinct_macs,    UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(2), "Linked",
                    (unsigned)sa->linked_pairs,     UI_THEME_INK, linked_col);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(3), "Apparent",
                    (unsigned)sa->apparent_devices, UI_THEME_INK, UI_THEME_NUM);

    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(0), "Seq11",
                    (unsigned)sa->chipset_seq11,    UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(1), "Seq12",
                    (unsigned)sa->chipset_seq12,    UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(2), "Drop",
                    (unsigned)sa->entries_dropped,  UI_THEME_INK, drop_col);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(3), "MACs",
                    (unsigned)entries,              UI_THEME_INK, UI_THEME_NUM);

    if (entries > 0) {
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "explore", "[2]", "ie");
    } else {
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "ie");
    }
}

static void render_ie_sig_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    const ie_signature_aggregate_t *ia = ie_signature_get();
    uint16_t entries = ie_signature_entry_count();

    ESP_LOGI(TAG, "SPLASH: IE_SIG total=%u distinct=%u hashes=%u recog=%u mism=%u entries=%u",
             (unsigned)ia->total_probe_reqs, (unsigned)ia->distinct_macs,
             (unsigned)ia->distinct_hashes, (unsigned)ia->recognized_macs,
             (unsigned)ia->mismatched_macs, (unsigned)entries);

    display_page_begin();
    draw_menu_header("IE");

    if (ia->total_probe_reqs == 0) {
        display_draw_empty("No probes seen", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "anqp");
        return;
    }

    uint16_t recog_col = ia->recognized_macs  > 0 ? UI_THEME_SAFE    : UI_THEME_NUM;
    uint16_t mism_col  = ia->mismatched_macs  > 0 ? UI_THEME_AVOID   : UI_THEME_NUM;
    uint16_t drop_col  = ia->entries_dropped  > 0 ? UI_THEME_CAUTION : UI_THEME_NUM;

    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(0), "Total",
                    (unsigned)ia->total_probe_reqs, UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(1), "Distinct",
                    (unsigned)ia->distinct_macs,    UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(2), "Hashes",
                    (unsigned)ia->distinct_hashes,  UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(3), "Recog",
                    (unsigned)ia->recognized_macs,  UI_THEME_INK, recog_col);

    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(0), "Mism",
                    (unsigned)ia->mismatched_macs,  UI_THEME_INK, mism_col);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(1), "Top",
                    (unsigned)ia->top_hash_macs,    UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(2), "Drop",
                    (unsigned)ia->entries_dropped,  UI_THEME_INK, drop_col);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(3), "MACs",
                    (unsigned)entries,              UI_THEME_INK, UI_THEME_NUM);

    if (entries > 0) {
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "explore", "[2]", "anqp");
    } else {
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "anqp");
    }
}

static void render_anqp_leak_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    const anqp_analyzer_aggregate_t *aa = anqp_analyzer_get();
    uint16_t entries = anqp_analyzer_entry_count();

    ESP_LOGI(TAG, "SPLASH: ANQP_LEAK total=%u distinct=%u univ=%u laa=%u entries=%u",
             (unsigned)aa->total_queries, (unsigned)aa->distinct_macs,
             (unsigned)aa->universal_macs, (unsigned)aa->laa_macs,
             (unsigned)entries);

    display_page_begin();
    draw_menu_header("ANQP");

    if (aa->total_queries == 0) {
        display_draw_empty("No ANQP queries", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "probe");
        return;
    }

    uint16_t univ_col = aa->universal_macs   > 0 ? UI_THEME_AVOID   : UI_THEME_NUM;
    uint16_t laa_col  = aa->laa_macs         > 0 ? UI_THEME_SAFE    : UI_THEME_NUM;
    uint16_t drop_col = aa->entries_dropped  > 0 ? UI_THEME_CAUTION : UI_THEME_NUM;

    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(0), "Total",
                    (unsigned)aa->total_queries,   UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(1), "Distinct",
                    (unsigned)aa->distinct_macs,   UI_THEME_INK, UI_THEME_NUM);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(2), "Univ",
                    (unsigned)aa->universal_macs,  UI_THEME_INK, univ_col);
    draw_stat_count(STAT_COL0_X, STAT_COL0_W, STAT_ROW_Y(3), "LAA",
                    (unsigned)aa->laa_macs,        UI_THEME_INK, laa_col);

    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(0), "Drop",
                    (unsigned)aa->entries_dropped, UI_THEME_INK, drop_col);
    draw_stat_count(STAT_COL1_X, STAT_COL1_W, STAT_ROW_Y(1), "MACs",
                    (unsigned)entries,             UI_THEME_INK, UI_THEME_NUM);

    if (entries > 0) {
        draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "explore", "[2]", "probe");
    } else {
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[2]", "probe");
    }
}

#define EXPLORE_VISIBLE_ROWS SC_UI_LIST_ROWS

#define DIG_ROWS   6
#if SC_PANEL_LARGE
#define DIG_PITCH  (UI_WIN_H / DIG_ROWS)
#define DIG_TOP_Y  (UI_WIN_Y + (DIG_PITCH - 8) / 2)
#else
#define DIG_PITCH  9
#define DIG_TOP_Y  20
#endif
#define DIG_ROW_Y(r) (DIG_TOP_Y + (r) * DIG_PITCH)

#if SC_PANEL_LARGE
#define EXPL_ROW_H   (UI_WIN_H / EXPLORE_VISIBLE_ROWS)
#define EXPL_TOP_Y   (UI_WIN_Y + (EXPL_ROW_H - 8) / 2)
#else
#define EXPL_ROW_H   9
#define EXPL_TOP_Y   22
#endif

typedef struct {
    char     label[24];
    uint16_t hits;
    uint16_t flag_col;
    uint8_t  src_mac[6];
    char     ssid[33];
    bool     has_ssid;
    bool     anqp;
} explore_row_t;

static const char *explore_panel_title(void)
{
    switch (s_explore_panel) {
        case EXP_SEQ:   return "Explore SEQ";
        case EXP_IE:    return "Explore IE";
        case EXP_ANQP:  return "Explore ANQP";
        case EXP_PROBE: default: return "Explore PROBE";
    }
}

static ui_mode_t explore_panel_counts_mode(void)
{
    switch (s_explore_panel) {
        case EXP_SEQ:   return UI_MODE_SEQ_LINK;
        case EXP_IE:    return UI_MODE_IE_SIG;
        case EXP_ANQP:  return UI_MODE_ANQP_LEAK;
        case EXP_PROBE: default: return UI_MODE_PROBE_LOG;
    }
}

static void explore_render_counts_panel(void)
{
    switch (s_explore_panel) {
        case EXP_SEQ:   render_seq_link_locked();  break;
        case EXP_IE:    render_ie_sig_locked();    break;
        case EXP_ANQP:  render_anqp_leak_locked(); break;
        case EXP_PROBE: default: render_probe_log_locked(); break;
    }
}

static uint16_t explore_entry_count(void)
{
    switch (s_explore_panel) {
        case EXP_SEQ:   return seq_analyzer_entry_count();
        case EXP_IE:    return ie_signature_entry_count();
        case EXP_ANQP:  return anqp_analyzer_entry_count();
        case EXP_PROBE: default: return probe_req_log_entry_count();
    }
}

static bool explore_get_row(uint16_t idx, explore_row_t *r)
{
    memset(r, 0, sizeof(*r));
    switch (s_explore_panel) {
    case EXP_PROBE: {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(idx);
        if (!e) return false;
        memcpy(r->src_mac, e->src_mac, 6);
        strlcpy(r->ssid, e->ssid, sizeof(r->ssid));
        r->has_ssid = true;
        r->hits = e->hit_count;
        bool hidden = (e->category == SSID_CAT_HIDDEN) || !e->ssid[0];
        snprintf(r->label, sizeof(r->label), "%.22s", hidden ? "<hidden>" : e->ssid);
        if (!hidden && !e->local_visible) r->flag_col = UI_THEME_AVOID;
        return true;
    }
    case EXP_SEQ: {
        const seq_analyzer_entry_t *e = seq_analyzer_entry_at(idx);
        if (!e) return false;
        memcpy(r->src_mac, e->mac, 6);
        r->hits = e->hit_count;
        snprintf(r->label, sizeof(r->label), "%02X:%02X:%02X", e->mac[3], e->mac[4], e->mac[5]);
        if (e->linked_into) r->flag_col = UI_THEME_CAUTION;
        return true;
    }
    case EXP_IE: {
        const ie_signature_entry_t *e = ie_signature_entry_at(idx);
        if (!e) return false;
        memcpy(r->src_mac, e->mac, 6);
        r->hits = e->hit_count;
        snprintf(r->label, sizeof(r->label), "%02X:%02X:%02X", e->mac[3], e->mac[4], e->mac[5]);
        if (e->mismatch) r->flag_col = UI_THEME_AVOID;
        return true;
    }
    case EXP_ANQP: {
        const anqp_analyzer_entry_t *e = anqp_analyzer_entry_at(idx);
        if (!e) return false;
        memcpy(r->src_mac, e->mac, 6);
        r->hits = e->hit_count;
        r->anqp = true;
        snprintf(r->label, sizeof(r->label), "%02X:%02X:%02X", e->mac[3], e->mac[4], e->mac[5]);
        if (e->universal) r->flag_col = UI_THEME_AVOID;
        return true;
    }
    }
    return false;
}

static void render_probe_explore_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    uint16_t total = explore_entry_count();
    if (total == 0) {
        s_ui_mode = explore_panel_counts_mode();
        explore_render_counts_panel();
        return;
    }
    if (s_explore_cursor >= total) s_explore_cursor = 0;

    ESP_LOGI(TAG, "SPLASH: PROBE_EXPLORE panel=%d cursor=%u/%u",
             (int)s_explore_panel, (unsigned)s_explore_cursor, (unsigned)total);

    display_page_begin();
    draw_menu_header(explore_panel_title());

    uint16_t page  = s_explore_cursor / EXPLORE_VISIBLE_ROWS;
    uint16_t start = page * EXPLORE_VISIBLE_ROWS;

    const int row_h  = EXPL_ROW_H;
    const int body_y = EXPL_TOP_Y;

    char line[40];
    for (uint16_t r = 0; r < EXPLORE_VISIBLE_ROWS; r++) {
        uint16_t idx = start + r;
        if (idx >= total) break;
        explore_row_t row;
        if (!explore_get_row(idx, &row)) break;

        int y = body_y + r * row_h;
        bool focused = (idx == s_explore_cursor);
        uint16_t key_col = row.flag_col ? row.flag_col : UI_THEME_INK;
        uint16_t bg      = focused ? key_col : UI_THEME_BG;
        uint16_t lcol    = focused ? UI_THEME_BG : key_col;

        uint16_t vcol    = focused ? UI_THEME_BG : UI_THEME_NUM;

        if (focused) {

            display_fill_rect(CONTENT_X, y - 1, CONTENT_W, row_h, key_col);
        }
        snprintf(line, sizeof(line), "x%u", (unsigned)row.hits);
        draw_stat_cell(CONTENT_X + 2, CONTENT_W - 4, y, row.label, line,
                       lcol, vcol, bg);
    }

    display_draw_scrollbar(start, EXPLORE_VISIBLE_ROWS, total);

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "dig");
}

static uint16_t probe_dig_total(void)
{
    explore_row_t row;
    if (!explore_get_row(s_explore_cursor, &row)) return 0;
    if (row.has_ssid) return probe_frame_ring_count_for_ssid_mac(row.ssid, row.src_mac);
    return probe_frame_ring_count_for_mac(row.src_mac, row.anqp);
}

static void render_probe_dig_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    explore_row_t row;
    if (!explore_get_row(s_explore_cursor, &row)) {
        s_ui_mode = UI_MODE_PROBE_EXPLORE;
        render_probe_explore_locked();
        return;
    }

    uint16_t total;
    if (row.has_ssid) total = probe_frame_ring_count_for_ssid_mac(row.ssid, row.src_mac);
    else              total = probe_frame_ring_count_for_mac(row.src_mac, row.anqp);

    display_page_begin();

    if (total == 0) {
        draw_menu_header_plain("DIG 0/0");
        display_draw_empty("No frames retained", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[hold]", "back");
        return;
    }
    if (s_dig_frame >= total) s_dig_frame = 0;

    const probe_frame_t *f;
    if (row.has_ssid) f = probe_frame_ring_nth_for_ssid_mac(row.ssid, row.src_mac, s_dig_frame);
    else              f = probe_frame_ring_nth_for_mac(row.src_mac, row.anqp, s_dig_frame);
    if (!f) {
        s_ui_mode = UI_MODE_PROBE_EXPLORE;
        render_probe_explore_locked();
        return;
    }

    ESP_LOGI(TAG, "SPLASH: PROBE_DIG panel=%d frame=%u/%u anqp=%d",
             (int)s_explore_panel, (unsigned)s_dig_frame, (unsigned)total, (int)f->is_anqp);

    char title[20];
    snprintf(title, sizeof(title), "DIG %u/%u", (unsigned)(s_dig_frame + 1), (unsigned)total);
    draw_menu_header_plain(title);

    char line[40];

    snprintf(line, sizeof(line), "%02X:%02X:%02X:%02X:%02X:%02X",
             f->src_mac[0], f->src_mac[1], f->src_mac[2],
             f->src_mac[3], f->src_mac[4], f->src_mac[5]);
    display_draw_string(CONTENT_X, DIG_ROW_Y(0), line,
                        UI_THEME_INK, UI_THEME_BG, 1);

    if (f->is_anqp) {
        display_draw_string(CONTENT_X, DIG_ROW_Y(1), "ANQP/GAS query",
                            UI_THEME_WIFI, UI_THEME_BG, 1);
    } else if (row.has_ssid) {
        if (f->ssid[0]) snprintf(line, sizeof(line), "%s", f->ssid);
        else            snprintf(line, sizeof(line), "<wildcard>");
        display_fit_cols(line, sizeof(line), CONTENT_W / 6);
        display_draw_string(CONTENT_X, DIG_ROW_Y(1), line,
                            UI_THEME_MUTED, UI_THEME_BG, 1);
    } else {
        display_draw_string(CONTENT_X, DIG_ROW_Y(1), "probe-request",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
    }

    snprintf(line, sizeof(line), "%d dBm", (int)f->rssi);
    draw_stat_cell(CONTENT_X, CONTENT_W / 2, DIG_ROW_Y(2), "RSSI", line,
                   UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);
    snprintf(line, sizeof(line), "%u", (unsigned)f->channel);
    draw_stat_cell(CONTENT_X + CONTENT_W / 2, CONTENT_W / 2, DIG_ROW_Y(2),
                   "Ch", line, UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);

    if (!f->is_anqp) {
        snprintf(line, sizeof(line), "%u", (unsigned)f->seq_num);
        draw_stat_cell(CONTENT_X, CONTENT_W / 2, DIG_ROW_Y(3), "Seq", line,
                       UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);
        snprintf(line, sizeof(line), "%u", (unsigned)f->scan_idx);
        draw_stat_cell(CONTENT_X + CONTENT_W / 2, CONTENT_W / 2, DIG_ROW_Y(3),
                       "Scan", line, UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);

        snprintf(line, sizeof(line), "%08lx", (unsigned long)f->ie_hash);
        draw_stat_cell(CONTENT_X, CONTENT_W, DIG_ROW_Y(4), "IE hash", line,
                       UI_THEME_INK, UI_THEME_MUTED, UI_THEME_BG);
    } else {
        snprintf(line, sizeof(line), "%u", (unsigned)f->scan_idx);
        draw_stat_cell(CONTENT_X, CONTENT_W / 2, DIG_ROW_Y(3), "Scan", line,
                       UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);
    }

    snprintf(line, sizeof(line), "+%lu ms", (unsigned long)f->ts_ms);
    draw_stat_cell(CONTENT_X, CONTENT_W, DIG_ROW_Y(5), "Seen at", line,
                   UI_THEME_INK, UI_THEME_NUM, UI_THEME_BG);

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "prev");
}

static void render_ble_explore_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    uint16_t total = ble_filter_count();
    if (total == 0) {
        s_ui_mode = UI_MODE_BLE_CLASSES;
        render_ble_classes_locked();
        return;
    }
    if (s_ble_explore_cursor >= total) s_ble_explore_cursor = 0;

    ESP_LOGI(TAG, "SPLASH: BLE_EXPLORE cursor=%u/%u filter=0x%02X",
             (unsigned)s_ble_explore_cursor, (unsigned)total, s_ble_class_filter);

    display_page_begin();
    draw_menu_header("Explore BLE");

    uint16_t page  = s_ble_explore_cursor / EXPLORE_VISIBLE_ROWS;
    uint16_t start = page * EXPLORE_VISIBLE_ROWS;
    const int row_h  = 9;
    const int body_y = 22;

    char line[40];
    for (uint16_t r = 0; r < EXPLORE_VISIBLE_ROWS; r++) {
        uint16_t fidx = start + r;
        if (fidx >= total) break;
        uint16_t raw = ble_filter_at(fidx + 1);
        if (raw == 0xFFFF) break;
        const ble_device_t *d = &s_ble.devices[raw];

        const char *name = d->name[0] ? d->name :
                           (d->vendor[0] ? d->vendor : "(no name)");
        int y = body_y + r * row_h;
        bool focused = (fidx == s_ble_explore_cursor);
        uint16_t cls_col = ble_class_row_color(ble_effective_class(d));

        if (focused) {
            display_fill_rect(2, y - 1, DISPLAY_W - 4, row_h, cls_col);
            snprintf(line, sizeof(line), "%.16s", name);
            display_draw_string(4, y, line, UI_THEME_BG, cls_col, 1);
            snprintf(line, sizeof(line), "%d", (int)d->rssi);
            int w = (int)strlen(line) * 6;
            display_draw_string(DISPLAY_W - 4 - w, y, line, UI_THEME_BG, cls_col, 1);
        } else {
            snprintf(line, sizeof(line), "%.16s", name);
            display_draw_string(4, y, line, cls_col, UI_THEME_BG, 1);
            snprintf(line, sizeof(line), "%d", (int)d->rssi);
            int w = (int)strlen(line) * 6;
            display_draw_string(DISPLAY_W - 4 - w, y, line, UI_THEME_MUTED, UI_THEME_BG, 1);
        }
    }

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "dig");
}

static void render_ble_dig_locked(void)
{
    if (s_advisor_mode != ADVISOR_MODE_ADV) {
        s_ui_mode = UI_MODE_MAIN;
        render_main_locked();
        return;
    }

    uint16_t dev_total = ble_filter_count();
    uint16_t raw = ble_filter_at(s_ble_explore_cursor + 1);
    if (dev_total == 0 || raw == 0xFFFF) {
        s_ui_mode = UI_MODE_BLE_EXPLORE;
        render_ble_explore_locked();
        return;
    }
    const ble_device_t *d = &s_ble.devices[raw];

    uint16_t total = ble_adv_ring_count_for_addr(d->addr);

    display_page_begin();

    if (total == 0) {
        draw_menu_header_plain("ADV 0/0");
        display_draw_empty("No frames retained", UI_THEME_MUTED);
        draw_action_footer_one(FOOTER_Y_BOTTOM, "[hold]", "back");
        return;
    }
    if (s_ble_dig_frame >= total) s_ble_dig_frame = 0;

    const ble_adv_frame_t *f = ble_adv_ring_nth_for_addr(d->addr, s_ble_dig_frame);
    if (!f) {
        s_ui_mode = UI_MODE_BLE_EXPLORE;
        render_ble_explore_locked();
        return;
    }

    ESP_LOGI(TAG, "SPLASH: BLE_DIG frame=%u/%u len=%u",
             (unsigned)s_ble_dig_frame, (unsigned)total, (unsigned)f->data_len);

    char title[20];
    snprintf(title, sizeof(title), "ADV %u/%u", (unsigned)(s_ble_dig_frame + 1), (unsigned)total);
    draw_menu_header_plain(title);

    char line[40];
    snprintf(line, sizeof(line), "%02X:%02X:%02X:%02X:%02X:%02X",
             f->addr[0], f->addr[1], f->addr[2], f->addr[3], f->addr[4], f->addr[5]);
    display_draw_string(4, 20, line, UI_THEME_INK, UI_THEME_BG, 1);

    const char *pphy = ble_phy_name(f->prim_phy);
    if (f->sec_phy && f->sec_phy != f->prim_phy)
        snprintf(line, sizeof(line), "rssi %d  %s>%s",
                 (int)f->rssi, pphy, ble_phy_name(f->sec_phy));
    else
        snprintf(line, sizeof(line), "rssi %d  phy %s", (int)f->rssi, pphy);
    display_draw_string(4, 29, line, UI_THEME_OK, UI_THEME_BG, 1);

    char fl[6];
    int fp = 0;
    if (f->flags & BLE_ADV_F_LEGACY)      fl[fp++] = 'L';
    if (f->flags & BLE_ADV_F_CONNECTABLE) fl[fp++] = 'C';
    if (f->flags & BLE_ADV_F_SCANNABLE)   fl[fp++] = 'S';
    if (f->flags & BLE_ADV_F_DIRECTED)    fl[fp++] = 'D';
    if (f->flags & BLE_ADV_F_SCAN_RSP)    fl[fp++] = 'R';
    fl[fp] = '\0';

    char txs[8];
    if (f->tx_power == 127) snprintf(txs, sizeof(txs), "n/a");
    else                    snprintf(txs, sizeof(txs), "%d", (int)f->tx_power);

    if (f->sid == 0xFF) snprintf(line, sizeof(line), "tx %s  %s", txs, fl);
    else                snprintf(line, sizeof(line), "tx %s  sid %u  %s",
                                 txs, (unsigned)f->sid, fl);
    display_draw_string(4, 38, line, UI_THEME_MUTED, UI_THEME_BG, 1);

    char hex[40];
    int hp = 0;
    uint8_t show = f->data_len < 8 ? f->data_len : 8;
    for (uint8_t i = 0; i < show && hp < (int)sizeof(hex) - 3; i++)
        hp += snprintf(hex + hp, sizeof(hex) - hp, "%02X", f->data[i]);

    if (f->flags & BLE_ADV_F_CLIPPED)
        snprintf(line, sizeof(line), "len %u/%u: %.10s",
                 (unsigned)f->data_len, (unsigned)f->data_full_len, hex);
    else
        snprintf(line, sizeof(line), "len %u: %.16s", (unsigned)f->data_len, hex);
    display_draw_string(4, 47, line, UI_THEME_WIFI, UI_THEME_BG, 1);

    if (f->data_len > 8) {
        hp = 0;
        for (uint8_t i = 8; i < f->data_len && i < 16 && hp < (int)sizeof(hex) - 3; i++)
            hp += snprintf(hex + hp, sizeof(hex) - hp, "%02X", f->data[i]);
        display_draw_string(4, 56, hex, UI_THEME_WIFI, UI_THEME_BG, 1);
    }

    const char *dstat = (f->data_status == 1) ? " incomplete"
                      : (f->data_status == 2) ? " truncated" : "";
    if (f->periodic_itvl)
        snprintf(line, sizeof(line), "t+%lums sc%u per%u",
                 (unsigned long)f->ts_ms, (unsigned)f->scan_idx,
                 (unsigned)f->periodic_itvl);
    else
        snprintf(line, sizeof(line), "t+%lums  sc%u%s",
                 (unsigned long)f->ts_ms, (unsigned)f->scan_idx, dstat);
    display_draw_string(4, 63, line, UI_THEME_MUTED, UI_THEME_BG, 1);

    draw_action_footer_two(FOOTER_Y_BOTTOM, "[1]", "next", "[2]", "prev");
}

#define DL_ROW_COUNT 2
static void render_download_confirm_locked(void)
{

    ESP_LOGI(TAG, "SPLASH: DOWNLOAD_CONFIRM timeout=%umin sel=%u",
             (unsigned)download_mode_get_timeout_minutes(), (unsigned)s_dl_sel);

    display_page_begin();
    draw_menu_header("LAUNCH AP");

    if (s_dl_sel >= DL_ROW_COUNT) s_dl_sel = 0;

    int y = UI_WIN_Y;
    for (uint8_t i = 0; i < DL_ROW_COUNT && y + UI_ROW_H <= UI_WIN_Y1; i++) {
        char val[12];
        if (i == 0) {
            display_draw_row(y, "Start AP", NULL, SC_IC_CLOUD,
                             UI_THEME_INK, i == s_dl_sel);
        } else {
            snprintf(val, sizeof(val), "%u min",
                     (unsigned)download_mode_get_timeout_minutes());
            display_draw_row(y, "Auto-off", val, SC_IC_MODE,
                             UI_THEME_INK, i == s_dl_sel);
        }
        y += UI_ROW_H;
    }

    draw_menu_footer();
}

#define QR_BG     UI_THEME_PAGE
#define QR_FG     0xFFFFu
#define QR_MUTED  rgb565be(150, 150, 150)

#define QR_BOX_PX 72
static const int s_qr_x0 = 4;
static const int s_qr_y0 = 4;

static void qr_draw_cb(esp_qrcode_handle_t qr)
{
    int size   = esp_qrcode_get_size(qr);
    int border = 2;
    int total  = size + 2 * border;
    int scale  = QR_BOX_PX / total;
    if (scale < 1) scale = 1;
    int px = total * scale;

    display_fill_rect(s_qr_x0, s_qr_y0, px, px, COLOR_WHITE);
    led_reassert();
    for (int y = 0; y < size; y++) {
        for (int x = 0; x < size; x++) {

            const bool corner = (x < 7 && y < 7) || (x >= size - 7 && y < 7) || (x < 7 && y >= size - 7);
            const bool hide = display_redact_on() && download_mode_get_client_count() == 0 && !corner;
            if (hide ? ((x > 7 && y > 7) || (x > 7 && x < size - 8) || (y > 7 && y < size - 8))
                     : esp_qrcode_get_module(qr, x, y)) {
                display_fill_rect(s_qr_x0 + (border + x) * scale,
                                  s_qr_y0 + (border + y) * scale,
                                  scale, scale, COLOR_BLACK);
            }
        }
    }
}

#define DL_RIGHT_X     76
#define DL_COUNT_Y     44
#define DL_JOINED_Y    64
static void draw_download_countdown_locked(void)
{
    char line[20];

    display_fill_rect(DL_RIGHT_X, DL_COUNT_Y - 1, DISPLAY_W - DL_RIGHT_X,
                      DISPLAY_H - (DL_COUNT_Y - 1), QR_BG);
    dl_assert_led_locked();

    uint32_t secs = download_mode_get_seconds_remaining();
    snprintf(line, sizeof(line), "%02u:%02u",
             (unsigned)(secs / 60), (unsigned)(secs % 60));
    uint16_t col = (secs <= 60) ? UI_THEME_CAUTION : UI_THEME_SAFE;
    display_draw_string(DL_RIGHT_X, DL_COUNT_Y, line, col, QR_BG, 2);
    dl_assert_led_locked();

    snprintf(line, sizeof(line), "joined %u/2",
             (unsigned)download_mode_get_client_count());
    display_draw_string(DL_RIGHT_X, DL_JOINED_Y, line, QR_MUTED, QR_BG, 1);
    display_draw_string(DL_RIGHT_X, 73, "[hold] stop", QR_MUTED, QR_BG, 1);
    dl_assert_led_locked();
}

static void render_download_active_locked(void)
{
    download_state_t st = download_mode_get_state();

    ESP_LOGI(TAG, "SPLASH: DOWNLOAD_ACTIVE state=%d", (int)st);

    display_page_begin_bare();
    dl_assert_led_locked();

    if (st != DL_AP_ACTIVE) {

        draw_center_clip(34,
            (st == DL_AP_STOPPING) ? "Stopping..." : "Starting AP...",
            UI_THEME_OK, QR_BG, 1);
        dl_assert_led_locked();
        return;
    }

    const char *ssid = download_mode_get_ssid();
    const char *pass = download_mode_get_passphrase();
    bool joined = (download_mode_get_client_count() > 0);

    char payload[64];
    if (joined) {
        snprintf(payload, sizeof(payload), "http://192.168.4.1/");
    } else {
        snprintf(payload, sizeof(payload), "WIFI:T:WPA2;S:%s;P:%s;;", ssid, pass);
    }
    esp_qrcode_config_t qcfg = ESP_QRCODE_CONFIG_DEFAULT();
    qcfg.display_func       = qr_draw_cb;
    qcfg.max_qrcode_version = 4;
    qcfg.qrcode_ecc_level   = ESP_QRCODE_ECC_LOW;
    if (esp_qrcode_generate(&qcfg, payload) != ESP_OK) {
        display_draw_string(s_qr_x0, 34, "QR err", COLOR_DANGER, QR_BG, 1);
    }
    dl_assert_led_locked();

    display_draw_string(DL_RIGHT_X, 4,  ssid, QR_FG, QR_BG, 1);
    if (joined) {
        display_draw_string(DL_RIGHT_X, 18, "scan to open", QR_MUTED, QR_BG, 1);
        display_draw_string(DL_RIGHT_X, 28, "192.168.4.1", UI_THEME_OK, QR_BG, 1);
    } else {
        display_draw_string(DL_RIGHT_X, 18, "pass:", QR_MUTED, QR_BG, 1);
        display_draw_string(DL_RIGHT_X, 28, pass, UI_THEME_OK, QR_BG, 1);
    }

    s_dl_last_drawn_joined = joined ? 1 : 0;
    draw_download_countdown_locked();
}

typedef struct {
    const char *role;
    const char *name;
    const char *url;
} credit_entry_t;

static const credit_entry_t s_credits[] = {
    { "AUTHOR",      "jLaHire",  "https://github.com/jlahire"   },
    { "CONTRIBUTOR", "Arty",     "https://github.com/Runndownn" },
    { "CONTRIBUTOR", "SedK-CSS", "https://github.com/SedK-CSS"  },
};
#define CREDIT_COUNT ((uint8_t)(sizeof(s_credits) / sizeof(s_credits[0])))

static void render_credits_locked(void)
{
    if (s_credit_index >= CREDIT_COUNT) s_credit_index = 0;
    const credit_entry_t *c = &s_credits[s_credit_index];

    ESP_LOGI(TAG, "SPLASH: CREDITS idx=%u/%u name=%s url=%s",
             (unsigned)(s_credit_index + 1), (unsigned)CREDIT_COUNT, c->name, c->url);

    display_page_begin_bare();

    esp_qrcode_config_t qcfg = ESP_QRCODE_CONFIG_DEFAULT();
    qcfg.display_func       = qr_draw_cb;
    qcfg.max_qrcode_version = 4;
    qcfg.qrcode_ecc_level   = ESP_QRCODE_ECC_LOW;
    if (esp_qrcode_generate(&qcfg, c->url) != ESP_OK) {
        display_draw_string(s_qr_x0, 34, "QR err", COLOR_DANGER, QR_BG, 1);
    }

    const int rw = DISPLAY_W - DL_RIGHT_X;
    display_draw_string(DL_RIGHT_X, 4,  c->role, QR_MUTED, QR_BG, 1);
    display_draw_string(DL_RIGHT_X, 16, c->name, UI_THEME_WIFI,   QR_BG, 1);
    display_draw_string(DL_RIGHT_X, 28, "scan QR", QR_MUTED, QR_BG, 1);

#if SC_HAS_TOUCH
    (void)rw;
    sc_abar_draw("next", NULL, "back");
#else
    draw_action_pair_region(DL_RIGHT_X, rw, 54, "[1]", "next");
    draw_action_pair_region(DL_RIGHT_X, rw, 64, "[2]", "back");
#endif
}

#define MENU_ACTIVITY(slug, MODE_ENUM, render_fn)                     \
    static void slug##_render(void *ctx) { (void)ctx; render_fn(); }  \
    static void slug##_on_enter(void *ctx) {                          \
        (void)ctx;                                                    \
        s_ui_mode = (MODE_ENUM);                                      \
        render_fn();                                                  \
    }                                                                 \
    static const ui_activity_t slug##_activity = {                    \
        .name     = #slug,                                            \
        .on_enter = slug##_on_enter,                                  \
        .render   = slug##_render,                                    \
    }

static void render_data_view_locked(void);
static void render_adv_locked(void);

MENU_ACTIVITY(options,       UI_MODE_OPTIONS,       render_options_locked);

MENU_ACTIVITY(wifi_list,     UI_MODE_WIFI_LIST,     render_wifi_locked);
MENU_ACTIVITY(ble_list,      UI_MODE_BLE_LIST,      render_ble_locked);
MENU_ACTIVITY(details_wifi,  UI_MODE_DETAILS_WIFI,  render_details_wifi_locked);
MENU_ACTIVITY(details_ble,   UI_MODE_DETAILS_BLE,   render_details_ble_locked);

MENU_ACTIVITY(env_summary,   UI_MODE_ENV_SUMMARY,   render_env_summary_locked);

MENU_ACTIVITY(credits,       UI_MODE_CREDITS,       render_credits_locked);

static void menu_render(void);

static void render_ui_locked(void)
{
    if (s_ui_mode != UI_MODE_ADV) g_ui_strip_h = 0;
    switch (s_ui_mode) {
    case UI_MODE_MAIN:          render_main_locked();          break;
    case UI_MODE_MENU:          menu_render();                 break;
    case UI_MODE_PUP:           render_pup_locked();           break;
    case UI_MODE_PUP_INTERACT:  render_pup_interact_locked();  break;
    case UI_MODE_PUP_DIG:       render_pup_dig_locked();       break;
    case UI_MODE_PUP_TROPHIES:  render_pup_trophies_locked();  break;
    case UI_MODE_PUP_TROPHY_DETAIL: render_pup_trophy_detail_locked(); break;

    case UI_MODE_ENV_SUMMARY:
    case UI_MODE_OPTIONS:
    case UI_MODE_CREDITS:
    case UI_MODE_WIFI_LIST:
    case UI_MODE_BLE_LIST:
    case UI_MODE_DETAILS_WIFI:
    case UI_MODE_DETAILS_BLE: {
        const ui_activity_t *a = ui_activity_current();
        if (a && a->render) a->render(NULL);
        break;
    }
    case UI_MODE_DATA_VIEW:     render_data_view_locked();     break;
    case UI_MODE_ADV:           render_adv_locked();           break;
    case UI_MODE_BLE_CLASSES:   render_ble_classes_locked();   break;
    case UI_MODE_PROBE_LOG: render_probe_log_locked(); break;
    case UI_MODE_SEQ_LINK:      render_seq_link_locked();      break;
    case UI_MODE_IE_SIG:        render_ie_sig_locked();        break;
    case UI_MODE_ANQP_LEAK:     render_anqp_leak_locked();     break;
    case UI_MODE_PROBE_EXPLORE: render_probe_explore_locked(); break;
    case UI_MODE_PROBE_DIG:     render_probe_dig_locked();     break;
    case UI_MODE_BLE_EXPLORE:   render_ble_explore_locked();   break;
    case UI_MODE_BLE_DIG:       render_ble_dig_locked();       break;
    case UI_MODE_DOWNLOAD_CONFIRM: render_download_confirm_locked(); break;
    case UI_MODE_DOWNLOAD_ACTIVE:  render_download_active_locked();  break;
    case UI_MODE_LEARN_CONFIRM: render_learn_confirm_locked(); break;
    case UI_MODE_LEARN_WAIT:    render_learn_wait_locked();    break;
#if SC_ON_PLATFORM
    case UI_MODE_SCAN_PICK:     render_scan_pick_locked();     break;
#endif
    case UI_MODE_SCANNING: break;
    case UI_MODE_WALK: break;
    default:                    render_main_locked();          break;
    }

    led_reassert();
}

typedef struct menu_screen menu_screen_t;

typedef struct {
    const char *label;
    const char *(*value)(void);
    void       (*select)(void);
    bool       (*hidden)(void);
} menu_row_t;

struct menu_screen {
    const char     *title;
    const menu_row_t *rows;
    uint8_t         n_rows;
    uint8_t         cursor;

    uint8_t         scroll;
};

#define MENU_STACK_MAX 4
static menu_screen_t *s_menu_stack[MENU_STACK_MAX];
static uint8_t        s_menu_depth = 0;

static uint8_t menu_visible(const menu_screen_t *m, uint8_t *vis, uint8_t *cur_pos)
{
    uint8_t n = 0;
    if (cur_pos) *cur_pos = 0;
    for (uint8_t i = 0; i < m->n_rows; i++) {
        if (m->rows[i].hidden && m->rows[i].hidden()) continue;
        if (cur_pos && i == m->cursor) *cur_pos = n;
        if (n < 16) vis[n] = i;
        n++;
    }
    return n;
}

static void draw_menu_footer(void)
{
#if SC_HAS_TOUCH
    abar_draw_slot(0, "Next");
    abar_draw_slot(1, "Sel");
    abar_draw_slot(2, "Back");
#else
    const int y = 72;
    display_fill_rect(0, y - 1, DISPLAY_W, 9, UI_THEME_BG);
    display_draw_string(2,   y, "[1]",    UI_THEME_SAFE,    UI_THEME_BG, 1);
    display_draw_string(20,  y, "Next",   UI_THEME_INK,   UI_THEME_BG, 1);
    display_draw_string(50,  y, "[2]",    UI_THEME_OK,      UI_THEME_BG, 1);
    display_draw_string(68,  y, "Sel",    UI_THEME_INK,   UI_THEME_BG, 1);
    display_draw_string(92,  y, "[hold]", UI_THEME_CAUTION, UI_THEME_BG, 1);
    display_draw_string(128, y, "Back",   UI_THEME_INK,   UI_THEME_BG, 1);
#endif
}

static sc_icon_id_t menu_row_icon(const char *label)
{
    if (!label) return SC_ICON_COUNT;
    if (!strcmp(label, "Mode"))      return SC_IC_MODE;
    if (!strcmp(label, "Boot scan")) return SC_IC_SCAN;
    if (!strcmp(label, "Adv UI"))    return SC_IC_TABS;
    if (!strcmp(label, "Device"))    return SC_IC_CHIP;
    if (!strcmp(label, "Launch AP")) return SC_IC_CLOUD;
    if (!strcmp(label, "Auto AP"))   return SC_IC_CLOUD;
    if (!strcmp(label, "Lights"))    return SC_IC_LED;
    if (!strcmp(label, "Credits"))   return SC_IC_HOME;
    if (!strcmp(label, "Screen"))    return SC_IC_BRI;
    if (!strcmp(label, "Theme"))     return SC_IC_PALETTE;
    if (!strcmp(label, "LED"))       return SC_IC_LED;
    return SC_ICON_COUNT;
}

static void menu_scroll_to_cursor(menu_screen_t *m, const uint8_t *vis, uint8_t nvis)
{
    if (nvis <= UI_WIN_ROWS_N) { m->scroll = 0; return; }

    uint8_t cur = 0;
    for (uint8_t k = 0; k < nvis; k++) if (vis[k] == m->cursor) { cur = k; break; }

    if (cur < m->scroll)                        m->scroll = cur;
    else if (cur >= m->scroll + UI_WIN_ROWS_N)  m->scroll = (uint8_t)(cur - UI_WIN_ROWS_N + 1);

    uint8_t max_scroll = (uint8_t)(nvis - UI_WIN_ROWS_N);
    if (m->scroll > max_scroll) m->scroll = max_scroll;
}

static void menu_render_screen(menu_screen_t *m)
{
    uint8_t vis[16];
    uint8_t nvis = menu_visible(m, vis, NULL);

    display_page_begin();
    draw_menu_header(m->title);
    if (nvis == 0) { draw_menu_footer(); return; }

    bool on_visible = false;
    for (uint8_t k = 0; k < nvis; k++) if (vis[k] == m->cursor) { on_visible = true; break; }
    if (!on_visible) m->cursor = vis[0];

    menu_scroll_to_cursor(m, vis, nvis);

    int y = UI_WIN_Y;
    for (uint8_t k = m->scroll; k < nvis && y + UI_ROW_H <= UI_WIN_Y1; k++) {
        const menu_row_t *r = &m->rows[vis[k]];
        bool focus = (vis[k] == m->cursor);

        display_draw_row(y, r->label, r->value ? r->value() : NULL,
                         menu_row_icon(r->label), UI_THEME_INK, focus);
        y += UI_ROW_H;
    }

    display_draw_scrollbar(m->scroll, UI_WIN_ROWS_N, nvis);
    draw_menu_footer();
}

static void menu_render(void)
{
    if (s_menu_depth) menu_render_screen(s_menu_stack[s_menu_depth - 1]);
}

static void menu_open_root(menu_screen_t *m)
{
    ui_activity_switch(NULL, NULL);
    uint8_t vis[16];
    (void)menu_visible(m, vis, NULL);
    m->cursor = m->n_rows ? vis[0] : 0;
    m->scroll = 0;
    s_menu_depth = 0;
    s_menu_stack[s_menu_depth++] = m;
    s_ui_mode = UI_MODE_MENU;
    render_ui_locked();
}

static void menu_push(menu_screen_t *m)
{
    if (s_menu_depth < MENU_STACK_MAX) {
        uint8_t vis[16];
        (void)menu_visible(m, vis, NULL);
        m->cursor = m->n_rows ? vis[0] : 0;
        m->scroll = 0;
        s_menu_stack[s_menu_depth++] = m;
    }
    s_ui_mode = UI_MODE_MENU;
    render_ui_locked();
}

static void menu_pop(void)
{
    if (s_menu_depth > 1) {
        s_menu_depth--;
        s_ui_mode = UI_MODE_MENU;
        render_ui_locked();
    } else {
        s_menu_depth = 0;
        s_ui_mode = UI_MODE_MAIN;
        render_ui_locked();
    }
}

static void menu_return_from_leaf(void)
{
    ui_activity_switch(NULL, NULL);
    if (s_menu_depth) {
        s_ui_mode = UI_MODE_MENU;
    } else {
        s_ui_mode = UI_MODE_MAIN;
    }
    render_ui_locked();
}

#if SC_HAS_TOUCH

static void menu_gutter_page(void)
{
    if (!s_menu_depth) return;
    menu_screen_t *m = s_menu_stack[s_menu_depth - 1];

    uint8_t vis[16];
    uint8_t nvis = menu_visible(m, vis, NULL);
    if (nvis <= UI_WIN_ROWS_N) return;

    uint8_t max_scroll = (uint8_t)(nvis - UI_WIN_ROWS_N);
    m->scroll = (m->scroll >= max_scroll)
              ? 0
              : (uint8_t)((m->scroll + UI_WIN_ROWS_N > max_scroll)
                          ? max_scroll : m->scroll + UI_WIN_ROWS_N);
    m->cursor = vis[m->scroll];
    render_ui_locked();
}
#endif

static void menu_cursor_next(void)
{
    if (!s_menu_depth) return;
    menu_screen_t *m = s_menu_stack[s_menu_depth - 1];
    uint8_t vis[16], cur = 0;
    uint8_t nvis = menu_visible(m, vis, &cur);
    if (nvis == 0) return;
    m->cursor = vis[(cur + 1) % nvis];
    render_ui_locked();
}

static void menu_activate(void)
{
    if (!s_menu_depth) return;
    menu_screen_t *m = s_menu_stack[s_menu_depth - 1];
    const menu_row_t *r = &m->rows[m->cursor];
    if (r->select) r->select();
}

static menu_screen_t settings_menu, device_menu, lights_menu;

static const char *menuval_mode(void)
{
    return (s_advisor_mode == ADVISOR_MODE_ADV) ? "Adv" : "Lite";
}
static const char *menuval_brightness(void)
{
    static char b[8];
    snprintf(b, sizeof(b), "%u%%", (unsigned)s_brightness_steps[s_screen_brightness_idx]);
    return b;
}
static const char *menuval_led(void)     { return s_led_enabled     ? "ON" : "OFF"; }
static const char *menuval_auto_ap(void) { return s_auto_ap_enabled ? "ON" : "OFF"; }
static const char *menuval_boot_scan(void)
{
#if SC_ON_PLATFORM
    return !s_boot_scan_enabled ? "OFF" : s_boot_ask ? "ASK" : "LAST";
#else
    return s_boot_scan_enabled ? "ON" : "OFF";
#endif
}

static bool device_used(void) { return sc_tour_done() || pup_trophy_scan_count() > 0; }
static bool tour_at_boot(void)
{

    if (s_tour_at_boot == 2) return !sc_tour_done();
    return s_tour_at_boot >= 0 ? (s_tour_at_boot != 0) : !device_used();
}
static const char *menuval_tour_boot(void) { return tour_at_boot() ? "ON" : "OFF"; }
static const char *menuval_theme(void) { return display_theme_name(s_theme_mode); }

static bool menurow_lite_hidden(void) { return s_advisor_mode != ADVISOR_MODE_ADV; }

static bool menurow_no_touch_hidden(void) { return !SC_HAS_TOUCH || !SC_ADV_UI_ENABLED; }

static void menusel_open_adv_ui(void)
{
    if (!SC_HAS_TOUCH || !SC_ADV_UI_ENABLED) return;

    ui_activity_switch(NULL, NULL);
    sc_adv_open(sc_adv_home_page());
    s_ui_mode = UI_MODE_ADV;
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: open ADV UI");
}

static void menusel_open_tour(void)
{
    if (!SC_HAS_TOUCH || !SC_ADV_UI_ENABLED) return;

    ui_activity_switch(NULL, NULL);
    sc_adv_open(sc_tour_page());
    s_ui_mode = UI_MODE_ADV;
    render_ui_locked();
    ESP_LOGI(TAG, "walkthrough opened");
}

static void tour_maybe_first_boot(void)
{
    if (!SC_HAS_TOUCH || !SC_ADV_UI_ENABLED) return;

    ui_activity_switch(NULL, NULL);
    sc_adv_open(sc_tour_page());
    s_ui_mode = UI_MODE_ADV;
    ESP_LOGI(TAG, "first boot: showing the walkthrough");
}

static void menusel_toggle_mode(void)
{

    s_advisor_mode = (s_advisor_mode == ADVISOR_MODE_ADV) ? ADVISOR_MODE_LITE : ADVISOR_MODE_ADV;
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: mode -> %s", menuval_mode());
}
static void menusel_cycle_brightness(void)
{
    s_screen_brightness_idx = (uint8_t)((s_screen_brightness_idx + 1) % BRIGHTNESS_STEPS_COUNT);
    settings_apply();
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: brightness -> %u%%", (unsigned)s_brightness_steps[s_screen_brightness_idx]);
}
static void menusel_toggle_led(void)
{
    s_led_enabled = !s_led_enabled;
    settings_save();
    if (!s_led_enabled) led_off();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: led -> %s", s_led_enabled ? "on" : "off");
}
static void menusel_toggle_auto_ap(void)
{
    s_auto_ap_enabled = !s_auto_ap_enabled;
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: auto_ap -> %s", s_auto_ap_enabled ? "on" : "off");
}
static void menusel_toggle_tour_boot(void)
{
    s_tour_at_boot = tour_at_boot() ? 0 : 1;
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: tour_boot -> %s", s_tour_at_boot ? "on" : "off");
}
static void menusel_toggle_boot_scan(void)
{
#if SC_ON_PLATFORM

    if (!s_boot_scan_enabled)  { s_boot_scan_enabled = true; s_boot_ask = false; }
    else if (!s_boot_ask)      s_boot_ask = true;
    else                       { s_boot_scan_enabled = false; s_boot_ask = false; }
    scan_cfg_save();
#else
    s_boot_scan_enabled = !s_boot_scan_enabled;
#endif
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: boot_scan -> %s", s_boot_scan_enabled ? "on" : "off");
}

static void menusel_cycle_theme(void)
{
    s_theme_mode = (ui_theme_mode_t)((s_theme_mode + 1) % UI_THEME_COUNT);
    display_theme_set(s_theme_mode);
    settings_save();
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: theme -> %s", display_theme_name(s_theme_mode));
}

static bool menurow_one_theme_hidden(void) { return UI_THEME_COUNT < 2; }

static void menusel_open_device(void) { menu_push(&device_menu); }
static void menusel_open_lights(void) { menu_push(&lights_menu); }
static void menusel_open_credits(void)
{

    s_credit_index = 0;
    ui_activity_switch(&credits_activity, NULL);
    ESP_LOGI(TAG, "MENU: open CREDITS");
}
static void menusel_open_launch_ap(void)
{

    s_dl_sel = 0;
    s_ui_mode = UI_MODE_DOWNLOAD_CONFIRM;
    render_ui_locked();
    ESP_LOGI(TAG, "MENU: open LAUNCH AP");
}

static const menu_row_t settings_rows[] = {
    { "Mode",      menuval_mode,      menusel_toggle_mode,      NULL },
    { "Boot scan", menuval_boot_scan, menusel_toggle_boot_scan, NULL },
    { "Adv UI",    NULL,              menusel_open_adv_ui,      menurow_no_touch_hidden },

    { "Walkthrough", NULL,            menusel_open_tour,        menurow_no_touch_hidden },
    { "Tour at boot", menuval_tour_boot, menusel_toggle_tour_boot, menurow_no_touch_hidden },
    { "Device",    NULL,              menusel_open_device,      NULL },
    { "Launch AP", NULL,              menusel_open_launch_ap,   menurow_lite_hidden },
    { "Auto AP",   menuval_auto_ap,   menusel_toggle_auto_ap,   menurow_lite_hidden },
};
#if SC_ON_PLATFORM

static void menusel_open_launcher(void)
{
    ESP_LOGW(TAG, "MENU: -> launcher");
    sc_plat_to_launcher();
}
#endif
static const menu_row_t device_rows[] = {
    { "Lights",  NULL, menusel_open_lights,  NULL },
    { "Credits", NULL, menusel_open_credits, NULL },
#if SC_ON_PLATFORM
    { "Other firmware", NULL, menusel_open_launcher, NULL },
#endif
};
static const menu_row_t lights_rows[] = {
    { "Screen", menuval_brightness, menusel_cycle_brightness, NULL },
    { "Theme",  menuval_theme,      menusel_cycle_theme,      menurow_one_theme_hidden },
    { "LED",    menuval_led,        menusel_toggle_led,       NULL },
};

#define MENU_ROWS(a) (a), (uint8_t)(sizeof(a) / sizeof((a)[0]))

static menu_screen_t settings_menu = { "SETTINGS", MENU_ROWS(settings_rows), 0, 0 };
static menu_screen_t device_menu   = { "DEVICE",   MENU_ROWS(device_rows),   0, 0 };
static menu_screen_t lights_menu   = { "LIGHTS",   MENU_ROWS(lights_rows),   0, 0 };

sc_view_data_t sc_adv_view_data(void);

uint8_t sc_adv_brightness_percent(void)
{
    return s_brightness_steps[s_screen_brightness_idx];
}

void sc_adv_cycle_brightness(void)
{
    menusel_cycle_brightness();
}

bool sc_adv_led_enabled(void) { return s_led_enabled; }

void sc_adv_toggle_led(void)
{
    menusel_toggle_led();
}

bool sc_adv_mode_is_adv(void) { return s_advisor_mode == ADVISOR_MODE_ADV; }

const char *sc_adv_mode_label(void)       { return menuval_mode(); }
void        sc_adv_toggle_mode(void)      { menusel_toggle_mode(); }

void sc_adv_tour_run_scan(void)
{
    s_regular_scan_override = true;
    s_tour_scan_quick = true;
    s_tour_resume = true;
    g_ui_strip_h = 0;
    s_force_rescan = true;
}

void sc_adv_tour_open_basic(void)
{
    s_ui_mode = UI_MODE_MAIN;
}

void sc_adv_tour_finished(void)
{
    sc_adv_close();
    s_menu_depth = 0;
    s_ui_mode = UI_MODE_MAIN;
}

void sc_adv_set_theme(uint8_t id)
{
    if (id >= UI_THEME_COUNT) return;
    s_theme_mode = (ui_theme_mode_t)id;
    display_theme_set(s_theme_mode);
    settings_save();
    ESP_LOGI(TAG, "theme -> %s", display_theme_name(s_theme_mode));
}

const char *sc_adv_boot_scan_label(void)  { return menuval_boot_scan(); }
const char *sc_adv_tour_boot_label(void)  { return menuval_tour_boot(); }
void        sc_adv_toggle_tour_boot(void) { menusel_toggle_tour_boot(); }
void        sc_adv_toggle_boot_scan(void) { menusel_toggle_boot_scan(); }

const char *sc_adv_auto_ap_label(void)    { return menuval_auto_ap(); }
void        sc_adv_toggle_auto_ap(void)   { menusel_toggle_auto_ap(); }

void        sc_adv_open_launch_ap(void)   { menusel_open_launch_ap(); }
void        sc_adv_open_credits(void)     { menusel_open_credits(); }

static sc_view_data_t view_data(void)
{

    if (s_result_src == RESULT_SRC_SESSION) {
        return (sc_view_data_t){
            .scores      = s_play_scores,
            .score_count = s_play_count,
            .ble         = &s_play_ble,
        };
    }

    return (sc_view_data_t){
        .scores      = s_scores,
        .score_count = s_score_count,
        .ble         = &s_ble,
    };
}

const char *sc_adv_playback_id(void)
{
    return (s_result_src == RESULT_SRC_SESSION) ? s_result_src_id : NULL;
}

esp_err_t sc_adv_playback_load(const char *id)
{
    if (!id || !id[0]) return ESP_ERR_INVALID_ARG;

    replay_stats_t st;
    esp_err_t rc = session_replay_load(id, s_play_scores, ANALYZER_MAX_APS,
                                       &s_play_count, &s_play_ble, &st);
    if (rc != ESP_OK) {

        ESP_LOGW(TAG, "playback: '%s' not loaded (%s)", id, esp_err_to_name(rc));
        return rc;
    }

    s_result_src = RESULT_SRC_SESSION;
    snprintf(s_result_src_id, sizeof(s_result_src_id), "%s", id);
    s_play_stats = st;

    ESP_LOGI(TAG, "playback: source -> session '%s' (%u nets, %u ble)",
             s_result_src_id, (unsigned)s_play_count,
             (unsigned)s_play_ble.count);
    return ESP_OK;
}

esp_err_t sc_adv_compare_run(const char *a, const char *b)
{
    if (!a || !b || !a[0] || !b[0]) return ESP_ERR_INVALID_ARG;

    ap_score_t *scores = heap_caps_malloc(sizeof(ap_score_t) * ANALYZER_MAX_APS,
                                          MALLOC_CAP_SPIRAM);
    ble_results_t *ble = heap_caps_malloc(sizeof(ble_results_t), MALLOC_CAP_SPIRAM);
    if (!scores || !ble) {
        free(scores); free(ble);
        ESP_LOGW(TAG, "compare: no room for the replay buffers");
        return ESP_ERR_NO_MEM;
    }

    esp_err_t rc = ESP_OK;
    sc_compare_begin();

    for (int side = 0; side < 2 && rc == ESP_OK; side++) {
        const char *id = side ? b : a;
        uint16_t n = 0;
        replay_stats_t st;
        rc = session_replay_load(id, scores, ANALYZER_MAX_APS, &n, ble, &st);
        if (rc != ESP_OK) {
            ESP_LOGW(TAG, "compare: '%s' not loaded (%s)", id,
                     esp_err_to_name(rc));
            break;
        }
        sc_compare_add_side(side == 1, scores, n, ble, st.wifi_full, st.ble_full);
    }

    free(scores);
    free(ble);
    if (rc != ESP_OK) return rc;

    sc_compare_finish();

    sc_cmp_stats_t cs;
    sc_compare_stats(&cs);
    ESP_LOGI(TAG, "compare: '%s' vs '%s' -> %u both, %u only-A, %u only-B",
             a, b, (unsigned)cs.both, (unsigned)cs.only_a, (unsigned)cs.only_b);
    return ESP_OK;
}

const replay_stats_t *sc_adv_playback_stats(void)
{
    return (s_result_src == RESULT_SRC_SESSION) ? &s_play_stats : NULL;
}

void sc_adv_playback_clear(void)
{
    if (s_result_src == RESULT_SRC_LIVE) return;
    s_result_src    = RESULT_SRC_LIVE;
    s_result_src_id[0] = '\0';
    s_play_count    = 0;
    s_play_ble.count = 0;
    ESP_LOGI(TAG, "playback: back to LIVE");
}

sc_view_data_t sc_adv_view_data(void) { return view_data(); }

static void render_adv_locked(void)
{
    sc_adv_render();
#if SC_HAS_TOUCH
    abar_draw_slot(0, "Next");
    abar_draw_slot(1, "Sel");
    abar_draw_slot(2, "Back");
#endif
}

static void render_data_view_locked(void)
{
    const sc_view_t *v = sc_view_get(s_view_idx);
    if (!v) return;

    sc_view_data_t d = view_data();

    uint8_t pages = v->page_count ? v->page_count(&d) : 1;
    if (pages && s_view_page >= pages) s_view_page = 0;

    v->render(&d, s_view_page);
    draw_action_footer_two(FOOTER_Y_UPPER, "[1]", "page", "[2]", "view");
    draw_action_footer_one(FOOTER_Y_BOTTOM, "[hold]", "back");
}

static void data_view_open(void)
{
    ui_activity_switch(NULL, NULL);
    s_view_page = 0;
    s_ui_mode = UI_MODE_DATA_VIEW;
    render_ui_locked();

    const sc_view_t *v = sc_view_get(s_view_idx);
    ESP_LOGI(TAG, "MAIN: sel -> DATA VIEW (%s)", v ? v->title : "?");
}

static void log_full_scan_dump(const ap_score_t *scores, uint16_t score_count,
                                const ble_results_t *ble);

static bool ap_threat_before(const ap_score_t *a, const ap_score_t *b)
{
    if (a->threat_level != b->threat_level) return a->threat_level > b->threat_level;
    return a->identity_score > b->identity_score;
}

static bool ble_threat_before(const ble_device_t *a, const ble_device_t *b)
{
    if (a->suppressed != b->suppressed) return !a->suppressed;
    if (a->threat_level != b->threat_level) return a->threat_level > b->threat_level;
    return a->identity_score > b->identity_score;
}

static void reorder_threat_first_aps(ap_score_t *s, uint16_t n)
{
    for (uint16_t i = 1; i < n; i++) {
        ap_score_t key = s[i];
        int j = (int)i - 1;
        while (j >= 0 && ap_threat_before(&key, &s[j])) { s[j + 1] = s[j]; j--; }
        s[j + 1] = key;
    }
}

static void reorder_signal_first_aps(ap_score_t *s, uint16_t n)
{
    for (uint16_t i = 1; i < n; i++) {
        ap_score_t key = s[i];
        int j = (int)i - 1;
        while (j >= 0 && key.rssi > s[j].rssi) { s[j + 1] = s[j]; j--; }
        s[j + 1] = key;
    }
}

static void reorder_threat_first_ble(ble_device_t *d, uint16_t n)
{
    for (uint16_t i = 1; i < n; i++) {
        ble_device_t key = d[i];
        int j = (int)i - 1;
        while (j >= 0 && ble_threat_before(&key, &d[j])) { d[j + 1] = d[j]; j--; }
        d[j + 1] = key;
    }
}

static const char *s_stage_subj[2];
static unsigned s_walk_wifi, s_walk_ble;
static unsigned s_dig_nets, s_dig_ble;
static bool s_screensaver;

static void enter_scan_stage(const char *subject)
{
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_ui_mode = UI_MODE_SCANNING;
    s_stage_subj[0] = subject;
    s_stage_subj[1] = strcmp(subject, "BLUETOOTH") == 0 ? "BLE MESH" : NULL;
    if (!s_screensaver) display_scan_stage_static(subject);
    led_reassert();
    xSemaphoreGive(s_state_mutex);
}

static void pup_count_class(uint8_t cls, pup_scan_stats_t *st)
{
    switch (cls) {
    case EUI_CLASS_PHONE:
    case EUI_CLASS_TABLET:
    case EUI_CLASS_MOBILE:           st->phone++;    break;
    case EUI_CLASS_LAPTOP:           st->laptop++;   break;
    case EUI_CLASS_SMART_GLASSES:
    case EUI_CLASS_WEARABLE:         st->wearable++; break;
    case EUI_CLASS_AUDIO:            st->audio++;    break;
    case EUI_CLASS_MEDICAL:          st->medical++;  break;
    case EUI_CLASS_VEHICLE:
    case EUI_CLASS_AUTOMOTIVE:       st->vehicle++;  break;
    case EUI_CLASS_MAKER_BOARD:      st->maker++;    break;
    case EUI_CLASS_DEV_MODULE:       st->devmod++;   break;
    case EUI_CLASS_BEACON:           st->beacon++;   break;
    case EUI_CLASS_POS_PAYMENT:      st->pos++;      break;
    case EUI_CLASS_ACCESS_CONTROL:   st->access++;   break;
    case EUI_CLASS_INFRASTRUCTURE:   st->infra++;    break;
    case EUI_CLASS_TRACKER:          st->tracker++;  break;
    case EUI_CLASS_DRONE:            st->drone++;    break;
    default: break;
    }
}

static void pup_collect_stats(const ap_score_t *scores, uint16_t count,
                              const ble_results_t *ble, pup_scan_stats_t *st)
{
    memset(st, 0, sizeof(*st));
    st->wifi_n = count;
    st->ble_n  = ble->count;
    st->flock  = flock_detect_distinct();

    uint8_t envt = 0;

    for (uint16_t i = 0; i < count; i++) {
        const ap_score_t *ap = &scores[i];
        if (ap->suppressed) continue;
        if (ap->threat_level > envt) envt = ap->threat_level;

        pup_trophy_smell(ap->vendor);
        pup_count_class(ap->device_class, st);

        if (!ap->ssid[0])               st->hidden++;
        if (ap->band_5g)                st->band5g++;
        if (ap->rssi >= -35)            st->strong_wifi++;
        if (ap->auth == WIFI_AUTH_OPEN) st->open_nets++;
        switch (ap->auth) {
        case WIFI_AUTH_WPA3_PSK:
        case WIFI_AUTH_WPA2_WPA3_PSK:
        case WIFI_AUTH_WPA3_ENTERPRISE:
        case WIFI_AUTH_WPA2_WPA3_ENTERPRISE:
        case WIFI_AUTH_WPA3_ENT_192:    st->wpa3++; break;
        default: break;
        }

        uint16_t fl = ap->eui_flags;
        if ((fl & EUI_FLAG_ENTERPRISE_GRADE) ||
            ap->device_class == EUI_CLASS_ENTERPRISE_AP ||
            ap->auth == WIFI_AUTH_ENTERPRISE)                 st->enterprise++;
        if ((fl & EUI_FLAG_CONSUMER_GRADE) ||
            ap->device_class == EUI_CLASS_CONSUMER_AP)        st->consumer++;
        if ((fl & EUI_FLAG_IOT_DEVICE) ||
            ap->device_class == EUI_CLASS_IOT_HUB ||
            ap->device_class == EUI_CLASS_IOT_LEAF)           st->iot++;
        if ((fl & EUI_FLAG_SURVEILLANCE) ||
            ap->device_class == EUI_CLASS_SURVEILLANCE_CAM)   st->surveil++;
        if ((fl & EUI_FLAG_INVESTIGATION) ||
            ap->device_class == EUI_CLASS_INVESTIGATION ||
            ap->device_class == EUI_CLASS_ATTACK_SIGNAL)      st->investigation++;
        if (fl & EUI_FLAG_KNOWN_MALICIOUS)                    st->malicious++;

        if (icontains(ap->vendor, "axon enterprise"))         st->axon++;

        if (ap->pwnagotchi)    st->pwnagotchi++;
        if (ap->deauth_flood)  st->deauth++;
        if (ap->pmkid_exposed) st->pmkid++;
        if (ap->twin_detected || ap->open_clone ||
            ap->karma_suspect || ap->vendor_mismatch)         st->twin++;
    }

    for (uint16_t i = 0; i < ble->count; i++) {
        const ble_device_t *d = &ble->devices[i];
        if (d->suppressed) continue;
        if (d->threat_level > envt) envt = d->threat_level;

        pup_trophy_smell(d->vendor);
        pup_trophy_smell(d->company_name);

        uint8_t  cls = ble_effective_class(d);
        uint16_t fl  = d->eui_flags | d->bt_company_flags |
                       d->mfg_rule_flags | d->uuid16_flags;
        pup_count_class(cls, st);

        if ((fl & EUI_FLAG_IOT_DEVICE) ||
            cls == EUI_CLASS_IOT_HUB || cls == EUI_CLASS_IOT_LEAF) st->iot++;
        if ((fl & EUI_FLAG_SURVEILLANCE) ||
            cls == EUI_CLASS_SURVEILLANCE_CAM)                st->surveil++;
        if ((fl & EUI_FLAG_INVESTIGATION) ||
            cls == EUI_CLASS_INVESTIGATION ||
            cls == EUI_CLASS_ATTACK_SIGNAL)                   st->investigation++;
        if (fl & EUI_FLAG_KNOWN_MALICIOUS)                    st->malicious++;
        if (icontains(d->vendor, "axon enterprise") ||
            icontains(d->company_name, "axon enterprise"))    st->axon++;

        if (d->is_airtag) {
            st->airtag++;
            if (cls != EUI_CLASS_TRACKER) st->tracker++;
        }
        if (d->has_rid && cls != EUI_CLASS_DRONE) st->drone++;
        if (d->distance_dm != 0xFFFF && d->distance_dm <= 10) st->close_ble++;
    }

    st->env_threat = envt;
}

static uint8_t least_congested_2g_channel(void);

static void learn_begin(int scans, bool reposition, bool fresh, const char *name)
{
    if (scans < 1) scans = 1;
    if (scans > LEARN_MAX_SCANS) scans = LEARN_MAX_SCANS;

    memset(&s_learn, 0, sizeof(s_learn));
    s_learn.active     = true;
    s_learn.reposition = reposition;
    s_learn.fresh      = fresh;
    s_learn.want       = (uint8_t)scans;
    if (name && name[0]) snprintf(s_learn.name, sizeof(s_learn.name), "%s", name);

    env_learn_start(scans, reposition, fresh, s_learn.name);

    char id[SD_SESSION_ID_MAX];
    if (archive_rotate("learn_env", "learn_start", id, sizeof(id)) && s_learn.name[0]) {
        char final_id[SD_SESSION_ID_MAX];
        sd_store_rename_session(id, s_learn.name, s_learn.name,
                                final_id, sizeof(final_id));
    }

    ESP_LOGI(TAG, "LEARN: start %u scans (%s%s) \"%s\"", (unsigned)s_learn.want,
             reposition ? "repositioning" : "stationary",
             fresh ? ", new environment" : ", current environment", s_learn.name);
}

static void learn_finish(const char *reason, bool cancelled)
{
    if (!s_learn.active) return;
    if (cancelled) env_learn_cancel();
#if SC_ON_PLATFORM

    if (cancelled && wsc5_survey_open()) {
        wsc5_survey_scan_done(NULL, 0, s_capture_scan_idx);
        wsc5_survey_take_merged();
    }
#endif

    env_status_t env;
    env_learn_status(&env);
    if (s_learn.name[0]) env_learn_label(-1, s_learn.name);

    archive_rotate("scan", reason, NULL, 0);

    ESP_LOGI(TAG, "LEARN: %s after %u/%u scans — env \"%s\" q=%u",
             cancelled ? "cancelled" : "complete",
             (unsigned)s_learn.done, (unsigned)s_learn.want,
             env.label, (unsigned)env.quality);

    s_learn.active = false;
    s_learn.countdown = 0;
}

static void learn_after_scan(void)
{
    env_run_t run;
    env_learn_run_status(&run);
    s_learn.done = run.done;

    if (!run.active) {
        learn_finish("learn_done", false);

        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        ui_activity_switch(NULL, NULL);
        render_learn_done_locked();
        xSemaphoreGive(s_state_mutex);
        led_apply(0, 200, 83, 8);
        vTaskDelay(pdMS_TO_TICKS(3500));

        if (s_web_ap_relaunch) {
            s_web_ap_relaunch = false;
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            ui_activity_switch(NULL, NULL);
            download_mode_set_channel(least_congested_2g_channel());
            download_mode_request_enable();
            s_dl_last_drawn_state = 0xFF;
            s_ui_mode = UI_MODE_DOWNLOAD_ACTIVE;
            xSemaphoreGive(s_state_mutex);
            led_apply(0, 0, 255, 8);
            ESP_LOGI(TAG, "LEARN: done -> AP back up");
            return;
        }

        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        ui_activity_switch(&env_summary_activity, NULL);
        xSemaphoreGive(s_state_mutex);
        return;
    }

    s_learn.countdown = s_learn.reposition ? LEARN_MOVE_SECONDS : 3;

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    ui_activity_switch(NULL, NULL);
    s_ui_mode = UI_MODE_LEARN_WAIT;
    render_learn_wait_locked();
    xSemaphoreGive(s_state_mutex);
    led_apply(0, 0, 255, 8);

    ESP_LOGI(TAG, "LEARN: %u/%u done, next scan in %us",
             (unsigned)s_learn.done, (unsigned)s_learn.want,
             (unsigned)s_learn.countdown);
}

static void do_scan(void)
{
    static scan_results_t  results;
    static EXT_RAM_BSS_ATTR ap_score_t      scores_tmp[ANALYZER_MAX_APS];
    static EXT_RAM_BSS_ATTR ble_results_t   ble_tmp;
    uint8_t scan_2g = 0, scan_5g = 0;
    TickType_t stage_start = 0, stage_elapsed = 0;
    bool adv  = (s_advisor_mode == ADVISOR_MODE_ADV);

    bool deep = (adv || (s_scan_mask & SM_DEEP)) && !s_regular_scan_override;
    s_regular_scan_override = false;

    static bool s_boot_scan_done = false;
    bool boot_scan = !s_boot_scan_done;
    s_boot_scan_done = true;

    memset(&results,   0, sizeof(results));
    memset(scores_tmp, 0, ANALYZER_MAX_APS * sizeof(ap_score_t));
    memset(&ble_tmp,   0, sizeof(ble_tmp));

    ESP_LOGI(TAG, "SPLASH: SCANNING_WIFI");
    enter_scan_stage((s_scan_mask & SM_WIFI) || s_tour_scan_quick ? "WiFi" : "BLUETOOTH");
    led_apply(128, 0, 128, 8);
    stage_start = xTaskGetTickCount();

    bool quick = s_tour_scan_quick;
    s_tour_scan_quick = false;

    uint8_t want = quick ? SM_LOCAL : (s_scan_mask & SM_LOCAL);
#if SC_ON_PLATFORM
    if (!want && !wsc5_survey_open()) want = SM_LOCAL;
#else
    if (!want) want = SM_LOCAL;
#endif
    const bool do_wifi = want & SM_WIFI, do_ble = want & SM_BLE;
    ESP_LOGI(TAG, "SCAN: %s%s%s", do_wifi ? "wifi " : "", do_ble ? "ble " : "", deep ? "deep" : "");

    esp_err_t wifi_err = ESP_OK;
    if (!do_wifi) {
        results.count = 0;
    } else if (quick) {
        wifi_scan_opts_t qo = {
            .show_hidden  = true,
            .passive      = false,
            .dwell_ms     = TOUR_SCAN_DWELL_MS,
            .band_2g_only = false,
        };
        wifi_err = wifi_scan_run_opts(&results, &qo);
    } else {
        wifi_err = deep
            ? wifi_scan_run_broad(&results, WIFI_ADV_ACTIVE_SWEEPS, WIFI_ADV_MAX_MS)
            : wifi_scan_run(&results);
    }
    if (wifi_err != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi scan failed");
        return;
    }

    for (uint16_t i = 0; i < results.count; i++) {
        if (results.entries[i].band_5g) scan_5g++; else scan_2g++;
    }

    bool retain_detail = adv;
    probe_req_log_set_retention_mode(retain_detail);
    seq_analyzer_set_retention_mode(retain_detail);
    ie_signature_set_retention_mode(retain_detail);
    anqp_analyzer_set_retention_mode(retain_detail);
    probe_frame_ring_set_retention_mode(retain_detail);
    probe_req_log_begin_scan();
    flock_detect_begin_scan();
    sta_tracker_begin_scan();
    seq_analyzer_begin_scan();
    ie_signature_begin_scan();
    anqp_analyzer_begin_scan();
    probe_frame_ring_begin_scan();
    s_capture_scan_idx++;
    if (do_wifi) wifi_sniffer_run(&results, SNIFF_DWELL_MS, adv);
    else         wifi_sniffer_forget();

    for (uint16_t i = 0; i < results.count; i++) {
        probe_req_log_add_beacon_ssid(results.entries[i].ssid);
    }
    uint16_t sniff_n = wifi_sniffer_bssid_count();
    for (uint16_t i = 0; i < sniff_n; i++) {
        const sniffer_rec_t *r = wifi_sniffer_at(i);
        if (r && r->ssid[0]) probe_req_log_add_beacon_ssid(r->ssid);
    }

    for (uint16_t i = 0; i < sniff_n && results.count < WIFI_SCAN_MAX_APS; i++) {
        const sniffer_rec_t *r = wifi_sniffer_at(i);
        if (!r || !r->beacon_seen) continue;
        bool known = false;
        for (uint16_t j = 0; j < results.count; j++) {
            if (memcmp(results.entries[j].bssid, r->bssid, 6) == 0) { known = true; break; }
        }
        if (known) continue;
        ap_record_t *e = &results.entries[results.count++];
        memset(e, 0, sizeof(*e));
        strlcpy(e->ssid, r->ssid, sizeof(e->ssid));
        memcpy(e->bssid, r->bssid, 6);
        e->rssi    = r->rssi;
        e->channel = r->channel;
        e->band_5g = (r->channel >= 36);

        e->auth = r->has_rsn ? WIFI_AUTH_WPA2_PSK
                             : (r->privacy ? WIFI_AUTH_WEP : WIFI_AUTH_OPEN);
    }

    probe_req_log_finalize();
    sta_tracker_finalize();
    seq_analyzer_finalize();
    ie_signature_finalize();
    anqp_analyzer_finalize();

    uint16_t score_count = 0;

    analyzer_run(&results, NULL, scores_tmp, &score_count);
    stage_elapsed = xTaskGetTickCount() - stage_start;
    if (do_wifi && pdTICKS_TO_MS(stage_elapsed) < WIFI_STAGE_MS) {
        vTaskDelay(pdMS_TO_TICKS(WIFI_STAGE_MS - pdTICKS_TO_MS(stage_elapsed)));
    }

    ESP_LOGI(TAG, "SPLASH: SCANNING_BLE");
    if (do_ble) enter_scan_stage("BLUETOOTH");
    {
        size_t free8     = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        size_t largest8  = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
        size_t free_int  = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
        size_t largest_i = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
        size_t free_dma  = heap_caps_get_free_size(MALLOC_CAP_DMA);
        size_t min_ever  = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
        ESP_LOGW(TAG, "HEAP pre-BLE: 8bit free=%u largest=%u | INT free=%u largest=%u | DMA free=%u | min_ever=%u",
                 (unsigned)free8, (unsigned)largest8,
                 (unsigned)free_int, (unsigned)largest_i,
                 (unsigned)free_dma, (unsigned)min_ever);
        heap_caps_print_heap_info(MALLOC_CAP_8BIT);
    }
    stage_start = xTaskGetTickCount();
    ble_adv_ring_set_retention_mode(retain_detail);
    ble_adv_ring_begin_scan();

    uint32_t ble_ms = quick ? TOUR_SCAN_BLE_MS
                    : deep  ? BLE_ADV_SCAN_MS
                            : (boot_scan ? BLE_SCAN_MS : BLE_SNAPSHOT_SCAN_MS);
    if (do_ble) ble_scan_run_ex(&ble_tmp, ble_ms, deep, deep);
    stage_elapsed = xTaskGetTickCount() - stage_start;
    if (do_ble && pdTICKS_TO_MS(stage_elapsed) < BLE_STAGE_MS) {
        vTaskDelay(pdMS_TO_TICKS(BLE_STAGE_MS - pdTICKS_TO_MS(stage_elapsed)));
    }

    analyzer_run(&results, &ble_tmp, scores_tmp, &score_count);

    if (adv) {
        reorder_threat_first_aps(scores_tmp, score_count);
        reorder_threat_first_ble(ble_tmp.devices, ble_tmp.count);
    } else {

        reorder_signal_first_aps(scores_tmp, score_count);
    }

    analyzer_xref_ble(scores_tmp, score_count, &ble_tmp);

    pdc_build(scores_tmp, score_count, &ble_tmp);

    for (uint16_t i = 0; i < score_count; i++) {
        vetter_result_t vtmp;
        vetter_run(&scores_tmp[i], &ble_tmp, &vtmp);
        ESP_LOGI(TAG, "VET[%u] ssid=\"%s\" blocked=%u summary=%s",
                 (unsigned)i, scores_tmp[i].ssid,
                 vtmp.blocked ? 1u : 0u, vtmp.summary);
    }

    capture_emit_twin_findings(s_capture_scan_idx);
    for (uint16_t i = 0; i < score_count; i++) {
        capture_emit_wifi_ap(&scores_tmp[i], s_capture_scan_idx);
        capture_emit_alerts_for_ap(&scores_tmp[i], s_capture_scan_idx);
    }
    for (uint16_t i = 0; i < ble_tmp.count; i++) {
        capture_emit_ble_device(&ble_tmp.devices[i], s_capture_scan_idx);
        capture_emit_tracker_if_applicable(&ble_tmp.devices[i], s_capture_scan_idx);
        capture_emit_drone_rid_if_applicable(&ble_tmp.devices[i], s_capture_scan_idx);
        capture_emit_alerts_for_ble(&ble_tmp.devices[i], s_capture_scan_idx);
    }

    {
        uint16_t sn = wifi_sniffer_bssid_count();
        for (uint16_t i = 0; i < sn; i++) {
            const sniffer_rec_t *sr = wifi_sniffer_at(i);
            if (sr && sr->has_rid)
                capture_emit_drone_rid_wifi(sr, s_capture_scan_idx);
        }
    }
    capture_emit_device_clusters(s_capture_scan_idx);
    capture_emit_ble_addr_stats(&ble_tmp, s_capture_scan_idx);
    bool cap_adv = (s_advisor_mode == ADVISOR_MODE_ADV);
    capture_emit_probe_req_log(probe_req_log_get(), s_capture_scan_idx, cap_adv);

    capture_emit_seq_fingerprint_log(seq_analyzer_get(), s_capture_scan_idx, cap_adv);
    capture_emit_ie_signature_log(ie_signature_get(), s_capture_scan_idx, cap_adv);
    capture_emit_anqp_log(anqp_analyzer_get(), s_capture_scan_idx, cap_adv);

    capture_emit_station_log(s_capture_scan_idx);

    capture_emit_channel_activity(scores_tmp, score_count, s_capture_scan_idx);

    {
        crowd_estimate_t crowd;
        analyzer_crowd_estimate(&ble_tmp, sta_tracker_count(),
                                probe_req_log_get()->total_probe_reqs, &crowd);
        capture_emit_crowd_density(&crowd, s_capture_scan_idx);
    }

    {
        ps_result_t ps;
        public_safety_begin(&ps);
        for (uint16_t i = 0; i < score_count; i++)
            if (!scores_tmp[i].suppressed) public_safety_eval_wifi(&scores_tmp[i], &ps);
        for (uint16_t i = 0; i < ble_tmp.count; i++)
            if (!ble_tmp.devices[i].suppressed) public_safety_eval_ble(&ble_tmp.devices[i], &ps);
        public_safety_finalize(&ps);
        capture_emit_law_enforcement_presence(&ps, s_capture_scan_idx);
    }

    {
        mr_result_t mr;
        medical_responder_begin(&mr);
        for (uint16_t i = 0; i < score_count; i++)
            if (!scores_tmp[i].suppressed) medical_responder_eval_wifi(&scores_tmp[i], &mr);
        for (uint16_t i = 0; i < ble_tmp.count; i++)
            if (!ble_tmp.devices[i].suppressed) medical_responder_eval_ble(&ble_tmp.devices[i], &mr);
        medical_responder_finalize(&mr);
        capture_emit_medical_responder_presence(&mr, s_capture_scan_idx);
    }

    {
        uint16_t cams = sta_tracker_camera_count();
        for (uint16_t i = 0; i < score_count; i++) {
            const ap_score_t *ap = &scores_tmp[i];
            if (ap->suppressed) continue;
            if ((ap->eui_flags & EUI_FLAG_SURVEILLANCE) ||
                ap->device_class == EUI_CLASS_SURVEILLANCE_CAM) cams++;
        }
        for (uint16_t i = 0; i < ble_tmp.count; i++) {
            const ble_device_t *d = &ble_tmp.devices[i];
            if (d->suppressed) continue;
            uint16_t fl = d->eui_flags | d->bt_company_flags | d->mfg_rule_flags |
                          d->uuid16_flags;
            if ((fl & EUI_FLAG_SURVEILLANCE) ||
                ble_effective_class(d) == EUI_CLASS_SURVEILLANCE_CAM) cams++;
        }
        const crowd_estimate_t *cd = analyzer_last_crowd();
        const ps_result_t      *ps = public_safety_last();
        const mr_result_t      *mr = medical_responder_last();

        s_env_ind = (environment_indicators_t){0};
        s_env_ind.camera_count       = cams;
        s_env_ind.camera_conf        = cams ? 70 : 0;
        s_env_ind.public_safety_low  = ps->estimated_officers_low;
        s_env_ind.public_safety_high = ps->estimated_officers_high;
        s_env_ind.public_safety_conf = ps->confidence;
        s_env_ind.phone_like_count   = cd->device_evidence;
        s_env_ind.phone_like_conf    = cd->device_evidence ? 40 : 0;
        s_env_ind.medical_count      = mr->matches;
        s_env_ind.medical_conf       = mr->confidence;
        capture_emit_environment_indicators(&s_env_ind, s_capture_scan_idx);
    }

    vp_feed_result_t pup = virtual_pup_feed(score_count, ble_tmp.count);
    if (pup.leveled_up) {
        ESP_LOGI(TAG, "PUP: leveled up to %u (+%u xp)",
                 (unsigned)pup.new_level, (unsigned)pup.xp_gained);
    }

    pup_scan_stats_t tstats;
    pup_collect_stats(scores_tmp, score_count, &ble_tmp, &tstats);

    tracker_sound_ingest(&ble_tmp);

    {
        env_learn_scan_begin();
        for (uint16_t i = 0; i < score_count; i++) {
            if (scores_tmp[i].suppressed) continue;
            env_learn_scan_ap(scores_tmp[i].bssid, scores_tmp[i].ssid,
                              scores_tmp[i].rssi);
        }
        env_learn_scan_end();
    }

    {
        env_status_t es;
        env_learn_status(&es);

        ident_fold_scan(es.cur, es.known);
    }

    {
        pc_window_begin();
        for (uint16_t i = 0; i < score_count; i++) {
            if (scores_tmp[i].suppressed) continue;
            pc_observe_wifi_ap(scores_tmp[i].bssid, scores_tmp[i].rssi);
        }
        for (uint16_t i = 0; i < ble_tmp.count; i++)
            pc_observe_ble(ble_tmp.devices[i].addr,
                           (uint8_t)ble_tmp.devices[i].addr_subtype,
                           ble_tmp.devices[i].rssi);
        uint16_t sta_n = sta_tracker_entry_count();
        for (uint16_t i = 0; i < sta_n; i++) {
            const sta_entry_t *st = sta_tracker_at(i);
            if (st) pc_observe_wifi_sta(st->mac, st->randomized, st->rssi_last);
        }
        pc_window_end();
    }

    {
        uint8_t worst = 0;
        for (uint16_t i = 0; i < score_count; i++)
            if (!scores_tmp[i].suppressed && scores_tmp[i].threat_level > worst)
                worst = scores_tmp[i].threat_level;
        archive_session_note(score_count, ble_tmp.count, tstats.tracker,
                             worst, s_capture_scan_idx);
    }

    vp_status_t vst;
    virtual_pup_get(&vst);
    uint32_t pup_age = (s_boot_count > vst.birth_boot)
                           ? (s_boot_count - vst.birth_boot) : 0;
    pup_trophy_feed_result_t trophies =
        pup_trophy_feed(&tstats, s_boot_count, pup.new_level, pup_age);
    vp_feed_result_t bonus = virtual_pup_grant_xp(trophies.bonus_xp);
    bool pup_leveled = pup.leveled_up || bonus.leveled_up;
    uint16_t pup_level = bonus.new_level;

    ESP_LOGI(TAG, "SPLASH: SCORING_RESULTS");

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_ui_mode = UI_MODE_SCANNING;
    s_anim_dig = true;
    s_dig_nets = score_count; s_dig_ble = ble_tmp.count;
    display_advisor_scoring_results(score_count, ble_tmp.count);
    xSemaphoreGive(s_state_mutex);
    vTaskDelay(pdMS_TO_TICKS(SCORE_STAGE_MS));

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_anim_dig = false;
    s_ui_mode = UI_MODE_MAIN;
    xSemaphoreGive(s_state_mutex);

    if (pup_leveled) {
        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        render_pup_levelup(pup_level,
                           virtual_pup_title_for_level(pup_level));
        xSemaphoreGive(s_state_mutex);
        if (s_led_enabled) led_apply(0, 200, 0, 16);
        vTaskDelay(pdMS_TO_TICKS(1800));
    }

    uint8_t show_n = trophies.new_count;
    if (show_n > 3) show_n = 3;
    for (uint8_t t = 0; t < show_n; t++) {
        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        render_pup_trophy_award(trophies.new_ids[t]);
        xSemaphoreGive(s_state_mutex);
        if (s_led_enabled) led_apply(255, 160, 0, 16);
        vTaskDelay(pdMS_TO_TICKS(1500));
    }

    uint16_t ble_suppressed = 0;
    for (uint16_t i = 0; i < ble_tmp.count; i++) {
        if (ble_tmp.devices[i].suppressed) ble_suppressed++;
    }
    ESP_LOGI(TAG, "Scan: %u nets (raw APs:%u)  2G:%u  5G:%u  BLE:%u (raw:%u)",
             score_count, (unsigned)results.count, scan_2g, scan_5g,
             (unsigned)(ble_tmp.count - ble_suppressed), ble_tmp.count);

    log_full_scan_dump(scores_tmp, score_count, &ble_tmp);
#if SC_ON_PLATFORM

    {
        env_run_t run;
        env_learn_run_status(&run);
        unsigned mn = 0, mu = 0, mp = 0;
        for (uint16_t i = 0; i < ble_tmp.count; i++) {
            uint8_t m = ble_tmp.devices[i].mesh;
            if (!m) continue;
            mn++;
            if (m & (BLE_MESH_PB_ADV | BLE_MESH_PROV_SVC)) mu++;
            if (m & BLE_MESH_PROXY) mp++;
        }
        if (mn) ESP_LOGI(TAG, "BLE mesh: %u nodes, %u unprovisioned, %u proxies", mn, mu, mp);
        wifi_mesh_build();
        for (unsigned i = 0; i < wifi_mesh_count(); i++) {
            const wmesh_t *wm = wifi_mesh_at(i);
            ESP_LOGI(TAG, "Wi-Fi mesh: \"%s\" %s, %u nodes, %u nets, ev %02X, %s", wm->ssid,
                     wifi_mesh_level_name(wm->level), wm->n_nodes, wm->n_bss, wm->evidence,
                     wm->vendor ? wm->vendor : "?");
        }
        wsc5_survey_ble_mesh(mn, mu, mp);
        if (!s_learn.active || !run.active)
            wsc5_survey_scan_done(&results, (unsigned)(ble_tmp.count - ble_suppressed), s_capture_scan_idx);
    }
#endif

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);

    sc_adv_playback_clear();

    memcpy(s_scores, scores_tmp, score_count * sizeof(ap_score_t));
    s_score_count = score_count;
    memcpy(&s_ble, &ble_tmp, sizeof(ble_results_t));
    s_n_2g        = scan_2g;
    s_n_5g        = scan_5g;
    s_scan_valid  = true;
    s_ui_mode     = UI_MODE_ENV_SUMMARY;
    s_wifi_index  = (s_advisor_mode == ADVISOR_MODE_LITE) ? lite_best_index() : 1;
    s_ble_index   = 1;

    xSemaphoreGive(s_state_mutex);

    if (s_learn.active) {
        learn_after_scan();
        return;
    }

    bool auto_ap = ((s_advisor_mode == ADVISOR_MODE_ADV) && s_auto_ap_enabled) ||
                   s_web_ap_relaunch;
    s_web_ap_relaunch = false;

    if (auto_ap) {
        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        ui_activity_switch(NULL, NULL);
        download_mode_set_channel(least_congested_2g_channel());
        download_mode_request_enable();
        s_dl_last_drawn_state = 0xFF;
        s_ui_mode = UI_MODE_DOWNLOAD_ACTIVE;
        xSemaphoreGive(s_state_mutex);
        led_apply(0, 0, 255, 8);
        ESP_LOGI(TAG, "Auto AP: scan done -> launch AP (timeout %u min)",
                 (unsigned)download_mode_get_timeout_minutes());
        return;
    }

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    if (s_tour_resume) {

        s_tour_resume = false;
        ui_activity_switch(NULL, NULL);
        sc_tour_scan_done();
        s_ui_mode = UI_MODE_ADV;
        render_ui_locked();
        ESP_LOGI(TAG, "walkthrough resumed after its scan");
    } else {
        ui_activity_switch(&env_summary_activity, NULL);
    }
    xSemaphoreGive(s_state_mutex);

    led_for_verdict(analyzer_threat_to_verdict(env_threat_level()));
}

#define DUMP_TAG "sc_dump"

static void log_addr6(const char *prefix, const uint8_t a[6])
{
    ESP_LOGI(DUMP_TAG, "%s%02X:%02X:%02X:%02X:%02X:%02X",
             prefix, a[0], a[1], a[2], a[3], a[4], a[5]);
}

static void dump_one_ap(uint16_t idx, const ap_score_t *s,
                         const sniffer_rec_t *sr,
                         const vetter_result_t *v)
{
    ESP_LOGI(DUMP_TAG, "=== AP[%u] === ssid=\"%s\"", idx, s->ssid);
    ESP_LOGI(DUMP_TAG, "DUMP ident:  bssid=%02X:%02X:%02X:%02X:%02X:%02X "
             "band=%s ch=%u rssi=%d laa=%u suppressed=%u",
             s->bssid[0], s->bssid[1], s->bssid[2],
             s->bssid[3], s->bssid[4], s->bssid[5],
             s->band_5g ? "5GHz" : "2.4GHz",
             (unsigned)s->channel,
             (int)s->rssi, mac_is_laa(s->bssid) ? 1u : 0u,
             s->suppressed ? 1u : 0u);
    ESP_LOGI(DUMP_TAG, "DUMP vendor: \"%s\" match_len=%u class=%u(%s) flags=0x%04X",
             s->vendor[0] ? s->vendor : "(none)",
             (unsigned)s->mac_match_len, (unsigned)s->device_class,
             eui_class_label(s->device_class), (unsigned)s->eui_flags);
    ESP_LOGI(DUMP_TAG, "DUMP crypto: auth=%d rsn=%u pmf_req=%u pmf_cap=%u wps=%u "
             "rsn_grp=%02X%02X%02X-%02u beacon_iv=%u",
             (int)s->auth, s->has_rsn ? 1u : 0u,
             s->rsn_pmf_required ? 1u : 0u,
             s->rsn_pmf_capable ? 1u : 0u,
             s->has_wps ? 1u : 0u,
             s->rsn_group_oui[0], s->rsn_group_oui[1], s->rsn_group_oui[2],
             (unsigned)s->rsn_group_suite, (unsigned)s->beacon_interval);
    ESP_LOGI(DUMP_TAG, "DUMP meta:   country=\"%s\" ie_hash=%08lX wps_mfg=\"%s\" "
             "wps_model=\"%s\"",
             s->country_code[0] ? s->country_code : "?",
             (unsigned long)s->ie_pattern_hash,
             s->wps_manufacturer[0] ? s->wps_manufacturer : "(none)",
             s->wps_model_name[0]   ? s->wps_model_name   : "(none)");
    for (uint8_t k = 0; k < s->vendor_ie_count; k++) {
        ESP_LOGI(DUMP_TAG, "DUMP vIE[%u]: %02X:%02X:%02X name=\"%s\"",
                 k,
                 s->vendor_ie_ouis[k][0], s->vendor_ie_ouis[k][1],
                 s->vendor_ie_ouis[k][2],
                 s->vendor_ie_names[k] ? s->vendor_ie_names[k] : "(unresolved)");
    }
    ESP_LOGI(DUMP_TAG, "DUMP L2L3:   cdp=%u(\"%s\" org=\"%s\" flags=0x%04X cls=%u) "
             "lldp=%u(\"%s\" org=\"%s\" flags=0x%04X cls=%u) "
             "dhcp=%u(vc=\"%s\" opt55_len=%u flags=0x%04X cls=%u) "
             "signal_count=%u",
             s->cdp_count, s->cdp_device_id,
             sr && sr->cdp_org_name ? sr->cdp_org_name : "(none)",
             sr ? sr->cdp_flags : 0, sr ? sr->cdp_class : 0,
             s->lldp_count, s->lldp_system_name,
             sr && sr->lldp_org_name ? sr->lldp_org_name : "(none)",
             sr ? sr->lldp_flags : 0, sr ? sr->lldp_class : 0,
             s->dhcp_count, s->dhcp_vendor_class,
             sr ? sr->dhcp_opt55_len : 0,
             sr ? sr->dhcp_flags : 0, sr ? sr->dhcp_class : 0,
             s->l2l3_signal_count);
    ESP_LOGI(DUMP_TAG, "DUMP score:  base=%u hygiene=-%u identity=%u/%u threat=%u(%s)",
             s->base_quality, s->hygiene,
             s->identity_score, s->identity_conf,
             (unsigned)s->threat_level, analyzer_threat_label(s->threat_level));

    char sig[96];
    sig[0] = '\0';
    #define SIGADD(cond, tok) do { if (cond) { \
        if (sig[0]) strlcat(sig, " ", sizeof(sig)); \
        strlcat(sig, tok, sizeof(sig)); } } while (0)
    SIGADD(s->twin_detected,      "twin");
    SIGADD(s->open_clone,         "open_clone");
    SIGADD(s->karma_suspect,      "karma");
    SIGADD(s->deauth_flood,       "deauth_flood");
    SIGADD(s->pwnagotchi,         "pwnagotchi");
    SIGADD(s->vendor_mismatch,    "vendor_mismatch");
    SIGADD(s->auto_fail,          "auto_fail");
    SIGADD(s->same_oui_multiband, "same_oui_mb");
    #undef SIGADD
    ESP_LOGI(DUMP_TAG, "DUMP signals:%s (radio_count=%u)",
             sig[0] ? sig : " none", s->radio_count);
    if (v) {
        ESP_LOGI(DUMP_TAG, "DUMP vetter: ssid=%d bloc=%d cryp=%d laa=%d twin=%d "
                 "cln=%d blocked=%u",
                 (int)v->check[0], (int)v->check[1], (int)v->check[2],
                 (int)v->check[3], (int)v->check[4], (int)v->check[5],
                 v->blocked ? 1u : 0u);
        for (uint8_t k = 0; k < 6; k++) {
            const char *reason = vetter_check_reason(s, v, k);
            if (reason) ESP_LOGI(DUMP_TAG, "DUMP vet_r[%u]: %s", k, reason);
        }
        ESP_LOGI(DUMP_TAG, "DUMP summary: %s", v->summary);
    }
}

static void dump_one_ble(uint16_t idx, const ble_device_t *d)
{
    static const char *subtype_str[] = {"public","static","rpa","nrpa"};
    ESP_LOGI(DUMP_TAG, "=== BLE[%u] === name=\"%s\"", idx,
             d->name[0] ? d->name : "(no name)");
    log_addr6("DUMP ble_addr: ", d->addr);

    ESP_LOGI(DUMP_TAG, "DUMP ble_id:   subtype=%s vendor=\"%s\" match_len=%u "
             "class=%u(%s) flags=0x%04X%s%s%s",
             d->addr_subtype < 4 ? subtype_str[d->addr_subtype] : "?",
             d->vendor[0] ? d->vendor : "(none)",
             (unsigned)d->mac_match_len,
             (unsigned)d->device_class, eui_class_label(d->device_class),
             (unsigned)d->eui_flags,
             d->scannable ? " scannable" : "",
             d->is_airtag ? " airtag"    : "",
             d->suppressed ? " suppressed" : "");
    ESP_LOGI(DUMP_TAG, "DUMP ble_bt:   cid=0x%04X comp=\"%s\" cls=%u flags=0x%04X "
             "pl=%02X.%02X u16=%u u32=%u u128=%u",
             (unsigned)d->mfg_company_id,
             d->company_name[0] ? d->company_name : "(none)",
             (unsigned)d->bt_company_class, (unsigned)d->bt_company_flags,
             d->mfg_payload[0], d->mfg_payload[1],
             d->num_uuids16, d->num_uuids32, d->num_uuids128);
    for (uint8_t k = 0; k < d->num_uuids16; k++) {
        ESP_LOGI(DUMP_TAG, "DUMP ble_u16[%u]: 0x%04X", k, (unsigned)d->uuids16[k]);
    }
    ESP_LOGI(DUMP_TAG, "DUMP ble_cat:  rule=\"%s\" cls=%u sub=0x%02X flags=0x%04X",
             d->mfg_rule_name ? d->mfg_rule_name : "(none)",
             (unsigned)d->mfg_rule_class, (unsigned)d->mfg_rule_subtype,
             (unsigned)d->mfg_rule_flags);
    ESP_LOGI(DUMP_TAG, "DUMP ble_apl:  sub=0x%02X name=\"%s\" cls=%u flags=0x%04X "
                       "state=0x%02X ev=\"%s\"",
             (unsigned)d->apple_subtype,
             d->apple_subtype_name ? d->apple_subtype_name : "(none)",
             (unsigned)d->apple_subtype_class, (unsigned)d->apple_subtype_flags,
             (unsigned)d->apple_state,
             d->apple_evidence[0] ? d->apple_evidence : "");
    ESP_LOGI(DUMP_TAG, "DUMP ble_ms:   name=\"%s\" cls=%u flags=0x%04X",
             d->ms_subtype_name ? d->ms_subtype_name : "(none)",
             (unsigned)d->ms_subtype_class, (unsigned)d->ms_subtype_flags);
    ESP_LOGI(DUMP_TAG, "DUMP ble_fp:   model=0x%06lX name=\"%s\"",
             (unsigned long)d->fastpair_model_id,
             d->fastpair_name ? d->fastpair_name : "(none)");
    ESP_LOGI(DUMP_TAG, "DUMP ble_uuid: u32=\"%s\" cls=%u flags=0x%04X | "
             "u128=\"%s\" cls=%u flags=0x%04X",
             d->uuid32_name  ? d->uuid32_name  : "(none)",
             (unsigned)d->uuid32_class,  (unsigned)d->uuid32_flags,
             d->uuid128_name ? d->uuid128_name : "(none)",
             (unsigned)d->uuid128_class, (unsigned)d->uuid128_flags);
    ESP_LOGI(DUMP_TAG, "DUMP ble_nm:   name_rule=\"%s\" cls=%u flags=0x%04X",
             d->name_rule_name ? d->name_rule_name : "(none)",
             (unsigned)d->name_rule_class, (unsigned)d->name_rule_flags);
    const char *phy_str = (d->prim_phy == 1) ? "1M"
                        : (d->prim_phy == 2) ? "2M"
                        : (d->prim_phy == 3) ? "Coded"
                        : "?";
    ESP_LOGI(DUMP_TAG, "DUMP ble_sig:  rssi=%d tx=%d dist=%udm phy=%s",
             (int)d->rssi,
             d->tx_power == 127 ? -59 : (int)d->tx_power,
             (unsigned)(d->distance_dm == 0xFFFF ? 0 : d->distance_dm),
             phy_str);
    uint16_t t = d->trust_q88;
    uint16_t t_int  = t >> 8;
    uint16_t t_frac = ((t & 0xFF) * 10000) >> 8;
    ESP_LOGI(DUMP_TAG, "DUMP ble_scr:  base=%u trust=%u.%04u(q88=%u) "
             "identity=%u/%u threat=%u(%s)",
             d->base_quality, (unsigned)t_int, (unsigned)t_frac, (unsigned)t,
             d->identity_score, d->identity_conf,
             (unsigned)d->threat_level, analyzer_threat_label(d->threat_level));
    uint8_t eff_cls = ble_effective_class(d);
    uint8_t eff_cls_certain = ble_effective_class_certain(d);
    ESP_LOGI(DUMP_TAG, "DUMP ble_conf: vendor=%u class=%u src=%s eff_cls=%u(%s) "
             "eff_cls_certain=%u(%s)",
             (unsigned)d->vendor_conf, (unsigned)d->class_conf,
             ble_class_source_label(d->class_source),
             (unsigned)eff_cls, eui_class_label(eff_cls),
             (unsigned)eff_cls_certain, eui_class_label(eff_cls_certain));
}

static void log_full_scan_dump(const ap_score_t *scores, uint16_t score_count,
                                const ble_results_t *ble)
{
    ESP_LOGI(DUMP_TAG, "=================== FULL SCAN DUMP ====================");
    ESP_LOGI(DUMP_TAG, "DUMP totals: wifi_nets=%u ble_devices=%u",
             score_count, ble ? ble->count : 0);
    for (uint16_t i = 0; i < score_count; i++) {
        const sniffer_rec_t *sr = wifi_sniffer_get(scores[i].bssid);
        vetter_result_t vr;
        vetter_run(&scores[i], ble, &vr);
        dump_one_ap(i, &scores[i], sr, &vr);
    }
    if (ble) {
        for (uint16_t i = 0; i < ble->count; i++) {
            dump_one_ble(i, &ble->devices[i]);
        }
    }

    const probe_req_log_aggregate_t *sl = probe_req_log_get();
    ESP_LOGI(DUMP_TAG, "=== PROBE-REQ LOG ===");
    ESP_LOGI(DUMP_TAG, "DUMP flock_candidate: hits=%u distinct=%u  "
             "(wildcard probe from a Flock OUI; shared-OEM, candidate only)",
             (unsigned)flock_detect_hits(), (unsigned)flock_detect_distinct());
    ESP_LOGI(DUMP_TAG, "DUMP camera_sweep: stations=%u cameras=%u "
             "(client OUI = surveillance vendor)",
             (unsigned)sta_tracker_count(), (unsigned)sta_tracker_camera_count());
    for (uint16_t i = 0; i < sta_tracker_entry_count(); i++) {
        const sta_entry_t *e = sta_tracker_at(i);
        if (!e || !e->is_camera) continue;

        ESP_LOGI(DUMP_TAG, "DUMP camera_sta: %02X:%02X:%02X:%02X:%02X:%02X "
                 "vendor=%s frames=%u up=%u dn=%u rnd=%u rssi=%d/%d ch=%u "
                 "bssid=%02X:%02X:%02X:%02X:%02X:%02X dur=%lums",
                 e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5],
                 e->vendor ? e->vendor : "?", (unsigned)e->frames,
                 (unsigned)e->frames_uplink, (unsigned)e->frames_downlink,
                 e->randomized ? 1u : 0u, (int)e->rssi_last, (int)e->rssi_best,
                 (unsigned)e->channel,
                 e->bssid[0], e->bssid[1], e->bssid[2], e->bssid[3], e->bssid[4], e->bssid[5],
                 (unsigned long)(e->last_seen_ms - e->first_seen_ms));
    }
    ESP_LOGI(DUMP_TAG, "DUMP probe_total:    %u  (directed=%u)  "
             "detail=%u (dropped=%u)",
             (unsigned)sl->total_probe_reqs,
             (unsigned)sl->directed_probe_reqs,
             (unsigned)sl->detail_entries,
             (unsigned)sl->detail_dropped);
    ESP_LOGI(DUMP_TAG, "DUMP probe_pii:      %u",
             (unsigned)sl->counts[SSID_CAT_PII]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_corp:     %u",
             (unsigned)sl->counts[SSID_CAT_CORPORATE]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_hotel:    %u",
             (unsigned)sl->counts[SSID_CAT_HOTEL]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_airport:  %u",
             (unsigned)sl->counts[SSID_CAT_AIRPORT]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_isp:      %u",
             (unsigned)sl->counts[SSID_CAT_ISP]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_openchain:%u",
             (unsigned)sl->counts[SSID_CAT_GENERIC]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_other:    %u",
             (unsigned)sl->counts[SSID_CAT_OTHER]);
    ESP_LOGI(DUMP_TAG, "DUMP probe_hidden:   %u",
             (unsigned)sl->counts[SSID_CAT_HIDDEN]);

    ESP_LOGI(DUMP_TAG, "DUMP probe_local:    %u  remote_saved:%u",
             (unsigned)sl->local_visible_probes,
             (unsigned)sl->remote_saved_probes);

    uint16_t probe_n = probe_req_log_entry_count();
    if (probe_n > 0) {
        for (uint16_t i = 0; i < probe_n; i++) {
            const probe_req_log_entry_t *pe = probe_req_log_entry_at(i);
            if (!pe) continue;
            const char *flag = (pe->category == SSID_CAT_HIDDEN)
                                   ? "hidden"
                                   : (pe->local_visible ? "local" : "REMOTE");
            ESP_LOGI(DUMP_TAG,
                     "DUMP probe[%u]: ssid=\"%s\" mac=%02X:%02X:%02X:%02X:%02X:%02X "
                     "cat=%s %s scan=%u..%u hits=%u",
                     (unsigned)i,
                     pe->ssid[0] ? pe->ssid : "(hidden)",
                     pe->src_mac[0], pe->src_mac[1], pe->src_mac[2],
                     pe->src_mac[3], pe->src_mac[4], pe->src_mac[5],
                     ssid_category_label(pe->category), flag,
                     (unsigned)pe->first_seen_scan,
                     (unsigned)pe->last_seen_scan,
                     (unsigned)pe->hit_count);
        }
    }

    const seq_analyzer_aggregate_t *sa = seq_analyzer_get();
    ESP_LOGI(DUMP_TAG, "=== SEQ LINKABILITY ===");
    ESP_LOGI(DUMP_TAG, "DUMP seq_total:      %u  (distinct_macs=%u)",
             (unsigned)sa->total_probe_reqs,
             (unsigned)sa->distinct_macs);
    ESP_LOGI(DUMP_TAG, "DUMP seq_linked:     %u  (apparent_devices=%u)",
             (unsigned)sa->linked_pairs,
             (unsigned)sa->apparent_devices);
    ESP_LOGI(DUMP_TAG, "DUMP seq_chipset:    seq11=%u  seq12=%u  (dropped=%u)",
             (unsigned)sa->chipset_seq11,
             (unsigned)sa->chipset_seq12,
             (unsigned)sa->entries_dropped);

    const ie_signature_aggregate_t *ia = ie_signature_get();
    ESP_LOGI(DUMP_TAG, "=== IE SIGNATURES ===");
    ESP_LOGI(DUMP_TAG, "DUMP ie_total:       %u  (distinct_macs=%u)",
             (unsigned)ia->total_probe_reqs,
             (unsigned)ia->distinct_macs);
    ESP_LOGI(DUMP_TAG, "DUMP ie_hashes:      distinct=%u  top=0x%08lx  top_macs=%u  dropped=%u",
             (unsigned)ia->distinct_hashes,
             (unsigned long)ia->top_hash,
             (unsigned)ia->top_hash_macs,
             (unsigned)ia->entries_dropped);
    ESP_LOGI(DUMP_TAG, "DUMP ie_xcheck:      recognized=%u  mismatched=%u",
             (unsigned)ia->recognized_macs,
             (unsigned)ia->mismatched_macs);

    const anqp_analyzer_aggregate_t *aa = anqp_analyzer_get();
    ESP_LOGI(DUMP_TAG, "=== ANQP LEAKAGE ===");
    ESP_LOGI(DUMP_TAG, "DUMP anqp_total:     %u  (distinct_macs=%u)",
             (unsigned)aa->total_queries,
             (unsigned)aa->distinct_macs);
    ESP_LOGI(DUMP_TAG, "DUMP anqp_leak:      universal=%u  laa=%u  (dropped=%u)",
             (unsigned)aa->universal_macs,
             (unsigned)aa->laa_macs,
             (unsigned)aa->entries_dropped);

    ESP_LOGI(DUMP_TAG, "=== DEVICE CLUSTERS ===");
    ESP_LOGI(DUMP_TAG, "DUMP clusters: %u  (edges=%u)",
             (unsigned)pdc_cluster_count(), (unsigned)pdc_edge_count());
    for (uint8_t c = 0; c < pdc_cluster_count(); c++) {
        const pdc_cluster_t *cl = pdc_cluster_get(c);
        if (!cl) continue;
        ESP_LOGI(DUMP_TAG, "DUMP cluster[%u]: members=%u conf=%u%%",
                 c, (unsigned)cl->total_members, (unsigned)cl->confidence);
        for (uint16_t e = 0; e < pdc_edge_count(); e++) {
            const pdc_edge_t *ed = pdc_edge_get(e);
            if (!ed || pdc_cluster_of(ed->kind_a, ed->idx_a) != (int8_t)c)
                continue;
            ESP_LOGI(DUMP_TAG,
                     "DUMP   edge: %s[%u] <-> %s[%u]  %s %u%%",
                     ed->kind_a == PDC_NODE_WIFI ? "wifi" : "ble", ed->idx_a,
                     ed->kind_b == PDC_NODE_WIFI ? "wifi" : "ble", ed->idx_b,
                     pdc_evidence_label(ed->evidence), ed->confidence);
        }
    }

    {
        capture_ring_stats_t cs;
        capture_ring_get_stats(&cs);
        ESP_LOGI(DUMP_TAG, "=== CAPTURE RING ===");
        ESP_LOGI(DUMP_TAG, "DUMP capture_ring: cap=%u used=%u recs_live=%u "
                 "recs_total=%u dropped=%u bytes_total=%llu",
                 (unsigned)cs.capacity, (unsigned)cs.bytes_used,
                 (unsigned)cs.records_current, (unsigned)cs.records_total,
                 (unsigned)cs.records_dropped,
                 (unsigned long long)cs.bytes_total);
    }

    ESP_LOGI(DUMP_TAG, "=================== END SCAN DUMP =====================");
}

static void render_sleep_locked(bool force);

static struct { int x, dir, frame, lane, lane_n; } s_dog = { .dir = +1 };

static void dog_home(void)
{
    s_dog.x = display_scan_walk_x_min(); s_dog.dir = +1;
    s_dog.frame = 0; s_dog.lane = 0; s_dog.lane_n = 0;
}

static void dog_step(void)
{
    const int step = 6, xmin = display_scan_walk_x_min(), xmax = display_scan_walk_x_max();
    const int lanes = display_sniff_lanes();
    display_sniff_frame(s_dog.lane, s_dog.x, s_dog.dir < 0, s_dog.frame);
    s_dog.frame ^= 1;
    if (s_dog.dir > 0 ? s_dog.x >= xmax : s_dog.x <= xmin) {

        int next;
        if (++s_dog.lane_n < lanes) next = s_dog.lane_n;
        else if (lanes > 1) { next = (int)(esp_random() % (uint32_t)(lanes - 1)); if (next >= s_dog.lane) next++; }
        else next = 0;
        if (next != s_dog.lane) display_sniff_clear_lane(s_dog.lane);
        s_dog.lane = next;
        s_dog.dir = -s_dog.dir;
        s_dog.x = s_dog.dir > 0 ? xmin : xmax;
        s_dog.frame = 0;
    } else {
        s_dog.x += s_dog.dir * step;
        if (s_dog.x > xmax) s_dog.x = xmax;
        if (s_dog.x < xmin) s_dog.x = xmin;
    }
}

#if SC_ON_PLATFORM

static volatile uint8_t s_hop_dog;
static void hop_dog_task(void *arg)
{
    (void)arg;
    while (s_hop_dog == 1) { dog_step(); display_flush(); vTaskDelay(pdMS_TO_TICKS(160)); }
    s_hop_dog = 0;
    vTaskDelete(NULL);
}

static void hop_dog_begin(void)
{
    sc_dog_t d;
    if (!sc_plat_screen_kept(&d)) return;
    dog_home();
    if (d.lane < display_sniff_lanes()) {
        s_dog.x = d.x; s_dog.dir = d.dir; s_dog.frame = d.frame; s_dog.lane = d.lane; s_dog.lane_n = d.lane_n;
    }
    display_sniff_frame(s_dog.lane, s_dog.x, s_dog.dir < 0, s_dog.frame);
    display_scan_stage_static("WiFi");
    display_flush();
    s_hop_dog = 1;
    if (xTaskCreate(hop_dog_task, "sc_hopdog", 3072, NULL, 4, NULL) != pdPASS) s_hop_dog = 0;
}

static void hop_dog_end(void)
{
    if (s_hop_dog) s_hop_dog = 2;
    while (s_hop_dog) vTaskDelay(pdMS_TO_TICKS(10));
}
#endif

static void scan_anim_task(void *arg)
{
    int walk_div = 0;
    int subj_div = 0, subj_i = 0;
    int dig_frame = 0, dig_div = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(80));
        if (!s_state_mutex) continue;
        xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        {

            static int64_t last_us; static int last_min = -1;
            int64_t now = esp_timer_get_time();
            if (now - last_us >= 1000000) {
                last_us = now;
                time_t t = time(NULL); struct tm tm; localtime_r(&t, &tm);
#if SC_PLATFORM_CYD
                {
                    sc_gps_fix_t f; sc_gps_get(&f);
                    capture_set_position(f.valid && f.age_ms < 5000, f.lat_e7, f.lon_e7);
                    int bp = sc_batt_percent();
                    static int last_bp = -2;
                    display_set_battery(bp);
                    if (bp != last_bp && !s_screensaver && s_ui_mode != UI_MODE_SCANNING && s_ui_mode != UI_MODE_WALK)
                        display_title_clock();
                    last_bp = bp;
                }
#endif
                if (s_screensaver) render_sleep_locked(false);
                else if (tm.tm_min != last_min && s_ui_mode != UI_MODE_SCANNING && s_ui_mode != UI_MODE_WALK)
                    display_title_clock();
                last_min = tm.tm_min;
            }
        }
        if (s_screensaver) {

        } else if ((s_ui_mode == UI_MODE_SCANNING && s_anim_dig) ||
            s_ui_mode == UI_MODE_PUP_DIG) {

            display_score_dig_frame(dig_frame);
            led_reassert();
            if (++dig_div >= 2) { dig_div = 0; dig_frame = (dig_frame + 1) % 3; }
        } else if (s_ui_mode == UI_MODE_SCANNING || s_ui_mode == UI_MODE_WALK) {

            if (++walk_div >= 2) {
                walk_div = 0;
                if (s_ui_mode == UI_MODE_SCANNING && s_stage_subj[1] && ++subj_div >= 12) {
                    subj_div = 0; subj_i ^= 1;
                    display_scan_stage_subject(s_stage_subj[subj_i]);
                } else if (!s_stage_subj[1]) {
                    subj_div = 0; subj_i = 0;
                }
                dog_step();
                led_reassert();
            }
        } else {
            dog_home();
            s_stage_subj[1] = NULL;
            walk_div = 0; dig_frame = 0; dig_div = 0;
        }
        xSemaphoreGive(s_state_mutex);
    }
}

static uint8_t least_congested_2g_channel(void);

typedef enum {
    WALK_PH_WIFI_START = 0,
    WALK_PH_WIFI_WAIT,
    WALK_PH_BLE_START,
    WALK_PH_BLE_WAIT,
    WALK_PH_FOLD,
} walk_phase_t;

typedef struct {
    pup_walk_summary_t cur;
    bool abort;
    bool cap_hit;
    uint8_t  phase;

    uint32_t drawn_sec;
    uint16_t drawn_wifi;
    uint16_t drawn_ble;
    bool     drawn_any;
} walk_ctx_t;

#define WALK_TICK_MS  120u

static void walk_on_enter(void *ctx)
{
    (void)ctx;
    virtual_pup_walk_start();
    s_walk_end_requested = false;

    s_capture_scan_idx++;

    archive_rotate("walk", "walk_start", NULL, 0);

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_ui_mode = UI_MODE_WALK;
    display_walk_screen(virtual_pup_name(), 0, 0, 0, false);
    xSemaphoreGive(s_state_mutex);
    if (s_led_enabled) led_apply(0, 128, 64, 8);
}

static void walk_sink_wifi(const ap_score_t *ap, uint32_t walk_id)
{
    capture_emit_wifi_ap_walk(ap, s_capture_scan_idx, walk_id);
    capture_emit_alerts_for_ap(ap, s_capture_scan_idx);
}

static void walk_sink_ble(const ble_device_t *d, uint32_t walk_id)
{
    capture_emit_ble_device_walk(d, s_capture_scan_idx, walk_id);
    capture_emit_tracker_if_applicable(d, s_capture_scan_idx);
    capture_emit_drone_rid_if_applicable(d, s_capture_scan_idx);
    capture_emit_alerts_for_ble(d, s_capture_scan_idx);
}

static const pup_walk_sink_t s_walk_sink = {
    .on_new_wifi = walk_sink_wifi,
    .on_new_ble  = walk_sink_ble,
};

static void walk_loop(void *ctx)
{
    walk_ctx_t *w = (walk_ctx_t *)ctx;
    static scan_results_t  walk_wifi;
    static EXT_RAM_BSS_ATTR ap_score_t walk_scores[ANALYZER_MAX_APS];
    static EXT_RAM_BSS_ATTR ble_results_t walk_ble;
    static uint32_t walk_slice = 0;

    if (s_walk_end_requested) { w->abort = true; return; }

    switch (w->phase) {
    case WALK_PH_WIFI_START: {
        bool include_5g = (walk_slice % WIFI_WARDRIVE_5G_EVERY) == 0;

        pc_window_begin();
        memset(&walk_wifi, 0, sizeof(walk_wifi));
        w->phase = (wifi_scan_async_start_wardrive(include_5g) == ESP_OK)
                     ? WALK_PH_WIFI_WAIT : WALK_PH_BLE_START;
        break;
    }

    case WALK_PH_WIFI_WAIT:
        if (wifi_scan_async_state() == WIFI_SCAN_ASYNC_RUNNING) break;
        if (wifi_scan_async_collect(&walk_wifi) == ESP_OK) {
            uint16_t walk_score_count = 0;
            memset(walk_scores, 0, sizeof(walk_scores));
            analyzer_run(&walk_wifi, NULL, walk_scores, &walk_score_count);
            for (uint16_t i = 0; i < walk_score_count; i++) {
                const ap_score_t *ap = &walk_scores[i];
                bool safe = ap->auth != WIFI_AUTH_OPEN && ap->auth != WIFI_AUTH_WEP;
                virtual_pup_walk_note_wifi_ap(ap, safe);
                pc_observe_wifi_ap(ap->bssid, ap->rssi);
            }
            virtual_pup_walk_end_wifi_sweep();
        }
        w->phase = WALK_PH_BLE_START;
        break;

    case WALK_PH_BLE_START:
        memset(&walk_ble, 0, sizeof(walk_ble));
        w->phase = (ble_scan_start_ex(&walk_ble, WALK_BLE_WINDOW_MS, true, false) == ESP_OK)
                     ? WALK_PH_BLE_WAIT : WALK_PH_FOLD;
        break;

    case WALK_PH_BLE_WAIT:
        if (ble_scan_busy()) break;

        if (ble_scan_finish(&walk_ble) == ESP_OK) {
            for (uint16_t i = 0; i < walk_ble.count; i++) {
                virtual_pup_walk_note_ble_device(&walk_ble.devices[i]);
                pc_observe_ble(walk_ble.devices[i].addr,
                               (uint8_t)walk_ble.devices[i].addr_subtype,
                               walk_ble.devices[i].rssi);
            }
            virtual_pup_walk_end_ble_window();
        }
        w->phase = WALK_PH_FOLD;
        break;

    case WALK_PH_FOLD:
    default:
        pc_window_end();
        walk_slice++;
        w->phase = WALK_PH_WIFI_START;
        break;
    }

    virtual_pup_walk_get_current(&w->cur);
    if (w->cur.duration_sec >= WALK_MAX_SEC) w->cap_hit = true;
}

static void walk_render(void *ctx)
{
    walk_ctx_t *w = (walk_ctx_t *)ctx;
    if (w->drawn_any && w->cur.duration_sec == w->drawn_sec &&
        w->cur.wifi_unique_bssid == w->drawn_wifi &&
        w->cur.ble_unique_devices == w->drawn_ble) return;

    w->drawn_sec  = w->cur.duration_sec;
    w->drawn_wifi = w->cur.wifi_unique_bssid;
    w->drawn_ble  = w->cur.ble_unique_devices;
    w->drawn_any  = true;

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    s_walk_wifi = w->cur.wifi_unique_bssid;
    s_walk_ble  = w->cur.ble_unique_devices;
    if (s_ui_mode == UI_MODE_WALK && !s_screensaver)
        display_walk_screen(virtual_pup_name(), w->cur.duration_sec,
                            w->cur.wifi_unique_bssid, w->cur.ble_unique_devices, false);
    xSemaphoreGive(s_state_mutex);
}

static void walk_on_exit(void *ctx)
{
    (void)ctx;

    wifi_scan_async_cancel();
    ble_scan_cancel();

    pup_walk_summary_t done = {0};
    if (virtual_pup_walk_end(&done)) {
        virtual_pup_grant_xp(done.xp_awarded);

        capture_emit_pup_walk(&done);

        archive_session_note(done.wifi_unique_bssid,
                             done.ble_unique_devices,
                             0, 0,
                             done.wifi_sweeps ? done.wifi_sweeps : 1);
    }

    archive_rotate("scan", "walk_end", NULL, 0);

    virtual_pup_walk_release();

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    display_walk_screen(virtual_pup_name(), done.duration_sec,
                        done.wifi_unique_bssid, done.ble_unique_devices, true);
    xSemaphoreGive(s_state_mutex);
    vTaskDelay(pdMS_TO_TICKS(1500));

    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    download_mode_set_channel(least_congested_2g_channel());
    download_mode_request_enable();
    s_dl_last_drawn_state = 0xFF;
    s_ui_mode = UI_MODE_DOWNLOAD_ACTIVE;
    led_apply(0, 0, 255, 8);
    render_ui_locked();
    xSemaphoreGive(s_state_mutex);
}

static const ui_activity_t walk_activity = {
    .name     = "walk",
    .on_enter = walk_on_enter,
    .loop     = walk_loop,
    .render   = walk_render,
    .on_exit  = walk_on_exit,
};

static void do_walk(void)
{
    walk_ctx_t ctx = {0};
    ui_activity_switch(&walk_activity, &ctx);

    while (!s_walk_end_requested) {
        ctx.abort = false;
        walk_activity.loop(&ctx);
        if (ctx.abort) break;
        walk_activity.render(&ctx);
        if (ctx.cap_hit) break;
        vTaskDelay(pdMS_TO_TICKS(WALK_TICK_MS));
    }

    ui_activity_switch(NULL, &ctx);
}

static void scan_task_run(bool walk)
{
    if (!wifi_owner_scanner_begin()) {

        ESP_LOGI(TAG, "scan skipped: %s holds the radio",
                 wifi_owner_name(wifi_owner_current()));
        return;
    }
    if (walk) do_walk(); else do_scan();
    wifi_owner_scanner_end();

    if (!walk) {
        sc_view_data_t vd = view_data();
        (void)canary_sched_after_scan(vd.scores, vd.score_count);
    }
}

static void scan_task(void *arg)
{

#if SC_ON_PLATFORM

    if (wsc5_survey_final_stage() && wsc5_survey_action() != SC_SURVEY_ACT_REPORT) {

        int act = wsc5_survey_action();
        s_regular_scan_override = true;
        if (act == SC_SURVEY_ACT_LEARN_WALK || act == SC_SURVEY_ACT_LEARN_STAY) {
            const learn_preset_t *pr = &s_learn_presets[act == SC_SURVEY_ACT_LEARN_WALK ? 0 : 1];
            if (s_state_mutex) xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            learn_begin(pr->scans, pr->reposition, false, NULL);
            s_ui_mode = UI_MODE_SCANNING;
            display_scan_stage_static("WiFi");
            if (s_state_mutex) xSemaphoreGive(s_state_mutex);
            ESP_LOGW(TAG, "survey: radios back, Learn env (%s)", pr->label);
        } else {
            s_regular_scan_override = !(s_scan_mask & SM_DEEP);
            ESP_LOGW(TAG, "survey: radios back, scanning here");
        }
        scan_task_run(false);
        if (!s_learn.active && wsc5_survey_open()) {

            wsc5_survey_scan_done(NULL, 0, s_capture_scan_idx);
        }
        wsc5_survey_take_merged();
    } else if (wsc5_survey_open()) {
        s_regular_scan_override = true;
        scan_task_run(false);
        if (!wsc5_survey_take_merged()) {

            wsc5_survey_scan_done(NULL, 0, s_capture_scan_idx);
            wsc5_survey_take_merged();
        }
        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            ui_activity_switch(NULL, NULL);
            sc_adv_open(sc_adv_survey_report_page());
            s_ui_mode = UI_MODE_ADV;
            render_ui_locked();
            xSemaphoreGive(s_state_mutex);
        }
    } else
#endif
    if (tour_at_boot() && SC_HAS_TOUCH && SC_ADV_UI_ENABLED) {
        if (s_tour_at_boot < 0) { s_tour_at_boot = 2; settings_save(); }
        ESP_LOGI(TAG, "walkthrough at boot: no scan until it asks for one");
        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            tour_maybe_first_boot();
            render_ui_locked();
            xSemaphoreGive(s_state_mutex);
        }
    } else if (!device_used()) {

        ESP_LOGI(TAG, "never used: no scan until one is asked for");
        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            s_ui_mode = UI_MODE_MAIN;
            render_ui_locked();
            xSemaphoreGive(s_state_mutex);
        }
#if SC_ON_PLATFORM
    } else if (s_boot_scan_enabled && (s_boot_ask || (s_scan_mask & SM_RADIOS))) {

        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            scan_pick_open();
            xSemaphoreGive(s_state_mutex);
        }
        ESP_LOGI(TAG, "boot scan: asking which");
#endif
    } else if (s_boot_scan_enabled) {
        s_regular_scan_override = !(s_scan_mask & SM_DEEP);
        scan_task_run(false);
    } else {

        ESP_LOGI(TAG, "boot scan disabled — waiting at the main menu");
        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);
            s_ui_mode = UI_MODE_MAIN;
            render_ui_locked();
            xSemaphoreGive(s_state_mutex);
        }
    }
    for (;;) {

        xTaskNotifyWait(0, 0, NULL, portMAX_DELAY);
        if (s_walk_requested) {
            s_walk_requested = false;
            scan_task_run(true);
        } else {
            scan_task_run(false);
        }
    }
}

static void capture_task(void *arg)
{
    (void)arg;
    for (;;) {
        xTaskNotifyWait(0, 0, NULL, portMAX_DELAY);
        uint8_t  ch   = s_capture_channel;
        uint32_t msdur = (uint32_t)s_capture_secs * 1000;
        s_capture_scan_idx++;
        if (s_capture_kind == 0) {
            wifi_csi_probe_run(ch, msdur);
            capture_emit_csi(s_capture_scan_idx);
        } else if (s_capture_kind == 2) {

            pcap_capture_run(s_pcap_channels, s_pcap_channel_count,
                             s_capture_secs, s_capture_scan_idx);
            capture_emit_pcap_capture(pcap_capture_meta(), s_capture_scan_idx);
        } else {
            wifi_sniffer_sta_window(ch, msdur);
            capture_emit_station_log(s_capture_scan_idx);
        }

        if (s_state_mutex) {
            xSemaphoreTake(s_state_mutex, portMAX_DELAY);

            download_mode_set_channel(least_congested_2g_channel());
            download_mode_request_enable();
            s_dl_last_drawn_state = 0xFF;
            s_ui_mode = UI_MODE_DOWNLOAD_ACTIVE;
            led_apply(0, 0, 255, 8);
            render_ui_locked();
            xSemaphoreGive(s_state_mutex);
        }
    }
}

static uint8_t least_congested_2g_channel(void)
{
    uint16_t load[14] = {0};
    for (uint16_t i = 0; i < s_score_count; i++) {
        if (s_scores[i].band_5g) continue;
        uint8_t ch = s_scores[i].channel;
        if (ch >= 1 && ch <= 13) load[ch]++;
    }
    const uint8_t cands[] = {1, 6, 11};
    uint8_t best = 6;
    uint16_t best_load = 0xFFFF;
    for (size_t i = 0; i < sizeof(cands); i++) {
        if (load[cands[i]] < best_load) { best_load = load[cands[i]]; best = cands[i]; }
    }
    return best;
}

void app_request_scan_after_download(void)
{
    s_rescan_after_dl = true;
    download_mode_request_disable(CAP_END_SCAN_START);
}

int app_scan_eta_seconds(void)
{

    return (s_advisor_mode == ADVISOR_MODE_ADV) ? 95 : 20;
}

void app_request_walk_after_download(void)
{
    s_walk_after_dl = true;
    download_mode_request_disable(CAP_END_SCAN_START);
}

void app_request_learn_env_after_download(int scans, bool reposition,
                                          bool fresh, const char *name)
{

    learn_begin(scans, reposition, fresh, name);
    s_learn_after_dl = true;
    download_mode_request_disable(CAP_END_SCAN_START);
}

int app_learn_env_seconds(int scans, bool reposition)
{
    if (scans < 1) scans = 1;
    if (scans > LEARN_MAX_SCANS) scans = LEARN_MAX_SCANS;
    int per = app_scan_eta_seconds();
    int gap = reposition ? LEARN_MOVE_SECONDS : 3;
    return scans * per + (scans - 1) * gap + 10;
}

void app_learn_env_status_json(char *out, size_t cap)
{
    if (!out || cap == 0) return;

    env_status_t st;
    env_run_t    run;
    env_learn_status(&st);
    env_learn_run_status(&run);

    env_entry_t envs[ENV_MAX];
    int n = env_learn_list(envs, ENV_MAX);

    int p = snprintf(out, cap,
        "{\"cur\":%d,\"count\":%u,\"similarity\":%u,\"known\":%s,\"is_new\":%s,"
        "\"quality\":%u,\"label\":\"%s\","
        "\"run\":{\"active\":%s,\"want\":%u,\"done\":%u,\"reposition\":%s,"
        "\"waiting\":%s,\"next_in\":%u},\"envs\":[",
        (int)st.cur, (unsigned)st.count, (unsigned)st.similarity,
        st.known ? "true" : "false", st.is_new ? "true" : "false",
        (unsigned)st.quality, st.label,
        run.active ? "true" : "false", (unsigned)run.want, (unsigned)run.done,
        run.reposition ? "true" : "false",
        (s_learn.active && s_learn.countdown) ? "true" : "false",
        (unsigned)s_learn.countdown);

    if (p < 0 || (size_t)p + 3 > cap) {
        snprintf(out, cap, "{\"cur\":-1,\"count\":0,\"envs\":[]}");
        return;
    }
    size_t used = (size_t)p;

    for (int i = 0; i < n; i++) {
        char row[160];
        int rn = snprintf(row, sizeof(row),
            "%s{\"idx\":%u,\"label\":\"%s\",\"scans\":%u,\"landmarks\":%u,"
            "\"quality\":%u,\"known\":%s,\"current\":%s}",
            i ? "," : "", (unsigned)envs[i].idx, envs[i].label,
            (unsigned)envs[i].scans, (unsigned)envs[i].landmarks,
            (unsigned)envs[i].quality,
            envs[i].known ? "true" : "false",
            envs[i].current ? "true" : "false");
        if (rn <= 0 || used + (size_t)rn + 3 > cap) break;
        memcpy(out + used, row, (size_t)rn);
        used += (size_t)rn;
    }
    snprintf(out + used, cap - used, "]}");
}

bool app_learn_env_running(void)
{
    return s_learn.active;
}

void app_learn_env_cancel(void)
{
    if (!s_learn.active) return;
    learn_finish("learn_cancel", true);
    ESP_LOGW(TAG, "LEARN: cancelled from the dashboard");
}

static void request_capture_after_download(uint8_t kind, uint8_t channel, uint16_t seconds)
{
    if (channel < 1 || channel > 177) channel = 6;
    if (seconds < 1 || seconds > 30)  seconds = 5;
    s_capture_kind     = kind;
    s_capture_channel  = channel;
    s_capture_secs     = seconds;
    s_capture_after_dl = true;
    download_mode_request_disable(CAP_END_SCAN_START);
}

void app_request_sta_capture_after_download(uint8_t channel, uint16_t seconds)
{
    request_capture_after_download(1, channel, seconds);
}

void app_request_csi_after_download(uint8_t channel, uint16_t seconds)
{
    request_capture_after_download(0, channel, seconds);
}

void app_request_pcap_after_download(const uint8_t *channels, uint8_t n)
{
    if (!channels || n == 0) return;
    if (n > PCAP_MAX_CHANNELS) n = PCAP_MAX_CHANNELS;
    memcpy(s_pcap_channels, channels, n);
    s_pcap_channel_count = n;
    s_capture_kind     = 2;
    s_capture_secs     = 10;
    s_capture_after_dl = true;
    download_mode_request_disable(CAP_END_SCAN_START);
}

void app_scan_channels_json(char *buf, size_t buflen)
{
    typedef struct { uint8_t ch; uint8_t band5; uint16_t aps; } chan_d_t;
    chan_d_t d[48];
    uint8_t n = 0;
    for (uint16_t i = 0; i < s_score_count; i++) {
        uint8_t ch = s_scores[i].channel;
        bool b5 = s_scores[i].band_5g;
        if (ch == 0) continue;
        uint8_t k = 0;
        for (; k < n; k++) if (d[k].ch == ch && d[k].band5 == b5) break;
        if (k == n) {
            if (n >= sizeof(d) / sizeof(d[0])) continue;
            d[n].ch = ch; d[n].band5 = b5; d[n].aps = 0; n++;
        }
        d[k].aps++;
    }

    for (uint8_t i = 1; i < n; i++) {
        for (uint8_t j = i; j > 0 && d[j].ch < d[j - 1].ch; j--) {
            chan_d_t t = d[j]; d[j] = d[j - 1]; d[j - 1] = t;
        }
    }
    size_t o = 0;
    o += snprintf(buf + o, buflen - o, "{\"count\":%u,\"channels\":[", (unsigned)n);
    for (uint8_t i = 0; i < n && o < buflen - 40; i++) {
        o += snprintf(buf + o, buflen - o, "%s{\"ch\":%u,\"band\":%u,\"aps\":%u}",
                      i ? "," : "", (unsigned)d[i].ch, d[i].band5 ? 5 : 2,
                      (unsigned)d[i].aps);
    }
    snprintf(buf + o, buflen - o, "]}");
}

const sc_page_t *sc_adv_canary_progress_page(void);
const sc_page_t *sc_adv_canary_result_page(void);

static void dl_tick_cb(void *arg)
{
    if (!s_state_mutex) return;
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);

    if (sc_adv_active() && canary_phase() != CANARY_PHASE_IDLE) {
        if (canary_busy()) {
            render_adv_locked();
        } else if (canary_phase() == CANARY_PHASE_DONE ||
                   canary_phase() == CANARY_PHASE_FAILED) {
            sc_adv_push_page(sc_adv_canary_result_page());
            render_adv_locked();
            canary_phase_seen();
        }
    }
    if (s_ui_mode == UI_MODE_DOWNLOAD_ACTIVE) {
        download_state_t st = download_mode_get_state();
        if (st == DL_PASSIVE_SCAN) {

            s_dl_last_drawn_state = 0xFF;
            s_dl_last_drawn_joined = 0xFF;
            if (s_rescan_after_dl) {
                s_rescan_after_dl = false;
                s_web_ap_relaunch = true;
                s_ui_mode = UI_MODE_SCANNING;
                display_scan_stage_static("WiFi");
                led_apply(128, 0, 128, 8);
                s_force_rescan = true;
                ESP_LOGI(TAG, "WebAP scan-start: AP down, rescan armed");
            } else if (s_walk_after_dl) {

                s_walk_after_dl = false;
                s_walk_requested = true;
                s_ui_mode = UI_MODE_WALK;
                display_walk_screen(virtual_pup_name(), 0, 0, 0, false);
                s_force_rescan = true;
                ESP_LOGI(TAG, "WebAP walk-start: AP down, walk armed");
            } else if (s_learn_after_dl) {

                s_learn_after_dl = false;
                s_web_ap_relaunch = true;
                s_ui_mode = UI_MODE_SCANNING;
                display_scan_stage_static("WiFi");
                led_apply(128, 0, 128, 8);
                s_force_rescan = true;
                ESP_LOGI(TAG, "WebAP learn-start: AP down, learn run armed");
            } else if (s_capture_after_dl) {

                s_capture_after_dl = false;
                s_ui_mode = UI_MODE_SCANNING;
                display_scan_stage_static(s_capture_kind == 0 ? "CSI"
                                          : s_capture_kind == 2 ? "PCAP" : "STA");
                led_apply(128, 0, 128, 8);
                if (s_capture_task_handle)
                    xTaskNotify(s_capture_task_handle, 0, eNoAction);
                ESP_LOGI(TAG, "WebAP capture: AP down, %s armed (ch %u, %us)",
                         s_capture_kind == 0 ? "CSI" : "STA",
                         (unsigned)s_capture_channel, (unsigned)s_capture_secs);
            } else {
                s_ui_mode = UI_MODE_MAIN;
                render_ui_locked();
                led_for_verdict(analyzer_threat_to_verdict(env_threat_level()));
            }
        } else if ((uint8_t)st != s_dl_last_drawn_state ||
                   (st == DL_AP_ACTIVE &&
                    (download_mode_get_client_count() > 0) != (s_dl_last_drawn_joined == 1))) {

            s_dl_last_drawn_state = (uint8_t)st;
            render_download_active_locked();
            dl_assert_led_locked();
        } else {
            draw_download_countdown_locked();
            dl_assert_led_locked();
        }
    }

    if (s_learn.active && s_learn.countdown && !download_mode_is_active()) {
        if (--s_learn.countdown == 0) {
            ESP_LOGI(TAG, "LEARN: pause over, scan %u of %u",
                     (unsigned)(s_learn.done + 1), (unsigned)s_learn.want);
            s_force_rescan = true;
        } else if (s_ui_mode == UI_MODE_LEARN_WAIT) {
            render_learn_wait_locked();
        }
    }
    xSemaphoreGive(s_state_mutex);
}

typedef enum {
    BTN_EVENT_NONE = 0,
    BTN_EVENT_SINGLE,
    BTN_EVENT_DOUBLE,
    BTN_EVENT_LONG,
} button_event_t;

static volatile button_event_t s_injected_btn = BTN_EVENT_NONE;

_Static_assert((int)SC_BTN_SINGLE == (int)BTN_EVENT_SINGLE, "button enums drifted");
_Static_assert((int)SC_BTN_DOUBLE == (int)BTN_EVENT_DOUBLE, "button enums drifted");
_Static_assert((int)SC_BTN_LONG   == (int)BTN_EVENT_LONG,   "button enums drifted");

bool sc_input_inject(sc_button_t ev)
{
    bool was_clear = (s_injected_btn == BTN_EVENT_NONE);
    s_injected_btn = (button_event_t)ev;
    return was_clear;
}

static bool screensaver_eligible(void)
{

    if (!s_sleep_enabled) return false;
    if (sc_tour_showing()) return false;

    switch (s_ui_mode) {
    case UI_MODE_DOWNLOAD_ACTIVE:
        return false;
    default:
        return true;
    }
}

const char *sc_adv_sleep_label(void)  { return s_sleep_enabled ? "ON" : "off"; }
bool        sc_adv_sleep_enabled(void) { return s_sleep_enabled; }

void sc_adv_toggle_sleep(void)
{
    s_sleep_enabled = !s_sleep_enabled;
    nvs_handle_t h;
    if (sc_nvs_open("sccfg", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, "sleep", s_sleep_enabled ? 1 : 0);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGI(TAG, "sleep screen -> %s", s_sleep_enabled ? "on" : "off");
}

static const struct { const char *name, *posix; } k_tz[] = {
    { "US East",    "EST5EDT,M3.2.0,M11.1.0" }, { "US Central", "CST6CDT,M3.2.0,M11.1.0" },
    { "US Mountain","MST7MDT,M3.2.0,M11.1.0" }, { "US Pacific", "PST8PDT,M3.2.0,M11.1.0" },
    { "UTC",        "UTC0" },                   { "UK",         "GMT0BST,M3.5.0/1,M10.5.0" },
    { "C. Europe",  "CET-1CEST,M3.5.0,M10.5.0/3" },
};
#define TZ_N (sizeof(k_tz) / sizeof(k_tz[0]))
static uint8_t s_tz;

static void tz_apply(void) { setenv("TZ", k_tz[s_tz].posix, 1); tzset(); }
const char *sc_adv_tz_label(void) { return k_tz[s_tz].name; }
void sc_adv_cycle_tz(void)
{
    s_tz = (uint8_t)((s_tz + 1) % TZ_N);
    tz_apply();
    nvs_handle_t h;
    if (sc_nvs_open("sccfg", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, "tz", s_tz); nvs_commit(h); nvs_close(h);
    }
    ESP_LOGI(TAG, "time zone -> %s", k_tz[s_tz].name);
}

static void sleep_setting_load(void)
{
    scan_cfg_load();
    {
        nvs_handle_t th; uint8_t v = 0;
        if (sc_nvs_open("sccfg", NVS_READONLY, &th) == ESP_OK) {
            if (nvs_get_u8(th, "tz", &v) == ESP_OK && v < TZ_N) s_tz = v;
            nvs_close(th);
        }
        tz_apply();
    }
    nvs_handle_t h;
    if (sc_nvs_open("sccfg", NVS_READONLY, &h) != ESP_OK) return;
    uint8_t v = 0;
    if (nvs_get_u8(h, "sleep", &v) == ESP_OK) s_sleep_enabled = (v != 0);
    nvs_close(h);
}

static void render_sleep_locked(bool force)
{
    static char sig[96];
    char l1[24] = "", l2[32] = "", l3[32] = "", now[160];
    const char *clk = display_clock_text();
    if (s_ui_mode == UI_MODE_SCANNING && s_anim_dig) {
        snprintf(l1, sizeof(l1), "DIGGING INTO RESULTS");
        snprintf(l2, sizeof(l2), "WiFi %u  BLE %u", s_dig_nets, s_dig_ble);
    } else if (s_ui_mode == UI_MODE_SCANNING) {
        snprintf(l1, sizeof(l1), "SNIFFING %s", s_stage_subj[0] ? s_stage_subj[0] : "");
        snprintf(l2, sizeof(l2), "WiFi %u  BLE %u", (unsigned)wifi_sniffer_bssid_count(), (unsigned)s_ble.count);
    } else if (s_ui_mode == UI_MODE_LEARN_WAIT && s_learn.active) {
        snprintf(l1, sizeof(l1), "LEARNING PLACE");
        snprintf(l2, sizeof(l2), "Scan %u of %u, next in %us", (unsigned)s_learn.done,
                 (unsigned)s_learn.want, (unsigned)s_learn.countdown);
    } else if (s_ui_mode == UI_MODE_WALK) {
        snprintf(l1, sizeof(l1), "WALKING");
        snprintf(l2, sizeof(l2), "WiFi %u  BLE %u", s_walk_wifi, s_walk_ble);
    }
#if SC_PLATFORM_CYD
    if (l1[0]) {
        sc_gps_fix_t f; sc_gps_get(&f);
        if (f.valid) snprintf(l3, sizeof(l3), "GPS %u sats", (unsigned)f.sats);
    }
#endif
    snprintf(now, sizeof(now), "%s|%s|%s|%s", clk ? clk : "", l1, l2, l3);
    if (!force && strncmp(now, sig, sizeof(sig) - 1) == 0) return;
    strlcpy(sig, now, sizeof(sig));
    display_sleep_screen(clk, l1, l2, l3);
    led_reassert();
}

static void screensaver_enter(void)
{
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    render_sleep_locked(true);
    xSemaphoreGive(s_state_mutex);
    s_screensaver = true;
    ESP_LOGI(TAG, "screensaver: %s", s_ui_mode == UI_MODE_SCANNING || s_ui_mode == UI_MODE_WALK ? "time + scan counts" : "time + logo");
}
static void screensaver_wake(void)
{
    s_screensaver = false;
    xSemaphoreTake(s_state_mutex, portMAX_DELAY);
    display_glass_release();
    if (s_ui_mode == UI_MODE_SCANNING && s_anim_dig) display_advisor_scoring_results(s_dig_nets, s_dig_ble);
    else if (s_ui_mode == UI_MODE_SCANNING) display_scan_stage_static(s_stage_subj[0] ? s_stage_subj[0] : "WiFi");
    render_ui_locked();
    xSemaphoreGive(s_state_mutex);
    ESP_LOGI(TAG, "screensaver: wake");
}

static bool s_adv_content_tap;

static bool s_tap_inject_valid;
static int  s_tap_inject_x, s_tap_inject_y;

void sc_input_tap(int x, int y)
{
#if SC_HAS_TOUCH
    s_tap_inject_valid = false;

    if (s_screensaver) {
        sc_input_inject(SC_BTN_SINGLE);
        return;
    }

    int slot = abar_slot_at(x, y);
    if (slot < 0) {
        if (sc_adv_active()) {
            ESP_LOGI(TAG, "tap: content at (%d,%d) -> adv", x, y);
            s_adv_content_tap = true;
            sc_input_inject(SC_BTN_SINGLE);
            return;
        }

        if (s_ui_mode == UI_MODE_MENU && x >= SBAR_X &&
            y >= UI_WIN_Y && y < UI_WIN_Y1) {
            menu_gutter_page();
        }
        return;
    }

    static const sc_button_t slot_event[ABAR_SLOTS] = {
        SC_BTN_SINGLE,
        SC_BTN_DOUBLE,
        SC_BTN_LONG,
    };

    ESP_LOGI(TAG, "tap: slot %d at (%d,%d)", slot, x, y);
    sc_input_inject(slot_event[slot]);
#else
    (void)x; (void)y;
#endif
}

void sc_input_tap_at(int x, int y)
{
#if SC_HAS_TOUCH

    sc_input_tap(x, y);
    s_tap_inject_x = x;
    s_tap_inject_y = y;
    s_tap_inject_valid = true;
#else
    (void)x; (void)y;
#endif
}

static button_event_t wait_button_event(void)
{
    uint32_t idle_ms = 0;
    for (;;) {

        if (s_injected_btn != BTN_EVENT_NONE) {
            button_event_t inj = s_injected_btn;
            s_injected_btn = BTN_EVENT_NONE;

            idle_ms = 0;

            if (s_screensaver) {
                screensaver_wake();
                continue;
            }
            return inj;
        }

        if (gpio_get_level(PIN_BOOT) != 0) {
            vTaskDelay(pdMS_TO_TICKS(20));
            idle_ms += 20;
            if (!s_screensaver && idle_ms >= SCREENSAVER_MS && screensaver_eligible())
                screensaver_enter();
            continue;
        }
        idle_ms = 0;

        if (s_screensaver) {
            screensaver_wake();
            vTaskDelay(pdMS_TO_TICKS(30));
            while (gpio_get_level(PIN_BOOT) == 0) vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }

        vTaskDelay(pdMS_TO_TICKS(30));
        if (gpio_get_level(PIN_BOOT) != 0) continue;

        uint32_t held = 0;
        while (gpio_get_level(PIN_BOOT) == 0 && held < LONG_HOLD_MS) {
            vTaskDelay(pdMS_TO_TICKS(20));
            held += 20;
        }

        if (gpio_get_level(PIN_BOOT) == 0 && held >= LONG_HOLD_MS) {
            while (gpio_get_level(PIN_BOOT) == 0) vTaskDelay(pdMS_TO_TICKS(20));
            return BTN_EVENT_LONG;
        }

        uint32_t gap = 0;
        while (gap < DOUBLE_CLICK_GAP_MS) {
            vTaskDelay(pdMS_TO_TICKS(20));
            gap += 20;

            if (gpio_get_level(PIN_BOOT) == 0) {

                vTaskDelay(pdMS_TO_TICKS(30));
                if (gpio_get_level(PIN_BOOT) != 0) continue;

                while (gpio_get_level(PIN_BOOT) == 0) vTaskDelay(pdMS_TO_TICKS(20));
                return BTN_EVENT_DOUBLE;
            }
        }

        return BTN_EVENT_SINGLE;
    }
}

static void button_task(void *arg)
{
    gpio_config_t cfg = {
        .pin_bit_mask = (1ULL << PIN_BOOT),
        .mode         = GPIO_MODE_INPUT,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    gpio_config(&cfg);

    for (;;) {
        button_event_t ev = wait_button_event();

        xSemaphoreTake(s_state_mutex, portMAX_DELAY);

        if (s_ui_mode == UI_MODE_ENV_SUMMARY) {

            if (ev == BTN_EVENT_SINGLE) {
                ui_activity_switch(NULL, NULL);
                s_ui_mode = UI_MODE_MAIN;
                render_main_locked();
                ESP_LOGI(TAG, "ENV_SUMMARY: one -> MAIN");
            } else if (ev == BTN_EVENT_DOUBLE) {
                ui_activity_switch(NULL, NULL);
                s_ui_mode = UI_MODE_PUP;
                render_ui_locked();
                ESP_LOGI(TAG, "ENV_SUMMARY: two -> PUP");
            } else if (ev == BTN_EVENT_LONG) {
                ui_activity_switch(NULL, NULL);
#if SC_ON_PLATFORM
                scan_pick_open();
#else
                s_force_rescan = true;
                s_ui_mode = UI_MODE_SCANNING;
                display_scan_stage_static("WiFi");
                led_apply(128, 0, 128, 8);
#endif
                ESP_LOGI(TAG, "ENV_SUMMARY: hold -> rescan");
            }

        } else if (s_ui_mode == UI_MODE_PUP) {

            if (ev == BTN_EVENT_SINGLE) {
                s_ui_mode = UI_MODE_PUP_INTERACT;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP: one -> PUP_INTERACT");
            } else if (ev == BTN_EVENT_DOUBLE) {
                ui_activity_switch(&env_summary_activity, NULL);
                ESP_LOGI(TAG, "PUP: two -> ENV_SUMMARY");
            } else if (ev == BTN_EVENT_LONG) {

                s_walk_requested = true;
                s_ui_mode = UI_MODE_WALK;
                display_walk_screen(virtual_pup_name(), 0, 0, 0, false);
                s_force_rescan = true;
                ESP_LOGI(TAG, "PUP: hold -> start Sniff Walk");
            }

        } else if (s_ui_mode == UI_MODE_WALK) {

            if (ev == BTN_EVENT_LONG) {
                s_walk_end_requested = true;
                ESP_LOGI(TAG, "WALK: hold -> end walk");
            }

        } else if (s_ui_mode == UI_MODE_PUP_INTERACT) {

            if (ev == BTN_EVENT_SINGLE) {
                s_ui_mode = UI_MODE_PUP_DIG;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_INTERACT: one -> PUP_DIG");
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_trophy_cursor = 0;
                s_ui_mode = UI_MODE_PUP_TROPHIES;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_INTERACT: two -> PUP_TROPHIES");
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_PUP;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_INTERACT: hold -> PUP");
            }

        } else if (s_ui_mode == UI_MODE_PUP_DIG) {

            if (ev == BTN_EVENT_SINGLE) {
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_DIG: one -> dig more");
            } else if (ev == BTN_EVENT_DOUBLE || ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_PUP_INTERACT;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_DIG: back -> PUP_INTERACT");
            }

        } else if (s_ui_mode == UI_MODE_PUP_TROPHIES) {

            if (ev == BTN_EVENT_SINGLE) {
                uint16_t total = pup_trophy_earned_count();
                if (total) s_trophy_cursor = (s_trophy_cursor + 1) % total;
                render_ui_locked();
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (pup_trophy_earned_count()) {
                    s_ui_mode = UI_MODE_PUP_TROPHY_DETAIL;
                    ESP_LOGI(TAG, "PUP_TROPHIES: two -> DETAIL");
                }
                render_ui_locked();
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_PUP_INTERACT;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_TROPHIES: hold -> PUP_INTERACT");
            }

        } else if (s_ui_mode == UI_MODE_PUP_TROPHY_DETAIL) {

            if (ev == BTN_EVENT_SINGLE) {
                uint16_t total = pup_trophy_earned_count();
                if (total) s_trophy_cursor = (s_trophy_cursor + 1) % total;
                render_ui_locked();
            } else if (ev == BTN_EVENT_DOUBLE || ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_PUP_TROPHIES;
                render_ui_locked();
                ESP_LOGI(TAG, "PUP_TROPHY_DETAIL: back -> PUP_TROPHIES");
            }

        } else if (s_ui_mode == UI_MODE_ADV) {

            bool content_tap = s_adv_content_tap;
            s_adv_content_tap = false;

            if (ev == BTN_EVENT_SINGLE) {
                if (content_tap) {
                    int x = 0, y = 0;
                    if (s_tap_inject_valid) {
                        x = s_tap_inject_x;
                        y = s_tap_inject_y;
                        s_tap_inject_valid = false;
                    } else {
                        sc_input_pointer(&x, &y);
                    }
                    if (sc_adv_tap(x, y)) render_ui_locked();
                } else {
                    if (sc_adv_next()) render_ui_locked();
                }

            } else if (ev == BTN_EVENT_DOUBLE) {

                if (sc_adv_select()) render_ui_locked();

            } else if (ev == BTN_EVENT_LONG) {
                if (!sc_adv_back()) {

                    sc_adv_playback_clear();

                    if (s_menu_depth) {
                        s_ui_mode = UI_MODE_MENU;
                        ESP_LOGI(TAG, "ADV: home -> MENU (restored)");
                    } else {
                        s_ui_mode = UI_MODE_MAIN;
                        ESP_LOGI(TAG, "ADV: home -> BASIC MAIN");
                    }
                }
                render_ui_locked();
            }

        } else if (s_ui_mode == UI_MODE_DATA_VIEW) {

            sc_view_data_t d = view_data();
            const sc_view_t *v = sc_view_get(s_view_idx);
            uint8_t pages = (v && v->page_count) ? v->page_count(&d) : 1;
            if (!pages) pages = 1;

            if (ev == BTN_EVENT_SINGLE) {
                s_view_page = (uint8_t)((s_view_page + 1) % pages);
                render_ui_locked();
                ESP_LOGI(TAG, "VIEW: page %u/%u", s_view_page + 1, pages);

            } else if (ev == BTN_EVENT_DOUBLE) {
                s_view_idx  = (uint8_t)((s_view_idx + 1) % sc_view_count());
                s_view_page = 0;
                render_ui_locked();
                v = sc_view_get(s_view_idx);
                ESP_LOGI(TAG, "VIEW: -> %s", v ? v->title : "?");

            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_MAIN;
                render_ui_locked();
                ESP_LOGI(TAG, "VIEW: hold -> MAIN");
            }

        } else if (s_ui_mode == UI_MODE_MAIN) {

            if (s_main_sel >= MAIN_ROW_COUNT) s_main_sel = 0;
            if (ev == BTN_EVENT_SINGLE) {
                s_main_sel = (uint8_t)((s_main_sel + 1) % MAIN_ROW_COUNT);
                render_ui_locked();
                ESP_LOGI(TAG, "MAIN: one -> row %u/%u", s_main_sel, (unsigned)MAIN_ROW_COUNT);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (s_main_sel == 0) {
                    ui_activity_switch(&options_activity, NULL);
                    ESP_LOGI(TAG, "MAIN: sel -> RESULTS");
                } else if (s_main_sel == 1) {
                    menu_open_root(&settings_menu);
                    ESP_LOGI(TAG, "MAIN: sel -> SETTINGS (menu)");
                } else if (s_main_sel == 3) {
                    ui_activity_switch(NULL, NULL);
                    s_learn_sel = 0;
#if SC_ON_PLATFORM

                    scan_pick_open();
                    s_pick_learn = true;
                    render_ui_locked();
#else
                    s_ui_mode = UI_MODE_LEARN_CONFIRM;
                    render_ui_locked();
#endif
                    ESP_LOGI(TAG, "MAIN: sel -> LEARN_CONFIRM");
                } else if (s_main_sel == 4) {
                    data_view_open();
#if SC_ON_PLATFORM
                } else if (s_main_sel == 2) {
                    ui_activity_switch(NULL, NULL);
                    scan_pick_open();
                    ESP_LOGI(TAG, "MAIN: sel -> SCAN_PICK");
#endif
                } else {
                    s_force_rescan = true;
                    s_ui_mode = UI_MODE_SCANNING;
                    display_scan_stage_static("WiFi");
                    led_apply(128, 0, 128, 8);
                    ESP_LOGI(TAG, "MAIN: sel -> rescan");
                }
            } else if (ev == BTN_EVENT_LONG) {
                if (s_scan_valid) {
                    ui_activity_switch(&env_summary_activity, NULL);
                    ESP_LOGI(TAG, "MAIN: hold -> ENV_SUMMARY");
                } else {
                    ESP_LOGI(TAG, "MAIN: hold -> (root, no scan)");
                }
            }

        } else if (s_ui_mode == UI_MODE_LEARN_CONFIRM) {

            if (s_learn_sel >= LEARN_ROW_COUNT) s_learn_sel = 0;
            if (ev == BTN_EVENT_SINGLE) {
                s_learn_sel = (uint8_t)((s_learn_sel + 1) % LEARN_ROW_COUNT);
                render_ui_locked();
                ESP_LOGI(TAG, "LEARN_CONFIRM: one -> row %u/%u",
                         s_learn_sel, (unsigned)LEARN_ROW_COUNT);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (s_learn_sel < LEARN_PRESET_COUNT) {
                    const learn_preset_t *pr = &s_learn_presets[s_learn_sel];
#if SC_ON_PLATFORM
                    if (s_learn_extra) {
                        survey_handoff(pr->reposition ? SC_SURVEY_ACT_LEARN_WALK
                                                      : SC_SURVEY_ACT_LEARN_STAY);
                    } else
#endif
                    {

                    learn_begin(pr->scans, pr->reposition, false, NULL);
                    s_ui_mode = UI_MODE_SCANNING;
                    display_scan_stage_static("WiFi");
                    led_apply(128, 0, 128, 8);
                    s_force_rescan = true;
                    ESP_LOGI(TAG, "LEARN_CONFIRM: sel -> start (%s)", pr->label);
                    }
                } else {
                    s_ui_mode = UI_MODE_MAIN;
                    render_ui_locked();
                    ESP_LOGI(TAG, "LEARN_CONFIRM: sel -> MAIN");
                }
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_MAIN;
                render_ui_locked();
                ESP_LOGI(TAG, "LEARN_CONFIRM: hold -> MAIN");
            }

#if SC_ON_PLATFORM
        } else if (s_ui_mode == UI_MODE_SCAN_PICK) {

            if (ev == BTN_EVENT_SINGLE) {
                uint8_t k[16];
                uint8_t n = s_pick_custom ? CU_ROWS : pick_rows(k);
                s_pick_sel = (uint8_t)((s_pick_sel + 1) % n);
                render_ui_locked();
            } else if (ev == BTN_EVENT_DOUBLE) {
                scan_pick_select();
            } else if (ev == BTN_EVENT_LONG) {
                if (s_pick_custom) { s_pick_custom = false; s_pick_sel = 0; }
                else { s_pick_learn = false; s_ui_mode = UI_MODE_MAIN; }
                render_ui_locked();
                ESP_LOGI(TAG, "SCAN_PICK: hold -> back");
            }
#endif

        } else if (s_ui_mode == UI_MODE_LEARN_WAIT) {

            if (ev == BTN_EVENT_SINGLE) {

                s_learn.countdown = 1;
                render_ui_locked();
                ESP_LOGI(TAG, "LEARN_WAIT: one -> scan now");
            } else if (ev == BTN_EVENT_LONG || ev == BTN_EVENT_DOUBLE) {
                learn_finish("learn_cancel", true);
                s_ui_mode = UI_MODE_MAIN;
                render_ui_locked();
                ESP_LOGW(TAG, "LEARN_WAIT: stopped by button");
            }

        } else if (s_ui_mode == UI_MODE_MENU) {

            if (ev == BTN_EVENT_SINGLE) {
                menu_cursor_next();
            } else if (ev == BTN_EVENT_DOUBLE) {
                menu_activate();
            } else if (ev == BTN_EVENT_LONG) {
                menu_pop();
            }

        } else if (s_ui_mode == UI_MODE_OPTIONS) {

            results_pane_t panes[RPANE_MAX];
            uint8_t n = results_panes(panes);
            if (s_results_pane >= n) s_results_pane = 0;

            if (ev == BTN_EVENT_SINGLE) {
                s_results_pane = (uint8_t)((s_results_pane + 1) % n);
                render_ui_locked();
                ESP_LOGI(TAG, "RESULTS: one -> row %u/%u", s_results_pane, n);
            } else if (ev == BTN_EVENT_DOUBLE) {
                switch (panes[s_results_pane]) {
                case RPANE_WIFI:
                    s_wifi_index = 1;
                    ui_activity_switch(&wifi_list_activity, NULL);
                    ESP_LOGI(TAG, "RESULTS: sel -> WIFI");
                    break;
                case RPANE_BLE:
                    s_ble_index = 1;
                    ui_activity_switch(&ble_list_activity, NULL);
                    ESP_LOGI(TAG, "RESULTS: sel -> BLE");
                    break;
                case RPANE_PROBES:
                    ui_activity_switch(NULL, NULL);
                    s_ui_mode = UI_MODE_PROBE_LOG;
                    render_ui_locked();
                    ESP_LOGI(TAG, "RESULTS: sel -> PROBE_LOG");
                    break;
#if SC_ON_PLATFORM
                case RPANE_MESH:
                case RPANE_RF: {
                    extern const sc_page_t *sc_adv_survey_section_page(int sec);
                    ui_activity_switch(NULL, NULL);
                    sc_adv_open(sc_adv_survey_section_page(panes[s_results_pane] == RPANE_RF
                                                           ? WSC5_SV_RF : WSC5_SV_MESH));
                    s_ui_mode = UI_MODE_ADV;
                    render_ui_locked();
                    ESP_LOGI(TAG, "RESULTS: sel -> %s", panes[s_results_pane] == RPANE_RF ? "RF" : "MESH");
                    break;
                }
#endif
                case RPANE_PUP:
                    ui_activity_switch(NULL, NULL);
                    s_ui_mode = UI_MODE_PUP;
                    render_ui_locked();
                    ESP_LOGI(TAG, "RESULTS: sel -> PUP");
                    break;
                default:
                    ui_activity_switch(NULL, NULL);
                    s_ui_mode = UI_MODE_MAIN;
                    render_ui_locked();
                    ESP_LOGI(TAG, "RESULTS: sel -> MAIN");
                    break;
                }
            } else if (ev == BTN_EVENT_LONG) {

                ui_activity_switch(NULL, NULL);
                if (s_scan_valid) {
                    ui_activity_switch(&env_summary_activity, NULL);
                    ESP_LOGI(TAG, "RESULTS: hold -> ENV_SUMMARY");
                } else {
                    s_ui_mode = UI_MODE_MAIN;
                    render_ui_locked();
                    ESP_LOGI(TAG, "RESULTS: hold -> MAIN (no scan)");
                }
            }

        } else if (s_ui_mode == UI_MODE_DOWNLOAD_CONFIRM) {

            if (s_dl_sel >= DL_ROW_COUNT) s_dl_sel = 0;
            if (ev == BTN_EVENT_SINGLE) {
                s_dl_sel = (uint8_t)((s_dl_sel + 1) % DL_ROW_COUNT);
                render_ui_locked();
                ESP_LOGI(TAG, "DOWNLOAD_CONFIRM: one -> row %u/%u", s_dl_sel, DL_ROW_COUNT);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (s_dl_sel == 0) {
                    download_mode_set_channel(least_congested_2g_channel());
                    download_mode_request_enable();
                    s_dl_last_drawn_state = 0xFF;
                    s_ui_mode = UI_MODE_DOWNLOAD_ACTIVE;
                    led_apply(0, 0, 255, 8);
                    render_ui_locked();
                    ESP_LOGI(TAG, "DOWNLOAD_CONFIRM: sel -> enable AP");
                } else {
                    uint8_t m = download_mode_get_timeout_minutes();
                    uint8_t next = (m == 15) ? 30 : (m == 30) ? 60 : 15;
                    download_mode_set_timeout_minutes(next);
                    render_ui_locked();
                    ESP_LOGI(TAG, "DOWNLOAD_CONFIRM: sel -> timeout %u", (unsigned)next);
                }
            } else if (ev == BTN_EVENT_LONG) {
                menu_return_from_leaf();
                ESP_LOGI(TAG, "DOWNLOAD_CONFIRM: hold -> SETTINGS (menu)");
            }

        } else if (s_ui_mode == UI_MODE_DOWNLOAD_ACTIVE) {

            if (ev == BTN_EVENT_LONG) {
                download_mode_request_disable(CAP_END_USER_DISABLE);
                ESP_LOGI(TAG, "DOWNLOAD_ACTIVE: hold -> disable AP");
            }

        } else if (s_ui_mode == UI_MODE_CREDITS) {

            if (ev == BTN_EVENT_SINGLE) {
                s_credit_index = (uint8_t)((s_credit_index + 1) % CREDIT_COUNT);
                render_ui_locked();
                ESP_LOGI(TAG, "CREDITS: one -> idx %u", s_credit_index);
            } else if (ev == BTN_EVENT_DOUBLE || ev == BTN_EVENT_LONG) {
                menu_return_from_leaf();
                ESP_LOGI(TAG, "CREDITS: back -> DEVICE");
            }

        } else if (s_ui_mode == UI_MODE_WIFI_LIST) {
            if (s_advisor_mode == ADVISOR_MODE_LITE) {

                if (ev == BTN_EVENT_SINGLE) {
                    if (s_score_count > 0)
                        s_wifi_index = lite_next_index(s_wifi_index);
                    render_ui_locked();
                    ESP_LOGI(TAG, "WIFI(Lite): one -> next idx %u/%u",
                             s_wifi_index, s_score_count);
                } else if (ev == BTN_EVENT_DOUBLE) {
                    if (s_score_count > 0) {
                        s_details_page  = 0;
                        s_details_total = 1;
                        ui_activity_switch(&details_wifi_activity, NULL);
                        ESP_LOGI(TAG, "WIFI(Lite): two -> DETAILS idx %u",
                                 s_wifi_index);
                    }
                } else if (ev == BTN_EVENT_LONG) {
                    ui_activity_switch(&options_activity, NULL);
                    ESP_LOGI(TAG, "WIFI(Lite): hold -> RESULTS");
                }
            } else {

                if (ev == BTN_EVENT_SINGLE) {
                    if (s_score_count > 0) {
                        s_wifi_index++;
                        if (s_wifi_index > wifi_disp_count()) s_wifi_index = 1;
                    }
                    render_ui_locked();
                    ESP_LOGI(TAG, "WIFI: one -> idx %u/%u",
                             s_wifi_index, s_score_count);
                } else if (ev == BTN_EVENT_DOUBLE) {
                    if (s_score_count > 0) {
                        s_details_page  = 0;
                        s_details_total = 1;
                        ui_activity_switch(&details_wifi_activity, NULL);
                        ESP_LOGI(TAG, "WIFI: two -> DETAILS idx %u", s_wifi_index);
                    }
                } else if (ev == BTN_EVENT_LONG) {
                    s_results_pane = 0;
                    ui_activity_switch(&options_activity, NULL);
                    ESP_LOGI(TAG, "WIFI: hold -> RESULTS");
                }
            }

        } else if (s_ui_mode == UI_MODE_BLE_LIST) {
            if (s_advisor_mode == ADVISOR_MODE_LITE) {

                if (ev == BTN_EVENT_SINGLE) {
                    uint16_t total = ble_filter_count();
                    if (total > 0) {
                        s_ble_index++;
                        if (s_ble_index > total) s_ble_index = 1;
                    }
                    render_ui_locked();
                    ESP_LOGI(TAG, "BLE(Lite): one -> next idx %u/%u",
                             s_ble_index, total);
                } else if (ev == BTN_EVENT_DOUBLE) {
                    if (s_ble.count > 0) {
                        s_details_page  = 0;
                        s_details_total = 1;
                        ui_activity_switch(&details_ble_activity, NULL);
                        ESP_LOGI(TAG, "BLE(Lite): two -> DETAILS idx %u", s_ble_index);
                    }
                } else if (ev == BTN_EVENT_LONG) {
                    s_ble_class_filter = BLE_CLASS_FILTER_NONE;
                    ui_activity_switch(&options_activity, NULL);
                    ESP_LOGI(TAG, "BLE(Lite): hold -> RESULTS");
                }
            } else {

                if (ev == BTN_EVENT_SINGLE) {
                    uint16_t total = ble_filter_count();
                    if (total > 0) {
                        s_ble_index++;
                        if (s_ble_index > total) s_ble_index = 1;
                    }
                    render_ui_locked();
                    ESP_LOGI(TAG, "BLE: one -> idx %u/%u (filter=%s)",
                             s_ble_index, total,
                             ble_filter_label() ? ble_filter_label() : "(none)");
                } else if (ev == BTN_EVENT_DOUBLE) {
                    if (s_ble.count > 0) {
                        s_details_page  = 0;
                        s_details_total = 1;
                        ui_activity_switch(&details_ble_activity, NULL);
                        ESP_LOGI(TAG, "BLE: two -> DETAILS idx %u", s_ble_index);
                    }
                } else if (ev == BTN_EVENT_LONG) {

                    s_ble_class_filter = BLE_CLASS_FILTER_NONE;
                    ui_activity_switch(NULL, NULL);
                    s_ui_mode = UI_MODE_BLE_CLASSES;
                    s_ble_class_focus = 0;
                    render_ui_locked();
                    ESP_LOGI(TAG, "BLE: hold -> CLASSES (filter cleared)");
                }
            }

        } else if (s_ui_mode == UI_MODE_DETAILS_WIFI) {
            if (ev == BTN_EVENT_SINGLE) {
                if (s_details_total > 0)
                    s_details_page = (uint8_t)((s_details_page + 1) % s_details_total);
                render_ui_locked();
                ESP_LOGI(TAG, "DETAILS_WIFI: one -> page %u/%u",
                         (unsigned)(s_details_page + 1), s_details_total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (s_advisor_mode == ADVISOR_MODE_LITE) {

                    if (s_score_count > 0)
                        s_wifi_index = lite_next_index(s_wifi_index);
                    s_details_page = 0;
                    render_ui_locked();
                    ESP_LOGI(TAG, "DETAILS_WIFI(Lite): two -> next idx %u",
                             s_wifi_index);
                } else {

                    if (s_score_count > 0) {
                        s_wifi_index++;
                        if (s_wifi_index > wifi_disp_count()) s_wifi_index = 1;
                    }
                    s_details_page = 0;
                    render_ui_locked();
                    ESP_LOGI(TAG, "DETAILS_WIFI: two -> next idx %u/%u",
                             s_wifi_index, s_score_count);
                }
            } else if (ev == BTN_EVENT_LONG) {
                s_details_page = 0;
                ui_activity_switch(&wifi_list_activity, NULL);
                ESP_LOGI(TAG, "DETAILS_WIFI: hold -> WIFI_LIST idx %u", s_wifi_index);
            }

        } else if (s_ui_mode == UI_MODE_DETAILS_BLE) {
            if (ev == BTN_EVENT_SINGLE) {
                if (s_details_total > 0)
                    s_details_page = (uint8_t)((s_details_page + 1) % s_details_total);
                render_ui_locked();
                ESP_LOGI(TAG, "DETAILS_BLE: one -> page %u/%u",
                         (unsigned)(s_details_page + 1), s_details_total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (s_advisor_mode == ADVISOR_MODE_LITE) {

                    uint16_t total = ble_filter_count();
                    if (total > 0) {
                        s_ble_index++;
                        if (s_ble_index > total) s_ble_index = 1;
                    }
                    s_details_page = 0;
                    render_ui_locked();
                    ESP_LOGI(TAG, "DETAILS_BLE(Lite): two -> next idx %u/%u",
                             s_ble_index, total);
                } else {

                    uint16_t total = ble_filter_count();
                    if (total > 0) {
                        s_ble_index++;
                        if (s_ble_index > total) s_ble_index = 1;
                    }
                    s_details_page = 0;
                    render_ui_locked();
                    ESP_LOGI(TAG, "DETAILS_BLE: two -> next idx %u/%u",
                             s_ble_index, total);
                }
            } else if (ev == BTN_EVENT_LONG) {

                s_details_page = 0;
                ui_activity_switch(&ble_list_activity, NULL);
                ESP_LOGI(TAG, "DETAILS_BLE: hold -> BLE_LIST idx %u", s_ble_index);
            }

        } else if (s_ui_mode == UI_MODE_BLE_CLASSES) {

            if (ev == BTN_EVENT_SINGLE) {
                s_ble_class_focus++;
                render_ui_locked();
                ESP_LOGI(TAG, "CLASSES: one -> focus %u", s_ble_class_focus);
            } else if (ev == BTN_EVENT_LONG) {
                s_results_pane = 1;
                ui_activity_switch(&options_activity, NULL);
                ESP_LOGI(TAG, "CLASSES: hold -> RESULTS");
            } else if (ev == BTN_EVENT_DOUBLE) {

                uint16_t counts[BLE_CLASS_ROW_COUNT];
                memset(counts, 0, sizeof(counts));
                uint16_t unknown_count = 0;
                for (uint16_t i = 0; i < s_ble.count; i++) {
                    if (s_ble.devices[i].suppressed) continue;
                    uint8_t c = ble_effective_class(&s_ble.devices[i]);
                    bool bucketed = false;
                    for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
                        if (s_ble_class_rows[b].class_id == c) {
                            counts[b]++; bucketed = true; break;
                        }
                    }
                    if (!bucketed) unknown_count++;
                }
                uint8_t visible_class[BLE_CLASS_ROW_COUNT + 1];
                uint8_t n_visible = 0;
                for (uint8_t b = 0; b < BLE_CLASS_ROW_COUNT; b++) {
                    if (counts[b] > 0) visible_class[n_visible++] = s_ble_class_rows[b].class_id;
                }
                if (unknown_count > 0) visible_class[n_visible++] = BLE_CLASS_FILTER_UNKNOWN;

                if (n_visible == 0) {
                    ESP_LOGI(TAG, "CLASSES: two -> no rows, staying");
                    render_ui_locked();
                } else {
                    uint8_t focus = s_ble_class_focus;
                    if (focus >= n_visible) focus = 0;
                    s_ble_class_filter   = visible_class[focus];
                    s_ble_explore_cursor = 0;
                    s_ui_mode            = UI_MODE_BLE_EXPLORE;
                    render_ui_locked();
                    ESP_LOGI(TAG, "CLASSES: two -> BLE_EXPLORE filter=0x%02X",
                             s_ble_class_filter);
                }
            }

        } else if (s_ui_mode == UI_MODE_PROBE_LOG) {

            if (ev == BTN_EVENT_SINGLE) {
                if (probe_req_log_entry_count() > 0) {
                    s_explore_panel  = EXP_PROBE;
                    s_explore_cursor = 0;
                    s_ui_mode        = UI_MODE_PROBE_EXPLORE;
                    render_ui_locked();
                    ESP_LOGI(TAG, "PROBE_LOG: one -> EXPLORE");
                } else {
                    ESP_LOGI(TAG, "PROBE_LOG: one -> no entries, staying");
                }
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_ui_mode = UI_MODE_SEQ_LINK;
                render_ui_locked();
                ESP_LOGI(TAG, "PROBE_LOG: two -> SEQ_LINK");
            } else if (ev == BTN_EVENT_LONG) {
                s_results_pane = 2;
                ui_activity_switch(&options_activity, NULL);
                ESP_LOGI(TAG, "PROBE_LOG: hold -> RESULTS");
            }

        } else if (s_ui_mode == UI_MODE_SEQ_LINK) {

            if (ev == BTN_EVENT_SINGLE) {
                if (seq_analyzer_entry_count() > 0) {
                    s_explore_panel  = EXP_SEQ;
                    s_explore_cursor = 0;
                    s_ui_mode        = UI_MODE_PROBE_EXPLORE;
                    render_ui_locked();
                    ESP_LOGI(TAG, "SEQ_LINK: one -> EXPLORE");
                } else {
                    ESP_LOGI(TAG, "SEQ_LINK: one -> no entries, staying");
                }
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_ui_mode = UI_MODE_IE_SIG;
                render_ui_locked();
                ESP_LOGI(TAG, "SEQ_LINK: two -> IE_SIG");
            } else if (ev == BTN_EVENT_LONG) {
                s_results_pane = 2;
                ui_activity_switch(&options_activity, NULL);
                ESP_LOGI(TAG, "SEQ_LINK: hold -> RESULTS");
            }

        } else if (s_ui_mode == UI_MODE_IE_SIG) {

            if (ev == BTN_EVENT_SINGLE) {
                if (ie_signature_entry_count() > 0) {
                    s_explore_panel  = EXP_IE;
                    s_explore_cursor = 0;
                    s_ui_mode        = UI_MODE_PROBE_EXPLORE;
                    render_ui_locked();
                    ESP_LOGI(TAG, "IE_SIG: one -> EXPLORE");
                } else {
                    ESP_LOGI(TAG, "IE_SIG: one -> no entries, staying");
                }
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_ui_mode = UI_MODE_ANQP_LEAK;
                render_ui_locked();
                ESP_LOGI(TAG, "IE_SIG: two -> ANQP_LEAK");
            } else if (ev == BTN_EVENT_LONG) {
                s_results_pane = 2;
                ui_activity_switch(&options_activity, NULL);
                ESP_LOGI(TAG, "IE_SIG: hold -> RESULTS");
            }

        } else if (s_ui_mode == UI_MODE_ANQP_LEAK) {

            if (ev == BTN_EVENT_SINGLE) {
                if (anqp_analyzer_entry_count() > 0) {
                    s_explore_panel  = EXP_ANQP;
                    s_explore_cursor = 0;
                    s_ui_mode        = UI_MODE_PROBE_EXPLORE;
                    render_ui_locked();
                    ESP_LOGI(TAG, "ANQP_LEAK: one -> EXPLORE");
                } else {
                    ESP_LOGI(TAG, "ANQP_LEAK: one -> no entries, staying");
                }
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_ui_mode = UI_MODE_PROBE_LOG;
                render_ui_locked();
                ESP_LOGI(TAG, "ANQP_LEAK: two -> PROBE_LOG (wrap)");
            } else if (ev == BTN_EVENT_LONG) {
                s_results_pane = 2;
                ui_activity_switch(&options_activity, NULL);
                ESP_LOGI(TAG, "ANQP_LEAK: hold -> RESULTS");
            }

        } else if (s_ui_mode == UI_MODE_PROBE_EXPLORE) {

            uint16_t total = explore_entry_count();
            if (ev == BTN_EVENT_SINGLE) {
                if (total > 0) s_explore_cursor = (uint16_t)((s_explore_cursor + 1) % total);
                render_ui_locked();
                ESP_LOGI(TAG, "EXPLORE: one -> cursor %u/%u",
                         (unsigned)s_explore_cursor, (unsigned)total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_dig_frame = 0;
                s_ui_mode   = UI_MODE_PROBE_DIG;
                render_ui_locked();
                ESP_LOGI(TAG, "EXPLORE: two -> DIG cursor=%u", (unsigned)s_explore_cursor);
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = explore_panel_counts_mode();
                render_ui_locked();
                ESP_LOGI(TAG, "EXPLORE: hold -> counts panel");
            }

        } else if (s_ui_mode == UI_MODE_PROBE_DIG) {

            uint16_t total = probe_dig_total();
            if (ev == BTN_EVENT_SINGLE) {
                if (total > 0) {
                    s_dig_frame++;
                    if (s_dig_frame >= total) s_dig_frame = 0;
                }
                render_ui_locked();
                ESP_LOGI(TAG, "DIG: one -> frame %u/%u",
                         (unsigned)s_dig_frame, (unsigned)total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (total > 0) s_dig_frame = (s_dig_frame == 0) ? (uint16_t)(total - 1)
                                                               : (uint16_t)(s_dig_frame - 1);
                render_ui_locked();
                ESP_LOGI(TAG, "DIG: two -> frame %u/%u",
                         (unsigned)s_dig_frame, (unsigned)total);
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_PROBE_EXPLORE;
                render_ui_locked();
                ESP_LOGI(TAG, "DIG: hold -> EXPLORE");
            }

        } else if (s_ui_mode == UI_MODE_BLE_EXPLORE) {

            uint16_t total = ble_filter_count();
            if (ev == BTN_EVENT_SINGLE) {
                if (total > 0) s_ble_explore_cursor = (uint16_t)((s_ble_explore_cursor + 1) % total);
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_EXPLORE: one -> cursor %u/%u",
                         (unsigned)s_ble_explore_cursor, (unsigned)total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                s_ble_dig_frame = 0;
                s_ui_mode       = UI_MODE_BLE_DIG;
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_EXPLORE: two -> DIG cursor=%u", (unsigned)s_ble_explore_cursor);
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_BLE_CLASSES;
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_EXPLORE: hold -> CLASSES");
            }

        } else if (s_ui_mode == UI_MODE_BLE_DIG) {

            uint16_t raw = ble_filter_at(s_ble_explore_cursor + 1);
            uint16_t total = (raw == 0xFFFF) ? 0
                             : ble_adv_ring_count_for_addr(s_ble.devices[raw].addr);
            if (ev == BTN_EVENT_SINGLE) {
                if (total > 0) {
                    s_ble_dig_frame++;
                    if (s_ble_dig_frame >= total) s_ble_dig_frame = 0;
                }
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_DIG: one -> frame %u/%u",
                         (unsigned)s_ble_dig_frame, (unsigned)total);
            } else if (ev == BTN_EVENT_DOUBLE) {
                if (total > 0) s_ble_dig_frame = (s_ble_dig_frame == 0) ? (uint16_t)(total - 1)
                                                                       : (uint16_t)(s_ble_dig_frame - 1);
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_DIG: two -> frame %u/%u",
                         (unsigned)s_ble_dig_frame, (unsigned)total);
            } else if (ev == BTN_EVENT_LONG) {
                s_ui_mode = UI_MODE_BLE_EXPLORE;
                render_ui_locked();
                ESP_LOGI(TAG, "BLE_DIG: hold -> BLE_EXPLORE");
            }
        }

        xSemaphoreGive(s_state_mutex);
    }
}

static TaskHandle_t s_scan_task_handle = NULL;

static void rescan_watchdog_task(void *arg)
{
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(200));
        if (s_force_rescan) {
            s_force_rescan = false;

            if (s_scan_task_handle && !download_mode_is_active())
                xTaskNotify(s_scan_task_handle, 0, eNoAction);
        }
    }
}

static canary_target_t s_canary_pick;
static bool            s_canary_have_pick;

static void on_usb_cmd(const char *cmd, const char *args)
{
    static const char *CAP_DUMP_TAG = "CAP_DUMP";
    if (strcmp(cmd, "dumpring") == 0) {
        capture_ring_reader_t r;
        capture_ring_reader_open(&r);
        static EXT_RAM_BSS_ATTR char buf[4096];
        size_t emitted = 0;
        for (;;) {
            size_t n = capture_ring_reader_next(&r, buf, sizeof(buf));
            if (n == 0) break;
            ESP_LOGI(CAP_DUMP_TAG, "%s", buf);
            emitted++;
            if (emitted % 32 == 0) vTaskDelay(1);
        }
        ESP_LOGI(TAG, "dumpring: %u records emitted", (unsigned)emitted);
    } else if (strcmp(cmd, "footer") == 0) {
        capture_emit_footer(CAP_END_SHUTDOWN,
                            s_score_count, s_ble.count,
                            0, 0, 0, s_capture_scan_idx);
        archive_session_finish("shutdown");
        ESP_LOGI(TAG, "footer emitted");
    } else if (strcmp(cmd, "bark") == 0 || strcmp(cmd, "howl") == 0) {

        bool is_howl = (strcmp(cmd, "howl") == 0);
        const char *p = args ? args : "";
        while (*p == ' ') p++;

        if (strncmp(p, "arm", 3) == 0) {
            const char *v = p + 3;
            while (*v == ' ') v++;
            bool on = !(strncmp(v, "off", 3) == 0 || *v == '0');
            tracker_sound_set_armed(on);
        } else if (strncmp(p, "stop", 4) == 0) {
            tracker_sound_howl_stop();
        } else if (is_howl && !*p) {
            int n = tracker_sound_howl_start();
            ESP_LOGI(TAG, "howl: %d tracker(s) queued", n);
        } else if (!is_howl && !*p) {
            static EXT_RAM_BSS_ATTR tsnd_target_t list[TSND_MAX_TARGETS];
            int n = tracker_sound_targets(list, TSND_MAX_TARGETS);
            ESP_LOGI(TAG, "ringable trackers: %d  (armed=%u)", n,
                     tracker_sound_armed() ? 1u : 0u);
            for (int i = 0; i < n; i++)
                ESP_LOGI(TAG, "  %02X:%02X:%02X:%02X:%02X:%02X  %s  rssi=%d  \"%s\"",
                         list[i].mac[0], list[i].mac[1], list[i].mac[2],
                         list[i].mac[3], list[i].mac[4], list[i].mac[5],
                         list[i].kind, (int)list[i].rssi, list[i].name);
            ESP_LOGI(TAG, "usage: bark arm [off] | bark <MAC> | howl | howl stop");
        } else {
            uint8_t mac[6];
            unsigned m[6];
            if (sscanf(p, "%2x:%2x:%2x:%2x:%2x:%2x",
                       &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
                for (int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
                ESP_LOGI(TAG, "bark: %s", tracker_sound_bark(mac) ? "queued" : "refused");
            } else {
                ESP_LOGW(TAG, "bark: not a MAC — usage: bark <AA:BB:CC:DD:EE:FF>");
            }
        }

    } else if (strcmp(cmd, "env") == 0) {

        if (args && (strncmp(args, "on", 2) == 0 || strncmp(args, "off", 3) == 0)) {

            bool on = (strncmp(args, "on", 2) == 0);
            env_learn_set_enabled(on);
        } else if (args && strncmp(args, "move", 4) == 0) {

            const char *p2 = args + 4;
            while (*p2 == ' ') p2++;
            sc_motion_t m = SC_MOTION_UNKNOWN;
            if      (strncmp(p2, "still", 5) == 0) m = SC_MOTION_STATIONARY;
            else if (strncmp(p2, "walk",  4) == 0) m = SC_MOTION_WALKING;
            else if (strncmp(p2, "drive", 5) == 0) m = SC_MOTION_DRIVING;
            sc_motion_set_manual(m);
            ESP_LOGW(TAG, "MOVEMENT override: %s (measured %s, %u%% retained)",
                     m == SC_MOTION_UNKNOWN ? "auto" : sc_motion_label(m),
                     sc_motion_label(sc_motion_measured()),
                     (unsigned)sc_motion_retained_pct());
        } else if (args && strncmp(args, "learn", 5) == 0) {
            const char *p = args + 5;
            while (*p == ' ') p++;
            int scans = (*p >= '0' && *p <= '9') ? atoi(p) : 4;
            bool still = (strstr(args, "still") != NULL);
            learn_begin(scans, !still, false, NULL);
            s_force_rescan = true;
            ESP_LOGI(TAG, "env: learn armed (%d scans, %s)", scans,
                     still ? "stationary" : "repositioning");
        } else if (args && strncmp(args, "cancel", 6) == 0) {
            learn_finish("learn_cancel", true);
        } else if (args && strncmp(args, "name", 4) == 0) {
            const char *p = args + 4;
            while (*p == ' ') p++;
            if (*p) { env_learn_label(-1, p); ESP_LOGI(TAG, "env: named \"%s\"", p); }
            else      ESP_LOGW(TAG, "env name <label>");
        } else if (args && strncmp(args, "forget", 6) == 0) {
            const char *p = args + 6;
            while (*p == ' ') p++;
            env_learn_forget(atoi(p));
        } else if (args && strncmp(args, "reset", 5) == 0) {
            env_learn_reset();
        } else {
            env_status_t st;
            env_run_t    run;
            env_learn_status(&st);
            env_learn_run_status(&run);
            ESP_LOGI(TAG, "env: recognition=%s cur=%d of %u sim=%u%% q=%u %s%s "
                          "label=\"%s\"",
                     env_learn_is_enabled() ? "ON" : "off",
                     (int)st.cur, (unsigned)st.count, (unsigned)st.similarity,
                     (unsigned)st.quality, st.known ? "known" : "unsure",
                     st.is_new ? " NEW" : "", st.label);
            ESP_LOGI(TAG, "env: movement=%s%s measured=%s retained=%u%% "
                          "settled=%d",
                     sc_motion_label(sc_motion_state()),
                     sc_motion_is_manual() ? " (set by you)" : "",
                     sc_motion_label(sc_motion_measured()),
                     (unsigned)sc_motion_retained_pct(),
                     (int)sc_motion_is_settled());
            if (run.active)
                ESP_LOGI(TAG, "env: learning %u/%u (%s), next in %us",
                         (unsigned)run.done, (unsigned)run.want,
                         run.reposition ? "moving" : "still",
                         (unsigned)s_learn.countdown);
            env_entry_t list[ENV_MAX];
            int n = env_learn_list(list, ENV_MAX);
            for (int i = 0; i < n; i++)
                ESP_LOGI(TAG, "env[%d] \"%s\" scans=%u fixtures=%u q=%u%%%s%s",
                         i, list[i].label[0] ? list[i].label : "(unnamed)",
                         (unsigned)list[i].scans, (unsigned)list[i].landmarks,
                         (unsigned)list[i].quality,
                         list[i].known ? " known" : "",
                         list[i].current ? " <- here" : "");
        }

    } else if (strcmp(cmd, "corr") == 0) {

        if (args && strncmp(args, "reset", 5) == 0) {
            pc_reset();
            ESP_LOGI(TAG, "corr: graph cleared");
        } else {
            pc_stats_t st;
            pc_get_stats(&st);
            ESP_LOGI(TAG, "corr: windows=%u nodes=%u edges=%u dropped=%u infra=%u surfaced=%u",
                     (unsigned)st.windows, (unsigned)st.nodes, (unsigned)st.edges,
                     (unsigned)st.edges_dropped, (unsigned)st.infrastructure,
                     (unsigned)st.surfaced);
            if (st.windows < 3)
                ESP_LOGI(TAG, "corr: %u window(s) so far — a pair needs 3. Take a walk "
                              "(hold, double, hold) or run more scans.", (unsigned)st.windows);

            static EXT_RAM_BSS_ATTR pc_pair_t pairs[12];
            int n = pc_top_pairs(pairs, 12);
            for (int i = 0; i < n; i++) {
                pc_pair_t *p = &pairs[i];
                ESP_LOGI(TAG, "corr[%d] %s + %s  %u%%", i, p->a_label, p->b_label,
                         (unsigned)p->confidence);
                ESP_LOGI(TAG, "        together %u/%u and %u/%u windows (apart %u)",
                         (unsigned)p->together, (unsigned)p->a_windows,
                         (unsigned)p->together, (unsigned)p->b_windows, (unsigned)p->apart);
                ESP_LOGI(TAG, "        P(B|A)=%u%% P(A|B)=%u%% arrivals=%u departures=%u "
                              "rssi_trend=%s env=%s",
                         (unsigned)p->p_b_given_a, (unsigned)p->p_a_given_b,
                         (unsigned)p->arrivals, (unsigned)p->departures,
                         p->rssi_trend_similar ? "similar" : "-",
                         p->same_environment ? "same" : "-");
            }
            if (n == 0 && st.windows >= 3)
                ESP_LOGI(TAG, "corr: nothing past the evidence floor — not sure beats a "
                              "confident wrong answer");
        }

    } else if (strcmp(cmd, "selftest") == 0) {
        self_test_run(args);
    } else if (strcmp(cmd, "csi") == 0) {

        uint8_t  ch = 6;
        uint32_t secs = 3;
        if (args && args[0]) {
            char *end = NULL;
            unsigned long a = strtoul(args, &end, 10);
            if (a >= 1 && a <= 177) ch = (uint8_t)a;
            if (end && *end) {
                unsigned long b = strtoul(end, NULL, 10);
                if (b >= 1 && b <= 30) secs = (uint32_t)b;
            }
        }
        wifi_csi_probe_run(ch, secs * 1000);
    } else if (strcmp(cmd, "canary") == 0) {

        if (args && strncmp(args, "arm", 3) == 0) {
            canary_set_enabled(true);
        } else if (args && strncmp(args, "disarm", 6) == 0) {
            canary_set_enabled(false);
        } else if (args && (strncmp(args, "enter", 5) == 0 ||
                            strncmp(args, "auto", 4) == 0)) {

            canary_target_t t = {0};
            sc_view_data_t vd = view_data();
            if (s_canary_have_pick) {
                t = s_canary_pick;
            } else if (vd.score_count > 0) {
                const ap_score_t *ap = &vd.scores[0];
                memcpy(t.bssid, ap->bssid, 6);
                snprintf(t.ssid, sizeof(t.ssid), "%s", ap->ssid);
                t.channel = ap->channel;
                t.band_5g = ap->band_5g;
                t.authmode = (uint32_t)ap->auth;
            } else {
                snprintf(t.ssid, sizeof(t.ssid), "(no scan yet)");
                t.channel = 1;
            }

            canary_launch_t how = (strstr(args, "auto") != NULL)
                                ? CANARY_LAUNCH_AUTO : CANARY_LAUNCH_USER;
            canary_eligibility_t el =
                canary_eligible(&t, how, canary_has_credential());
            ESP_LOGW(TAG, "CANARY eligible(%s, open=%d) -> %s",
                     how == CANARY_LAUNCH_AUTO ? "auto" : "user",
                     (int)canary_target_is_open(&t),
                     canary_eligibility_str(el));
            esp_err_t rc = canary_enter(&t, how, 3000);
            ESP_LOGW(TAG, "CANARY enter -> %s (%d)", esp_err_to_name(rc), (int)rc);
        } else if (args && strncmp(args, "join", 4) == 0) {

            esp_err_t rc = canary_associate(20000);
            const canary_assoc_result_t *a = canary_assoc_result();
            ESP_LOGW(TAG, "CANARY join -> %s | state=%s verified=%d joined=%d "
                          "bssid_ok=%d ip=%d reason=%u %ums",
                     esp_err_to_name(rc), canary_assoc_state_str(a->state),
                     (int)a->verified, (int)a->joined, (int)a->bssid_matched,
                     (int)a->got_ip, (unsigned)a->disconnect_reason,
                     (unsigned)a->elapsed_ms);
            if (a->got_ip) {
                ESP_LOGW(TAG, "CANARY net ip=" IPSTR " mask=" IPSTR " gw=" IPSTR
                              " dns1=" IPSTR " dns2=" IPSTR,
                         IP2STR((esp_ip4_addr_t *)&a->ip),
                         IP2STR((esp_ip4_addr_t *)&a->netmask),
                         IP2STR((esp_ip4_addr_t *)&a->gateway),
                         IP2STR((esp_ip4_addr_t *)&a->dns1),
                         IP2STR((esp_ip4_addr_t *)&a->dns2));
            }
        } else if (args && strncmp(args, "sched", 5) == 0) {
            if (strstr(args, "reset")) canary_sched_reset();
            if (strstr(args, "dry")) {

                sc_view_data_t vd = view_data();
                canary_target_t t = {0};
                if (canary_sched_would_pick(vd.scores, vd.score_count, &t)) {
                    ESP_LOGW(TAG, "CANARY dry-run WOULD pick \"%s\" "
                                  "%02X:%02X:%02X:%02X:%02X:%02X ch=%u (nothing sent)",
                             t.ssid[0] ? t.ssid : "<hidden>",
                             t.bssid[0], t.bssid[1], t.bssid[2],
                             t.bssid[3], t.bssid[4], t.bssid[5],
                             (unsigned)t.channel);
                } else {
                    ESP_LOGW(TAG, "CANARY dry-run picks nothing: %s",
                             canary_sched_last_note());
                }
            }
            ESP_LOGW(TAG, "CANARY sched runs=%u remaining=%u last=\"%s\"",
                     (unsigned)canary_sched_runs(),
                     (unsigned)canary_sched_remaining(),
                     canary_sched_last_note());
        } else if (args && strncmp(args, "test", 4) == 0) {

            esp_err_t rc = canary_run_tests(30000);
            const canary_tests_result_t *t = canary_tests_result();
            ESP_LOGW(TAG, "CANARY tests -> %s in %ums", esp_err_to_name(rc),
                     (unsigned)t->elapsed_ms);
            ESP_LOGW(TAG, "CANARY dns  known=%d invalid_answered=%d rewrites=%d",
                     (int)t->dns_known_ok, (int)t->dns_invalid_answered,
                     (int)t->dns_rewrites);
            ESP_LOGW(TAG, "CANARY http status=%d portal=%s loc=\"%s\" date=\"%s\"",
                     t->http_status, canary_portal_str(t->portal),
                     t->http_location, t->http_date);
            ESP_LOGW(TAG, "CANARY tls  ran=%d chain_ok=%d err=%d clock=%s",
                     (int)t->tls_ran, (int)t->tls_ok, t->tls_err,
                     t->tls_no_trusted_clock ? "UNTRUSTED (dates unchecked)" : "ok");
        } else if (args && strncmp(args, "list", 4) == 0) {

            sc_view_data_t vd = view_data();
            for (uint16_t i = 0; i < vd.score_count; i++) {
                const ap_score_t *ap = &vd.scores[i];
                canary_target_t t = {0};
                t.authmode = (uint32_t)ap->auth;
                ESP_LOGW(TAG, "CANARY [%u] \"%s\" %02X:%02X:%02X:%02X:%02X:%02X "
                              "ch=%u rssi=%d %s",
                         (unsigned)i, ap->ssid[0] ? ap->ssid : "<hidden>",
                         ap->bssid[0], ap->bssid[1], ap->bssid[2],
                         ap->bssid[3], ap->bssid[4], ap->bssid[5],
                         (unsigned)ap->channel, (int)ap->rssi,
                         canary_target_is_open(&t) ? "open" : "pass");
            }
            ESP_LOGW(TAG, "CANARY %u networks", (unsigned)vd.score_count);
        } else if (args && strncmp(args, "pick ", 5) == 0) {

            unsigned want = (unsigned)strtoul(args + 5, NULL, 10);
            sc_view_data_t vd = view_data();
            if (want < vd.score_count) {
                const ap_score_t *ap = &vd.scores[want];
                memset(&s_canary_pick, 0, sizeof(s_canary_pick));
                memcpy(s_canary_pick.bssid, ap->bssid, 6);
                snprintf(s_canary_pick.ssid, sizeof(s_canary_pick.ssid), "%s", ap->ssid);
                s_canary_pick.channel  = ap->channel;
                s_canary_pick.band_5g  = ap->band_5g;
                s_canary_pick.authmode = (uint32_t)ap->auth;
                s_canary_have_pick = true;
                ESP_LOGW(TAG, "CANARY picked [%u] \"%s\" ch=%u %s",
                         want, s_canary_pick.ssid[0] ? s_canary_pick.ssid : "<hidden>",
                         (unsigned)s_canary_pick.channel,
                         canary_target_is_open(&s_canary_pick) ? "open" : "needs a password");
            } else {
                ESP_LOGW(TAG, "CANARY pick: index %u out of range (%u)",
                         want, (unsigned)vd.score_count);
            }
        } else if (args && strncmp(args, "open", 4) == 0) {

            sc_view_data_t vd = view_data();
            unsigned open_n = 0;
            for (uint16_t i = 0; i < vd.score_count; i++) {
                const ap_score_t *ap = &vd.scores[i];
                canary_target_t t = {0};
                memcpy(t.bssid, ap->bssid, 6);
                snprintf(t.ssid, sizeof(t.ssid), "%s", ap->ssid);
                t.channel  = ap->channel;
                t.authmode = (uint32_t)ap->auth;
                if (!canary_target_is_open(&t)) continue;
                open_n++;
                ESP_LOGW(TAG, "CANARY open[%u] \"%s\" "
                              "%02X:%02X:%02X:%02X:%02X:%02X ch=%u rssi=%d -> %s",
                         open_n, ap->ssid[0] ? ap->ssid : "<hidden>",
                         ap->bssid[0], ap->bssid[1], ap->bssid[2],
                         ap->bssid[3], ap->bssid[4], ap->bssid[5],
                         (unsigned)ap->channel, (int)ap->rssi,
                         canary_eligibility_str(
                             canary_eligible(&t, CANARY_LAUNCH_AUTO, false)));
            }
            ESP_LOGW(TAG, "CANARY %u open of %u networks; auto-run %s",
                     open_n, (unsigned)vd.score_count,
                     canary_is_enabled() ? "IS ARMED and will pick one after a scan"
                                         : "is disarmed - nothing starts by itself");
        } else if (args && strncmp(args, "pass ", 5) == 0) {

            esp_err_t pr = canary_set_credential(args + 5);
            ESP_LOGW(TAG, "CANARY credential staged: %s", esp_err_to_name(pr));
        } else if (args && strncmp(args, "exit", 4) == 0) {
            canary_exit(CANARY_END_USER_CANCEL);
        }

        ESP_LOGW(TAG, "CANARY armed=%s state=%d last=%s | radio owner=%s busy=%d denied=%u",
                 canary_is_enabled() ? "yes" : "NO",
                 (int)canary_state(), canary_end_str(canary_last_end()),
                 wifi_owner_name(wifi_owner_current()),
                 (int)wifi_owner_scanner_busy(),
                 (unsigned)wifi_owner_denied_count());

    } else if (strcmp(cmd, "sta") == 0) {

        uint16_t n = sta_tracker_entry_count();
        ESP_LOGI(TAG, "STA dump: %u stations (%u cameras) from last scan",
                 (unsigned)n, (unsigned)sta_tracker_camera_count());
        for (uint16_t i = 0; i < n; i++) {
            const sta_entry_t *e = sta_tracker_at(i);
            if (!e) continue;
            ESP_LOGI(TAG,
                     "STA[%u] %02X:%02X:%02X:%02X:%02X:%02X vendor=%s cls=%u "
                     "frames=%u up=%u dn=%u rnd=%u cam=%u rssi=%d/%d ch=%u "
                     "bssid=%02X:%02X:%02X:%02X:%02X:%02X dur=%lums",
                     (unsigned)i,
                     e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5],
                     e->vendor ? e->vendor : "?", (unsigned)e->device_class,
                     (unsigned)e->frames, (unsigned)e->frames_uplink,
                     (unsigned)e->frames_downlink, e->randomized ? 1u : 0u,
                     e->is_camera ? 1u : 0u, (int)e->rssi_last, (int)e->rssi_best,
                     (unsigned)e->channel,
                     e->bssid[0], e->bssid[1], e->bssid[2],
                     e->bssid[3], e->bssid[4], e->bssid[5],
                     (unsigned long)(e->last_seen_ms - e->first_seen_ms));
        }
    } else if (strcmp(cmd, "ident") == 0) {

        ident_stats_t is;
        ident_stats(&is);
        for (uint8_t i = 0; i < ident_count(); i++) {
            const ident_record_t *r = ident_at(i);
            if (!r) continue;
            ESP_LOGI(TAG, "IDENT %2u last=%02X:%02X:%02X:%02X:%02X:%02X "
                          "fp=%08lX name=\"%s\" nets=%u addrs=%u scans=%u "
                          "sessions=%u envs=0x%02X %s%s",
                     (unsigned)i,
                     r->mac_last[0], r->mac_last[1], r->mac_last[2],
                     r->mac_last[3], r->mac_last[4], r->mac_last[5],
                     (unsigned long)r->ie_hash, r->name,
                     (unsigned)r->nets, (unsigned)r->addrs,
                     (unsigned)r->scans, (unsigned)r->sessions,
                     (unsigned)r->env_mask,
                     (r->flags & IDENT_F_UNIVERSAL) ? "universal " : "",
                     (r->flags & IDENT_F_RANDOMIZED) ? "randomized" : "");
        }
        ESP_LOGI(TAG, "IDENT summary: %u held%s | last fold: %u matched, "
                      "%u new, %u unlinkable, %u dropped (full) | "
                      "%u recurring, %u in >1 env",
                 (unsigned)is.count, is.at_capacity ? " (AT CAPACITY)" : "",
                 (unsigned)is.matched, (unsigned)is.created,
                 (unsigned)is.unlinkable, (unsigned)is.dropped_full,
                 (unsigned)is.recurring, (unsigned)is.multi_env);

    } else if (strcmp(cmd, "probes") == 0) {

        const probe_req_log_aggregate_t *pa = probe_req_log_get();
        uint16_t n = probe_req_log_entry_count(), named = 0;
        for (uint16_t i = 0; i < n; i++) {
            const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
            if (!e) continue;
            if (e->device_name[0]) named++;
            ESP_LOGI(TAG, "PROBE %02X:%02X:%02X:%02X:%02X:%02X ssid=\"%s\" "
                          "name=\"%s\" hits=%u visible=%u",
                     e->src_mac[0], e->src_mac[1], e->src_mac[2],
                     e->src_mac[3], e->src_mac[4], e->src_mac[5],
                     e->ssid, e->device_name, (unsigned)e->hit_count,
                     e->local_visible ? 1u : 0u);
        }

        uint16_t nrec = wifi_sniffer_bssid_count(), dhcp = 0;
        for (uint16_t i = 0; i < nrec; i++) {
            const sniffer_rec_t *r = wifi_sniffer_at(i);
            if (!r) continue;
            if (!r->dhcp_hostname[0] && !r->dhcp_fqdn[0] &&
                !r->dhcp_portal_uri[0] && !r->dhcp_domain[0]) continue;
            dhcp++;
            ESP_LOGI(TAG, "DHCP %02X:%02X:%02X:%02X:%02X:%02X host=\"%s\" "
                          "fqdn=\"%s\" domain=\"%s\" portal=\"%s\" search=%u",
                     r->bssid[0], r->bssid[1], r->bssid[2],
                     r->bssid[3], r->bssid[4], r->bssid[5],
                     r->dhcp_hostname, r->dhcp_fqdn, r->dhcp_domain,
                     r->dhcp_portal_uri, r->dhcp_has_domain_search ? 1u : 0u);
        }
        uint16_t as = 0, ras = 0, roams = 0;
        wifi_sniffer_assoc_counts(&as, &ras, &roams);
        ESP_LOGI(TAG, "ASSOC summary: %u assoc, %u reassoc, %u named a "
                      "previous AP", (unsigned)as, (unsigned)ras,
                 (unsigned)roams);

        ESP_LOGI(TAG, "DHCP summary: %u record(s) carried a name or URI",
                 (unsigned)dhcp);

        ESP_LOGI(TAG, "PROBE summary: %u entries, %u with a WPS device name, "
                      "%u names counted, %u frames, %u dropped",
                 (unsigned)n, (unsigned)named,
                 (unsigned)(pa ? pa->device_names : 0),
                 (unsigned)(pa ? pa->total_probe_reqs : 0),
                 (unsigned)(pa ? pa->detail_dropped : 0));

    } else if (strcmp(cmd, "sig") == 0) {

        uint16_t n = wifi_sniffer_bssid_count();
        for (uint16_t i = 0; i < n; i++) {
            const sniffer_rec_t *r = wifi_sniffer_at(i);
            if (!r) continue;
            char sig[16];
            ie_sig_str(r->ie_pattern_hash, sig, sizeof(sig));
            ESP_LOGI(TAG, "SIG %02X:%02X:%02X:%02X:%02X:%02X %s",
                     r->bssid[0], r->bssid[1], r->bssid[2],
                     r->bssid[3], r->bssid[4], r->bssid[5], sig);
        }
        ESP_LOGI(TAG, "SIG summary: %u AP(s), scheme v%u",
                 (unsigned)n, (unsigned)IE_SIG_VERSION);

    } else if (strcmp(cmd, "caps") == 0) {

        uint16_t n = wifi_sniffer_bssid_count();
        uint16_t g[7] = { 0 }, r11 = 0, iw = 0;
        for (uint16_t i = 0; i < n; i++) {
            const sniffer_rec_t *r = wifi_sniffer_at(i);
            if (!r) continue;
            if (r->wifi_gen < 7) g[r->wifi_gen]++;
            if (r->has_mobility_dom) r11++;
            if (r->has_interworking) iw++;
            ESP_LOGI(TAG, "CAP %02X:%02X:%02X:%02X:%02X:%02X ht=%u vht=%u he=%u "
                          "gen=%u/%u%% rate=%uM dtim=%u util=%u sta=%u "
                          "11r=%u passpoint=%u",
                     r->bssid[0], r->bssid[1], r->bssid[2],
                     r->bssid[3], r->bssid[4], r->bssid[5],
                     r->has_ht ? 1u : 0u, r->has_vht ? 1u : 0u,
                     r->has_he ? 1u : 0u,
                     r->wifi_gen, r->wifi_gen_conf, r->max_rate_mbps,
                     r->dtim_period, r->bss_util, r->bss_stations,
                     r->has_mobility_dom ? 1u : 0u,
                     r->has_interworking ? 1u : 0u);
        }
        ESP_LOGI(TAG, "CAP summary: %u sniffed — unknown %u, 11g %u, 11n %u, "
                      "11ac %u, 11ax %u | %u with 802.11r, %u Passpoint",
                 (unsigned)n, (unsigned)g[0], (unsigned)g[3], (unsigned)g[4],
                 (unsigned)g[5], (unsigned)g[6], (unsigned)r11, (unsigned)iw);

    } else if (strcmp(cmd, "rsn") == 0) {

        uint16_t n = wifi_sniffer_bssid_count();
        uint16_t rsn = 0, cap = 0, req = 0, bad = 0, wpa1 = 0, akm = 0;
        for (uint16_t i = 0; i < n; i++) {
            const sniffer_rec_t *r = wifi_sniffer_at(i);
            if (!r) continue;
            if (!r->has_rsn && !r->has_wpa1) continue;
            if (r->has_rsn)  rsn++;
            if (r->has_wpa1) wpa1++;
            if (r->rsn_pmf_capable)  cap++;
            if (r->rsn_pmf_required) req++;
            if (r->rsn_malformed)    bad++;
            if (r->rsn_akm_count)    akm++;

            char suites[64];
            int m = 0;
            for (uint8_t k = 0; k < r->rsn_akm_count && m < (int)sizeof(suites) - 1; k++)
                m += snprintf(suites + m, sizeof(suites) - m, "%s%s",
                              k ? "+" : "", akm_label(r->rsn_akm[k]));
            if (!r->rsn_akm_count) snprintf(suites, sizeof(suites), "(none)");

            ESP_LOGI(TAG, "RSN %02X:%02X:%02X:%02X:%02X:%02X cap=%u req=%u "
                          "malformed=%u wpa1=%u akm=%s pair=%s",
                     r->bssid[0], r->bssid[1], r->bssid[2],
                     r->bssid[3], r->bssid[4], r->bssid[5],
                     r->rsn_pmf_capable ? 1u : 0u,
                     r->rsn_pmf_required ? 1u : 0u,
                     r->rsn_malformed ? 1u : 0u,
                     r->has_wpa1 ? 1u : 0u,
                     suites,
                     r->rsn_pair_count ? cipher_label(r->rsn_pair[0]) : "(none)");
        }
        ESP_LOGI(TAG, "RSN summary: %u sniffed, %u with RSN, %u PMF-capable, "
                      "%u PMF-required, %u malformed, %u with AKMs, %u WPA1",
                 (unsigned)n, (unsigned)rsn, (unsigned)cap,
                 (unsigned)req, (unsigned)bad, (unsigned)akm, (unsigned)wpa1);

    } else if (strcmp(cmd, "1") == 0 || strcmp(cmd, "2") == 0 || strcmp(cmd, "3") == 0) {

        button_event_t ev = (cmd[0] == '1') ? BTN_EVENT_SINGLE :
                            (cmd[0] == '2') ? BTN_EVENT_DOUBLE : BTN_EVENT_LONG;
        if (!sc_input_inject((sc_button_t)ev))
            ESP_LOGW(TAG, "btn: previous injection not yet consumed, overwriting");
        ESP_LOGI(TAG, "btn: injected %s",
                 ev == BTN_EVENT_SINGLE ? "click (1)" :
                 ev == BTN_EVENT_DOUBLE ? "double (2)" : "hold (3)");
#if SC_PANEL_LARGE
    } else if (strcmp(cmd, "splash") == 0) {

        extern void display_splash_credit2(void);
        if (s_state_mutex) xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        if (args && !strcmp(args, "credit"))       display_splash_credit();
        else if (args && !strcmp(args, "credit2")) display_splash_credit2();
        else display_logo_frame(args ? atoi(args) : 0);
        display_flush();
        if (s_state_mutex) xSemaphoreGive(s_state_mutex);
    } else if (strcmp(cmd, "sleep") == 0) {

        if (args && strcmp(args, "now") == 0) { if (!s_screensaver) screensaver_enter(); }
        else if (args && strcmp(args, "wake") == 0) { if (s_screensaver) screensaver_wake(); }
        else {

            bool want = !(args && strcmp(args, "off") == 0);
            if (s_sleep_enabled != want) sc_adv_toggle_sleep();
            if (!want && s_screensaver) screensaver_wake();
        }
        ESP_LOGI(TAG, "sleep: %s", args ? args : "on");
    } else if (strcmp(cmd, "redact") == 0) {

        bool on = !(args && strcmp(args, "off") == 0);
        if (s_state_mutex) xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        redact_refresh_places();
        display_set_redact(on, on ? redact_match : NULL);
        if (s_ui_mode != UI_MODE_SCANNING && s_ui_mode != UI_MODE_WALK) render_ui_locked();
        if (s_state_mutex) xSemaphoreGive(s_state_mutex);
        ESP_LOGI(TAG, "redact %s", on ? "on" : "off");
    } else if (strcmp(cmd, "shotz") == 0) {
        extern void display_dump_fb_rle(void);
        if (s_state_mutex) xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        display_dump_fb_rle();
        if (s_state_mutex) xSemaphoreGive(s_state_mutex);
    } else if (strcmp(cmd, "shot") == 0) {

        extern void display_dump_fb(void);
        if (s_state_mutex) xSemaphoreTake(s_state_mutex, portMAX_DELAY);
        display_dump_fb();
        if (s_state_mutex) xSemaphoreGive(s_state_mutex);
#endif
    } else if (strcmp(cmd, "tap") == 0) {

        int x = -1, y = -1;
        if (!args || sscanf(args, "%d %d", &x, &y) != 2) {
            ESP_LOGW(TAG, "tap: usage: tap <x> <y>   (logical pixels, "
                          "%dx%d)", DISPLAY_W, DISPLAY_H);
        } else {
            ESP_LOGI(TAG, "tap: injecting (%d,%d)", x, y);
            sc_input_tap_at(x, y);
        }
    } else if (strcmp(cmd, "sd") == 0) {
        sd_store_stats_t sd;
        sd_store_get_stats(&sd);
        ESP_LOGI(TAG, "SD card=%u mounted=%u full=%u  %.2f GB free of %.2f GB volume "
                 "(%.2f GB card)  recs=%u bytes=%llu errs=%u  file=%s",
                 sd.card_present ? 1u : 0u, sd.mounted ? 1u : 0u, sd.full ? 1u : 0u,
                 (double)sd.free_bytes / 1e9, (double)sd.volume_bytes / 1e9,
                 (double)sd.card_bytes / 1e9,
                 (unsigned)sd.records, (unsigned long long)sd.written_bytes,
                 (unsigned)sd.write_errors, sd.path[0] ? sd.path : "(none)");
        if (sd.card_unreadable)
            ESP_LOGW(TAG, "SD: a card IS seated but carries no readable filesystem — "
                          "reformat it FAT32 (not exFAT)");
        if (args && strcmp(args, "test") == 0) {
            ESP_LOGI(TAG, "SD selftest: %s",
                     sd_store_selftest() == ESP_OK ? "PASS" : "FAIL");
        } else if (args && strcmp(args, "flush") == 0) {
            sd_store_flush();
            ESP_LOGI(TAG, "SD flushed");
        } else if (args && strncmp(args, "cat", 3) == 0) {

            const char *id = args + 3;
            while (*id == ' ') id++;
            char sid[SD_SESSION_ID_MAX];
            if (!*id) {
                const char *cur = capture_writer_session_id();
                snprintf(sid, sizeof(sid), "%s", cur ? cur : "");
                id = sid;
            }
            void *h = sd_store_reader_open(id);
            if (!h) {
                ESP_LOGW(TAG, "sd cat: no session '%s'", id);
            } else {
                static EXT_RAM_BSS_ATTR char line[4096];
                size_t n = 0;
                for (;;) {
                    size_t len = sd_store_reader_next(h, line, sizeof(line));
                    if (len == 0) break;
                    ESP_LOGI(CAP_DUMP_TAG, "%s", line);
                    if (++n % 32 == 0) vTaskDelay(1);
                }
                sd_store_reader_close(h);
                ESP_LOGI(TAG, "sd cat: %u records from %s", (unsigned)n, id);
            }
        } else if (args && strncmp(args, "meta", 4) == 0) {
            const char *id = args + 4;
            while (*id == ' ') id++;
            char sid[SD_SESSION_ID_MAX];
            if (!*id) {
                snprintf(sid, sizeof(sid), "%s", capture_writer_session_id());
                id = sid;
            }
            static EXT_RAM_BSS_ATTR char meta[512];
            size_t n = sd_store_read_meta(id, meta, sizeof(meta));
            if (n) ESP_LOGI(TAG, "meta %s: %s", id, meta);
            else   ESP_LOGW(TAG, "meta %s: none", id);
        } else if (args && strncmp(args, "rename", 6) == 0) {

            const char *p = args + 6;
            while (*p == ' ') p++;
            char id[SD_SESSION_ID_MAX] = {0};
            size_t k = 0;
            while (*p && *p != ' ' && k + 1 < sizeof(id)) id[k++] = *p++;
            id[k] = '\0';
            while (*p == ' ') p++;
            if (!id[0]) {
                ESP_LOGW(TAG, "usage: sd rename <id> <new name>");
            } else {
                char final_id[SD_SESSION_ID_MAX];
                esp_err_t rc = sd_store_rename_session(id, p, NULL,
                                                       final_id, sizeof(final_id));
                if (rc == ESP_OK) ESP_LOGI(TAG, "sd rename: %s -> %s", id, final_id);
                else ESP_LOGW(TAG, "sd rename failed: %s (0x%x)", id, (unsigned)rc);
            }
        } else if (args && strcmp(args, "list") == 0) {

            static EXT_RAM_BSS_ATTR sd_session_row_t rows[48];
            size_t n = sd_store_list_sessions(rows, 48);
            ESP_LOGI(TAG, "SD sessions: %u", (unsigned)n);
            for (size_t i = 0; i < n; i++)
                ESP_LOGI(TAG, "  %s %llu B meta=%u%s", rows[i].id,
                         (unsigned long long)rows[i].bytes,
                         rows[i].has_meta ? 1u : 0u,
                         rows[i].current ? " (recording)" : "");
        }
    } else if (strcmp(cmd, "sdwipe") == 0) {

        extern uint32_t sd_clear_archived(void);
        uint32_t n = sd_clear_archived();
        ESP_LOGW(TAG, "SD: %u archived session(s) deleted; the open one is kept",
                 (unsigned)n);

    } else if (strcmp(cmd, "replay") == 0) {

        const char *id = args ? args : "";
        while (*id == ' ') id++;
        if (!*id) { ESP_LOGW(TAG, "usage: replay <session-id>"); return; }

        if (sc_adv_playback_load(id) != ESP_OK) {
            ESP_LOGW(TAG, "replay: '%s' could not be loaded", id);
            return;
        }

        sc_view_data_t d = view_data();
        const replay_stats_t *st = sc_adv_playback_stats();

        uint16_t n2 = 0, n5 = 0, open_n = 0, lo = 0, md = 0, hi = 0;
        int8_t best = -127;
        for (uint16_t i = 0; i < d.score_count; i++) {
            const ap_score_t *a = &d.scores[i];
            if (a->suppressed) continue;
            if (a->band_5g) n5++; else n2++;
            if (a->auth == WIFI_AUTH_OPEN || a->auth == WIFI_AUTH_WEP) open_n++;
            if (a->threat_level == THREAT_HIGH) hi++;
            else if (a->threat_level == THREAT_MEDIUM) md++;
            else if (a->threat_level == THREAT_LOW) lo++;
            if (a->rssi > best) best = a->rssi;
        }
        ESP_LOGI(TAG, "REPLAY %s: %lu records, %u scans", id,
                 st ? (unsigned long)st->records : 0UL,
                 st ? (unsigned)st->scans : 0u);
        ESP_LOGI(TAG, "  SUMMARY wifi=%u (2G %u, 5G %u) open/wep=%u strongest=%d "
                      "threat hi=%u med=%u low=%u",
                 (unsigned)d.score_count, (unsigned)n2, (unsigned)n5,
                 (unsigned)open_n, (int)best,
                 (unsigned)hi, (unsigned)md, (unsigned)lo);

        uint16_t ble_n = d.ble ? d.ble->count : 0, named = 0;
        for (uint16_t i = 0; i < ble_n; i++)
            if (d.ble->devices[i].name[0]) named++;
        ESP_LOGI(TAG, "  BLUETOOTH count=%u named=%u", (unsigned)ble_n,
                 (unsigned)named);

        uint16_t trk = 0, drn = 0;
        for (uint16_t i = 0; i < ble_n; i++) {
            const ble_device_t *b = &d.ble->devices[i];
            const char *k = capture_tracker_kind(b);
            if (!k) continue;
            trk++;
            if (trk <= 8)
                ESP_LOGI(TAG, "    TRACKER %-20s %4d  \"%s\"", k, (int)b->rssi,
                         b->name[0] ? b->name : (b->vendor[0] ? b->vendor : ""));
        }
        for (uint16_t i = 0; i < ble_n; i++) {
            const ble_device_t *b = &d.ble->devices[i];
            if (!b->drone.id[0]) continue;
            drn++;
            ESP_LOGI(TAG, "    DRONE %s ua=%u bearer=%u op_loc=%u sep=%d",
                     b->drone.id, (unsigned)b->drone.ua_type,
                     (unsigned)b->drone.bearer,
                     b->drone.has_op_loc ? 1u : 0u,
                     drone_op_separation_m(&b->drone));
        }
        ESP_LOGI(TAG, "  TRACKERS n=%u   DRONES n=%u", (unsigned)trk,
                 (unsigned)drn);

    } else if (strcmp(cmd, "pup") == 0) {
        vp_status_t st;
        virtual_pup_get(&st);
        ESP_LOGI(TAG, "PUP avatar=%u L%u (%s) xp=%llu  +%llu/%llu to next",
                 (unsigned)st.avatar, (unsigned)st.level,
                 virtual_pup_title_label(st.title),
                 (unsigned long long)st.total_xp,
                 (unsigned long long)st.xp_into_level,
                 (unsigned long long)st.xp_for_level);
        ESP_LOGI(TAG, "PUP lifetime wifi=%u ble=%u born@boot=%u",
                 (unsigned)st.lifetime_wifi, (unsigned)st.lifetime_ble,
                 (unsigned)st.birth_boot);
        pup_trophy_dump();
    } else {
        ESP_LOGW(TAG, "usb cmd: unknown '%s'", cmd);
    }
}

static void sc_probe_chip_and_psram(void)
{
    esp_chip_info_t info = {0};
    esp_chip_info(&info);
    ESP_LOGW(TAG, "CHIP: model=%d cores=%d revision=v%d.%d features=0x%lx",
             (int)info.model, (int)info.cores,
             (int)(info.revision / 100), (int)(info.revision % 100),
             (unsigned long)info.features);
#if CONFIG_SPIRAM
    if (esp_psram_is_initialized()) {
        size_t psize = esp_psram_get_size();
        ESP_LOGW(TAG, "PSRAM: detected size=%u B (%u MB)",
                 (unsigned)psize, (unsigned)(psize / (1024 * 1024)));
        ESP_LOGW(TAG, "PSRAM: SPIRAM cap free=%u largest=%u",
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM));
    } else {
        ESP_LOGW(TAG, "PSRAM: NOT detected — chip has no usable PSRAM");
    }
#else
    ESP_LOGW(TAG, "PSRAM: probe disabled (CONFIG_SPIRAM not set)");
#endif
}

#if SC_PANEL_LARGE
#define SPLASH_FRAME_MS    120
#define SPLASH_HOLD_MS       0
#define SPLASH_CREDIT_MS   800
#else
#define SPLASH_FRAME_MS    420
#define SPLASH_HOLD_MS    2200
#define SPLASH_CREDIT_MS  2000
#endif

static bool boot_skip_requested(void)
{
    if (s_injected_btn == BTN_EVENT_NONE) return false;
    s_injected_btn = BTN_EVENT_NONE;
    return true;
}

static void boot_wait_ms(uint32_t ms)
{
    const uint32_t slice = 40;
    for (uint32_t waited = 0; waited < ms; waited += slice) {
        if (boot_skip_requested()) return;
        vTaskDelay(pdMS_TO_TICKS(slice));
    }
}

void app_main(void)
{

    ESP_LOGI(TAG, "boot: reset_reason=%d", (int)esp_reset_reason());

    sc_probe_chip_and_psram();

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    sc_nvs_init();
#if SC_PLATFORM_CYD
    sc_gps_init();
    sc_batt_init(8, 9);
#endif

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    spi_bus_config_t bus = {
        .mosi_io_num     = PIN_MOSI,
        .miso_io_num     = PIN_MISO,
        .sclk_io_num     = PIN_SCK,
        .quadwp_io_num   = -1,
        .quadhd_io_num   = -1,

        .max_transfer_sz = PANEL_W * 16 * sizeof(uint16_t) + 64,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI_HOST, &bus, SPI_DMA_CH_AUTO));

    ESP_ERROR_CHECK(display_bus_init());

    led_state_preload();
    ESP_ERROR_CHECK(led_init(SPI_HOST));
    ESP_ERROR_CHECK(display_init(SPI_HOST));
    dog_home();
#if SC_ON_PLATFORM
    hop_dog_begin();
#endif
#if SC_HAS_TOUCH && SC_TOUCH_TASK_ENABLED

    if (sc_board_touch_init(SPI_HOST) != ESP_OK)
        ESP_LOGW(TAG, "touch: unavailable — UI is console-driven only");
#elif SC_HAS_TOUCH
    ESP_LOGW(TAG, "touch: task disabled (SC_TOUCH_TASK_ENABLED=0) — "
                  "UI is console-driven");
#endif
    display_set_post_blit_cb(led_post_blit_guard);
    led_off();
    ESP_ERROR_CHECK(usb_console_init());

    settings_load();

    ESP_ERROR_CHECK(wifi_scanner_init());
    canary_init();
    canary_sched_init();
    canary_seen_init();
    download_mode_init();
    ESP_ERROR_CHECK(ble_scanner_init());

    tracker_sound_init();
    tracker_sound_start_task();
    probe_req_log_init();
    seq_analyzer_init();
    ie_signature_init();
    anqp_analyzer_init();
    probe_frame_ring_init();
    ble_adv_ring_init();

    esp_err_t eui_err = eui_db_init();
    if (eui_err != ESP_OK)
        ESP_LOGW(TAG, "EUI DB unavailable — vendor lookup disabled");

    uint32_t boot_count = 0;
    {
        nvs_handle_t h;
        if (sc_nvs_open(CFG_NS, NVS_READWRITE, &h) == ESP_OK) {
            nvs_get_u32(h, "boot_count", &boot_count);
            boot_count++;
            ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u32(h, "boot_count", boot_count));
            ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_commit(h));
            nvs_close(h);
        }
    }
    s_boot_count = boot_count;
    virtual_pup_init(boot_count);
    virtual_pup_walk_init();

    virtual_pup_walk_set_sink(&s_walk_sink);
    pup_trophy_init();
    env_learn_init(boot_count);

    ident_init(boot_count);

    sc_summary_cfg_init();

    sc_tour_init();
    sleep_setting_load();
    pc_init();

    esp_err_t cap_err = capture_ring_init(4 * 1024 * 1024, 2 * 1024 * 1024);
    if (cap_err == ESP_OK) {
        capture_writer_init(boot_count);

        sd_store_set_post_write_cb(sd_post_write_guard);
        sd_store_set_bus_cbs(display_bus_lock, display_bus_unlock);
        if (sd_store_init(SPI_HOST) == ESP_OK) {
            if (sd_store_session_open(capture_writer_session_id(), "scan",
                                      capture_writer_fw_version(),
                                      capture_writer_schema_version()) == ESP_OK)
                capture_ring_set_sink(sd_store_append);
        }

        capture_emit_header();
        capture_emit_codebook();

        sd_store_session_mark_preamble_end();
    } else {
        ESP_LOGE(TAG, "capture_ring unavailable — JSONL export disabled");
    }
    if (pcap_capture_init() != ESP_OK)
        ESP_LOGW(TAG, "pcap buffer unavailable — packet scan disabled");
    usb_console_set_cmd_cb(on_usb_cmd);

    esp_log_level_set("wifi", ESP_LOG_WARN);

    s_state_mutex = xSemaphoreCreateMutex();
    configASSERT(s_state_mutex);

    boot_assert_led();

#if SC_ON_PLATFORM

    const bool survey_back = wsc5_survey_boot_check() >= 0;
    hop_dog_end();
    if (survey_back) {
        s_ui_mode = UI_MODE_SCANNING;
        display_scan_stage_static("WiFi");
        display_flush();
    }
#else
    const bool survey_back = false;
#endif
    for (int frame = 0; frame < 10 && !survey_back && !boot_skip_requested(); frame++) {
        display_logo_frame(frame);

        display_flush();
        boot_assert_led();
        boot_wait_ms(SPLASH_FRAME_MS);
    }
    if (!survey_back) boot_wait_ms(SPLASH_HOLD_MS);

    if (SPLASH_CREDIT_MS && !survey_back && !boot_skip_requested()) {
        display_splash_credit();
        boot_assert_led();
        boot_wait_ms(SPLASH_CREDIT_MS);
    }

    ESP_LOGI(TAG, "SniffCheck Advisor ready — %s",
             s_boot_scan_enabled ? "scanning on boot"
                                 : "boot scan off, waiting at the main menu");

    xTaskCreate(usb_console_task,    "sc_echo",    4096,  NULL, 3, NULL);
    xTaskCreate(button_task,         "sc_btn",     6144,  NULL, 4, NULL);
    xTaskCreate(rescan_watchdog_task,"sc_wdog",    1024,  NULL, 2, NULL);
    xTaskCreate(scan_anim_task,      "sc_anim",    3072,  NULL, 4, NULL);
    xTaskCreate(scan_task,           "sc_scan",    10240, NULL, 5,
                &s_scan_task_handle);

    xTaskCreate(capture_task,        "sc_capture", 6144,  NULL, 5,
                &s_capture_task_handle);

    {
        esp_timer_handle_t dl_tick;
        const esp_timer_create_args_t targs = {
            .callback = dl_tick_cb,
            .name     = "sc_dltick",
        };
        ESP_ERROR_CHECK(esp_timer_create(&targs, &dl_tick));
        ESP_ERROR_CHECK(esp_timer_start_periodic(dl_tick, 1000000));
    }

    for (;;) vTaskDelay(pdMS_TO_TICKS(10000));
}
