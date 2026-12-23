#include "canary.h"
#include "sc_nvs.h"
#include "wifi_owner.h"
#include "canary_hygiene.h"
#include "canary_assoc.h"
#include "canary_tests.h"
#include "canary_seen.h"
#include "wifi_scanner.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "canary";

#define CANARY_PASS_MAX 64
#define CFG_NS          "uicfg"
#define CFG_KEY_ARMED   "canary_on"
#define CFG_KEY_AUTO    "canary_auto"

typedef struct {
    bool radio_owned;
    bool scanner_paused;
    bool promisc_stopped;
    bool hygiene_on;
    bool associated;
} canary_progress_t;

static canary_state_t     s_state = CANARY_IDLE;
static canary_end_t       s_last_end = CANARY_END_NONE;
static canary_target_t    s_target;

static canary_target_t    s_last_target;
static canary_progress_t  s_prog;
static SemaphoreHandle_t  s_lock;
static canary_assoc_result_t s_assoc;
static canary_tests_result_t s_tests;
static volatile canary_phase_t s_phase = CANARY_PHASE_IDLE;
static volatile bool           s_busy;
static canary_disconnect_proof_t s_proof;

static char s_pass[CANARY_PASS_MAX + 1];

static bool s_enabled;

static bool s_auto = true;

static void load_enabled(void)
{
    nvs_handle_t h;
    s_enabled = false;
    s_auto    = true;
    if (sc_nvs_open(CFG_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t v = 0;
        if (nvs_get_u8(h, CFG_KEY_ARMED, &v) == ESP_OK) s_enabled = (v != 0);
        v = 1;
        if (nvs_get_u8(h, CFG_KEY_AUTO, &v) == ESP_OK) s_auto = (v != 0);
        nvs_close(h);
    }
}

bool canary_is_enabled(void) { return s_enabled; }

void canary_set_enabled(bool on)
{
    s_enabled = on;
    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, CFG_KEY_ARMED, on ? 1 : 0);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGW(TAG, "canary %s", on ? "ARMED — it may now associate" : "disarmed");

    if (!on && s_state != CANARY_IDLE) canary_exit(CANARY_END_DISABLED);
}

bool canary_auto_is_enabled(void) { return s_auto; }

void canary_auto_set_enabled(bool on)
{
    s_auto = on;
    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, CFG_KEY_AUTO, on ? 1 : 0);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGW(TAG, "canary auto-test %s", on ? "on" : "off");

}

void canary_init(void)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    s_state    = CANARY_IDLE;
    s_last_end = CANARY_END_NONE;
    memset(&s_target, 0, sizeof(s_target));
    memset(&s_last_target, 0, sizeof(s_last_target));
    memset(&s_prog,   0, sizeof(s_prog));
    memset(&s_tests,  0, sizeof(s_tests));
    memset(&s_proof,  0, sizeof(s_proof));
    memset(s_pass, 0, sizeof(s_pass));
    load_enabled();
    ESP_LOGI(TAG, "canary ready (idle, %s, auto %s)",
             s_enabled ? "ARMED" : "off", s_auto ? "on" : "off");
}

canary_state_t canary_state(void)     { return s_state; }
canary_end_t   canary_last_end(void)  { return s_last_end; }
const canary_target_t *canary_target(void) { return &s_target; }
const canary_target_t *canary_last_target(void) { return &s_last_target; }

const char *canary_end_str(canary_end_t e)
{
    switch (e) {
    case CANARY_END_NONE:        return "none";
    case CANARY_END_USER_CANCEL: return "cancelled";
    case CANARY_END_DONE:        return "done";
    case CANARY_END_NO_RADIO:    return "radio busy";
    case CANARY_END_TARGET_GONE: return "target changed";
    case CANARY_END_TIMEOUT:     return "timeout";
    case CANARY_END_ERROR:       return "error";
    case CANARY_END_DISABLED:    return "switched off";
    case CANARY_END_NOT_ELIGIBLE:return "not eligible";
    case CANARY_END_JOIN_FAILED: return "could not join";
    case CANARY_END_WRONG_AP:    return "wrong access point";
    default:                     return "?";
    }
}

esp_err_t canary_set_credential(const char *pass)
{
    if (!pass) return ESP_ERR_INVALID_ARG;
    size_t n = strlen(pass);
    if (n > CANARY_PASS_MAX) return ESP_ERR_INVALID_SIZE;

    memcpy(s_pass, pass, n);
    s_pass[n] = '\0';
    return ESP_OK;
}

bool canary_has_credential(void) { return s_pass[0] != '\0'; }

bool canary_target_is_open(const canary_target_t *t)
{

    if (!t) return false;
    return t->authmode == (uint32_t)WIFI_AUTH_OPEN;
}

const char *canary_eligibility_str(canary_eligibility_t e)
{
    switch (e) {
    case CANARY_ELIGIBLE:              return "ready";
    case CANARY_INELIGIBLE_DISARMED:   return "Canary is off";
    case CANARY_INELIGIBLE_NEEDS_PASS: return "needs the password";
    case CANARY_INELIGIBLE_AUTO_CLOSED:return "auto runs on open networks only";
    case CANARY_INELIGIBLE_AUTO_OFF:   return "auto testing is off";
    case CANARY_INELIGIBLE_NO_TARGET:  return "no target";
    default:                           return "?";
    }
}

canary_eligibility_t canary_eligible(const canary_target_t *t,
                                     canary_launch_t how,
                                     bool have_credential)
{
    if (!t)         return CANARY_INELIGIBLE_NO_TARGET;
    if (!s_enabled) return CANARY_INELIGIBLE_DISARMED;

    if (how == CANARY_LAUNCH_AUTO && !s_auto) return CANARY_INELIGIBLE_AUTO_OFF;

    if (canary_target_is_open(t)) return CANARY_ELIGIBLE;

    if (how == CANARY_LAUNCH_AUTO) {

        return CANARY_INELIGIBLE_AUTO_CLOSED;
    }
    return have_credential ? CANARY_ELIGIBLE : CANARY_INELIGIBLE_NEEDS_PASS;
}

static void wipe_credential(void)
{

    volatile char *p = (volatile char *)s_pass;
    for (size_t i = 0; i < sizeof(s_pass); i++) p[i] = 0;
}

esp_err_t canary_enter(const canary_target_t *target, canary_launch_t how,
                       uint32_t acquire_ms)
{
    if (!s_lock) canary_init();
    if (!target) return ESP_ERR_INVALID_ARG;

    canary_eligibility_t e = canary_eligible(target, how, canary_has_credential());
    if (e != CANARY_ELIGIBLE) {
        ESP_LOGW(TAG, "enter refused (%s): %s",
                 how == CANARY_LAUNCH_AUTO ? "auto" : "user",
                 canary_eligibility_str(e));
        s_last_end = (e == CANARY_INELIGIBLE_DISARMED) ? CANARY_END_DISABLED
                                                       : CANARY_END_NOT_ELIGIBLE;
        return ESP_ERR_NOT_ALLOWED;
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_state != CANARY_IDLE) {
        ESP_LOGW(TAG, "enter refused: session already live (state=%d)", (int)s_state);
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    s_state = CANARY_ENTERING;
    memset(&s_prog, 0, sizeof(s_prog));

    memset(&s_proof, 0, sizeof(s_proof));
    xSemaphoreGive(s_lock);

    s_target = *target;
    s_target.ssid[sizeof(s_target.ssid) - 1] = '\0';

    s_last_target = s_target;
    ESP_LOGI(TAG, "%s launch, target frozen: \"%s\" %02X:%02X:%02X:%02X:%02X:%02X ch=%u",
             how == CANARY_LAUNCH_AUTO ? "auto" : "user",
             s_target.ssid,
             s_target.bssid[0], s_target.bssid[1], s_target.bssid[2],
             s_target.bssid[3], s_target.bssid[4], s_target.bssid[5],
             (unsigned)s_target.channel);

    wifi_scan_async_cancel();
    s_prog.scanner_paused = true;

    esp_err_t err = wifi_owner_acquire(WIFI_OWNER_CANARY, acquire_ms);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "could not take the radio: %s", esp_err_to_name(err));
        canary_exit(err == ESP_ERR_TIMEOUT ? CANARY_END_NO_RADIO : CANARY_END_ERROR);
        return err;
    }
    s_prog.radio_owned = true;

    (void)wifi_owner_set_promiscuous(WIFI_OWNER_CANARY, false);
    s_prog.promisc_stopped = true;

    if (canary_hygiene_apply() != ESP_OK)
        ESP_LOGW(TAG, "hygiene incomplete — this run is not anonymous");
    s_prog.hygiene_on = true;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_state = CANARY_READY;
    xSemaphoreGive(s_lock);

    ESP_LOGI(TAG, "READY — radio held, nothing transmitted yet");
    return ESP_OK;
}

canary_phase_t canary_phase(void) { return s_phase; }
bool           canary_busy(void)  { return s_busy; }
void           canary_phase_seen(void) { s_phase = CANARY_PHASE_IDLE; }

const char *canary_phase_str(canary_phase_t p)
{
    switch (p) {
    case CANARY_PHASE_IDLE:      return "idle";
    case CANARY_PHASE_STARTING:  return "starting";
    case CANARY_PHASE_VERIFYING: return "checking it is still there";
    case CANARY_PHASE_JOINING:   return "joining";
    case CANARY_PHASE_ADDRESS:   return "asking for an address";
    case CANARY_PHASE_TESTING:   return "asking the network questions";
    case CANARY_PHASE_DONE:      return "done";
    case CANARY_PHASE_FAILED:    return "failed";
    default:                     return "?";
    }
}

typedef struct { canary_target_t t; canary_launch_t how; } run_args_t;
static run_args_t s_run;

static void canary_run_task(void *arg)
{
    (void)arg;
    s_phase = CANARY_PHASE_STARTING;

    esp_err_t r = canary_enter(&s_run.t, s_run.how, 3000);
    if (r == ESP_OK) {
        s_phase = CANARY_PHASE_VERIFYING;
        r = canary_associate(20000);
    }
    if (r == ESP_OK) {
        s_phase = CANARY_PHASE_TESTING;

        (void)canary_run_tests(30000);
    } else {

        canary_seen_mark(s_run.t.bssid, CANARY_SEEN_FAILED);
    }

    canary_exit(r == ESP_OK ? CANARY_END_DONE : CANARY_END_JOIN_FAILED);
    s_phase = (r == ESP_OK) ? CANARY_PHASE_DONE : CANARY_PHASE_FAILED;

    s_busy = false;
    vTaskDelete(NULL);
}

esp_err_t canary_start_async(const canary_target_t *t, canary_launch_t how)
{
    if (!t) return ESP_ERR_INVALID_ARG;
    if (s_busy) return ESP_ERR_INVALID_STATE;

    canary_eligibility_t e = canary_eligible(t, how, canary_has_credential());
    if (e != CANARY_ELIGIBLE) {
        s_last_end = (e == CANARY_INELIGIBLE_DISARMED) ? CANARY_END_DISABLED
                                                       : CANARY_END_NOT_ELIGIBLE;
        return ESP_ERR_NOT_ALLOWED;
    }

    s_run.t = *t;
    s_run.how = how;
    s_busy = true;
    s_phase = CANARY_PHASE_STARTING;

    if (xTaskCreate(canary_run_task, "canaryrun", 16384, NULL, 4, NULL) != pdPASS) {
        s_busy = false;
        s_phase = CANARY_PHASE_IDLE;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

const canary_assoc_result_t *canary_assoc_result(void) { return &s_assoc; }
const canary_disconnect_proof_t *canary_disconnect_proof(void) { return &s_proof; }
const canary_tests_result_t *canary_tests_result(void) { return &s_tests; }

esp_err_t canary_run_tests(uint32_t timeout_ms)
{
    if (s_state != CANARY_ASSOCIATED) {
        ESP_LOGW(TAG, "tests refused: not associated (state=%d)", (int)s_state);
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t r = canary_tests_run(&s_tests, timeout_ms);

    canary_seen_rec_t rec = {0};
    rec.got_ip       = s_assoc.got_ip;
    rec.ip           = s_assoc.ip;
    rec.gateway      = s_assoc.gateway;
    rec.dns1         = s_assoc.dns1;
    rec.dns_ran      = s_tests.dns_ran;
    rec.dns_rewrites = s_tests.dns_rewrites;
    rec.http_ran     = s_tests.http_ran;
    rec.portal       = (uint8_t)s_tests.portal;
    rec.http_status  = (int16_t)s_tests.http_status;
    rec.tls_ran      = s_tests.tls_ran;
    rec.tls_ok       = s_tests.tls_ok;
    rec.tls_no_clock = s_tests.tls_no_trusted_clock;

    bool concern = s_tests.dns_rewrites
                || (s_tests.http_ran && s_tests.portal != CANARY_PORTAL_NONE)
                || (s_tests.tls_ran && !s_tests.tls_ok);
    rec.verdict = (r != ESP_OK)  ? CANARY_SEEN_FAILED
                : concern        ? CANARY_SEEN_CONCERN
                                 : CANARY_SEEN_CLEAN;

    canary_seen_record(s_target.bssid, &rec);
    return r;
}

esp_err_t canary_associate(uint32_t timeout_ms)
{
    if (!s_lock) return ESP_ERR_INVALID_STATE;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_state != CANARY_READY) {
        ESP_LOGW(TAG, "associate refused: state=%d (need READY)", (int)s_state);
        xSemaphoreGive(s_lock);
        return ESP_ERR_INVALID_STATE;
    }
    s_state = CANARY_ASSOCIATING;
    s_phase = CANARY_PHASE_JOINING;
    xSemaphoreGive(s_lock);

    esp_err_t r = canary_assoc_run(&s_target, s_pass, timeout_ms, &s_assoc);

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (r == ESP_OK) {
        s_prog.associated = true;
        s_state = CANARY_ASSOCIATED;
        s_phase = CANARY_PHASE_ADDRESS;
    } else {

        s_prog.associated = true;
        s_state = CANARY_READY;
    }
    xSemaphoreGive(s_lock);

    if (r != ESP_OK)
        ESP_LOGW(TAG, "associate: %s (got as far as %s)",
                 esp_err_to_name(r), canary_assoc_state_str(s_assoc.state));
    return r;
}

void canary_exit(canary_end_t reason)
{
    if (!s_lock) return;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_state == CANARY_IDLE) {

        xSemaphoreGive(s_lock);
        wipe_credential();
        return;
    }
    if (s_state == CANARY_EXITING) {
        xSemaphoreGive(s_lock);
        return;
    }
    s_state = CANARY_EXITING;
    canary_progress_t prog = s_prog;
    xSemaphoreGive(s_lock);

    ESP_LOGI(TAG, "exiting: %s", canary_end_str(reason));

    if (prog.radio_owned) {
        esp_err_t d = esp_wifi_disconnect();
        if (d != ESP_OK && d != ESP_ERR_WIFI_NOT_CONNECT && d != ESP_ERR_WIFI_NOT_STARTED)
            ESP_LOGW(TAG, "disconnect: %s (continuing)", esp_err_to_name(d));
    }

    if (prog.associated) canary_assoc_teardown();

    wipe_credential();
    memset(&s_target, 0, sizeof(s_target));

    if (prog.hygiene_on) canary_hygiene_restore();
    if (prog.radio_owned) {
        esp_err_t m = wifi_owner_set_mode(WIFI_OWNER_CANARY, WIFI_MODE_STA);
        if (m != ESP_OK) ESP_LOGW(TAG, "restore STA mode: %s (continuing)",
                                  esp_err_to_name(m));
        wifi_owner_release(WIFI_OWNER_CANARY);
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    memset(&s_prog, 0, sizeof(s_prog));
    s_last_end = reason;
    s_state    = CANARY_IDLE;
    if (!s_busy) s_phase = CANARY_PHASE_IDLE;
    xSemaphoreGive(s_lock);

    canary_assoc_verify_gone(&s_proof);
    s_proof.radio_returned = (wifi_owner_current() == WIFI_OWNER_SCANNER);

    ESP_LOGW(TAG, "DISCONNECTED — ap_gone=%d ip_released=%d radio_returned=%d",
             (int)s_proof.ap_info_gone, (int)s_proof.ip_released,
             (int)s_proof.radio_returned);
    if (!s_proof.ap_info_gone || !s_proof.ip_released || !s_proof.radio_returned)
        ESP_LOGE(TAG, "TEARDOWN INCOMPLETE — the device may still be on the network");
}
