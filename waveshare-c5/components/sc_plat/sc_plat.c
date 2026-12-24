#include "sc_plat.h"
#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_rom_sys.h"
#include "esp_attr.h"
#include "esp_cpu.h"
#include "riscv/rv_utils.h"
#include "hal/wdt_hal.h"
#include "hal/clk_tree_ll.h"
#include "soc/rtc.h"
#include "esp_private/system_internal.h"
#include "esp_private/esp_clk_utils.h"
#include "esp_private/rtc_clk.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_app_desc.h"
#include "driver/gpio.h"
#include "soc/lp_aon_reg.h"

static const char *TAG = "sc_plat";

#define CRUMB_MAGIC 0x5C9A7C0Bu
typedef struct { uint32_t magic; char from[32]; char to[17]; char how[15]; } crumb_t;
static RTC_NOINIT_ATTR crumb_t s_crumb;

static void crumb_leave(const char *to, const char *how)
{
    s_crumb.magic = CRUMB_MAGIC;
    snprintf(s_crumb.from, sizeof(s_crumb.from), "%s", esp_app_get_description()->project_name);
    snprintf(s_crumb.to, sizeof(s_crumb.to), "%s", to);
    snprintf(s_crumb.how, sizeof(s_crumb.how), "%s", how);
}

static void hard_reset_handler(void);

#define NS        "platform"
#define K_BOOT    "autoboot"
#define K_PLAN    "survey"
#define K_RES     "res%d"

esp_err_t sc_plat_init(void)
{
    static bool registered;
    if (!registered) {
        if (s_crumb.magic == CRUMB_MAGIC)
            ESP_LOGW(TAG, "arrived from %s (%s -> %s), reset reason %d",
                     s_crumb.from, s_crumb.how, s_crumb.to, (int)esp_reset_reason());
        else
            ESP_LOGW(TAG, "arrived with no breadcrumb, reset reason %d", (int)esp_reset_reason());
        s_crumb.magic = 0;
    }
    if (!registered) registered = esp_register_shutdown_handler(hard_reset_handler) == ESP_OK;
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        err = nvs_flash_init();
    }
    return err;
}

static esp_err_t open_ns(nvs_open_mode_t mode, nvs_handle_t *h)
{
    return nvs_open(NS, mode, h);
}

bool sc_plat_autoboot(char *label, size_t n)
{
    nvs_handle_t h;
    if (open_ns(NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = n;
    bool ok = nvs_get_str(h, K_BOOT, label, &len) == ESP_OK && label[0];
    nvs_close(h);
    return ok;
}

esp_err_t sc_plat_set_autoboot(const char *label)
{
    nvs_handle_t h;
    esp_err_t err = open_ns(NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = (label && label[0]) ? nvs_set_str(h, K_BOOT, label) : nvs_erase_key(h, K_BOOT);
    if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static void IRAM_ATTR safe_system_reset(void)
{
    rv_utils_intr_global_disable();

    wdt_hal_context_t rtc_wdt = {0};
    wdt_hal_init(&rtc_wdt, WDT_RWDT, 0, false);
    uint32_t ticks = (uint32_t)(2000ULL * rtc_clk_slow_freq_get_hz() / 1000ULL);
    wdt_hal_write_protect_disable(&rtc_wdt);
    wdt_hal_config_stage(&rtc_wdt, WDT_STAGE0, ticks, WDT_STAGE_ACTION_RESET_SYSTEM);
    wdt_hal_config_stage(&rtc_wdt, WDT_STAGE1, ticks, WDT_STAGE_ACTION_RESET_RTC);
    wdt_hal_set_flashboot_en(&rtc_wdt, true);
    wdt_hal_enable(&rtc_wdt);
    wdt_hal_write_protect_enable(&rtc_wdt);

    esp_system_reset_modules_on_exit();
    uint32_t xtal = clk_ll_xtal_load_freq_mhz();
    esp_clk_utils_mspi_speed_mode_sync_before_cpu_freq_switching(xtal, xtal);
    rtc_clk_cpu_set_to_default_config();
    esp_rom_software_reset_system();
    for (;;) {}
}

static void hard_reset_handler(void)
{
    fflush(stdout);
    safe_system_reset();
}

static void __attribute__((noreturn)) hard_restart(void)
{
    fflush(stdout);
    vTaskDelay(pdMS_TO_TICKS(60));
    esp_restart();
}

esp_err_t sc_plat_switch_to(const char *label)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                                         ESP_PARTITION_SUBTYPE_ANY, label);
    if (!p) return ESP_ERR_NOT_FOUND;

    esp_err_t err = esp_ota_set_boot_partition(p);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "switch to %s: %s", label, esp_err_to_name(err));
        return err;
    }
    ESP_LOGI(TAG, "switching to %s", label);
    crumb_leave(label, "switch");
    hard_restart();
}

void sc_plat_to_launcher(void)
{
    const esp_partition_t *f = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                                         ESP_PARTITION_SUBTYPE_APP_FACTORY, NULL);
    if (f) esp_ota_set_boot_partition(f);
    ESP_LOGW(TAG, "to the launcher");
    crumb_leave("launcher", "to_launcher");
    hard_restart();
}

#define KEEP_REG    LP_AON_STORE0_REG
#define KEEP_MAGIC  0xD0600000u
#define KEEP_MASK   0xFFF00000u

void sc_plat_screen_keep(const sc_dog_t *d, int pin_bl, int pin_cs)
{
    uint32_t v = KEEP_MAGIC;
    if (d) v |= (uint32_t)((d->x + 100) & 0xFF) | (d->dir > 0 ? 1u << 8 : 0) | (uint32_t)(d->frame & 1) << 9
              | (uint32_t)(d->lane & 7) << 10 | (uint32_t)(d->lane_n > 7 ? 7 : d->lane_n) << 13;
    if (pin_bl >= 0) gpio_hold_en((gpio_num_t)pin_bl);
    if (pin_cs >= 0) gpio_hold_en((gpio_num_t)pin_cs);
    REG_WRITE(KEEP_REG, v);
}

bool sc_plat_screen_kept(sc_dog_t *d)
{
    static uint32_t v; static bool read;
    if (!read) {
        read = true;
        v = REG_READ(KEEP_REG);
        REG_WRITE(KEEP_REG, 0);
        if (esp_reset_reason() != ESP_RST_SW) v = 0;
    }
    if ((v & KEEP_MASK) != KEEP_MAGIC) return false;
    if (d) ESP_LOGI(TAG, "screen kept across the hop (dog lane %u, x %d)", (unsigned)(v >> 10 & 7), (int)(v & 0xFF) - 100);
    if (d) *d = (sc_dog_t){ .x = (int16_t)((int)(v & 0xFF) - 100), .dir = (v >> 8 & 1) ? 1 : -1,
                            .frame = v >> 9 & 1, .lane = v >> 10 & 7, .lane_n = v >> 13 & 7 };
    return true;
}

void sc_plat_screen_release(int pin) { if (pin >= 0) gpio_hold_dis((gpio_num_t)pin); }

bool sc_plat_survey_get(sc_survey_t *s)
{
    nvs_handle_t h;
    memset(s, 0, sizeof(*s));
    if (open_ns(NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = sizeof(*s);
    esp_err_t err = nvs_get_blob(h, K_PLAN, s, &len);
    nvs_close(h);
    if (err != ESP_OK || len != sizeof(*s) || !s->id || s->n == 0 || s->n > SC_SURVEY_MAX) {
        memset(s, 0, sizeof(*s));
        return false;
    }
    return true;
}

static esp_err_t save(const sc_survey_t *s)
{
    nvs_handle_t h;
    esp_err_t err = open_ns(NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, K_PLAN, s, sizeof(*s));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

void sc_plat_survey_close(void)
{
    nvs_handle_t h;
    if (open_ns(NVS_READWRITE, &h) != ESP_OK) return;
    nvs_erase_key(h, K_PLAN);
    for (int i = 0; i < SC_SURVEY_MAX; i++) {
        char k[8];
        snprintf(k, sizeof(k), K_RES, i);
        nvs_erase_key(h, k);
    }
    nvs_commit(h);
    nvs_close(h);
}

esp_err_t sc_plat_survey_start(const char *const *stages, uint8_t n, const char *env)
{
    return sc_plat_survey_start_act(stages, n, env, SC_SURVEY_ACT_REPORT);
}

esp_err_t sc_plat_survey_start_act(const char *const *stages, uint8_t n, const char *env, uint8_t action)
{
    if (!stages || n == 0 || n > SC_SURVEY_MAX) return ESP_ERR_INVALID_ARG;
    sc_plat_survey_close();
    sc_survey_t s = { .n = n };
    s.id = (uint32_t)esp_random() | 1u;
    for (int i = 0; i < n; i++) snprintf(s.stage[i], sizeof(s.stage[i]), "%s", stages[i]);
    snprintf(s.env, sizeof(s.env), "%s", env ? env : "");
    s.action = action;
    ESP_LOGI(TAG, "survey %08lx: %u stages, action %u", (unsigned long)s.id, n, action);
    return save(&s);
}

static esp_err_t advance(sc_survey_t *s)
{
    s->cur++;
    esp_err_t err = save(s);
    if (err != ESP_OK) return err;
    if (s->cur >= s->n) { sc_plat_survey_close(); return ESP_OK; }
    return sc_plat_switch_to(s->stage[s->cur]);
}

int sc_plat_survey_begin(const char *me)
{
    sc_survey_t s;
    if (!sc_plat_survey_get(&s) || s.cur >= s.n) return -1;
    if (strcmp(s.stage[s.cur], me) != 0) return -1;

    if (s.tries[s.cur] >= SC_SURVEY_TRIES) {
        ESP_LOGE(TAG, "survey stage %u (%s) failed %u times: skipped",
                 s.cur, me, s.tries[s.cur]);
        s.skipped[s.cur] = 1;

        if (s.cur + 1 >= s.n) { save(&s); return s.cur; }
        advance(&s);
        return -1;
    }
    s.tries[s.cur]++;
    if (save(&s) != ESP_OK) return -1;
    ESP_LOGI(TAG, "survey stage %u/%u: %s (attempt %u)", s.cur + 1, s.n, me, s.tries[s.cur]);
    return s.cur;
}

esp_err_t sc_plat_survey_finish(int idx, const void *res, size_t len)
{
    sc_survey_t s;
    if (!sc_plat_survey_get(&s) || idx != s.cur) return ESP_ERR_INVALID_STATE;
    if (res && len) {
        if (len > SC_SURVEY_RES_MAX) len = SC_SURVEY_RES_MAX;
        nvs_handle_t h;
        esp_err_t err = open_ns(NVS_READWRITE, &h);
        if (err != ESP_OK) return err;
        char k[8];
        snprintf(k, sizeof(k), K_RES, idx);
        err = nvs_set_blob(h, k, res, len);
        if (err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
        if (err != ESP_OK) return err;
    }
    return advance(&s);
}

esp_err_t sc_plat_survey_result(int idx, void *buf, size_t *len)
{
    nvs_handle_t h;
    esp_err_t err = open_ns(NVS_READONLY, &h);
    if (err != ESP_OK) return err;
    char k[8];
    snprintf(k, sizeof(k), K_RES, idx);
    err = nvs_get_blob(h, k, buf, len);
    nvs_close(h);
    return err;
}
