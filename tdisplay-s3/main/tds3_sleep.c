#include "tds3_sleep.h"

#include "esp_log.h"
#include "lvgl.h"

#include "tds3_display.h"
#include "tds3_settings.h"
#include "tds3_sprites.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "sv_ui.h"

static const char *TAG = "tds3_sleep";

static bool        s_asleep;
static lv_obj_t   *s_veil;
static lv_timer_t *s_poll;
static lv_timer_t *s_fade;
static int         s_fade_level;
static uint8_t     s_wake_brightness = 60;

#define POLL_MS   1000
#define FADE_MS     40
#define FADE_STEP    6

#define SLEEP_DIM    8

static uint32_t timeout_from_settings(void)
{
    return (uint32_t)tds3_settings()->sleep_after_s10 * 10u;
}

uint32_t tds3_sleep_timeout_s(void)
{
    return timeout_from_settings();
}

void tds3_sleep_set_timeout_s(uint32_t s)
{
    uint32_t t = s / 10;
    if (t > 255) {
        t = 255;
    }
    tds3_settings()->sleep_after_s10 = (uint8_t)t;
    tds3_settings_save();
}

bool tds3_sleep_asleep(void)
{
    return s_asleep;
}

static void fade_tick(lv_timer_t *t)
{
    (void)t;
    if (s_asleep) {
        s_fade_level -= FADE_STEP;
        if (s_fade_level <= SLEEP_DIM) {
            s_fade_level = SLEEP_DIM;
            tds3_display_backlight(SLEEP_DIM);
            lv_timer_delete(s_fade);
            s_fade = NULL;
            return;
        }
    } else {
        s_fade_level += FADE_STEP;
        if (s_fade_level >= s_wake_brightness) {
            s_fade_level = s_wake_brightness;
            tds3_display_backlight(s_wake_brightness);
            lv_timer_delete(s_fade);
            s_fade = NULL;
            return;
        }
    }
    tds3_display_backlight(s_fade_level);
}

static void fade_start(void)
{
    if (s_fade) {
        return;
    }
    s_fade = lv_timer_create(fade_tick, FADE_MS, NULL);
}

static void veil_swallow(lv_event_t *e)
{
    (void)e;
}

static void veil_build(void)
{
    if (s_veil) {
        return;
    }
    const tds3_theme_t *th = tds3_theme();

    s_veil = lv_obj_create(lv_layer_sys());
    lv_obj_set_size(s_veil, lv_pct(100), lv_pct(100));
    lv_obj_set_style_bg_color(s_veil, tds3_col(th->bg), 0);
    lv_obj_set_style_bg_opa(s_veil, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(s_veil, 0, 0);
    lv_obj_set_style_radius(s_veil, 0, 0);

    lv_obj_set_style_pad_all(s_veil, 0, 0);
    lv_obj_remove_flag(s_veil, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_veil, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(s_veil, veil_swallow, LV_EVENT_ALL, NULL);

    sv_ui_sleep_build(s_veil);
}

void tds3_sleep_now(void)
{
    if (s_asleep) {
        return;
    }

    s_wake_brightness = tds3_settings()->brightness;
    if (s_wake_brightness < 5) {
        s_wake_brightness = 5;
    }

    s_asleep = true;
    s_fade_level = s_wake_brightness;
    veil_build();
    fade_start();
    ESP_LOGI(TAG, "asleep");
}

bool tds3_sleep_wake(void)
{
    if (!s_asleep) {
        return false;
    }
    s_asleep = false;
    if (s_veil) {
        lv_obj_delete(s_veil);
        s_veil = NULL;
    }
    fade_start();

    lv_display_trigger_activity(NULL);
    ESP_LOGI(TAG, "awake");
    return true;
}

static void poll(lv_timer_t *t)
{
    (void)t;
    if (s_asleep) {
        return;
    }
    const uint32_t timeout = timeout_from_settings();
    if (!timeout) {
        return;
    }
    if (lv_display_get_inactive_time(NULL) >= timeout * 1000u) {
        tds3_sleep_now();
    }
}

void tds3_sleep_init(void)
{
    if (s_poll) {
        return;
    }
    s_poll = lv_timer_create(poll, POLL_MS, NULL);
    ESP_LOGI(TAG, "idle sleep after %us (0 = never)",
             (unsigned)timeout_from_settings());
}
