#include "tds3_statusbar.h"
#include "tds3_scantimer.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"

#include "tds3_nav.h"
#include "tds3_pins.h"
#include "tds3_sprites.h"
#include "tds3_theme.h"

static const char *TAG = "tds3_stimer";

#define TH tds3_theme()

#define BLK_W   74
#define BLK_H   34
#define DOG_PX  26

static lv_obj_t   *s_blk;
static lv_obj_t   *s_dog;
static lv_obj_t   *s_time;
static lv_timer_t *s_tick;

static uint32_t s_left;
static bool     s_running;
static bool     s_node_idle;

void tds3_scantimer_node_idle(bool idle)
{
    s_node_idle = idle;
}

bool tds3_scantimer_active(void)
{
    return s_running;
}

uint32_t tds3_scantimer_left(void)
{
    return s_running ? s_left : 0;
}

int tds3_scantimer_reserve_px(void)
{
    return s_running ? BLK_W : 0;
}

static void render(void)
{
    if (!s_time) {
        return;
    }

    uint32_t mins = s_left / 60;
    if (mins > 99) {
        mins = 99;
    }
    char buf[16];
    snprintf(buf, sizeof(buf), "%" PRIu32 ":%02" PRIu32, mins, s_left % 60);
    lv_label_set_text(s_time, buf);
}

static void tick(lv_timer_t *t)
{
    (void)t;
    if (!s_running) {
        return;
    }

    if (s_left) {
        s_left--;
        render();
    }

    if (s_node_idle) {
        tds3_scantimer_stop();
        return;
    }
    if (!s_left) {
        static int grace;
        if (++grace > 10) {
            grace = 0;
            ESP_LOGW(TAG, "countdown ended but the node is still scanning - "
                          "clearing the block");
            tds3_scantimer_stop();
        }
    }
}

static void build(void)
{
    if (s_blk) {
        return;
    }

    s_blk = lv_obj_create(lv_layer_top());
    lv_obj_set_size(s_blk, BLK_W, BLK_H);
    lv_obj_align(s_blk, LV_ALIGN_TOP_LEFT, 0, TDS3_STATUSBAR_H);
    lv_obj_set_style_bg_color(s_blk, tds3_col(TH->panel_alt), 0);
    lv_obj_set_style_bg_opa(s_blk, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(s_blk, 1, 0);
    lv_obj_set_style_border_color(s_blk, tds3_col(TH->accent), 0);
    lv_obj_set_style_radius(s_blk, 0, 0);
    lv_obj_set_style_pad_all(s_blk, 0, 0);
    lv_obj_remove_flag(s_blk, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_remove_flag(s_blk, LV_OBJ_FLAG_CLICKABLE);

    if (tds3_sprites_ready()) {

        s_dog = tds3_sprite_anim(s_blk, "sniff", 180, DOG_PX);
        lv_obj_align(s_dog, LV_ALIGN_LEFT_MID, 2, 0);
    }

    s_time = lv_label_create(s_blk);
    lv_obj_set_style_text_color(s_time, tds3_col(TH->text), 0);
    lv_obj_set_style_text_font(s_time, &lv_font_montserrat_12, 0);
    lv_label_set_text(s_time, "0:00");
    lv_obj_align(s_time, LV_ALIGN_RIGHT_MID, -4, 0);
}

void tds3_scantimer_init(void)
{
    if (!s_tick) {
        s_tick = lv_timer_create(tick, 1000, NULL);
    }
}

void tds3_scantimer_start(uint32_t secs, const char *label)
{
    if (!secs) {
        return;
    }
    (void)label;

    const bool was = s_running;
    s_left = secs;
    s_running = true;
    s_node_idle = false;
    build();
    render();
    tds3_scantimer_init();

    if (!was) {
        tds3_nav_relayout_header();
    }
    ESP_LOGI(TAG, "scan block up: %us", (unsigned)secs);
}

void tds3_scantimer_stop(void)
{
    if (!s_running && !s_blk) {
        return;
    }
    s_running = false;
    s_left = 0;
    if (s_blk) {

        lv_obj_delete(s_blk);
        s_blk = NULL;
        s_dog = NULL;
        s_time = NULL;
    }
    tds3_nav_relayout_header();
    ESP_LOGI(TAG, "scan block down");
}
