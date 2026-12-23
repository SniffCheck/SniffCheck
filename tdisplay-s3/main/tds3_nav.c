#include "tds3_statusbar.h"
#include "tds3_nav.h"
#include "tds3_pins.h"
#include "tds3_popup.h"
#include "tds3_scantimer.h"
#include "tds3_sleep.h"
#include "tds3_theme.h"
#include "tds3_ui.h"

#include "driver/gpio.h"
#include "esp_log.h"

static const char *TAG = "tds3_nav";

#define NAV_MAX 6

static lv_obj_t *s_stack[NAV_MAX];
static int s_depth;

typedef enum { NAV_OP_NONE = 0, NAV_OP_BACK, NAV_OP_HOME } nav_op_t;
static nav_op_t s_pending;

#define NAV_ANIM_MS 160

void tds3_nav_set_home(lv_obj_t *scr)
{
    s_stack[0] = scr;
    s_depth = 0;
}

lv_obj_t *tds3_nav_home(void)
{
    return s_stack[0];
}

bool tds3_nav_at_home(void)
{
    return s_depth == 0;
}

int tds3_nav_depth(void)
{
    return s_depth;
}

static bool s_replacing;

void tds3_nav_push(lv_obj_t *scr)
{
    if (!scr) {
        return;
    }

    if (s_replacing && s_depth > 0) {
        tds3_popup_close();

        s_stack[s_depth] = scr;
        lv_screen_load_anim(scr, LV_SCREEN_LOAD_ANIM_FADE_IN, NAV_ANIM_MS, 0,
                            true);
        return;
    }

    tds3_popup_close();
    if (s_depth + 1 >= NAV_MAX) {

        ESP_LOGW(TAG, "nav stack full at %d - not pushing", s_depth);
        lv_obj_delete(scr);
        return;
    }
    s_stack[++s_depth] = scr;

    lv_screen_load_anim(scr, LV_SCREEN_LOAD_ANIM_MOVE_LEFT, NAV_ANIM_MS, 0,
                        false);
}

void tds3_nav_replace_home(lv_obj_t *scr)
{
    if (!scr) {
        return;
    }

    lv_obj_t *active = lv_screen_active();
    for (int i = s_depth; i >= 0; i--) {
        if (s_stack[i] && s_stack[i] != active) {
            lv_obj_delete(s_stack[i]);
        }
        s_stack[i] = NULL;
    }
    lv_screen_load_anim(scr, LV_SCREEN_LOAD_ANIM_FADE_IN, NAV_ANIM_MS, 0, true);
    s_stack[0] = scr;
    s_depth = 0;

    s_pending = NAV_OP_NONE;
}

static void nav_apply(void *unused)
{
    (void)unused;
    const nav_op_t op = s_pending;
    s_pending = NAV_OP_NONE;

    if (s_depth == 0 || !s_stack[0]) {
        return;
    }

    if (op == NAV_OP_BACK) {
        s_stack[s_depth--] = NULL;

        lv_screen_load_anim(s_stack[s_depth], LV_SCREEN_LOAD_ANIM_MOVE_RIGHT,
                            NAV_ANIM_MS, 0, true);
    } else if (op == NAV_OP_HOME) {

        for (int i = s_depth - 1; i > 0; i--) {
            lv_obj_delete(s_stack[i]);
            s_stack[i] = NULL;
        }
        lv_obj_t *top = s_stack[s_depth];
        s_stack[s_depth] = NULL;
        s_depth = 0;
        if (top == s_stack[0]) {
            return;
        }
        lv_screen_load_anim(s_stack[0], LV_SCREEN_LOAD_ANIM_MOVE_RIGHT,
                            NAV_ANIM_MS, 0, true);
    }
}

static tds3_nav_open_fn s_reopen_fn;

static void reopen_apply(void *unused)
{
    (void)unused;
    tds3_nav_open_fn fn = s_reopen_fn;
    s_reopen_fn = NULL;
    if (!fn) {
        return;
    }
    s_replacing = true;
    fn();

    s_replacing = false;
}

void tds3_nav_reopen(tds3_nav_open_fn fn)
{
    if (!fn) {
        return;
    }
    s_reopen_fn = fn;
    lv_async_call(reopen_apply, NULL);
}

static void nav_defer(nav_op_t op)
{
    if (s_pending != NAV_OP_NONE) {

        if (op == NAV_OP_HOME) {
            s_pending = op;
        }
        return;
    }
    s_pending = op;
    lv_async_call(nav_apply, NULL);
}

void tds3_nav_back(void)
{

    if (tds3_popup_active()) {
        tds3_popup_close();
        return;
    }
    if (s_depth == 0) {
        return;
    }
    nav_defer(NAV_OP_BACK);
}

void tds3_nav_home_reset(void)
{

    tds3_popup_close();
    if (s_depth == 0) {
        return;
    }
    nav_defer(NAV_OP_HOME);
}

static void back_clicked(lv_event_t *e)
{
    (void)e;
    tds3_nav_back();
}

#define FAB_CLEAR_PX 6

static void scroll_changed(lv_event_t *e)
{

    lv_obj_t *content = lv_event_get_user_data(e);
    if (!content) {
        content = lv_event_get_target(e);
    }

    tds3_ui_fab_auto(lv_obj_get_scroll_bottom(content) > FAB_CLEAR_PX);
}

void tds3_nav_watch_scroll(lv_obj_t *content)
{
    if (!content) {
        return;
    }
    lv_obj_add_event_cb(content, scroll_changed, LV_EVENT_SCROLL, NULL);
    lv_obj_add_event_cb(content, scroll_changed, LV_EVENT_SCROLL_END, NULL);

    lv_obj_t *scr = lv_obj_get_parent(content);
    lv_obj_add_event_cb(scr ? scr : content, scroll_changed,
                        LV_EVENT_SCREEN_LOADED, content);
}

lv_obj_t *tds3_nav_page(const char *title)
{
    const tds3_theme_t *th = tds3_theme();

    lv_obj_t *scr = lv_obj_create(NULL);
    lv_obj_set_style_bg_color(scr, lv_color_hex(th->bg), 0);
    lv_obj_set_style_pad_all(scr, 0, 0);

    lv_obj_set_style_pad_top(scr, TDS3_STATUSBAR_H, 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_set_flex_flow(scr, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(scr, 0, 0);

    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *hdr = lv_obj_create(scr);
    lv_obj_set_width(hdr, lv_pct(100));
    lv_obj_set_height(hdr, 34);
    lv_obj_set_style_bg_color(hdr, lv_color_hex(th->panel), 0);
    lv_obj_set_style_radius(hdr, 0, 0);
    lv_obj_set_style_border_width(hdr, 0, 0);
    lv_obj_set_style_border_side(hdr, LV_BORDER_SIDE_BOTTOM, 0);
    lv_obj_set_style_pad_all(hdr, 0, 0);
    lv_obj_remove_flag(hdr, LV_OBJ_FLAG_SCROLLABLE);

    const int reserve = tds3_scantimer_reserve_px();

    lv_obj_t *back = lv_button_create(hdr);
    lv_obj_set_size(back, 40, 34);
    lv_obj_align(back, LV_ALIGN_LEFT_MID, reserve, 0);
    lv_obj_set_style_bg_color(back, lv_color_hex(th->panel), 0);
    lv_obj_set_style_bg_color(back, lv_color_hex(th->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(back, 0, 0);
    lv_obj_set_style_shadow_width(back, 0, 0);
    lv_obj_add_event_cb(back, back_clicked, LV_EVENT_CLICKED, NULL);

    lv_obj_t *chev = lv_label_create(back);
    lv_label_set_text(chev, LV_SYMBOL_LEFT);
    lv_obj_set_style_text_color(chev, lv_color_hex(th->text), 0);
    lv_obj_center(chev);

    lv_obj_t *t = lv_label_create(hdr);
    lv_label_set_text(t, title);
    lv_obj_set_style_text_color(t, lv_color_hex(th->accent), 0);

    lv_obj_set_width(t, TDS3_LCD_H_RES - 46 - reserve);
    lv_label_set_long_mode(t, LV_LABEL_LONG_DOT);
    lv_obj_align(t, LV_ALIGN_LEFT_MID, 42 + reserve, 0);

    lv_obj_set_user_data(back, (void *)tds3_nav_relayout_header);
    lv_obj_set_user_data(t, (void *)tds3_nav_relayout_header);

    lv_obj_t *content = lv_obj_create(scr);
    lv_obj_set_width(content, lv_pct(100));
    lv_obj_set_flex_grow(content, 1);
    lv_obj_set_style_bg_color(content, lv_color_hex(th->bg), 0);
    lv_obj_set_style_border_width(content, 0, 0);
    lv_obj_set_style_radius(content, 0, 0);
    lv_obj_set_style_pad_all(content, 8, 0);

    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(content, 8, 0);
    lv_obj_set_scroll_dir(content, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(content, LV_SCROLLBAR_MODE_AUTO);
    tds3_nav_watch_scroll(content);

    return content;
}

void tds3_nav_relayout_header(void)
{
    lv_obj_t *scr = s_stack[s_depth];
    if (!scr || s_depth == 0) {
        return;
    }
    if (lv_obj_get_child_count(scr) == 0) {
        return;
    }
    lv_obj_t *hdr = lv_obj_get_child(scr, 0);
    if (!hdr) {
        return;
    }

    const int reserve = tds3_scantimer_reserve_px();
    bool first = true;
    for (uint32_t i = 0; i < lv_obj_get_child_count(hdr); i++) {
        lv_obj_t *c = lv_obj_get_child(hdr, (int32_t)i);
        if (lv_obj_get_user_data(c) != (void *)tds3_nav_relayout_header) {
            continue;
        }
        if (first) {
            lv_obj_align(c, LV_ALIGN_LEFT_MID, reserve, 0);
            first = false;
        } else {
            lv_obj_set_width(c, TDS3_LCD_H_RES - 46 - reserve);
            lv_obj_align(c, LV_ALIGN_LEFT_MID, 42 + reserve, 0);
        }
    }
}

lv_obj_t *tds3_nav_open(const char *title)
{
    lv_obj_t *content = tds3_nav_page(title);
    tds3_nav_push(lv_obj_get_parent(content));
    return content;
}

#define BACK_POLL_MS      30
#define BACK_HOLD_MS     800

static void back_poll(lv_timer_t *t)
{
    (void)t;
    static bool was_down;
    static bool hold_fired;
    static uint32_t down_ms;

    const bool down = gpio_get_level(TDS3_BTN_USER_GPIO) == 0;

    if (down && !was_down) {
        was_down = true;
        hold_fired = false;
        down_ms = 0;

        if (tds3_sleep_wake()) {
            hold_fired = true;
        }
    } else if (down && was_down) {
        down_ms += BACK_POLL_MS;
        if (!hold_fired && down_ms >= BACK_HOLD_MS) {
            hold_fired = true;
            tds3_nav_home_reset();
        }
    } else if (!down && was_down) {
        was_down = false;
        if (!hold_fired) {
            tds3_nav_back();
        }
    }
}

esp_err_t tds3_nav_init(void)
{
    const gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << TDS3_BTN_USER_GPIO,
        .mode = GPIO_MODE_INPUT,

        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "back button gpio%d: %s",
                 TDS3_BTN_USER_GPIO, esp_err_to_name(err));
        return err;
    }

    if (!lv_timer_create(back_poll, BACK_POLL_MS, NULL)) {
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "back = GPIO%d (hold %dms for home)",
             TDS3_BTN_USER_GPIO, BACK_HOLD_MS);
    return ESP_OK;
}
