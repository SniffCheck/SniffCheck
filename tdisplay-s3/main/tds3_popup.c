#include "tds3_popup.h"
#include "tds3_pins.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

#define TH tds3_theme()

static lv_obj_t *s_scrim;

static uint32_t s_gen;

static void close_now(void *arg)
{
    const uint32_t gen = (uint32_t)(uintptr_t)arg;
    if (!s_scrim || gen != s_gen) {
        return;
    }
    lv_obj_delete(s_scrim);
    s_scrim = NULL;

    tds3_ui_fab_show(true);
}

void tds3_popup_close(void)
{
    if (!s_scrim) {
        return;
    }

    lv_obj_add_flag(s_scrim, LV_OBJ_FLAG_HIDDEN);
    lv_async_call(close_now, (void *)(uintptr_t)s_gen);
}

bool tds3_popup_active(void)
{
    return s_scrim != NULL && !lv_obj_has_flag(s_scrim, LV_OBJ_FLAG_HIDDEN);
}

static void scrim_clicked(lv_event_t *e)
{

    if (lv_event_get_target(e) == lv_event_get_current_target(e)) {
        tds3_popup_close();
    }
}

static void close_clicked(lv_event_t *e)
{
    (void)e;
    tds3_popup_close();
}

static lv_obj_t *scrim_build(bool dim)
{
    if (s_scrim) {
        lv_obj_delete(s_scrim);
        s_scrim = NULL;
    }

    s_scrim = lv_obj_create(lv_layer_top());
    s_gen++;
    lv_obj_set_size(s_scrim, lv_pct(100), lv_pct(100));
    lv_obj_set_style_bg_color(s_scrim, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(s_scrim, dim ? LV_OPA_50 : LV_OPA_20, 0);
    lv_obj_set_style_border_width(s_scrim, 0, 0);
    lv_obj_set_style_radius(s_scrim, 0, 0);
    lv_obj_set_style_pad_all(s_scrim, 0, 0);
    lv_obj_remove_flag(s_scrim, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_scrim, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(s_scrim, scrim_clicked, LV_EVENT_CLICKED, NULL);

    tds3_ui_fab_show(false);

    return s_scrim;
}

lv_obj_t *tds3_popup_open(const char *title)
{
    scrim_build(true);

    lv_obj_t *sheet = lv_obj_create(s_scrim);
    lv_obj_set_width(sheet, lv_pct(100));

    lv_obj_set_height(sheet, LV_SIZE_CONTENT);
    lv_obj_set_style_max_height(sheet, lv_pct(88), 0);
    lv_obj_align(sheet, LV_ALIGN_BOTTOM_MID, 0, 0);
    lv_obj_set_style_bg_color(sheet, tds3_col(TH->bg), 0);
    lv_obj_set_style_border_width(sheet, 2, 0);
    lv_obj_set_style_border_color(sheet, tds3_col(TH->border), 0);
    lv_obj_set_style_border_side(sheet, LV_BORDER_SIDE_TOP, 0);
    lv_obj_set_style_radius(sheet, 12, 0);
    lv_obj_set_style_pad_all(sheet, 0, 0);
    lv_obj_set_flex_flow(sheet, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(sheet, 0, 0);
    lv_obj_remove_flag(sheet, LV_OBJ_FLAG_SCROLLABLE);

    if (title) {

        lv_obj_t *hdr = lv_obj_create(sheet);
        lv_obj_set_width(hdr, lv_pct(100));
        lv_obj_set_height(hdr, 34);
        lv_obj_set_style_bg_color(hdr, tds3_col(TH->panel), 0);
        lv_obj_set_style_border_width(hdr, 0, 0);
        lv_obj_set_style_radius(hdr, 0, 0);
        lv_obj_set_style_pad_all(hdr, 0, 0);
        lv_obj_remove_flag(hdr, LV_OBJ_FLAG_SCROLLABLE);

        lv_obj_t *t = lv_label_create(hdr);
        lv_label_set_text(t, title);
        lv_obj_set_style_text_color(t, tds3_col(TH->accent), 0);

        lv_obj_set_width(t, TDS3_LCD_H_RES - 52);
        lv_label_set_long_mode(t, LV_LABEL_LONG_DOT);
        lv_obj_align(t, LV_ALIGN_LEFT_MID, 8, 0);

        lv_obj_t *x = lv_button_create(hdr);
        lv_obj_set_size(x, 40, 34);
        lv_obj_align(x, LV_ALIGN_RIGHT_MID, 0, 0);
        lv_obj_set_style_bg_color(x, tds3_col(TH->panel), 0);
        lv_obj_set_style_bg_color(x, tds3_col(TH->accent), LV_STATE_PRESSED);
        lv_obj_set_style_radius(x, 0, 0);
        lv_obj_set_style_shadow_width(x, 0, 0);
        lv_obj_add_event_cb(x, close_clicked, LV_EVENT_CLICKED, NULL);

        lv_obj_t *xl = lv_label_create(x);
        lv_label_set_text(xl, LV_SYMBOL_CLOSE);
        lv_obj_set_style_text_color(xl, tds3_col(TH->text), 0);
        lv_obj_center(xl);
    }

    lv_obj_t *body = lv_obj_create(sheet);
    lv_obj_set_width(body, lv_pct(100));
    lv_obj_set_height(body, LV_SIZE_CONTENT);
    lv_obj_set_style_max_height(body, TDS3_LCD_V_RES * 3 / 4, 0);
    lv_obj_set_style_bg_opa(body, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(body, 0, 0);
    lv_obj_set_style_radius(body, 0, 0);
    lv_obj_set_style_pad_all(body, 8, 0);
    lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(body, 6, 0);
    lv_obj_set_scroll_dir(body, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_AUTO);

    return body;
}

lv_obj_t *tds3_popup_menu(void)
{
    scrim_build(false);

    lv_obj_t *menu = lv_obj_create(s_scrim);
    lv_obj_set_width(menu, TDS3_LCD_H_RES - 24);
    lv_obj_set_height(menu, LV_SIZE_CONTENT);

    lv_obj_set_style_max_height(menu, TDS3_LCD_V_RES - 90, 0);
    lv_obj_align(menu, LV_ALIGN_BOTTOM_RIGHT, -8, -68);
    lv_obj_set_style_bg_color(menu, tds3_col(TH->panel), 0);
    lv_obj_set_style_border_width(menu, 2, 0);
    lv_obj_set_style_border_color(menu, tds3_col(TH->border), 0);
    lv_obj_set_style_radius(menu, 10, 0);
    lv_obj_set_style_shadow_color(menu, tds3_col(TH->shadow), 0);
    lv_obj_set_style_shadow_width(menu, 2, 0);
    lv_obj_set_style_shadow_offset_x(menu, 3, 0);
    lv_obj_set_style_shadow_offset_y(menu, 3, 0);
    lv_obj_set_style_shadow_opa(menu, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(menu, 6, 0);
    lv_obj_set_flex_flow(menu, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(menu, 4, 0);
    lv_obj_set_scroll_dir(menu, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(menu, LV_SCROLLBAR_MODE_AUTO);

    return menu;
}

void tds3_popup_heading(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, text);
    lv_obj_set_style_text_color(l, tds3_col(TH->accent), 0);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_width(l, lv_pct(100));
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
}

void tds3_popup_note(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

void tds3_popup_kv(lv_obj_t *parent, const char *key, const char *value)
{

    lv_obj_t *k = lv_label_create(parent);
    lv_label_set_text(k, key);
    lv_obj_set_style_text_color(k, tds3_col(TH->muted), 0);
    lv_obj_set_style_text_font(k, &lv_font_montserrat_12, 0);
    lv_obj_set_width(k, lv_pct(100));
    lv_label_set_long_mode(k, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_pad_top(k, 2, 0);

    lv_obj_t *v = lv_label_create(parent);
    lv_label_set_text(v, value && value[0] ? value : "-");
    lv_obj_set_style_text_color(v, tds3_col(TH->text), 0);
    lv_obj_set_width(v, lv_pct(100));
    lv_label_set_long_mode(v, LV_LABEL_LONG_WRAP);
}
