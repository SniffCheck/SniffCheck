#include "tds3_widgets.h"

void tds3_w_fit(lv_obj_t *label, int32_t width)
{
    if (!label || width <= 0) {
        return;
    }
    static const lv_font_t *const k_fonts[] = {
        &lv_font_montserrat_14,
        &lv_font_montserrat_12,
        &lv_font_montserrat_10,
    };

    const char *txt = lv_label_get_text(label);
    if (!txt) {
        return;
    }

    lv_obj_set_width(label, width);

    for (size_t i = 0; i < sizeof(k_fonts) / sizeof(k_fonts[0]); i++) {
        lv_point_t sz;

        lv_text_get_size(&sz, txt, k_fonts[i], 0, 0, LV_COORD_MAX,
                         LV_TEXT_FLAG_NONE);
        if (sz.x <= width) {
            lv_obj_set_style_text_font(label, k_fonts[i], 0);
            lv_label_set_long_mode(label, LV_LABEL_LONG_CLIP);
            lv_obj_set_height(label, lv_font_get_line_height(k_fonts[i]));
            return;
        }
    }

    lv_obj_set_style_text_font(label, k_fonts[2], 0);
    lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
    lv_obj_set_height(label, lv_font_get_line_height(k_fonts[2]));
}

lv_obj_t *tds3_w_icon(lv_obj_t *parent, tds3_icon_id_t id, lv_color_t colour)
{
    const lv_image_dsc_t *dsc = tds3_icon(id);
    if (!dsc) {
        return NULL;
    }
    lv_obj_t *img = lv_image_create(parent);
    lv_image_set_src(img, dsc);

    lv_obj_set_style_image_recolor(img, colour, 0);
    lv_obj_set_style_image_recolor_opa(img, LV_OPA_COVER, 0);
    return img;
}

lv_obj_t *tds3_w_label(lv_obj_t *parent)
{
    const tds3_theme_t *th = tds3_theme();
    lv_obj_t *l = lv_label_create(parent);
    lv_obj_set_style_text_color(l, tds3_col(th->text), 0);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_width(l, lv_pct(100));
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_label_set_text(l, "");
    return l;
}

lv_obj_t *tds3_w_card(lv_obj_t *parent, const char *title, tds3_icon_id_t icon)
{
    const tds3_theme_t *th = tds3_theme();

    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_set_width(c, lv_pct(100));
    lv_obj_set_height(c, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(c, tds3_col(th->panel), 0);
    lv_obj_set_style_border_width(c, 2, 0);
    lv_obj_set_style_border_color(c, tds3_col(th->border), 0);
    lv_obj_set_style_radius(c, 10, 0);
    lv_obj_set_style_pad_all(c, 7, 0);
    lv_obj_set_style_pad_row(c, 4, 0);

    lv_obj_set_style_shadow_color(c, tds3_col(th->shadow), 0);
    lv_obj_set_style_shadow_width(c, 0, 0);
    lv_obj_set_style_shadow_offset_x(c, 3, 0);
    lv_obj_set_style_shadow_offset_y(c, 3, 0);
    lv_obj_set_style_shadow_opa(c, LV_OPA_COVER, 0);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);

    if (title) {

        lv_obj_t *head = lv_obj_create(c);
        lv_obj_set_width(head, lv_pct(100));
        lv_obj_set_height(head, LV_SIZE_CONTENT);
        lv_obj_set_style_bg_opa(head, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(head, 0, 0);
        lv_obj_set_style_pad_all(head, 0, 0);
        lv_obj_remove_flag(head, LV_OBJ_FLAG_SCROLLABLE);

        lv_obj_t *ic = tds3_w_icon(head, icon, tds3_col(th->accent));
        if (ic) {
            lv_obj_add_flag(ic, LV_OBJ_FLAG_IGNORE_LAYOUT);
            lv_obj_set_style_pad_left(head, TDS3_ICON_SIZE + 5, 0);

            lv_obj_align(ic, LV_ALIGN_TOP_LEFT, -(TDS3_ICON_SIZE + 5), 0);
        }

        lv_obj_t *t = lv_label_create(head);
        lv_label_set_text(t, title);
        lv_obj_set_style_text_color(t, tds3_col(th->accent), 0);
        lv_obj_set_width(t, lv_pct(100));

        lv_label_set_long_mode(t, LV_LABEL_LONG_WRAP);
    }
    return c;
}

lv_obj_t *tds3_w_card_text(lv_obj_t *parent, const char *title, tds3_icon_id_t icon)
{
    return tds3_w_label(tds3_w_card(parent, title, icon));
}

lv_obj_t *tds3_w_tile(lv_obj_t *parent, tds3_icon_id_t icon, const char *title,
                      const char *sub, lv_event_cb_t cb, void *data)
{
    const tds3_theme_t *th = tds3_theme();

    lv_obj_t *btn = lv_button_create(parent);
    lv_obj_set_width(btn, lv_pct(100));

    lv_obj_set_height(btn, LV_SIZE_CONTENT);
    lv_obj_set_style_min_height(btn, 64, 0);
    lv_obj_set_style_bg_color(btn, tds3_col(th->panel), 0);
    lv_obj_set_style_bg_color(btn, tds3_col(th->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(btn, 10, 0);
    lv_obj_set_style_border_width(btn, 2, 0);
    lv_obj_set_style_border_color(btn, tds3_col(th->border), 0);
    lv_obj_set_style_shadow_color(btn, tds3_col(th->shadow), 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_shadow_offset_x(btn, 3, 0);
    lv_obj_set_style_shadow_offset_y(btn, 3, 0);
    lv_obj_set_style_shadow_opa(btn, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(btn, 8, 0);
    lv_obj_set_style_pad_row(btn, 2, 0);
    lv_obj_set_flex_flow(btn, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_flex_align(btn, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_START,
                          LV_FLEX_ALIGN_START);
    if (cb) {
        lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, data);
    }

    lv_obj_t *ic = tds3_w_icon(btn, icon, tds3_col(th->accent2));
    if (ic) {
        lv_obj_add_flag(ic, LV_OBJ_FLAG_IGNORE_LAYOUT);
        lv_obj_set_style_pad_left(btn, TDS3_ICON_SIZE + 8, 0);

        lv_obj_align(ic, LV_ALIGN_LEFT_MID, -TDS3_ICON_SIZE, 0);
    }

    lv_obj_t *t = lv_label_create(btn);
    lv_label_set_text(t, title);
    lv_obj_set_style_text_color(t, tds3_col(th->text), 0);

    tds3_w_fit(t, TDS3_TILE_W);

    if (sub && sub[0]) {
        lv_obj_t *sl = lv_label_create(btn);

        lv_obj_set_user_data(sl, (void *)tds3_w_tile_sub);
        lv_label_set_text(sl, sub);
        lv_obj_set_style_text_color(sl, tds3_col(th->muted), 0);
        lv_obj_set_style_text_font(sl, &lv_font_montserrat_12, 0);
        lv_obj_set_width(sl, lv_pct(100));
        lv_label_set_long_mode(sl, LV_LABEL_LONG_WRAP);
    }

    return btn;
}

lv_obj_t *tds3_w_tile_sub(lv_obj_t *tile)
{
    if (!tile) {
        return NULL;
    }
    for (uint32_t i = 0; i < lv_obj_get_child_count(tile); i++) {
        lv_obj_t *ch = lv_obj_get_child(tile, (int32_t)i);
        if (lv_obj_get_user_data(ch) == (void *)tds3_w_tile_sub) {
            return ch;
        }
    }
    return NULL;
}

lv_obj_t *tds3_w_button(lv_obj_t *parent, const char *text, lv_color_t colour,
                        lv_event_cb_t cb, void *data)
{
    const tds3_theme_t *th = tds3_theme();

    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_width(b, lv_pct(100));

    lv_obj_set_height(b, 52);
    lv_obj_set_style_bg_color(b, colour, 0);
    lv_obj_set_style_radius(b, 9, 0);
    lv_obj_set_style_border_width(b, 2, 0);
    lv_obj_set_style_border_color(b, tds3_col(th->border), 0);
    lv_obj_set_style_shadow_color(b, tds3_col(th->shadow), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_set_style_shadow_offset_x(b, 3, 0);
    lv_obj_set_style_shadow_offset_y(b, 3, 0);
    lv_obj_set_style_shadow_opa(b, LV_OPA_COVER, 0);
    if (cb) {
        lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, data);
    }

    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, text);
    lv_obj_set_style_text_color(l, tds3_col(th->on_accent), 0);

    tds3_w_fit(l, TDS3_ROW_W);
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_center(l);
    return b;
}

void tds3_w_row(lv_obj_t *parent, const char *label, const char *value,
                lv_color_t value_colour)
{
    const tds3_theme_t *th = tds3_theme();

    lv_obj_t *row = lv_obj_create(parent);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_set_style_pad_column(row, 4, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_START,
                          LV_FLEX_ALIGN_CENTER);

    const int32_t row_w = TDS3_ROW_W;
    const int32_t lw = row_w * 62 / 100;
    const int32_t vw = row_w - lw - 4;

    lv_obj_t *l = lv_label_create(row);
    lv_label_set_text(l, label);
    lv_obj_set_style_text_color(l, tds3_col(th->muted), 0);
    tds3_w_fit(l, lw);

    lv_obj_t *v = lv_label_create(row);
    lv_label_set_text(v, value);
    lv_obj_set_style_text_color(v, value_colour, 0);
    tds3_w_fit(v, vw);
    lv_obj_set_style_text_align(v, LV_TEXT_ALIGN_RIGHT, 0);
}

void tds3_w_bar(lv_obj_t *parent, const char *label, const char *value,
                int pct, lv_color_t colour)
{
    const tds3_theme_t *th = tds3_theme();

    if (pct < 0) {
        pct = 0;
    } else if (pct > 100) {
        pct = 100;
    }

    tds3_w_row(parent, label, value, tds3_col(th->text));

    lv_obj_t *track = lv_obj_create(parent);
    lv_obj_set_width(track, lv_pct(100));
    lv_obj_set_height(track, 8);
    lv_obj_set_style_bg_color(track, tds3_col(th->panel_alt), 0);
    lv_obj_set_style_border_width(track, 1, 0);
    lv_obj_set_style_border_color(track, tds3_col(th->border), 0);
    lv_obj_set_style_radius(track, 4, 0);
    lv_obj_set_style_pad_all(track, 0, 0);
    lv_obj_remove_flag(track, LV_OBJ_FLAG_SCROLLABLE);

    if (pct > 0) {
        lv_obj_t *fill = lv_obj_create(track);
        lv_obj_set_height(fill, lv_pct(100));
        lv_obj_set_width(fill, lv_pct(pct));
        lv_obj_set_style_bg_color(fill, colour, 0);
        lv_obj_set_style_border_width(fill, 0, 0);
        lv_obj_set_style_radius(fill, 4, 0);
        lv_obj_align(fill, LV_ALIGN_LEFT_MID, 0, 0);
        lv_obj_remove_flag(fill, LV_OBJ_FLAG_SCROLLABLE);
    }
}
