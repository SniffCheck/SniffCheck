#include "sv_sleepui.h"

#include <stdio.h>
#include <string.h>

#include "tds3_icons.h"
#include "tds3_theme.h"

#define TH       tds3_theme()
#define PAD      8
#define COLS     5
#define GAP      3
#define CELL_H   38

static lv_obj_t *s_veil, *s_root;
static lv_obj_t *s_time, *s_info, *s_place, *s_count, *s_here, *s_seen, *s_grid;
static slv_t s_last;
static bool  s_have;

static lv_obj_t *box(lv_obj_t *parent, lv_flex_flow_t flow)
{
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_set_size(o, lv_pct(100), LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(o, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(o, 0, 0);
    lv_obj_set_style_radius(o, 0, 0);
    lv_obj_set_style_pad_all(o, 0, 0);
    lv_obj_set_style_pad_row(o, 0, 0);
    lv_obj_set_style_pad_column(o, 0, 0);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_flex_flow(o, flow);
    return o;
}

static lv_obj_t *line(lv_obj_t *parent, const lv_font_t *font, uint32_t rgb)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, tds3_col(rgb), 0);
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(l, lv_pct(100));
    lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    lv_obj_set_height(l, lv_font_get_line_height(font));
    return l;
}

void sv_sleepui_build(lv_obj_t *veil)
{
    s_veil = veil;
    s_have = false;

    s_root = box(veil, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_hor(s_root, PAD, 0);
    lv_obj_set_style_pad_top(s_root, 10, 0);
    lv_obj_set_flex_align(s_root, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);

    s_time = line(s_root, &lv_font_montserrat_40, TH->text);
    s_info = line(s_root, &lv_font_montserrat_10, TH->muted);

    s_place = line(s_root, &lv_font_montserrat_12, TH->accent);
    lv_obj_set_style_margin_top(s_place, 10, 0);

    s_count = box(s_root, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(s_count, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_column(s_count, 10, 0);
    lv_obj_set_style_margin_top(s_count, 2, 0);
    s_here = lv_label_create(s_count);
    lv_obj_set_style_text_font(s_here, &lv_font_montserrat_14, 0);
    s_seen = lv_label_create(s_count);
    lv_obj_set_style_text_font(s_seen, &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_color(s_seen, tds3_col(TH->text), 0);

    s_grid = box(s_root, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_margin_top(s_grid, 10, 0);
    lv_obj_set_style_pad_row(s_grid, 4, 0);
}

void sv_sleepui_gone(void)
{
    s_veil = s_root = s_time = s_info = s_place = s_count = NULL;
    s_here = s_seen = s_grid = NULL;
    s_have = false;
}

static int32_t cell_w(void)
{
    const int32_t w = lv_obj_get_width(s_veil) - 2 * PAD;
    return (w - (COLS - 1) * GAP) / COLS;
}

static void cell(lv_obj_t *parent, int icon, const char *num, uint32_t rgb)
{
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_set_size(c, cell_w(), CELL_H);
    lv_obj_set_style_bg_opa(c, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(c, 0, 0);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_CLICKABLE);

    if (icon >= 0) {
        const lv_image_dsc_t *d = tds3_icon((tds3_icon_id_t)icon);
        if (d) {
            lv_obj_t *img = lv_image_create(c);
            lv_image_set_src(img, d);
            lv_obj_set_style_image_recolor(img, tds3_col(rgb), 0);
            lv_obj_set_style_image_recolor_opa(img, LV_OPA_COVER, 0);
            lv_obj_align(img, LV_ALIGN_TOP_MID, 0, 0);
        }
    }
    lv_obj_t *n = lv_label_create(c);
    lv_label_set_text(n, num);
    lv_obj_set_style_text_font(n, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(n, tds3_col(rgb), 0);
    lv_obj_align(n, icon >= 0 ? LV_ALIGN_BOTTOM_MID : LV_ALIGN_CENTER, 0, 0);
}

static lv_obj_t *cells(lv_obj_t *parent, const slv_group_t *g)
{
    lv_obj_t *row = box(parent, LV_FLEX_FLOW_ROW_WRAP);

    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_START,
                          LV_FLEX_ALIGN_START);
    lv_obj_set_style_pad_column(row, GAP, 0);
    lv_obj_set_style_pad_row(row, GAP, 0);
    char b[8];
    for (int i = 0; i < g->ncells; i++) {
        snprintf(b, sizeof(b), "%u", (unsigned)g->cells[i].n);
        cell(row, g->cells[i].icon, b, g->cells[i].here ? TH->bad : TH->text);
    }
    return row;
}

static lv_obj_t *heading(lv_obj_t *parent, const slv_group_t *g)
{
    lv_obj_t *h = lv_label_create(parent);
    char b[56];
    if (g->here) {
        snprintf(b, sizeof(b), "%s  %u here, %u seen", g->name, (unsigned)g->here,
                 (unsigned)g->total);
    } else {
        snprintf(b, sizeof(b), "%s  %u seen", g->name, (unsigned)g->total);
    }
    lv_label_set_text(h, b);
    lv_obj_set_style_text_font(h, &lv_font_montserrat_10, 0);
    lv_obj_set_style_text_color(h, tds3_col(g->here ? TH->accent : TH->muted), 0);
    lv_obj_set_style_text_align(h, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(h, lv_pct(100));
    lv_label_set_long_mode(h, LV_LABEL_LONG_DOT);
    lv_obj_set_height(h, lv_font_get_line_height(&lv_font_montserrat_10));
    return h;
}

static bool overflows(void)
{
    lv_obj_update_layout(s_veil);
    lv_area_t a;
    lv_obj_get_coords(s_root, &a);
    return a.y2 > lv_obj_get_height(s_veil) - PAD;
}

static void more_line(int groups, unsigned devices)
{
    char b[48];
    lv_obj_t *m = lv_label_create(s_grid);
    snprintf(b, sizeof(b), "+%u in %d more place%s", devices, groups, groups == 1 ? "" : "s");
    lv_label_set_text(m, b);
    lv_obj_set_style_text_font(m, &lv_font_montserrat_10, 0);
    lv_obj_set_style_text_color(m, tds3_col(TH->muted), 0);
    lv_obj_set_style_text_align(m, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_set_width(m, lv_pct(100));
}

void sv_sleepui_paint(const slv_t *v)
{
    if (!s_root || !v) {
        return;
    }
    if (s_have && memcmp(v, &s_last, sizeof(*v)) == 0) {
        return;
    }
    s_last = *v;
    s_have = true;

    lv_label_set_text(s_time, v->time[0] ? v->time : "--:--");
    lv_obj_set_style_text_color(s_time, tds3_col(v->time[0] ? TH->text : TH->muted), 0);
    lv_label_set_text(s_info, v->info);
    lv_label_set_text(s_place, v->place);

    char b[32];
    if (!v->seen) {
        lv_label_set_text(s_here, v->scanning ? "nothing detected" : "scanning paused");
        lv_obj_set_style_text_color(s_here, tds3_col(TH->muted), 0);
        lv_obj_add_flag(s_seen, LV_OBJ_FLAG_HIDDEN);
    } else {
        snprintf(b, sizeof(b), "%u here", (unsigned)v->here);
        lv_label_set_text(s_here, b);
        lv_obj_set_style_text_color(s_here, tds3_col(v->here ? TH->bad : TH->muted), 0);
        if (v->seen_min < v->seen) {
            snprintf(b, sizeof(b), "%u-%u seen", (unsigned)v->seen_min, (unsigned)v->seen);
        } else {
            snprintf(b, sizeof(b), "%u seen", (unsigned)v->seen);
        }
        lv_label_set_text(s_seen, b);
        lv_obj_remove_flag(s_seen, LV_OBJ_FLAG_HIDDEN);
    }

    lv_obj_clean(s_grid);
    if (!v->ngroups) {
        return;
    }

    if (v->ngroups == 1) {

        lv_obj_t *row = cells(s_grid, &v->groups[0]);

        unsigned hidden = 0;
        int i = v->groups[0].ncells;
        while (overflows() && lv_obj_get_child_count(row) > 1) {
            lv_obj_delete(lv_obj_get_child(row, -1));
            hidden += v->groups[0].cells[--i].n;
        }
        if (hidden && lv_obj_get_child_count(row)) {
            lv_obj_delete(lv_obj_get_child(row, -1));
            hidden += v->groups[0].cells[--i].n;
            snprintf(b, sizeof(b), "+%u", hidden);
            cell(row, -1, b, TH->muted);
        }
        return;
    }

    int shown = 0;
    for (int g = 0; g < v->ngroups; g++) {
        lv_obj_t *h = heading(s_grid, &v->groups[g]);
        lv_obj_t *row = cells(s_grid, &v->groups[g]);
        if (overflows() && g > 0) {
            lv_obj_delete(row);
            lv_obj_delete(h);
            break;
        }
        shown++;
    }

    while (shown < v->ngroups) {
        unsigned rest = 0;
        for (int g = shown; g < v->ngroups; g++) {
            rest += v->groups[g].total;
        }
        more_line(v->ngroups - shown, rest);
        if (!overflows() || shown <= 1) {
            break;
        }

        const int32_t n = (int32_t)lv_obj_get_child_count(s_grid);
        lv_obj_delete(lv_obj_get_child(s_grid, n - 1));
        lv_obj_delete(lv_obj_get_child(s_grid, n - 2));
        lv_obj_delete(lv_obj_get_child(s_grid, n - 3));
        shown--;
    }
}
