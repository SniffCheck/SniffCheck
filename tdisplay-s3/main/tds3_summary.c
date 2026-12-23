#include "tds3_summary.h"
#include "tds3_blocks.h"
#include "tds3_nav.h"
#include "tds3_ui.h"
#include "tds3_theme.h"
#include "tds3_widgets.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "nvs.h"

static const char *TAG = "tds3_sm";

#define NVS_NAMESPACE "sc_head"
#define NVS_KEY       "smlayout"

#define TH tds3_theme()

static tds3_sm_layout_t s_lay;

static lv_obj_t *s_blocks_box;
static lv_timer_t *s_refresh;

static void blocks_build(void);
static void customize_clicked(lv_event_t *e);

static void summary_reopen_async(void *unused)
{
    (void)unused;
    if (s_blocks_box) {
        blocks_build();
    }
}

static void defaults(void)
{
    memset(&s_lay, 0, sizeof(s_lay));
    s_lay.version = TDS3_SM_VERSION;
    s_lay.active = 0;

    static const struct {
        const char *name;
        const char *ids[TDS3_SM_BLOCKS];
    } D[] = {
        { "Overview", { "tiles", "crowd", "env", NULL } },
        { "Signals",  { "channels", "c_signal", "top_signal", "crossscan", NULL } },
        { "Spectrum", { "spectrum", "chanpress", "devmix", NULL } },
        { "Device",   { "health", "memory", NULL } },
    };

    s_lay.ntabs = (uint8_t)(sizeof(D) / sizeof(D[0]));
    for (int t = 0; t < s_lay.ntabs; t++) {
        snprintf(s_lay.tabs[t].name, TDS3_SM_NAME, "%s", D[t].name);
        for (int b = 0; b < TDS3_SM_BLOCKS && D[t].ids[b]; b++) {
            snprintf(s_lay.tabs[t].ids[b], TDS3_SM_ID, "%s", D[t].ids[b]);
            s_lay.tabs[t].n++;
        }
    }
}

static void reconcile(void)
{
    if (s_lay.ntabs > TDS3_SM_TABS) {
        s_lay.ntabs = TDS3_SM_TABS;
    }

    bool seen[64] = {0};
    const int nblk = tds3_blocks_count();

    for (int t = 0; t < s_lay.ntabs; t++) {
        tds3_sm_tab_t *tab = &s_lay.tabs[t];
        tab->name[TDS3_SM_NAME - 1] = 0;
        if (!tab->name[0]) {
            snprintf(tab->name, TDS3_SM_NAME, "Tab %d", t + 1);
        }
        if (tab->n > TDS3_SM_BLOCKS) {
            tab->n = TDS3_SM_BLOCKS;
        }

        int keep = 0;
        for (int b = 0; b < tab->n; b++) {
            tab->ids[b][TDS3_SM_ID - 1] = 0;
            const int idx = tds3_block_index(tab->ids[b]);
            if (idx < 0 || (idx < 64 && seen[idx])) {
                continue;
            }
            if (idx < 64) {
                seen[idx] = true;
            }
            if (keep != b) {
                memcpy(tab->ids[keep], tab->ids[b], TDS3_SM_ID);
            }
            keep++;
        }
        tab->n = (uint8_t)keep;
    }

    if (!s_lay.ntabs) {
        snprintf(s_lay.tabs[0].name, TDS3_SM_NAME, "Summary");
        s_lay.tabs[0].n = 0;
        s_lay.ntabs = 1;
    }

    for (int i = 0; i < nblk && i < 64; i++) {
        const tds3_block_t *b = tds3_block_at(i);
        if (!b->def || seen[i] || s_lay.tabs[0].n >= TDS3_SM_BLOCKS) {
            continue;
        }
        snprintf(s_lay.tabs[0].ids[s_lay.tabs[0].n], TDS3_SM_ID, "%s", b->id);
        s_lay.tabs[0].n++;
        seen[i] = true;
    }

    if (s_lay.active >= s_lay.ntabs) {
        s_lay.active = 0;
    }
    s_lay.version = TDS3_SM_VERSION;
}

esp_err_t tds3_summary_load(void)
{
    defaults();

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "nvs_open: %s - default layout", esp_err_to_name(err));
        return err;
    }

    size_t len = sizeof(s_lay);
    tds3_sm_layout_t stored;
    err = nvs_get_blob(h, NVS_KEY, &stored, &len);
    nvs_close(h);

    if (err == ESP_OK && len == sizeof(stored) && stored.version == TDS3_SM_VERSION) {
        s_lay = stored;
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "no stored layout - using defaults");
    } else if (err == ESP_OK) {

        ESP_LOGW(TAG, "stored layout is v%u/%uB, expected v%d/%uB - discarding",
                 (unsigned)stored.version, (unsigned)len, TDS3_SM_VERSION,
                 (unsigned)sizeof(stored));
    }

    reconcile();
    ESP_LOGI(TAG, "summary layout: %u tabs, active %u",
             (unsigned)s_lay.ntabs, (unsigned)s_lay.active);
    return ESP_OK;
}

esp_err_t tds3_summary_save(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    s_lay.version = TDS3_SM_VERSION;
    err = nvs_set_blob(h, NVS_KEY, &s_lay, sizeof(s_lay));
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "layout save failed: %s", esp_err_to_name(err));
    }
    return err;
}

void tds3_summary_reset(void)
{
    defaults();
    reconcile();
    tds3_summary_save();
}

tds3_sm_layout_t *tds3_summary_layout(void)
{
    return &s_lay;
}

static void page_gone(lv_event_t *e)
{
    (void)e;
    s_blocks_box = NULL;
    if (s_refresh) {
        lv_timer_delete(s_refresh);
        s_refresh = NULL;
    }
}

static void refresh_tick(lv_timer_t *t)
{
    (void)t;
    if (s_blocks_box) {
        blocks_build();
    }
}

static void tab_pick(lv_event_t *e)
{
    const int t = (int)(intptr_t)lv_event_get_user_data(e);
    if (t < 0 || t >= s_lay.ntabs) {
        return;
    }
    s_lay.active = (uint8_t)t;
    tds3_summary_save();
    tds3_nav_back();
    lv_async_call(summary_reopen_async, NULL);
}

static void tab_chooser(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Tabs");
    char sub[32];
    for (int t = 0; t < s_lay.ntabs; t++) {
        snprintf(sub, sizeof(sub), "%u block%s%s", (unsigned)s_lay.tabs[t].n,
                 s_lay.tabs[t].n == 1 ? "" : "s",
                 t == s_lay.active ? "  - showing" : "");
        tds3_w_tile(c, TDS3_IC_TABS, s_lay.tabs[t].name, sub, tab_pick,
                    (void *)(intptr_t)t);
    }

    tds3_w_tile(c, TDS3_IC_GEAR, "Customize", "blocks, tabs, order",
                customize_clicked, NULL);
}

static void customize_clicked(lv_event_t *e)
{
    (void)e;
    tds3_summary_customize_open();
}

static void blocks_build(void)
{
    if (!s_blocks_box) {
        return;
    }
    const int32_t scroll = lv_obj_get_scroll_y(s_blocks_box);
    lv_obj_clean(s_blocks_box);

    const tds3_sm_tab_t *tab = &s_lay.tabs[s_lay.active];

    if (!tab->n) {
        lv_obj_t *l = tds3_w_label(s_blocks_box);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
        lv_label_set_text(l, "Empty. Add blocks from the Tab row above, "
                              "then Customize.");
    }

    for (int i = 0; i < tab->n; i++) {
        const tds3_block_t *b = tds3_block_by_id(tab->ids[i]);
        if (!b) {
            continue;
        }
        lv_obj_t *card = tds3_w_card(s_blocks_box, b->label, b->icon);
        if (!b->render(card) && b->needs) {
            lv_obj_t *l = tds3_w_label(card);
            lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
            lv_label_set_text(l, b->needs);
        }
    }

    lv_obj_scroll_to_y(s_blocks_box, scroll, LV_ANIM_OFF);
}

void tds3_summary_page_open(void)
{
    lv_obj_t *c = tds3_nav_open("RF Env Summary");
    lv_obj_add_event_cb(lv_obj_get_parent(c), page_gone, LV_EVENT_DELETE, NULL);

    char label[40];
    snprintf(label, sizeof(label), "Tab: %s", s_lay.tabs[s_lay.active].name);
    tds3_w_button(c, label, tds3_col(TH->panel_alt), tab_chooser, NULL);

    s_blocks_box = lv_obj_create(c);
    lv_obj_set_width(s_blocks_box, lv_pct(100));
    lv_obj_set_flex_grow(s_blocks_box, 1);
    lv_obj_set_style_bg_opa(s_blocks_box, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_blocks_box, 0, 0);
    lv_obj_set_style_pad_all(s_blocks_box, 0, 0);
    lv_obj_set_style_pad_row(s_blocks_box, 8, 0);
    lv_obj_set_flex_flow(s_blocks_box, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(s_blocks_box, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(s_blocks_box, LV_SCROLLBAR_MODE_AUTO);

    blocks_build();

    s_refresh = lv_timer_create(refresh_tick, 5000, NULL);
}

static lv_obj_t *s_cust_box;
static lv_obj_t *s_edit_box;
static int s_edit_tab;
static bool s_reset_armed;

static void editor_build(void);
static void cust_build(void);

static void cust_gone(lv_event_t *e)
{
    (void)e;
    s_cust_box = NULL;
    s_reset_armed = false;
}

static void editor_gone(lv_event_t *e)
{
    (void)e;
    s_edit_box = NULL;
}

static void editor_rebuild_async(void *unused)
{
    (void)unused;
    editor_build();
}

static void cust_rebuild_async(void *unused)
{
    (void)unused;
    cust_build();
}

static void editor_defer(void)
{
    lv_async_call(editor_rebuild_async, NULL);
}

static void blk_up(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_sm_tab_t *t = &s_lay.tabs[s_edit_tab];
    if (i <= 0 || i >= t->n) {
        return;
    }
    char tmp[TDS3_SM_ID];
    memcpy(tmp, t->ids[i - 1], TDS3_SM_ID);
    memcpy(t->ids[i - 1], t->ids[i], TDS3_SM_ID);
    memcpy(t->ids[i], tmp, TDS3_SM_ID);
    tds3_summary_save();
    editor_defer();
}

static void blk_down(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_sm_tab_t *t = &s_lay.tabs[s_edit_tab];
    if (i < 0 || i + 1 >= t->n) {
        return;
    }
    char tmp[TDS3_SM_ID];
    memcpy(tmp, t->ids[i + 1], TDS3_SM_ID);
    memcpy(t->ids[i + 1], t->ids[i], TDS3_SM_ID);
    memcpy(t->ids[i], tmp, TDS3_SM_ID);
    tds3_summary_save();
    editor_defer();
}

static void blk_remove(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_sm_tab_t *t = &s_lay.tabs[s_edit_tab];
    if (i < 0 || i >= t->n) {
        return;
    }
    for (int j = i; j + 1 < t->n; j++) {
        memcpy(t->ids[j], t->ids[j + 1], TDS3_SM_ID);
    }
    t->n--;
    tds3_summary_save();
    editor_defer();
}

static void mini_button(lv_obj_t *parent, const char *sym, lv_event_cb_t cb,
                        void *data, bool enabled)
{
    lv_obj_t *b = lv_button_create(parent);

    lv_obj_set_size(b, 42, 44);
    lv_obj_set_style_bg_color(b, tds3_col(enabled ? TH->panel_alt : TH->panel), 0);
    lv_obj_set_style_radius(b, 8, 0);
    lv_obj_set_style_border_width(b, 2, 0);
    lv_obj_set_style_border_color(b, tds3_col(TH->border), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    if (enabled && cb) {
        lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, data);
    }

    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, sym);
    lv_obj_set_style_text_color(l, tds3_col(enabled ? TH->text : TH->dead), 0);
    lv_obj_center(l);
}

static void add_block_open(lv_event_t *e);
static void rename_open(lv_event_t *e);

static void tab_delete(lv_event_t *e)
{
    (void)e;
    if (s_lay.ntabs <= 1) {
        return;
    }
    for (int t = s_edit_tab; t + 1 < s_lay.ntabs; t++) {
        s_lay.tabs[t] = s_lay.tabs[t + 1];
    }
    s_lay.ntabs--;
    if (s_lay.active >= s_lay.ntabs) {
        s_lay.active = 0;
    }

    tds3_summary_save();
    tds3_nav_back();
    lv_async_call(cust_rebuild_async, NULL);
}

static void editor_build(void)
{
    if (!s_edit_box) {
        return;
    }
    lv_obj_clean(s_edit_box);

    tds3_sm_tab_t *tab = &s_lay.tabs[s_edit_tab];

    tds3_w_tile(s_edit_box, TDS3_IC_FONT, "Rename", tab->name, rename_open, NULL);

    if (!tab->n) {
        lv_obj_t *l = tds3_w_label(s_edit_box);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
        lv_label_set_text(l, "No blocks yet.");
    }

    for (int i = 0; i < tab->n; i++) {
        const tds3_block_t *b = tds3_block_by_id(tab->ids[i]);
        lv_obj_t *card = tds3_w_card(s_edit_box, b ? b->label : tab->ids[i],
                                     b ? b->icon : TDS3_ICON_NONE);

        lv_obj_t *row = lv_obj_create(card);
        lv_obj_set_width(row, lv_pct(100));
        lv_obj_set_height(row, LV_SIZE_CONTENT);
        lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_pad_all(row, 0, 0);
        lv_obj_set_style_pad_column(row, 4, 0);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);

        mini_button(row, LV_SYMBOL_UP, blk_up, (void *)(intptr_t)i, i > 0);
        mini_button(row, LV_SYMBOL_DOWN, blk_down, (void *)(intptr_t)i,
                    i + 1 < tab->n);
        mini_button(row, LV_SYMBOL_TRASH, blk_remove, (void *)(intptr_t)i, true);
    }

    if (tab->n < TDS3_SM_BLOCKS) {
        tds3_w_button(s_edit_box, "Add block", tds3_col(TH->accent),
                      add_block_open, NULL);
    } else {
        lv_obj_t *l = tds3_w_label(s_edit_box);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
        lv_label_set_text(l, "Tab is full.");
    }

    if (s_lay.ntabs > 1) {
        tds3_w_button(s_edit_box, "Delete tab", tds3_col(TH->bad),
                      tab_delete, NULL);
    }
}

static void editor_open(lv_event_t *e)
{
    s_edit_tab = (int)(intptr_t)lv_event_get_user_data(e);
    if (s_edit_tab < 0 || s_edit_tab >= s_lay.ntabs) {
        return;
    }
    s_edit_box = tds3_nav_open(s_lay.tabs[s_edit_tab].name);
    lv_obj_add_event_cb(lv_obj_get_parent(s_edit_box), editor_gone,
                        LV_EVENT_DELETE, NULL);
    editor_build();
}

static bool placed_anywhere(const char *id)
{
    for (int t = 0; t < s_lay.ntabs; t++) {
        for (int b = 0; b < s_lay.tabs[t].n; b++) {
            if (strcmp(s_lay.tabs[t].ids[b], id) == 0) {
                return true;
            }
        }
    }
    return false;
}

static void add_block_clicked(lv_event_t *e)
{
    const int idx = (int)(intptr_t)lv_event_get_user_data(e);
    const tds3_block_t *b = tds3_block_at(idx);
    tds3_sm_tab_t *tab = &s_lay.tabs[s_edit_tab];
    if (!b || tab->n >= TDS3_SM_BLOCKS) {
        return;
    }
    snprintf(tab->ids[tab->n], TDS3_SM_ID, "%s", b->id);
    tab->n++;
    tds3_summary_save();

    tds3_nav_back();
    editor_defer();
}

static void add_block_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Add block");

    int offered = 0;
    for (int i = 0; i < tds3_blocks_count(); i++) {
        const tds3_block_t *b = tds3_block_at(i);
        if (placed_anywhere(b->id)) {
            continue;
        }

        const char *sub = b->cluster ? "cluster only" :
                          (tds3_block_is_stub(b) ? "no data yet" : "");
        tds3_w_tile(c, b->icon, b->label, sub, add_block_clicked,
                    (void *)(intptr_t)i);
        offered++;
    }

    if (!offered) {
        lv_obj_t *l = tds3_w_label(c);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
        lv_label_set_text(l, "All blocks are placed.");
    }
}

static lv_obj_t *s_rename_ta;

static void rename_save(lv_event_t *e)
{
    (void)e;
    if (!s_rename_ta) {
        return;
    }
    const char *txt = lv_textarea_get_text(s_rename_ta);
    if (txt && txt[0]) {
        snprintf(s_lay.tabs[s_edit_tab].name, TDS3_SM_NAME, "%s", txt);
        tds3_summary_save();
    }

    tds3_nav_back();
    editor_defer();
}

static void rename_gone(lv_event_t *e)
{
    (void)e;
    s_rename_ta = NULL;
    tds3_ui_fab_show(true);
}

static void rename_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Tab name");
    lv_obj_add_event_cb(lv_obj_get_parent(c), rename_gone, LV_EVENT_DELETE, NULL);

    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_set_style_pad_bottom(c, 8, 0);
    tds3_ui_fab_show(false);

    s_rename_ta = lv_textarea_create(c);
    lv_obj_set_width(s_rename_ta, lv_pct(100));
    lv_obj_set_height(s_rename_ta, 40);
    lv_textarea_set_one_line(s_rename_ta, true);
    lv_textarea_set_max_length(s_rename_ta, TDS3_SM_NAME - 1);
    lv_textarea_set_text(s_rename_ta, s_lay.tabs[s_edit_tab].name);
    lv_obj_set_style_bg_color(s_rename_ta, tds3_col(TH->panel), 0);
    lv_obj_set_style_text_color(s_rename_ta, tds3_col(TH->text), 0);
    lv_obj_set_style_border_color(s_rename_ta, tds3_col(TH->border), 0);

    tds3_w_button(c, "Save", tds3_col(TH->accent), rename_save, NULL);

    lv_obj_t *kb = lv_keyboard_create(c);
    lv_obj_set_width(kb, lv_pct(100));
    lv_obj_set_height(kb, 150);
    lv_keyboard_set_textarea(kb, s_rename_ta);
}

static void tab_add(lv_event_t *e)
{
    (void)e;
    if (s_lay.ntabs >= TDS3_SM_TABS) {
        return;
    }
    memset(&s_lay.tabs[s_lay.ntabs], 0, sizeof(s_lay.tabs[0]));
    snprintf(s_lay.tabs[s_lay.ntabs].name, TDS3_SM_NAME, "Tab %d", s_lay.ntabs + 1);
    s_lay.ntabs++;
    tds3_summary_save();
    lv_async_call(cust_rebuild_async, NULL);
}

static void layout_reset(lv_event_t *e)
{
    lv_obj_t *btn = lv_event_get_target(e);
    if (!s_reset_armed) {

        s_reset_armed = true;
        lv_obj_t *l = lv_obj_get_child(btn, 0);
        if (l) {
            lv_label_set_text(l, "Tap again to reset");
        }
        return;
    }
    s_reset_armed = false;
    tds3_summary_reset();
    lv_async_call(cust_rebuild_async, NULL);
}

static void cust_build(void)
{
    if (!s_cust_box) {
        return;
    }
    lv_obj_clean(s_cust_box);

    char sub[32];
    for (int t = 0; t < s_lay.ntabs; t++) {
        snprintf(sub, sizeof(sub), "%u block%s", (unsigned)s_lay.tabs[t].n,
                 s_lay.tabs[t].n == 1 ? "" : "s");
        tds3_w_tile(s_cust_box, TDS3_IC_TABS, s_lay.tabs[t].name, sub,
                    editor_open, (void *)(intptr_t)t);
    }

    if (s_lay.ntabs < TDS3_SM_TABS) {
        tds3_w_button(s_cust_box, "Add tab", tds3_col(TH->accent), tab_add, NULL);
    }

    tds3_w_button(s_cust_box, "Reset layout", tds3_col(TH->bad),
                  layout_reset, NULL);
}

void tds3_summary_customize_open(void)
{
    s_cust_box = tds3_nav_open("Customize");
    lv_obj_add_event_cb(lv_obj_get_parent(s_cust_box), cust_gone,
                        LV_EVENT_DELETE, NULL);
    s_reset_armed = false;
    cust_build();
}
