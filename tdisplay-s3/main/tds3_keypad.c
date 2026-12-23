#include "tds3_keypad.h"

#include <string.h>

#include "tds3_theme.h"

#define TH tds3_theme()

#define TAP_MS  900

static const char *const k_map[] = {
    "1 abc", "2 def", "3 ghi", LV_SYMBOL_BACKSPACE, "\n",
    "4 jkl", "5 mno", "6 pqr", "Aa",                "\n",
    "7 stu", "8 vwx", "9 yz",  "0 _",               "",
};

static const char *const k_cycle[] = {
    "abc1", "def2", "ghi3", NULL,
    "jkl4", "mno5", "pqr6", NULL,
    "stu7", "vwx8", "yz9",  " 0",
};

#define KEY_BACKSPACE  3
#define KEY_CASE       7
#define KEY_COUNT     ((int)(sizeof(k_cycle) / sizeof(k_cycle[0])))

typedef struct {
    lv_obj_t   *ta;
    lv_timer_t *commit;
    int         key;
    int         step;
    bool        upper;
} keypad_t;

static void commit(keypad_t *k)
{
    k->key = -1;
    k->step = 0;
    if (k->commit) {
        lv_timer_pause(k->commit);
    }
}

static void commit_cb(lv_timer_t *t)
{
    keypad_t *k = lv_timer_get_user_data(t);
    if (k) {
        commit(k);
    }
}

static bool at_start(const keypad_t *k)
{
    const char *txt = k->ta ? lv_textarea_get_text(k->ta) : NULL;
    return !txt || txt[0] == '\0';
}

static void type(keypad_t *k, int key)
{
    const char *cycle = k_cycle[key];
    const int n = (int)strlen(cycle);

    if (k->key == key) {

        k->step = (k->step + 1) % n;
        lv_textarea_delete_char(k->ta);
    } else {
        commit(k);
        k->key = key;
        k->step = 0;
    }

    char c = cycle[k->step];
    if (c >= 'a' && c <= 'z' && (k->upper || at_start(k))) {
        c = (char)(c - 'a' + 'A');
    }
    lv_textarea_add_char(k->ta, (uint32_t)c);

    k->upper = false;
    if (k->commit) {
        lv_timer_set_period(k->commit, TAP_MS);
        lv_timer_reset(k->commit);
        lv_timer_resume(k->commit);
    }
}

static void key_pressed(lv_event_t *e)
{
    lv_obj_t *bm = lv_event_get_target(e);
    keypad_t *k = lv_event_get_user_data(e);
    if (!k || !k->ta) {
        return;
    }
    const int id = (int)lv_buttonmatrix_get_selected_button(bm);
    if (id < 0 || id >= KEY_COUNT) {
        return;
    }

    if (id == KEY_BACKSPACE) {

        commit(k);
        lv_textarea_delete_char(k->ta);
        return;
    }
    if (id == KEY_CASE) {
        commit(k);
        k->upper = !k->upper;
        return;
    }
    if (k_cycle[id]) {
        type(k, id);
    }
}

static void keypad_gone(lv_event_t *e)
{
    keypad_t *k = lv_event_get_user_data(e);
    if (!k) {
        return;
    }
    if (k->commit) {
        lv_timer_delete(k->commit);
        k->commit = NULL;
    }
    lv_free(k);
}

lv_obj_t *tds3_keypad_create(lv_obj_t *parent, lv_obj_t *textarea)
{
    if (!parent || !textarea) {
        return NULL;
    }

    keypad_t *k = lv_malloc(sizeof(*k));
    if (!k) {
        return NULL;
    }
    memset(k, 0, sizeof(*k));
    k->ta = textarea;
    k->key = -1;

    lv_obj_t *bm = lv_buttonmatrix_create(parent);
    lv_buttonmatrix_set_map(bm, k_map);
    lv_obj_set_width(bm, lv_pct(100));
    lv_obj_set_height(bm, 130);
    lv_obj_set_style_pad_all(bm, 2, 0);
    lv_obj_set_style_pad_gap(bm, 2, 0);
    lv_obj_set_style_bg_color(bm, tds3_col(TH->bg), 0);
    lv_obj_set_style_border_width(bm, 0, 0);

    lv_obj_set_style_bg_color(bm, tds3_col(TH->panel), LV_PART_ITEMS);
    lv_obj_set_style_bg_color(bm, tds3_col(TH->accent),
                              LV_PART_ITEMS | LV_STATE_PRESSED);
    lv_obj_set_style_text_color(bm, tds3_col(TH->text), LV_PART_ITEMS);
    lv_obj_set_style_text_font(bm, &lv_font_montserrat_10, LV_PART_ITEMS);
    lv_obj_set_style_border_color(bm, tds3_col(TH->border), LV_PART_ITEMS);
    lv_obj_set_style_border_width(bm, 1, LV_PART_ITEMS);
    lv_obj_set_style_radius(bm, 5, LV_PART_ITEMS);

    lv_obj_add_event_cb(bm, key_pressed, LV_EVENT_VALUE_CHANGED, k);
    lv_obj_add_event_cb(bm, keypad_gone, LV_EVENT_DELETE, k);

    k->commit = lv_timer_create(commit_cb, TAP_MS, k);
    if (k->commit) {
        lv_timer_pause(k->commit);
    }
    return bm;
}
