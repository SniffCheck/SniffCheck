
#include "sc_adv_ui.h"
#include "sc_tour.h"
#include "display.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "sc_adv";

extern const char *sc_adv_playback_id(void);

#define HDR_H        (UI_WIN_Y)
#define ROW_H        UI_ROW_H
#define ROW_Y0       UI_WIN_Y

#define CONTENT_H    (UI_WIN_Y1 - ROW_Y0)

#define ROW_W        (UI_WIN_W - 1)
#define ROWS_VISIBLE (CONTENT_H / ROW_H)

#define TEXT_LINE_H  9
#define TEXT_ROWS    (CONTENT_H / TEXT_LINE_H)
#define TEXT_COLS    UI_COLS_FROM(UI_WIN_X)

#define CHEVRON_W    22

#define SBAR_HIT_X   SBAR_X

#define STACK_MAX 8

static const sc_page_t *s_stack[STACK_MAX];
static uint8_t          s_depth;
static uint8_t          s_scroll;

static uint8_t          s_hl_save[STACK_MAX];
static uint8_t          s_sc_save[STACK_MAX];

static uint8_t          s_pg_save[STACK_MAX];

static void scroll_to_highlight(uint8_t rows);

static uint8_t          s_highlight;

static uint8_t          s_page;
static bool             s_active;

static uint8_t custom_pages(const sc_page_t *p)
{
    if (!p || !p->page_count) return 1;
    uint8_t n = p->page_count();
    return n ? n : 1;
}

static uint8_t text_lines(const sc_page_t *p)
{
    if (!p || !p->paras) return 0;

    const sc_para_t *pa = NULL;
    uint8_t n = p->paras(&pa);
    if (!pa) return 0;

    int total = 0;
    for (uint8_t i = 0; i < n; i++) {
        if (i) total += 1;
        total += display_wrap_count(pa[i].text, TEXT_COLS);
    }
    return total > 255 ? 255 : (uint8_t)total;
}

static bool text_advance(const sc_page_t *p)
{
    uint8_t lines = text_lines(p);
    if (lines <= TEXT_ROWS) { s_scroll = 0; return false; }

    uint8_t max_scroll = (uint8_t)(lines - TEXT_ROWS);
    s_scroll = (s_scroll >= max_scroll)
             ? 0
             : (uint8_t)((s_scroll + TEXT_ROWS > max_scroll)
                         ? max_scroll : s_scroll + TEXT_ROWS);
    return true;
}

bool sc_adv_active(void) { return s_active; }
void sc_adv_close(void)  { s_active = false; }

int sc_adv_levels_above(const sc_page_t *p)
{
    for (int i = (int)s_depth - 1; i >= 0; i--)
        if (s_stack[i] == p) return (int)s_depth - 1 - i;
    return -1;
}

static const sc_page_t *top(void)
{
    return s_depth ? s_stack[s_depth - 1] : NULL;
}

void sc_adv_open(const sc_page_t *home)
{
    if (!home) return;
    s_stack[0]      = home;
    s_depth         = 1;
    s_scroll        = 0;
    s_highlight     = 0;
    s_page          = 0;
    s_active        = true;

    ESP_LOGI(TAG, "adv: open '%s' depth=1 heap=%u (root)",
             home->title ? home->title : "?",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}

static void push(const sc_page_t *p)
{
    if (!p) return;
    if (s_depth >= STACK_MAX) {

        ESP_LOGW(TAG, "adv: stack full at %u, not opening '%s'", s_depth, p->title);
        return;
    }

    s_hl_save[s_depth - 1] = s_highlight;
    s_sc_save[s_depth - 1] = s_scroll;
    s_pg_save[s_depth - 1] = s_page;

    s_stack[s_depth++] = p;
    s_scroll    = 0;
    s_highlight = 0;

    ESP_LOGI(TAG, "adv: open '%s' depth=%u heap=%u",
             p->title ? p->title : "?", (unsigned)s_depth,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    s_page      = 0;
    ESP_LOGI(TAG, "adv: push '%s' (depth %u)", p->title, s_depth);
}

static bool pop_one(void)
{
    if (s_depth <= 1) {
        ESP_LOGI(TAG, "adv: back at home -> leaving adv mode");
        s_active = false;
        return false;
    }
    s_depth--;
    s_scroll    = s_sc_save[s_depth - 1];
    s_highlight = s_hl_save[s_depth - 1];
    s_page      = s_pg_save[s_depth - 1];

    {
        const sc_page_t *back_to = s_stack[s_depth - 1];
        ESP_LOGI(TAG, "adv: back to '%s' depth=%u heap=%u",
                 back_to && back_to->title ? back_to->title : "?",
                 (unsigned)s_depth,
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    }

    {
        const sc_page_t *p = top();

        if (p && p->paras) {
            uint8_t lines = text_lines(p);
            s_highlight = 0;
            if (lines <= TEXT_ROWS) s_scroll = 0;
            else if (s_scroll > (uint8_t)(lines - TEXT_ROWS))
                s_scroll = (uint8_t)(lines - TEXT_ROWS);
        } else {
        uint8_t rows = (p && !p->render_custom && p->row_count) ? p->row_count() : 0;
        if (rows && s_highlight >= rows) { s_highlight = (uint8_t)(rows - 1); }
        if (!rows) { s_highlight = 0; s_scroll = 0; }
        else scroll_to_highlight(rows);
        }
    }
    ESP_LOGI(TAG, "adv: pop -> '%s' (depth %u)", top()->title, s_depth);
    return true;
}

bool sc_adv_back(void)
{
    if (sc_tour_back()) return true;
    const sc_page_t *p = top();

    if (p && p->on_back && s_depth > 1 && p->on_back()) return true;

    return pop_one();
}

bool sc_adv_pop_to(const sc_page_t *want)
{
    if (!want) return false;

    bool found = false;
    for (uint8_t i = 0; i < s_depth; i++) if (s_stack[i] == want) found = true;
    if (!found || top() == want) return found;

    while (s_depth > 1 && top() != want) pop_one();
    return true;
}

static void draw_header(const sc_page_t *p)
{

    display_draw_title(p->title, sc_adv_playback_id() ? "REPLAY" : NULL);
}

static void render_page(void)
{
    const sc_page_t *p = top();
    if (!p) return;

    display_page_begin();
    draw_header(p);

    if (p->paras) {
        const sc_para_t *pa = NULL;
        uint8_t n = p->paras(&pa);
        uint8_t lines = text_lines(p);

        if (lines > TEXT_ROWS && s_scroll > (uint8_t)(lines - TEXT_ROWS))
            s_scroll = (uint8_t)(lines - TEXT_ROWS);
        if (lines <= TEXT_ROWS) s_scroll = 0;

        int line = 0, drawn = 0;
        int y = ROW_Y0;

        for (uint8_t i = 0; i < n && drawn < TEXT_ROWS; i++) {
            if (i) {
                if (line++ >= s_scroll) { y += TEXT_LINE_H; drawn++; }
                if (drawn >= TEXT_ROWS) break;
            }

            int have = display_wrap_count(pa[i].text, TEXT_COLS);
            int skip = (s_scroll > line) ? (s_scroll - line) : 0;
            if (skip < have) {
                int want = have - skip;
                if (want > TEXT_ROWS - drawn) want = TEXT_ROWS - drawn;
                y = display_draw_wrapped_from(UI_WIN_X, y, pa[i].text,
                                              pa[i].colour, UI_THEME_BG,
                                              TEXT_COLS, skip, want,
                                              TEXT_LINE_H);
                drawn += want;
            }
            line += have;
        }

        display_draw_scrollbar(s_scroll, TEXT_ROWS, lines);
        return;
    }

    if (p->render_custom) {
        uint8_t pages = custom_pages(p);
        if (s_page >= pages) s_page = 0;
        p->render_custom(s_page);
        return;
    }

    uint8_t rows = p->row_count ? p->row_count() : 0;

    if (!rows) {

        display_draw_empty("Nothing to show yet.", UI_THEME_MUTED);
        return;
    }

    if (s_scroll > rows) s_scroll = 0;

    for (uint8_t i = 0; i < ROWS_VISIBLE; i++) {
        uint8_t idx = (uint8_t)(s_scroll + i);
        if (idx >= rows) break;

        char     buf[40] = {0};
        uint16_t colour  = UI_THEME_INK;
        if (p->row_text) p->row_text(idx, buf, sizeof(buf), &colour);

        sc_icon_id_t ic = p->row_icon ? p->row_icon(idx) : SC_ICON_COUNT;

        display_draw_row(ROW_Y0 + i * ROW_H, buf, NULL, ic, colour,
                         idx == s_highlight);
    }

    display_draw_scrollbar(s_scroll, ROWS_VISIBLE, rows);
}

void sc_adv_render(void)
{
    g_ui_strip_h = sc_tour_strip_height();
    const sc_page_t *p = top();
    if (p && !p->render_custom && !p->paras && p->row_count) {
        uint8_t rows = p->row_count();
        if (rows && s_highlight < rows) scroll_to_highlight(rows);
    }
    render_page();
    sc_tour_draw_strip();
}

static void scroll_to_highlight(uint8_t rows)
{
    if (rows <= ROWS_VISIBLE) { s_scroll = 0; return; }

    uint8_t max_scroll = (uint8_t)(rows - ROWS_VISIBLE);
    if (s_highlight < s_scroll)                     s_scroll = s_highlight;
    else if (s_highlight >= s_scroll + ROWS_VISIBLE)
        s_scroll = (uint8_t)(s_highlight - ROWS_VISIBLE + 1);
    if (s_scroll > max_scroll) s_scroll = max_scroll;
}

bool sc_adv_next(void)
{
    if (sc_tour_card_next()) return true;
    const sc_page_t *p = top();
    if (!p) return false;

    if (p->paras) return text_advance(p);

    if (p->render_custom) {
        uint8_t pages = custom_pages(p);
        if (pages <= 1) return false;
        if (p->no_wrap && s_page + 1 >= pages) return false;
        s_page = (uint8_t)((s_page + 1) % pages);
        return true;
    }

    uint8_t rows = (!p->row_count) ? 0 : p->row_count();
    if (!rows) return false;

    s_highlight = (uint8_t)((s_highlight + 1) % rows);
    scroll_to_highlight(rows);
    return true;
}

bool sc_adv_select(void)
{
    const sc_page_t *p = top();
    if (!p) return false;

    if (p->paras) return text_advance(p);

    if (p->render_custom) {

        if (p->on_row) { push(p->on_row(0)); return true; }
        return sc_adv_next();
    }

    uint8_t rows = p->row_count ? p->row_count() : 0;
    if (!rows) return false;

    if (s_highlight >= rows) { s_highlight = 0; scroll_to_highlight(rows); }

    ESP_LOGI(TAG, "adv: sel row %u of '%s'", s_highlight, p->title);
    if (p->on_row) push(p->on_row(s_highlight));
    return true;
}

uint8_t sc_adv_page_index(void) { return s_page; }

const sc_page_t *sc_adv_top_page(void) { return top(); }

void sc_adv_set_page_index(uint8_t page)
{
    const sc_page_t *p = top();
    if (!p) return;
    uint8_t n = p->page_count ? p->page_count() : 1;
    if (!n) n = 1;
    s_page = (page < n) ? page : (uint8_t)(n - 1);
}

void sc_adv_push_page(const sc_page_t *p) { push(p); }

bool sc_adv_tap(int x, int y)
{
    ESP_LOGI(TAG, "adv: tap at (%d,%d) depth=%u", x, y, s_depth);
    if (sc_tour_strip_tap(x, y)) return true;
    const sc_page_t *p = top();
    if (!p) return false;

    if (y < HDR_H) {
        if (s_depth > 1 && x < CHEVRON_W) {
            sc_adv_back();
            return true;
        }
        return false;
    }

    if (p->on_tap && p->on_tap(x, y)) return true;

    if (p->paras) {

        return text_advance(p);
    }

    if (p->render_custom) {

        if (p->on_row) { push(p->on_row(0)); return true; }
        return sc_adv_next();
    }

    uint8_t rows = p->row_count ? p->row_count() : 0;
    if (!rows) return false;

    if (rows > ROWS_VISIBLE && x >= SBAR_HIT_X) {
        uint8_t max_scroll = (uint8_t)(rows - ROWS_VISIBLE);
        s_scroll = (s_scroll >= max_scroll)
                 ? 0 : (uint8_t)((s_scroll + ROWS_VISIBLE > max_scroll)
                                 ? max_scroll : s_scroll + ROWS_VISIBLE);

        if (s_highlight < s_scroll) s_highlight = s_scroll;
        else if (s_highlight >= s_scroll + ROWS_VISIBLE)
            s_highlight = (uint8_t)(s_scroll + ROWS_VISIBLE - 1);
        ESP_LOGI(TAG, "adv: gutter -> scroll %u/%u", s_scroll, max_scroll);
        return true;
    }

    const int rows_y1 = ROW_Y0 + ROWS_VISIBLE * ROW_H;
    if (y < ROW_Y0 || y >= rows_y1) return false;

    uint8_t slot = (uint8_t)((y - ROW_Y0) / ROW_H);
    if (slot >= ROWS_VISIBLE) return false;

    uint8_t idx = (uint8_t)(s_scroll + slot);
    if (idx >= rows) return false;

    s_highlight = idx;

    ESP_LOGI(TAG, "adv: tap row %u of '%s'", idx, p->title);
    if (p->on_row) push(p->on_row(idx));
    return true;
}
