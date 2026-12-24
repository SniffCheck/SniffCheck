#include "canary_keypad.h"
#include "canary.h"
#include "display.h"
#include "sc_adv_ui.h"
#include "esp_attr.h"
#include "esp_log.h"
#include <string.h>

static const char *TAG = "canary_kp";

#define KP_MAX      63
#define KP_COLS     10
#define KP_ROWS      4

static const char *const KP_PAGES[4][3] = {
    { "qwertyuiop", "asdfghjkl",  "zxcvbnm"    },
    { "QWERTYUIOP", "ASDFGHJKL",  "ZXCVBNM"    },
    { "1234567890", "-_=+[]{}()", "@#$%^&*!?"  },
    { "~`'\";:,.<>", "/\\|", ""               },
};
static const char *const KP_PAGE_NAME[4] = { "abc", "ABC", "123", "sym" };

static char    s_buf[KP_MAX + 1];
static uint8_t s_len;
static bool    s_reveal;
static bool    s_committed;

static void  (*s_text_cb)(const char *);
static const char *s_text_title;
static uint8_t     s_text_max;

#define KP_PAGE()   (sc_adv_page_index() & 3)

#define KP_FIELD_H   12
#define KP_GRID_Y    (UI_WIN_Y + KP_FIELD_H + 2)
#define KP_GRID_H    (UI_WIN_Y + UI_WIN_H - KP_GRID_Y)
#define KP_KEY_W     (UI_WIN_W / KP_COLS)
#define KP_KEY_H     (KP_GRID_H / KP_ROWS)

static void wipe(void)
{
    volatile char *p = (volatile char *)s_buf;
    for (size_t i = 0; i < sizeof(s_buf); i++) p[i] = 0;
    s_len = 0;
}

void canary_keypad_reset(void)
{
    wipe();
    s_reveal = false;
    s_committed = false;
}

bool canary_keypad_committed(void) { return s_committed; }

static void kp_render(uint8_t page)
{
    (void)page;
    display_page_begin();
    const uint8_t pg = KP_PAGE();
    display_details_chrome_actions(s_text_cb ? s_text_title : "PASSWORD", pg, 4,
                                   KP_PAGE_NAME[(pg + 1) & 3], "Back");

    char shown[KP_MAX + 1];
    if (s_reveal || s_text_cb) {
        memcpy(shown, s_buf, s_len);
    } else {
        for (uint8_t i = 0; i < s_len; i++) shown[i] = '*';
    }
    shown[s_len] = '\0';
    display_draw_string(UI_WIN_X, UI_WIN_Y, s_len ? shown : s_text_cb ? "type a name" : "enter password",
                        s_len ? UI_THEME_INK : UI_THEME_MUTED, UI_THEME_BG, 1);

    for (uint8_t r = 0; r < 3; r++) {
        const char *row = KP_PAGES[pg][r];
        size_t n = strlen(row);
        for (size_t c = 0; c < n && c < KP_COLS; c++) {
            char k[2] = { row[c], 0 };
            int x = UI_WIN_X + (int)c * KP_KEY_W;
            int y = KP_GRID_Y + r * KP_KEY_H;
            display_draw_string(x + 1, y + 1, k, UI_THEME_INK, UI_THEME_BG, 1);
        }
    }

    int cy = KP_GRID_Y + 3 * KP_KEY_H;
    display_draw_string(UI_WIN_X,                cy + 1, KP_PAGE_NAME[(pg + 1) & 3],
                        COLOR_SAFE, UI_THEME_BG, 1);
    display_draw_string(UI_WIN_X + KP_KEY_W * 2, cy + 1, "del",
                        UI_THEME_INK, UI_THEME_BG, 1);
    display_draw_string(UI_WIN_X + KP_KEY_W * 4, cy + 1, "spc",
                        UI_THEME_INK, UI_THEME_BG, 1);
    display_draw_string(UI_WIN_X + KP_KEY_W * 6, cy + 1,
                        s_text_cb ? "" : s_reveal ? "hide" : "show",
                        UI_THEME_MUTED, UI_THEME_BG, 1);
    display_draw_string(UI_WIN_X + KP_KEY_W * 8, cy + 1, "OK",
                        s_len ? COLOR_SAFE : UI_THEME_MUTED, UI_THEME_BG, 1);
}

static void put(char c)
{
    if (s_len >= (s_text_cb ? s_text_max : KP_MAX)) return;

    if (s_text_cb && s_len == 0 && c >= 'a' && c <= 'z') c = (char)(c - 32);
    s_buf[s_len++] = c;
    s_buf[s_len] = '\0';
}

static bool kp_tap(int x, int y)
{

    if (x < UI_WIN_X || x >= UI_WIN_X + KP_COLS * KP_KEY_W) return false;

    if (y < KP_GRID_Y) {

        if (y >= UI_WIN_Y) { s_reveal = !s_reveal; return true; }
        return false;
    }

    if (y >= KP_GRID_Y + KP_ROWS * KP_KEY_H) return false;

    int col = (x - UI_WIN_X) / (KP_KEY_W ? KP_KEY_W : 1);
    int row = (y - KP_GRID_Y) / (KP_KEY_H ? KP_KEY_H : 1);

    if (row >= 0 && row < 3) {
        const char *r = KP_PAGES[KP_PAGE()][row];
        size_t n = strlen(r);
        if ((size_t)col < n) put(r[col]);
        return true;
    }

    if (col < 2)      { sc_adv_next(); }
    else if (col < 4) { if (s_len) { s_len--; s_buf[s_len] = '\0'; } }
    else if (col < 6) { put(' '); }
    else if (col < 8) { s_reveal = !s_reveal; }
    else {
        if (s_len && s_text_cb) {
            s_text_cb(s_buf);
            wipe();
        } else if (s_len) {

            if (canary_set_credential(s_buf) == ESP_OK) {
                s_committed = true;
                ESP_LOGI(TAG, "password entered");
            }
            wipe();
        }
    }
    return true;
}

static uint8_t kp_pages(void) { return 4; }

static const sc_page_t page_keypad = {
    .title         = "PASSWORD",
    .render_custom = kp_render,
    .page_count    = kp_pages,
    .on_tap        = kp_tap,

};

const sc_page_t *canary_keypad_open(void)
{

    canary_keypad_reset();
    s_text_cb = NULL;
    return &page_keypad;
}

const sc_page_t *keypad_open_text(const char *title, uint8_t max,
                                  void (*commit)(const char *text))
{
    canary_keypad_reset();
    s_text_cb    = commit;
    s_text_title = title;
    s_text_max   = max < KP_MAX ? max : KP_MAX;
    return &page_keypad;
}
