#include "sc_tour.h"
#include "sc_nvs.h"

#include "canary_keypad.h"
#include "display.h"
#include "nvs.h"
#include "esp_log.h"
#include "sc_views.h"
#include "sniffcheck_safe_lg.h"
#include "virtual_pup.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "sc_tour";

#define TOUR_NS   "sctour"
#define TOUR_KEY  "done"

const sc_page_t *sc_adv_tour_open(uint8_t what);
enum {
    OPEN_WIFI = 3, OPEN_BLE = 4, OPEN_PRIVACY = 5, OPEN_CLUSTERS = 6,
    OPEN_PLACES = 7, OPEN_LIGHTS = 13, DO_SCAN = 14, OPEN_CANARY = 18,
    OPEN_THEME = 19,
};

extern const char *sc_adv_tz_label(void);
extern void        sc_adv_cycle_tz(void);
extern const char *sc_adv_boot_scan_label(void);
extern void        sc_adv_toggle_boot_scan(void);
extern const char *sc_adv_sleep_label(void);
extern void        sc_adv_toggle_sleep(void);
extern sc_view_data_t sc_adv_view_data(void);
extern void        sc_adv_tour_finished(void);

static bool    s_on;
static uint8_t s_step;
static bool    s_did;
static bool    s_done;
static bool    s_scanned;

static const sc_page_t page_tour;

static uint8_t three_rows(void) { return 3; }

static void buttons_text(uint8_t i, char *buf, uint8_t len, uint16_t *c)
{
    static const char *const r[] = { "Sit", "Stay", "Good dog" };
    (void)c;
    snprintf(buf, len, "%s", r[i % 3]);
}
static const sc_page_t *buttons_tap(uint8_t i)
{
    if (i == 2) sc_tour_did_it();
    return NULL;
}
static const sc_page_t page_buttons = {
    .title = "THE BUTTONS", .row_count = three_rows,
    .row_text = buttons_text, .on_row = buttons_tap,
};

static void setup_text(uint8_t i, char *buf, uint8_t len, uint16_t *c)
{
    (void)c;
    if (i == 0)      snprintf(buf, len, "Time zone  %s", sc_adv_tz_label());
    else if (i == 1) snprintf(buf, len, "Boot scan  %s", sc_adv_boot_scan_label());
    else             snprintf(buf, len, "Sleep screen %s", sc_adv_sleep_label());
}
static const sc_page_t *setup_tap(uint8_t i)
{
    if (i == 0)      sc_adv_cycle_tz();
    else if (i == 1) sc_adv_toggle_boot_scan();
    else             sc_adv_toggle_sleep();
    sc_tour_did_it();
    return NULL;
}
static const sc_page_t page_setup = {
    .title = "YOUR SETUP", .row_count = three_rows,
    .row_text = setup_text, .on_row = setup_tap,
};

static uint8_t scan_rows(void) { return s_scanned ? 3 : 1; }
static void scan_text(uint8_t i, char *buf, uint8_t len, uint16_t *c)
{
    sc_view_data_t d = sc_adv_view_data();
    if (i == 0)      snprintf(buf, len, "%s", s_scanned ? "Scan again" : "Start a short scan");
    else if (i == 1) snprintf(buf, len, "Networks   %u", (unsigned)d.score_count);
    else             snprintf(buf, len, "Bluetooth  %u", d.ble ? (unsigned)d.ble->count : 0u);
    if (i) *c = UI_THEME_NUM;
}
static const sc_page_t *scan_tap(uint8_t i)
{
    return i == 0 ? sc_adv_tour_open(DO_SCAN) : NULL;
}
static const sc_page_t page_scan = {
    .title = "FIRST SNIFF", .row_count = scan_rows,
    .row_text = scan_text, .on_row = scan_tap,
};

static void name_commit(const char *name)
{
    virtual_pup_set_name(name);
    sc_tour_did_it();
}

static const sc_page_t *o_buttons(void)  { return &page_buttons; }
static const sc_page_t *o_theme(void)    { return sc_adv_tour_open(OPEN_THEME); }
static const sc_page_t *o_lights(void)   { return sc_adv_tour_open(OPEN_LIGHTS); }
static const sc_page_t *o_setup(void)    { return &page_setup; }
static const sc_page_t *o_name(void)     { return keypad_open_text("NAME YOUR PUP", 12, name_commit); }
static const sc_page_t *o_scan(void)     { return &page_scan; }
static const sc_page_t *o_wifi(void)     { return sc_adv_tour_open(OPEN_WIFI); }
static const sc_page_t *o_ble(void)      { return sc_adv_tour_open(OPEN_BLE); }
static const sc_page_t *o_clusters(void) { return sc_adv_tour_open(OPEN_CLUSTERS); }
static const sc_page_t *o_privacy(void)  { return sc_adv_tour_open(OPEN_PRIVACY); }
static const sc_page_t *o_places(void)   { return sc_adv_tour_open(OPEN_PLACES); }
static const sc_page_t *o_canary(void)   { return sc_adv_tour_open(OPEN_CANARY); }

typedef struct {
    const sc_page_t *(*open)(void);
    bool        look;
    const char *title;
    const char *text;
    const char *did;
} step_t;

static const step_t k_steps[] = {
    { NULL, false, "WELCOME",
      "This is SniffCheck. It listens to the radio around you and shows you "
      "what it heard.\n"
      "The goal is simple: learn a little and stay safe.\n"
      "Let's set it up together. It takes about two minutes.", NULL },

    { o_buttons, false, NULL,
      "Press Next to move down to Good dog, then Sel to pick it.",
      "That's it. You can also just tap a row. Back goes back." },

    { o_theme, false, NULL,
      "Pick a theme. Tap one to try it on.",
      "Try them all and keep the one you read best." },

    { o_lights, false, NULL,
      "Set the screen brightness and the status light.",
      "Saved. This is under Settings, Lights." },

    { o_setup, false, NULL,
      "Tap a row to change it. Boot scan is what it does at power on.",
      "Saved. It's all in Settings if you change your mind." },

    { o_name, false, NULL,
      "This is your pup's name. Type a new one and tap OK.", NULL },

    { o_scan, false, NULL,
      "Time to sniff. Start a short scan. It takes about ten seconds.",
      "Good sniffing. Next, see what it found." },

    { o_wifi, true, NULL,
      "The networks near you. Tap one to open it.",
      "Next turns its pages: who made it, how safe it is. Back comes out." },

    { o_ble, true, NULL,
      "Bluetooth devices near you. Tap one to see what it is.",
      "Maker, type, and whether it can be followed around." },

    { o_clusters, true, NULL,
      "Radios that belong together are grouped. Open a group.",
      "Every group says how sure it is." },

    { o_privacy, true, NULL,
      "What devices give away about their owners. Tap Probe names.",
      "Every count opens the list behind it." },

    { o_places, false, NULL,
      "It can learn a place and know it again. Learn Env on the main menu "
      "starts that.", NULL },

    { o_canary, false, NULL,
      "The Canary tests a network you pick. It is the one part that joins "
      "one, and it's off until you arm it.", NULL },

    { NULL, false, "ON YOUR PHONE",
      "Everything here opens in a browser too.\n"
      "Settings, Launch AP starts its own WiFi. Scan the code with your "
      "phone, join, and open the page to search, export and see the charts.",
      NULL },

    { NULL, false, "GOOD DOG",
      "That's everything.\n"
      "What it hears stays on this device and its card. No account, no "
      "cloud.\n"
      "Run this again from Settings, Walkthrough.", NULL },
};
#define STEPS ((uint8_t)(sizeof(k_steps) / sizeof(k_steps[0])))

void sc_tour_init(void)
{
    s_done = false;
    nvs_handle_t h;
    if (sc_nvs_open(TOUR_NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t v = 0;
    if (nvs_get_u8(h, TOUR_KEY, &v) == ESP_OK) s_done = (v != 0);
    nvs_close(h);
}

bool sc_tour_done(void) { return s_done; }

static void save_done(bool done)
{
    s_done = done;
    nvs_handle_t h;
    if (sc_nvs_open(TOUR_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_u8(h, TOUR_KEY, done ? 1 : 0);
    nvs_commit(h);
    nvs_close(h);
}

void sc_tour_reset(void) { save_done(false); }

static int level(void)
{
    if (!s_on || !sc_adv_active()) return -1;
    return sc_adv_levels_above(&page_tour);
}

bool sc_tour_showing(void) { return level() >= 0; }
void sc_tour_did_it(void)  { if (s_on) s_did = true; }

void sc_tour_scan_done(void)
{
    s_scanned = true;
    s_did = true;
}

static void unwind(void)
{
    s_on = false;
    for (int i = 0; i < 8 && sc_adv_levels_above(&page_tour) > 1; i++) sc_adv_back();
    sc_adv_pop_to(&page_tour);
    s_on = true;
}

static void finish(const char *how)
{
    unwind();
    s_on = false;
    if (!s_done) save_done(true);
    ESP_LOGI(TAG, "walkthrough %s", how);
    sc_adv_tour_finished();
}

static void go(int step)
{
    if (step >= STEPS) { finish("finished"); return; }

    unwind();

    s_step = (uint8_t)step;
    s_did  = false;
    ESP_LOGI(TAG, "step %u/%u", (unsigned)(s_step + 1), (unsigned)STEPS);
    if (k_steps[s_step].open) sc_adv_push_page(k_steps[s_step].open());
}

bool sc_tour_card_next(void)
{
    if (level() != 0) return false;
    go(s_step + 1);
    return true;
}

bool sc_tour_back(void)
{
    int l = level();
    if (l < 0 || l > 1 || s_step == 0) return false;
    go(s_step - 1);
    return true;
}

#define LINE_H     9
#define STRIP_X    (CARD_X + 1)
#define STRIP_W    (CARD_W - 2)
#define STRIP_COLS ((STRIP_W - 4) / 6)
#define STRIP_ROWS 5
#define BTN_H      14
#define SKIP_W     34
#define CONT_W     58

static const char *strip_text(void)
{
    static char buf[96];
    const step_t *st = &k_steps[s_step];
    if (!st->open) return NULL;

    if (st->open == o_name) {
        snprintf(buf, sizeof(buf), s_did ? "Good to meet you, %s."
                 : "Your pup is called %s. Type a new name and tap OK, or keep it.",
                 virtual_pup_name());
        return buf;
    }
    return (s_did && st->did) ? st->did : st->text;
}

static int strip_lines(void)
{
    const char *t = strip_text();
    int n = t ? display_wrap_count(t, STRIP_COLS) : 0;
    return n > STRIP_ROWS ? STRIP_ROWS : n;
}

int sc_tour_strip_height(void)
{
    int l = level();
    if (l < 0) return 0;
    if (l > 1 && k_steps[s_step].look) s_did = true;
    return 3 + strip_lines() * LINE_H + BTN_H + 2;
}

static void strip_button(int x, int y, int w, const char *label,
                         uint16_t face, uint16_t ink)
{
    display_fill_rect(x, y, w, BTN_H, UI_THEME_LINE);
    display_fill_rect(x + 1, y + 1, w - 2, BTN_H - 2, face);
    display_draw_string(x + (w - (int)strlen(label) * 6 + 1) / 2, y + 4,
                        label, ink, face, 1);
}

void sc_tour_draw_strip(void)
{
    if (level() < 0) return;

    const int y0 = UI_WIN_Y1;
    display_fill_rect(STRIP_X, y0, STRIP_W, g_ui_strip_h, UI_THEME_PANEL_ALT);
    display_fill_rect(STRIP_X, y0, STRIP_W, 1, UI_THEME_LINE);

    int lines = strip_lines();
    if (lines)
        display_draw_wrapped_from(STRIP_X + 2, y0 + 3, strip_text(),
                                  UI_THEME_INK, UI_THEME_PANEL_ALT,
                                  STRIP_COLS, 0, lines, LINE_H);

    const int by = y0 + g_ui_strip_h - BTN_H - 1;
    if (s_step + 1 < STEPS)
        strip_button(STRIP_X + 1, by, SKIP_W, "Skip", UI_THEME_PANEL_ALT, UI_THEME_INK);

    char pos[10];
    snprintf(pos, sizeof(pos), "%u/%u", (unsigned)(s_step + 1), (unsigned)STEPS);
    const int mid0 = STRIP_X + 1 + SKIP_W, mid1 = STRIP_X + STRIP_W - 1 - CONT_W;
    display_draw_string(mid0 + (mid1 - mid0 - (int)strlen(pos) * 6) / 2, by + 4,
                        pos, UI_THEME_MUTED, UI_THEME_PANEL_ALT, 1);

    const step_t *st = &k_steps[s_step];
    bool ready = s_did || !st->open || (!st->did && st->open != o_name);
    strip_button(mid1, by, CONT_W, s_step + 1 >= STEPS ? "Finish" : "Continue",
                 ready ? UI_THEME_ACCENT : UI_THEME_PANEL_ALT,
                 ready ? UI_THEME_ONACC : UI_THEME_INK);
}

bool sc_tour_strip_tap(int x, int y)
{
    if (level() < 0 || g_ui_strip_h <= 0) return false;
    if (y < UI_WIN_Y1 || y >= UI_WIN_Y1 + g_ui_strip_h) return false;

    if (y >= UI_WIN_Y1 + g_ui_strip_h - BTN_H - 4) {
        if (x < STRIP_X + SKIP_W + 6) { if (s_step + 1 < STEPS) finish("skipped"); }
        else if (x >= STRIP_X + STRIP_W - CONT_W - 6)    go(s_step + 1);
    }
    return true;
}

static void tour_render(uint8_t page)
{
    (void)page;
    const step_t *st = &k_steps[s_step];
    const char *text = st->text;

    display_page_begin();
    display_draw_title(st->title ? st->title : "WALKTHROUGH", NULL);

    int y = UI_WIN_Y + 2;
    int cols = UI_COLS_FROM(UI_WIN_X);
    int rows = display_wrap_count(text, cols);
#if SC_PANEL_LARGE

    if (y + SNIFFCHECK_SAFE_LG_H + 4 + rows * LINE_H <= UI_WIN_Y1) {
        display_blit_verdict_lg(y, VERDICT_GREEN);
        y += SNIFFCHECK_SAFE_LG_H + 4;
    }
#endif
    int fit = (UI_WIN_Y1 - y) / LINE_H;
    display_draw_wrapped_from(UI_WIN_X, y, text, UI_THEME_INK, UI_THEME_BG,
                              cols, 0, rows < fit ? rows : fit, LINE_H);
}

static const sc_page_t *tour_row(uint8_t idx)
{
    (void)idx;
    sc_tour_card_next();
    return NULL;
}

static const sc_page_t page_tour = {
    .title         = "WALKTHROUGH",
    .render_custom = tour_render,
    .on_row        = tour_row,
    .no_wrap       = true,
};

const sc_page_t *sc_tour_page(void)
{
    s_on      = true;
    s_step    = 0;
    s_did     = false;
    s_scanned = false;
    return &page_tour;
}
