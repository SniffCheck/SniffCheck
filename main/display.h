#pragma once

#include "driver/spi_master.h"
#include "esp_err.h"
#include "analyzer.h"
#include <stdint.h>
#include <stdbool.h>

#include "sc_profile.h"
#include "pii.h"
#include "sc_icons.h"

#define DISPLAY_W SC_UI_W
#define DISPLAY_H SC_UI_H

#if SC_HAS_TOUCH

#define ABAR_H       28
#else
#define ABAR_H       0
#endif
#define ABAR_Y       (DISPLAY_H - ABAR_H)
#define ABAR_SLOTS   3
#define ABAR_GAP     1

#define UI_SCALE  SC_UI_SCALE

#define UI_PX(v)  ((int)(((v) * SC_UI_SCALE_NUM) / SC_UI_SCALE_DEN))
#define PANEL_W   SC_PANEL_W
#define PANEL_H   SC_PANEL_H

#define UI_ICON_W  (SC_ICON_SIZE * SC_UI_SCALE_DEN / SC_UI_SCALE_NUM)

#define SC_RGB565(r, g, b) \
    ((uint16_t)((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3)))
#define RGB565BE(r, g, b) \
    ((uint16_t)((SC_RGB565(r, g, b) >> 8) | (SC_RGB565(r, g, b) << 8)))

static inline uint16_t rgb565be(uint8_t r, uint8_t g, uint8_t b)
{
    uint16_t c = ((uint16_t)(r & 0xF8) << 8)
               | ((uint16_t)(g & 0xFC) << 3)
               | (b >> 3);
    return (uint16_t)((c >> 8) | (c << 8));
}

#define COLOR_BLACK  0x0000u

#define SC_RGB565_NEARBLACK  RGB565BE(8, 8, 8)
#define COLOR_NEARBLACK  rgb565be(8, 8, 8)
#define COLOR_WHITE  0xFFFFu
#define COLOR_RED    0x00F8u
#define COLOR_GREEN  0xE007u
#define COLOR_BLUE   0x1F00u
#define COLOR_NAVY   0x1000u
#define COLOR_AMBER  0x00FDu
#define COLOR_ORANGE 0x60FBu
#define COLOR_YELLOW 0xA0FEu

#define COLOR_SAFE    rgb565be(0x00, 0xC8, 0x53)
#define COLOR_OK      rgb565be(0xFF, 0xD6, 0x00)
#define COLOR_CAUTION rgb565be(0xFF, 0x6D, 0x00)
#define COLOR_DANGER  rgb565be(0xD5, 0x00, 0x00)
#define COLOR_PURPLE  rgb565be(0x8B, 0x00, 0x8B)
#define COLOR_HEADER  rgb565be(0x40, 0xC4, 0xF6)

typedef enum {
    UIT_PAGE = 0, UIT_BG, UIT_PANEL_ALT, UIT_LINE, UIT_INK, UIT_MUTED,
    UIT_ACCENT, UIT_ACCENT2, UIT_SHADOW, UIT_DEAD, UIT_TITLE, UIT_DIVIDER,
    UIT_WIFI, UIT_BLE, UIT_TRACK, UIT_DRONE,
    UIT_SAFE, UIT_OK, UIT_CAUTION, UIT_AVOID, UIT_ONACC,
    UIT_NUM,
    UIT_COUNT
} ui_theme_slot_t;

typedef enum {
    UI_THEME_LIGHT = 0, UI_THEME_DARK = 1, UI_THEME_MIDNIGHT = 2,
    UI_THEME_CONTRAST = 3, UI_THEME_CONTRAST_DARK = 4, UI_THEME_MODES
} ui_theme_mode_t;

extern const uint16_t *g_ui_theme;

#define UI_THEME_PAGE        (g_ui_theme[UIT_PAGE])
#define UI_THEME_BG          (g_ui_theme[UIT_BG])
#define UI_THEME_PANEL_ALT   (g_ui_theme[UIT_PANEL_ALT])
#define UI_THEME_LINE        (g_ui_theme[UIT_LINE])
#define UI_THEME_INK         (g_ui_theme[UIT_INK])
#define UI_THEME_MUTED       (g_ui_theme[UIT_MUTED])
#define UI_THEME_ACCENT      (g_ui_theme[UIT_ACCENT])
#define UI_THEME_ACCENT2     (g_ui_theme[UIT_ACCENT2])
#define UI_THEME_SHADOW      (g_ui_theme[UIT_SHADOW])
#define UI_THEME_DEAD        (g_ui_theme[UIT_DEAD])
#define UI_THEME_TITLE       (g_ui_theme[UIT_TITLE])
#define UI_THEME_DIVIDER     (g_ui_theme[UIT_DIVIDER])
#define UI_THEME_WIFI        (g_ui_theme[UIT_WIFI])
#define UI_THEME_BLE         (g_ui_theme[UIT_BLE])
#define UI_THEME_TRACK       (g_ui_theme[UIT_TRACK])
#define UI_THEME_DRONE       (g_ui_theme[UIT_DRONE])
#define UI_THEME_SAFE        (g_ui_theme[UIT_SAFE])
#define UI_THEME_OK          (g_ui_theme[UIT_OK])
#define UI_THEME_CAUTION     (g_ui_theme[UIT_CAUTION])
#define UI_THEME_AVOID       (g_ui_theme[UIT_AVOID])

#define UI_THEME_ONACC       (g_ui_theme[UIT_ONACC])

#define UI_THEME_NUM         (g_ui_theme[UIT_NUM])

#if SC_PANEL_LARGE
#define UI_THEME_COUNT   UI_THEME_MODES
#else
#define UI_THEME_COUNT   1
#endif

void            display_theme_set(ui_theme_mode_t mode);
ui_theme_mode_t display_theme_get(void);
const char     *display_theme_name(ui_theme_mode_t mode);

esp_err_t display_init(spi_host_device_t host);
void      display_set_brightness_percent(uint8_t percent);

void      display_set_post_blit_cb(void (*cb)(void));

esp_err_t display_bus_init(void);
void      display_bus_lock(void);
void      display_bus_unlock(void);

void      display_flush(void);

void      display_clear(uint16_t color_be);
void      display_fill_rect(int x, int y, int w, int h, uint16_t color_be);

void      display_draw_image(int x, int y, int w, int h, const uint16_t *pixels);

void      display_draw_image_masked(int x, int y, int w, int h,
                                    const uint16_t *pixels, const uint8_t *mask);

void      display_draw_image_masked_scaled(int x, int y, int w, int h,
                                           const uint16_t *pixels,
                                           const uint8_t *mask, int scale);

void      display_blit_brand(int y);
void      display_blit_sitting(int y);
void      display_blit_verdict(int y, uint8_t verdict);

void      display_blit_verdict_scaled(int y, uint8_t verdict, int scale);

void      display_blit_verdict_lg(int y, uint8_t verdict);

#define CARD_X       2
#define CARD_Y       2
#define CARD_SHADOW  0
#define CARD_W       (DISPLAY_W - CARD_X * 2)
#define CARD_H       (ABAR_Y - CARD_Y - 2)

#define TITLE_H      14
#define TITLE_Y      (CARD_Y + 1)

#define SBAR_W       12
#define SBAR_X       (CARD_X + CARD_W - SBAR_W - 2)

extern int g_ui_strip_h;
#if SC_PANEL_LARGE
#define UI_WIN_X     (CARD_X + 2)
#define UI_WIN_Y     (TITLE_Y + TITLE_H + 1)
#define UI_WIN_W     (SBAR_X - UI_WIN_X)

#define UI_WIN_H     (CARD_Y + CARD_H - 1 - UI_WIN_Y - g_ui_strip_h)
#else
#define UI_WIN_X     0
#define UI_WIN_Y     0
#define UI_WIN_W     DISPLAY_W
#define UI_WIN_H     DISPLAY_H
#endif
#define UI_WIN_X1    (UI_WIN_X + UI_WIN_W)
#define UI_WIN_Y1    (UI_WIN_Y + UI_WIN_H)
#define UI_WIN_COLS  (UI_WIN_W / 6)
#define UI_WIN_ROWS  (UI_WIN_H / 8)

void display_page_begin_bare(void);

void display_draw_title(const char *title, const char *badge);

void display_draw_row(int y, const char *label, const char *value,
                      sc_icon_id_t icon, uint16_t colour, bool focus);

void display_draw_row_v(int y, const char *label, const char *value,
                        sc_icon_id_t icon, uint16_t colour, uint16_t vcolour,
                        bool focus);

void display_draw_scrollbar(int first_visible, int visible, int total);

#define UI_WIN_ROWS_N  (UI_WIN_H / UI_ROW_H)

#define UI_ROW_H     14

void display_page_begin(void);

const char *display_clock_text(void);
void display_sleep_screen(const char *clock, const char *l1, const char *l2, const char *l3);
void display_title_clock(void);

void display_set_battery(int pct);

void display_glass_release(void);

void display_set_redact(bool on, size_t (*fn)(const char *p));
bool display_redact_on(void);

int display_fit_cols(char *buf, size_t buflen, int cols);
int display_draw_wrapped(int x, int y, const char *text,
                         uint16_t fg, uint16_t bg,
                         int cols, int max_rows, int line_h);

int display_wrap_count(const char *text, int cols);
int display_draw_wrapped_from(int x, int y, const char *text,
                              uint16_t fg, uint16_t bg,
                              int cols, int first, int max_rows, int line_h);

#define UI_COLS_FROM(x)  ((UI_WIN_X1 - (x)) / 6)

#ifndef UI_FINE_SCALE
#define UI_FINE_SCALE    2
#endif

#if SC_UI_SCALE_DEN != 1
#define UI_FINE_NUM      SC_UI_SCALE_NUM
#define UI_FINE_DEN      SC_UI_SCALE_DEN
#else
#define UI_FINE_NUM      UI_FINE_SCALE
#define UI_FINE_DEN      1
#endif
#ifndef UI_FINE_LEAD
#define UI_FINE_LEAD     4
#endif

#define UI_FINE_CHAR_W   (6 * UI_FINE_NUM / UI_FINE_DEN)
#define UI_FINE_GLYPH_H  (7 * UI_FINE_NUM / UI_FINE_DEN)
#define UI_FINE_ROW_H    (UI_FINE_GLYPH_H + UI_FINE_LEAD)
#define UI_FINE_COLS     (UI_PX(UI_WIN_W) / UI_FINE_CHAR_W)
#define UI_FINE_ROWS     (UI_PX(UI_WIN_H) / UI_FINE_ROW_H)

#define UI_FINE_COLS_FROM_PX(px)  ((UI_PX(UI_WIN_X1) - (px)) / UI_FINE_CHAR_W)

void display_draw_string_fine(int px, int py, const char *str,
                              uint16_t fg, uint16_t bg, bool opaque);

void display_draw_centered_flow(int x, int w, int y, const char *str,
                                uint16_t fg, uint16_t bg);

#define UI_CARD_LABEL_COLS  9
#define UI_CARD_TOP         UI_PX(UI_WIN_Y + 2)
#define UI_CARD_BOTTOM      UI_PX(UI_WIN_Y1)

int display_draw_card_row(int py, const char *label, const char *value,
                          uint16_t lcolour, uint16_t vcolour);

int display_draw_card_line(int py, const char *text, uint16_t colour);

void display_draw_empty(const char *msg, uint16_t colour);

const char *display_auth_word(wifi_auth_mode_t a);

uint16_t display_pii_colour(ssid_category_t cat);

bool display_card_overflowed(void);

void display_card_overflow_note(void);

void sc_abar_draw(const char *slot0, const char *slot1, const char *slot2);

void display_draw_icon(int x, int y, sc_icon_id_t id, uint16_t fg);

void display_draw_string(int x, int y, const char *str,
                         uint16_t fg, uint16_t bg, uint8_t scale);

void display_logo_frame(int frame);
void display_splash(void);

void display_splash_credit(void);

void display_splash_credit2(void);

void display_advisor_scanning(void);
void display_advisor_scanning_wifi(void);
void display_advisor_scanning_ble(void);
void display_advisor_scoring_results(uint16_t n_nets, uint16_t n_ble);

void display_walk_screen(const char *pup_name, uint32_t duration_sec,
                         uint16_t wifi, uint16_t ble, bool ending);

void display_scan_stage_static(const char *subject);
void display_scan_stage_subject(const char *subject);
void display_scan_walk_frame(int x, bool facing_left, int frame);

int  display_sniff_lanes(void);
void display_sniff_frame(int lane, int x, bool facing_left, int frame);
void display_sniff_clear_lane(int lane);
void display_keep_for_hop(void);
void display_keep_undo(void);
int  display_scan_walk_x_min(void);
int  display_scan_walk_x_max(void);

void display_score_dig_frame(int frame);
void display_advisor_summary(uint16_t n_nets, uint16_t n_ble,
                             uint8_t n_2g, uint8_t n_5g,
                             const ap_score_t *best);
void display_advisor_recommend(const ap_score_t *ap, uint8_t rank,
                               uint16_t n_nets, uint8_t n_2g,
                               uint8_t n_5g, uint16_t n_ble);
void display_advisor_no_safe(uint16_t n_nets, uint8_t n_2g,
                             uint8_t n_5g, uint16_t n_ble);

#include "vetter.h"
#include "ble_scanner.h"

uint8_t display_details_wifi_lite(const ap_score_t *ap,
                                  const vetter_result_t *v,
                                  uint8_t page_idx);

uint8_t display_details_wifi_adv (const ap_score_t *ap,
                                  const vetter_result_t *v,
                                  const ble_results_t *ble,
                                  uint8_t page_idx);
uint8_t display_details_ble_lite (const ble_device_t *d, uint8_t page_idx);

uint8_t display_details_ble_adv  (const ble_device_t *d,
                                  const ap_score_t *scores, uint16_t count,
                                  uint8_t page_idx);

void display_details_chrome(const char *title, uint8_t page_idx, uint8_t page_total);

void display_details_chrome_footer(const char *title, uint8_t page_idx,
                                   uint8_t page_total, const char *footer);

void display_details_set_replay(bool replay);

void display_details_chrome_actions(const char *title, uint8_t page_idx,
                                    uint8_t page_total,
                                    const char *act1, const char *act2);
