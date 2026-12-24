#include "sc_plat_sniff.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "esp_random.h"
#include "esp_timer.h"
#include "lcd.h"
#include "sc_plat.h"
#include "font5x7.h"
#include "sniffcheck_sniff_l1.h"
#include "sniffcheck_sniff_l2.h"
#include "sniffcheck_sniff_r1.h"
#include "sniffcheck_sniff_r2.h"

#define L_W 160
#define L_H 213
#define PX(v) ((int)(((v) * 3) / 2))
#define LOG(p) (((p) * 2 + 1) / 3)

static const int16_t k_lane_y[] = { 0, 38, 138, 176 };
#define LANES    4
#define WALK_H   36
#define T1       78
#define T2       96
#define T3       116
#define T4       126
#define WALK_XMIN (-75)
#define WALK_XMAX (L_W - 25)
#define STEP     6
#define FRAME_US 160000

#define C_BG    0x0000u
#define C_HEAD  SCP_RGB(0x40, 0xC4, 0xF6)
#define C_SUBJ  SCP_RGB(0x00, 0xFF, 0x00)
#define C_WAIT  SCP_RGB(160, 160, 160)
#define C_NOTE  SCP_RGB(110, 110, 110)

typedef uint16_t (*pix_fn)(int lx, int ly, const void *ctx);

static void render(int ly0, int lh, pix_fn fn, const void *ctx)
{
    int py0 = PX(ly0), py1 = PX(ly0 + lh);
    if (py1 > LCD_H) py1 = LCD_H;
    static int16_t lx_of[LCD_W];
    static bool lx_ready;
    if (!lx_ready) { for (int p = 0; p < LCD_W; p++) lx_of[p] = (int16_t)LOG(p); lx_ready = true; }
    for (int y = py0; y < py1; y += LCD_STRIP_ROWS) {
        int rows = py1 - y < LCD_STRIP_ROWS ? py1 - y : LCD_STRIP_ROWS;
        uint16_t *buf = lcd_strip(LCD_W, rows);
        if (!buf) return;
        for (int r = 0; r < rows; r++) {
            int ly = LOG(y + r);
            for (int p = 0; p < LCD_W; p++) buf[r * LCD_W + p] = fn(lx_of[p], ly, ctx);
        }
        lcd_strip_push(0, y, LCD_W, rows);
    }
}

typedef struct {
    const char *s;
    int len, x0, y0, scale;
    uint16_t fg;
} line_t;

static uint16_t line_px(int lx, int ly, const void *ctx)
{
    const line_t *l = ctx;
    int dx = lx - l->x0, dy = ly - l->y0;
    if (dx < 0 || dy < 0 || dy >= 7 * l->scale) return C_BG;
    int cell = 6 * l->scale, i = dx / cell;
    if (i >= l->len) return C_BG;
    int col = (dx % cell) / l->scale, row = dy / l->scale;
    if (col >= 5) return C_BG;
    unsigned c = (unsigned char)l->s[i];
    const uint8_t *g = k_font5x7[(c >= 0x20 && c <= 0x7E) ? c - 0x20 : '?' - 0x20];
    return (g[col] >> row) & 1 ? l->fg : C_BG;
}

static void draw_line(int ly, const char *s, int scale, uint16_t fg)
{
    line_t l = { .s = s ? s : "", .scale = scale, .fg = fg, .y0 = ly };
    l.len = (int)strlen(l.s);
    int cols = L_W / (6 * scale);
    if (l.len > cols) l.len = cols;
    l.x0 = (L_W - l.len * 6 * scale) / 2;
    if (l.x0 < 0) l.x0 = 0;
    render(ly, 8 * scale, line_px, &l);
}

typedef struct { int x, y; const uint16_t *px; const uint8_t *mask; } dog_t;

static uint16_t dog_px(int lx, int ly, const void *ctx)
{
    const dog_t *d = ctx;
    int sx = lx - d->x, sy = ly - d->y;
    if (sx < 0 || sx >= SNIFFCHECK_SNIFF_R1_W || sy < 0 || sy >= WALK_H) return C_BG;
    int i = sy * SNIFFCHECK_SNIFF_R1_W + sx;
    return (d->mask[i >> 3] >> (7 - (i & 7))) & 1 ? d->px[i] : C_BG;
}

static int  s_x, s_dir = 1, s_frame, s_lane, s_lane_n;
static int64_t s_next;
static char s_subj[24], s_note[40];

static void draw_dog(void)
{
    bool left = s_dir < 0;
    dog_t d = { .x = s_x, .y = k_lane_y[s_lane] };
    if (left) { d.px = s_frame ? sniffcheck_sniff_l2 : sniffcheck_sniff_l1;
                d.mask = s_frame ? sniffcheck_sniff_l2_mask : sniffcheck_sniff_l1_mask; }
    else      { d.px = s_frame ? sniffcheck_sniff_r2 : sniffcheck_sniff_r1;
                d.mask = s_frame ? sniffcheck_sniff_r2_mask : sniffcheck_sniff_r1_mask; }
    render(d.y, WALK_H, dog_px, &d);
}

void sniff_tick(void)
{
    int64_t now = esp_timer_get_time();
    if (now < s_next) return;
    s_next = now + FRAME_US;
    draw_dog();

    s_frame ^= 1;
    bool at_end = s_dir > 0 ? s_x >= WALK_XMAX : s_x <= WALK_XMIN;
    if (at_end) {
        int next;
        if (++s_lane_n < LANES) next = s_lane_n;
        else { next = (int)(esp_random() % (LANES - 1)); if (next >= s_lane) next++; }
        if (next != s_lane) lcd_fill(0, PX(k_lane_y[s_lane]), LCD_W, PX(k_lane_y[s_lane] + WALK_H) - PX(k_lane_y[s_lane]), C_BG);
        s_lane = next;
        s_dir = -s_dir;
        s_x = s_dir > 0 ? WALK_XMIN : WALK_XMAX;
        s_frame = 0;
    } else if (s_dir > 0) {
        s_x += STEP; if (s_x > WALK_XMAX) s_x = WALK_XMAX;
    } else {
        s_x -= STEP; if (s_x < WALK_XMIN) s_x = WALK_XMIN;
    }
}

void sniff_subject(const char *subject)
{
    if (!subject) subject = "";
    if (!strcmp(subject, s_subj)) return;
    snprintf(s_subj, sizeof(s_subj), "%s", subject);
    draw_line(T2, s_subj, 2, C_SUBJ);
}

void sniff_note(const char *note)
{
    if (!note) note = "";
    if (!strcmp(note, s_note)) return;
    snprintf(s_note, sizeof(s_note), "%s", note);
    draw_line(T4, s_note, 1, C_NOTE);
}

void sniff_keep(void)
{
    sc_dog_t d = { .x = (int16_t)s_x, .dir = (int8_t)s_dir, .frame = (uint8_t)s_frame,
                   .lane = (uint8_t)s_lane, .lane_n = (uint8_t)(s_lane_n > 7 ? 7 : s_lane_n) };
    lcd_keep(&d);
}

void sniff_begin(const char *subject, const char *note)
{
    sc_dog_t d;
    s_subj[0] = 0; s_next = 0;
    if (sc_plat_screen_kept(&d) && d.lane < LANES) {

        s_x = d.x; s_dir = d.dir; s_frame = d.frame; s_lane = d.lane; s_lane_n = d.lane_n;
        s_note[0] = ' '; s_note[1] = 0;
    } else {
        lcd_fill(0, 0, LCD_W, LCD_H, C_BG);
        s_note[0] = 0;
        s_x = WALK_XMIN; s_dir = 1; s_frame = 0; s_lane = 0; s_lane_n = 0;
    }
    draw_line(T1, "SNIFFING", 2, C_HEAD);
    sniff_subject(subject);
    draw_line(T3, "please wait...", 1, C_WAIT);
    sniff_note(note ? note : "");
    sniff_tick();
}
