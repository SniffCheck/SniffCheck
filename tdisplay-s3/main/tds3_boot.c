#include "tds3_boot.h"
#include "tds3_display.h"
#include "tds3_pins.h"
#include "tds3_theme.h"

#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "tds3_boot";

extern const uint8_t logo_bin_start[] asm("_binary_logo_bin_start");
extern const uint8_t logo_bin_end[]   asm("_binary_logo_bin_end");

#define STEP_MS        150
#define XFADE_MS        70
#define RAMP_MS        260
#define HOLD_MS        500
#define FADEOUT_MS     260
#define TICK_MS         20

#define STRIP_ROWS      20

static uint16_t s_strip[160 * STRIP_ROWS];

typedef struct {
    uint16_t w, h, frames;
    const uint8_t *base;
    uint32_t stride;
    uint32_t mask_off;
} logo_t;

static bool logo_open(logo_t *lg)
{
    const uint8_t *p = logo_bin_start;
    if ((size_t)(logo_bin_end - logo_bin_start) < 12 || memcmp(p, "SCLG", 4) != 0) {
        return false;
    }
    lg->w = (uint16_t)(p[4] | (p[5] << 8));
    lg->h = (uint16_t)(p[6] | (p[7] << 8));
    lg->frames = (uint16_t)(p[8] | (p[9] << 8));
    lg->mask_off = (uint32_t)lg->w * lg->h * 2;
    lg->stride = lg->mask_off + ((uint32_t)lg->w * lg->h + 7) / 8;
    lg->base = p + 12;

    if (!lg->w || !lg->h || !lg->frames || lg->w > 160 ||
        (size_t)(lg->stride * lg->frames + 12) > (size_t)(logo_bin_end - logo_bin_start)) {
        return false;
    }
    return true;
}

static inline uint16_t mix565(uint16_t a, uint16_t b, int t)
{
    const int ar = (a >> 11) & 0x1f, ag = (a >> 5) & 0x3f, ab = a & 0x1f;
    const int br = (b >> 11) & 0x1f, bg = (b >> 5) & 0x3f, bb = b & 0x1f;
    const int r = ar + (((br - ar) * t) >> 8);
    const int g = ag + (((bg - ag) * t) >> 8);
    const int bl = ab + (((bb - ab) * t) >> 8);
    return (uint16_t)((r << 11) | (g << 5) | bl);
}

static inline uint16_t rgb565(uint32_t rgb)
{
    return (uint16_t)(((rgb >> 8) & 0xf800) | ((rgb >> 5) & 0x07e0) | ((rgb >> 3) & 0x001f));
}

static inline uint16_t frame_px(const logo_t *lg, int f, uint32_t i, uint16_t ground)
{
    const uint8_t *fr = lg->base + (uint32_t)f * lg->stride;
    const uint8_t *mask = fr + lg->mask_off;
    if (!((mask[i >> 3] >> (7 - (i & 7))) & 1)) {
        return ground;
    }
    const uint8_t *px = fr + i * 2;
    return (uint16_t)(px[0] | (px[1] << 8));
}

static void draw(const logo_t *lg, int x0, int y0, int a, int b, int t,
                 int alpha, uint16_t ground)
{
    for (int y = 0; y < lg->h; y += STRIP_ROWS) {
        const int rows = (y + STRIP_ROWS <= lg->h) ? STRIP_ROWS : (lg->h - y);
        uint16_t *out = s_strip;

        for (int r = 0; r < rows; r++) {
            const uint32_t base = (uint32_t)(y + r) * lg->w;
            for (int c = 0; c < lg->w; c++) {
                const uint32_t i = base + c;
                uint16_t v = frame_px(lg, a, i, ground);
                if (t > 0 && b != a) {
                    v = mix565(v, frame_px(lg, b, i, ground), t);
                }
                if (alpha < 256) {
                    v = mix565(ground, v, alpha);
                }
                *out++ = v;
            }
        }
        tds3_display_blit(x0, y0 + y, x0 + lg->w, y0 + y + rows, s_strip);
    }
}

esp_err_t tds3_boot_logo(int brightness)
{
    logo_t lg;
    if (!logo_open(&lg)) {

        ESP_LOGW(TAG, "logo.bin missing or malformed - skipping the boot animation");
        return ESP_ERR_NOT_FOUND;
    }

    const uint16_t ground = rgb565(tds3_theme()->bg);
    tds3_display_fill(ground);

    const int x0 = (TDS3_LCD_H_RES - lg.w) / 2;
    const int y0 = (TDS3_LCD_V_RES - lg.h) / 2;
    const int64_t t0 = esp_timer_get_time();

    const int32_t play_ms = (int32_t)lg.frames * STEP_MS;
    const int32_t total_ms = play_ms + HOLD_MS + FADEOUT_MS;

    int last_a = -1, last_b = -1, last_t = -1, last_alpha = -1, last_bl = -1;

    for (;;) {
        const int32_t ms = (int32_t)((esp_timer_get_time() - t0) / 1000);
        if (ms >= total_ms) {
            break;
        }

        int a, b, t, alpha = 256;

        if (ms < play_ms) {
            const int step = ms / STEP_MS;
            const int into = ms % STEP_MS;
            a = step;
            b = (step + 1 < lg.frames) ? step + 1 : step;

            t = (into > STEP_MS - XFADE_MS)
                    ? ((into - (STEP_MS - XFADE_MS)) * 256) / XFADE_MS : 0;
            if (ms < RAMP_MS) {
                alpha = (ms * 256) / RAMP_MS;
            }
        } else if (ms < play_ms + HOLD_MS) {
            a = b = lg.frames - 1;
            t = 0;
        } else {
            a = b = lg.frames - 1;
            t = 0;
            alpha = 256 - ((ms - play_ms - HOLD_MS) * 256) / FADEOUT_MS;
            if (alpha < 0) {
                alpha = 0;
            }
        }

        const int bl = (ms < RAMP_MS) ? (brightness * ms) / RAMP_MS : brightness;
        if (bl != last_bl) {
            tds3_display_backlight(bl);
            last_bl = bl;
        }

        if (a != last_a || b != last_b || t != last_t || alpha != last_alpha) {
            draw(&lg, x0, y0, a, b, t, alpha, ground);
            last_a = a; last_b = b; last_t = t; last_alpha = alpha;
        }

        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
    }

    tds3_display_fill(ground);
    tds3_display_backlight(brightness);

    ESP_LOGI(TAG, "boot logo: %d frames %dx%d in %ldms",
             lg.frames, lg.w, lg.h, (long)total_ms);
    return ESP_OK;
}
