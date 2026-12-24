#include "display.h"
#include "sniffcheck_logo_1.h"
#include "sniffcheck_logo_2.h"
#include "sniffcheck_logo_3.h"
#include "sniffcheck_logo_4.h"
#include "sniffcheck_logo_5.h"
#include "sniffcheck_logo_6.h"
#include "sniffcheck_logo_7.h"
#include "sniffcheck_logo_8.h"
#include "sniffcheck_logo_9.h"
#include "sniffcheck_logo_10.h"
#include "sniffcheck_standing.h"
#include "sniffcheck_sniff_r1.h"
#include "sniffcheck_sniff_r2.h"
#include "sniffcheck_sniff_l1.h"
#include "sniffcheck_sniff_l2.h"
#include "sniffcheck_dig_1.h"
#include "sniffcheck_dig_2.h"
#include "sniffcheck_dig_3.h"
#include "sniffcheck_sitting.h"
#include "sniffcheck_safe.h"
#include "sniffcheck_ok.h"
#include "sniffcheck_caution.h"
#include "sniffcheck_avoid.h"
#include "sniffcheck_safe_lg.h"
#include "sniffcheck_ok_lg.h"
#include "sniffcheck_caution_lg.h"
#include "sniffcheck_avoid_lg.h"
#include "analyzer.h"
#include "physical_device_cluster.h"
#include "ble_scanner.h"
#include "ble_advise.h"
#include "apple_continuity.h"
#include "eui_db.h"
#include "vetter.h"
#include "wifi_scanner.h"
#include <stdarg.h>
#include "sc_profile.h"
#include "sc_board.h"
#if !SC_PANEL_ST7789
#include "st7735.h"
#endif
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_lcd_panel_ops.h"
#include "driver/ledc.h"
#include "sc_profile.h"
#if SC_ON_PLATFORM
#include "sc_plat.h"
#endif
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static void flow_reset(void);

#if SC_PANEL_LARGE
#define SC_USE_FRAMEBUFFER 1
#else
#define SC_USE_FRAMEBUFFER 0
#endif

#define LCD_CLK_HZ    (20 * 1000 * 1000)
#define LCD_CMD_BITS  8
#define LCD_PARAM_BITS 8

#define PIN_CS   SC_PIN_LCD_CS
#define PIN_DC   SC_PIN_LCD_DC
#define PIN_RST  SC_PIN_LCD_RST
#define PIN_BL   SC_PIN_LCD_BL

#define PWM_TIMER   LEDC_TIMER_0
#define PWM_MODE    LEDC_LOW_SPEED_MODE
#define PWM_CH      LEDC_CHANNEL_0
#define PWM_BITS    LEDC_TIMER_10_BIT
#define PWM_FREQ_HZ 5000
#define PWM_DUTY_MAX ((1U << 10) - 1U)

#define BL_ACTIVE_LOW SC_LCD_BL_ACTIVE_LOW

static const char *TAG = "sc_display";

static int16_t s_dog_x;
static uint8_t s_dog_lane, s_dog_frame;
static bool    s_dog_left;
static int64_t s_dog_us;

static bool   s_redact;
static size_t (*s_redact_fn)(const char *p);
void display_set_redact(bool on, size_t (*fn)(const char *p)) { s_redact = on; s_redact_fn = fn; }
bool display_redact_on(void) { return s_redact; }

static bool rd_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
static bool rd_dig(char c) { return c >= '0' && c <= '9'; }

static void redact_mask(const char *s, uint8_t *m, size_t n)
{
    memset(m, 0, n);
    if (!s_redact) return;

    size_t lead = 0;
    if (n >= 3 && (s[0] == ':' || (rd_hex(s[0]) && rd_hex(s[1]) && s[2] == ':'))) {
        while (lead < n && (rd_hex(s[lead]) || s[lead] == ':')) lead++;

        if (s[0] != ':' && s[lead - 1] != ':' && lead <= 5) lead = 0;
        if (s[0] == ':' && lead < 3) lead = 0;
        memset(m, 1, lead);
    }
    for (size_t i = lead; i < n; ) {
        size_t k = 0;
        bool sep2 = s[i + 1] && (s[i + 2] == ':' || s[i + 2] == '-');
        if (rd_hex(s[i]) && rd_hex(s[i + 1]) && sep2 && rd_hex(s[i + 3]) && rd_hex(s[i + 4]) &&
            s[i + 5] == s[i + 2] && rd_hex(s[i + 6])) {

            while (i + k < n && (rd_hex(s[i + k]) || s[i + k] == ':' || s[i + k] == '-')) k++;
        } else if (rd_hex(s[i]) && (i == 0 || !rd_hex(s[i - 1]))) {

            size_t j = i;
            while (rd_hex(s[j])) j++;
            if (j - i >= 8) k = j - i;
        }
        if (k) {
        } else if ((rd_dig(s[i]) || (s[i] == '-' && rd_dig(s[i + 1]))) && (i == 0 || !rd_dig(s[i - 1]))) {
            size_t j = i + (s[i] == '-'), d = 0, f = 0;
            while (rd_dig(s[j])) { j++; d++; }
            if (d && s[j] == '.') { j++; while (rd_dig(s[j])) { j++; f++; } }
            if (f >= 4) k = j - i;
        }
        if (!k && s_redact_fn) k = s_redact_fn(s + i);
        if (k) { if (i + k > n) k = n - i; memset(m + i, 1, k); i += k; }
        else i++;
    }
}

static volatile bool s_glass_hold;
void display_glass_release(void) { s_glass_hold = false; }
static esp_lcd_panel_handle_t s_panel;

#if SC_PANEL_BL_VIA_BOARD

static void backlight_set_percent(uint8_t percent)
{
    if (percent > 100) percent = 100;
    sc_board_backlight_set(percent);
}

#else

static void backlight_set_percent(uint8_t percent)
{
    if (percent > 100) percent = 100;

    uint32_t duty = (PWM_DUTY_MAX * percent) / 100;
    if (BL_ACTIVE_LOW) {
        duty = PWM_DUTY_MAX - duty;
    }

    ESP_ERROR_CHECK(ledc_set_duty(PWM_MODE, PWM_CH, duty));
    ESP_ERROR_CHECK(ledc_update_duty(PWM_MODE, PWM_CH));
}

#endif

void display_set_brightness_percent(uint8_t percent)
{
    backlight_set_percent(percent);
}

#if SC_ON_PLATFORM
#if SC_PANEL_BL_VIA_BOARD
#define HOLD_BL (-1)
#else
#define HOLD_BL PIN_BL
#endif

void display_keep_for_hop(void)
{
    sc_dog_t d = { .x = s_dog_x, .dir = s_dog_left ? -1 : 1, .frame = s_dog_frame, .lane = s_dog_lane, .lane_n = s_dog_lane };
    display_bus_lock();
#if !SC_PANEL_BL_VIA_BOARD
    ledc_stop(PWM_MODE, PWM_CH, BL_ACTIVE_LOW ? 0 : 1);
#endif
    sc_plat_screen_keep(&d, HOLD_BL, PIN_CS);
    display_bus_unlock();
}

void display_keep_undo(void)
{
    sc_plat_screen_release(HOLD_BL);
    sc_plat_screen_release(PIN_CS);
}
#endif

static void backlight_init(void)
{
#if SC_PANEL_BL_VIA_BOARD

    ESP_ERROR_CHECK(sc_board_backlight_init());
#else
    ledc_timer_config_t timer = {
        .duty_resolution = PWM_BITS,
        .freq_hz         = PWM_FREQ_HZ,
        .speed_mode      = PWM_MODE,
        .timer_num       = PWM_TIMER,
        .clk_cfg         = LEDC_AUTO_CLK,
    };
    ESP_ERROR_CHECK(ledc_timer_config(&timer));

    ledc_channel_config_t ch = {
        .gpio_num   = PIN_BL,
        .speed_mode = PWM_MODE,
        .channel    = PWM_CH,
        .timer_sel  = PWM_TIMER,
        .duty       = 0,
        .intr_type  = LEDC_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(ledc_channel_config(&ch));
#endif

    backlight_set_percent(100);
#if SC_ON_PLATFORM
    sc_plat_screen_release(HOLD_BL);
#endif
}

#if SC_USE_FRAMEBUFFER
static void fb_start(void);
static void fb_clear_glass(void);
#endif
static bool on_color_done(esp_lcd_panel_io_handle_t io,
                          esp_lcd_panel_io_event_data_t *ed, void *ctx);

esp_err_t display_init(spi_host_device_t host)
{
    ESP_RETURN_ON_ERROR(display_bus_init(), TAG, "spi2 arbitration init failed");

    backlight_init();

    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t io_cfg = {
        .dc_gpio_num       = PIN_DC,
        .cs_gpio_num       = PIN_CS,
        .pclk_hz           = LCD_CLK_HZ,
        .lcd_cmd_bits      = LCD_CMD_BITS,
        .lcd_param_bits    = LCD_PARAM_BITS,
        .spi_mode          = 0,
        .trans_queue_depth = 10,
        .on_color_trans_done = on_color_done,
    };
    ESP_RETURN_ON_ERROR(
        esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)host, &io_cfg, &io),
        TAG, "panel io init failed"
    );
#if SC_ON_PLATFORM

    const bool kept = sc_plat_screen_kept(NULL);
    sc_plat_screen_release(PIN_CS);
#else
    const bool kept = false;
#endif

    esp_lcd_panel_dev_config_t panel_cfg = {
        .reset_gpio_num = PIN_RST,

#if SC_PANEL_RGB_ORDER_RGB
        .rgb_ele_order  = LCD_RGB_ELEMENT_ORDER_RGB,
#else
        .rgb_ele_order  = LCD_RGB_ELEMENT_ORDER_BGR,
#endif
        .bits_per_pixel = 16,
    };

#if SC_PANEL_ST7789
    ESP_RETURN_ON_ERROR(
        esp_lcd_new_panel_st7789(io, &panel_cfg, &s_panel),
        TAG, "panel create failed"
    );
#else
    ESP_RETURN_ON_ERROR(
        esp_lcd_new_panel_st7735(io, &panel_cfg, &s_panel),
        TAG, "panel create failed"
    );
#endif

#if SC_PANEL_RESET_VIA_BOARD

    if (!kept) ESP_RETURN_ON_ERROR(sc_board_panel_reset(), TAG, "panel reset failed");
#else
    if (!kept) ESP_ERROR_CHECK(esp_lcd_panel_reset(s_panel));
#endif
    ESP_ERROR_CHECK(esp_lcd_panel_init(s_panel));

    ESP_ERROR_CHECK(esp_lcd_panel_invert_color(s_panel, SC_PANEL_INVERT));
    ESP_ERROR_CHECK(esp_lcd_panel_swap_xy(s_panel, SC_PANEL_SWAP_XY));

    ESP_ERROR_CHECK(esp_lcd_panel_mirror(s_panel, SC_PANEL_MIRROR_X, SC_PANEL_MIRROR_Y));
    ESP_ERROR_CHECK(esp_lcd_panel_set_gap(s_panel, SC_PANEL_GAP_X, SC_PANEL_GAP_Y));
    ESP_ERROR_CHECK(esp_lcd_panel_disp_on_off(s_panel, true));

#if SC_USE_FRAMEBUFFER

    if (!kept) fb_clear_glass();
    fb_start();
#endif

    ESP_LOGI(TAG, "%s ready: %dx%d, UI scale %d",
             SC_PANEL_ST7789 ? "ST7789" : "ST7735",
             DISPLAY_W, DISPLAY_H, UI_SCALE);
    return ESP_OK;
}

static void (*s_post_blit_cb)(void);

void display_set_post_blit_cb(void (*cb)(void))
{
    s_post_blit_cb = cb;
}

static SemaphoreHandle_t s_bus_mux;
static SemaphoreHandle_t s_blit_done;

esp_err_t display_bus_init(void)
{
    if (!s_bus_mux)  s_bus_mux  = xSemaphoreCreateRecursiveMutex();
    if (!s_blit_done) s_blit_done = xSemaphoreCreateBinary();
    return (s_bus_mux && s_blit_done) ? ESP_OK : ESP_ERR_NO_MEM;
}

void display_bus_lock(void)
{
    if (s_bus_mux) xSemaphoreTakeRecursive(s_bus_mux, portMAX_DELAY);
}

void display_bus_unlock(void)
{
    if (s_bus_mux) xSemaphoreGiveRecursive(s_bus_mux);
}

static bool IRAM_ATTR on_color_done(esp_lcd_panel_io_handle_t io,
                                   esp_lcd_panel_io_event_data_t *ed, void *ctx)
{
    BaseType_t hp = pdFALSE;
    xSemaphoreGiveFromISR(s_blit_done, &hp);
    return hp == pdTRUE;
}

static inline void sc_blit_phys(int x0, int y0, int x1, int y1, const uint16_t *buf)
{
    display_bus_lock();

    xSemaphoreTake(s_blit_done, 0);
    esp_lcd_panel_draw_bitmap(s_panel, x0, y0, x1, y1, buf);

    if (xSemaphoreTake(s_blit_done, pdMS_TO_TICKS(200)) != pdTRUE)
        ESP_LOGW(TAG, "blit completion timed out — bus may still be busy");
    if (s_post_blit_cb) s_post_blit_cb();
    display_bus_unlock();
}

#if SC_USE_FRAMEBUFFER

static EXT_RAM_BSS_ATTR __attribute__((aligned(64)))
    uint16_t s_fb[PANEL_W * PANEL_H];

void display_dump_fb_rle(void)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const size_t npx = (size_t)PANEL_W * PANEL_H;
    uint8_t *rle = heap_caps_malloc(npx * 3 + 4, MALLOC_CAP_SPIRAM);
    if (!rle) { printf("SHOT ERR\n"); return; }
    size_t n = 0;
    for (size_t i = 0; i < npx; ) {
        uint16_t v = s_fb[i];
        size_t r = 1;
        while (i + r < npx && r < 255 && s_fb[i + r] == v) r++;
        const uint8_t *b = (const uint8_t *)&s_fb[i];
        rle[n++] = (uint8_t)r; rle[n++] = b[0]; rle[n++] = b[1];
        i += r;
    }
    printf("SHOTZ %d %d %u\n", PANEL_W, PANEL_H, (unsigned)n);
    static char out[1024 + 2];
    size_t k = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)rle[i] << 16 | (i + 1 < n ? (uint32_t)rle[i + 1] << 8 : 0) | (i + 2 < n ? rle[i + 2] : 0);
        out[k++] = b64[(v >> 18) & 63];
        out[k++] = b64[(v >> 12) & 63];
        out[k++] = i + 1 < n ? b64[(v >> 6) & 63] : '=';
        out[k++] = i + 2 < n ? b64[v & 63] : '=';
        if (k >= 1024) { out[k++] = '\n'; fwrite(out, 1, k, stdout); k = 0; }
    }
    if (k) { out[k++] = '\n'; fwrite(out, 1, k, stdout); }
    printf("SHOT END\n");
    fflush(stdout);
    heap_caps_free(rle);
}

void display_dump_fb(void)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t *p = (const uint8_t *)s_fb;
    size_t n = sizeof(s_fb);
    char line[81];
    printf("SHOT %d %d\n", PANEL_W, PANEL_H);
    size_t i = 0;
    while (i < n) {
        int k = 0;
        for (int g = 0; g < 20 && i < n; g++, i += 3) {
            uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
            line[k++] = b64[(v >> 18) & 63];
            line[k++] = b64[(v >> 12) & 63];
            line[k++] = i + 1 < n ? b64[(v >> 6) & 63] : '=';
            line[k++] = i + 2 < n ? b64[v & 63] : '=';
        }
        line[k] = 0;
        printf("%s\n", line);
    }
    printf("SHOT END\n");
    fflush(stdout);
}

static int      s_dirty_y0 = PANEL_H;
static int      s_dirty_y1 = -1;
static int64_t  s_last_draw_us;
static int64_t  s_last_explicit_us;
static int64_t  s_dirty_since_us;

#define FLUSH_BAND_ROWS  8

#define FLUSH_TICK_MS    20
#define FLUSH_SETTLE_MS  30

#define FLUSH_EXPLICIT_HOLDOFF_MS 250

#define FLUSH_MAX_AGE_MS 300

static void fb_mark(int y0, int y1)
{

    if (s_dirty_y1 < s_dirty_y0) s_dirty_since_us = esp_timer_get_time();

    if (y0 < s_dirty_y0) s_dirty_y0 = y0;
    if (y1 > s_dirty_y1) s_dirty_y1 = y1;
    s_last_draw_us = esp_timer_get_time();
}

static void fb_flush(void)
{
    if (s_glass_hold) return;
    display_bus_lock();

    int y0 = s_dirty_y0, y1 = s_dirty_y1;
    if (y1 < y0) { display_bus_unlock(); return; }

    s_dirty_y0 = PANEL_H;
    s_dirty_y1 = -1;

    void (*saved_cb)(void) = s_post_blit_cb;
    s_post_blit_cb = NULL;

    static DRAM_ATTR __attribute__((aligned(64)))
        uint16_t bounce[PANEL_W * FLUSH_BAND_ROWS];

    for (int y = y0; y <= y1; y += FLUSH_BAND_ROWS) {
        int last = y + FLUSH_BAND_ROWS - 1;
        if (last > y1) last = y1;
        int rows = last - y + 1;

        memcpy(bounce, s_fb + (size_t)y * PANEL_W,
               (size_t)rows * PANEL_W * sizeof(uint16_t));

        sc_blit_phys(0, y, PANEL_W, last + 1, bounce);
    }

    s_post_blit_cb = saved_cb;
    if (s_post_blit_cb) s_post_blit_cb();

    display_bus_unlock();
}

static void flush_timer_cb(void *arg)
{
    (void)arg;
    if (s_dirty_y1 < s_dirty_y0) return;

    const int64_t now = esp_timer_get_time();

    if ((now - s_dirty_since_us) < (FLUSH_MAX_AGE_MS * 1000)) {

        if ((now - s_last_explicit_us)
            < (FLUSH_EXPLICIT_HOLDOFF_MS * 1000)) return;

        if ((now - s_last_draw_us) < (FLUSH_SETTLE_MS * 1000)) return;
    }

    fb_flush();
}

void display_flush(void)
{
    s_last_explicit_us = esp_timer_get_time();
    fb_flush();
}

static void fb_clear_glass(void)
{
    memset(s_fb, 0, sizeof(s_fb));
    fb_mark(0, PANEL_H - 1);
    fb_flush();
}

static void fb_start(void)
{
    const esp_timer_create_args_t args = {
        .callback = flush_timer_cb,
        .name     = "sc_fbflush",
    };
    esp_timer_handle_t t;
    esp_err_t err = esp_timer_create(&args, &t);
    if (err == ESP_OK) err = esp_timer_start_periodic(t, FLUSH_TICK_MS * 1000);

    if (err == ESP_OK)
        ESP_LOGI(TAG, "frame buffer: %dx%d, flush every %d ms", PANEL_W, PANEL_H,
                 FLUSH_TICK_MS);
    else
        ESP_LOGE(TAG, "frame-buffer flush timer would not start: %s",
                 esp_err_to_name(err));
}

#else
void display_flush(void) { }
#endif

#if SC_PANEL_LARGE

static const uint16_t s_theme_light[UIT_COUNT] = {

    [UIT_PAGE]      = 0x0000u,
    [UIT_BG]        = RGB565BE(0xFF, 0xD9, 0x3B),
    [UIT_PANEL_ALT] = RGB565BE(0xFF, 0xC2, 0x4A),
    [UIT_LINE]      = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_INK]       = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_MUTED]     = RGB565BE(0x7A, 0x5A, 0x34),
    [UIT_ACCENT]    = RGB565BE(0xFF, 0x8A, 0x1E),
    [UIT_ACCENT2]   = RGB565BE(0xE0, 0x70, 0x1A),
    [UIT_SHADOW]    = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_DEAD]      = RGB565BE(0xA8, 0x92, 0x6C),
    [UIT_TITLE]     = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_DIVIDER]   = RGB565BE(0x8A, 0x5A, 0x2E),
    [UIT_WIFI]      = RGB565BE(0x2F, 0x7F, 0xD6),
    [UIT_BLE]       = RGB565BE(0x7A, 0x52, 0xD6),
    [UIT_TRACK]     = RGB565BE(0xE5, 0x70, 0x1A),
    [UIT_DRONE]     = RGB565BE(0xD6, 0x48, 0x9A),
    [UIT_SAFE]      = RGB565BE(0x2F, 0xA8, 0x5A),
    [UIT_OK]        = RGB565BE(0xE0, 0xA5, 0x00),
    [UIT_CAUTION]   = RGB565BE(0xE5, 0x70, 0x1A),
    [UIT_AVOID]     = RGB565BE(0xD6, 0x38, 0x38),
    [UIT_ONACC]     = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_NUM]       = RGB565BE(0x2F, 0x7F, 0xD6),
};

static const uint16_t s_theme_dark[UIT_COUNT] = {

    [UIT_PAGE]      = 0x0000u,
    [UIT_BG]        = RGB565BE(0x4A, 0x36, 0x20),
    [UIT_PANEL_ALT] = RGB565BE(0x3A, 0x2A, 0x18),
    [UIT_LINE]      = RGB565BE(0xC8, 0xA2, 0x5A),
    [UIT_INK]       = RGB565BE(0xF3, 0xE4, 0xBF),
    [UIT_MUTED]     = RGB565BE(0xC9, 0xAC, 0x7E),
    [UIT_ACCENT]    = RGB565BE(0xFF, 0xCF, 0x4A),
    [UIT_ACCENT2]   = RGB565BE(0xFF, 0xB1, 0x4A),
    [UIT_SHADOW]    = RGB565BE(0x10, 0x0A, 0x04),
    [UIT_DEAD]      = RGB565BE(0x8A, 0x74, 0x54),
    [UIT_TITLE]     = RGB565BE(0xF3, 0xE4, 0xBF),
    [UIT_DIVIDER]   = RGB565BE(0x8A, 0x6E, 0x3E),
    [UIT_WIFI]      = RGB565BE(0x6D, 0xB3, 0xF2),
    [UIT_BLE]       = RGB565BE(0xB7, 0x9C, 0xF0),
    [UIT_TRACK]     = RGB565BE(0xFF, 0xAB, 0x5E),
    [UIT_DRONE]     = RGB565BE(0xF0, 0x7A, 0xC0),
    [UIT_SAFE]      = RGB565BE(0x5E, 0xC9, 0x8A),
    [UIT_OK]        = RGB565BE(0xFF, 0xC9, 0x4A),
    [UIT_CAUTION]   = RGB565BE(0xFF, 0x9F, 0x5E),
    [UIT_AVOID]     = RGB565BE(0xFF, 0x6B, 0x6B),

    [UIT_ONACC]     = RGB565BE(0x3F, 0x2A, 0x14),
    [UIT_NUM]       = RGB565BE(0x6D, 0xB3, 0xF2),
};

static const uint16_t s_theme_midnight[UIT_COUNT] = {
    [UIT_PAGE]      = RGB565BE(0x00, 0x00, 0x00),
    [UIT_BG]        = RGB565BE(0x0a, 0x14, 0x28),
    [UIT_PANEL_ALT] = RGB565BE(0x1a, 0x2c, 0x50),
    [UIT_LINE]      = RGB565BE(0x2a, 0x4a, 0x7a),
    [UIT_INK]       = RGB565BE(0xcf, 0xe0, 0xff),
    [UIT_MUTED]     = RGB565BE(0x8a, 0xa6, 0xd0),
    [UIT_ACCENT]    = RGB565BE(0x4a, 0x90, 0xff),
    [UIT_ACCENT2]   = RGB565BE(0x7d, 0xb4, 0xff),
    [UIT_SHADOW]    = RGB565BE(0x04, 0x07, 0x0f),
    [UIT_DEAD]      = RGB565BE(0x4a, 0x65, 0x90),
    [UIT_TITLE]     = RGB565BE(0xcf, 0xe0, 0xff),
    [UIT_DIVIDER]   = RGB565BE(0x2a, 0x4a, 0x7a),
    [UIT_WIFI]      = RGB565BE(0x4a, 0x90, 0xff),
    [UIT_BLE]       = RGB565BE(0x9a, 0x8c, 0xff),
    [UIT_TRACK]     = RGB565BE(0xff, 0xb2, 0x6b),
    [UIT_DRONE]     = RGB565BE(0xff, 0x6b, 0x9a),
    [UIT_SAFE]      = RGB565BE(0x5e, 0xc9, 0x8a),
    [UIT_OK]        = RGB565BE(0xff, 0xd1, 0x66),
    [UIT_CAUTION]   = RGB565BE(0xff, 0xb2, 0x6b),
    [UIT_AVOID]     = RGB565BE(0xff, 0x6b, 0x6b),
    [UIT_ONACC]     = RGB565BE(0x04, 0x12, 0x2a),
    [UIT_NUM]       = RGB565BE(0x7d, 0xb4, 0xff),
};

static const uint16_t s_theme_contrast[UIT_COUNT] = {
    [UIT_PAGE]      = RGB565BE(0x00, 0x00, 0x00),
    [UIT_BG]        = RGB565BE(0xff, 0xff, 0xff),
    [UIT_PANEL_ALT] = RGB565BE(0xe4, 0xe4, 0xe4),
    [UIT_LINE]      = RGB565BE(0x00, 0x00, 0x00),
    [UIT_INK]       = RGB565BE(0x00, 0x00, 0x00),
    [UIT_MUTED]     = RGB565BE(0x30, 0x30, 0x30),
    [UIT_ACCENT]    = RGB565BE(0x00, 0x33, 0xa0),
    [UIT_ACCENT2]   = RGB565BE(0x00, 0x33, 0xa0),
    [UIT_SHADOW]    = RGB565BE(0x00, 0x00, 0x00),
    [UIT_DEAD]      = RGB565BE(0x6a, 0x6a, 0x6a),
    [UIT_TITLE]     = RGB565BE(0x00, 0x00, 0x00),
    [UIT_DIVIDER]   = RGB565BE(0x00, 0x00, 0x00),
    [UIT_WIFI]      = RGB565BE(0x00, 0x33, 0xa0),
    [UIT_BLE]       = RGB565BE(0x5a, 0x1f, 0xb0),
    [UIT_TRACK]     = RGB565BE(0x8a, 0x3c, 0x00),
    [UIT_DRONE]     = RGB565BE(0xa0, 0x00, 0x6a),
    [UIT_SAFE]      = RGB565BE(0x00, 0x6b, 0x2d),
    [UIT_OK]        = RGB565BE(0x7a, 0x52, 0x00),
    [UIT_CAUTION]   = RGB565BE(0xa0, 0x3c, 0x00),
    [UIT_AVOID]     = RGB565BE(0xb0, 0x00, 0x00),
    [UIT_ONACC]     = RGB565BE(0xff, 0xff, 0xff),
    [UIT_NUM]       = RGB565BE(0x00, 0x33, 0xa0),
};

static const uint16_t s_theme_contrast_dark[UIT_COUNT] = {
    [UIT_PAGE]      = RGB565BE(0x00, 0x00, 0x00),
    [UIT_BG]        = RGB565BE(0x00, 0x00, 0x00),
    [UIT_PANEL_ALT] = RGB565BE(0x1a, 0x1a, 0x1a),
    [UIT_LINE]      = RGB565BE(0xff, 0xff, 0xff),
    [UIT_INK]       = RGB565BE(0xff, 0xff, 0xff),
    [UIT_MUTED]     = RGB565BE(0xd0, 0xd0, 0xd0),
    [UIT_ACCENT]    = RGB565BE(0x00, 0xe5, 0xff),
    [UIT_ACCENT2]   = RGB565BE(0x00, 0xb4, 0xcc),
    [UIT_SHADOW]    = RGB565BE(0x00, 0x00, 0x00),
    [UIT_DEAD]      = RGB565BE(0x70, 0x70, 0x70),
    [UIT_TITLE]     = RGB565BE(0xff, 0xff, 0xff),
    [UIT_DIVIDER]   = RGB565BE(0xcc, 0xcc, 0xcc),
    [UIT_WIFI]      = RGB565BE(0x00, 0xe5, 0xff),
    [UIT_BLE]       = RGB565BE(0xff, 0x7b, 0xff),
    [UIT_TRACK]     = RGB565BE(0xff, 0xd4, 0x00),
    [UIT_DRONE]     = RGB565BE(0xff, 0x3b, 0x30),
    [UIT_SAFE]      = RGB565BE(0x00, 0xff, 0x6a),
    [UIT_OK]        = RGB565BE(0xff, 0xd4, 0x00),
    [UIT_CAUTION]   = RGB565BE(0xff, 0x95, 0x00),
    [UIT_AVOID]     = RGB565BE(0xff, 0x3b, 0x30),
    [UIT_ONACC]     = RGB565BE(0x00, 0x00, 0x00),
    [UIT_NUM]       = RGB565BE(0x00, 0xe5, 0xff),
};

static const uint16_t *const s_themes[UI_THEME_MODES] = {
    [UI_THEME_LIGHT] = s_theme_light,
    [UI_THEME_DARK]  = s_theme_dark,
    [UI_THEME_MIDNIGHT]      = s_theme_midnight,
    [UI_THEME_CONTRAST]      = s_theme_contrast,
    [UI_THEME_CONTRAST_DARK] = s_theme_contrast_dark,
};

#else

static const uint16_t s_theme_light[UIT_COUNT] = {
    [UIT_PAGE]      = SC_RGB565_NEARBLACK,
    [UIT_BG]        = SC_RGB565_NEARBLACK,
    [UIT_PANEL_ALT] = SC_RGB565_NEARBLACK,
    [UIT_LINE]      = RGB565BE(0x00, 0x7A, 0x00),
    [UIT_INK]       = 0xFFFFu,
    [UIT_MUTED]     = RGB565BE(120, 120, 120),
    [UIT_ACCENT]    = RGB565BE(0x00, 0xFF, 0x00),
    [UIT_ACCENT2]   = RGB565BE(0x00, 0xFF, 0x00),
    [UIT_SHADOW]    = 0x0000u,
    [UIT_DEAD]      = RGB565BE(90, 90, 90),
    [UIT_TITLE]     = RGB565BE(0x00, 0xFF, 0x00),
    [UIT_DIVIDER]   = RGB565BE(0x00, 0x7A, 0x00),
    [UIT_WIFI]      = RGB565BE(0x40, 0xC4, 0xF6),
    [UIT_BLE]       = RGB565BE(0x8B, 0x00, 0x8B),
    [UIT_TRACK]     = RGB565BE(0xFF, 0x6D, 0x00),
    [UIT_DRONE]     = RGB565BE(0x8B, 0x00, 0x8B),
    [UIT_SAFE]      = RGB565BE(0x00, 0xC8, 0x53),
    [UIT_OK]        = RGB565BE(0xFF, 0xD6, 0x00),
    [UIT_CAUTION]   = RGB565BE(0xFF, 0x6D, 0x00),
    [UIT_AVOID]     = RGB565BE(0xD5, 0x00, 0x00),
    [UIT_ONACC]     = 0x0000u,

    [UIT_NUM]       = RGB565BE(0x40, 0xC4, 0xF6),
};

static const uint16_t *const s_themes[1] = { s_theme_light };

#endif

const uint16_t *g_ui_theme = s_theme_light;
int g_ui_strip_h;
static ui_theme_mode_t s_theme_mode = UI_THEME_LIGHT;

void display_theme_set(ui_theme_mode_t mode)
{
    if ((int)mode < 0 || (int)mode >= UI_THEME_COUNT) mode = UI_THEME_LIGHT;
    s_theme_mode = mode;
    g_ui_theme   = s_themes[mode];
}

ui_theme_mode_t display_theme_get(void) { return s_theme_mode; }

const char *display_theme_name(ui_theme_mode_t mode)
{
    switch (mode) {
    case UI_THEME_DARK:          return "Dark";
    case UI_THEME_MIDNIGHT:      return "Midnight";
    case UI_THEME_CONTRAST:      return "Contrast";
    case UI_THEME_CONTRAST_DARK: return "Contrast dk";
    default:                     return "Light";
    }
}

int display_fit_cols(char *buf, size_t buflen, int cols)
{
    if (!buf || cols < 1) return 0;
    size_t n = strnlen(buf, buflen);
    if ((int)n <= cols) return (int)n;

    if (cols <= 3) { buf[cols] = '\0'; return cols; }
    buf[cols - 3] = '.';
    buf[cols - 2] = '.';
    buf[cols - 1] = '.';
    buf[cols]     = '\0';
    return cols;
}

static int wrap_take(const char **p, int cols, char *line, size_t linesz)
{
    const char *s = *p;

    while (*s == ' ') s++;
    if (!*s) { *p = s; return 0; }

    if (*s == '\n') { *p = s + 1; line[0] = '\0'; return 0; }

    int remaining = 0;
    while (s[remaining] && s[remaining] != '\n') remaining++;

    int n = (remaining < cols) ? remaining : cols;

    if (n < remaining) {
        int bp = n;
        while (bp > 0 && s[bp] != ' ') bp--;
        if (bp > cols / 3) n = bp;
    }

    if ((size_t)n > linesz - 1) n = (int)linesz - 1;
    memcpy(line, s, (size_t)n);
    line[n] = '\0';

    s += n;
    if (*s == '\n') s++;
    *p = s;
    return n;
}

int display_wrap_count(const char *text, int cols)
{
    if (!text || cols < 1) return 0;

    char line[40];
    if (cols > (int)sizeof(line) - 1) cols = (int)sizeof(line) - 1;

    const char *p = text;
    int rows = 0;
    while (*p) {
        wrap_take(&p, cols, line, sizeof(line));
        rows++;
    }
    return rows ? rows : 1;
}

int display_draw_wrapped_from(int x, int y, const char *text,
                              uint16_t fg, uint16_t bg,
                              int cols, int first, int max_rows, int line_h)
{
    if (!text || cols < 1 || max_rows < 1) return y;

    char line[40];
    if (cols > (int)sizeof(line) - 1) cols = (int)sizeof(line) - 1;

    const char *p = text;
    int row = 0, drawn = 0;

    while (*p && drawn < max_rows) {
        wrap_take(&p, cols, line, sizeof(line));
        if (row++ < first) continue;

        display_draw_string(x, y, line, fg, bg, 1);
        y += line_h;
        drawn++;
    }
    return y;
}

int display_draw_wrapped(int x, int y, const char *text,
                         uint16_t fg, uint16_t bg,
                         int cols, int max_rows, int line_h)
{
    if (!text || cols < 1 || max_rows < 1) return y;

    char line[40];
    if (cols > (int)sizeof(line) - 1) cols = (int)sizeof(line) - 1;

    const char *p = text;
    for (int row = 0; row < max_rows && *p; row++) {
        wrap_take(&p, cols, line, sizeof(line));

        if (row == max_rows - 1 && *p)
            display_fit_cols(line, sizeof(line), cols);

        display_draw_string(x, y, line, fg, bg, 1);
        y += line_h;
    }
    return y;
}

static bool s_title_on;
static int  s_batt_pct = -1;
void display_set_battery(int pct) { s_batt_pct = pct; }

static int status_text(char *out, size_t n)
{
    const char *c = display_clock_text();
    if (s_batt_pct >= 0 && c) return snprintf(out, n, "%d%% %s", s_batt_pct, c);
    if (c) return snprintf(out, n, "%s", c);
    if (s_batt_pct >= 0) return snprintf(out, n, "%d%%", s_batt_pct);
    out[0] = 0; return 0;
}

const char *display_clock_text(void)
{
    static char buf[8];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    if (tm.tm_year + 1900 < 2024) return NULL;
    snprintf(buf, sizeof(buf), "%02d:%02d", tm.tm_hour, tm.tm_min);
    return buf;
}

void display_title_clock(void)
{
#if SC_PANEL_LARGE
    if (!s_title_on) return;
    char t[16];
    int len = status_text(t, sizeof(t));
    if (len <= 0) return;
    const int x = CARD_X + 1 + CARD_W - 2 - 2 - len * 6;
    display_fill_rect(x - 2, TITLE_Y + 1, len * 6 + 3, TITLE_H - 2, UI_THEME_PANEL_ALT);
    display_draw_string(x, TITLE_Y + 4, t, UI_THEME_MUTED, UI_THEME_PANEL_ALT, 1);
#endif
}

void display_page_begin(void)
{
    flow_reset();
    s_title_on = false;
#if SC_PANEL_LARGE

    display_clear(UI_THEME_PAGE);

    display_fill_rect(CARD_X, CARD_Y, CARD_W, CARD_H, UI_THEME_LINE);
    display_fill_rect(CARD_X + 1, CARD_Y + 1, CARD_W - 2, CARD_H - 2,
                      UI_THEME_BG);
#else
    display_clear(UI_THEME_BG);
#endif
}

void display_page_begin_bare(void)
{
    display_clear(UI_THEME_PAGE);
}

void display_draw_title(const char *title, const char *badge)
{
#if SC_PANEL_LARGE
    const int x = CARD_X + 1;
    const int w = CARD_W - 2;

    display_fill_rect(x, TITLE_Y, w, TITLE_H, UI_THEME_PANEL_ALT);
    display_fill_rect(x, TITLE_Y + TITLE_H - 1, w, 1, UI_THEME_LINE);

    int right = x + w - 2;
    s_title_on = false;
    if (!badge || !badge[0]) {
        char t[16];
        int len = status_text(t, sizeof(t));
        if (len > 0) {
            s_title_on = true;
            right -= len * 6 + 4;
        }
    }
    if (badge && badge[0]) {
        int bw = (int)strlen(badge) * 6;
        display_draw_string(right - bw, TITLE_Y + 4, badge,
                            UI_THEME_CAUTION, UI_THEME_PANEL_ALT, 1);
        right -= bw + 4;
    }

    if (title && title[0]) {
        char fitted[32];
        strlcpy(fitted, title, sizeof(fitted));
        display_fit_cols(fitted, sizeof(fitted), (right - (x + 3)) / 6);
        display_draw_string(x + 3, TITLE_Y + 4, fitted,
                            UI_THEME_INK, UI_THEME_PANEL_ALT, 1);
    }
    display_title_clock();
#else

    display_fill_rect(0, 0, DISPLAY_W, 18, UI_THEME_BG);
    if (title && title[0])
        display_draw_string(4, 5, title, UI_THEME_TITLE, UI_THEME_BG, 1);
    if (badge && badge[0]) {
        int bw = (int)strlen(badge) * 6;
        display_draw_string(DISPLAY_W - bw - 2, 5, badge,
                            UI_THEME_CAUTION, UI_THEME_BG, 1);
    }
    display_fill_rect(0, 18, DISPLAY_W, 1, UI_THEME_DIVIDER);
#endif
}

void display_draw_scrollbar(int first_visible, int visible, int total)
{
    if (total <= visible || visible < 1) return;

    const int x = SBAR_X;
    display_fill_rect(x, UI_WIN_Y, SBAR_W, UI_WIN_H, UI_THEME_PANEL_ALT);
    display_fill_rect(x, UI_WIN_Y, 1, UI_WIN_H, UI_THEME_DIVIDER);

    int h = (UI_WIN_H * visible) / total;
    if (h < 10) h = 10;
    int span = total - visible;
    int y = UI_WIN_Y + (span > 0 ? (UI_WIN_H - h) * first_visible / span : 0);

    display_fill_rect(x + 2, y, SBAR_W - 4, h, UI_THEME_ACCENT);
    display_fill_rect(x + 2, y, SBAR_W - 4, 1, UI_THEME_LINE);
    display_fill_rect(x + 2, y + h - 1, SBAR_W - 4, 1, UI_THEME_LINE);
}

void display_draw_row_v(int y, const char *label, const char *value,
                        sc_icon_id_t icon, uint16_t colour, uint16_t vcolour,
                        bool focus)
{
    const int x = UI_WIN_X;
    const int w = UI_WIN_W - 1;

    uint16_t bg = UI_THEME_BG;
    if (focus) {

        bg      = UI_THEME_ACCENT;
        colour  = UI_THEME_ONACC;
        vcolour = UI_THEME_ONACC;
        display_fill_rect(x, y, w, UI_ROW_H - 1, bg);
    }

    int text_x = x + 2;
    if (icon < SC_ICON_COUNT) {
        display_draw_icon(x + 1, y + (UI_ROW_H - UI_ICON_W) / 2, icon, colour);
        text_x += UI_ICON_W + 2;
    }

    int right = x + w;
    if (value && value[0]) {
        char v[16];
        strlcpy(v, value, sizeof(v));
        display_fit_cols(v, sizeof(v), 8);
        int vw = (int)strlen(v) * 6;
        display_draw_string(right - vw - 1, y + 3, v, vcolour, bg, 1);
        right -= vw + 3;
    }

    if (label && label[0]) {
        char l[40];
        strlcpy(l, label, sizeof(l));
        display_fit_cols(l, sizeof(l), (right - text_x) / 6);
        display_draw_string(text_x, y + 3, l, colour, bg, 1);
    }

    display_fill_rect(x, y + UI_ROW_H - 1, w, 1, UI_THEME_DIVIDER);
}

void display_draw_row(int y, const char *label, const char *value,
                      sc_icon_id_t icon, uint16_t colour, bool focus)
{
    display_draw_row_v(y, label, value, icon, colour, colour, focus);
}

#if SC_USE_FRAMEBUFFER

static inline void be565_split(uint16_t v, uint8_t *r, uint8_t *g, uint8_t *b)
{
    uint16_t c = (uint16_t)((v >> 8) | (v << 8));
    *r = (uint8_t)((c >> 11) & 0x1F);
    *g = (uint8_t)((c >> 5)  & 0x3F);
    *b = (uint8_t)( c        & 0x1F);
}

static inline uint16_t be565_join(uint8_t r, uint8_t g, uint8_t b)
{
    uint16_t c = (uint16_t)(((uint16_t)r << 11) | ((uint16_t)g << 5) | b);
    return (uint16_t)((c >> 8) | (c << 8));
}

void display_draw_icon(int x, int y, sc_icon_id_t id, uint16_t fg)
{
    const uint8_t *mask = sc_icon(id);
    if (!mask) return;

    const int px = UI_PX(x);
    const int py = UI_PX(y);

    uint8_t fr, fgc, fb;
    be565_split(fg, &fr, &fgc, &fb);

    for (int r = 0; r < SC_ICON_SIZE; r++) {
        const int yy = py + r;
        if (yy < 0 || yy >= PANEL_H) continue;

        uint16_t      *dst = s_fb + (size_t)yy * PANEL_W;
        const uint8_t *src = mask + (size_t)r * SC_ICON_SIZE;

        for (int c = 0; c < SC_ICON_SIZE; c++) {
            const int xx = px + c;
            if (xx < 0 || xx >= PANEL_W) continue;

            const uint8_t a = src[c];
            if (a == 0)   continue;
            if (a == 255) { dst[xx] = fg; continue; }

            uint8_t br, bg, bb;
            be565_split(dst[xx], &br, &bg, &bb);
            dst[xx] = be565_join(
                (uint8_t)(br + (((int)fr  - br) * a) / 255),
                (uint8_t)(bg + (((int)fgc - bg) * a) / 255),
                (uint8_t)(bb + (((int)fb  - bb) * a) / 255));
        }
    }

    fb_mark(py, py + SC_ICON_SIZE - 1);
}

#else
void display_draw_icon(int x, int y, sc_icon_id_t id, uint16_t fg)
{
    (void)x; (void)y; (void)id; (void)fg;
}
#endif

#if SC_USE_FRAMEBUFFER

static const uint8_t s_font5x7[95][5];

void display_draw_string_fine(int px, int py, const char *str,
                              uint16_t fg, uint16_t bg, bool opaque)
{
    if (!str) return;
    uint8_t rm[96];
    size_t rn = strlen(str); if (rn > sizeof(rm)) rn = sizeof(rm);
    redact_mask(str, rm, rn);
    size_t ri = 0;

    for (; *str; str++, ri++) {
        if (px + UI_FINE_CHAR_W > PANEL_W) break;

        unsigned char c = (unsigned char)*str;
        const bool red = ri < rn && rm[ri];
        if (c < 0x20 || c > 0x7E) c = '?';
        const uint8_t *glyph = s_font5x7[c - 0x20];

        for (int col = 0; col < 6; col++) {

            const uint8_t column = red ? 0x7F : (col < 5) ? glyph[col] : 0;

            for (int row = 0; row < 8; row++) {
                const bool on = (row < 7) && (column & (1 << row));
                if (!on && !opaque) continue;

                const int ya = py + row * UI_FINE_NUM / UI_FINE_DEN;
                const int yb = py + (row + 1) * UI_FINE_NUM / UI_FINE_DEN;
                const int xa = px + col * UI_FINE_NUM / UI_FINE_DEN;
                const int xb = px + (col + 1) * UI_FINE_NUM / UI_FINE_DEN;
                for (int yy = ya; yy < yb; yy++) {
                    if (yy < 0 || yy >= PANEL_H) continue;
                    uint16_t *dst = s_fb + (size_t)yy * PANEL_W;
                    for (int xx = xa; xx < xb; xx++) {
                        if (xx < 0 || xx >= PANEL_W) continue;
                        dst[xx] = on ? fg : bg;
                    }
                }
            }
        }
        px += UI_FINE_CHAR_W;
    }

    fb_mark(py, py + UI_FINE_ROW_H - 1);
}

#else
void display_draw_string_fine(int px, int py, const char *str,
                              uint16_t fg, uint16_t bg, bool opaque)
{

    (void)opaque;
    display_draw_string(px, py, str, fg, bg, 1);
}
#endif

static bool s_card_overflow;

static uint8_t s_card_dropped;

bool display_card_overflowed(void) { return s_card_overflow; }

void display_card_overflow_note(void)
{
    if (!s_card_dropped) return;

    char b[32];
    snprintf(b, sizeof(b), "+%u more not shown", (unsigned)s_card_dropped + 1u);
    if (UI_FINE_COLS < (int)sizeof(b) - 1)
        b[UI_FINE_COLS] = '\0';
    display_draw_string_fine(UI_PX(UI_WIN_X),
                             UI_CARD_BOTTOM - UI_FINE_ROW_H,
                             b, UI_THEME_CAUTION, UI_THEME_BG, false);
}

uint16_t display_pii_colour(ssid_category_t cat)
{
    switch (cat) {
    case SSID_CAT_PII:       return UI_THEME_AVOID;
    case SSID_CAT_CORPORATE: return UI_THEME_CAUTION;
    case SSID_CAT_HOTEL:
    case SSID_CAT_AIRPORT:   return UI_THEME_CAUTION;
    case SSID_CAT_ISP:       return UI_THEME_INK;
    case SSID_CAT_GENERIC:   return UI_THEME_INK;

    default:                 return UI_THEME_INK;
    }
}

void display_draw_empty(const char *msg, uint16_t colour)
{

    display_draw_wrapped(UI_WIN_X, UI_WIN_Y + 2, msg ? msg : "",
                         colour, UI_THEME_BG,
                         UI_COLS_FROM(UI_WIN_X), 3, 9);
}

int display_draw_card_line(int py, const char *text, uint16_t colour)
{
    if (!text || !text[0]) return py;
    if (py + UI_FINE_ROW_H > UI_CARD_BOTTOM) { s_card_overflow = true; s_card_dropped++; return py; }

    const int x_px = UI_PX(UI_WIN_X);
    int cols = UI_FINE_COLS_FROM_PX(x_px);
    char line[UI_FINE_COLS + 1];
    if (cols > (int)sizeof(line) - 1) cols = (int)sizeof(line) - 1;
    if (cols < 1) return py + UI_FINE_ROW_H;

    const char *p = text;
    while (*p && py + UI_FINE_ROW_H <= UI_CARD_BOTTOM) {
        wrap_take(&p, cols, line, sizeof(line));
        display_draw_string_fine(x_px, py, line, colour, UI_THEME_BG, false);
        py += UI_FINE_ROW_H;
    }
    if (*p) s_card_overflow = true;
    return py;
}

int display_draw_card_row(int py, const char *label, const char *value,
                          uint16_t lcolour, uint16_t vcolour)
{

    if (py + UI_FINE_ROW_H > UI_CARD_BOTTOM) { s_card_overflow = true; s_card_dropped++; return py; }

    const int label_px = UI_PX(UI_WIN_X);

    const bool has_label = (label && label[0]);
    const int side_by_side_px = label_px + UI_CARD_LABEL_COLS * UI_FINE_CHAR_W;
    const bool stacked = UI_FINE_COLS_FROM_PX(side_by_side_px) < 10;
    const int value_px   = (!has_label || stacked) ? label_px : side_by_side_px;
    const int value_cols = UI_FINE_COLS_FROM_PX(value_px);

    if (has_label) {
        char l[UI_FINE_COLS + 1];
        strlcpy(l, label, sizeof(l));
        int lcols = stacked ? UI_FINE_COLS_FROM_PX(label_px) : UI_CARD_LABEL_COLS;
        if (lcols > (int)sizeof(l) - 1) lcols = (int)sizeof(l) - 1;
        if (lcols > 0 && (int)strlen(l) > lcols) l[lcols] = '\0';
        display_draw_string_fine(label_px, py, l, lcolour, UI_THEME_BG, false);
        if (stacked) {
            py += UI_FINE_ROW_H;
            if (py + UI_FINE_ROW_H > UI_CARD_BOTTOM) {
                s_card_overflow = true;
                s_card_dropped++;
                return py;
            }
        }
    }

    if (!value || !value[0]) return py + UI_FINE_ROW_H;

    char line[UI_FINE_COLS + 1];
    int cols = value_cols;
    if (cols > (int)sizeof(line) - 1) cols = (int)sizeof(line) - 1;
    if (cols < 1) return py + UI_FINE_ROW_H;

    const char *p = value;
    int drawn = 0;
    while (*p && py + UI_FINE_ROW_H <= UI_CARD_BOTTOM) {
        wrap_take(&p, cols, line, sizeof(line));
        display_draw_string_fine(value_px, py, line, vcolour, UI_THEME_BG, false);
        py += UI_FINE_ROW_H;
        drawn++;
    }
    if (*p) s_card_overflow = true;
    return drawn ? py : py + UI_FINE_ROW_H;
}

static inline void sc_blit(int x0, int y0, int x1, int y1, const uint16_t *buf)
{
#if !SC_USE_FRAMEBUFFER
    sc_blit_phys(x0, y0, x1, y1, buf);
#else
    const int lw = x1 - x0;
    const int lh = y1 - y0;
    if (lw <= 0 || lh <= 0) return;

    const int pxl = UI_PX(x0) < 0 ? 0 : UI_PX(x0);
    int pxr = UI_PX(x1);
    if (pxr > PANEL_W) pxr = PANEL_W;
    for (int r = 0; r < lh; r++) {
        const uint16_t *src = buf + (size_t)r * lw;
        const int pya = UI_PX(y0 + r), pyb = UI_PX(y0 + r + 1);
        if (pyb <= 0 || pya >= PANEL_H || pya == pyb) continue;
        const int ya = pya < 0 ? 0 : pya;
        uint16_t *dst = s_fb + (size_t)ya * PANEL_W;

        for (int c = 0; c < lw; c++) {
            int xa = UI_PX(x0 + c), xb = UI_PX(x0 + c + 1);
            if (xa < 0) xa = 0;
            if (xb > PANEL_W) xb = PANEL_W;
            const uint16_t v = src[c];
            for (int xx = xa; xx < xb; xx++) dst[xx] = v;
        }

        for (int yy = ya + 1; yy < pyb && yy < PANEL_H; yy++)
            if (pxr > pxl)
                memcpy(s_fb + (size_t)yy * PANEL_W + pxl, dst + pxl,
                       (size_t)(pxr - pxl) * sizeof(uint16_t));
    }

    int py0 = UI_PX(y0);
    int py1 = UI_PX(y1) - 1;
    if (py0 < 0) py0 = 0;
    if (py1 >= PANEL_H) py1 = PANEL_H - 1;
    fb_mark(py0, py1);
#endif
}

#define FILL_CHUNK_ROWS 4

#if SC_PANEL_PORTRAIT
#define FLOW_MAX 8
static struct { int from, add; } s_flow[FLOW_MAX];
static int s_flow_n;
static void flow_reset(void) { s_flow_n = 0; }
static int flow_y(int y)
{
    if (y >= ABAR_Y) return y;
    int out = y;
    for (int i = 0; i < s_flow_n; i++) if (y > s_flow[i].from) out += s_flow[i].add;
    return out;
}
static void flow_add(int from, int add)
{
    if (s_flow_n < FLOW_MAX) { s_flow[s_flow_n].from = from; s_flow[s_flow_n].add = add; s_flow_n++; }
}
#else
static void flow_reset(void) {}
static inline int flow_y(int y) { return y; }
#endif

static void fill_raw(int x, int y, int w, int h, uint16_t color_be);

void display_fill_rect(int x, int y, int w, int h, uint16_t color_be)
{
#if SC_PANEL_PORTRAIT
    if (s_flow_n) {
        int ny = flow_y(y);
        if (ny != y && y < ABAR_Y && ny + h > ABAR_Y) h = ABAR_Y - ny;
        y = ny;
    }
#endif
    fill_raw(x, y, w, h, color_be);
}

static void fill_raw(int x, int y, int w, int h, uint16_t color_be)
{
    static EXT_RAM_BSS_ATTR __attribute__((aligned(64)))
        uint16_t buf[DISPLAY_W * FILL_CHUNK_ROWS];
    int cols = w < DISPLAY_W ? w : DISPLAY_W;
    if (cols <= 0 || h <= 0) return;
    int chunk_px = cols * FILL_CHUNK_ROWS;
    for (int i = 0; i < chunk_px; i++) buf[i] = color_be;
    for (int r = 0; r < h; r += FILL_CHUNK_ROWS) {
        int rows = (h - r) < FILL_CHUNK_ROWS ? (h - r) : FILL_CHUNK_ROWS;
        sc_blit(x, y + r, x + cols, y + r + rows, buf);
    }
}

void display_clear(uint16_t color_be)
{
    flow_reset();
    s_title_on = false;
    display_fill_rect(0, 0, DISPLAY_W, DISPLAY_H, color_be);
}

void display_draw_image(int x, int y, int w, int h, const uint16_t *pixels)
{

    sc_blit(x, y, x + w, y + h, pixels);
}

void display_draw_image_masked(int x, int y, int w, int h,
                               const uint16_t *pixels, const uint8_t *mask)
{

    for (int r = 0; r < h; r++) {
        const uint16_t *row = pixels + (size_t)r * w;
        int c = 0;
        while (c < w) {
            int i = r * w + c;
            if (!((mask[i >> 3] >> (7 - (i & 7))) & 1)) { c++; continue; }
            int start = c;
            while (c < w) {
                int j = r * w + c;
                if (!((mask[j >> 3] >> (7 - (j & 7))) & 1)) break;
                c++;
            }
            sc_blit(x + start, y + r, x + c, y + r + 1, row + start);
        }
    }
}

void display_draw_image_masked_scaled(int x, int y, int w, int h,
                                      const uint16_t *pixels, const uint8_t *mask,
                                      int scale)
{
    if (scale <= 1 || (w * scale) > DISPLAY_W) {
        display_draw_image_masked(x, y, w, h, pixels, mask);
        return;
    }
    uint16_t rowbuf[DISPLAY_W];
    for (int r = 0; r < h; r++) {
        const uint16_t *src = pixels + (size_t)r * w;
        int c = 0;
        while (c < w) {
            int i = r * w + c;
            if (!((mask[i >> 3] >> (7 - (i & 7))) & 1)) { c++; continue; }
            int start = c;
            while (c < w) {
                int j = r * w + c;
                if (!((mask[j >> 3] >> (7 - (j & 7))) & 1)) break;
                c++;
            }
            int span = c - start;
            for (int k = 0; k < span; k++) {
                uint16_t v = src[start + k];
                for (int s = 0; s < scale; s++) rowbuf[k * scale + s] = v;
            }
            int ox = x + start * scale;
            int ow = span * scale;
            for (int s = 0; s < scale; s++)
                sc_blit(ox, y + r * scale + s, ox + ow, y + r * scale + s + 1, rowbuf);
        }
    }
}

#define BADGE_X ((DISPLAY_W - SNIFFCHECK_STANDING_W) / 2)

void display_blit_brand(int y)
{
    display_draw_image_masked(BADGE_X, y, SNIFFCHECK_STANDING_W,
                              SNIFFCHECK_STANDING_H,
                              sniffcheck_standing, sniffcheck_standing_mask);
}

#define SITTING_X ((DISPLAY_W - SNIFFCHECK_SITTING_W) / 2)

void display_blit_sitting(int y)
{
    display_draw_image_masked(SITTING_X, y, SNIFFCHECK_SITTING_W,
                              SNIFFCHECK_SITTING_H,
                              sniffcheck_sitting, sniffcheck_sitting_mask);
}

void display_blit_verdict_scaled(int y, uint8_t verdict, int scale)
{

    const uint16_t *px;  const uint8_t *mask;
    switch (verdict) {
        case VERDICT_YELLOW: px = sniffcheck_ok;      mask = sniffcheck_ok_mask;      break;
        case VERDICT_ORANGE: px = sniffcheck_caution; mask = sniffcheck_caution_mask; break;
        case VERDICT_RED:    px = sniffcheck_avoid;   mask = sniffcheck_avoid_mask;   break;
        default:             px = sniffcheck_safe;    mask = sniffcheck_safe_mask;    break;
    }
    if (scale < 1) scale = 1;

    int x = UI_WIN_X + (UI_WIN_W - SNIFFCHECK_SAFE_W * scale) / 2;
    if (x < UI_WIN_X) x = UI_WIN_X;
    display_draw_image_masked_scaled(x, y, SNIFFCHECK_SAFE_W, SNIFFCHECK_SAFE_H,
                                     px, mask, scale);
}

void display_blit_verdict(int y, uint8_t verdict)
{
    display_blit_verdict_scaled(y, verdict, 1);
}

void display_blit_verdict_lg(int y, uint8_t verdict)
{
    const uint16_t *px;  const uint8_t *mask;
    switch (verdict) {
        case VERDICT_YELLOW: px = sniffcheck_ok_lg;      mask = sniffcheck_ok_lg_mask;      break;
        case VERDICT_ORANGE: px = sniffcheck_caution_lg; mask = sniffcheck_caution_lg_mask; break;
        case VERDICT_RED:    px = sniffcheck_avoid_lg;   mask = sniffcheck_avoid_lg_mask;   break;
        default:             px = sniffcheck_safe_lg;    mask = sniffcheck_safe_lg_mask;    break;
    }

    int x = UI_WIN_X + (UI_WIN_W - SNIFFCHECK_SAFE_LG_W) / 2;
    if (x < UI_WIN_X) x = UI_WIN_X;
    display_draw_image_masked(x, y, SNIFFCHECK_SAFE_LG_W, SNIFFCHECK_SAFE_LG_H,
                              px, mask);
}

static const uint8_t s_font5x7[95][5] = {
    {0x00,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x5F,0x00,0x00},
    {0x00,0x07,0x00,0x07,0x00},
    {0x14,0x7F,0x14,0x7F,0x14},
    {0x24,0x2A,0x7F,0x2A,0x12},
    {0x23,0x13,0x08,0x64,0x62},
    {0x36,0x49,0x55,0x22,0x50},
    {0x00,0x05,0x03,0x00,0x00},
    {0x00,0x1C,0x22,0x41,0x00},
    {0x00,0x41,0x22,0x1C,0x00},
    {0x08,0x2A,0x1C,0x2A,0x08},
    {0x08,0x08,0x3E,0x08,0x08},
    {0x00,0x50,0x30,0x00,0x00},
    {0x08,0x08,0x08,0x08,0x08},
    {0x00,0x60,0x60,0x00,0x00},
    {0x20,0x10,0x08,0x04,0x02},
    {0x3E,0x51,0x49,0x45,0x3E},
    {0x00,0x42,0x7F,0x40,0x00},
    {0x42,0x61,0x51,0x49,0x46},
    {0x21,0x41,0x45,0x4B,0x31},
    {0x18,0x14,0x12,0x7F,0x10},
    {0x27,0x45,0x45,0x45,0x39},
    {0x3C,0x4A,0x49,0x49,0x30},
    {0x01,0x71,0x09,0x05,0x03},
    {0x36,0x49,0x49,0x49,0x36},
    {0x06,0x49,0x49,0x29,0x1E},
    {0x00,0x36,0x36,0x00,0x00},
    {0x00,0x56,0x36,0x00,0x00},
    {0x00,0x08,0x14,0x22,0x41},
    {0x14,0x14,0x14,0x14,0x14},
    {0x41,0x22,0x14,0x08,0x00},
    {0x02,0x01,0x51,0x09,0x06},
    {0x32,0x49,0x79,0x41,0x3E},
    {0x7E,0x11,0x11,0x11,0x7E},
    {0x7F,0x49,0x49,0x49,0x36},
    {0x3E,0x41,0x41,0x41,0x22},
    {0x7F,0x41,0x41,0x22,0x1C},
    {0x7F,0x49,0x49,0x49,0x41},
    {0x7F,0x09,0x09,0x01,0x01},
    {0x3E,0x41,0x41,0x51,0x32},
    {0x7F,0x08,0x08,0x08,0x7F},
    {0x00,0x41,0x7F,0x41,0x00},
    {0x20,0x40,0x41,0x3F,0x01},
    {0x7F,0x08,0x14,0x22,0x41},
    {0x7F,0x40,0x40,0x40,0x40},
    {0x7F,0x02,0x04,0x02,0x7F},
    {0x7F,0x04,0x08,0x10,0x7F},
    {0x3E,0x41,0x41,0x41,0x3E},
    {0x7F,0x09,0x09,0x09,0x06},
    {0x3E,0x41,0x51,0x21,0x5E},
    {0x7F,0x09,0x19,0x29,0x46},
    {0x46,0x49,0x49,0x49,0x31},
    {0x01,0x01,0x7F,0x01,0x01},
    {0x3F,0x40,0x40,0x40,0x3F},
    {0x1F,0x20,0x40,0x20,0x1F},
    {0x7F,0x20,0x18,0x20,0x7F},
    {0x63,0x14,0x08,0x14,0x63},
    {0x03,0x04,0x78,0x04,0x03},
    {0x61,0x51,0x49,0x45,0x43},
    {0x00,0x00,0x7F,0x41,0x41},
    {0x02,0x04,0x08,0x10,0x20},
    {0x41,0x41,0x7F,0x00,0x00},
    {0x04,0x02,0x01,0x02,0x04},
    {0x40,0x40,0x40,0x40,0x40},
    {0x00,0x01,0x02,0x04,0x00},
    {0x20,0x54,0x54,0x54,0x78},
    {0x7F,0x48,0x44,0x44,0x38},
    {0x38,0x44,0x44,0x44,0x20},
    {0x38,0x44,0x44,0x48,0x7F},
    {0x38,0x54,0x54,0x54,0x18},
    {0x08,0x7E,0x09,0x01,0x02},
    {0x08,0x54,0x54,0x54,0x3C},
    {0x7F,0x08,0x04,0x04,0x78},
    {0x00,0x44,0x7D,0x40,0x00},
    {0x20,0x40,0x44,0x3D,0x00},
    {0x00,0x7F,0x10,0x28,0x44},
    {0x00,0x41,0x7F,0x40,0x00},
    {0x7C,0x04,0x18,0x04,0x78},
    {0x7C,0x08,0x04,0x04,0x78},
    {0x38,0x44,0x44,0x44,0x38},
    {0x7C,0x14,0x14,0x14,0x08},
    {0x08,0x14,0x14,0x18,0x7C},
    {0x7C,0x08,0x04,0x04,0x08},
    {0x48,0x54,0x54,0x54,0x20},
    {0x04,0x3F,0x44,0x40,0x20},
    {0x3C,0x40,0x40,0x20,0x7C},
    {0x1C,0x20,0x40,0x20,0x1C},
    {0x3C,0x40,0x30,0x40,0x3C},
    {0x44,0x28,0x10,0x28,0x44},
    {0x0C,0x50,0x50,0x50,0x3C},
    {0x44,0x64,0x54,0x4C,0x44},
    {0x00,0x08,0x36,0x41,0x00},
    {0x00,0x00,0x7F,0x00,0x00},
    {0x00,0x41,0x36,0x08,0x00},
    {0x08,0x08,0x2A,0x1C,0x08},
};

void display_draw_string(int x, int y, const char *str,
                         uint16_t fg, uint16_t bg, uint8_t scale)
{
    if (!str || scale < 1) return;
    y = flow_y(y);
    const int char_w = 5 * scale;
    const int char_h = 7 * scale;
    const int gap    = scale;
    uint8_t rm[96];
    size_t rn = strlen(str); if (rn > sizeof(rm)) rn = sizeof(rm);
    redact_mask(str, rm, rn);
    size_t ri = 0;

    for (; *str; str++, ri++) {

        if (x + char_w > DISPLAY_W) break;

        unsigned char c = (unsigned char)*str;
        if (c < 0x20 || c > 0x7E) c = '?';
        const uint8_t *glyph = s_font5x7[c - 0x20];
        static const uint8_t solid[5] = { 0x7F, 0x7F, 0x7F, 0x7F, 0x7F };
        if (ri < rn && rm[ri]) glyph = solid;

        for (int col = 0; col < 5; col++) {
            uint8_t column = glyph[col];
            for (int row = 0; row < 7; row++) {
                uint16_t color = (column & (1 << row)) ? fg : bg;
                if (color != bg || fg != bg) {
                    fill_raw(x + col * scale,
                                      y + row * scale,
                                      scale, scale, color);
                }
            }
        }

        if (fg != bg && x + char_w + gap <= DISPLAY_W)
            fill_raw(x + char_w, y, gap, char_h, bg);

        x += char_w + gap;
    }
}

#if SC_PANEL_LARGE
#define ADV_FG   UI_THEME_INK
#define ADV_BG   UI_THEME_BG

#define LILY_BOOT_BG   UI_THEME_PAGE
#define LILY_BOOT_TEXT rgb565be(0x00, 0xFF, 0x00)

#define SCAN_FG        rgb565be(0x40, 0xC4, 0xF6)
#else
#define ADV_FG   UI_THEME_INK
#define ADV_BG   COLOR_NEARBLACK

#define LILY_BOOT_BG   COLOR_NEARBLACK
#define LILY_BOOT_TEXT rgb565be(0x00, 0xFF, 0x00)

#define SCAN_FG        rgb565be(0x40, 0xC4, 0xF6)
#endif

static uint16_t verdict_band_color(uint8_t verdict)
{
    switch (verdict) {
    case 0:  return UI_THEME_SAFE;
    case 1:  return UI_THEME_OK;
    case 2:  return UI_THEME_CAUTION;
    default: return UI_THEME_AVOID;
    }
}

static uint16_t threat_band_color(uint8_t threat_level)
{
    return verdict_band_color(analyzer_threat_to_verdict(threat_level));
}
static const char *threat_word(uint8_t threat_level)
{
    return analyzer_verdict_label(analyzer_threat_to_verdict(threat_level));
}

static char conf_mark(uint8_t count)
{
    if (count >= 4) return 'H';
    if (count >= 2) return 'M';
    return 0;
}

void display_draw_centered_flow(int x, int w, int y, const char *str,
                                uint16_t fg, uint16_t bg);

static void draw_centered(int x, int w, int y, const char *str,
                          uint16_t fg, uint16_t bg)
{
#if SC_PANEL_PORTRAIT
    display_draw_centered_flow(x, w, y, str, fg, bg);
    return;
#endif
    int len    = (int)strlen(str);
    int str_px = len * 6;
    int cx     = x + (w - str_px) / 2;
    if (cx < x) cx = x;
    display_draw_string(cx, y, str, fg, bg, 1);
}

void display_draw_centered_flow(int x, int w, int y, const char *str,
                                uint16_t fg, uint16_t bg)
{
    if (!str) return;
    int cols = w / 6;
    if (cols < 1) cols = 1;
    int len = (int)strlen(str);
#if SC_PANEL_PORTRAIT
    if (len > cols) {
        int yy = flow_y(y), lines = 0;
        const char *p = str;
        while (*p && lines < 3) {
            int n = (int)strlen(p);
            int cut = n;
            if (n > cols) {
                cut = cols;
                while (cut > 0 && p[cut] != ' ') cut--;
                if (cut == 0) cut = cols;
            }
            if (lines == 2 && n > cut) cut = n > cols ? cols : n;
            char ln[48];
            int m = cut < (int)sizeof(ln) - 1 ? cut : (int)sizeof(ln) - 1;
            memcpy(ln, p, (size_t)m); ln[m] = 0;
            int cx = x + (w - m * 6) / 2;
            if (cx < x) cx = x;

            int save = s_flow_n; s_flow_n = 0;
            display_draw_string(cx, yy + lines * 9, ln, fg, bg, 1);
            s_flow_n = save;
            lines++;
            p += cut;
            while (*p == ' ') p++;
        }
        if (lines > 1) flow_add(y, (lines - 1) * 9);
        return;
    }
#endif
    int cx = x + (w - len * 6) / 2;
    if (cx < x) cx = x;
    display_draw_string(cx, y, str, fg, bg, 1);
}

static void draw_centered2(int x, int w, int y, const char *str,
                           uint16_t fg, uint16_t bg)
{
    int len    = (int)strlen(str);
    int str_px = len * 12;
    int cx     = x + (w - str_px) / 2;
    if (cx < x) cx = x;
    display_draw_string(cx, y, str, fg, bg, 2);
}

void display_logo_frame(int frame)
{
    static const uint16_t *const logo_px[10] = {
        sniffcheck_logo_1, sniffcheck_logo_2, sniffcheck_logo_3,
        sniffcheck_logo_4, sniffcheck_logo_5, sniffcheck_logo_6,
        sniffcheck_logo_7, sniffcheck_logo_8, sniffcheck_logo_9,
        sniffcheck_logo_10,
    };
    static const uint8_t *const logo_mask[10] = {
        sniffcheck_logo_1_mask, sniffcheck_logo_2_mask, sniffcheck_logo_3_mask,
        sniffcheck_logo_4_mask, sniffcheck_logo_5_mask, sniffcheck_logo_6_mask,
        sniffcheck_logo_7_mask, sniffcheck_logo_8_mask, sniffcheck_logo_9_mask,
        sniffcheck_logo_10_mask,
    };
    int i = ((frame % 10) + 10) % 10;
    int x = (DISPLAY_W - SNIFFCHECK_LOGO_1_W) / 2;
    int y = (DISPLAY_H - SNIFFCHECK_LOGO_1_H) / 2;
    if (x < 0) x = 0;
    if (y < 0) y = 0;

    display_clear(COLOR_NEARBLACK);
    display_draw_image_masked(x, y, SNIFFCHECK_LOGO_1_W, SNIFFCHECK_LOGO_1_H,
                              logo_px[i], logo_mask[i]);
}

static int sleep_line(int y, const char *text, int scale, uint16_t fg)
{
    const int maxw = DISPLAY_W - 8;
    for (int sc = scale; sc >= 1; sc--) {
        const int cols = maxw / (6 * sc);

        bool ok = true;
        for (const char *p = text; *p && ok; ) {
            while (*p == ' ') p++;
            const char *e = p; while (*e && *e != ' ') e++;
            if (e - p > cols) ok = false;
            p = e;
        }
        if (!ok && sc > 1) continue;
        const char *p = text;
        while (*p) {
            while (*p == ' ') p++;
            if (!*p) break;

            const char *end = p, *q = p;
            while (*q) {
                const char *e = q; while (*e && *e != ' ') e++;
                if (e - p > cols && end != p) break;
                end = e;
                if (e - p >= cols) break;
                q = e; while (*q == ' ') q++;
            }
            char buf[48];
            int n = (int)(end - p);
            if (n > cols) n = cols;
            if (n > (int)sizeof(buf) - 1) n = (int)sizeof(buf) - 1;
            memcpy(buf, p, (size_t)n); buf[n] = 0;
            display_draw_string((DISPLAY_W - n * 6 * sc) / 2, y, buf, fg, COLOR_NEARBLACK, sc);
            y += 8 * sc + 4;
            p += n;
        }
        return y + 2;
    }
    return y;
}

void display_sleep_screen(const char *clock, const char *l1, const char *l2, const char *l3)
{
    s_glass_hold = false;
    display_clear(COLOR_NEARBLACK);
    int x = (DISPLAY_W - SNIFFCHECK_LOGO_1_W) / 2;
    bool busy = l1 && l1[0];
    int y = busy ? DISPLAY_H / 8 : (DISPLAY_H - SNIFFCHECK_LOGO_1_H) / 2 - 16;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    display_draw_image_masked(x, y, SNIFFCHECK_LOGO_1_W, SNIFFCHECK_LOGO_1_H,
                              sniffcheck_logo_10, sniffcheck_logo_10_mask);
    y += SNIFFCHECK_LOGO_1_H + 8;
    if (clock) {
        int w = (int)strlen(clock) * 6 * 3;
        display_draw_string((DISPLAY_W - w) / 2, y, clock, 0xFFFF, COLOR_NEARBLACK, 3);
        y += 8 * 3 + 10;
    }
    const char *ln[3] = { l1, l2, l3 };
    for (int i = 0; i < 3; i++) {
        if (!ln[i] || !ln[i][0]) continue;
        y = sleep_line(y, ln[i], i == 0 ? 2 : 1, i == 0 ? UI_THEME_ACCENT : UI_THEME_MUTED);
    }
    display_flush();
    s_glass_hold = true;
}

void display_splash(void)
{
    display_logo_frame(0);
}

static void draw_heart(int x, int y, uint8_t scale, uint16_t color)
{
    static const uint8_t HEART[4] = {
        0x0A,
        0x1F,
        0x0E,
        0x04,
    };
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 5; col++) {
            if (HEART[row] & (1 << (4 - col))) {
                display_fill_rect(x + col * scale, y + row * scale,
                                  scale, scale, color);
            }
        }
    }
}

void display_splash_credit(void)
{
    const uint16_t card_bg     = UI_THEME_INK;
    const uint16_t card_border = COLOR_BLACK;
    const uint16_t suit_red    = rgb565be(0xD5, 0x00, 0x00);

    display_clear(COLOR_NEARBLACK);

#if SC_PANEL_PORTRAIT

    const int card_w = 44, card_h = 64;
    const int card_x = (DISPLAY_W - card_w) / 2, card_y = DISPLAY_H / 2 - card_h - 4;
#else
    const int card_x = 6, card_y = 8, card_w = 44, card_h = 64;
#endif
    display_fill_rect(card_x, card_y, card_w, card_h, card_border);
    display_fill_rect(card_x + 1, card_y + 1, card_w - 2, card_h - 2, card_bg);

    display_draw_string(card_x + 3, card_y + 3, "J", suit_red, card_bg, 1);
    draw_heart(card_x + 3, card_y + 12, 1, suit_red);

    display_draw_string(card_x + card_w - 8, card_y + card_h - 10,
                        "J", suit_red, card_bg, 1);
    draw_heart(card_x + card_w - 8, card_y + card_h - 18, 1, suit_red);

    int big_x = card_x + (card_w - 5 * 4) / 2;
    int big_y = card_y + (card_h - 4 * 4) / 2;
    draw_heart(big_x, big_y, 4, suit_red);

    const uint16_t label = rgb565be(160, 160, 160);
#if SC_PANEL_PORTRAIT
    const int name_x = 0, avail = DISPLAY_W;
    int name_y = card_y + card_h + 20;
#else
    const int name_x = card_x + card_w + 8;
    const int avail  = DISPLAY_W - name_x;
    int name_y = (DISPLAY_H - 16) / 2;
#endif
    int name_w = 7 * 12;
    int name_lx = name_x + (avail - name_w) / 2;
    draw_centered(name_x, avail, name_y - 11, "AUTHOR", label, COLOR_BLACK);
    display_draw_string(name_lx, name_y, "jLaHire",
                        UI_THEME_WIFI, COLOR_BLACK, 2);
}

void display_splash_credit2(void)
{
    const uint16_t fg   = UI_THEME_INK;
    const uint16_t bits = rgb565be(70, 70, 70);

    display_clear(COLOR_NEARBLACK);

#if SC_PANEL_PORTRAIT

    const int card_w = 44, card_h = 64;
    const int card_x = (DISPLAY_W - 57) / 2, card_y = DISPLAY_H / 2 - card_h - 4;
    (void)card_w;
#else
    const int card_x = 6, card_y = 8, card_w = 44, card_h = 64;
#endif

    display_draw_string(card_x + 4,  card_y + 4,  "1011", bits, COLOR_BLACK, 1);
    display_draw_string(card_x + 14, card_y + 13, "0101", bits, COLOR_BLACK, 1);
    display_draw_string(card_x + 6,  card_y + 22, "1100", bits, COLOR_BLACK, 1);
    display_draw_string(card_x + 18, card_y + 31, "0110", bits, COLOR_BLACK, 1);
    display_draw_string(card_x + 8,  card_y + 40, "1001", bits, COLOR_BLACK, 1);

    const int pole_x   = card_x + 55;
    const int pole_top = card_y + 4;
    const int pole_h   = card_h - 8;
    display_fill_rect(pole_x, pole_top, 2, pole_h, fg);

    const int flag_right = pole_x;
    const int flag_w     = 30;
    const int flag_maxh  = 14;
    const int flag_cy    = pole_top + 2 + flag_maxh / 2;
    for (int c = 0; c < flag_w; c++) {
        int h = flag_maxh - (flag_maxh * c) / flag_w;
        if (h < 1) h = 1;
        display_fill_rect(flag_right - 1 - c, flag_cy - h / 2, 1, h, fg);
    }

    const uint16_t label = rgb565be(160, 160, 160);
#if SC_PANEL_PORTRAIT
    const int name_x = 0, avail = DISPLAY_W;
    int name_y = card_y + card_h + 20;
#else
    const int name_x = card_x + card_w + 8;
    const int avail  = DISPLAY_W - name_x;
    int name_y = (DISPLAY_H - 16) / 2;
#endif
    int name_w = 4 * 12;
    int name_lx = name_x + (avail - name_w) / 2;
    draw_centered(name_x, avail, name_y - 11, "CONTRIBUTOR", label, COLOR_BLACK);
    display_draw_string(name_lx, name_y, "Arty",
                        UI_THEME_WIFI, COLOR_BLACK, 2);
}

#if SC_PANEL_PORTRAIT
#define ANIM_Y0      ((DISPLAY_H - 100) / 2)
#define ANIM_T1      (ANIM_Y0 + 44)
#define ANIM_T2      (ANIM_Y0 + 62)
#define ANIM_T3      (ANIM_Y0 + 82)
#define anim_line    draw_centered2
#else
#define ANIM_Y0      0
#define ANIM_T1      42
#define ANIM_T2      54
#define ANIM_T3      66
#define anim_line    draw_centered
#endif
static void display_advisor_scan_stage(const char *subject);

void display_advisor_scanning(void)
{

    display_advisor_scan_stage("WiFi");
}

static void display_advisor_scan_stage(const char *subject)
{
    const uint16_t wait_color = rgb565be(160, 160, 160);
    display_clear(LILY_BOOT_BG);
    display_blit_brand(ANIM_Y0 + 2);
    draw_centered2(0, DISPLAY_W, ANIM_Y0 + 24, "SNIFFING",      SCAN_FG,        LILY_BOOT_BG);
    draw_centered2(0, DISPLAY_W, ANIM_Y0 + 44, subject,         LILY_BOOT_TEXT, LILY_BOOT_BG);
    draw_centered (0, DISPLAY_W, ANIM_Y0 + 64, "please wait...", wait_color,     LILY_BOOT_BG);
}

void display_advisor_scanning_wifi(void)
{
    display_advisor_scan_stage("WiFi");
}

void display_advisor_scanning_ble(void)
{
    const uint16_t wait_color = rgb565be(160, 160, 160);
    display_clear(LILY_BOOT_BG);
    display_blit_brand(ANIM_Y0 + 2);
    draw_centered2(0, DISPLAY_W, ANIM_Y0 + 24, "SNIFFING",      SCAN_FG,        LILY_BOOT_BG);
    draw_centered2(0, DISPLAY_W, ANIM_Y0 + 44, "BLUETOOTH",      LILY_BOOT_TEXT, LILY_BOOT_BG);
    draw_centered (0, DISPLAY_W, ANIM_Y0 + 64, "please wait...", wait_color,     LILY_BOOT_BG);
}

#define SCAN_WALK_H 36
#define SCAN_WALK_Y (ANIM_Y0 + 2)
#if SC_PANEL_PORTRAIT

#define SCAN_WALK_X_MIN (-75)
#define SCAN_WALK_X_MAX (DISPLAY_W - 25)
#else
#define SCAN_WALK_X_MIN 0
#define SCAN_WALK_X_MAX (DISPLAY_W - SNIFFCHECK_SNIFF_R1_W)
#endif

#if SC_PANEL_PORTRAIT
static const int16_t k_sniff_lane_y[] = { 0, 38, 138, 176 };
#define SNIFF_T1   78
#define SNIFF_T2   96
#define SNIFF_T3   116
#define SNIFF_TXT_Y0 76
#define SNIFF_TXT_Y1 136
#else
static const int16_t k_sniff_lane_y[] = { SCAN_WALK_Y };
#define SNIFF_T1   ANIM_T1
#define SNIFF_T2   ANIM_T2
#define SNIFF_T3   ANIM_T3
#endif
#define SNIFF_LANES ((int)(sizeof(k_sniff_lane_y) / sizeof(k_sniff_lane_y[0])))

int display_sniff_lanes(void) { return SNIFF_LANES; }

void display_sniff_clear_lane(int lane)
{
    if (lane < 0 || lane >= SNIFF_LANES) return;
    display_fill_rect(0, k_sniff_lane_y[lane], DISPLAY_W, SCAN_WALK_H, LILY_BOOT_BG);
}

void display_scan_stage_static(const char *subject)
{
    const uint16_t wait_color = rgb565be(160, 160, 160);
    display_clear(LILY_BOOT_BG);

    if (s_dog_us && esp_timer_get_time() - s_dog_us < 1000000)
        display_sniff_frame(s_dog_lane, s_dog_x, s_dog_left, s_dog_frame);
    anim_line    (0, DISPLAY_W, SNIFF_T1, "SNIFFING",      SCAN_FG,        LILY_BOOT_BG);
    anim_line    (0, DISPLAY_W, SNIFF_T2, subject,         LILY_BOOT_TEXT, LILY_BOOT_BG);
    draw_centered(0, DISPLAY_W, SNIFF_T3, "please wait...", wait_color,    LILY_BOOT_BG);
}

void display_scan_stage_subject(const char *subject)
{
    display_fill_rect(0, SNIFF_T2 - 1, DISPLAY_W, 17, LILY_BOOT_BG);
    anim_line(0, DISPLAY_W, SNIFF_T2, subject, LILY_BOOT_TEXT, LILY_BOOT_BG);
}

#if SC_PANEL_PORTRAIT
#define WALK_TEXT_Y (SNIFF_TXT_Y0 + 4)
#else
#define WALK_TEXT_Y (SCAN_WALK_Y + SCAN_WALK_H + 2)
#endif

#if SC_HAS_TOUCH
#define WALK_END_HINT "walking"
#else
#define WALK_END_HINT "[hold] end walk"
#endif

void display_walk_screen(const char *pup_name, uint32_t duration_sec,
                         uint16_t wifi, uint16_t ble, bool ending)
{
    (void)pup_name;
    const uint16_t dim   = rgb565be(160, 160, 160);

    const uint16_t wific = SCAN_FG;
    char timer[16], counts[28];

    if (duration_sec == 0 && wifi == 0 && ble == 0 && !ending) {
        display_clear(LILY_BOOT_BG);
    }

    unsigned mm = (unsigned)(duration_sec / 60), ss = (unsigned)(duration_sec % 60);
    snprintf(timer, sizeof(timer), "%u:%02u", mm, ss);
    snprintf(counts, sizeof(counts), "WiFi %u   BLE %u", (unsigned)wifi, (unsigned)ble);

#if SC_PANEL_PORTRAIT

    display_fill_rect(0, SNIFF_TXT_Y0, DISPLAY_W, SNIFF_TXT_Y1 - SNIFF_TXT_Y0, LILY_BOOT_BG);
#else
    display_fill_rect(0, WALK_TEXT_Y, DISPLAY_W, DISPLAY_H - WALK_TEXT_Y, LILY_BOOT_BG);
#endif
    draw_centered2(0, DISPLAY_W, WALK_TEXT_Y,      timer,  SCAN_FG, LILY_BOOT_BG);
    draw_centered (0, DISPLAY_W, WALK_TEXT_Y + 18, counts, wific,  LILY_BOOT_BG);
    draw_centered (0, DISPLAY_W, WALK_TEXT_Y + 28,
                   ending ? "join AP for report" : WALK_END_HINT,
                   ending ? LILY_BOOT_TEXT : dim, LILY_BOOT_BG);
}

void display_scan_walk_frame(int x, bool facing_left, int frame)
{
    display_sniff_frame(0, x, facing_left, frame);
}

void display_sniff_frame(int lane, int x, bool facing_left, int frame)
{
    int i = frame & 1;
    if (lane < 0 || lane >= SNIFF_LANES) lane = 0;
    const int y = k_sniff_lane_y[lane];
    s_dog_lane = (uint8_t)lane; s_dog_x = (int16_t)x; s_dog_left = facing_left; s_dog_frame = (uint8_t)i;
    s_dog_us = esp_timer_get_time();
    display_fill_rect(0, y, DISPLAY_W, SCAN_WALK_H, LILY_BOOT_BG);
    if (facing_left) {
        const uint16_t *px = i ? sniffcheck_sniff_l2 : sniffcheck_sniff_l1;
        const uint8_t *mask = i ? sniffcheck_sniff_l2_mask : sniffcheck_sniff_l1_mask;
        display_draw_image_masked(x, y,
                                  SNIFFCHECK_SNIFF_L1_W, SNIFFCHECK_SNIFF_L1_H,
                                  px, mask);
    } else {
        const uint16_t *px = i ? sniffcheck_sniff_r2 : sniffcheck_sniff_r1;
        const uint8_t *mask = i ? sniffcheck_sniff_r2_mask : sniffcheck_sniff_r1_mask;
        display_draw_image_masked(x, y,
                                  SNIFFCHECK_SNIFF_R1_W, SNIFFCHECK_SNIFF_R1_H,
                                  px, mask);
    }
}

int display_scan_walk_x_min(void) { return SCAN_WALK_X_MIN; }
int display_scan_walk_x_max(void) { return SCAN_WALK_X_MAX; }

void display_score_dig_frame(int frame)
{
    static const uint16_t *const dig_px[3] = {
        SNIFFCHECK_DIG_1, SNIFFCHECK_DIG_2, SNIFFCHECK_DIG_3,
    };
    static const uint8_t *const dig_mask[3] = {
        SNIFFCHECK_DIG_1_mask, SNIFFCHECK_DIG_2_mask, SNIFFCHECK_DIG_3_mask,
    };
    int i = ((frame % 3) + 3) % 3;
    int x = (DISPLAY_W - SNIFFCHECK_DIG_1_W) / 2;
    if (x < 0) x = 0;
    display_fill_rect(0, SCAN_WALK_Y, DISPLAY_W, SCAN_WALK_H, LILY_BOOT_BG);
    display_draw_image_masked(x, SCAN_WALK_Y,
                              SNIFFCHECK_DIG_1_W, SNIFFCHECK_DIG_1_H,
                              dig_px[i], dig_mask[i]);
}

void display_advisor_scoring_results(uint16_t n_nets, uint16_t n_ble)
{
    char wifi_lbl[] = "WiFi:";
    char ble_lbl[] = "BLE:";
    char wifi_n[8];
    char ble_n[8];
    const int seg_gap = 8;

    display_clear(LILY_BOOT_BG);
    display_fill_rect(0, SCAN_WALK_Y, DISPLAY_W, SCAN_WALK_H, LILY_BOOT_BG);
    anim_line(0, DISPLAY_W, ANIM_T1, "DIGGING INTO",  SCAN_FG,        LILY_BOOT_BG);
    anim_line(0, DISPLAY_W, ANIM_T2, "RESULTS",       LILY_BOOT_TEXT, LILY_BOOT_BG);

    snprintf(wifi_n, sizeof(wifi_n), "%u", (unsigned)n_nets);
    snprintf(ble_n, sizeof(ble_n), "%u", (unsigned)n_ble);

    int wifi_lbl_w = (int)strlen(wifi_lbl) * 6;
    int wifi_n_w   = (int)strlen(wifi_n) * 6;
    int ble_lbl_w  = (int)strlen(ble_lbl) * 6;
    int ble_n_w    = (int)strlen(ble_n) * 6;
    int total_w = wifi_lbl_w + wifi_n_w + seg_gap + ble_lbl_w + ble_n_w;
    int x = (DISPLAY_W - total_w) / 2;
    if (x < 0) x = 0;

    display_draw_string(x, ANIM_T3, wifi_lbl, SCAN_FG, LILY_BOOT_BG, 1);
    display_draw_string(x + wifi_lbl_w, ANIM_T3, wifi_n, SCAN_FG, LILY_BOOT_BG, 1);
    x += wifi_lbl_w + wifi_n_w + seg_gap;
    display_draw_string(x, ANIM_T3, ble_lbl, SCAN_FG, LILY_BOOT_BG, 1);
    display_draw_string(x + ble_lbl_w, ANIM_T3, ble_n, SCAN_FG, LILY_BOOT_BG, 1);
}

void display_advisor_summary(uint16_t n_nets, uint16_t n_ble,
                             uint8_t n_2g, uint8_t n_5g,
                             const ap_score_t *best)
{
    char buf[32];

    display_page_begin();
    display_draw_title("SCAN RESULT", NULL);

    snprintf(buf, sizeof(buf), "%u networks  %u BLE",
             (uint8_t)n_nets, (uint8_t)n_ble);
    draw_centered(UI_WIN_X, UI_WIN_W, 20, buf, ADV_FG, ADV_BG);

    snprintf(buf, sizeof(buf), "2.4GHz:%u   5GHz:%u", n_2g, n_5g);
    draw_centered(UI_WIN_X, UI_WIN_W, 29, buf, ADV_FG, ADV_BG);

    if (best) {
        char ssid[22];
        strlcpy(ssid, best->ssid, sizeof(ssid));
        draw_centered(UI_WIN_X, UI_WIN_W, 38, ssid, threat_band_color(best->threat_level), ADV_BG);
    } else {
        draw_centered(UI_WIN_X, UI_WIN_W, 38, "No safe network", UI_THEME_AVOID, ADV_BG);
    }

    if (best) {
        snprintf(buf, sizeof(buf), "ID:%u/100  %s",
                 best->identity_score, threat_word(best->threat_level));
        draw_centered(UI_WIN_X, UI_WIN_W, 47, buf, ADV_FG, ADV_BG);
    }

    draw_centered(0, DISPLAY_W, 56, "Showing best pick...",
                  rgb565be(160, 160, 160), ADV_BG);

    draw_centered(UI_WIN_X, UI_WIN_W, 65, "[BOOT]cycle [HOLD]rescan", ADV_FG, ADV_BG);
}

void display_advisor_recommend(const ap_score_t *ap, uint8_t rank,
                               uint16_t n_nets, uint8_t n_2g,
                               uint8_t n_5g, uint16_t n_ble)
{
    if (!ap) { display_advisor_no_safe(n_nets, n_2g, n_5g, n_ble); return; }

    uint16_t band_col = threat_band_color(ap->threat_level);
    char buf[32];
    char idx[16];
    int idx_px, idx_x;
    int ssid_area_w;

    display_page_begin();

    snprintf(idx, sizeof(idx), "%u/%u", (unsigned)rank, (unsigned)n_nets);
    display_draw_title(ap->ssid[0] ? ap->ssid : "<hidden>", idx);
    (void)idx_px; (void)idx_x; (void)ssid_area_w;

    display_draw_string(UI_WIN_X, UI_WIN_Y + 2, threat_word(ap->threat_level),
                        band_col, ADV_BG, 1);
    snprintf(buf, sizeof(buf), "ID:%u/100", ap->identity_score);
    display_draw_string(UI_WIN_X1 - (int)strlen(buf) * 6, UI_WIN_Y + 2,
                        buf, ADV_FG, ADV_BG, 1);

    const char *auth_str = "OPEN";
    if      (ap->auth >= WIFI_AUTH_WPA3_PSK) auth_str = "WPA3";
    else if (ap->auth >= WIFI_AUTH_WPA2_PSK) auth_str = "WPA2";
    else if (ap->auth >= WIFI_AUTH_WPA_PSK)  auth_str = "WPA";

    char reason[22];
    bool warn_color = false;
    if (ap->pwnagotchi)             { strlcpy(reason, "WARN: pwnagotchi",      sizeof(reason)); warn_color = true; }
    else if (ap->auto_fail)         { strlcpy(reason, "WARN: auto-blocked",    sizeof(reason)); warn_color = true; }
    else if (ap->twin_detected)     { strlcpy(reason, "WARN: poss evil-twin",  sizeof(reason)); warn_color = true; }
    else if (ap->karma_suspect)     { strlcpy(reason, "WARN: karma probe",     sizeof(reason)); warn_color = true; }
    else if (ap->eui_flags & EUI_FLAG_INVESTIGATION) { strlcpy(reason, "FLAG: pen-test tool",  sizeof(reason)); warn_color = true; }
    else if (ap->eui_flags & EUI_FLAG_FCC_COVERED)   { strlcpy(reason, "FLAG: FCC covered",    sizeof(reason)); warn_color = true; }
    else if (ap->eui_flags & EUI_FLAG_DEV_MODULE)    { strlcpy(reason, "FLAG: dev module",     sizeof(reason)); warn_color = true; }
    else if (ap->eui_flags & EUI_FLAG_SURVEILLANCE)  { strlcpy(reason, "FLAG: surveillance",   sizeof(reason)); warn_color = true; }
    else if (ap->eui_flags & EUI_FLAG_MAKER)         { strlcpy(reason, "FLAG: maker board",    sizeof(reason)); warn_color = true; }

    else if (ap->vendor_mismatch)   { strlcpy(reason, "CAUTION: 2nd vendor",   sizeof(reason)); warn_color = true; }
    else {

        char l = conf_mark(ap->lldp_count);
        char c = conf_mark(ap->cdp_count);
        char d = conf_mark(ap->dhcp_count);
        if (l || c || d) {
            if (l && c && d)      snprintf(reason, sizeof(reason), "L2L3 L%c C%c D%c", l, c, d);
            else if (l && c)      snprintf(reason, sizeof(reason), "L2 LLDP:%c CDP:%c", l, c);
            else if (l && d)      snprintf(reason, sizeof(reason), "L2L3 LLDP:%c DHCP:%c", l, d);
            else if (c && d)      snprintf(reason, sizeof(reason), "L2L3 CDP:%c DHCP:%c", c, d);
            else if (l)           snprintf(reason, sizeof(reason), "L2 LLDP:%c", l);
            else if (c)           snprintf(reason, sizeof(reason), "L2 CDP:%c", c);
            else                  snprintf(reason, sizeof(reason), "L3 DHCP:%c", d);
        } else if (ap->vendor[0]) {
            strlcpy(reason, ap->vendor, sizeof(reason));
        } else {
            strlcpy(reason, "Vendor unknown", sizeof(reason));
        }
    }
    uint16_t reason_col = warn_color ? UI_THEME_CAUTION : ADV_FG;
    draw_centered(UI_WIN_X, UI_WIN_W, 29, reason, reason_col, ADV_BG);

    snprintf(buf, sizeof(buf), "B:%s RSSI:%ddBm",
             ap->band_5g ? "5G" : "2G", (int)ap->rssi);
    draw_centered(UI_WIN_X, UI_WIN_W, 38, buf, UI_THEME_WIFI, ADV_BG);

    snprintf(buf, sizeof(buf), "ENC:%s PMF:%c WPS:%c",
             auth_str,
             ap->rsn_pmf_required ? 'r' : 'n',
             ap->has_wps ? 'y' : 'n');
    draw_centered(UI_WIN_X, UI_WIN_W, 47, buf, UI_THEME_OK, ADV_BG);

    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             ap->bssid[0], ap->bssid[1], ap->bssid[2],
             ap->bssid[3], ap->bssid[4], ap->bssid[5]);
    draw_centered(UI_WIN_X, UI_WIN_W, 56, buf, rgb565be(160, 160, 160), ADV_BG);
}

void display_advisor_no_safe(uint16_t n_nets, uint8_t n_2g,
                             uint8_t n_5g, uint16_t n_ble)
{
    char buf[32];

    display_page_begin();
    display_draw_title("NO SAFE WiFi", NULL);

    draw_centered(UI_WIN_X, UI_WIN_W, 20, "USE CELLULAR DATA",      UI_THEME_AVOID,  ADV_BG);
    draw_centered(UI_WIN_X, UI_WIN_W, 29, "All networks are risky", UI_THEME_CAUTION, ADV_BG);

    snprintf(buf, sizeof(buf), "%u networks scanned", (uint8_t)n_nets);
    draw_centered(UI_WIN_X, UI_WIN_W, 38, buf, ADV_FG, ADV_BG);

    snprintf(buf, sizeof(buf), "2.4GHz:%u  5GHz:%u  BLE:%u", n_2g, n_5g, (uint8_t)n_ble);
    draw_centered(UI_WIN_X, UI_WIN_W, 47, buf, ADV_FG, ADV_BG);

    draw_centered(UI_WIN_X, UI_WIN_W, 56, "Stay off public WiFi", UI_THEME_CAUTION, ADV_BG);
#if !SC_HAS_TOUCH
    draw_centered(UI_WIN_X, UI_WIN_W, 65, "[HOLD] rescan",        ADV_FG,        ADV_BG);
#endif
}

#if SC_PANEL_LARGE
#define DETAILS_TITLE_FG   UI_THEME_TITLE
#define DETAILS_DIVIDER    UI_THEME_DIVIDER
#define DETAILS_PAGE_FG    UI_THEME_MUTED
#define DETAILS_FOOTER_FG  UI_THEME_MUTED
#define DETAILS_BG         UI_THEME_BG
#define DETAILS_FG         UI_THEME_INK
#else
#define DETAILS_TITLE_FG   rgb565be(0x00, 0xFF, 0x00)
#define DETAILS_DIVIDER    rgb565be(0x00, 0x7A, 0x00)
#define DETAILS_PAGE_FG    rgb565be(160, 160, 160)
#define DETAILS_FOOTER_FG  rgb565be(120, 120, 120)
#define DETAILS_BG         COLOR_BLACK
#define DETAILS_FG         UI_THEME_INK
#endif

static uint16_t pdc_class_row_color(uint8_t evclass)
{
    switch (evclass) {
    case PDC_CLASS_PHYSICAL_STRONG:    return UI_THEME_SAFE;
    case PDC_CLASS_PHYSICAL_CANDIDATE: return UI_THEME_OK;
    default:                           return DETAILS_PAGE_FG;
    }
}

static bool s_details_replay;

void display_details_set_replay(bool replay) { s_details_replay = replay; }

void display_details_chrome_actions(const char *title, uint8_t page_idx,
                                    uint8_t page_total,
                                    const char *act1, const char *act2)
{

    s_card_overflow = false;
    s_card_dropped = 0;

    display_page_begin();

    char ind[12];
    snprintf(ind, sizeof(ind), "%s%u/%u", s_details_replay ? "R " : "",
             (unsigned)(page_idx + 1), (unsigned)page_total);

#if SC_PANEL_LARGE

    display_draw_title(title, ind);
#else
    display_fill_rect(UI_WIN_X, 0, UI_WIN_W, 18, DETAILS_BG);
    if (title && title[0]) {
        display_draw_string(UI_WIN_X, 5, title, DETAILS_TITLE_FG, DETAILS_BG, 1);
    }
    int ind_px = (int)strlen(ind) * 6;

    int ind_x  = UI_WIN_X1 - ind_px - 1;
    if (ind_x < UI_WIN_X) ind_x = UI_WIN_X;
    display_draw_string(ind_x, 5, ind, DETAILS_PAGE_FG, DETAILS_BG, 1);

    display_fill_rect(UI_WIN_X, 18, UI_WIN_W, 1, DETAILS_DIVIDER);
#endif

#if SC_HAS_TOUCH

    sc_abar_draw(act1, act2, "back");
#else
    char footer[32];
    snprintf(footer, sizeof(footer), "[1] %s  [2] %s",
             act1 ? act1 : "", act2 ? act2 : "");
    int foot_px = (int)strlen(footer) * 6;
    int foot_x  = (DISPLAY_W - foot_px) / 2;
    if (foot_x < 0) foot_x = 0;
    display_draw_string(foot_x, 70, footer, DETAILS_FOOTER_FG, DETAILS_BG, 1);
#endif
}

void display_details_chrome_footer(const char *title, uint8_t page_idx,
                                   uint8_t page_total, const char *footer)
{

    (void)footer;
    display_details_chrome_actions(title, page_idx, page_total, "more", "next");
}

void display_details_chrome(const char *title, uint8_t page_idx, uint8_t page_total)
{
    display_details_chrome_actions(title, page_idx, page_total, "more", "back");
}

#define DETAILS_COLS_PER_ROW UI_WIN_COLS

#define DETAILS_ROWS  5

#if SC_PANEL_LARGE
#define DETAILS_ROW_PITCH  (UI_WIN_H / DETAILS_ROWS)
#define DETAILS_ROW_TOP    (UI_WIN_Y + (DETAILS_ROW_PITCH - 8) / 2)
static inline int det_row_y(uint8_t row)
{
    return DETAILS_ROW_TOP + (int)row * DETAILS_ROW_PITCH;
}

#define DETAILS_BADGE_Y  (UI_WIN_Y1 - SNIFFCHECK_SAFE_H - 2)
#else
static const int DETAILS_ROW_Y[DETAILS_ROWS] = { 20, 29, 38, 47, 56 };
static inline int det_row_y(uint8_t row) { return DETAILS_ROW_Y[row]; }
#define DETAILS_BADGE_Y  47
#endif

static void det_row(uint8_t row, uint16_t fg, const char *text)
{
    if (row >= DETAILS_ROWS) return;
    char buf[48];
    strlcpy(buf, text ? text : "", sizeof(buf));
    display_fit_cols(buf, sizeof(buf), DETAILS_COLS_PER_ROW);
    display_draw_string(UI_WIN_X, det_row_y(row), buf, fg, DETAILS_BG, 1);
}

static bool det_is_number(const char *v)
{
    if (!v || !*v) return false;
    bool digit = false;
    for (const char *q = v; *q; q++) {
        if (*q >= '0' && *q <= '9') { digit = true; continue; }
        if (strchr("+-. ,/%:x", *q))  continue;

        if (digit && strchr("dBmsKMGkHzip", *q)) continue;
        return false;
    }
    return digit;
}

static void det_kv(uint8_t row, const char *label, const char *value,
                   uint16_t vcol)
{
    if (row >= DETAILS_ROWS) return;
    const int y = det_row_y(row);

    char lbuf[40];
    snprintf(lbuf, sizeof(lbuf), "%s:", label ? label : "");

    const char *val = value ? value : "";
    int vlen = (int)strlen(val);
    int cols = UI_COLS_FROM(UI_WIN_X);

    int lcols = cols - vlen - 1;
    if (lcols < 3) {

        display_fit_cols(lbuf, sizeof(lbuf), cols);
        display_draw_string(UI_WIN_X, y, lbuf, DETAILS_FG, DETAILS_BG, 1);
        return;
    }
    display_fit_cols(lbuf, sizeof(lbuf), lcols);

    display_draw_string(UI_WIN_X, y, lbuf, DETAILS_FG, DETAILS_BG, 1);

    if (!*val) return;
    if (vcol == UI_THEME_MUTED)
        vcol = det_is_number(val) ? UI_THEME_NUM : UI_THEME_MUTED;

    int vx = UI_WIN_X1 - vlen * 6;
    int min_x = UI_WIN_X + ((int)strlen(lbuf) + 1) * 6;
    if (vx < min_x) vx = min_x;
    display_draw_string(vx, y, val, vcol, DETAILS_BG, 1);
}

static uint8_t det_row_wrap(uint8_t start_row, uint8_t max_rows,
                             uint16_t fg, const char *text)
{
    if (!text || !*text || !max_rows || start_row >= DETAILS_ROWS) return 0;
    if (start_row + max_rows > DETAILS_ROWS)
        max_rows = DETAILS_ROWS - start_row;

    char buf[DETAILS_COLS_PER_ROW + 4];
    uint8_t rows = 0;
    const char *p = text;

    while (*p && rows < max_rows) {

        while (*p == ' ' || *p == '\n') p++;
        if (!*p) break;

        size_t remaining = strlen(p);
        bool last_row = (rows + 1 == max_rows);
        size_t cap = DETAILS_COLS_PER_ROW;
        bool will_overflow = last_row && remaining > cap;
        if (will_overflow) cap -= 3;

        size_t n = remaining < cap ? remaining : cap;
        if (n < remaining) {

            size_t bp = n;
            while (bp > 0 && p[bp] != ' ') bp--;
            if (bp > 8) n = bp;
        }

        memcpy(buf, p, n);
        buf[n] = '\0';

        while (n > 0 && buf[n-1] == ' ') buf[--n] = '\0';

        if (will_overflow) strlcat(buf, "...", sizeof(buf));

        det_row(start_row + rows, fg, buf);
        rows++;
        p += n;
    }
    return rows;
}

static uint16_t verdict_color(uint8_t v)
{
    switch (v) {
    case VERDICT_GREEN:  return UI_THEME_SAFE;
    case VERDICT_YELLOW: return UI_THEME_OK;
    case VERDICT_ORANGE: return UI_THEME_CAUTION;
    case VERDICT_RED:    return UI_THEME_AVOID;
    default:             return DETAILS_FG;
    }
}

static uint16_t threat_color(uint8_t threat_level)
{
    return verdict_color(analyzer_threat_to_verdict(threat_level));
}

static uint16_t score_color(uint8_t score)
{
    if (score >= 90) return UI_THEME_SAFE;
    if (score >= 70) return UI_THEME_OK;
    if (score >= 50) return UI_THEME_CAUTION;
    return UI_THEME_AVOID;
}

static uint16_t rssi_color(int8_t rssi)
{
    if (rssi >= -75) return UI_THEME_SAFE;
    if (rssi >= -88) return UI_THEME_OK;
    return UI_THEME_OK;
}

static uint16_t auth_color(wifi_auth_mode_t a)
{
    switch (a) {
    case WIFI_AUTH_WPA3_PSK:
    case WIFI_AUTH_WPA3_ENTERPRISE:
    case WIFI_AUTH_WPA2_WPA3_PSK:   return UI_THEME_SAFE;
    case WIFI_AUTH_WPA2_PSK:
    case WIFI_AUTH_ENTERPRISE:      return UI_THEME_SAFE;
    case WIFI_AUTH_WPA_WPA2_PSK:    return UI_THEME_OK;
    case WIFI_AUTH_WPA_PSK:         return UI_THEME_CAUTION;
    case WIFI_AUTH_WEP:             return UI_THEME_AVOID;
    case WIFI_AUTH_OPEN:            return UI_THEME_CAUTION;
    default:                         return DETAILS_FG;
    }
}

static uint16_t class_color(uint8_t cls)
{
    switch (cls) {
    case EUI_CLASS_INVESTIGATION:
    case EUI_CLASS_ATTACK_SIGNAL:     return UI_THEME_AVOID;
    case EUI_CLASS_SURVEILLANCE_CAM:
    case EUI_CLASS_DEV_MODULE:        return UI_THEME_CAUTION;

    case EUI_CLASS_TRACKER:
    case EUI_CLASS_DRONE:
    case EUI_CLASS_SURVEILLANCE_OUI:
    case EUI_CLASS_MAKER_BOARD:       return UI_THEME_OK;
    case EUI_CLASS_ENTERPRISE_AP:
    case EUI_CLASS_STANDARDS:         return UI_THEME_SAFE;
    case EUI_CLASS_PHONE:
    case EUI_CLASS_MOBILE:
    case EUI_CLASS_TABLET:
    case EUI_CLASS_LAPTOP:
    case EUI_CLASS_AUDIO:
    case EUI_CLASS_WEARABLE:
    case EUI_CLASS_SMART_GLASSES:
    case EUI_CLASS_IOT_HUB:
    case EUI_CLASS_IOT_LEAF:
    case EUI_CLASS_BEACON:            return rgb565be(0x40, 0xC4, 0xF6);
    case EUI_CLASS_MEDICAL:
    case EUI_CLASS_VEHICLE:
    case EUI_CLASS_ACCESS_CONTROL:    return UI_THEME_OK;
    default:                          return DETAILS_PAGE_FG;
    }
}

const char *display_auth_word(wifi_auth_mode_t a)
{
    switch (a) {
    case WIFI_AUTH_OPEN:            return "Open";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA+2";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2+3";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3";
    case WIFI_AUTH_ENTERPRISE:      return "ENT";
    case WIFI_AUTH_WPA3_ENTERPRISE: return "WPA3-E";
    default:                         return "?";
    }
}

static void todo_append(char *buf, size_t sz, const char *s)
{
    if (buf[0]) strlcat(buf, " ", sz);
    strlcat(buf, s, sz);
}

static const char *lite_wifi_lead(uint8_t verdict)
{
    switch (verdict) {
    case VERDICT_GREEN:  return "Safe to connect.";
    case VERDICT_YELLOW: return "OK for light use.";
    case VERDICT_ORANGE: return "Risky network.";
    case VERDICT_RED:    return "Do not connect.";
    default:             return "Be cautious.";
    }
}

static void wifi_likely_kind(const ap_score_t *ap, char *out, size_t sz)
{
    switch (ap->device_class) {
    case EUI_CLASS_ENTERPRISE_AP:    strlcpy(out, "Business Wi-Fi network.", sz); return;
    case EUI_CLASS_CONSUMER_AP:
        if (ap->vendor[0]) snprintf(out, sz, "Home/office router (%.20s).", ap->vendor);
        else               strlcpy(out, "Home or office router.", sz);
        return;
    case EUI_CLASS_MOBILE:
    case EUI_CLASS_PHONE:            strlcpy(out, "Phone hotspot.", sz); return;
    case EUI_CLASS_SURVEILLANCE_CAM: strlcpy(out, "Security camera's Wi-Fi.", sz); return;
    case EUI_CLASS_SURVEILLANCE_OUI: strlcpy(out, "Maybe surveillance gear (OUI match).", sz); return;
    case EUI_CLASS_IOT_HUB:
    case EUI_CLASS_IOT_LEAF:         strlcpy(out, "Smart-home device.", sz); return;
    case EUI_CLASS_INVESTIGATION:
    case EUI_CLASS_ATTACK_SIGNAL:    strlcpy(out, "Hacking or test tool.", sz); return;
    case EUI_CLASS_MAKER_BOARD:
    case EUI_CLASS_DEV_MODULE:       strlcpy(out, "Hobby board, not a router.", sz); return;
    default: break;
    }
    if (mac_is_laa(ap->bssid)) {
        strlcpy(out, "Hidden maker ID - often a phone hotspot or travel router.", sz);
        return;
    }
    if (ap->vendor[0])                  snprintf(out, sz, "Wi-Fi router by %.24s.", ap->vendor);
    else if (ap->auth == WIFI_AUTH_OPEN) strlcpy(out, "Open public network.", sz);
    else                                 strlcpy(out, "Unidentified Wi-Fi device.", sz);
}

static bool wifi_todo_findings(const ap_score_t *ap, char *buf, size_t sz,
                               bool first_only)
{
    bool any = false, done = false;
    #define EMITW(cond, txt) do { \
        if (!done && (cond)) { todo_append(buf, sz, txt); any = true; \
                               if (first_only) done = true; } \
    } while (0)
    EMITW(ap->pwnagotchi, "Wi-Fi attack tool (pwnagotchi) capturing handshakes.");
    EMITW(ap->auto_fail || (ap->eui_flags & EUI_FLAG_KNOWN_MALICIOUS),
          "Flagged as a known malicious network.");
    EMITW(ap->karma_suspect, "Answers to any network name (rogue AP).");
    EMITW(ap->open_clone || ap->twin_detected,
          "Impersonates a nearby network (evil twin).");
    EMITW(ap->vendor_mismatch, "Another maker's hardware shares this network name — verify ownership.");
    EMITW(ap->deauth_flood, "Nearby devices are being kicked off Wi-Fi.");
    EMITW((ap->eui_flags & EUI_FLAG_INVESTIGATION) != 0,
          "Hardware matches a known pen-test tool.");
    EMITW(ap->auth == WIFI_AUTH_OPEN, "Open: traffic is unencrypted and readable.");
    #undef EMITW
    return any;
}

static void wifi_todo_note(const ap_score_t *ap, char *buf, size_t sz, bool adv)
{
    buf[0] = '\0';

    uint8_t v = analyzer_threat_to_verdict(ap->threat_level);
    switch (v) {
    case VERDICT_YELLOW: todo_append(buf, sz, "Fine for browsing, but skip logins and banking."); break;
    case VERDICT_ORANGE: todo_append(buf, sz, "Prefer cellular data."); break;
    case VERDICT_RED:    todo_append(buf, sz, "Use your cellular data instead."); break;
    default:

        if (!adv && ap->auth != WIFI_AUTH_OPEN) {
            if (mac_is_laa(ap->bssid))
                todo_append(buf, sz, "If it is your hotspot, connect. If not, pick a name you recognize.");
            else
                todo_append(buf, sz, "Connect with the password you normally use for it.");
        }
        break;
    }

    bool found = wifi_todo_findings(ap, buf, sz,!adv);

    if (!found && v == VERDICT_GREEN) {
        if (ap->vendor[0]) {
            char m[48];
            snprintf(m, sizeof(m), "Recognized maker: %.20s.", ap->vendor);
            todo_append(buf, sz, m);
            todo_append(buf, sz, "Confirm the exact name with the owner.");
        } else {
            todo_append(buf, sz, "Confirm the exact name with the owner.");
        }
    }

    if (ap->has_wps && (adv || (!found && v != VERDICT_GREEN)))
        todo_append(buf, sz, "WPS on (minor risk).");

    if (adv && ap->pmkid_exposed)
        todo_append(buf, sz, "Password is offline-crackable; WPA3 avoids it.");
}

static bool eui_flags_to_str(uint16_t f, char *buf, size_t sz)
{
    buf[0] = '\0';
    static const struct { uint16_t bit; const char *tok; } MAP[] = {
        { EUI_FLAG_KNOWN_MALICIOUS,  "MALICIOUS" },
        { EUI_FLAG_INVESTIGATION,    "INVEST"    },
        { EUI_FLAG_SURVEILLANCE,     "SURVEIL"   },
        { EUI_FLAG_FCC_COVERED,      "FCC_COV"   },
        { EUI_FLAG_DEV_MODULE,       "DEVMOD"    },
        { EUI_FLAG_MAKER,            "MAKER"     },
        { EUI_FLAG_STANDARDS,        "STD"       },
        { EUI_FLAG_ENTERPRISE_GRADE, "ENT"       },
        { EUI_FLAG_CONSUMER_GRADE,   "CONSUMER"  },
        { EUI_FLAG_IOT_DEVICE,       "IOT"       },
        { EUI_FLAG_MOBILE_DEVICE,    "MOBILE"    },
        { EUI_FLAG_FCC_APPROVED,     "FCC_OK"    },
        { EUI_FLAG_PRIVATE_ASSIGN,   "PRIV"      },
        { EUI_FLAG_REGISTRY_CID,     "CID"       },
        { EUI_FLAG_REGISTRY_OUI28,   "OUI28"     },
        { EUI_FLAG_REGISTRY_OUI36,   "OUI36"     },
    };
    for (size_t i = 0; i < sizeof(MAP) / sizeof(MAP[0]); i++) {
        if (f & MAP[i].bit) {
            if (buf[0]) strlcat(buf, " ", sz);
            strlcat(buf, MAP[i].tok, sz);
        }
    }
    return buf[0] != '\0';
}

uint8_t display_details_wifi_adv(const ap_score_t *ap,
                                  const vetter_result_t *v,
                                  const ble_results_t *ble,
                                  uint8_t page_idx)
{
    const uint8_t TOTAL = 8;
    if (!ap) { display_details_chrome("WIFI", 0, TOTAL); return TOTAL; }
    uint8_t p = page_idx % TOTAL;

    char title[24];
    static const char *page_titles[] = {
        "IDENTITY", "SECURITY", "THREAT", "CHECKS",
        "OBSERVED", "CLUSTER", "SUMMARY", "WHAT TO DO",
    };
    snprintf(title, sizeof(title), "WIFI %s", page_titles[p]);
    display_details_chrome_actions(title, p, TOTAL, "more", "next");

    char buf[64];
    int y;

    switch (p) {

    case 0:

        y = display_draw_card_line(UI_CARD_TOP,
                                   ap->ssid[0] ? ap->ssid : "(hidden)",
                                   ap->ssid[0] ? threat_color(ap->threat_level)
                                               : UI_THEME_MUTED);

        snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                 ap->bssid[0], ap->bssid[1], ap->bssid[2],
                 ap->bssid[3], ap->bssid[4], ap->bssid[5]);
        y = display_draw_card_row(y, "BSSID", buf, UI_THEME_MUTED, UI_THEME_INK);

        snprintf(buf, sizeof(buf), "%.44s  /%u",
                 ap->vendor[0] ? ap->vendor : "Unknown",
                 (unsigned)(ap->mac_match_len ? ap->mac_match_len : 24));
        y = display_draw_card_row(y, "Vendor", buf, UI_THEME_MUTED,
                                  ap->vendor[0] ? UI_THEME_INK : UI_THEME_CAUTION);

        y = display_draw_card_row(y, "Class", eui_class_label(ap->device_class),
                                  UI_THEME_MUTED, class_color(ap->device_class));

        snprintf(buf, sizeof(buf), "%s, %d dBm",
                 ap->band_5g ? "5 GHz" : "2.4 GHz", (int)ap->rssi);
        y = display_draw_card_row(y, "Radio", buf, UI_THEME_MUTED, UI_THEME_INK);

        snprintf(buf, sizeof(buf), "%u/100, confidence %u",
                 ap->identity_score, ap->identity_conf);
        y = display_draw_card_row(y, "Identity", buf, UI_THEME_MUTED,
                                  score_color(ap->identity_score));

        snprintf(buf, sizeof(buf), "base %u, hygiene -%u",
                 ap->base_quality, ap->hygiene);
        y = display_draw_card_row(y, "Quality", buf, UI_THEME_MUTED, UI_THEME_MUTED);

        y = display_draw_card_row(y, "Threat", threat_word(ap->threat_level),
                                  UI_THEME_MUTED, threat_color(ap->threat_level));
        break;

    case 1:
        y = UI_CARD_TOP;

        y = display_draw_card_row(y, "Auth", display_auth_word(ap->auth),
                                  UI_THEME_MUTED, auth_color(ap->auth));

        y = display_draw_card_row(y, "PMF",
                ap->rsn_pmf_required ? "Required, and capable"
              : ap->has_rsn          ? "Capable, not required"
                                     : "Not offered",
                UI_THEME_MUTED,
                ap->rsn_pmf_required ? UI_THEME_SAFE : UI_THEME_CAUTION);

        y = display_draw_card_row(y, "WPS",
                ap->pmkid_exposed ? "On, and the PMKID is exposed"
              : ap->has_wps       ? "On - PIN attacks apply"
                                  : "Off",
                UI_THEME_MUTED,
                (ap->has_wps || ap->pmkid_exposed) ? UI_THEME_CAUTION
                                                   : UI_THEME_SAFE);

        if (ap->rsn_group_suite) {
            snprintf(buf, sizeof(buf), "%02X:%02X:%02X suite %u",
                     ap->rsn_group_oui[0], ap->rsn_group_oui[1],
                     ap->rsn_group_oui[2], (unsigned)ap->rsn_group_suite);
            y = display_draw_card_row(y, "RSN group", buf,
                                      UI_THEME_MUTED, UI_THEME_INK);
        }

        y = display_draw_card_row(y, "Country",
                ap->country_code[0] ? ap->country_code : "Not advertised",
                UI_THEME_MUTED,
                ap->country_code[0] ? UI_THEME_INK : UI_THEME_MUTED);
        break;

    case 2: {
        y = display_draw_card_line(UI_CARD_TOP, threat_word(ap->threat_level),
                                   threat_color(ap->threat_level));

        char sig[128] = "";
        if (ap->pwnagotchi)      strlcat(sig, "Pwnagotchi, ", sizeof(sig));
        if (ap->open_clone)      strlcat(sig, "open clone, ", sizeof(sig));
        if (ap->karma_suspect)   strlcat(sig, "KARMA, ",      sizeof(sig));
        if (ap->deauth_flood)    strlcat(sig, "deauth flood, ", sizeof(sig));
        if (ap->twin_detected)   strlcat(sig, "evil twin, ",  sizeof(sig));
        if (ap->vendor_mismatch) strlcat(sig, "vendor mismatch, ", sizeof(sig));
        if (ap->has_wps)         strlcat(sig, "WPS on, ",     sizeof(sig));
        if (ap->has_rsn && !ap->rsn_pmf_required)
            strlcat(sig, "no PMF, ", sizeof(sig));
        size_t sl = strlen(sig);
        if (sl >= 2) sig[sl - 2] = '\0';

        y = display_draw_card_row(y, "Findings", sig[0] ? sig : "None",
                                  UI_THEME_MUTED,
                                  sig[0] ? threat_color(ap->threat_level)
                                         : UI_THEME_SAFE);

        char fl[96];
        eui_flags_to_str(ap->eui_flags, fl, sizeof(fl));
        y = display_draw_card_row(y, "Flags", fl[0] ? fl : "None",
                                  UI_THEME_MUTED,
                                  fl[0] ? UI_THEME_INK : UI_THEME_MUTED);

        if (v)
            y = display_draw_card_row(y, "Blocked", v->blocked ? "YES" : "No",
                                      UI_THEME_MUTED,
                                      v->blocked ? UI_THEME_AVOID : UI_THEME_SAFE);
        break;
    }

    case 3: {
        y = UI_CARD_TOP;
        if (!v) {
            display_draw_card_row(y, "", "The vetter has not run.",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
            break;
        }
        static const char *check_name[6] = {
            "SSID", "Blocklist", "Crypto", "LAA", "Twin", "Clone",
        };
        uint8_t alerts = 0;
        for (uint8_t i = 0; i < 6; i++) {
            const char *reason = vetter_check_reason(ap, v, i);
            const bool  bad    = (v->check[i] == VETTER_ALERT);
            const bool  warn   = (v->check[i] == VETTER_WARN);
            if (bad) alerts++;
            y = display_draw_card_row(y, check_name[i],
                                      reason ? reason
                                             : (bad ? "Alert" : warn ? "Warning" : "Pass"),
                                      UI_THEME_MUTED,
                                      bad  ? UI_THEME_AVOID
                                    : warn ? UI_THEME_CAUTION : UI_THEME_SAFE);
        }
        if (!alerts)
            display_draw_card_row(y, "", "All checks pass.",
                                  UI_THEME_MUTED, UI_THEME_SAFE);
        break;
    }

    case 4: {
        y = UI_CARD_TOP;

        snprintf(buf, sizeof(buf), "CDP %u, LLDP %u, DHCP %u  (%u/3 signals)",
                 ap->cdp_count, ap->lldp_count, ap->dhcp_count,
                 ap->l2l3_signal_count);
        y = display_draw_card_row(y, "L2/L3", buf, UI_THEME_MUTED,
                                  ap->l2l3_signal_count ? UI_THEME_SAFE
                                                        : UI_THEME_MUTED);

        if (ap->cdp_device_id[0])
            y = display_draw_card_row(y, "CDP name", ap->cdp_device_id,
                                      UI_THEME_MUTED, UI_THEME_SAFE);
        if (ap->lldp_system_name[0])
            y = display_draw_card_row(y, "LLDP", ap->lldp_system_name,
                                      UI_THEME_MUTED, UI_THEME_SAFE);
        if (ap->dhcp_vendor_class[0]) {

            ssid_category_t dc = pii_classify(ap->dhcp_vendor_class);
            y = display_draw_card_row(y, "DHCP", ap->dhcp_vendor_class,
                                      UI_THEME_MUTED,
                                      dc == SSID_CAT_OTHER ? UI_THEME_SAFE
                                                           : display_pii_colour(dc));
        }

        for (uint8_t k = 0; k < ap->vendor_ie_count; k++) {
            if (ap->vendor_ie_names[k]) {
                y = display_draw_card_row(y, k ? "" : "Vendor IE",
                                          ap->vendor_ie_names[k],
                                          UI_THEME_MUTED, UI_THEME_INK);
            } else {
                snprintf(buf, sizeof(buf), "%02X:%02X:%02X",
                         ap->vendor_ie_ouis[k][0], ap->vendor_ie_ouis[k][1],
                         ap->vendor_ie_ouis[k][2]);
                y = display_draw_card_row(y, k ? "" : "Vendor IE", buf,
                                          UI_THEME_MUTED, UI_THEME_MUTED);
            }
        }

        if (ap->wps_manufacturer[0]) {
            uint16_t wf = 0; uint8_t wc = 0;
            const char *resolved = eui_lookup_wps(ap->wps_manufacturer, &wf, &wc);
            y = display_draw_card_row(y, "WPS mfr",
                                      resolved ? resolved : ap->wps_manufacturer,
                                      UI_THEME_MUTED, UI_THEME_INK);
        }

        snprintf(buf, sizeof(buf), "%08lX", (unsigned long)ap->ie_pattern_hash);
        y = display_draw_card_row(y, "IE print", buf,
                                  UI_THEME_MUTED, UI_THEME_MUTED);
        break;
    }

    case 5: {
        pdc_peer_t peers[6];
        uint8_t total = 0;
        uint8_t np = pdc_peers_of_mac(PDC_NODE_WIFI, ap->bssid,
                                      peers, 6, &total);
        if (np == 0) {
            y = display_draw_card_line(UI_CARD_TOP, "No cluster peers",
                                       UI_THEME_MUTED);
            display_draw_card_row(y, "", "No radio shares hardware evidence "
                                         "with this AP.",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
            break;
        }
        snprintf(buf, sizeof(buf), "%u link%s", (unsigned)total,
                 total == 1 ? "" : "s");
        y = display_draw_card_line(UI_CARD_TOP, buf, UI_THEME_SAFE);

        for (uint8_t i = 0; i < np; i++) {
            const pdc_peer_t *pe = &peers[i];
            char id[20];
            if (pe->kind == PDC_NODE_BLE && ble && pe->idx < ble->count &&
                ble->devices[pe->idx].name[0]) {
                snprintf(id, sizeof(id), "%.18s", ble->devices[pe->idx].name);
            } else {
                snprintf(id, sizeof(id), "%02X:%02X:%02X",
                         pe->mac[3], pe->mac[4], pe->mac[5]);
            }
            snprintf(buf, sizeof(buf), "%u%%  %s  %s",
                     (unsigned)pe->confidence,
                     pdc_evidence_short(pe->evidence), id);
            y = display_draw_card_row(y,
                                      pe->kind == PDC_NODE_WIFI ? "Wi-Fi" : "BLE",
                                      buf, UI_THEME_MUTED,
                                      pdc_class_row_color(pe->evclass));
        }
        break;
    }

    case 6: {
        const char *sm = v ? v->summary : "(no summary)";
        if (!sm || !sm[0]) sm = "(empty)";
        det_row_wrap(0, 5, DETAILS_FG, sm);
        break;
    }

    default: {
        char note[256];
        wifi_todo_note(ap, note, sizeof(note), true);
        uint8_t tv = analyzer_threat_to_verdict(ap->threat_level);
        uint8_t row = det_row_wrap(0, 1, verdict_color(tv), lite_wifi_lead(tv));
        if (note[0] && row < 5)
            det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, note);
        break;
    }
    }
    return TOTAL;
}

uint8_t display_details_wifi_lite(const ap_score_t *ap,
                                   const vetter_result_t *v,
                                   uint8_t page_idx)
{
    const uint8_t TOTAL = 3;
    (void)v;
    if (!ap) { display_details_chrome("WIFI", 0, TOTAL); return TOTAL; }
    uint8_t p = page_idx % TOTAL;

    static const char *titles[] = { "ABOUT", "WHY?", "WHAT TO DO" };

    display_details_chrome_actions(titles[p], p, TOTAL, "page", "next");

    switch (p) {
    case 0: {

        uint8_t row = det_row_wrap(0, 2, DETAILS_FG, ap->ssid);

        if (row < 3) {
            char kind[64];
            wifi_likely_kind(ap, kind, sizeof(kind));
            row += det_row_wrap(row, (uint8_t)(3 - row), DETAILS_PAGE_FG, kind);
        }

        display_blit_verdict(DETAILS_BADGE_Y,
                             analyzer_threat_to_verdict(ap->threat_level));
        break;
    }
    case 1: {
        char lines[2][64];
        uint8_t n = vetter_lite_reasons(ap, lines);
        uint8_t row = 0;
        if (n >= 1) {

            uint8_t cap = (n >= 2) ? 2 : 5;
            row += det_row_wrap(row, cap, DETAILS_FG, lines[0]);
        }
        if (n >= 2 && row < 5) {
            if (row < 4) row++;
            row += det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, lines[1]);
        }
        if (n == 0) det_row(0, DETAILS_PAGE_FG, "No reason data.");
        break;
    }
    case 2: {
        char note[192];
        wifi_todo_note(ap, note, sizeof(note),false);
        uint8_t tv = analyzer_threat_to_verdict(ap->threat_level);
        uint8_t row = det_row_wrap(0, 1, verdict_color(tv), lite_wifi_lead(tv));
        if (note[0] && row < 5)
            det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, note);
        break;
    }
    }
    return TOTAL;
}

static const char *lite_ble_lead(uint8_t cls);
static void ble_todo_note(const ble_device_t *d, uint8_t cls,
                          char *buf, size_t sz, bool adv);

static const char *addr_subtype_str(ble_addr_subtype_t s)
{
    switch (s) {
    case BLE_ADDR_SUB_PUBLIC:        return "Public";
    case BLE_ADDR_SUB_STATIC_RANDOM: return "Static";
    case BLE_ADDR_SUB_RPA:           return "RPA";
    case BLE_ADDR_SUB_NRPA:          return "NRPA";
    default:                          return "?";
    }
}

uint8_t display_details_ble_adv(const ble_device_t *d,
                                const ap_score_t *scores, uint16_t count,
                                uint8_t page_idx)
{
    const uint8_t TOTAL = (d && d->has_rid) ? 8 : 7;
    if (!d) { display_details_chrome("BLE", 0, TOTAL); return TOTAL; }
    uint8_t p = page_idx % TOTAL;

    static const char *titles[] = {
        "BLE IDENTITY", "MATCHES", "SIGNAL", "SCORE",
        "EVIDENCE", "CLUSTER", "WHAT TO DO", "DRONE",
    };
    display_details_chrome_actions(titles[p], p, TOTAL, "more", "next");

    char buf[80];
    int y;

    switch (p) {

    case 0: {

        y = display_draw_card_line(UI_CARD_TOP,
                                   d->name[0] ? d->name : "(no name)",
                                   d->name[0] ? threat_color(d->threat_level)
                                              : UI_THEME_MUTED);

        if (d->name[0]) {
            ssid_category_t nc = pii_classify(d->name);
            const char *note = pii_severity_note(nc);
            if (note)
                y = display_draw_card_row(y, "Name", note, UI_THEME_MUTED,
                                          display_pii_colour(nc));
        }

        snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X  %s",
                 d->addr[0], d->addr[1], d->addr[2],
                 d->addr[3], d->addr[4], d->addr[5],
                 addr_subtype_str(d->addr_subtype));
        y = display_draw_card_row(y, "Address", buf, UI_THEME_MUTED, UI_THEME_INK);

        if (d->rot.verdict == BLE_ROT_NOTABLE || d->rot.verdict == BLE_ROT_CONCERN) {
            snprintf(buf, sizeof(buf), "unchanged %u min",
                     (unsigned)(d->rot.held_ms / 60000u));
            y = display_draw_card_row(y, "Private?", buf, UI_THEME_MUTED,
                                      d->rot.verdict == BLE_ROT_CONCERN
                                          ? UI_THEME_CAUTION : UI_THEME_INK);
        }

        snprintf(buf, sizeof(buf), "%.48s  /%u",
                 d->vendor[0] ? d->vendor : "Unknown",
                 (unsigned)(d->mac_match_len ? d->mac_match_len : 24));
        y = display_draw_card_row(y, "Vendor", buf, UI_THEME_MUTED,
                                  d->vendor[0] ? UI_THEME_INK : UI_THEME_CAUTION);

        uint8_t eff_cls = ble_effective_class(d);
        snprintf(buf, sizeof(buf), "%s  [%c]",
                 eui_class_label(eff_cls), ble_class_conf_letter(d));
        y = display_draw_card_row(y, "Class", buf, UI_THEME_MUTED,
                                  class_color(eff_cls));

        if (d->company_name[0] || d->mfg_company_id) {
            snprintf(buf, sizeof(buf), "0x%04X  %.40s",
                     (unsigned)d->mfg_company_id,
                     d->company_name[0] ? d->company_name : "");
            y = display_draw_card_row(y, "Company", buf,
                                      UI_THEME_MUTED, UI_THEME_INK);
        }

        snprintf(buf, sizeof(buf), "%02X %02X", d->mfg_payload[0], d->mfg_payload[1]);
        y = display_draw_card_row(y, "Payload", buf, UI_THEME_MUTED, UI_THEME_MUTED);

        snprintf(buf, sizeof(buf), "%u x 16-bit, %u x 32-bit, %u x 128-bit",
                 d->num_uuids16, d->num_uuids32, d->num_uuids128);
        y = display_draw_card_row(y, "UUIDs", buf, UI_THEME_MUTED, UI_THEME_MUTED);

        y = display_draw_card_row(y, "Scannable", d->scannable ? "Yes" : "No",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
        break;
    }

    case 1: {
        y = UI_CARD_TOP;
        int before = y;

        if (d->mfg_rule_name) {
            y = display_draw_card_row(y, "Catalog", d->mfg_rule_name,
                                      UI_THEME_MUTED, UI_THEME_SAFE);

            snprintf(buf, sizeof(buf), "%s, subtype 0x%02X",
                     eui_class_label(d->mfg_rule_class), d->mfg_rule_subtype);
            y = display_draw_card_row(y, "Rule", buf, UI_THEME_MUTED,
                                      class_color(d->mfg_rule_class));
        }

        if (d->apple_subtype_name) {
            const char *label = (d->mfg_rule_name && d->mfg_company_id == 0x004C)
                              ? d->mfg_rule_name : d->apple_subtype_name;
            snprintf(buf, sizeof(buf), "0x%02X  %.48s",
                     d->apple_subtype, label);
            y = display_draw_card_row(y, "Apple", buf, UI_THEME_MUTED, UI_THEME_INK);

            const char *state_lbl = NULL;
            if (d->apple_subtype == 0x10)
                state_lbl = apple_nearby_state_label(d->apple_state);
            else if (d->apple_subtype == 0x12)
                state_lbl = apple_airtag_state_label(d->apple_state,
                                                     d->mfg_payload[1]);
            if (state_lbl && state_lbl[0])
                y = display_draw_card_row(y, "State", state_lbl,
                                          UI_THEME_MUTED, UI_THEME_OK);
            if (d->apple_evidence[0])
                y = display_draw_card_row(y, "Evidence", d->apple_evidence,
                                          UI_THEME_MUTED, UI_THEME_MUTED);
        }

        if (d->ms_subtype_name)
            y = display_draw_card_row(y, "Microsoft", d->ms_subtype_name,
                                      UI_THEME_MUTED, UI_THEME_INK);

        if (d->fastpair_name) {
            snprintf(buf, sizeof(buf), "0x%06lX  %.44s",
                     (unsigned long)d->fastpair_model_id, d->fastpair_name);
            y = display_draw_card_row(y, "Fast Pair", buf,
                                      UI_THEME_MUTED, UI_THEME_INK);
        }

        if (d->svc.kind != SVC_DATA_NONE) {
            snprintf(buf, sizeof(buf), "%s  0x%04X",
                     svc_data_kind_name(d->svc.kind), (unsigned)d->svc.uuid);
            y = display_draw_card_row(y, "Service", buf, UI_THEME_MUTED,
                                      d->svc.kind == SVC_DATA_UNKNOWN
                                          ? UI_THEME_MUTED : UI_THEME_INK);

            if (d->svc.pairing_known)
                y = display_draw_card_row(y, "Paired",
                                          d->svc.paired ? "Yes - to an account"
                                                        : "No - in pairing mode",
                                          UI_THEME_MUTED,
                                          d->svc.paired ? UI_THEME_CAUTION
                                                        : UI_THEME_MUTED);

            if (d->svc.ephemeral_id)
                y = display_draw_card_row(y, "Identifier", "rotates by design",
                                          UI_THEME_MUTED, UI_THEME_SAFE);
        }

        if (d->uuid32_name)
            y = display_draw_card_row(y, "UUID 32", d->uuid32_name,
                                      UI_THEME_MUTED, UI_THEME_INK);
        if (d->uuid128_name)
            y = display_draw_card_row(y, "UUID 128", d->uuid128_name,
                                      UI_THEME_MUTED, UI_THEME_INK);
        if (d->name_rule_name)
            y = display_draw_card_row(y, "Name rule", d->name_rule_name,
                                      UI_THEME_MUTED, UI_THEME_OK);

        if (y == before)
            display_draw_card_row(y, "", "Nothing matched this device.",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
        break;
    }

    case 2:
        y = UI_CARD_TOP;

        snprintf(buf, sizeof(buf), "%d dBm", (int)d->rssi);
        y = display_draw_card_row(y, "RSSI", buf, UI_THEME_MUTED,
                                  rssi_color(d->rssi));

        snprintf(buf, sizeof(buf), "%d",
                 d->tx_power == 127 ? -59 : (int)d->tx_power);
        y = display_draw_card_row(y, "TX power", buf, UI_THEME_MUTED, UI_THEME_INK);

        snprintf(buf, sizeof(buf), "%u dm  (%s)",
                 (unsigned)(d->distance_dm == 0xFFFF ? 0 : d->distance_dm),
                 ble_proximity_label(d->distance_dm));
        y = display_draw_card_row(y, "Distance", buf, UI_THEME_MUTED, UI_THEME_INK);

        y = display_draw_card_row(y, "PHY",
                (d->prim_phy == 1) ? "1M"
              : (d->prim_phy == 2) ? "2M"
              : (d->prim_phy == 3) ? "Coded" : "Unknown",
                UI_THEME_MUTED,
                (d->prim_phy == 3) ? UI_THEME_OK : UI_THEME_INK);

        if (d->is_airtag)
            y = display_draw_card_row(y, "AirTag", "Yes",
                                      UI_THEME_MUTED, UI_THEME_OK);
        break;

    case 3: {
        y = display_draw_card_line(UI_CARD_TOP, threat_word(d->threat_level),
                                   threat_color(d->threat_level));

        uint16_t t = d->trust_q88 ? d->trust_q88 : 256;
        snprintf(buf, sizeof(buf), "%u, trust x%u.%02u",
                 d->base_quality, (unsigned)(t >> 8),
                 (unsigned)(((t & 0xFF) * 100) >> 8));
        y = display_draw_card_row(y, "Base", buf, UI_THEME_MUTED, UI_THEME_INK);

        snprintf(buf, sizeof(buf), "%u/100, confidence %u",
                 d->identity_score, d->identity_conf);
        y = display_draw_card_row(y, "Identity", buf, UI_THEME_MUTED,
                                  score_color(d->identity_score));

        char fl[64];
        uint16_t combined = d->eui_flags | d->bt_company_flags |
                            d->mfg_rule_flags | d->uuid128_flags |
                            d->name_rule_flags;
        if (!eui_flags_to_str(combined, fl, sizeof(fl))) fl[0] = '\0';
        y = display_draw_card_row(y, "Flags", fl[0] ? fl : "None",
                                  UI_THEME_MUTED,
                                  fl[0] ? UI_THEME_INK : UI_THEME_MUTED);

        snprintf(buf, sizeof(buf), "class %c, vendor %c, from %s",
                 ble_class_conf_letter(d), ble_vendor_conf_letter(d),
                 ble_class_source_label(d->class_source));
        y = display_draw_card_row(y, "Sources", buf,
                                  UI_THEME_MUTED, UI_THEME_MUTED);
        break;
    }

    case 4: {
        ble_evidence_t ev[12];
        uint8_t ne = ble_score_trail(d, ev, 12);
        y = UI_CARD_TOP;
        if (ne == 0) {
            display_draw_card_row(y, "", "No scored signals.",
                                  UI_THEME_MUTED, UI_THEME_SAFE);
            break;
        }

        uint8_t shown = 0;
        for (uint8_t i = 0; i < ne; i++) {
            char amount[12];
            uint16_t col;
            if (ev[i].kind == BLE_EV_TRUST) {
                snprintf(amount, sizeof(amount), "x%u.%02u",
                         ((unsigned)ev[i].delta >> 8) & 0x0F,
                         (((unsigned)ev[i].delta & 0xFF) * 100) >> 8);
                col = UI_THEME_OK;
            } else {
                snprintf(amount, sizeof(amount), "%+d", (int)ev[i].delta);
                col = (ev[i].kind == BLE_EV_PENALTY) ? UI_THEME_AVOID
                                                     : UI_THEME_INK;
            }
            if (display_card_overflowed()) break;
            y = display_draw_card_row(y, amount, ev[i].label, col, UI_THEME_INK);
            if (display_card_overflowed()) break;
            shown++;
        }

        if (shown < ne) {
            snprintf(buf, sizeof(buf), "%u more not shown", (unsigned)(ne - shown));
            display_draw_string_fine(UI_PX(UI_WIN_X),
                                     UI_CARD_BOTTOM - UI_FINE_ROW_H,
                                     buf, UI_THEME_CAUTION, UI_THEME_BG, false);
        }
        break;
    }

    case 5: {
        pdc_peer_t peers[6];
        uint8_t total = 0;
        uint8_t np = pdc_peers_of_mac(PDC_NODE_BLE, d->addr, peers, 6, &total);
        if (np == 0) {
            y = display_draw_card_line(UI_CARD_TOP, "No cluster peers",
                                       UI_THEME_MUTED);
            display_draw_card_row(y, "", "No radio shares hardware evidence "
                                         "with this device.",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
            break;
        }
        snprintf(buf, sizeof(buf), "%u link%s", (unsigned)total,
                 total == 1 ? "" : "s");
        y = display_draw_card_line(UI_CARD_TOP, buf, UI_THEME_SAFE);

        for (uint8_t i = 0; i < np; i++) {
            const pdc_peer_t *pe = &peers[i];
            char id[24];
            if (pe->kind == PDC_NODE_WIFI && scores && pe->idx < count &&
                scores[pe->idx].ssid[0] &&
                strcmp(scores[pe->idx].ssid, "<hidden>") != 0) {
                snprintf(id, sizeof(id), "%.22s", scores[pe->idx].ssid);
            } else {
                snprintf(id, sizeof(id), "%02X:%02X:%02X",
                         pe->mac[3], pe->mac[4], pe->mac[5]);
            }
            snprintf(buf, sizeof(buf), "%u%%  %s  %s",
                     (unsigned)pe->confidence,
                     pdc_evidence_short(pe->evidence), id);
            y = display_draw_card_row(y,
                                      pe->kind == PDC_NODE_WIFI ? "Wi-Fi" : "BLE",
                                      buf, UI_THEME_MUTED,
                                      pdc_class_row_color(pe->evclass));
        }
        break;
    }

    case 6: {
        uint8_t cls = ble_effective_class_certain(d);
        char note[256];
        ble_todo_note(d, cls, note, sizeof(note), true);
        uint8_t row = det_row_wrap(0, 1, threat_color(d->threat_level),
                                   lite_ble_lead(cls));
        if (note[0] && row < 5)
            det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, note);
        break;
    }

    default: {
        const drone_rid_t *r = &d->drone;
        snprintf(buf, sizeof(buf), "%s [%s]",
                 drone_ua_type_label(r->ua_type),
                 drone_rid_bearer_label(r->bearer));
        y = display_draw_card_line(UI_CARD_TOP, buf, UI_THEME_OK);

        const char *make = NULL;
        if (r->mfr_code[0]) {
            uint16_t mf = 0; uint8_t mc = 0;
            make = eui_lookup_drone_mfr(r->mfr_code, &mf, &mc);
        }
        snprintf(buf, sizeof(buf), "%s%s%.32s",
                 make ? make : "", make ? "  " : "",
                 r->id[0] ? r->id : "(none)");
        y = display_draw_card_row(y, "ID", buf, UI_THEME_MUTED, UI_THEME_INK);

        if (r->msg_mask & DRONE_RID_MSG_LOCATION) {
            long alat = r->lat < 0 ? -(long)r->lat : r->lat;
            long alon = r->lon < 0 ? -(long)r->lon : r->lon;
            snprintf(buf, sizeof(buf), "%s%ld.%04ld, %s%ld.%04ld",
                     r->lat < 0 ? "-" : "", alat / 10000000, (alat % 10000000) / 1000,
                     r->lon < 0 ? "-" : "", alon / 10000000, (alon % 10000000) / 1000);
            y = display_draw_card_row(y, "Position", buf,
                                      UI_THEME_MUTED, UI_THEME_INK);
        } else {
            y = display_draw_card_row(y, "Position", "Not given",
                                      UI_THEME_MUTED, UI_THEME_MUTED);
        }

        int sep = drone_op_separation_m(r);
        if (sep >= 0)      snprintf(buf, sizeof(buf), "About %d m away", sep);
        else if (r->has_op_loc) snprintf(buf, sizeof(buf), "Located");
        else               snprintf(buf, sizeof(buf), "Not given");
        y = display_draw_card_row(y, "Pilot", buf, UI_THEME_MUTED,
                                  (sep >= 0 || r->has_op_loc) ? UI_THEME_OK
                                                              : UI_THEME_CAUTION);

        snprintf(buf, sizeof(buf), "%d m", (int)r->alt_m);
        y = display_draw_card_row(y, "Altitude", buf, UI_THEME_MUTED, UI_THEME_INK);
        y = display_draw_card_row(y, "Auth", r->auth_present ? "Present" : "None",
                                  UI_THEME_MUTED, UI_THEME_MUTED);
        break;
    }
    }

    if (p != 4) display_card_overflow_note();
    return TOTAL;
}

static const char *lite_ble_lead(uint8_t cls)
{
    switch (cls) {
    case EUI_CLASS_TRACKER:          return "Possible location tracker.";
    case EUI_CLASS_INVESTIGATION:
    case EUI_CLASS_ATTACK_SIGNAL:    return "Attack-capable hardware.";
    case EUI_CLASS_SURVEILLANCE_CAM: return "Possible camera.";
    case EUI_CLASS_SURVEILLANCE_OUI: return "Surveillance-OUI (unconfirmed).";
    case EUI_CLASS_ACCESS_CONTROL:   return "Smart lock or reader.";
    case EUI_CLASS_MEDICAL:          return "Medical device.";
    case EUI_CLASS_VEHICLE:          return "Vehicle / scan tool.";
    case EUI_CLASS_DRONE:            return "Drone broadcasting nearby.";
    case EUI_CLASS_PHONE:
    case EUI_CLASS_MOBILE:
    case EUI_CLASS_TABLET:
    case EUI_CLASS_LAPTOP:
    case EUI_CLASS_AUDIO:
    case EUI_CLASS_WEARABLE:
    case EUI_CLASS_SMART_GLASSES:
    case EUI_CLASS_IOT_HUB:
    case EUI_CLASS_IOT_LEAF:
    case EUI_CLASS_BEACON:
    case EUI_CLASS_STANDARDS:        return "Normal nearby device.";
    default:                          return "Unknown device.";
    }
}

static void ble_todo_note(const ble_device_t *d, uint8_t cls,
                          char *buf, size_t sz, bool adv)
{
    buf[0] = '\0';
    uint16_t flags = d->eui_flags | d->bt_company_flags | d->mfg_rule_flags |
                     d->uuid128_flags | d->name_rule_flags;
    bool first_only = !adv;
    bool threat = false, done = false;
    #define EMITB(cond, txt) do { \
        if (!done && (cond)) { todo_append(buf, sz, txt); threat = true; \
                               if (first_only) done = true; } \
    } while (0)
    EMITB(d->is_airtag || cls == EUI_CLASS_TRACKER,
          "A common item tracker. Its presence is normal and not a sign of "
          "danger. No action needed.");
    EMITB(cls == EUI_CLASS_INVESTIGATION || cls == EUI_CLASS_ATTACK_SIGNAL ||
          (flags & EUI_FLAG_INVESTIGATION),
          "It can probe or attack nearby devices. Keep your devices locked "
          "and Bluetooth off.");
    EMITB(cls == EUI_CLASS_SURVEILLANCE_CAM || (flags & EUI_FLAG_SURVEILLANCE),
          "It may be recording. Note where it is.");
    EMITB((flags & (EUI_FLAG_MAKER | EUI_FLAG_DEV_MODULE)) != 0,
          "A hobbyist board. Often harmless but unverified.");
    #undef EMITB

    if (!threat) {
        if (cls == EUI_CLASS_DRONE)
            todo_append(buf, sz, "A drone is broadcasting Remote ID (public by "
                                 "law). Receive-only; not a threat to you.");
        else if (cls == EUI_CLASS_ACCESS_CONTROL)
            todo_append(buf, sz, "Normal in most buildings. No action needed.");
        else if (cls == EUI_CLASS_MEDICAL)
            todo_append(buf, sz, "Leave it alone.");
        else if (d->threat_level >= THREAT_MEDIUM)
            todo_append(buf, sz, "Unrecognized and scored risky. Keep your distance.");
        else
            todo_append(buf, sz, "No action needed.");
    }
}

uint8_t display_details_ble_lite(const ble_device_t *d, uint8_t page_idx)
{
    const uint8_t TOTAL = 3;
    if (!d) { display_details_chrome("BLE", 0, TOTAL); return TOTAL; }
    uint8_t p = page_idx % TOTAL;

    static const char *titles[] = { "DEVICE", "CONCERN?", "WHAT TO DO" };

    display_details_chrome_actions(titles[p], p, TOTAL, "page", "next");

    uint8_t cls = ble_effective_class_certain(d);

    switch (p) {
    case 0: {

        det_row(0, DETAILS_FG,
                d->name[0] ? d->name :
                d->vendor[0] ? d->vendor : "Unknown device");
        det_kv(1, "Type", eui_class_label(cls), UI_THEME_MUTED);
        if (d->vendor[0] && d->name[0])
            det_kv(2, "Made by", d->vendor, UI_THEME_MUTED);

        display_blit_verdict(DETAILS_BADGE_Y,
                             analyzer_threat_to_verdict(d->threat_level));
        break;
    }
    case 1: {
        char lines[2][64];
        uint8_t n = ble_lite_reasons(d, lines);
        uint8_t row = 0;
        if (n >= 1) {
            row += det_row_wrap(row, 2, DETAILS_FG, lines[0]);
        }
        if (n >= 2 && row < 5) {
            if (row < 4) row++;
            row += det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, lines[1]);
        }
        if (n == 0) det_row(0, DETAILS_PAGE_FG, "No specific concern.");
        break;
    }
    case 2: {
        char note[160];
        ble_todo_note(d, cls, note, sizeof(note),false);
        uint8_t row = det_row_wrap(0, 1, threat_color(d->threat_level),
                                   lite_ble_lead(cls));
        if (note[0] && row < 5)
            det_row_wrap(row, (uint8_t)(5 - row), DETAILS_PAGE_FG, note);
        break;
    }
    }
    return TOTAL;
}
