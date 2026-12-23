#include "tds3_display.h"
#include "tds3_pins.h"

#include <string.h>

#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "tds3_lcd";

#define TDS3_LCD_PCLK_HZ (10 * 1000 * 1000)

#define BL_TIMER   LEDC_TIMER_0
#define BL_CHANNEL LEDC_CHANNEL_0
#define BL_MODE    LEDC_LOW_SPEED_MODE
#define BL_RES     LEDC_TIMER_10_BIT

#define BAND_LINES TDS3_LCD_XFER_LINES

static esp_lcd_panel_io_handle_t s_io;
static esp_lcd_panel_handle_t    s_panel;
static uint16_t                 *s_band;

typedef struct {
    uint8_t cmd;
    uint8_t data[14];
    uint8_t len;
} lcd_cmd_t;

static const lcd_cmd_t s_st7789v_init[] = {
    {0x11, {0}, 0 | 0x80},
    {0x3A, {0x05}, 1},
    {0xB2, {0x0B, 0x0B, 0x00, 0x33, 0x33}, 5},
    {0xB7, {0x75}, 1},
    {0xBB, {0x28}, 1},
    {0xC0, {0x2C}, 1},
    {0xC2, {0x01}, 1},
    {0xC3, {0x1F}, 1},
    {0xC6, {0x13}, 1},
    {0xD0, {0xA7}, 1},
    {0xD0, {0xA4, 0xA1}, 2},
    {0xD6, {0xA1}, 1},
    {0xE0, {0xF0, 0x05, 0x0A, 0x06, 0x06, 0x03, 0x2B, 0x32, 0x43, 0x36, 0x11, 0x10, 0x2B, 0x32}, 14},
    {0xE1, {0xF0, 0x08, 0x0C, 0x0B, 0x09, 0x24, 0x2B, 0x22, 0x43, 0x38, 0x15, 0x16, 0x2F, 0x37}, 14},
};

static esp_err_t power_on(void)
{

    gpio_hold_dis(TDS3_TOUCH_RST_GPIO);

    const gpio_config_t io = {
        .pin_bit_mask = (1ULL << TDS3_POWER_ON_GPIO) | (1ULL << TDS3_LCD_RD_GPIO),
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&io), TAG, "power/rd gpio");

    ESP_RETURN_ON_ERROR(gpio_set_level(TDS3_LCD_RD_GPIO, 1), TAG, "rd high");
    ESP_RETURN_ON_ERROR(gpio_set_level(TDS3_POWER_ON_GPIO, 1), TAG, "v3v high");

    vTaskDelay(pdMS_TO_TICKS(50));
    return ESP_OK;
}

static esp_err_t backlight_init(void)
{
    const ledc_timer_config_t t = {
        .speed_mode = BL_MODE,
        .timer_num = BL_TIMER,
        .duty_resolution = BL_RES,
        .freq_hz = 5000,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    ESP_RETURN_ON_ERROR(ledc_timer_config(&t), TAG, "bl timer");

    const ledc_channel_config_t c = {
        .speed_mode = BL_MODE,
        .channel = BL_CHANNEL,
        .timer_sel = BL_TIMER,
        .gpio_num = TDS3_LCD_BL_GPIO,
        .duty = 0,
        .hpoint = 0,
    };
    return ledc_channel_config(&c);
}

void tds3_display_backlight(int percent)
{
    if (percent < 0) percent = 0;
    if (percent > 100) percent = 100;

    const uint32_t max = (1u << BL_RES) - 1u;
    const uint32_t duty = (max * (uint32_t)percent) / 100u;

    ledc_set_duty(BL_MODE, BL_CHANNEL, duty);
    ledc_update_duty(BL_MODE, BL_CHANNEL);
}

esp_err_t tds3_display_init(void)
{
    ESP_RETURN_ON_ERROR(power_on(), TAG, "power");
    ESP_RETURN_ON_ERROR(backlight_init(), TAG, "backlight");

    const esp_lcd_i80_bus_config_t bus_cfg = {
        .clk_src = LCD_CLK_SRC_DEFAULT,
        .dc_gpio_num = TDS3_LCD_DC_GPIO,
        .wr_gpio_num = TDS3_LCD_WR_GPIO,
        .data_gpio_nums = {
            TDS3_LCD_D0_GPIO, TDS3_LCD_D1_GPIO, TDS3_LCD_D2_GPIO, TDS3_LCD_D3_GPIO,
            TDS3_LCD_D4_GPIO, TDS3_LCD_D5_GPIO, TDS3_LCD_D6_GPIO, TDS3_LCD_D7_GPIO,
        },
        .bus_width = 8,
        .max_transfer_bytes = TDS3_LCD_MAX_XFER_BYTES,
        .dma_burst_size = 64,
    };
    esp_lcd_i80_bus_handle_t bus = NULL;
    ESP_RETURN_ON_ERROR(esp_lcd_new_i80_bus(&bus_cfg, &bus), TAG, "i80 bus");

    const esp_lcd_panel_io_i80_config_t io_cfg = {
        .cs_gpio_num = TDS3_LCD_CS_GPIO,
        .pclk_hz = TDS3_LCD_PCLK_HZ,
        .trans_queue_depth = 10,
        .dc_levels = {
            .dc_idle_level = 0,
            .dc_cmd_level = 0,
            .dc_dummy_level = 0,
            .dc_data_level = 1,
        },
        .lcd_cmd_bits = 8,
        .lcd_param_bits = 8,
        .flags = {

            .swap_color_bytes = 1,
        },
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_io_i80(bus, &io_cfg, &s_io), TAG, "panel io");

    const esp_lcd_panel_dev_config_t panel_cfg = {
        .reset_gpio_num = TDS3_LCD_RST_GPIO,
        .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_RGB,
        .bits_per_pixel = 16,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_st7789(s_io, &panel_cfg, &s_panel), TAG, "st7789");

    ESP_RETURN_ON_ERROR(esp_lcd_panel_reset(s_panel), TAG, "reset");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_init(s_panel), TAG, "init");

    for (size_t i = 0; i < sizeof(s_st7789v_init) / sizeof(s_st7789v_init[0]); i++) {
        const lcd_cmd_t *c = &s_st7789v_init[i];
        const uint8_t len = c->len & 0x7F;
        ESP_RETURN_ON_ERROR(esp_lcd_panel_io_tx_param(s_io, c->cmd, c->data, len),
                            TAG, "vendor cmd 0x%02x", c->cmd);
        if (c->len & 0x80) {
            vTaskDelay(pdMS_TO_TICKS(120));
        }
    }

    ESP_RETURN_ON_ERROR(esp_lcd_panel_invert_color(s_panel, true), TAG, "invert");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_swap_xy(s_panel, false), TAG, "swap_xy");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_mirror(s_panel, false, false), TAG, "mirror");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_set_gap(s_panel, TDS3_LCD_X_GAP, TDS3_LCD_Y_GAP),
                        TAG, "gap");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_disp_on_off(s_panel, true), TAG, "disp on");

    s_band = heap_caps_malloc(TDS3_LCD_H_RES * BAND_LINES * sizeof(uint16_t),
                              MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    ESP_RETURN_ON_FALSE(s_band, ESP_ERR_NO_MEM, TAG, "band buffer");

    ESP_LOGI(TAG, "panel up: %dx%d, i80 %d MHz, gap %d/%d",
             TDS3_LCD_H_RES, TDS3_LCD_V_RES, TDS3_LCD_PCLK_HZ / 1000000,
             TDS3_LCD_X_GAP, TDS3_LCD_Y_GAP);
    return ESP_OK;
}

esp_lcd_panel_handle_t tds3_display_panel(void)
{
    return s_panel;
}

esp_lcd_panel_io_handle_t tds3_display_io(void)
{
    return s_io;
}

esp_err_t tds3_display_blit(int x0, int y0, int x1, int y1, const uint16_t *px)
{
    ESP_RETURN_ON_FALSE(s_panel, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    return esp_lcd_panel_draw_bitmap(s_panel, x0, y0, x1, y1, px);
}

esp_err_t tds3_display_fill(uint16_t rgb565)
{
    ESP_RETURN_ON_FALSE(s_band, ESP_ERR_INVALID_STATE, TAG, "not initialised");

    for (int i = 0; i < TDS3_LCD_H_RES * BAND_LINES; i++) {
        s_band[i] = rgb565;
    }
    for (int y = 0; y < TDS3_LCD_V_RES; y += BAND_LINES) {
        int h = TDS3_LCD_V_RES - y;
        if (h > BAND_LINES) h = BAND_LINES;
        ESP_RETURN_ON_ERROR(tds3_display_blit(0, y, TDS3_LCD_H_RES, y + h, s_band),
                            TAG, "fill band at y=%d", y);
    }
    return ESP_OK;
}

esp_err_t tds3_display_test_pattern(void)
{
    ESP_RETURN_ON_FALSE(s_band, ESP_ERR_INVALID_STATE, TAG, "not initialised");

    static const uint16_t bars[8] = {
        0xFFFF,
        0xFFE0,
        0x07FF,
        0x07E0,
        0xF81F,
        0xF800,
        0x001F,
        0x0000,
    };

    const int bar_h = TDS3_LCD_V_RES / 8;
    for (int b = 0; b < 8; b++) {
        for (int i = 0; i < TDS3_LCD_H_RES * BAND_LINES; i++) {
            s_band[i] = bars[b];
        }
        for (int y = 0; y < bar_h; y += BAND_LINES) {
            int h = bar_h - y;
            if (h > BAND_LINES) h = BAND_LINES;
            ESP_RETURN_ON_ERROR(
                tds3_display_blit(0, b * bar_h + y, TDS3_LCD_H_RES, b * bar_h + y + h, s_band),
                TAG, "bar %d", b);
        }
    }

    for (int i = 0; i < TDS3_LCD_H_RES; i++) {
        s_band[i] = 0xF800;
    }
    ESP_RETURN_ON_ERROR(tds3_display_blit(0, 0, TDS3_LCD_H_RES, 1, s_band), TAG, "top edge");
    ESP_RETURN_ON_ERROR(
        tds3_display_blit(0, TDS3_LCD_V_RES - 1, TDS3_LCD_H_RES, TDS3_LCD_V_RES, s_band),
        TAG, "bottom edge");

    for (int y = 0; y < TDS3_LCD_V_RES; y += BAND_LINES) {
        int h = TDS3_LCD_V_RES - y;
        if (h > BAND_LINES) h = BAND_LINES;
        ESP_RETURN_ON_ERROR(tds3_display_blit(0, y, 1, y + h, s_band), TAG, "left edge");
        ESP_RETURN_ON_ERROR(
            tds3_display_blit(TDS3_LCD_H_RES - 1, y, TDS3_LCD_H_RES, y + h, s_band),
            TAG, "right edge");
    }

    return ESP_OK;
}

esp_err_t tds3_display_rect(int x, int y, int w, int h, uint16_t rgb565)
{
    ESP_RETURN_ON_FALSE(s_band, ESP_ERR_INVALID_STATE, TAG, "not initialised");

    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > TDS3_LCD_H_RES) w = TDS3_LCD_H_RES - x;
    if (y + h > TDS3_LCD_V_RES) h = TDS3_LCD_V_RES - y;
    if (w <= 0 || h <= 0) {
        return ESP_OK;
    }

    const int per_band = (w > 0) ? (TDS3_LCD_H_RES * BAND_LINES) / w : 0;
    const int lines = (per_band > BAND_LINES) ? BAND_LINES : (per_band < 1 ? 1 : per_band);

    for (int i = 0; i < w * lines; i++) {
        s_band[i] = rgb565;
    }
    for (int dy = 0; dy < h; dy += lines) {
        int n = h - dy;
        if (n > lines) n = lines;
        ESP_RETURN_ON_ERROR(tds3_display_blit(x, y + dy, x + w, y + dy + n, s_band),
                            TAG, "rect band");
    }
    return ESP_OK;
}

typedef struct {
    char ch;
    uint8_t col[5];
} glyph_t;

static const glyph_t s_font[] = {
    {'0', {0x3E, 0x51, 0x49, 0x45, 0x3E}},
    {'1', {0x00, 0x42, 0x7F, 0x40, 0x00}},
    {'2', {0x42, 0x61, 0x51, 0x49, 0x46}},
    {'3', {0x21, 0x41, 0x45, 0x4B, 0x31}},
    {'4', {0x18, 0x14, 0x12, 0x7F, 0x10}},
    {'5', {0x27, 0x45, 0x45, 0x45, 0x39}},
    {'6', {0x3C, 0x4A, 0x49, 0x49, 0x30}},
    {'7', {0x01, 0x71, 0x09, 0x05, 0x03}},
    {'8', {0x36, 0x49, 0x49, 0x49, 0x36}},
    {'9', {0x06, 0x49, 0x49, 0x29, 0x1E}},
    {'X', {0x63, 0x14, 0x08, 0x14, 0x63}},
    {'Y', {0x07, 0x08, 0x70, 0x08, 0x07}},
    {':', {0x00, 0x36, 0x36, 0x00, 0x00}},
    {'-', {0x08, 0x08, 0x08, 0x08, 0x08}},
    {' ', {0x00, 0x00, 0x00, 0x00, 0x00}},
};

static const uint8_t *glyph_for(char c)
{
    for (size_t i = 0; i < sizeof(s_font) / sizeof(s_font[0]); i++) {
        if (s_font[i].ch == c) {
            return s_font[i].col;
        }
    }
    return NULL;
}

esp_err_t tds3_display_text(int x, int y, const char *str, int scale,
                            uint16_t fg, uint16_t bg)
{
    ESP_RETURN_ON_FALSE(s_band, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    if (scale < 1) scale = 1;

    const int cw = 6 * scale;
    const int chh = 7 * scale;

    for (const char *p = str; *p; p++) {
        const uint8_t *g = glyph_for(*p);
        const int cx = x + (int)(p - str) * cw;

        if (cx < 0 || cx + cw > TDS3_LCD_H_RES) {
            break;
        }
        if (!g) {
            continue;
        }

        for (int col = 0; col < 6; col++) {
            for (int row = 0; row < 7; row++) {
                const bool on = (col < 5) && (g[col] & (1u << row));
                for (int sy = 0; sy < scale; sy++) {
                    for (int sx = 0; sx < scale; sx++) {
                        const int px = col * scale + sx;
                        const int py = row * scale + sy;
                        s_band[py * cw + px] = on ? fg : bg;
                    }
                }
            }
        }

        if (y >= 0 && y + chh <= TDS3_LCD_V_RES) {
            ESP_RETURN_ON_ERROR(tds3_display_blit(cx, y, cx + cw, y + chh, s_band),
                                TAG, "glyph");
        }
    }
    return ESP_OK;
}
