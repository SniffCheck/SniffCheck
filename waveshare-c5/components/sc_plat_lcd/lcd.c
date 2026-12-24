#include "lcd.h"
#include <stdbool.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "font5x7.h"
#include "sc_plat.h"
#include "plat_board.h"
#if !SC_PLAT_CYD
#include "sc_board.h"
#endif

static const char *TAG = "lcd";

#define PORTRAIT_MIRROR_X  false
#define PORTRAIT_MIRROR_Y  false
#define LCD_HOST     SPI2_HOST
#define LCD_CLK_HZ   (40 * 1000 * 1000)
#define ROWS_PER_TX  16

static esp_lcd_panel_handle_t s_panel;
static uint16_t *s_buf;
#define BUF_PX LCD_STRIP_PX
_Static_assert(ROWS_PER_TX == LCD_STRIP_ROWS, "strip size");
static SemaphoreHandle_t s_done;
static uint32_t s_pushes, s_timeouts;
uint32_t lcd_stat_pushes(void) { return s_pushes; }
uint32_t lcd_stat_timeouts(void) { return s_timeouts; }

static bool on_done(esp_lcd_panel_io_handle_t io, esp_lcd_panel_io_event_data_t *e, void *ctx)
{
    (void)io; (void)e; (void)ctx;
    BaseType_t woke = pdFALSE;
    xSemaphoreGiveFromISR(s_done, &woke);
    return woke == pdTRUE;
}

#if SC_PLAT_CYD
#define HOLD_BL PLAT_PIN_LCD_BL
#else
#define HOLD_BL (-1)
#endif

void lcd_keep(const void *dog) { sc_plat_screen_keep(dog, HOLD_BL, PLAT_PIN_LCD_CS); }

esp_err_t lcd_init(void)
{

    const bool kept = sc_plat_screen_kept(NULL);

    gpio_set_direction(PLAT_PIN_SD_CS, GPIO_MODE_OUTPUT);
    gpio_set_level(PLAT_PIN_SD_CS, 1);

    spi_bus_config_t bus = {
        .sclk_io_num = PLAT_PIN_SCK, .mosi_io_num = PLAT_PIN_MOSI, .miso_io_num = PLAT_PIN_MISO,
        .quadwp_io_num = -1, .quadhd_io_num = -1,
        .max_transfer_sz = LCD_W * ROWS_PER_TX * 2 + 64,
    };
    ESP_RETURN_ON_ERROR(spi_bus_initialize(LCD_HOST, &bus, SPI_DMA_CH_AUTO), TAG, "spi bus");

#if SC_PLAT_CYD

    gpio_set_direction(PLAT_PIN_TOUCH_CS, GPIO_MODE_OUTPUT);
    gpio_set_level(PLAT_PIN_TOUCH_CS, 1);
    gpio_set_direction(PLAT_PIN_LCD_BL, GPIO_MODE_OUTPUT);
    gpio_set_level(PLAT_PIN_LCD_BL, kept);
    sc_plat_screen_release(PLAT_PIN_LCD_BL);
#else

    ESP_RETURN_ON_ERROR(kept ? sc_board_backlight_init() : sc_board_panel_reset(), TAG, "panel reset via CH32V003");
#endif

    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t io_cfg = {
        .dc_gpio_num = PLAT_PIN_LCD_DC, .cs_gpio_num = PLAT_PIN_LCD_CS,
        .pclk_hz = LCD_CLK_HZ, .lcd_cmd_bits = 8, .lcd_param_bits = 8,
        .spi_mode = 0, .trans_queue_depth = 4,
        .on_color_trans_done = on_done,
    };
    s_done = xSemaphoreCreateBinary();
    if (!s_done) return ESP_ERR_NO_MEM;
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)LCD_HOST, &io_cfg, &io), TAG, "io");
    sc_plat_screen_release(PLAT_PIN_LCD_CS);
    esp_lcd_panel_dev_config_t pc = {
        .reset_gpio_num = -1, .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_RGB, .bits_per_pixel = 16,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_st7789(io, &pc, &s_panel), TAG, "st7789");
#if SC_PLAT_CYD

    if (!kept) ESP_RETURN_ON_ERROR(esp_lcd_panel_reset(s_panel), TAG, "reset");
#endif
    ESP_RETURN_ON_ERROR(esp_lcd_panel_init(s_panel), TAG, "init");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_invert_color(s_panel, PLAT_LCD_INVERT), TAG, "invert");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_swap_xy(s_panel, false), TAG, "swap");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_mirror(s_panel, PORTRAIT_MIRROR_X, PORTRAIT_MIRROR_Y), TAG, "mirror");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_set_gap(s_panel, 0, 0), TAG, "gap");

    s_buf = heap_caps_malloc(BUF_PX * sizeof(uint16_t), MALLOC_CAP_DMA);
    if (!s_buf) return ESP_ERR_NO_MEM;
    if (!kept) lcd_fill(0, 0, LCD_W, LCD_H, 0);
    ESP_RETURN_ON_ERROR(esp_lcd_panel_disp_on_off(s_panel, true), TAG, "on");
#if SC_PLAT_CYD
    gpio_set_level(PLAT_PIN_LCD_BL, 1);
#else
    sc_board_backlight_set(80);
#endif
    return ESP_OK;
}

static void push(int x, int y, int w, int h)
{
    s_pushes++;
    esp_err_t e = esp_lcd_panel_draw_bitmap(s_panel, x, y, x + w, y + h, s_buf);
    if (e == ESP_OK && xSemaphoreTake(s_done, pdMS_TO_TICKS(100)) != pdTRUE)
        s_timeouts++;
}

void lcd_fill(int x, int y, int w, int h, uint16_t colour)
{
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > LCD_W) w = LCD_W - x;
    if (y + h > LCD_H) h = LCD_H - y;
    if (w <= 0 || h <= 0) return;
    for (int y0 = y; y0 < y + h; y0 += ROWS_PER_TX) {
        int n = (y + h - y0) < ROWS_PER_TX ? (y + h - y0) : ROWS_PER_TX;
        for (int i = 0; i < w * n; i++) s_buf[i] = colour;
        push(x, y0, w, n);
    }
}

int lcd_text(int x, int y, const char *s, int scale, uint16_t fg, uint16_t bg)
{
    const int cw = 6 * scale, ch = 8 * scale;
    if (cw * ch > BUF_PX || y < 0 || y + ch > LCD_H) return x;
    for (; *s && x + cw <= LCD_W; s++, x += cw) {
        unsigned c = (unsigned char)*s;
        const uint8_t *g = k_font5x7[(c >= 0x20 && c <= 0x7E) ? c - 0x20 : '?' - 0x20];

        for (int py = 0; py < ch; py++) {
            int row = py / scale;
            for (int px = 0; px < cw; px++) {
                int col = px / scale;
                bool on = col < 5 && row < 7 && (g[col] & (1u << row));
                s_buf[py * cw + px] = on ? fg : bg;
            }
        }
        push(x, y, cw, ch);
    }
    return x;
}

uint16_t *lcd_strip(int w, int h)
{
    return (w > 0 && h > 0 && w * h <= BUF_PX && s_buf) ? s_buf : NULL;
}

void lcd_strip_push(int x, int y, int w, int h)
{
    if (x < 0 || y < 0 || x + w > LCD_W || y + h > LCD_H || !lcd_strip(w, h)) return;
    push(x, y, w, h);
}
