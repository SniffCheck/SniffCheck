
#include <inttypes.h>
#include <string.h>

#include "wsc5_pins.h"
#include "wsc5_board.h"
#include "sc_board.h"

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "driver/sdspi_host.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_lcd_touch_cst3530.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_vfs_fat.h"
#include "sdmmc_cmd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "wsc5_bringup";

#define LCD_HOST      SPI2_HOST
#define LCD_CLK_HZ    (20 * 1000 * 1000)

static esp_lcd_panel_handle_t s_panel;

static inline uint16_t rgb565be(uint8_t r, uint8_t g, uint8_t b)
{
    uint16_t c = ((uint16_t)(r & 0xF8) << 8)
               | ((uint16_t)(g & 0xFC) << 3)
               | (uint16_t)(b >> 3);
    return (uint16_t)((c >> 8) | (c << 8));
}

static void i2c_scan(void)
{
    i2c_master_bus_handle_t bus = wsc5_board_i2c();
    if (!bus) {
        ESP_LOGE(TAG, "no I2C bus to scan");
        return;
    }

    ESP_LOGI(TAG, "scanning I2C on SDA%d/SCL%d...",
             WSC5_PIN_I2C_SDA, WSC5_PIN_I2C_SCL);

    int found = 0;
    for (uint8_t addr = 0x08; addr < 0x78; addr++) {
        if (i2c_master_probe(bus, addr, 50) != ESP_OK)
            continue;

        const char *who = "?";
        switch (addr) {
        case 0x24: who = "CH32V003 I/O expander + backlight PWM + battery ADC"; break;
        case 0x58: who = "CST3530 touch"; break;
        case 0x18: who = "ES8311 audio codec (unused)"; break;
        case 0x51: who = "PCF85063A RTC (unused)"; break;
        case 0x6B: who = "QMI8658 IMU (unused)"; break;
        case 0x70: who = "SHTC3 temp/humidity (unused)"; break;
        default:   break;
        }
        ESP_LOGI(TAG, "  0x%02X  %s", addr, who);
        found++;
    }

    if (found == 0)
        ESP_LOGE(TAG, "  nothing answered. Check SDA/SCL and the 3V3 rail — "
                      "with an empty bus the panel will never light.");
    else
        ESP_LOGI(TAG, "  %d device(s)", found);
}

static void bus_init(void)
{
    spi_bus_config_t cfg = {
        .sclk_io_num     = WSC5_PIN_SCK,
        .mosi_io_num     = WSC5_PIN_MOSI,
        .miso_io_num     = WSC5_PIN_MISO,
        .quadwp_io_num   = -1,
        .quadhd_io_num   = -1,
        .max_transfer_sz = WSC5_LCD_W * 16 * 2 + 64,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(LCD_HOST, &cfg, SPI_DMA_CH_AUTO));
    ESP_LOGI(TAG, "SPI2 up: sck=%d mosi=%d miso=%d",
             WSC5_PIN_SCK, WSC5_PIN_MOSI, WSC5_PIN_MISO);
}

#define TRY_INVERT    1
#define TRY_SWAP_XY   1
#define TRY_MIRROR_X  0
#define TRY_MIRROR_Y  1

static void panel_init(void)
{

    ESP_ERROR_CHECK(sc_board_panel_reset());

    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t io_cfg = {
        .dc_gpio_num       = WSC5_PIN_LCD_DC,
        .cs_gpio_num       = WSC5_PIN_LCD_CS,
        .pclk_hz           = LCD_CLK_HZ,
        .lcd_cmd_bits      = 8,
        .lcd_param_bits    = 8,
        .spi_mode          = 0,
        .trans_queue_depth = 10,
    };
    ESP_ERROR_CHECK(esp_lcd_new_panel_io_spi(
        (esp_lcd_spi_bus_handle_t)LCD_HOST, &io_cfg, &io));

    esp_lcd_panel_dev_config_t panel_cfg = {
        .reset_gpio_num = -1,
        .rgb_ele_order  = LCD_RGB_ELEMENT_ORDER_RGB,
        .bits_per_pixel = 16,
    };
    ESP_ERROR_CHECK(esp_lcd_new_panel_st7789(io, &panel_cfg, &s_panel));

    ESP_ERROR_CHECK(esp_lcd_panel_init(s_panel));
    ESP_ERROR_CHECK(esp_lcd_panel_invert_color(s_panel, TRY_INVERT));
    ESP_ERROR_CHECK(esp_lcd_panel_swap_xy(s_panel, TRY_SWAP_XY));
    ESP_ERROR_CHECK(esp_lcd_panel_mirror(s_panel, TRY_MIRROR_X, TRY_MIRROR_Y));
    ESP_ERROR_CHECK(esp_lcd_panel_set_gap(s_panel, 0, 0));
    ESP_ERROR_CHECK(esp_lcd_panel_disp_on_off(s_panel, true));

    ESP_LOGI(TAG, "ST7789 ready: %dx%d landscape (invert=%d swap=%d "
                  "mirror=%d,%d)",
             WSC5_LCD_W, WSC5_LCD_H,
             TRY_INVERT, TRY_SWAP_XY, TRY_MIRROR_X, TRY_MIRROR_Y);
}

static void fill_rect(int x, int y, int w, int h, uint16_t colour)
{
    if (w <= 0 || h <= 0) return;

    const int rows = 16;
    uint16_t *buf = heap_caps_malloc((size_t)w * rows * sizeof(uint16_t),
                                     MALLOC_CAP_DMA);
    if (!buf) {
        ESP_LOGE(TAG, "no DMA memory for a %dx%d fill", w, h);
        return;
    }

    for (int i = 0; i < w * rows; i++) buf[i] = colour;

    for (int y0 = y; y0 < y + h; y0 += rows) {
        int n = (y0 + rows <= y + h) ? rows : (y + h - y0);
        ESP_ERROR_CHECK(esp_lcd_panel_draw_bitmap(s_panel, x, y0, x + w, y0 + n, buf));
    }
    free(buf);
}

#define MARK_BIG    48
#define MARK_SMALL  24

static void panel_test_pattern(void)
{
    static const struct { uint8_t r, g, b; const char *name; } bands[4] = {
        { 0xFF, 0x00, 0x00, "RED"   },
        { 0x00, 0xFF, 0x00, "GREEN" },
        { 0x00, 0x00, 0xFF, "BLUE"  },
        { 0xFF, 0xFF, 0xFF, "WHITE" },
    };

    const int band_h = WSC5_LCD_H / 4;
    for (int b = 0; b < 4; b++) {
        int h = (b == 3) ? (WSC5_LCD_H - 3 * band_h) : band_h;
        fill_rect(0, b * band_h, WSC5_LCD_W, h,
                  rgb565be(bands[b].r, bands[b].g, bands[b].b));
    }

    const uint16_t frame = rgb565be(0xFF, 0x00, 0xFF);
    fill_rect(0, 0, WSC5_LCD_W, 1, frame);
    fill_rect(0, WSC5_LCD_H - 1, WSC5_LCD_W, 1, frame);
    fill_rect(0, 0, 1, WSC5_LCD_H, frame);
    fill_rect(WSC5_LCD_W - 1, 0, 1, WSC5_LCD_H, frame);

    fill_rect(1, 1, MARK_BIG, MARK_BIG, rgb565be(0xFF, 0xFF, 0xFF));
    fill_rect(WSC5_LCD_W - 1 - MARK_SMALL, 1, MARK_SMALL, MARK_SMALL,
              rgb565be(0x00, 0x00, 0x00));

    ESP_LOGI(TAG, "panel diagnostic drawn.");
    ESP_LOGI(TAG, "  bands top to bottom SHOULD read: %s, %s, %s, %s",
             bands[0].name, bands[1].name, bands[2].name, bands[3].name);
    ESP_LOGI(TAG, "    blue/green/red/white      -> element order wrong");
    ESP_LOGI(TAG, "    cyan/magenta/yellow/black -> inversion wrong");
    ESP_LOGI(TAG, "    yellow/magenta/cyan/black -> both wrong");
    ESP_LOGI(TAG, "  BIG WHITE square SHOULD be top-left, small black top-right.");
    ESP_LOGI(TAG, "    big top-right    -> flip SC_PANEL_MIRROR_X");
    ESP_LOGI(TAG, "    big bottom-left  -> flip SC_PANEL_MIRROR_Y");
    ESP_LOGI(TAG, "    big bottom-right -> flip both");
    ESP_LOGI(TAG, "  magenta frame SHOULD be one pixel on all four edges.");
}

#define GEO_BORDER   4
#define GEO_CORNER  40

static void panel_geometry_screen(void)
{
    const uint16_t white = rgb565be(0xFF, 0xFF, 0xFF);

    fill_rect(0, 0, WSC5_LCD_W, WSC5_LCD_H, rgb565be(0x00, 0x00, 0x00));

    fill_rect(0, 0, WSC5_LCD_W, GEO_BORDER, white);
    fill_rect(0, WSC5_LCD_H - GEO_BORDER, WSC5_LCD_W, GEO_BORDER, white);
    fill_rect(0, 0, GEO_BORDER, WSC5_LCD_H, white);
    fill_rect(WSC5_LCD_W - GEO_BORDER, 0, GEO_BORDER, WSC5_LCD_H, white);

    fill_rect(GEO_BORDER, GEO_BORDER, GEO_CORNER, GEO_CORNER, white);

    const int bx = WSC5_LCD_W - GEO_BORDER - GEO_CORNER;
    const int by = WSC5_LCD_H - GEO_BORDER - GEO_CORNER;
    fill_rect(bx, by, GEO_CORNER, GEO_CORNER, white);
    fill_rect(bx + 8, by + 8, GEO_CORNER - 16, GEO_CORNER - 16,
              rgb565be(0x00, 0x00, 0x00));

    ESP_LOGI(TAG, "geometry screen drawn: black ground, %d px WHITE border.",
             GEO_BORDER);
    ESP_LOGI(TAG, "  all four edges present -> the whole %dx%d is addressed "
                  "and the gap is right", WSC5_LCD_W, WSC5_LCD_H);
    ESP_LOGI(TAG, "  any edge missing       -> the addressed area does not "
                  "match the glass");
    ESP_LOGI(TAG, "  SOLID square = top-left origin. HOLLOW square = "
                  "bottom-right.");
}

static void backlight_sweep(void)
{
    ESP_LOGI(TAG, "backlight sweep: 0 -> 100%%. The panel should fade up "
                  "smoothly; a screen that stays dark at 100%% means the "
                  "CH32V003 is not driving the PWM.");
    for (int pct = 0; pct <= 100; pct += 5) {
        sc_board_backlight_set((uint8_t)pct);
        vTaskDelay(pdMS_TO_TICKS(40));
    }
}

static esp_lcd_touch_handle_t s_tp;

static void touch_init(void)
{
    if (wsc5_board_touch_reset() != ESP_OK) {
        ESP_LOGE(TAG, "touch reset failed; skipping the digitiser");
        return;
    }

    esp_lcd_panel_io_handle_t io = NULL;
    esp_lcd_panel_io_i2c_config_t io_cfg = ESP_LCD_TOUCH_IO_I2C_CST3530_CONFIG();
    io_cfg.scl_speed_hz = WSC5_I2C_CLK_HZ;

    esp_err_t err = esp_lcd_new_panel_io_i2c(wsc5_board_i2c(), &io_cfg, &io);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "CST3530 I/O attach failed: %s", esp_err_to_name(err));
        return;
    }

    const esp_lcd_touch_config_t cfg = {
        .x_max = WSC5_LCD_NATIVE_W,
        .y_max = WSC5_LCD_NATIVE_H,
        .rst_gpio_num = GPIO_NUM_NC,
        .int_gpio_num = WSC5_PIN_TOUCH_INT,
        .levels = { .reset = 0, .interrupt = 0 },
        .flags  = { .swap_xy = 0, .mirror_x = 0, .mirror_y = 0 },

        .driver_data = (void *)wsc5_board_i2c(),
    };

    err = esp_lcd_touch_new_i2c_cst3530(io, &cfg, &s_tp);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "CST3530 init failed: %s", esp_err_to_name(err));
        s_tp = NULL;
        return;
    }
    ESP_LOGI(TAG, "CST3530 ready at 0x%02X (INT GPIO%d)",
             ESP_LCD_TOUCH_IO_I2C_CST3530_ADDRESS, WSC5_PIN_TOUCH_INT);
}

static void rotate(uint16_t rx, uint16_t ry, int *px, int *py)
{
    *px = (int)(WSC5_LCD_NATIVE_H - 1 - ry);
    *py = (int)rx;
}

static void touch_watch(void)
{
    if (!s_tp) {
        ESP_LOGW(TAG, "no digitiser; the rotation cannot be checked");
        return;
    }

    ESP_LOGI(TAG, "touch check, running until reset. Press the SOLID white "
                  "square, then the HOLLOW one.");
    ESP_LOGI(TAG, "  if the rotation is right, the SOLID square reports rot "
                  "near (0,0) and the HOLLOW one near (%d,%d).",
             WSC5_LCD_W - 1, WSC5_LCD_H - 1);
    ESP_LOGI(TAG, "  a rot pair that runs backwards on one axis means that "
                  "axis is inverted in rotate() and in wsc5_touch.c's sample().");

    bool was_down = false;
    int  taps = 0;

    for (;;) {
        esp_lcd_touch_read_data(s_tp);

        esp_lcd_touch_point_data_t pt[1];
        uint8_t n = 0;
        bool down = (esp_lcd_touch_get_data(s_tp, pt, &n, 1) == ESP_OK) && n > 0;

        if (down && !was_down) {
            int px, py;
            rotate(pt[0].x, pt[0].y, &px, &py);
            ESP_LOGI(TAG, "  tap %d: raw(%3u,%3u) -> rot(%3d,%3d)",
                     ++taps, (unsigned)pt[0].x, (unsigned)pt[0].y, px, py);
        }
        was_down = down;

        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

static void button_report(void)
{
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << WSC5_PIN_BOOT_BTN,
        .mode         = GPIO_MODE_INPUT,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&cfg));
    ESP_LOGI(TAG, "GPIO%d (BOOT) resting level: %d — expect 1 released, "
                  "0 pressed", WSC5_PIN_BOOT_BTN,
             gpio_get_level(WSC5_PIN_BOOT_BTN));
}

static void sd_report(void)
{
    sdmmc_host_t host = SDSPI_HOST_DEFAULT();
    host.slot = LCD_HOST;
    host.max_freq_khz = 5000;

    sdspi_device_config_t slot = SDSPI_DEVICE_CONFIG_DEFAULT();
    slot.gpio_cs = WSC5_PIN_SD_CS;
    slot.host_id = LCD_HOST;

    esp_vfs_fat_sdmmc_mount_config_t mnt = {
        .format_if_mount_failed = false,
        .max_files              = 2,
        .allocation_unit_size   = 16 * 1024,
    };

    sdmmc_card_t *card = NULL;
    esp_err_t err = esp_vfs_fat_sdspi_mount("/sdcard", &host, &slot, &mnt, &card);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "SD on CS%d did not mount: %s (no card is a normal "
                      "reason)", WSC5_PIN_SD_CS, esp_err_to_name(err));
        return;
    }

    ESP_LOGI(TAG, "SD on CS%d mounted: %s, %llu MB", WSC5_PIN_SD_CS, card->cid.name,
             ((uint64_t)card->csd.capacity * card->csd.sector_size) >> 20);
    esp_vfs_fat_sdcard_unmount("/sdcard", card);
}

void app_main(void)
{
    ESP_LOGI(TAG, "Waveshare ESP32-C5-Touch-LCD-2.8 bring-up");

    if (wsc5_board_init() != ESP_OK) {
        ESP_LOGE(TAG, "the I/O expander did not come up. Nothing below this "
                      "will work: the panel cannot be reset and the backlight "
                      "cannot be lit. Stopping here so the real fault is the "
                      "last line in the log rather than the first of fifty.");
        i2c_scan();
        return;
    }

    i2c_scan();

    bus_init();
    panel_init();
    panel_test_pattern();
    backlight_sweep();

    vTaskDelay(pdMS_TO_TICKS(8000));
    panel_geometry_screen();

    button_report();
    sd_report();
    touch_init();

    uint16_t mv = 0;
    if (wsc5_board_battery_mv(&mv))
        ESP_LOGI(TAG, "battery: ~%u mV (indicative; divider is the vendor's)", mv);

    ESP_LOGI(TAG, "bring-up done. The panel keeps its pattern; read it against "
                  "the expectations logged above.");

    touch_watch();
}
