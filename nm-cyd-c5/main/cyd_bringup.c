
#include <inttypes.h>
#include <string.h>

#include "cyd_pins.h"

#include "driver/gpio.h"
#include "driver/ledc.h"
#include "driver/spi_master.h"
#include "driver/sdspi_host.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_vfs_fat.h"
#include "sdmmc_cmd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_strip.h"

static const char *TAG = "cyd_bringup";

#define LCD_HOST      SPI2_HOST
#define LCD_CLK_HZ    (20 * 1000 * 1000)

#define PWM_TIMER     LEDC_TIMER_0
#define PWM_MODE      LEDC_LOW_SPEED_MODE
#define PWM_CH        LEDC_CHANNEL_0
#define PWM_BITS      LEDC_TIMER_10_BIT
#define PWM_DUTY_MAX  ((1U << 10) - 1U)

static esp_lcd_panel_handle_t s_panel;
static led_strip_handle_t     s_led;

static inline uint16_t rgb565be(uint8_t r, uint8_t g, uint8_t b)
{
    uint16_t c = ((uint16_t)(r & 0xF8) << 8)
               | ((uint16_t)(g & 0xFC) << 3)
               | (uint16_t)(b >> 3);
    return (uint16_t)((c >> 8) | (c << 8));
}

static void backlight_init(uint8_t percent)
{
    ledc_timer_config_t timer = {
        .duty_resolution = PWM_BITS,
        .freq_hz         = 5000,
        .speed_mode      = PWM_MODE,
        .timer_num       = PWM_TIMER,
        .clk_cfg         = LEDC_AUTO_CLK,
    };
    ESP_ERROR_CHECK(ledc_timer_config(&timer));

    ledc_channel_config_t ch = {
        .gpio_num   = CYD_PIN_LCD_BL,
        .speed_mode = PWM_MODE,
        .channel    = PWM_CH,
        .timer_sel  = PWM_TIMER,
        .duty       = 0,
        .intr_type  = LEDC_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(ledc_channel_config(&ch));

    uint32_t duty = (PWM_DUTY_MAX * percent) / 100;
#if CYD_LCD_BL_ACTIVE_LOW
    duty = PWM_DUTY_MAX - duty;
#endif
    ESP_ERROR_CHECK(ledc_set_duty(PWM_MODE, PWM_CH, duty));
    ESP_ERROR_CHECK(ledc_update_duty(PWM_MODE, PWM_CH));
    ESP_LOGI(TAG, "backlight: %u%% (active %s)", percent,
             CYD_LCD_BL_ACTIVE_LOW ? "low" : "high");
}

static void bus_init(void)
{

    spi_bus_config_t cfg = {
        .sclk_io_num     = CYD_PIN_SCK,
        .mosi_io_num     = CYD_PIN_MOSI,
        .miso_io_num     = CYD_PIN_MISO,
        .quadwp_io_num   = -1,
        .quadhd_io_num   = -1,
        .max_transfer_sz = CYD_LCD_W * 16 * 2 + 64,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(LCD_HOST, &cfg, SPI_DMA_CH_AUTO));
    ESP_LOGI(TAG, "SPI2 up: sck=%d mosi=%d miso=%d",
             CYD_PIN_SCK, CYD_PIN_MOSI, CYD_PIN_MISO);
}

static void panel_init(void)
{
    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t io_cfg = {
        .dc_gpio_num       = CYD_PIN_LCD_DC,
        .cs_gpio_num       = CYD_PIN_LCD_CS,
        .pclk_hz           = LCD_CLK_HZ,
        .lcd_cmd_bits      = 8,
        .lcd_param_bits    = 8,
        .spi_mode          = 0,
        .trans_queue_depth = 10,
    };
    ESP_ERROR_CHECK(esp_lcd_new_panel_io_spi(
        (esp_lcd_spi_bus_handle_t)LCD_HOST, &io_cfg, &io));

    esp_lcd_panel_dev_config_t panel_cfg = {
        .reset_gpio_num = CYD_PIN_LCD_RST,

        .rgb_ele_order  = LCD_RGB_ELEMENT_ORDER_RGB,
        .bits_per_pixel = 16,
    };
    ESP_ERROR_CHECK(esp_lcd_new_panel_st7789(io, &panel_cfg, &s_panel));

    ESP_ERROR_CHECK(esp_lcd_panel_reset(s_panel));
    ESP_ERROR_CHECK(esp_lcd_panel_init(s_panel));

    ESP_ERROR_CHECK(esp_lcd_panel_invert_color(s_panel, false));
    ESP_ERROR_CHECK(esp_lcd_panel_swap_xy(s_panel, true));
    ESP_ERROR_CHECK(esp_lcd_panel_mirror(s_panel, false, true));
    ESP_ERROR_CHECK(esp_lcd_panel_set_gap(s_panel, 0, 0));
    ESP_ERROR_CHECK(esp_lcd_panel_disp_on_off(s_panel, true));

    ESP_LOGI(TAG, "ST7789 ready: %dx%d landscape", CYD_LCD_W, CYD_LCD_H);
}

#define BAND_ROWS 16

static void panel_test_pattern(void)
{
    static const struct { uint8_t r, g, b; const char *name; } bands[4] = {
        { 0xFF, 0x00, 0x00, "RED"   },
        { 0x00, 0xFF, 0x00, "GREEN" },
        { 0x00, 0x00, 0xFF, "BLUE"  },
        { 0xFF, 0xFF, 0xFF, "WHITE" },
    };

    uint16_t *band = heap_caps_malloc(CYD_LCD_W * BAND_ROWS * sizeof(uint16_t),
                                      MALLOC_CAP_DMA);
    if (!band) {
        ESP_LOGE(TAG, "no DMA memory for the test pattern");
        return;
    }

    const int band_h = CYD_LCD_H / 4;

    for (int y0 = 0; y0 < CYD_LCD_H; y0 += BAND_ROWS) {
        int rows = (y0 + BAND_ROWS <= CYD_LCD_H) ? BAND_ROWS : (CYD_LCD_H - y0);

        for (int row = 0; row < rows; row++) {
            int y = y0 + row;
            int b = y / band_h;
            if (b > 3) b = 3;
            uint16_t c = rgb565be(bands[b].r, bands[b].g, bands[b].b);

            uint16_t *line = band + (size_t)row * CYD_LCD_W;
            for (int x = 0; x < CYD_LCD_W; x++) line[x] = c;
        }

        ESP_ERROR_CHECK(esp_lcd_panel_draw_bitmap(
            s_panel, 0, y0, CYD_LCD_W, y0 + rows, band));
    }

    free(band);

    ESP_LOGI(TAG, "colour diagnostic drawn. Bands top to bottom SHOULD read: "
                  "%s, %s, %s, %s", bands[0].name, bands[1].name,
                  bands[2].name, bands[3].name);
    ESP_LOGI(TAG, "  all four correct         -> panel config is right");
    ESP_LOGI(TAG, "  blue/green/red/white     -> element order wrong (use RGB)");
    ESP_LOGI(TAG, "  cyan/magenta/yellow/black-> inversion wrong (invert off)");
    ESP_LOGI(TAG, "  yellow/magenta/cyan/black-> both wrong");
}

static spi_device_handle_t s_touch;

static void touch_init(void)
{
    spi_device_interface_config_t cfg = {
        .clock_speed_hz = CYD_TOUCH_CLK_HZ,
        .mode           = 0,
        .spics_io_num   = CYD_PIN_TOUCH_CS,
        .queue_size     = 1,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(LCD_HOST, &cfg, &s_touch));
    ESP_LOGI(TAG, "XPT2046 attached on CS%d @ %d kHz",
             CYD_PIN_TOUCH_CS, CYD_TOUCH_CLK_HZ / 1000);
}

static uint16_t touch_read(uint8_t cmd)
{
    uint8_t tx[3] = { cmd, 0x00, 0x00 };
    uint8_t rx[3] = { 0 };

    spi_transaction_t t = {
        .length    = 8 * sizeof(tx),
        .tx_buffer = tx,
        .rx_buffer = rx,
    };
    if (spi_device_polling_transmit(s_touch, &t) != ESP_OK) return 0;

    return (uint16_t)(((rx[1] << 8) | rx[2]) >> 3) & 0x0FFF;
}

static bool touch_is_down(void)
{
    uint16_t z1 = touch_read(0xB0);
    uint16_t z2 = touch_read(0xC0);
    return (z1 > 200) && (z1 < 4000) && (z2 > z1);
}

static int map_axis(uint16_t raw, int lo, int hi, int span, int invert)
{
    if (hi <= lo) return 0;
    if (raw < lo) raw = (uint16_t)lo;
    if (raw > hi) raw = (uint16_t)hi;

    int v = (int)(((uint32_t)(raw - lo) * (uint32_t)span) / (uint32_t)(hi - lo));
    if (v >= span) v = span - 1;
    if (invert) v = span - 1 - v;
    return v;
}

#define XPT_CMD_X  0xD0
#define XPT_CMD_Y  0x90
#define XPT_CMD_Z1 0xB0
#define XPT_CMD_Z2 0xC0

static void sd_probe(void)
{
    sdmmc_host_t host = SDSPI_HOST_DEFAULT();
    host.slot            = LCD_HOST;
    host.max_freq_khz    = 5000;

    sdspi_device_config_t slot = SDSPI_DEVICE_CONFIG_DEFAULT();
    slot.gpio_cs = CYD_PIN_SD_CS;
    slot.host_id = LCD_HOST;

    esp_vfs_fat_sdmmc_mount_config_t mcfg = {
        .format_if_mount_failed = false,
        .max_files              = 2,
        .allocation_unit_size   = 0,
    };

    sdmmc_card_t *card = NULL;
    esp_err_t err = esp_vfs_fat_sdspi_mount("/sdcard", &host, &slot, &mcfg, &card);
    if (err != ESP_OK) {

        ESP_LOGW(TAG, "SD: not mounted (%s) — empty slot, or a card the "
                      "shared bus could not talk to", esp_err_to_name(err));
        return;
    }

    ESP_LOGI(TAG, "SD: mounted on CS%d — %lluMB, name=%s",
             CYD_PIN_SD_CS,
             ((uint64_t)card->csd.capacity * card->csd.sector_size) / (1024 * 1024),
             card->cid.name);
    esp_vfs_fat_sdcard_unmount("/sdcard", card);
}

static void led_init(void)
{
    led_strip_config_t scfg = {
        .strip_gpio_num = CYD_PIN_RGB_LED,
        .max_leds       = 1,
        .led_model      = LED_MODEL_WS2812,
        .color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_GRB,
    };
    led_strip_rmt_config_t rcfg = {
        .clk_src           = RMT_CLK_SRC_DEFAULT,
        .resolution_hz     = 10 * 1000 * 1000,
        .mem_block_symbols = 64,
    };

    esp_err_t err = led_strip_new_rmt_device(&scfg, &rcfg, &s_led);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "WS2812 on GPIO%d failed: %s",
                 CYD_PIN_RGB_LED, esp_err_to_name(err));
        s_led = NULL;
        return;
    }
    led_strip_clear(s_led);
    ESP_LOGI(TAG, "WS2812 ready on GPIO%d", CYD_PIN_RGB_LED);
}

static void led_set(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_led) return;
    led_strip_set_pixel(s_led, 0, r, g, b);
    led_strip_refresh(s_led);
}

static void button_probe_init(void)
{
    gpio_config_t cfg = {
        .pin_bit_mask = (1ULL << CYD_PIN_BOOT_BTN) | (1ULL << CYD_PIN_WAKE_BTN),
        .mode         = GPIO_MODE_INPUT,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&cfg));

    ESP_LOGI(TAG, "buttons at rest: GPIO%d=%d GPIO%d=%d "
                  "(1 = released or unconnected)",
             CYD_PIN_BOOT_BTN, gpio_get_level(CYD_PIN_BOOT_BTN),
             CYD_PIN_WAKE_BTN, gpio_get_level(CYD_PIN_WAKE_BTN));
}

static bool touch_is_down(void);
static int  map_axis(uint16_t raw, int lo, int hi, int span, int invert);

#define CAL_INSET   24
#define CAL_ARM     10

static void fill_rect(int x, int y, int w, int h, uint16_t colour)
{
    if (w <= 0 || h <= 0) return;
    static uint16_t line[CYD_LCD_W];
    if (w > CYD_LCD_W) w = CYD_LCD_W;
    for (int i = 0; i < w; i++) line[i] = colour;
    for (int r = 0; r < h; r++)
        esp_lcd_panel_draw_bitmap(s_panel, x, y + r, x + w, y + r + 1, line);
}

static void draw_crosshair(int cx, int cy, uint16_t colour)
{
    fill_rect(cx - CAL_ARM, cy, 2 * CAL_ARM + 1, 1, colour);
    fill_rect(cx, cy - CAL_ARM, 1, 2 * CAL_ARM + 1, colour);
}

#define CAL_SETTLE_MS      400
#define CAL_MIN_HOLD_MS    120

static void wait_for_touch(uint16_t *out_x, uint16_t *out_y)
{
    for (;;) {

        uint32_t up_ms = 0;
        while (up_ms < CAL_SETTLE_MS) {
            if (touch_is_down()) up_ms = 0;
            else                 up_ms += 20;
            vTaskDelay(pdMS_TO_TICKS(20));
        }

        while (!touch_is_down()) vTaskDelay(pdMS_TO_TICKS(20));

        uint32_t sx = 0, sy = 0, n = 0, held = 0;
        while (touch_is_down()) {
            sx += touch_read(XPT_CMD_X);
            sy += touch_read(XPT_CMD_Y);
            n++;
            held += 20;
            vTaskDelay(pdMS_TO_TICKS(20));
        }

        if (held < CAL_MIN_HOLD_MS || n == 0) {
            ESP_LOGW(TAG, "    (that was a brush, not a tap — try again)");
            continue;
        }

        *out_x = (uint16_t)(sx / n);
        *out_y = (uint16_t)(sy / n);
        return;
    }
}

static void calibrate(void)
{
    static const struct { int x, y; const char *name; } targets[4] = {
        { CAL_INSET,                  CAL_INSET,                  "TOP-LEFT"     },
        { CYD_LCD_W - 1 - CAL_INSET,  CAL_INSET,                  "TOP-RIGHT"    },
        { CYD_LCD_W - 1 - CAL_INSET,  CYD_LCD_H - 1 - CAL_INSET,  "BOTTOM-RIGHT" },
        { CAL_INSET,                  CYD_LCD_H - 1 - CAL_INSET,  "BOTTOM-LEFT"  },
    };

    uint16_t rx[4], ry[4];
    int32_t  x_min = 0, x_max = 0, y_min = 0, y_max = 0;
    int      x_inv = 0, y_inv = 0;

    ESP_LOGI(TAG, "");
    ESP_LOGI(TAG, "=== touch calibration: tap each crosshair as it appears ===");

    for (;;) {

    for (int i = 0; i < 4; i++) {
        fill_rect(0, 0, CYD_LCD_W, CYD_LCD_H, 0x0000);
        draw_crosshair(targets[i].x, targets[i].y, 0xFFFF);
        ESP_LOGI(TAG, "  tap the %s crosshair...", targets[i].name);

        wait_for_touch(&rx[i], &ry[i]);
        ESP_LOGI(TAG, "    %-13s panel(%3d,%3d)  raw(%4u,%4u)",
                 targets[i].name, targets[i].x, targets[i].y, rx[i], ry[i]);
    }

    uint32_t ctrl_y_at_left  = ((uint32_t)ry[0] + ry[3]) / 2;
    uint32_t ctrl_y_at_right = ((uint32_t)ry[1] + ry[2]) / 2;
    uint32_t ctrl_x_at_top   = ((uint32_t)rx[0] + rx[1]) / 2;
    uint32_t ctrl_x_at_bot   = ((uint32_t)rx[2] + rx[3]) / 2;

    y_inv = (ctrl_y_at_left > ctrl_y_at_right);
    x_inv = (ctrl_x_at_top  > ctrl_x_at_bot);

    uint32_t y_lo = y_inv ? ctrl_y_at_right : ctrl_y_at_left;
    uint32_t y_hi = y_inv ? ctrl_y_at_left  : ctrl_y_at_right;
    uint32_t x_lo = x_inv ? ctrl_x_at_bot   : ctrl_x_at_top;
    uint32_t x_hi = x_inv ? ctrl_x_at_top   : ctrl_x_at_bot;

    int span_x = CYD_LCD_W - 1 - 2 * CAL_INSET;
    int span_y = CYD_LCD_H - 1 - 2 * CAL_INSET;
    int32_t y_per_px = span_x ? (int32_t)(y_hi - y_lo) / span_x : 0;
    int32_t x_per_px = span_y ? (int32_t)(x_hi - x_lo) / span_y : 0;

    y_min = (int32_t)y_lo - y_per_px * CAL_INSET;
    y_max = (int32_t)y_hi + y_per_px * CAL_INSET;
    x_min = (int32_t)x_lo - x_per_px * CAL_INSET;
    x_max = (int32_t)x_hi + x_per_px * CAL_INSET;

    if (x_min < 0) x_min = 0;
    if (y_min < 0) y_min = 0;
    if (x_max > 4095) x_max = 4095;
    if (y_max > 4095) y_max = 4095;

    const uint32_t MIN_SEPARATION = 500;
    uint32_t sep_x = (ctrl_y_at_left > ctrl_y_at_right)
                   ? ctrl_y_at_left - ctrl_y_at_right
                   : ctrl_y_at_right - ctrl_y_at_left;
    uint32_t sep_y = (ctrl_x_at_top > ctrl_x_at_bot)
                   ? ctrl_x_at_top - ctrl_x_at_bot
                   : ctrl_x_at_bot - ctrl_x_at_top;

    if (sep_x < MIN_SEPARATION || sep_y < MIN_SEPARATION) {
        ESP_LOGE(TAG, "");
        ESP_LOGE(TAG, "*** calibration REJECTED — left/right separation %u, "
                      "top/bottom %u, both need >%u",
                 (unsigned)sep_x, (unsigned)sep_y, (unsigned)MIN_SEPARATION);
        ESP_LOGE(TAG, "*** a tap probably landed on the wrong crosshair, or one "
                      "was counted twice. Starting over.");
        ESP_LOGE(TAG, "");
        continue;
    }

    break;
    }

    ESP_LOGI(TAG, "");
    ESP_LOGI(TAG, "=== paste these into sniffcheck-cyd/main/cyd_touch.c ===");
    ESP_LOGI(TAG, "#define RAW_X_MIN   %ld", (long)x_min);
    ESP_LOGI(TAG, "#define RAW_X_MAX   %ld", (long)x_max);
    ESP_LOGI(TAG, "#define RAW_Y_MIN   %ld", (long)y_min);
    ESP_LOGI(TAG, "#define RAW_Y_MAX   %ld", (long)y_max);
    ESP_LOGI(TAG, "#define RAW_X_INVERT %d", x_inv);
    ESP_LOGI(TAG, "#define RAW_Y_INVERT %d", y_inv);
    ESP_LOGI(TAG, "=========================================================");
    ESP_LOGI(TAG, "");
    ESP_LOGI(TAG, "now verifying: a dot follows your finger. It should land "
                  "under it. Touch the corners to check the extremes.");

    fill_rect(0, 0, CYD_LCD_W, CYD_LCD_H, 0x0000);

    for (;;) {
        if (touch_is_down()) {
            uint16_t raw_x = touch_read(XPT_CMD_X);
            uint16_t raw_y = touch_read(XPT_CMD_Y);

            int px = map_axis(raw_y, y_min, y_max, CYD_LCD_W, y_inv);
            int py = map_axis(raw_x, x_min, x_max, CYD_LCD_H, x_inv);

            fill_rect(px - 2, py - 2, 5, 5, rgb565be(0x00, 0xFF, 0x00));
            led_set(0, 24, 0);
        } else {
            led_set(0, 0, 0);
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void app_main(void)

{
    ESP_LOGI(TAG, "NM-CYD-C5 bring-up starting");
    ESP_LOGI(TAG, "internal heap free: %u B",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));

    bus_init();
    backlight_init(100);
    panel_init();
    panel_test_pattern();

    touch_init();
    button_probe_init();
    led_init();
    sd_probe();

    ESP_LOGI(TAG, "bring-up complete — touch the panel; "
                  "raw readings follow whenever pressure is detected");

    calibrate();
}
