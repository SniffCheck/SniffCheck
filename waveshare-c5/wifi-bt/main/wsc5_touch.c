
#include "wsc5_board.h"
#include "wsc5_pins.h"
#include "sc_board.h"
#include "display.h"
#include "sc_input.h"

#include "esp_lcd_touch_cst3530.h"
#include "esp_lcd_panel_io.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "wsc5_touch";

#define TOUCH_LONG_HOLD_MS   1500
#define TOUCH_POLL_MS          20
#define TOUCH_STUCK_MS      30000
#define TOUCH_DEBOUNCE_SAMPLES  1

static esp_lcd_touch_handle_t s_tp;

static volatile bool     s_down;
static volatile int      s_px, s_py;
static volatile uint16_t s_raw_x, s_raw_y;

static bool sample(void)
{
    if (!s_tp)
        return false;

    esp_lcd_touch_read_data(s_tp);

    esp_lcd_touch_point_data_t pt[1];
    uint8_t count = 0;

    if (esp_lcd_touch_get_data(s_tp, pt, &count, 1) != ESP_OK || count == 0)
        return false;

    s_raw_x = pt[0].x;
    s_raw_y = pt[0].y;

#if SC_PANEL_PORTRAIT

    int tx = SC_PANEL_MIRROR_X ? WSC5_LCD_NATIVE_W - 1 - pt[0].x : pt[0].x;
    int ty = SC_PANEL_MIRROR_Y ? WSC5_LCD_NATIVE_H - 1 - pt[0].y : pt[0].y;
    int px = (int)(((uint32_t)tx * DISPLAY_W) / WSC5_LCD_NATIVE_W);
    int py = (int)(((uint32_t)ty * DISPLAY_H) / WSC5_LCD_NATIVE_H);
#else
    int px = (int)(((uint32_t)(WSC5_LCD_NATIVE_H - 1 - pt[0].y) * DISPLAY_W)
                   / WSC5_LCD_NATIVE_H);
    int py = (int)(((uint32_t)pt[0].x * DISPLAY_H) / WSC5_LCD_NATIVE_W);
#endif

    if (px < 0) px = 0;
    if (py < 0) py = 0;
    if (px >= DISPLAY_W) px = DISPLAY_W - 1;
    if (py >= DISPLAY_H) py = DISPLAY_H - 1;

    s_px = px;
    s_py = py;
    return true;
}

static bool debounced_down(void)
{
    static int  agree;
    static bool state;

    bool now = sample();
    if (now == state) {
        agree = 0;
    } else if (++agree >= TOUCH_DEBOUNCE_SAMPLES) {
        state = now;
        agree = 0;
    }

    s_down = state;
    return state;
}

static void touch_task(void *arg)
{
    (void)arg;

    ESP_LOGI(TAG, "touch task running");

    uint32_t beats = 0;

    for (;;) {

        if ((++beats % 50) == 0)
            ESP_LOGD(TAG, "touch alive: down=%d raw(%u,%u)",
                     (int)s_down, (unsigned)s_raw_x, (unsigned)s_raw_y);

        if (!debounced_down()) {
            vTaskDelay(pdMS_TO_TICKS(TOUCH_POLL_MS));
            continue;
        }

        uint32_t held = 0;
        bool fired_long = false;

        while (debounced_down() && held < TOUCH_STUCK_MS) {
            vTaskDelay(pdMS_TO_TICKS(TOUCH_POLL_MS));
            held += TOUCH_POLL_MS;

            if (held >= TOUCH_LONG_HOLD_MS) {
                sc_input_inject(SC_BTN_LONG);
                ESP_LOGI(TAG, "gesture: hold  (%d,%d)", s_px, s_py);
                fired_long = true;
                break;
            }
        }

        if (fired_long) {

            uint32_t stuck = 0;
            while (debounced_down() && stuck < TOUCH_STUCK_MS) {
                vTaskDelay(pdMS_TO_TICKS(TOUCH_POLL_MS));
                stuck += TOUCH_POLL_MS;
            }
            if (stuck >= TOUCH_STUCK_MS)
                ESP_LOGW(TAG, "touch stuck down for %ums — ignoring this contact",
                         (unsigned)stuck);
            continue;
        }

        sc_input_tap(s_px, s_py);
        ESP_LOGD(TAG, "tap (%d,%d)", s_px, s_py);
    }
}

esp_err_t sc_board_touch_init(spi_host_device_t host)
{

    (void)host;

    esp_err_t err = wsc5_board_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "I/O expander unavailable, cannot reset the digitiser: %s",
                 esp_err_to_name(err));
        return err;
    }

    err = wsc5_board_touch_reset();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "touch reset failed: %s", esp_err_to_name(err));
        return err;
    }

    esp_lcd_panel_io_handle_t io = NULL;
    esp_lcd_panel_io_i2c_config_t io_cfg = ESP_LCD_TOUCH_IO_I2C_CST3530_CONFIG();
    io_cfg.scl_speed_hz = WSC5_I2C_CLK_HZ;

    err = esp_lcd_new_panel_io_i2c(wsc5_board_i2c(), &io_cfg, &io);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "CST3530 I/O attach at 0x%02X failed: %s",
                 ESP_LCD_TOUCH_IO_I2C_CST3530_ADDRESS, esp_err_to_name(err));
        return err;
    }

    const esp_lcd_touch_config_t tp_cfg = {
        .x_max = WSC5_LCD_NATIVE_W,
        .y_max = WSC5_LCD_NATIVE_H,
        .rst_gpio_num = GPIO_NUM_NC,
        .int_gpio_num = WSC5_PIN_TOUCH_INT,
        .levels = { .reset = 0, .interrupt = 0 },
        .flags  = { .swap_xy = 0, .mirror_x = 0, .mirror_y = 0 },

        .driver_data = (void *)wsc5_board_i2c(),
    };

    err = esp_lcd_touch_new_i2c_cst3530(io, &tp_cfg, &s_tp);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "CST3530 init failed: %s", esp_err_to_name(err));
        s_tp = NULL;
        return err;
    }

    if (xTaskCreate(touch_task, "sc_touch", 3072, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "touch task would not start");
        s_tp = NULL;
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "CST3530 ready at 0x%02X (INT GPIO%d) — tap and hold "
                  "synthesised for the UI",
             ESP_LCD_TOUCH_IO_I2C_CST3530_ADDRESS, WSC5_PIN_TOUCH_INT);
    return ESP_OK;
}

bool sc_board_touch_position(int *x, int *y)
{
    if (x) *x = s_px;
    if (y) *y = s_py;
    return s_down;
}

void sc_board_touch_raw(uint16_t *x, uint16_t *y, uint16_t *pressure)
{
    if (x) *x = s_raw_x;
    if (y) *y = s_raw_y;

    if (pressure) *pressure = 0;
}

bool sc_input_pointer(int *x, int *y)
{
    return sc_board_touch_position(x, y);
}
