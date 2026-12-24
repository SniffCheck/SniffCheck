
#include "cyd_touch.h"
#include "cyd_pins.h"
#include "display.h"
#include "sc_input.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "cyd_touch";

#define TOUCH_LONG_HOLD_MS   1500
#define TOUCH_DOUBLE_GAP_MS   450

#define TOUCH_POLL_MS          20

#define TOUCH_STUCK_MS      30000

#define TOUCH_XFER_MS          50

#define TOUCH_DEBOUNCE_SAMPLES  2

#define TOUCH_Z_MIN   120
#define TOUCH_Z_MAX  4000

#define RAW_X_MIN    264
#define RAW_X_MAX   3727
#define RAW_Y_MIN    208
#define RAW_Y_MAX   3774
#define RAW_X_INVERT 1
#define RAW_Y_INVERT 1

#define XPT_CMD_X   0xD0
#define XPT_CMD_Y   0x90
#define XPT_CMD_Z1  0xB0
#define XPT_CMD_Z2  0xC0

static spi_device_handle_t s_dev;

static volatile bool     s_down;
static volatile int      s_px, s_py;
static volatile uint16_t s_raw_x, s_raw_y, s_raw_z;

static uint16_t touch_read(uint8_t cmd)
{
    uint8_t tx[3] = { cmd, 0x00, 0x00 };
    uint8_t rx[3] = { 0 };

    spi_transaction_t t = {
        .length    = 8 * sizeof(tx),
        .tx_buffer = tx,
        .rx_buffer = rx,
    };

    display_bus_lock();

    esp_err_t err = spi_device_queue_trans(s_dev, &t, pdMS_TO_TICKS(TOUCH_XFER_MS));
    if (err != ESP_OK) {
        display_bus_unlock();
        return 0;
    }

    spi_transaction_t *done = NULL;
    err = spi_device_get_trans_result(s_dev, &done, pdMS_TO_TICKS(TOUCH_XFER_MS));

    display_bus_unlock();

    if (err != ESP_OK) {

        ESP_LOGW(TAG, "touch read timed out (%s); dropping this sample",
                 esp_err_to_name(err));
        return 0;
    }

    return (uint16_t)((((uint16_t)rx[1] << 8) | rx[2]) >> 3) & 0x0FFF;
}

static int map_axis(uint16_t raw, uint16_t lo, uint16_t hi, int span, int invert)
{
    if (raw < lo) raw = lo;
    if (raw > hi) raw = hi;

    int v = (int)(((uint32_t)(raw - lo) * (uint32_t)span) / (uint32_t)(hi - lo));
    if (v >= span) v = span - 1;
    if (invert) v = span - 1 - v;
    return v;
}

static bool sample(void)
{
    uint16_t z1 = touch_read(XPT_CMD_Z1);
    uint16_t z2 = touch_read(XPT_CMD_Z2);

    s_raw_z = z1;

    if (!(z1 > TOUCH_Z_MIN && z1 < TOUCH_Z_MAX && z2 > z1))
        return false;

    uint16_t rx = touch_read(XPT_CMD_X);
    uint16_t ry = touch_read(XPT_CMD_Y);
    s_raw_x = rx;
    s_raw_y = ry;

#if SC_PANEL_PORTRAIT

    s_px = map_axis(rx, RAW_X_MIN, RAW_X_MAX, DISPLAY_W, RAW_X_INVERT);
    s_py = map_axis(ry, RAW_Y_MIN, RAW_Y_MAX, DISPLAY_H, !RAW_Y_INVERT);
#else
    s_px = map_axis(ry, RAW_Y_MIN, RAW_Y_MAX, DISPLAY_W, RAW_Y_INVERT);
    s_py = map_axis(rx, RAW_X_MIN, RAW_X_MAX, DISPLAY_H, RAW_X_INVERT);
#endif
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
            ESP_LOGI(TAG, "touch alive: z=%u down=%d raw(%u,%u)",
                     (unsigned)s_raw_z, (int)s_down,
                     (unsigned)s_raw_x, (unsigned)s_raw_y);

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
                ESP_LOGW(TAG, "touch stuck down for %ums — ignoring this "
                              "contact (z=%u)", (unsigned)stuck, (unsigned)s_raw_z);
            continue;
        }

        sc_input_tap(s_px, s_py);
        ESP_LOGD(TAG, "tap (%d,%d)", s_px, s_py);
    }
}

esp_err_t sc_board_touch_init(spi_host_device_t host)
{
    spi_device_interface_config_t cfg = {
        .clock_speed_hz = CYD_TOUCH_CLK_HZ,
        .mode           = 0,
        .spics_io_num   = CYD_PIN_TOUCH_CS,

        .queue_size     = 1,
    };

    esp_err_t err = spi_bus_add_device(host, &cfg, &s_dev);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "XPT2046 attach on CS%d failed: %s",
                 CYD_PIN_TOUCH_CS, esp_err_to_name(err));
        s_dev = NULL;
        return err;
    }

    if (xTaskCreate(touch_task, "cyd_touch", 3072, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "touch task would not start");
        spi_bus_remove_device(s_dev);
        s_dev = NULL;
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "XPT2046 ready on CS%d @ %d kHz — click/double/hold "
                  "synthesised for the UI",
             CYD_PIN_TOUCH_CS, CYD_TOUCH_CLK_HZ / 1000);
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
    if (x)        *x        = s_raw_x;
    if (y)        *y        = s_raw_y;
    if (pressure) *pressure = s_raw_z;
}

bool sc_input_pointer(int *x, int *y)
{
    return sc_board_touch_position(x, y);
}
