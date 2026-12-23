#include "tds3_touch.h"
#include "tds3_pins.h"

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_check.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_touch.h"
#include "esp_lcd_touch_cst816s.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "tds3_touch";

static esp_lcd_touch_handle_t s_tp;

static esp_err_t touch_reset(void)
{
    gpio_hold_dis(TDS3_TOUCH_RST_GPIO);

    const gpio_config_t io = {
        .pin_bit_mask = 1ULL << TDS3_TOUCH_RST_GPIO,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&io), TAG, "rst gpio");

    ESP_RETURN_ON_ERROR(gpio_set_level(TDS3_TOUCH_RST_GPIO, 0), TAG, "rst low");
    vTaskDelay(pdMS_TO_TICKS(20));
    ESP_RETURN_ON_ERROR(gpio_set_level(TDS3_TOUCH_RST_GPIO, 1), TAG, "rst high");
    vTaskDelay(pdMS_TO_TICKS(100));

    return ESP_OK;
}

esp_err_t tds3_touch_init(void)
{
    ESP_RETURN_ON_ERROR(touch_reset(), TAG, "reset");

    const i2c_master_bus_config_t bus_cfg = {
        .i2c_port = TDS3_TOUCH_I2C_PORT,
        .sda_io_num = TDS3_TOUCH_SDA_GPIO,
        .scl_io_num = TDS3_TOUCH_SCL_GPIO,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    i2c_master_bus_handle_t bus = NULL;
    ESP_RETURN_ON_ERROR(i2c_new_master_bus(&bus_cfg, &bus), TAG, "i2c bus");

    for (uint8_t addr = 0x08; addr < 0x78; addr++) {
        if (i2c_master_probe(bus, addr, 50) == ESP_OK) {
            ESP_LOGI(TAG, "i2c 0x%02X responds%s", addr,
                     addr == TDS3_TOUCH_ADDR_CST816 ? " (CST816)" :
                     addr == TDS3_TOUCH_ADDR_CST328 ? " (CST328 - wrong driver!)" : "");
        }
    }

    esp_lcd_panel_io_i2c_config_t io_cfg = ESP_LCD_TOUCH_IO_I2C_CST816S_CONFIG();
    esp_lcd_panel_io_handle_t io = NULL;
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_io_i2c(bus, &io_cfg, &io), TAG, "touch panel io");

    const esp_lcd_touch_config_t tp_cfg = {
        .x_max = TDS3_LCD_H_RES,
        .y_max = TDS3_LCD_V_RES,

        .rst_gpio_num = GPIO_NUM_NC,
        .int_gpio_num = TDS3_TOUCH_INT_GPIO,
        .levels = {
            .reset = 0,
            .interrupt = 0,
        },

        .flags = {
            .swap_xy = 0,
            .mirror_x = 0,
            .mirror_y = 0,
        },
    };
    ESP_RETURN_ON_ERROR(esp_lcd_touch_new_i2c_cst816s(io, &tp_cfg, &s_tp), TAG, "cst816s");

    ESP_LOGI(TAG, "CST816 up, reporting into %dx%d, identity mapping",
             TDS3_LCD_H_RES, TDS3_LCD_V_RES);
    return ESP_OK;
}

esp_lcd_touch_handle_t tds3_touch_handle(void)
{
    return s_tp;
}

bool tds3_touch_read(uint16_t *x, uint16_t *y)
{
    if (!s_tp) {
        return false;
    }

    if (esp_lcd_touch_read_data(s_tp) != ESP_OK) {
        return false;
    }

    esp_lcd_touch_point_data_t pt = {0};
    uint8_t count = 0;
    if (esp_lcd_touch_get_data(s_tp, &pt, &count, 1) != ESP_OK || count == 0) {
        return false;
    }

    *x = pt.x;
    *y = pt.y;
    return true;
}
