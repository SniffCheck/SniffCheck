
#include "wsc5_board.h"
#include "wsc5_pins.h"
#include "sc_board.h"

#include "custom_io_expander_ch32v003.h"
#include "esp_io_expander.h"

#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "wsc5_board";

static i2c_master_bus_handle_t  s_bus;
static esp_io_expander_handle_t s_exp;

#define EXIO_TOUCH_RST  IO_EXPANDER_PIN_NUM_0
#define EXIO_LCD_RST    IO_EXPANDER_PIN_NUM_1
#define EXIO_POWER_AMP  IO_EXPANDER_PIN_NUM_3

#define BATT_ADC_FULL_SCALE  1023u
#define BATT_ADC_REF_MV      3300u
#define BATT_DIVIDER         2u

esp_err_t wsc5_board_init(void)
{
    if (s_exp)
        return ESP_OK;

    if (!s_bus) {
        const i2c_master_bus_config_t bus_cfg = {
            .i2c_port   = I2C_NUM_0,
            .sda_io_num = WSC5_PIN_I2C_SDA,
            .scl_io_num = WSC5_PIN_I2C_SCL,
            .clk_source = I2C_CLK_SRC_DEFAULT,
            .glitch_ignore_cnt = 7,
            .flags = { .enable_internal_pullup = true },
        };

        esp_err_t err = i2c_new_master_bus(&bus_cfg, &s_bus);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "I2C bus on SDA%d/SCL%d failed: %s",
                     WSC5_PIN_I2C_SDA, WSC5_PIN_I2C_SCL, esp_err_to_name(err));
            s_bus = NULL;
            return err;
        }
    }

    esp_err_t err = custom_io_expander_new_i2c_ch32v003(
        s_bus, CUSTOM_IO_EXPANDER_I2C_CH32V003_ADDRESS, &s_exp);
    if (err != ESP_OK) {

        ESP_LOGE(TAG, "CH32V003 at 0x%02X did not answer: %s — panel reset and "
                      "backlight are both unreachable, expect a dark screen",
                 CUSTOM_IO_EXPANDER_I2C_CH32V003_ADDRESS, esp_err_to_name(err));
        s_exp = NULL;
        return err;
    }

    ESP_ERROR_CHECK(esp_io_expander_set_dir(
        s_exp, EXIO_TOUCH_RST | EXIO_LCD_RST | EXIO_POWER_AMP,
        IO_EXPANDER_OUTPUT));

    ESP_ERROR_CHECK(esp_io_expander_set_level(
        s_exp, EXIO_LCD_RST | EXIO_TOUCH_RST | EXIO_POWER_AMP, 1));

    ESP_LOGI(TAG, "CH32V003 ready at 0x%02X on SDA%d/SCL%d",
             CUSTOM_IO_EXPANDER_I2C_CH32V003_ADDRESS,
             WSC5_PIN_I2C_SDA, WSC5_PIN_I2C_SCL);
    return ESP_OK;
}

i2c_master_bus_handle_t wsc5_board_i2c(void)
{
    return s_bus;
}

bool wsc5_board_battery_mv(uint16_t *mv)
{
    if (!s_exp)
        return false;

    uint16_t raw = 0;
    if (custom_io_expander_get_adc(s_exp, &raw) != ESP_OK)
        return false;

    if (mv)
        *mv = (uint16_t)(((uint32_t)raw * BATT_ADC_REF_MV * BATT_DIVIDER)
                         / BATT_ADC_FULL_SCALE);
    return true;
}

esp_err_t sc_board_panel_reset(void)
{
    esp_err_t err = wsc5_board_init();
    if (err != ESP_OK)
        return err;

    ESP_RETURN_ON_ERROR(esp_io_expander_set_level(s_exp, EXIO_LCD_RST, 0),
                        TAG, "panel reset assert failed");
    vTaskDelay(pdMS_TO_TICKS(200));
    ESP_RETURN_ON_ERROR(esp_io_expander_set_level(s_exp, EXIO_LCD_RST, 1),
                        TAG, "panel reset release failed");
    vTaskDelay(pdMS_TO_TICKS(200));

    return ESP_OK;
}

esp_err_t sc_board_backlight_init(void)
{
    return wsc5_board_init();
}

void sc_board_backlight_set(uint8_t percent)
{
    if (!s_exp)
        return;
    if (percent > 100)
        percent = 100;

    (void)custom_io_expander_set_pwm(s_exp, (uint8_t)((percent * 255) / 100));
}

esp_err_t wsc5_board_touch_reset(void)
{
    if (!s_exp)
        return ESP_ERR_INVALID_STATE;

    ESP_RETURN_ON_ERROR(esp_io_expander_set_level(s_exp, EXIO_TOUCH_RST, 0),
                        TAG, "touch reset assert failed");
    vTaskDelay(pdMS_TO_TICKS(10));
    ESP_RETURN_ON_ERROR(esp_io_expander_set_level(s_exp, EXIO_TOUCH_RST, 1),
                        TAG, "touch reset release failed");
    vTaskDelay(pdMS_TO_TICKS(10));

    return ESP_OK;
}
