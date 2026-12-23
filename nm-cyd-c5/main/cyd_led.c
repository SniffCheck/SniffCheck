
#include "led.h"
#include "cyd_pins.h"

#include "esp_log.h"
#include "led_strip.h"

static const char *TAG = "cyd_led";

static led_strip_handle_t s_strip;

static uint8_t s_r, s_g, s_b;

esp_err_t led_init(spi_host_device_t host)
{

    (void)host;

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

    esp_err_t err = led_strip_new_rmt_device(&scfg, &rcfg, &s_strip);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "WS2812 on GPIO%d failed: %s",
                 CYD_PIN_RGB_LED, esp_err_to_name(err));
        s_strip = NULL;
        return err;
    }

    led_strip_clear(s_strip);
    ESP_LOGI(TAG, "WS2812 ready on GPIO%d", CYD_PIN_RGB_LED);
    return ESP_OK;
}

void led_set(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness)
{
    if (!s_strip) return;

    uint32_t scale = (uint32_t)brightness + 1u;
    s_r = (uint8_t)(((uint32_t)r * scale) >> 8);
    s_g = (uint8_t)(((uint32_t)g * scale) >> 8);
    s_b = (uint8_t)(((uint32_t)b * scale) >> 8);

    led_strip_set_pixel(s_strip, 0, s_r, s_g, s_b);
    led_strip_refresh(s_strip);
}

void led_off(void)
{
    if (!s_strip) return;
    s_r = s_g = s_b = 0;

    led_strip_clear(s_strip);
}
