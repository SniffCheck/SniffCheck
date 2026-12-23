
#include "led.h"

esp_err_t led_init(spi_host_device_t host)
{
    (void)host;
    return ESP_OK;
}

void led_set(uint8_t r, uint8_t g, uint8_t b, uint8_t brightness)
{
    (void)r; (void)g; (void)b; (void)brightness;
}

void led_off(void)
{
}
