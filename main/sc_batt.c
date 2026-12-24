#include "sc_batt.h"
#include <stdio.h>
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "sc_batt";
static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static enum { CHIP_NONE, CHIP_IP5306, CHIP_MAX17048 } s_chip;
static int s_pct = -1;
static bool s_chg;

static int rd8(uint8_t reg)
{
    uint8_t v;
    return i2c_master_transmit_receive(s_dev, &reg, 1, &v, 1, 50) == ESP_OK ? v : -1;
}

static void poll(void)
{
    if (s_chip == CHIP_IP5306) {

        int l = rd8(0x78), c = rd8(0x70);
        if (l >= 0) {
            int lv = (l >> 4) & 0x0F;
            s_pct = lv == 0x0 ? 100 : lv == 0x8 ? 75 : lv == 0xC ? 50 : lv == 0xE ? 25 : 0;
        }
        if (c >= 0) s_chg = c & 0x08;
    } else if (s_chip == CHIP_MAX17048) {
        uint8_t reg = 0x04, v[2];
        if (i2c_master_transmit_receive(s_dev, &reg, 1, v, 2, 50) == ESP_OK) s_pct = v[0] > 100 ? 100 : v[0];
    }
}

static void batt_task(void *arg)
{
    (void)arg;
    for (;;) {
        poll();
        ESP_LOGI(TAG, "%s: %d%%%s", sc_batt_chip(), s_pct, s_chg ? " charging" : "");
        vTaskDelay(pdMS_TO_TICKS(30000));
    }
}

static esp_err_t scan_pins(int sda, int scl);

esp_err_t sc_batt_init(int sda, int scl)
{

    if (scan_pins(sda, scl) == ESP_OK) return ESP_OK;
    return scan_pins(scl, sda);
}

static esp_err_t scan_pins(int sda, int scl)
{
    i2c_master_bus_config_t bc = {
        .i2c_port = -1, .sda_io_num = sda, .scl_io_num = scl,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    esp_err_t e = i2c_new_master_bus(&bc, &s_bus);
    if (e != ESP_OK) { ESP_LOGW(TAG, "i2c bus: %s", esp_err_to_name(e)); return e; }
    char seen[96] = ""; int n = 0;
    for (int a = 0x08; a < 0x78; a++) {
        if (i2c_master_probe(s_bus, a, 20) == ESP_OK) {
            n += snprintf(seen + n, sizeof(seen) - n, " 0x%02X", a);
            if (n >= (int)sizeof(seen)) n = sizeof(seen) - 1;
            if (a == 0x75) s_chip = CHIP_IP5306;
            if (a == 0x36 && s_chip == CHIP_NONE) s_chip = CHIP_MAX17048;
        }
    }
    ESP_LOGW(TAG, "I2C SDA=%d SCL=%d answered:%s", sda, scl, seen[0] ? seen : " nothing");
    if (s_chip == CHIP_NONE) { i2c_del_master_bus(s_bus); s_bus = NULL; return ESP_ERR_NOT_FOUND; }
    i2c_device_config_t dc = { .dev_addr_length = I2C_ADDR_BIT_LEN_7,
                               .device_address = s_chip == CHIP_IP5306 ? 0x75 : 0x36,
                               .scl_speed_hz = 100000 };
    i2c_master_bus_add_device(s_bus, &dc, &s_dev);
    xTaskCreate(batt_task, "batt", 3072, NULL, 2, NULL);
    return ESP_OK;
}

int  sc_batt_percent(void) { return s_pct; }
bool sc_batt_charging(void) { return s_chg; }
const char *sc_batt_chip(void) { return s_chip == CHIP_IP5306 ? "IP5306" : s_chip == CHIP_MAX17048 ? "MAX17048" : "none"; }
