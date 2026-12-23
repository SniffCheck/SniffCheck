#include <stdio.h>
#include "rx.h"
#include "dump.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_system.h"
#include "esp_rom_sys.h"
#include "soc/soc.h"

static const char *TAG = "rx";

extern void phy_set_chanfreq(unsigned mhz, unsigned mode);
extern void phy_set_rf_freq_offset(unsigned xtal_sel, unsigned mhz, int khz);
extern void phy_change_channel(int mhz, int a, int b, int c);
extern void phy_stop_tx_tone(unsigned);
extern void phy_pbus_workmode(void);
extern void phy_pbus_xpd_tx_off(void);
extern void phy_pbus_xpd_rx_on(unsigned);
extern void phy_set_rxclk_en(unsigned);
extern unsigned char phy_param[];

#define GAIN_REG        0x600a702cu
#define GAIN_FORCE      (1u << 23)
#define PHY_XTAL_SEL_IX 49

static unsigned s_mhz;
static uint32_t s_tune_us;
static int      s_gain = -1;

static void gain_force(bool manual, unsigned code)
{
    uint32_t v = (REG_READ(GAIN_REG) & 0x00ffffffu) | ((code & 0xffu) << 24);
    REG_WRITE(GAIN_REG, v);
    v = REG_READ(GAIN_REG) & ~GAIN_FORCE;
    REG_WRITE(GAIN_REG, v);
    REG_WRITE(GAIN_REG, (REG_READ(GAIN_REG) & ~GAIN_FORCE) | (manual ? GAIN_FORCE : 0));
}

static bool in_range(unsigned mhz)
{
    return (mhz >= RX_MHZ_LOW_MIN && mhz <= RX_MHZ_LOW_MAX) ||
           (mhz >= RX_MHZ_HIGH_MIN && mhz <= RX_MHZ_HIGH_MAX);
}

static void rx_arm(void)
{
    if (s_gain > (int)rx_gain_max()) s_gain = (int)rx_gain_max();
    phy_stop_tx_tone(1);
    phy_pbus_workmode();
    phy_pbus_xpd_tx_off();
    phy_pbus_xpd_rx_on(1);
    phy_set_rxclk_en(1);
    if (s_gain >= 0) gain_force(true, (unsigned)s_gain);
    else             gain_force(false, 0);
}

static void rx_shutdown(void)
{

    gain_force(false, 0);
    s_gain = -1;
    esp_wifi_set_promiscuous(false);
    esp_wifi_stop();
    esp_wifi_deinit();
    dump_shutdown();

    fflush(stdout);
}

esp_err_t rx_init(void)
{
    ESP_RETURN_ON_ERROR(esp_event_loop_create_default(), TAG, "event loop");
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&cfg), TAG, "wifi init");
    dump_snapshot();
    esp_register_shutdown_handler(rx_shutdown);
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), TAG, "storage");

    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_NULL), TAG, "mode");
    ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "start");
    esp_err_t e = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    if (e != ESP_OK) ESP_LOGW(TAG, "band mode AUTO refused: %s", esp_err_to_name(e));
    ESP_RETURN_ON_ERROR(esp_wifi_set_ps(WIFI_PS_NONE), TAG, "ps");

    ESP_RETURN_ON_ERROR(esp_wifi_set_promiscuous(true), TAG, "promisc");
    ESP_LOGI(TAG, "gain max %u, xtal_sel phy_param[%d]=%u",
             rx_gain_max(), PHY_XTAL_SEL_IX, phy_param[PHY_XTAL_SEL_IX]);
    return rx_tune(2437, 0) ? ESP_OK : ESP_FAIL;
}

bool rx_tune(unsigned mhz, int khz)
{
    if (!in_range(mhz) || khz < -999 || khz > 999) return false;
    if (mhz > 3000 && khz) return false;
    int64_t t0 = esp_timer_get_time();
    if (mhz > 3000) {

        esp_err_t e = esp_wifi_set_channel(140, WIFI_SECOND_CHAN_NONE);
        if (e != ESP_OK) ESP_LOGW(TAG, "set_channel(140): %s", esp_err_to_name(e));
        phy_change_channel((int)mhz, 1, 0, 0);
    } else {
        phy_set_chanfreq(2412, 0);
        phy_set_rf_freq_offset(phy_param[PHY_XTAL_SEL_IX], mhz, khz);
    }
    rx_arm();
    s_tune_us = (uint32_t)(esp_timer_get_time() - t0);
    s_mhz = mhz;
    return true;
}

unsigned rx_mhz(void)           { return s_mhz; }
uint32_t rx_last_tune_us(void)  { return s_tune_us; }

unsigned rx_gain_max(void)
{
    unsigned m = (REG_READ(GAIN_REG) >> 8) & 127u;
    return m < 90u ? m : 0u;
}

bool rx_gain_manual(unsigned code)
{
    if (code > rx_gain_max()) return false;
    s_gain = (int)code;
    gain_force(true, code);
    return true;
}

void rx_gain_auto(void)
{
    s_gain = -1;
    gain_force(false, 0);
}

int rx_gain(void) { return s_gain; }
