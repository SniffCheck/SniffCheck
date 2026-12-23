
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_wifi.h"

typedef enum {
    WIFI_OWNER_NONE = 0,
    WIFI_OWNER_SCANNER,
    WIFI_OWNER_WEBAP,
    WIFI_OWNER_CANARY,
} wifi_owner_t;

void wifi_owner_init(void);

esp_err_t wifi_owner_acquire(wifi_owner_t who, uint32_t timeout_ms);

void wifi_owner_release(wifi_owner_t who);

wifi_owner_t wifi_owner_current(void);
bool         wifi_owner_may(wifi_owner_t who);
const char  *wifi_owner_name(wifi_owner_t who);

bool wifi_owner_scanner_begin(void);
void wifi_owner_scanner_end(void);
bool wifi_owner_scanner_busy(void);

esp_err_t wifi_owner_set_mode(wifi_owner_t who, wifi_mode_t mode);
esp_err_t wifi_owner_set_channel(wifi_owner_t who, uint8_t ch, wifi_second_chan_t sec);
esp_err_t wifi_owner_set_promiscuous(wifi_owner_t who, bool enable);

uint32_t wifi_owner_denied_count(void);
