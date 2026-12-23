#pragma once

#include <stdint.h>

void tds3_devices_menu_open(void);

void tds3_devices_wifi_open(void);
void tds3_devices_ble_open(void);
void tds3_devices_channels_open(void);
void tds3_devices_clusters_open(void);
void tds3_devices_privacy_open(void);
void tds3_devices_compare_open(void);
void tds3_devices_trackers_open(void);
void tds3_devices_drones_open(void);
void tds3_devices_alerts_open(void);

void tds3_devices_wifi_detail_mac(const uint8_t bssid[6]);
void tds3_devices_ble_detail_mac(const uint8_t addr[6]);
