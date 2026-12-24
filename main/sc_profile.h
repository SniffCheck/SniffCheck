#pragma once

#include "sdkconfig.h"

#if defined(CONFIG_IDF_TARGET_ESP32C3)

#define SC_PLATFORM_X4      1
#define SC_PLATFORM_NODE    0
#define SC_PLATFORM_CYD     0
#define SC_PLATFORM_WSC5    0

#define SC_PANEL_LARGE      0
#define SC_HAS_BOARD_PINS   0
#define SC_LED_ON_SPI_BUS   0
#define SC_HAS_DISPLAY      1
#define SC_HAS_TOUCH        0
#define SC_HAS_PSRAM        0
#define SC_HAS_5GHZ         0
#define SC_HAS_EINK         1
#define SC_HAS_BUTTONS      7

#define SC_ENABLE_SELF_TEST 0

#define SC_SHARE_SNAPSHOT_BUFFERS 1

#define SC_WIFI_SCAN_MAX_APS   32
#define SC_BLE_MAX_DEVICES     40
#define SC_SNIFF_MAX_APS       16

#define SC_BLE_ADV_RING_CAP    48

#define SC_BLE_ADV_DATA_MAX    31
#define SC_PROBE_FRAME_RING_CAP 48
#define SC_SSID_DETAIL_CAP     32
#define SC_SSID_BEACON_CAP     16
#define SC_IE_DETAIL_CAP       24
#define SC_SEQ_DETAIL_CAP      24
#define SC_ANQP_DETAIL_CAP     24

#define SC_TWIN_MAX_FINDINGS   12

#define SC_PDC_MAX_EDGES       96

#else

#define SC_PLATFORM_X4      0
#define SC_HAS_PSRAM        1
#define SC_HAS_5GHZ         1
#define SC_HAS_EINK         0

#if defined(SC_BUILD_NODE)
#define SC_PLATFORM_NODE    1
#define SC_PLATFORM_CYD     0
#define SC_PLATFORM_WSC5    0
#define SC_HAS_DISPLAY      0
#define SC_HAS_BUTTONS      0
#define SC_HAS_TOUCH        0
#define SC_ENABLE_SELF_TEST 0
#elif defined(SC_BUILD_WSC5)
#define SC_PLATFORM_NODE    0
#define SC_PLATFORM_CYD     0
#define SC_PLATFORM_WSC5    1
#define SC_HAS_DISPLAY      1

#define SC_HAS_BUTTONS      1
#define SC_HAS_TOUCH        1
#define SC_ENABLE_SELF_TEST 1
#elif defined(SC_BUILD_CYD)
#define SC_PLATFORM_NODE    0
#define SC_PLATFORM_CYD     1
#define SC_PLATFORM_WSC5    0
#define SC_HAS_DISPLAY      1

#define SC_HAS_BUTTONS      1
#define SC_HAS_TOUCH        1
#define SC_ENABLE_SELF_TEST 1
#else
#define SC_PLATFORM_NODE    0
#define SC_PLATFORM_CYD     0
#define SC_PLATFORM_WSC5    0
#define SC_HAS_DISPLAY      1
#define SC_HAS_BUTTONS      1
#define SC_HAS_TOUCH        0
#define SC_ENABLE_SELF_TEST 1
#endif

#define SC_PANEL_LARGE  (SC_PLATFORM_CYD || SC_PLATFORM_WSC5)

#define SC_HAS_BOARD_PINS  (SC_PLATFORM_CYD || SC_PLATFORM_WSC5)

#define SC_LED_ON_SPI_BUS  (!SC_PLATFORM_CYD && !SC_PLATFORM_WSC5 && !SC_PLATFORM_NODE)

#if defined(SC_BUILD_WSC5) || defined(SC_BUILD_CYD)
#define SC_ON_PLATFORM 1
#else
#define SC_ON_PLATFORM 0
#endif
#define SC_PANEL_PORTRAIT  (SC_PLATFORM_WSC5 || SC_PLATFORM_CYD)
#if SC_PANEL_LARGE && SC_PANEL_PORTRAIT

#define SC_PANEL_W    240
#define SC_PANEL_H    320
#define SC_UI_SCALE     2
#define SC_UI_SCALE_NUM 3
#define SC_UI_SCALE_DEN 2
#elif SC_PANEL_LARGE
#define SC_PANEL_W    320
#define SC_PANEL_H    240
#define SC_UI_SCALE     2
#else
#define SC_PANEL_W    160
#define SC_PANEL_H     80
#define SC_UI_SCALE     1
#endif

#ifndef SC_UI_SCALE_NUM
#define SC_UI_SCALE_NUM SC_UI_SCALE
#define SC_UI_SCALE_DEN 1
#endif
#define SC_UI_W  (SC_PANEL_W * SC_UI_SCALE_DEN / SC_UI_SCALE_NUM)
#define SC_UI_H  (SC_PANEL_H * SC_UI_SCALE_DEN / SC_UI_SCALE_NUM)

#if SC_PANEL_LARGE && SC_PANEL_PORTRAIT
#define SC_UI_LIST_ROWS 14
#elif SC_PANEL_LARGE
#define SC_UI_LIST_ROWS 8
#else
#define SC_UI_LIST_ROWS 5
#endif

#define SC_SHARE_SNAPSHOT_BUFFERS 0

#define SC_WIFI_SCAN_MAX_APS   128
#define SC_BLE_MAX_DEVICES     192
#define SC_SNIFF_MAX_APS       128

#define SC_BLE_ADV_RING_CAP    128

#define SC_BLE_ADV_DATA_MAX    255

#define SC_PROBE_FRAME_RING_CAP 128
#define SC_SSID_DETAIL_CAP     64
#define SC_SSID_BEACON_CAP     32
#define SC_IE_DETAIL_CAP       64
#define SC_SEQ_DETAIL_CAP      64
#define SC_ANQP_DETAIL_CAP     64

#define SC_TWIN_MAX_FINDINGS   48

#define SC_PDC_MAX_EDGES       512

#endif
