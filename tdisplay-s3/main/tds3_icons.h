
#pragma once

#include <string.h>
#include "lvgl.h"

#define TDS3_ICON_SIZE 24

typedef enum {
    TDS3_IC_ALERT = 0,
    TDS3_IC_AUDIO = 1,
    TDS3_IC_BLE = 2,
    TDS3_IC_BRI = 3,
    TDS3_IC_CAMERA = 4,
    TDS3_IC_CAR = 5,
    TDS3_IC_CARET = 6,
    TDS3_IC_CHAIN = 7,
    TDS3_IC_CHIP = 8,
    TDS3_IC_CLOUD = 9,
    TDS3_IC_DOWNLOAD = 10,
    TDS3_IC_DRONE = 11,
    TDS3_IC_FILE = 12,
    TDS3_IC_FOLDER = 13,
    TDS3_IC_FONT = 14,
    TDS3_IC_GEAR = 15,
    TDS3_IC_HOME = 16,
    TDS3_IC_LAPTOP = 17,
    TDS3_IC_LED = 18,
    TDS3_IC_MODE = 19,
    TDS3_IC_NIC = 20,
    TDS3_IC_PALETTE = 21,
    TDS3_IC_PHONE = 22,
    TDS3_IC_POLICE = 23,
    TDS3_IC_PRIVACY = 24,
    TDS3_IC_RADIO = 25,
    TDS3_IC_READER = 26,
    TDS3_IC_RESPONDER = 27,
    TDS3_IC_ROTATE = 28,
    TDS3_IC_ROUTER = 29,
    TDS3_IC_ROUTER_ENT = 30,
    TDS3_IC_SCAN = 31,
    TDS3_IC_SIGNAL = 32,
    TDS3_IC_TABS = 33,
    TDS3_IC_TMO = 34,
    TDS3_IC_TRACKER = 35,
    TDS3_IC_WATCH = 36,
    TDS3_IC_WIFI = 37,
    TDS3_ICON_COUNT = 38,
} tds3_icon_id_t;

const lv_image_dsc_t *tds3_icon(tds3_icon_id_t id);
const lv_image_dsc_t *tds3_icon_by_name(const char *name);
const char *tds3_icon_name(tds3_icon_id_t id);
