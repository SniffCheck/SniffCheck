
#pragma once

#include <stdint.h>

#define SC_ICON_SIZE 24
#define SC_ICON_PX   (SC_ICON_SIZE * SC_ICON_SIZE)

typedef enum {
    SC_IC_ALERT = 0,
    SC_IC_AUDIO = 1,
    SC_IC_BLE = 2,
    SC_IC_BRI = 3,
    SC_IC_CAMERA = 4,
    SC_IC_CANARY = 5,
    SC_IC_CAR = 6,
    SC_IC_CARET = 7,
    SC_IC_CHAIN = 8,
    SC_IC_CHIP = 9,
    SC_IC_CLOUD = 10,
    SC_IC_DOWNLOAD = 11,
    SC_IC_DRONE = 12,
    SC_IC_FILE = 13,
    SC_IC_FOLDER = 14,
    SC_IC_FONT = 15,
    SC_IC_GEAR = 16,
    SC_IC_GLASSES = 17,
    SC_IC_HOME = 18,
    SC_IC_LAPTOP = 19,
    SC_IC_LED = 20,
    SC_IC_MODE = 21,
    SC_IC_NIC = 22,
    SC_IC_PALETTE = 23,
    SC_IC_PHONE = 24,
    SC_IC_POLICE = 25,
    SC_IC_PRIVACY = 26,
    SC_IC_RADIO = 27,
    SC_IC_READER = 28,
    SC_IC_RESPONDER = 29,
    SC_IC_ROTATE = 30,
    SC_IC_ROUTER = 31,
    SC_IC_ROUTER_ENT = 32,
    SC_IC_SCAN = 33,
    SC_IC_SIGNAL = 34,
    SC_IC_TABS = 35,
    SC_IC_TMO = 36,
    SC_IC_TRACKER = 37,
    SC_IC_WATCH = 38,
    SC_IC_WIFI = 39,
    SC_ICON_COUNT = 40,
} sc_icon_id_t;

const uint8_t *sc_icon(sc_icon_id_t id);
const char    *sc_icon_name(sc_icon_id_t id);
sc_icon_id_t   sc_icon_by_name(const char *name);
