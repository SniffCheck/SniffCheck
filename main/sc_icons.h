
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
    SC_IC_HOME = 17,
    SC_IC_LAPTOP = 18,
    SC_IC_LED = 19,
    SC_IC_MODE = 20,
    SC_IC_NIC = 21,
    SC_IC_PALETTE = 22,
    SC_IC_PHONE = 23,
    SC_IC_POLICE = 24,
    SC_IC_PRIVACY = 25,
    SC_IC_RADIO = 26,
    SC_IC_READER = 27,
    SC_IC_RESPONDER = 28,
    SC_IC_ROTATE = 29,
    SC_IC_ROUTER = 30,
    SC_IC_ROUTER_ENT = 31,
    SC_IC_SCAN = 32,
    SC_IC_SIGNAL = 33,
    SC_IC_TABS = 34,
    SC_IC_TMO = 35,
    SC_IC_TRACKER = 36,
    SC_IC_WATCH = 37,
    SC_IC_WIFI = 38,
    SC_ICON_COUNT = 39,
} sc_icon_id_t;

const uint8_t *sc_icon(sc_icon_id_t id);
const char    *sc_icon_name(sc_icon_id_t id);
sc_icon_id_t   sc_icon_by_name(const char *name);
