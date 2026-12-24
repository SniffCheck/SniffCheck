#pragma once

#if SC_PLAT_CYD
#include "cyd_pins.h"
#define PLAT_PIN_SCK      CYD_PIN_SCK
#define PLAT_PIN_MOSI     CYD_PIN_MOSI
#define PLAT_PIN_MISO     CYD_PIN_MISO
#define PLAT_PIN_LCD_CS   CYD_PIN_LCD_CS
#define PLAT_PIN_LCD_DC   CYD_PIN_LCD_DC
#define PLAT_PIN_LCD_BL   CYD_PIN_LCD_BL
#define PLAT_PIN_SD_CS    CYD_PIN_SD_CS
#define PLAT_PIN_TOUCH_CS CYD_PIN_TOUCH_CS
#define PLAT_PIN_BOOT_BTN CYD_PIN_BOOT_BTN
#define PLAT_LCD_INVERT   false
#define PLAT_BOARD_NAME   "NM-CYD-C5"
#else
#include "wsc5_pins.h"
#define PLAT_PIN_SCK      WSC5_PIN_SCK
#define PLAT_PIN_MOSI     WSC5_PIN_MOSI
#define PLAT_PIN_MISO     WSC5_PIN_MISO
#define PLAT_PIN_LCD_CS   WSC5_PIN_LCD_CS
#define PLAT_PIN_LCD_DC   WSC5_PIN_LCD_DC
#define PLAT_PIN_SD_CS    WSC5_PIN_SD_CS
#define PLAT_PIN_BOOT_BTN WSC5_PIN_BOOT_BTN
#define PLAT_LCD_INVERT   true
#define PLAT_BOARD_NAME   "Waveshare C5"
#endif
