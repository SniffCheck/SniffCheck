#pragma once

#include <stdint.h>

#define SCP_W 240
#define SCP_H 320

#define SCP_RGB(r, g, b) ((uint16_t)((((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3)) >> 8) | \
                                     (((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3)) << 8)))

#define SCP_PAGE    0x0000u
#define SCP_CARD    SCP_RGB(0xFF, 0xD9, 0x3B)
#define SCP_CARD2   SCP_RGB(0xFF, 0xC2, 0x4A)
#define SCP_INK     SCP_RGB(0x3F, 0x2A, 0x14)
#define SCP_MUTED   SCP_RGB(0x7A, 0x5A, 0x34)
#define SCP_ACCENT  SCP_RGB(0xFF, 0x8A, 0x1E)
#define SCP_DEAD    SCP_RGB(0xA8, 0x92, 0x6C)
#define SCP_WIFI    SCP_RGB(0x2F, 0x7F, 0xD6)
#define SCP_BLE     SCP_RGB(0x7A, 0x52, 0xD6)
#define SCP_SAFE    SCP_RGB(0x2F, 0xA8, 0x5A)
#define SCP_CAUTION SCP_RGB(0xE5, 0x70, 0x1A)
#define SCP_AVOID   SCP_RGB(0xD6, 0x38, 0x38)
