#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sv_seg.h"

#define SEGPACK_MAGIC     0x4753u
#define SEGPACK_VER       1
#define SEGPACK_HDR       36

typedef struct __attribute__((packed)) {
    uint16_t magic;
    uint8_t  ver;
    uint8_t  kind_flags;
    uint32_t seq;
    uint32_t env_id;
    uint32_t start_utc;
    uint32_t dur_s;
    uint16_t n_dev;
    uint16_t boot;
    uint32_t raw_len;
    uint32_t z_len;
    uint32_t crc;
} segpack_hdr_t;

#define SEGPACK_KIND      0x07u
#define SEGPACK_F_OPEN    0x08u
#define SEGPACK_F_AREA    0x10u
#define SEGPACK_F_NEWENV  0x20u
#define SEGPACK_F_FULL    0x40u
#define SEGPACK_F_POS     0x80u

uint8_t *sv_segpack_encode(const seg_closed_t *c, size_t *len_out);

bool sv_segpack_hdr_ok(const segpack_hdr_t *h);

bool sv_segpack_decode(const uint8_t *frame, size_t len, seg_closed_t *out);

uint32_t sv_segpack_crc32(uint32_t crc, const void *data, size_t n);

void   sv_segpack_hex(const uint8_t *b, size_t len, char *hex);
size_t sv_segpack_unhex(const char *hex, uint8_t *b, size_t cap);
