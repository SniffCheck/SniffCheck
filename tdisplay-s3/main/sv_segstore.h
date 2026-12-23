#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sv_seg.h"
#include "sv_segpack.h"

typedef struct {
    bool (*read)(uint32_t off, void *buf, size_t n);
    bool (*write)(uint32_t off, const void *buf, size_t n);
    bool (*erase)(uint32_t off, size_t n);
    uint32_t size;
} segstore_flash_t;

#define SEGSTORE_SECTOR     4096u
#define SEGSTORE_CAT_BYTES  (10u * SEGSTORE_SECTOR)
#define SEGSTORE_IDX_MAX    4096

bool sv_segstore_mount(const segstore_flash_t *fl, seg_catalog_t *cat_out, bool *cat_found);

bool sv_segstore_append(const uint8_t *frame, size_t len);

bool sv_segstore_save_catalog(const seg_catalog_t *cat);

typedef struct {
    segpack_hdr_t h;
    uint32_t      bytes;
} segstore_ent_t;

int  sv_segstore_list(segstore_ent_t *out, int max, uint32_t before_seq);

uint8_t *sv_segstore_read(uint32_t seq, size_t *len_out);

typedef struct {
    uint32_t frames;
    uint32_t oldest_seq, newest_seq;
    uint64_t used_bytes, capacity;
    uint32_t raw_bytes;
    uint32_t lost;
} segstore_stats_t;

void sv_segstore_stats(segstore_stats_t *out);

uint32_t sv_segstore_next_seq(void);

bool sv_segstore_wipe(void);
