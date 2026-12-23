#include "sv_segstore.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef SV_SEG_HOST
#include <pthread.h>
static pthread_mutex_t s_mx = PTHREAD_MUTEX_INITIALIZER;
#define LOCK()    pthread_mutex_lock(&s_mx)
#define UNLOCK()  pthread_mutex_unlock(&s_mx)
#define ALLOC(n)  calloc(1, (n))
#define LOGI(...) do { if (getenv("SEG_VERBOSE")) { printf("store: " __VA_ARGS__); printf("\n"); } } while (0)
#define LOGW(...) do { printf("store WARN: " __VA_ARGS__); printf("\n"); } while (0)
#define EXT_RAM_BSS_ATTR
#else
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
static const char *TAG = "sv_segstore";
static SemaphoreHandle_t s_mx;
#define LOCK()    xSemaphoreTake(s_mx, portMAX_DELAY)
#define UNLOCK()  xSemaphoreGive(s_mx)
#define ALLOC(n)  heap_caps_calloc(1, (n), MALLOC_CAP_SPIRAM)
#define LOGI(...) ESP_LOGI(TAG, __VA_ARGS__)
#define LOGW(...) ESP_LOGW(TAG, __VA_ARGS__)
#endif

#define SEC          SEGSTORE_SECTOR
#define SH_BYTES     16u
#define DATA         (SEC - SH_BYTES)
#define SH_MAGIC     0x47525653u
#define NO_FRAME     0xFFFFu
#define CAT_MAGIC    0x54414356u
#define RING_OFF     (2u * SEGSTORE_CAT_BYTES)

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t lsec;
    uint32_t crc;
    uint16_t first;
    uint16_t pad;
} sec_hdr_t;

_Static_assert(sizeof(sec_hdr_t) == SH_BYTES, "sector header");

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t gen;
    uint32_t len;
    uint32_t crc;
} cat_hdr_t;

typedef struct {
    uint64_t at;
    uint32_t bytes;
    segpack_hdr_t h;
} idx_t;

static segstore_flash_t s_fl;
static bool     s_mounted;
static uint32_t s_nsec;
static uint64_t s_wp;
static uint32_t s_head = UINT32_MAX;
static idx_t   *s_idx;
static int      s_idx_head, s_idx_n;
static uint32_t s_lost;
static uint32_t s_cat_gen;
static int      s_cat_slot = -1;

static uint32_t phys_of(uint32_t lsec)
{
    return RING_OFF + (lsec % s_nsec) * SEC;
}

static uint64_t oldest_at(void)
{
    if (s_head == UINT32_MAX) {
        return 0;
    }
    const uint64_t first = s_head + 1 >= s_nsec ? (uint64_t)(s_head + 1 - s_nsec) : 0;
    return first * DATA;
}

static bool sread(uint64_t at, void *buf, size_t n)
{
    uint8_t *b = buf;
    while (n) {
        const uint32_t lsec = (uint32_t)(at / DATA);
        const uint32_t pos = (uint32_t)(at % DATA);
        size_t chunk = DATA - pos;
        if (chunk > n) {
            chunk = n;
        }
        if (!s_fl.read(phys_of(lsec) + SH_BYTES + pos, b, chunk)) {
            return false;
        }
        at += chunk;
        b += chunk;
        n -= chunk;
    }
    return true;
}

static bool sec_open(uint32_t lsec)
{
    const uint32_t p = phys_of(lsec);
    if (!s_fl.erase(p, SEC)) {
        return false;
    }
    sec_hdr_t sh = { SH_MAGIC, lsec, 0, NO_FRAME, 0xFFFF };
    sh.crc = sv_segpack_crc32(0, &sh, 8);
    if (!s_fl.write(p, &sh, sizeof(sh))) {
        return false;
    }
    s_head = lsec;

    const uint64_t lo = oldest_at();
    while (s_idx_n && s_idx[s_idx_head].at < lo) {
        s_idx_head = (s_idx_head + 1) % SEGSTORE_IDX_MAX;
        s_idx_n--;
    }
    return true;
}

static bool swrite(uint64_t at, const uint8_t *b, size_t n, bool frame_start)
{
    while (n) {
        const uint32_t lsec = (uint32_t)(at / DATA);
        const uint32_t pos = (uint32_t)(at % DATA);
        if (pos == 0 || s_head == UINT32_MAX || lsec > s_head) {
            if (!sec_open(lsec)) {
                return false;
            }
        }
        if (frame_start) {

            sec_hdr_t sh;
            if (!s_fl.read(phys_of(lsec), &sh, sizeof(sh))) {
                return false;
            }
            if (sh.first == NO_FRAME) {
                const uint16_t f = (uint16_t)pos;
                if (!s_fl.write(phys_of(lsec) + offsetof(sec_hdr_t, first), &f, 2)) {
                    return false;
                }
            }
            frame_start = false;
        }
        size_t chunk = DATA - pos;
        if (chunk > n) {
            chunk = n;
        }
        if (!s_fl.write(phys_of(lsec) + SH_BYTES + pos, b, chunk)) {
            return false;
        }
        at += chunk;
        b += chunk;
        n -= chunk;
    }
    return true;
}

static void idx_push(uint64_t at, uint32_t bytes, const segpack_hdr_t *h)
{
    if (s_idx_n == SEGSTORE_IDX_MAX) {
        s_idx_head = (s_idx_head + 1) % SEGSTORE_IDX_MAX;
        s_idx_n--;
    }
    idx_t *e = &s_idx[(s_idx_head + s_idx_n) % SEGSTORE_IDX_MAX];
    e->at = at;
    e->bytes = bytes;
    e->h = *h;
    s_idx_n++;
}

static bool cat_read(int slot, seg_catalog_t *out, uint32_t *gen)
{
    cat_hdr_t ch;
    const uint32_t base = (uint32_t)slot * SEGSTORE_CAT_BYTES;
    if (!s_fl.read(base, &ch, sizeof(ch)) || ch.magic != CAT_MAGIC ||
        ch.len != sizeof(seg_catalog_t)) {
        return false;
    }
    if (!s_fl.read(base + sizeof(ch), out, sizeof(*out))) {
        return false;
    }
    if (sv_segpack_crc32(0, out, sizeof(*out)) != ch.crc ||
        out->magic != SEG_CATALOG_MAGIC || out->ver != SEG_CATALOG_VER ||
        out->n > SEG_ENV_MAX) {
        return false;
    }
    *gen = ch.gen;
    return true;
}

_Static_assert(sizeof(cat_hdr_t) + sizeof(seg_catalog_t) <= SEGSTORE_CAT_BYTES,
               "catalogue fits its slot");

bool sv_segstore_save_catalog(const seg_catalog_t *cat)
{
    if (!s_mounted) {
        return false;
    }
    LOCK();
    const int slot = s_cat_slot == 0 ? 1 : 0;
    const uint32_t base = (uint32_t)slot * SEGSTORE_CAT_BYTES;
    cat_hdr_t ch = { CAT_MAGIC, s_cat_gen + 1, sizeof(seg_catalog_t),
                     sv_segpack_crc32(0, cat, sizeof(*cat)) };

    bool ok = s_fl.erase(base, SEGSTORE_CAT_BYTES) &&
              s_fl.write(base + sizeof(ch), cat, sizeof(*cat)) &&
              s_fl.write(base, &ch, sizeof(ch));
    if (ok) {
        s_cat_gen = ch.gen;
        s_cat_slot = slot;
    } else {
        LOGW("catalogue write failed (slot %d)", slot);
    }
    UNLOCK();
    return ok;
}

static uint64_t next_frame_after(uint64_t at)
{
    for (uint32_t ls = (uint32_t)(at / DATA) + 1; ls <= s_head; ls++) {
        sec_hdr_t sh;
        if (s_fl.read(phys_of(ls), &sh, sizeof(sh)) && sh.magic == SH_MAGIC &&
            sh.lsec == ls && sh.first != NO_FRAME && sh.first < DATA) {
            return (uint64_t)ls * DATA + sh.first;
        }
    }
    return UINT64_MAX;
}

static bool frame_crc_ok(uint64_t at, const segpack_hdr_t *h)
{
    EXT_RAM_BSS_ATTR static uint8_t buf[1024];
    uint32_t crc = sv_segpack_crc32(0, h, SEGPACK_HDR - 4);
    uint64_t p = at + SEGPACK_HDR;
    uint32_t left = h->z_len;
    while (left) {
        const uint32_t n = left < sizeof(buf) ? left : (uint32_t)sizeof(buf);
        if (!sread(p, buf, n)) {
            return false;
        }
        crc = sv_segpack_crc32(crc, buf, n);
        p += n;
        left -= n;
    }
    return crc == h->crc;
}

bool sv_segstore_mount(const segstore_flash_t *fl, seg_catalog_t *cat_out, bool *cat_found)
{
#ifndef SV_SEG_HOST
    if (!s_mx) {
        s_mx = xSemaphoreCreateMutex();
    }
#endif
    if (fl->size < RING_OFF + 8 * SEC) {
        return false;
    }
    LOCK();
    s_fl = *fl;
    s_nsec = (fl->size - RING_OFF) / SEC;
    if (!s_idx) {
        s_idx = ALLOC(sizeof(idx_t) * SEGSTORE_IDX_MAX);
        if (!s_idx) {
            UNLOCK();
            return false;
        }
    }
    s_idx_head = s_idx_n = 0;
    s_head = UINT32_MAX;
    s_wp = 0;
    s_lost = 0;
    s_cat_gen = 0;
    s_cat_slot = -1;

    if (cat_found) {
        *cat_found = false;
    }
    if (cat_out) {
        EXT_RAM_BSS_ATTR static seg_catalog_t tmp;
        for (int slot = 0; slot < 2; slot++) {
            uint32_t g = 0;
            if (cat_read(slot, &tmp, &g) && (s_cat_slot < 0 || g > s_cat_gen)) {
                s_cat_gen = g;
                s_cat_slot = slot;
                *cat_out = tmp;
                if (cat_found) {
                    *cat_found = true;
                }
            }
        }
    }

    uint32_t lo = UINT32_MAX;
    for (uint32_t i = 0; i < s_nsec; i++) {
        sec_hdr_t sh;
        if (!s_fl.read(RING_OFF + i * SEC, &sh, sizeof(sh)) || sh.magic != SH_MAGIC ||
            sv_segpack_crc32(0, &sh, 8) != sh.crc || sh.lsec % s_nsec != i) {
            continue;
        }
        if (s_head == UINT32_MAX || sh.lsec > s_head) {
            s_head = sh.lsec;
        }
        if (sh.lsec < lo) {
            lo = sh.lsec;
        }
    }
    if (s_head == UINT32_MAX) {
        s_mounted = true;
        UNLOCK();
        LOGI("ring empty: %lu sectors", (unsigned long)s_nsec);
        return true;
    }
    uint32_t start = s_head + 1 >= s_nsec ? s_head + 1 - s_nsec : 0;
    if (lo > start) {
        start = lo;
    }

    uint64_t at = UINT64_MAX;
    for (uint32_t ls = start; ls <= s_head; ls++) {
        sec_hdr_t sh;
        if (s_fl.read(phys_of(ls), &sh, sizeof(sh)) && sh.magic == SH_MAGIC &&
            sh.lsec == ls && sh.first != NO_FRAME && sh.first < DATA) {
            at = (uint64_t)ls * DATA + sh.first;
            break;
        }
    }
    const uint64_t end = (uint64_t)(s_head + 1) * DATA;
    s_wp = end;
    while (at != UINT64_MAX && at + SEGPACK_HDR <= end) {
        segpack_hdr_t h;
        if (!sread(at, &h, sizeof(h))) {
            break;
        }
        const uint8_t *hb = (const uint8_t *)&h;
        bool erased = true;
        for (size_t k = 0; k < sizeof(h); k++) {
            erased &= hb[k] == 0xFF;
        }
        if (erased) {
            s_wp = at;
            break;
        }
        const uint32_t bytes = SEGPACK_HDR + h.z_len;
        if (!sv_segpack_hdr_ok(&h) || at + bytes > end || !frame_crc_ok(at, &h)) {

            s_lost++;
            at = next_frame_after(at);
            s_wp = end;
            continue;
        }
        idx_push(at, bytes, &h);
        at += bytes;
        s_wp = at;
    }
    s_mounted = true;
    UNLOCK();
    LOGI("ring: %d frames, sectors %lu..%lu of %lu, write at %llu, %lu damaged",
         s_idx_n, (unsigned long)start, (unsigned long)s_head, (unsigned long)s_nsec,
         (unsigned long long)s_wp, (unsigned long)s_lost);
    return true;
}

bool sv_segstore_append(const uint8_t *frame, size_t len)
{
    if (!s_mounted || len < SEGPACK_HDR || len > (uint64_t)(s_nsec - 2) * DATA) {
        return false;
    }
    LOCK();
    const uint64_t at = s_wp;
    const bool ok = swrite(at, frame, len, true);
    if (ok) {
        s_wp = at + len;
        segpack_hdr_t h;
        memcpy(&h, frame, sizeof(h));
        idx_push(at, (uint32_t)len, &h);
    } else {

        const uint16_t dead = 0;
        const uint32_t lsec = (uint32_t)(at / DATA);
        if (lsec <= s_head && at % DATA <= DATA - 2) {
            s_fl.write(phys_of(lsec) + SH_BYTES + (uint32_t)(at % DATA), &dead, 2);
        }

        s_wp = (uint64_t)(s_head + 1) * DATA;
        LOGW("append failed at %llu", (unsigned long long)at);
    }
    UNLOCK();
    return ok;
}

int sv_segstore_list(segstore_ent_t *out, int max, uint32_t before_seq)
{
    if (!s_mounted) {
        return 0;
    }
    LOCK();
    int n = 0;
    for (int i = s_idx_n - 1; i >= 0 && n < max; i--) {
        const idx_t *e = &s_idx[(s_idx_head + i) % SEGSTORE_IDX_MAX];
        if (before_seq && e->h.seq >= before_seq) {
            continue;
        }

        bool dup = false;
        for (int k = 0; k < n && !dup; k++) {
            dup = out[k].h.seq == e->h.seq;
        }
        if (dup) {
            continue;
        }
        out[n].h = e->h;
        out[n].bytes = e->bytes;
        n++;
    }
    UNLOCK();
    return n;
}

uint8_t *sv_segstore_read(uint32_t seq, size_t *len_out)
{
    if (!s_mounted) {
        return NULL;
    }
    LOCK();
    uint8_t *buf = NULL;
    for (int i = s_idx_n - 1; i >= 0; i--) {
        const idx_t *e = &s_idx[(s_idx_head + i) % SEGSTORE_IDX_MAX];
        if (e->h.seq != seq) {
            continue;
        }
        buf = ALLOC(e->bytes);
        if (buf && sread(e->at, buf, e->bytes)) {
            *len_out = e->bytes;
        } else {
            free(buf);
            buf = NULL;
        }
        break;
    }
    UNLOCK();
    return buf;
}

void sv_segstore_stats(segstore_stats_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!s_mounted) {
        return;
    }
    LOCK();
    out->frames = (uint32_t)s_idx_n;
    out->capacity = (uint64_t)s_nsec * DATA;
    out->used_bytes = s_wp - oldest_at();
    if (out->used_bytes > out->capacity) {
        out->used_bytes = out->capacity;
    }
    for (int i = 0; i < s_idx_n; i++) {
        const idx_t *e = &s_idx[(s_idx_head + i) % SEGSTORE_IDX_MAX];
        out->raw_bytes += SEGPACK_HDR + e->h.raw_len;
        if (i == 0) {
            out->oldest_seq = e->h.seq;
        }
        out->newest_seq = e->h.seq;
    }
    out->lost = s_lost;
    UNLOCK();
}

uint32_t sv_segstore_next_seq(void)
{
    uint32_t n = 1;
    LOCK();
    for (int i = 0; i < s_idx_n; i++) {
        const idx_t *e = &s_idx[(s_idx_head + i) % SEGSTORE_IDX_MAX];
        if (e->h.seq >= n) {
            n = e->h.seq + 1;
        }
    }
    UNLOCK();
    return n;
}

bool sv_segstore_wipe(void)
{
    if (!s_mounted) {
        return false;
    }
    LOCK();
    bool ok = s_fl.erase(0, (size_t)RING_OFF);
    for (uint32_t i = 0; ok && i < s_nsec; i++) {

        uint32_t m;
        if (s_fl.read(RING_OFF + i * SEC, &m, 4) && m != 0xFFFFFFFFu) {
            ok = s_fl.erase(RING_OFF + i * SEC, SEC);
        }
    }
    s_idx_head = s_idx_n = 0;
    s_head = UINT32_MAX;
    s_wp = 0;
    s_cat_gen = 0;
    s_cat_slot = -1;
    UNLOCK();
    return ok;
}
