#include "sv_sess.h"

#include <stddef.h>
#include <string.h>
#include <time.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sv_segpack.h"

static const char *TAG = "sv_sess";

#define SLOTS        4
#define SLOT_BYTES   (SV_SESS_BYTES / SLOTS)
#define SECTOR       4096u
#define MAGIC        0x53535653u

#define SESS_VER     1
#define UTC_MIN      1704067200u

#define NEW_ROW_S    60
#define CHANGED_S    300

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t ver;
    uint16_t row_size;
    uint32_t boot;
    uint32_t seq;
    uint32_t start_utc, end_utc;
    uint32_t up_s;
    uint16_t rows;
    uint16_t pad;
    uint32_t crc;
    uint8_t  kept;
    uint8_t  pad2[27];
} hdr_t;

_Static_assert(sizeof(hdr_t) == 64, "session header");
_Static_assert(sizeof(hdr_t) + SV_SESS_ROWS * sizeof(sv_hit_t) <= SLOT_BYTES,
               "a full session must fit one slot");

#define HDR_CRC_LEN  offsetof(hdr_t, crc)

static const esp_partition_t *s_part;
static uint32_t s_base;
static SemaphoreHandle_t s_mx;
static hdr_t s_hdr[SLOTS];
static bool  s_ok[SLOTS];
static int   s_last = -1, s_kept = -1;
static int   s_live[2] = { -1, -1 };
static int   s_live_next;
static uint32_t s_boot;
static uint32_t s_seq;
static uint32_t s_start_utc;
static uint32_t s_last_save_s;
static uint16_t s_saved_n;
static uint32_t s_saved_sig;

EXT_RAM_BSS_ATTR static sv_hit_t s_rows[SV_SESS_ROWS];

#define LOCK()   xSemaphoreTake(s_mx, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_mx)

static uint32_t slot_off(int i)
{
    return s_base + (uint32_t)i * SLOT_BYTES;
}

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static bool slot_load(int i)
{
    hdr_t *h = &s_hdr[i];
    s_ok[i] = false;
    if (esp_partition_read(s_part, slot_off(i), h, sizeof(*h)) != ESP_OK ||
        h->magic != MAGIC || h->rows > SV_SESS_ROWS ||
        sizeof(hdr_t) + (uint32_t)h->rows * h->row_size > SLOT_BYTES) {
        return false;
    }
    uint32_t crc = sv_segpack_crc32(0, h, HDR_CRC_LEN);
    const uint32_t len = (uint32_t)h->rows * h->row_size;
    uint8_t *buf = (uint8_t *)s_rows;
    for (uint32_t at = 0; at < len;) {
        const uint32_t n = len - at > sizeof(s_rows) ? sizeof(s_rows) : len - at;
        if (esp_partition_read(s_part, slot_off(i) + sizeof(hdr_t) + at, buf, n) != ESP_OK) {
            return false;
        }
        crc = sv_segpack_crc32(crc, buf, n);
        at += n;
    }
    s_ok[i] = crc == h->crc;
    return s_ok[i];
}

static bool newer(int a, int b)
{
    return s_hdr[a].boot != s_hdr[b].boot ? s_hdr[a].boot > s_hdr[b].boot
                                          : s_hdr[a].seq > s_hdr[b].seq;
}

esp_err_t sv_sess_init(void)
{
    s_mx = xSemaphoreCreateMutex();
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                      "storage");
    if (!s_mx || !s_part || s_part->size < SV_SESS_BYTES) {
        ESP_LOGE(TAG, "no room for sessions: the last one will not be kept");
        return ESP_ERR_NOT_FOUND;
    }
    s_base = (uint32_t)s_part->size - SV_SESS_BYTES;

    uint32_t max_boot = 0;
    for (int i = 0; i < SLOTS; i++) {
        if (!slot_load(i)) {
            continue;
        }
        if (s_hdr[i].boot > max_boot) {
            max_boot = s_hdr[i].boot;
        }
        if (s_hdr[i].kept == 0x00 && (s_kept < 0 || newer(i, s_kept))) {
            s_kept = i;
        }
    }

    for (int i = 0; i < SLOTS; i++) {
        if (s_ok[i] && i != s_kept && (s_last < 0 || newer(i, s_last))) {
            s_last = i;
        }
    }

    int k = 0;
    for (int i = 0; i < SLOTS && k < 2; i++) {
        if (i != s_last && i != s_kept) {
            s_live[k++] = i;
        }
    }
    s_boot = max_boot + 1;
    ESP_LOGI(TAG, "session %lu; last: %s%s; kept: %s",
             (unsigned long)s_boot,
             s_last >= 0 ? "" : "none",
             s_last >= 0 ? (s_hdr[s_last].row_size == sizeof(sv_hit_t) ? "readable" : "older layout") : "",
             s_kept >= 0 ? "yes" : "none");
    if (s_last >= 0) {
        ESP_LOGI(TAG, "last session: %u rows, ran %lu min", (unsigned)s_hdr[s_last].rows,
                 (unsigned long)(s_hdr[s_last].up_s / 60));
    }
    return ESP_OK;
}

static uint32_t signature(const sv_hit_t *r, int n)
{
    uint32_t s = (uint32_t)n * 2654435761u;
    for (int i = 0; i < n; i++) {
        s = s * 31u + r[i].count + r[i].last_s * 7u + r[i].conf * 131u + r[i].cat;
    }
    return s;
}

static bool save(int n, uint32_t now, uint32_t utc)
{
    const int slot = s_live[s_live_next];
    if (slot < 0) {
        return false;
    }
    hdr_t h;
    memset(&h, 0xFF, sizeof(h));
    h.magic = MAGIC;
    h.ver = SESS_VER;
    h.row_size = sizeof(sv_hit_t);
    h.boot = s_boot;
    h.seq = ++s_seq;
    h.start_utc = s_start_utc;
    h.end_utc = utc;
    h.up_s = now;
    h.rows = (uint16_t)n;
    h.pad = 0;
    const uint32_t len = (uint32_t)n * sizeof(sv_hit_t);
    h.crc = sv_segpack_crc32(sv_segpack_crc32(0, &h, HDR_CRC_LEN), s_rows, len);
    h.kept = 0xFF;

    const uint32_t used = (sizeof(hdr_t) + len + SECTOR - 1) / SECTOR * SECTOR;
    const uint32_t off = slot_off(slot);
    if (esp_partition_erase_range(s_part, off, used) != ESP_OK ||
        (len && esp_partition_write(s_part, off + sizeof(hdr_t), s_rows, len) != ESP_OK) ||
        esp_partition_write(s_part, off, &h, sizeof(h)) != ESP_OK) {
        ESP_LOGW(TAG, "save to slot %d failed", slot);
        return false;
    }
    s_hdr[slot] = h;
    s_ok[slot] = true;
    s_live_next ^= 1;
    return true;
}

void sv_sess_tick(void)
{
    if (!s_part) {
        return;
    }
    const uint32_t now = now_s();
    const time_t t = time(NULL);
    const uint32_t utc = (uint32_t)t >= UTC_MIN ? (uint32_t)t : 0;
    if (utc && !s_start_utc) {
        s_start_utc = utc - now;
    }
    if (now - s_last_save_s < NEW_ROW_S) {
        return;
    }

    sv_counts_t c;
    sv_detect_counts_in(&c, 0, SV_SCOPE_SESSION);
    if (!c.total || (c.total <= s_saved_n && now - s_last_save_s < CHANGED_S)) {
        return;
    }
    LOCK();
    const int n = sv_detect_copy(s_rows, SV_SESS_ROWS, SV_CAT_NONE, 0,
                                 SV_SCOPE_SESSION, SV_SORT_RECENT);
    const uint32_t sig = signature(s_rows, n);
    const bool grew = n > s_saved_n;
    const bool changed = sig != s_saved_sig;

    if (n && ((grew) || (changed && now - s_last_save_s >= CHANGED_S))) {
        if (save(n, now, utc)) {
            s_saved_n = (uint16_t)n;
            s_saved_sig = sig;
            s_last_save_s = now;
        }
    }
    UNLOCK();
}

static int pick(sv_sess_which_t w)
{
    return w == SV_SESS_KEPT ? s_kept : s_last;
}

bool sv_sess_info(sv_sess_which_t w, sv_sess_info_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!s_mx) {
        return false;
    }
    LOCK();
    const int i = pick(w);
    if (i >= 0 && s_ok[i]) {
        const hdr_t *h = &s_hdr[i];
        out->valid = true;
        out->readable = h->row_size == sizeof(sv_hit_t) && h->ver == SESS_VER;
        out->kept = i == s_kept;
        out->boot = h->boot;
        out->start_utc = h->start_utc;
        out->end_utc = h->end_utc;
        out->up_s = h->up_s;
        out->rows = h->rows;
    }
    UNLOCK();
    return out->valid;
}

int sv_sess_rows(sv_sess_which_t w, sv_hit_t *out, int max)
{
    if (!s_mx || !out || max <= 0) {
        return 0;
    }
    LOCK();
    const int i = pick(w);
    int n = 0;
    if (i >= 0 && s_ok[i] && s_hdr[i].row_size == sizeof(sv_hit_t) &&
        s_hdr[i].ver == SESS_VER) {
        n = s_hdr[i].rows < max ? s_hdr[i].rows : max;
        if (esp_partition_read(s_part, slot_off(i) + sizeof(hdr_t), out,
                               (size_t)n * sizeof(sv_hit_t)) != ESP_OK) {
            n = 0;
        }
    }
    UNLOCK();
    return n;
}

bool sv_sess_keep(void)
{
    if (!s_mx) {
        return false;
    }
    LOCK();
    bool ok = false;
    if (s_last >= 0 && s_last != s_kept) {

        if (s_kept >= 0) {
            esp_partition_erase_range(s_part, slot_off(s_kept), SECTOR);
            s_ok[s_kept] = false;
        }
        const uint8_t z = 0x00;
        ok = esp_partition_write(s_part, slot_off(s_last) + offsetof(hdr_t, kept),
                                 &z, 1) == ESP_OK;
        if (ok) {
            s_hdr[s_last].kept = 0x00;
            s_kept = s_last;
        }
    }
    UNLOCK();
    return ok;
}

bool sv_sess_clear(sv_sess_which_t w)
{
    if (!s_mx) {
        return false;
    }
    LOCK();
    const int i = pick(w);
    bool ok = false;
    if (i >= 0) {

        ok = esp_partition_erase_range(s_part, slot_off(i), SECTOR) == ESP_OK;
        s_ok[i] = false;
        if (s_last == i) {
            s_last = -1;
        }
        if (s_kept == i) {
            s_kept = -1;
        }
    }
    UNLOCK();
    return ok;
}
