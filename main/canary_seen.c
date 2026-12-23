#include "canary_seen.h"
#include "sc_nvs.h"
#include "canary_tests.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "nvs.h"
#include <string.h>

static const char *TAG = "canary_sn";

#define CFG_NS   "uicfg"
#define CFG_KEY  "canary_seen"
#define SCHEMA   2

typedef struct {
    uint8_t           bssid[6];
    canary_seen_rec_t r;
} seen_rec_t;

typedef struct {
    uint8_t    schema;
    uint8_t    count;
    seen_rec_t rec[CANARY_SEEN_MAX];
} seen_blob_t;

static EXT_RAM_BSS_ATTR seen_blob_t s_blob;

static void save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READWRITE, &h) != ESP_OK) return;
    s_blob.schema = SCHEMA;
    nvs_set_blob(h, CFG_KEY, &s_blob, sizeof(s_blob));
    nvs_commit(h);
    nvs_close(h);
}

void canary_seen_init(void)
{
    memset(&s_blob, 0, sizeof(s_blob));

    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t len = sizeof(s_blob);
        if (nvs_get_blob(h, CFG_KEY, &s_blob, &len) != ESP_OK ||
            len != sizeof(s_blob) || s_blob.schema != SCHEMA) {

            memset(&s_blob, 0, sizeof(s_blob));
        }
        nvs_close(h);
    }
    if (s_blob.count > CANARY_SEEN_MAX) s_blob.count = 0;
    ESP_LOGI(TAG, "canary marks: %u remembered", (unsigned)s_blob.count);
}

const canary_seen_rec_t *canary_seen_find(const uint8_t bssid[6])
{
    if (!bssid) return NULL;
    for (uint8_t i = 0; i < s_blob.count; i++)
        if (memcmp(s_blob.rec[i].bssid, bssid, 6) == 0)
            return &s_blob.rec[i].r;
    return NULL;
}

canary_seen_t canary_seen_get(const uint8_t bssid[6])
{
    const canary_seen_rec_t *r = canary_seen_find(bssid);
    return r ? (canary_seen_t)r->verdict : CANARY_SEEN_NONE;
}

void canary_seen_mark(const uint8_t bssid[6], canary_seen_t verdict)
{
    canary_seen_rec_t r = {0};
    const canary_seen_rec_t *old = canary_seen_find(bssid);
    if (old) r = *old;
    r.verdict = (uint8_t)verdict;
    canary_seen_record(bssid, &r);
}

void canary_seen_record(const uint8_t bssid[6], const canary_seen_rec_t *rec)
{
    if (!bssid || !rec) return;

    for (uint8_t i = 0; i < s_blob.count; i++) {
        if (memcmp(s_blob.rec[i].bssid, bssid, 6) == 0) {
            s_blob.rec[i].r = *rec;
            save();
            return;
        }
    }

    if (s_blob.count < CANARY_SEEN_MAX) {
        memcpy(s_blob.rec[s_blob.count].bssid, bssid, 6);
        s_blob.rec[s_blob.count].r = *rec;
        s_blob.count++;
    } else {

        memmove(&s_blob.rec[0], &s_blob.rec[1],
                sizeof(seen_rec_t) * (CANARY_SEEN_MAX - 1));
        memcpy(s_blob.rec[CANARY_SEEN_MAX - 1].bssid, bssid, 6);
        s_blob.rec[CANARY_SEEN_MAX - 1].r = *rec;
    }
    save();
    ESP_LOGI(TAG, "recorded %02X:%02X:%02X:%02X:%02X:%02X verdict=%u (%u held)",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
             (unsigned)rec->verdict, (unsigned)s_blob.count);
}

uint16_t canary_seen_count(void) { return s_blob.count; }

void canary_seen_clear(void)
{
    memset(&s_blob, 0, sizeof(s_blob));
    save();
    ESP_LOGI(TAG, "canary marks cleared");
}
