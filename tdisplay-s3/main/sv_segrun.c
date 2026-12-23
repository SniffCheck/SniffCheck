#include "sv_segrun.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "nvs.h"

#include "sv_env.h"
#include "sv_gps.h"
#include "sv_motion.h"
#include "sv_radio.h"
#include "sv_seg.h"
#include "sv_segpack.h"
#include "sv_segstore.h"
#include "sv_sess.h"

static const char *TAG = "sv_segrun";

#define NVS_NS        "svseg"
#define CAT_EVERY_S   30
#define UTC_MIN       1704067200u

static const esp_partition_t *s_part;
static volatile bool s_cut, s_wipe;
static uint16_t s_boot;

#define RUN_STACK   12288
#define WR_STACK    3072

typedef enum { W_APPEND, W_CATALOG, W_WIPE } wjob_t;

typedef struct {
    wjob_t   job;
    const void *buf;
    size_t   len;
    TaskHandle_t reply;
    bool    *ok;
} wreq_t;

static QueueHandle_t s_wq;

static void writer(void *arg)
{
    (void)arg;
    wreq_t r;
    for (;;) {
        if (xQueueReceive(s_wq, &r, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        bool ok = false;
        switch (r.job) {
        case W_APPEND:  ok = sv_segstore_append(r.buf, r.len); break;
        case W_CATALOG: ok = sv_segstore_save_catalog(r.buf); break;
        case W_WIPE:    ok = sv_segstore_wipe(); break;
        }
        *r.ok = ok;
        xTaskNotifyGive(r.reply);
    }
}

static bool flash_job(wjob_t job, const void *buf, size_t len)
{
    bool ok = false;
    const wreq_t r = { job, buf, len, xTaskGetCurrentTaskHandle(), &ok };
    if (xQueueSend(s_wq, &r, portMAX_DELAY) != pdTRUE) {
        return false;
    }
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    return ok;
}
static seg_catalog_t *s_cat_buf;

static bool p_read(uint32_t off, void *buf, size_t n)
{
    return esp_partition_read(s_part, off, buf, n) == ESP_OK;
}

static bool p_write(uint32_t off, const void *buf, size_t n)
{
    return esp_partition_write(s_part, off, buf, n) == ESP_OK;
}

static bool p_erase(uint32_t off, size_t n)
{
    return esp_partition_erase_range(s_part, off, n) == ESP_OK;
}

static void gather(seg_input_t *in)
{
    memset(in, 0, sizeof(*in));
    in->now_s = (uint32_t)(esp_timer_get_time() / 1000000);
    const time_t t = time(NULL);
    in->utc = (uint32_t)t >= UTC_MIN ? (uint32_t)t : 0;

    sv_motion_info_t mi;
    sv_motion_get(&mi);
    in->motion = (uint8_t)mi.state;
    in->motion_onset_s = mi.onset_s;

    sv_gps_fix_t g;
    sv_gps_get(&g);
    in->fix = g.valid && g.quality > 0 && g.age_ms < 5000 && (g.lat_e7 || g.lon_e7);
    in->lat_e7 = g.lat_e7;
    in->lon_e7 = g.lon_e7;

    sv_env_status_t es;
    sv_env_entry_t pe;
    bool have = false;
    sv_radio_env_lock();
    sv_env_status(&es);
    if (es.cur >= 0) {
        have = sv_env_get(es.cur, &pe);
    }
    sv_radio_env_unlock();
    if (have) {
        in->place_id = (uint32_t)strtoul(pe.id, NULL, 16);
        memcpy(in->place_name, pe.name, sizeof(in->place_name) - 1);
    }
}

static void stack_note(void);

static void store(seg_closed_t *c)
{
    size_t len = 0;
    uint8_t *f = sv_segpack_encode(c, &len);
    if (!f) {
        ESP_LOGE(TAG, "segment %lu: encode failed (%u devices)", (unsigned long)c->seq,
                 (unsigned)c->n_dev);
        return;
    }
    const bool ok = flash_job(W_APPEND, f, len);
    segpack_hdr_t h;
    memcpy(&h, f, sizeof(h));
    ESP_LOGI(TAG, "%s segment %lu: %s %lus env %08lX, %u devices, %lu -> %u bytes%s",
             c->open ? "snapshot of" : "stored", (unsigned long)c->seq,
             sv_seg_kind_name(c->kind), (unsigned long)c->dur_s, (unsigned long)c->env_id,
             (unsigned)c->n_dev, (unsigned long)h.raw_len, (unsigned)len,
             ok ? "" : " - WRITE FAILED");
    free(f);
    stack_note();
}

static void save_catalog(bool force)
{
    if (sv_seg_catalog_export(s_cat_buf, force)) {
        const int64_t t0 = esp_timer_get_time();
        const bool ok = flash_job(W_CATALOG, s_cat_buf, sizeof(*s_cat_buf));
        ESP_LOGI(TAG, "catalogue saved: %u environments, gen %lu, %lld ms%s (stack %u B spare)",
                 (unsigned)s_cat_buf->n, (unsigned long)s_cat_buf->gen,
                 (long long)((esp_timer_get_time() - t0) / 1000), ok ? "" : " - FAILED",
                 (unsigned)uxTaskGetStackHighWaterMark(NULL));
    }
}

static void stack_note(void)
{
    static UBaseType_t low = UINT32_MAX;
    const UBaseType_t now = uxTaskGetStackHighWaterMark(NULL);
    if (now < low) {
        low = now;
        ESP_LOGI(TAG, "timeline stack: %u of %u B never used", (unsigned)now, RUN_STACK);
    }
}

static void task(void *arg)
{
    (void)arg;
    TickType_t wake = xTaskGetTickCount();
    uint32_t last_cat = 0, last_snap = 0, last_seq = 0;
    for (;;) {
        vTaskDelayUntil(&wake, pdMS_TO_TICKS(1000));

        if (s_wipe) {
            s_wipe = false;
            sv_seg_flush((uint32_t)(esp_timer_get_time() / 1000000), 0);
            for (seg_closed_t *c = sv_seg_step(NULL); c; c = sv_seg_step(NULL)) {
                sv_seg_free(c);
            }
            sv_seg_reset();
            const bool ok = flash_job(W_WIPE, NULL, 0);
            sv_seg_init(s_boot, sv_segstore_next_seq());
            ESP_LOGW(TAG, "timeline wiped%s", ok ? "" : " - ERASE FAILED");
            continue;
        }

        seg_input_t in;
        gather(&in);
        bool closed = false;
        if (s_cut) {
            s_cut = false;
            sv_seg_flush(in.now_s, in.utc);
        }
        for (seg_closed_t *c = sv_seg_step(&in); c; c = sv_seg_step(NULL)) {
            store(c);
            sv_seg_free(c);
            closed = true;
        }

        seg_now_t now;
        sv_seg_now(&now);
        if (now.seq != last_seq) {
            last_seq = now.seq;
            last_snap = in.now_s;
        }
        if (now.seq && now.dur_s >= 120 && in.now_s - last_snap >= SV_SEGRUN_SNAP_S) {
            last_snap = in.now_s;
            seg_closed_t *c = sv_seg_snapshot();
            if (c) {
                store(c);
                sv_seg_free(c);
            }
        }

        if (closed || in.now_s - last_cat >= CAT_EVERY_S) {
            last_cat = in.now_s;
            save_catalog(false);
        }
    }
}

static uint16_t next_boot(void)
{
    nvs_handle_t h;
    uint16_t b = 0;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_get_u16(h, "boot", &b);
        b++;
        nvs_set_u16(h, "boot", b);
        nvs_commit(h);
        nvs_close(h);
    }
    return b;
}

esp_err_t sv_segrun_start(void)
{
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                      "storage");
    if (!s_part) {
        ESP_LOGE(TAG, "no storage partition: the timeline will not be kept");
        return ESP_ERR_NOT_FOUND;
    }
    s_cat_buf = heap_caps_calloc(1, sizeof(seg_catalog_t), MALLOC_CAP_SPIRAM);
    if (!s_cat_buf) {
        return ESP_ERR_NO_MEM;
    }

    const segstore_flash_t fl = { p_read, p_write, p_erase,
                                  (uint32_t)s_part->size - SV_SESS_BYTES };
    const int64_t t0 = esp_timer_get_time();
    bool found = false;
    if (!sv_segstore_mount(&fl, s_cat_buf, &found)) {
        ESP_LOGE(TAG, "storage mount failed");
        return ESP_FAIL;
    }
    s_boot = next_boot();
    const size_t ps0 = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    if (!sv_seg_init(s_boot, sv_segstore_next_seq())) {
        ESP_LOGE(TAG, "no memory for the timeline");
        return ESP_ERR_NO_MEM;
    }
    if (found) {
        sv_seg_catalog_import(s_cat_buf);
    }
    segstore_stats_t st;
    sv_segstore_stats(&st);
    ESP_LOGI(TAG, "boot %u: %lu frames (segments %lu..%lu), %llu of %llu KB, %lu damaged, "
                  "%s catalogue (%u environments); mount %lld ms; tables %u KB PSRAM",
             (unsigned)s_boot, (unsigned long)st.frames, (unsigned long)st.oldest_seq,
             (unsigned long)st.newest_seq, (unsigned long long)(st.used_bytes / 1024),
             (unsigned long long)(st.capacity / 1024), (unsigned long)st.lost,
             found ? "restored" : "no", found ? (unsigned)s_cat_buf->n : 0u,
             (long long)((esp_timer_get_time() - t0) / 1000),
             (unsigned)((ps0 - heap_caps_get_free_size(MALLOC_CAP_SPIRAM)) / 1024));
    s_wq = xQueueCreate(2, sizeof(wreq_t));
    if (!s_wq || xTaskCreate(writer, "sv_segw", WR_STACK, NULL, tskIDLE_PRIORITY + 2,
                             NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    static StaticTask_t tcb;
    StackType_t *stack = heap_caps_malloc(RUN_STACK, MALLOC_CAP_SPIRAM);
    if (!stack || !xTaskCreateStatic(task, "sv_seg", RUN_STACK, NULL, tskIDLE_PRIORITY + 2,
                                     stack, &tcb)) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void sv_segrun_cut(void)
{
    s_cut = true;
}

void sv_segrun_wipe(void)
{

    s_wipe = true;
}
