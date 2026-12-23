#include "sc_nvs.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_partition.h"
#include "nvs_flash.h"

static const char *TAG = "sc_nvs";

#define SC_PART   "nvs_sc"
#define MIG_NS    "scplat"
#define MIG_KEY   "migrated"

static const char *const k_ns[] = { "uicfg", "sccfg", "identdb", "envlearn", "sctour", "survey" };

static const char *s_part = NVS_DEFAULT_PART_NAME;

const char *sc_nvs_part(void) { return s_part; }

esp_err_t sc_nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *h)
{
    return nvs_open_from_partition(s_part, ns, mode, h);
}

static esp_err_t copy_entry(nvs_handle_t src, nvs_handle_t dst, const nvs_entry_info_t *e)
{
    esp_err_t err;
    switch (e->type) {
#define INT(T, fn, ctype)                                        \
    case NVS_TYPE_##T: {                                         \
        ctype v;                                                 \
        err = nvs_get_##fn(src, e->key, &v);                     \
        if (err == ESP_OK) err = nvs_set_##fn(dst, e->key, v);   \
        return err;                                              \
    }
    INT(U8,  u8,  uint8_t)  INT(I8,  i8,  int8_t)
    INT(U16, u16, uint16_t) INT(I16, i16, int16_t)
    INT(U32, u32, uint32_t) INT(I32, i32, int32_t)
    INT(U64, u64, uint64_t) INT(I64, i64, int64_t)
#undef INT
    case NVS_TYPE_STR:
    case NVS_TYPE_BLOB: {
        bool str = e->type == NVS_TYPE_STR;
        size_t n = 0;
        err = str ? nvs_get_str(src, e->key, NULL, &n) : nvs_get_blob(src, e->key, NULL, &n);
        if (err != ESP_OK) return err;
        void *buf = malloc(n ? n : 1);
        if (!buf) return ESP_ERR_NO_MEM;
        err = str ? nvs_get_str(src, e->key, buf, &n) : nvs_get_blob(src, e->key, buf, &n);
        if (err == ESP_OK) err = str ? nvs_set_str(dst, e->key, buf) : nvs_set_blob(dst, e->key, buf, n);
        free(buf);
        return err;
    }
    default:
        return ESP_ERR_NOT_SUPPORTED;
    }
}

static esp_err_t copy_ns(const char *ns, int *keys)
{
    nvs_handle_t src, dst;
    if (nvs_open_from_partition(NVS_DEFAULT_PART_NAME, ns, NVS_READONLY, &src) != ESP_OK) return ESP_OK;
    esp_err_t err = nvs_open_from_partition(SC_PART, ns, NVS_READWRITE, &dst);
    if (err != ESP_OK) { nvs_close(src); return err; }

    nvs_iterator_t it = NULL;
    esp_err_t f = nvs_entry_find(NVS_DEFAULT_PART_NAME, ns, NVS_TYPE_ANY, &it);
    while (f == ESP_OK && err == ESP_OK) {
        nvs_entry_info_t e;
        nvs_entry_info(it, &e);
        err = copy_entry(src, dst, &e);
        if (err != ESP_OK) ESP_LOGE(TAG, "copy %s/%s: %s", ns, e.key, esp_err_to_name(err));
        else (*keys)++;
        f = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    if (err == ESP_OK) err = nvs_commit(dst);
    nvs_close(dst);
    nvs_close(src);
    return err;
}

static void migrate(void)
{
    nvs_handle_t h;
    uint8_t done = 0;
    if (nvs_open_from_partition(SC_PART, MIG_NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u8(h, MIG_KEY, &done);
        nvs_close(h);
    }
    if (done) return;

    int keys = 0;
    for (size_t i = 0; i < sizeof(k_ns) / sizeof(k_ns[0]); i++) {
        esp_err_t err = copy_ns(k_ns[i], &keys);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "migration of '%s' failed (%s); will retry next boot", k_ns[i], esp_err_to_name(err));
            return;
        }
    }
    if (nvs_open_from_partition(SC_PART, MIG_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, MIG_KEY, 1);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGW(TAG, "moved %d keys from nvs to %s", keys, SC_PART);
}

esp_err_t sc_nvs_init(void)
{
    if (!esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, SC_PART)) {
        ESP_LOGI(TAG, "no %s partition: state stays in nvs", SC_PART);
        return ESP_OK;
    }
    esp_err_t err = nvs_flash_init_partition(SC_PART);
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {

        ESP_LOGE(TAG, "%s unreadable (%s): erasing", SC_PART, esp_err_to_name(err));
        nvs_flash_erase_partition(SC_PART);
        err = nvs_flash_init_partition(SC_PART);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "%s init failed (%s): falling back to nvs", SC_PART, esp_err_to_name(err));
        return err;
    }
    s_part = SC_PART;
    migrate();
    ESP_LOGI(TAG, "state in %s", SC_PART);
    return ESP_OK;
}
