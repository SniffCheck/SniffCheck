#include "tds3_ota.h"

#include <string.h>

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"

static const char *TAG = "tds3_ota";

static esp_ota_handle_t s_handle;
static const esp_partition_t *s_target;
static bool s_open;
static size_t s_written, s_total;

esp_err_t tds3_ota_begin(size_t total)
{
    if (s_open) {

        ESP_LOGW(TAG, "update already in progress");
        return ESP_ERR_INVALID_STATE;
    }

    s_target = esp_ota_get_next_update_partition(NULL);
    if (!s_target) {

        ESP_LOGE(TAG, "no second app slot - this layout cannot take an OTA");
        return ESP_ERR_NOT_FOUND;
    }

    ESP_LOGI(TAG, "update -> %s at 0x%" PRIx32 " (%" PRIu32 " KB slot), %u KB declared",
             s_target->label, s_target->address, s_target->size / 1024,
             (unsigned)(total / 1024));

    const esp_err_t err = esp_ota_begin(s_target, OTA_SIZE_UNKNOWN, &s_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_begin: %s", esp_err_to_name(err));
        s_target = NULL;
        return err;
    }

    s_open = true;
    s_written = 0;
    s_total = total;
    return ESP_OK;
}

esp_err_t tds3_ota_write(const void *data, size_t len)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!data || !len) {
        return ESP_OK;
    }

    const esp_err_t err = esp_ota_write(s_handle, data, len);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_write at %u: %s", (unsigned)s_written,
                 esp_err_to_name(err));

        tds3_ota_abort();
        return err;
    }

    s_written += len;
    return ESP_OK;
}

esp_err_t tds3_ota_end(void)
{
    if (!s_open) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t err = esp_ota_end(s_handle);
    s_open = false;
    if (err != ESP_OK) {

        ESP_LOGE(TAG, "esp_ota_end: %s%s", esp_err_to_name(err),
                 err == ESP_ERR_OTA_VALIDATE_FAILED
                     ? " (truncated image, or built for a different chip)" : "");
        s_target = NULL;
        return err;
    }

    err = esp_ota_set_boot_partition(s_target);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "set_boot_partition: %s", esp_err_to_name(err));
        s_target = NULL;
        return err;
    }

    ESP_LOGW(TAG, "update written to %s (%u KB) - next boot will run it, and "
                  "will roll back unless it confirms",
             s_target->label, (unsigned)(s_written / 1024));
    s_target = NULL;
    return ESP_OK;
}

void tds3_ota_abort(void)
{
    if (!s_open) {
        return;
    }
    esp_ota_abort(s_handle);
    s_open = false;
    s_target = NULL;
    ESP_LOGW(TAG, "update aborted after %u KB", (unsigned)(s_written / 1024));
}

void tds3_ota_progress(size_t *written, size_t *total)
{
    if (written) {
        *written = s_written;
    }
    if (total) {
        *total = s_total;
    }
}

bool tds3_ota_in_progress(void)
{
    return s_open;
}

bool tds3_ota_pending_verify(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    if (!run || esp_ota_get_state_partition(run, &state) != ESP_OK) {
        return false;
    }
    return state == ESP_OTA_IMG_PENDING_VERIFY;
}

void tds3_ota_confirm(void)
{
    if (!tds3_ota_pending_verify()) {
        return;
    }
    const esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "running image confirmed good - rollback cancelled");
    } else {
        ESP_LOGE(TAG, "could not confirm image: %s", esp_err_to_name(err));
    }
}

const char *tds3_ota_running_label(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    return run ? run->label : "?";
}

const char *tds3_ota_running_version(void)
{
    const esp_app_desc_t *d = esp_app_get_description();
    return d ? d->version : "?";
}

size_t tds3_ota_slot_size(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    return run ? run->size : 0;
}
