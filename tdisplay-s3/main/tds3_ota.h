#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t tds3_ota_begin(size_t total);

esp_err_t tds3_ota_write(const void *data, size_t len);

esp_err_t tds3_ota_end(void);

void tds3_ota_abort(void);

void tds3_ota_progress(size_t *written, size_t *total);
bool tds3_ota_in_progress(void);

void tds3_ota_confirm(void);

bool tds3_ota_pending_verify(void);

const char *tds3_ota_running_label(void);
const char *tds3_ota_running_version(void);
size_t tds3_ota_slot_size(void);
