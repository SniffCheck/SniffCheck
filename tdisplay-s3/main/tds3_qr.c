#include "tds3_qr.h"
#include "tds3_pins.h"
#include "tds3_theme.h"

#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "qrcode.h"

static const char *TAG = "tds3_qr";

static struct {
    uint8_t *mask;
    int      side;
    int      scale;
    int      quiet;
} s_out;

static void qr_cb(esp_qrcode_handle_t qr)
{
    const int n = esp_qrcode_get_size(qr);
    const int total = n + 2 * s_out.quiet;
    if (!s_out.mask || total * s_out.scale > s_out.side) {
        return;
    }

    memset(s_out.mask, 0, (size_t)s_out.side * s_out.side);

    for (int y = 0; y < n; y++) {
        for (int x = 0; x < n; x++) {
            if (!esp_qrcode_get_module(qr, x, y)) {
                continue;
            }
            const int px = (x + s_out.quiet) * s_out.scale;
            const int py = (y + s_out.quiet) * s_out.scale;
            for (int dy = 0; dy < s_out.scale; dy++) {
                memset(s_out.mask + (size_t)(py + dy) * s_out.side + px,
                       0xff, (size_t)s_out.scale);
            }
        }
    }
}

static void qr_freed(lv_event_t *e)
{
    lv_image_dsc_t *dsc = lv_event_get_user_data(e);
    if (dsc) {
        heap_caps_free((void *)dsc->data);
        lv_free(dsc);
    }
}

lv_obj_t *tds3_qr_create(lv_obj_t *parent, const char *text, int px)
{
    if (!text || px < 32) {
        return NULL;
    }

    const int max_px = TDS3_LCD_H_RES - 34;
    if (px > max_px) {
        px = max_px;
    }

    const int modules = 37;
    const int scale = px / modules;
    if (scale < 1) {
        return NULL;
    }
    const int side = modules * scale;

    uint8_t *mask = heap_caps_calloc(1, (size_t)side * side, MALLOC_CAP_SPIRAM);
    if (!mask) {
        ESP_LOGE(TAG, "no PSRAM for a %dx%d code", side, side);
        return NULL;
    }

    s_out.mask = mask;
    s_out.side = side;
    s_out.scale = scale;
    s_out.quiet = 2;

    esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
    cfg.display_func = qr_cb;
    cfg.max_qrcode_version = 4;
    cfg.qrcode_ecc_level = ESP_QRCODE_ECC_LOW;

    const esp_err_t err = esp_qrcode_generate(&cfg, text);
    s_out.mask = NULL;
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "encode failed: %s", esp_err_to_name(err));
        heap_caps_free(mask);
        return NULL;
    }

    lv_image_dsc_t *dsc = lv_malloc(sizeof(*dsc));
    if (!dsc) {
        heap_caps_free(mask);
        return NULL;
    }
    memset(dsc, 0, sizeof(*dsc));
    dsc->header.magic = LV_IMAGE_HEADER_MAGIC;
    dsc->header.cf = LV_COLOR_FORMAT_A8;
    dsc->header.w = (uint32_t)side;
    dsc->header.h = (uint32_t)side;
    dsc->header.stride = (uint32_t)side;
    dsc->data_size = (uint32_t)(side * side);
    dsc->data = mask;

    lv_obj_t *img = lv_image_create(parent);
    lv_image_set_src(img, dsc);
    lv_obj_set_style_image_recolor(img, tds3_col(tds3_theme()->text), 0);
    lv_obj_set_style_image_recolor_opa(img, LV_OPA_COVER, 0);
    lv_obj_add_event_cb(img, qr_freed, LV_EVENT_DELETE, dsc);
    return img;
}
