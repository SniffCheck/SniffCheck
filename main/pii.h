#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    SSID_CAT_PII       = 0,
    SSID_CAT_CORPORATE = 1,
    SSID_CAT_HOTEL     = 2,
    SSID_CAT_AIRPORT   = 3,
    SSID_CAT_ISP       = 4,
    SSID_CAT_GENERIC   = 5,
    SSID_CAT_HIDDEN    = 6,
    SSID_CAT_OTHER     = 7,
    SSID_CAT_COUNT     = 8
} ssid_category_t;

ssid_category_t pii_classify(const char *name);

const char *ssid_category_label(ssid_category_t cat);

uint8_t pii_severity(ssid_category_t cat);

ssid_category_t pii_worst(ssid_category_t a, ssid_category_t b);

const char *pii_severity_note(ssid_category_t cat);
