#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    TDS3_CLF_NIC = 0,
    TDS3_CLF_BLE,
    TDS3_CLF_AGG,
    TDS3_CLF_PRIV,
    TDS3_CLF_COUNT,
} tds3_clf_t;

void tds3_clusters_open(void);

void tds3_clusters_family_open(tds3_clf_t fam);

bool tds3_clusters_has(const uint8_t mac[6]);

void tds3_clusters_open_for(const uint8_t mac[6]);
