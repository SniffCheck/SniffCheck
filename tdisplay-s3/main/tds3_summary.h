#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define TDS3_SM_TABS     6
#define TDS3_SM_BLOCKS  16
#define TDS3_SM_NAME    16
#define TDS3_SM_ID      13

#define TDS3_SM_VERSION  1

typedef struct __attribute__((packed)) {
    char    name[TDS3_SM_NAME];
    uint8_t n;
    char    ids[TDS3_SM_BLOCKS][TDS3_SM_ID];
} tds3_sm_tab_t;

typedef struct __attribute__((packed)) {
    uint16_t version;
    uint8_t  ntabs;
    uint8_t  active;
    tds3_sm_tab_t tabs[TDS3_SM_TABS];
} tds3_sm_layout_t;

esp_err_t tds3_summary_load(void);
esp_err_t tds3_summary_save(void);
void      tds3_summary_reset(void);

tds3_sm_layout_t *tds3_summary_layout(void);

void tds3_summary_page_open(void);
void tds3_summary_customize_open(void);
