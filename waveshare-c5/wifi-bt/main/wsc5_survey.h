#pragma once

#include <stdbool.h>
#include "wifi_scanner.h"
#include "sc_plat.h"

bool wsc5_survey_start(void);

bool wsc5_survey_start_act(uint8_t action);

bool wsc5_survey_start_sel(uint8_t action, bool sdr, bool zigbee);

int  wsc5_survey_boot_check(void);
int  wsc5_survey_action(void);
bool wsc5_survey_open(void);

bool wsc5_survey_final_stage(void);

void wsc5_survey_scan_done(const scan_results_t *wifi, unsigned ble_devices, uint16_t scan_index);

void wsc5_survey_ble_mesh(unsigned nodes, unsigned unprov, unsigned proxy);

bool wsc5_survey_take_merged(void);

unsigned    wsc5_survey_rows(void);

enum { WSC5_SV_MESH = 0, WSC5_SV_RF = 1, WSC5_SV_SECTIONS = 2 };
unsigned    wsc5_survey_sec_rows(int sec);
const char *wsc5_survey_sec_row(int sec, unsigned i, uint16_t *colour_hint);
int         wsc5_survey_mesh_nets(void);
bool        wsc5_survey_has_rf(void);
const char *wsc5_survey_row(unsigned i, uint16_t *colour_hint);
