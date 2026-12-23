#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SV_ENV_MAX      6
#define SV_ENV_LM       12
#define SV_ENV_NAME     16
#define SV_ENV_SSID     20
#define SV_ENV_ID_LEN   8

#define SV_LM_PINNED    0x01u
#define SV_LM_CONFIRMED 0x02u
#define SV_LM_ANCHOR    0x04u

void sv_env_init(void);

bool sv_env_landmark(const uint8_t bssid[6], const char *ssid, uint64_t *unit);

void sv_env_scan_begin(void);
void sv_env_scan_ap(const uint8_t bssid[6], const char *ssid, int8_t rssi);
void sv_env_scan_end(void);

void sv_env_set_gps(int32_t lat_e7, int32_t lon_e7, bool valid);

void sv_env_set_moving(bool moving);

typedef struct {
    int8_t   cur;
    uint8_t  score;
    uint8_t  count;
    uint8_t  pending;
    uint8_t  eligible;
} sv_env_status_t;

void sv_env_status(sv_env_status_t *out);

typedef struct {
    uint8_t  idx;
    char     id[SV_ENV_ID_LEN + 1];
    char     name[SV_ENV_NAME];
    char     anchor[SV_ENV_SSID];
    uint32_t scans;
    uint8_t  landmarks;
    uint8_t  quality;
    bool     known;
    bool     current;
    bool     has_gps;
    int32_t  lat_e7, lon_e7;
} sv_env_entry_t;

int  sv_env_list(sv_env_entry_t *out, int max);
bool sv_env_get(int idx, sv_env_entry_t *out);

typedef struct {
    uint64_t unit;
    char     ssid[SV_ENV_SSID];
    uint16_t hits;
    int8_t   rssi;
    uint8_t  flags;
} sv_env_mark_t;

int  sv_env_marks(int idx, sv_env_mark_t *out, int max);

void sv_env_name(int idx, const char *name);
void sv_env_forget(int idx);
void sv_env_pin(int idx, uint64_t unit, bool pin);
void sv_env_drop(int idx, uint64_t unit);

void sv_env_learn(int scans, bool reposition, bool fresh, const char *name);
void sv_env_cancel(void);

typedef struct {
    bool    active;
    uint8_t want, done;
    int8_t  target;
} sv_env_run_t;

void sv_env_run(sv_env_run_t *out);
