#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SEG_SLICE_S          60
#define SEG_TAIL_SLICES      20
#define SEG_PLACE_R_M       150
#define SEG_AREA_R_M        500
#define SEG_WANDER_S        900
#define SEG_WANDER_R_M      250
#define SEG_VISIT_MIN_S     300
#define SEG_PLACE_SWITCH_S  120
#define SEG_POS_EVERY_S      15

#define SEG_DEV_MAX        2048
#define SEG_SLICE_DEV       512
#define SEG_LM_MAX           24
#define SEG_PLACES_MAX        4
#define SEG_ENV_MAX         128
#define SEG_ENV_NAME         16
#define SEG_NAME_LEN         32

typedef enum {
    SEG_NONE = 0,
    SEG_VISIT,
    SEG_WALK,
    SEG_DRIVE,
} seg_kind_t;

typedef struct {
    uint32_t now_s;
    uint32_t utc;
    uint8_t  motion;
    uint32_t motion_onset_s;
    bool     fix;
    int32_t  lat_e7, lon_e7;
    uint32_t place_id;
    char     place_name[SEG_ENV_NAME];
} seg_input_t;

#define SEG_OF_FLAGGED   0x01u
#define SEG_OF_RANDOM    0x02u
#define SEG_OF_LANDMARK  0x04u

typedef struct {
    const uint8_t *mac;
    uint8_t  src;
    uint8_t  flags;
    uint8_t  cat, conf;
    int8_t   rssi;
    const char *name;
    uint64_t unit;
} seg_obs_t;

bool sv_seg_init(uint16_t boot, uint32_t next_seq);

void sv_seg_obs(const seg_obs_t *o);

void sv_seg_crowd(const uint8_t mac[6]);

void sv_seg_rekey(const uint8_t old_mac[6], const uint8_t new_mac[6], uint8_t src);

typedef struct seg_closed seg_closed_t;

seg_closed_t *sv_seg_step(const seg_input_t *in);

void sv_seg_flush(uint32_t now_s, uint32_t utc);

void sv_seg_free(seg_closed_t *c);

seg_closed_t *sv_seg_snapshot(void);

typedef enum {
    SEG_ID_PENDING = 0,
    SEG_ID_KNOWN,
    SEG_ID_NEW,
} seg_ident_t;

typedef struct {
    uint32_t seq;
    uint8_t  kind;
    uint8_t  ident;
    bool     area;
    uint32_t env_id;
    char     env_name[SEG_ENV_NAME];
    uint16_t env_visits;
    uint32_t start_s, start_utc;
    uint32_t dur_s;
    uint32_t path_m;
    uint16_t radius_m;
    uint16_t devices;
    uint16_t flagged;
    uint16_t crowd_peak;
    uint32_t closed;
} seg_now_t;

void sv_seg_now(seg_now_t *out);

typedef enum {
    SEG_EV_NONE = 0,
    SEG_EV_DRIVE,
    SEG_EV_WALK,
    SEG_EV_ARRIVED,
    SEG_EV_KNOWN,
    SEG_EV_NEW,
    SEG_EV_AREA,
} seg_event_t;

typedef struct {
    uint8_t  ev;
    uint32_t seq;
    uint32_t env_id;
    char     name[SEG_ENV_NAME];
    uint16_t visits;
} seg_event_rec_t;

bool sv_seg_event(seg_event_rec_t *out);

typedef struct __attribute__((packed)) {
    uint64_t unit;
    uint8_t  hits;
    int8_t   rssi;
} seg_lm_t;

typedef struct __attribute__((packed)) {
    uint32_t id;
    char     name[SEG_ENV_NAME];
    uint8_t  area;
    uint8_t  lm_n;
    uint8_t  has_pos;
    uint8_t  n_places;
    int32_t  lat_e7, lon_e7;
    uint16_t radius_m;
    uint16_t visits;
    uint32_t total_s;
    uint32_t first_utc, last_utc;
    uint32_t last_seq;
    uint32_t places[SEG_PLACES_MAX];
    seg_lm_t lm[SEG_LM_MAX];
} seg_env_t;

int  sv_seg_env_list(seg_env_t *out, int max);
bool sv_seg_env_get(uint32_t id, seg_env_t *out);
bool sv_seg_env_name(uint32_t id, const char *name);
bool sv_seg_env_forget(uint32_t id);

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t ver;
    uint16_t n;
    uint32_t gen;
    seg_env_t env[SEG_ENV_MAX];
} seg_catalog_t;

#define SEG_CATALOG_MAGIC 0x43564553u
#define SEG_CATALOG_VER   1

bool sv_seg_catalog_export(seg_catalog_t *out, bool force);
void sv_seg_catalog_import(const seg_catalog_t *in);

uint32_t sv_seg_env_match(const uint64_t *units, int n_units, bool has_pos,
                          int32_t lat_e7, int32_t lon_e7, uint16_t radius_m,
                          const uint32_t *places, int n_places, int *overlap_pct);

typedef struct {
    uint8_t  mac[6];
    uint8_t  src;
    uint8_t  flags;
    uint8_t  cat, conf;
    int8_t   rssi_max;
    uint16_t slices;
    uint32_t first_s, last_s;
    char     name[SEG_NAME_LEN + 1];
} seg_dev_t;

struct seg_closed {
    uint32_t seq;
    bool     open;
    uint16_t boot;
    uint8_t  kind;
    bool     area;
    uint32_t env_id;
    bool     env_new;
    uint32_t start_s, start_utc;
    uint32_t dur_s;
    bool     has_pos;
    int32_t  lat_e7, lon_e7;
    int32_t  end_lat_e7, end_lon_e7;
    uint16_t radius_m;
    uint32_t path_m;
    uint16_t crowd_peak;
    uint16_t crowd_avg_x10;
    uint8_t  n_places;
    uint32_t places[SEG_PLACES_MAX];
    uint8_t  n_lm;
    seg_lm_t lm[SEG_LM_MAX];
    uint16_t n_dev;
    bool     dev_full;
    seg_dev_t *dev;
};

const char *sv_seg_kind_name(uint8_t kind);

void sv_seg_reset(void);
