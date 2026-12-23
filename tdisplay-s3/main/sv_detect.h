#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sv_classify.h"

typedef enum {
    SV_CTX_NONE = 0,
    SV_CTX_PLACE,
    SV_CTX_WALK,
    SV_CTX_DRIVE,
} sv_ctx_t;

#define SV_HITS_MAX     192
#define SV_LOCATE_HIST   90
#define SV_ACTIVE_S      90
#define SV_SETTLE_S      20
#define SV_LINK_GAP_S    75
#define SV_LINK_LONG_S  900
#define SV_LINK_DB       12
#define SV_RETURN_S    7200
#define SV_RETURN_DB      6
#define SV_PLACE_LOSS_S  90
#define SV_SAVED_MAX     32
#define SV_SAVE_DB        3
#define SV_SAVE_EVERY_S  10

#define SV_ROT_SHARP_S   20
#define SV_ROT_MIN_S     60
#define SV_ROT_MAX_S   3600
#define SV_ROT_TOL_S      8
#define SV_ROT_JIT_S     10
#define SV_ROT_REJOIN_N  24
#define SV_ROT_REJOIN_DIV 20

typedef struct {
    uint32_t ref_s;
    uint32_t last_s;
    uint32_t period_ms;
    uint16_t span;
    uint8_t  jit_s;
    uint8_t  on_time;
    uint8_t  missed;
} sv_rotclk_t;

typedef enum {
    SV_CLK_NONE = 0,
    SV_CLK_LEARNING,
    SV_CLK_MEASURED,
    SV_CLK_LOCKED,
} sv_clk_state_t;

typedef enum {
    SV_LINK_NONE = 0,
    SV_LINK_GAP,
    SV_LINK_CLOCK,
    SV_LINK_RETURN,
    SV_LINK_REJOIN,
} sv_link_t;

typedef struct {
    uint8_t  mac[6];
    uint8_t  src;
    uint8_t  cat;
    uint8_t  conf;
    uint8_t  channel;
    int8_t   rssi_last;
    int8_t   rssi_best;
    uint16_t count;
    bool     unread;
    bool     random_addr;
    bool     settling;
    uint16_t rotations;
    uint32_t shape;
    uint8_t  prev_mac[6];
    uint32_t addr_first_s;
    uint32_t prev_first_s;
    uint32_t prev_last_s;
    uint8_t  peak_conc;
    uint8_t  last_link;
    uint16_t prev_rotations;
    sv_rotclk_t clk;
    sv_rotclk_t prev_clk;
    bool     clk_new;
    uint32_t first_s;
    uint32_t last_s;
    char     label[28];
    char     why[48];
    char     name[33];
    char     vendor[24];

    bool     has_pos;
    int32_t  lat_e7, lon_e7;

    bool     prior;
    bool     earlier;
    int8_t   saved;
    int8_t   saved_rssi;
    uint16_t saved_count;
    uint32_t first_utc;
    uint32_t last_utc;
    uint8_t  ctx_first;
    uint8_t  ctx_mask;
    char     env_id[9];
    uint16_t appearance;
    bool     save_dirty;
} sv_hit_t;

esp_err_t sv_detect_init(void);

void sv_detect_set_position(int32_t lat_e7, int32_t lon_e7, bool valid);

void sv_detect_set_place(int place, const char *id);

void sv_detect_set_motion(uint8_t motion);

const char *sv_ctx_name(uint8_t ctx);

bool sv_detect_note(const sv_obs_t *obs, const sv_verdict_t *v, int8_t rssi,
                    uint8_t channel);

void sv_detect_rssi(const uint8_t mac[6], uint8_t src, int8_t rssi);

bool sv_detect_known(const uint8_t mac[6], uint8_t src);

typedef enum {
    SV_SORT_RECENT = 0,
    SV_SORT_CONF,
    SV_SORT_SIGNAL,
} sv_sort_t;

typedef enum {
    SV_SCOPE_LIFETIME = 0,
    SV_SCOPE_NOW      = 1,
    SV_SCOPE_SESSION  = 2,
} sv_scope_t;

int  sv_detect_copy(sv_hit_t *out, int max, uint8_t cat, uint8_t min_conf,
                    sv_scope_t scope, sv_sort_t sort);
bool sv_detect_get(const uint8_t mac[6], uint8_t src, sv_hit_t *out);

typedef struct {
    uint16_t total;

    uint16_t at_least;
    uint16_t active;
    uint16_t confirmed, likely, possible;
    uint16_t unread;
    uint16_t by_cat[SV_CAT_COUNT];
    uint16_t active_by_cat[SV_CAT_COUNT];
    uint8_t  worst_conf;
    bool     full;
    uint16_t settling;
    uint32_t rotations;
    uint32_t unlinked;
    uint32_t returns;
    uint32_t on_clock;
    uint32_t rejoins;
    uint16_t locked;
    uint32_t still_s;
    uint16_t prior;
} sv_counts_t;

void sv_detect_counts(sv_counts_t *out, uint8_t min_conf);

void sv_detect_counts_in(sv_counts_t *out, uint8_t min_conf, sv_scope_t scope);

void sv_detect_tick(void);

sv_clk_state_t sv_detect_clock_state(const sv_hit_t *h);

bool sv_detect_next_change(const sv_hit_t *h, uint32_t *in_s, uint32_t *tol_s);

const char *sv_link_name(uint8_t how);

typedef void (*sv_rotate_fn)(const uint8_t old_mac[6], const uint8_t new_mac[6],
                             uint8_t src);
void sv_detect_set_rotate_cb(sv_rotate_fn fn);

void sv_detect_mark_read(void);

void sv_detect_clear(void);

void sv_detect_focus(const uint8_t mac[6], uint8_t src);
void sv_detect_unfocus(void);
bool sv_detect_focused(uint8_t mac_out[6], uint8_t *src_out);

typedef struct {
    int     n;
    int8_t  rssi[SV_LOCATE_HIST];
    uint32_t last_age_ms;
    int8_t  best;
    int16_t fast_x10;
    int16_t slow_x10;
} sv_locate_t;

void sv_detect_locate(sv_locate_t *out);

typedef void (*sv_alert_fn)(const sv_hit_t *hit);
void sv_detect_set_alert_cb(sv_alert_fn fn, uint8_t min_conf);
