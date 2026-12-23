#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "node_records.h"

#define TDS3_MODEL_APS   256
#define TDS3_MODEL_BLES  256
#define TDS3_MODEL_HIST   24

typedef struct {
    uint8_t  bssid[6];
    int8_t   rssi;
    uint8_t  channel;
    uint8_t  band_5g;
    uint8_t  ssid_len;
    char     ssid[33];
    uint16_t seen;

    bool     scored;
    uint8_t  device_class;
    uint8_t  threat_level;
    uint8_t  identity_score;
    uint8_t  identity_conf;
    uint8_t  auth;
    uint8_t  ap_flags;
    uint8_t  radio_count;
    uint16_t rules;
    uint16_t eui_flags;
    uint16_t hit_count;
    char     vendor[24];
} tds3_ap_t;

typedef struct {
    uint8_t  addr[6];
    int8_t   rssi;
    int8_t   tx_power;
    uint16_t distance_dm;
    uint8_t  device_class;
    uint8_t  name_len;
    char     name[33];
    uint16_t seen;

    bool     scored;
    uint8_t  threat_level;
    uint8_t  identity_score;
    uint8_t  identity_conf;
    uint8_t  vendor_conf;
    uint8_t  class_source;
    uint8_t  ble_flags;
    uint8_t  rules;
    uint16_t eui_flags;
    uint16_t company_id;
    uint16_t adv_frames;
    uint16_t itvl_mean_ms;
    int8_t   rssi_min;
    int8_t   rssi_max;
    char     vendor[24];
} tds3_ble_t;

#define TDS3_MODEL_TRACKERS 32
#define TDS3_MODEL_DRONES   16

typedef struct {
    uint8_t  addr[6];
    int8_t   rssi;
    uint8_t  kind;
    uint8_t  separated;
    uint8_t  apple_state;
    uint16_t distance_dm;
    uint16_t seen;
    char     name[24];
    char     evidence[24];
} tds3_tracker_t;

typedef struct {
    uint8_t  addr[6];
    int8_t   rssi;
    uint8_t  ua_type;
    uint8_t  id_type;
    uint8_t  bearer;
    uint8_t  msg_mask;
    uint8_t  has_op_loc;
    int32_t  lat_e7, lon_e7, alt_m;
    int32_t  op_lat_e7, op_lon_e7;
    int16_t  speed, track;
    char     uas_id[21];
    char     op_id[21];
} tds3_drone_t;

typedef struct {
    uint32_t seq;
    uint16_t wifi;
    uint16_t ble;
    uint32_t uptime_s;
} tds3_session_t;

#define TDS3_MODEL_CLUSTERS 24

typedef struct {
    uint8_t  kind;
    uint8_t  confidence;
    uint8_t  member_count;
    uint8_t  total_members;
    uint8_t  evidence;
    uint8_t  evclass;
    uint8_t  merged;
    nr_cl_member_t members[NR_CL_MEMBERS];
} tds3_cluster_t;

esp_err_t tds3_model_init(void);

void tds3_model_add_ap(const nr_ap_t *a, uint8_t len);
void tds3_model_add_ble(const nr_ble_t *b, uint8_t len);
void tds3_model_add_session(const nr_session_t *s);
void tds3_model_add_tracker(const nr_tracker_t *t);

void tds3_model_rekey_tracker(const uint8_t old_addr[6], const uint8_t new_addr[6]);
void tds3_model_add_drone(const nr_drone_t *d);
void tds3_model_add_cluster(const nr_cluster_t *c);

void tds3_model_reset(void);

typedef struct {
    uint16_t aps, ap_24, ap_5;
    uint16_t bles, ble_named;
    uint16_t channels_used;
    uint16_t sessions;
    uint16_t trackers, trackers_separated;
    uint16_t drones;
    uint16_t flagged;
    uint8_t  worst_threat;
    bool     ap_full, ble_full;
    int8_t   strongest_ap, strongest_ble;
} tds3_counts_t;

void tds3_model_counts(tds3_counts_t *out);

typedef struct {
    bool     seen;
    uint16_t dwell_ms;
    uint16_t probe_total, probe_directed;
    uint16_t probe_cat[8];
    uint16_t seq_macs, seq_linked, seq_devices;
    uint16_t ie_macs, ie_hashes, ie_top_macs, ie_mismatched;
    uint16_t anqp_queries, anqp_macs, anqp_universal;
} tds3_sniff_t;

void tds3_model_set_sniff(const nr_sniff_t *r);
void tds3_model_sniff(tds3_sniff_t *out);

void tds3_model_chan24(uint16_t out[15]);
int  tds3_model_chan5(uint8_t chan[], uint16_t count[], int max);

int tds3_model_top_aps(tds3_ap_t *out, int max);
int tds3_model_top_bles(tds3_ble_t *out, int max);

int tds3_model_copy_aps(tds3_ap_t *out, int max);
int tds3_model_copy_bles(tds3_ble_t *out, int max);

int tds3_model_copy_clusters(tds3_cluster_t *out, int max);
int tds3_model_cluster_count(void);

int tds3_model_cluster_of(const uint8_t mac[6]);

int tds3_model_copy_trackers(tds3_tracker_t *out, int max);
int tds3_model_copy_drones(tds3_drone_t *out, int max);
int tds3_model_tracker_count(void);
int tds3_model_drone_count(void);

void tds3_model_threat_tally(uint16_t *flagged, uint8_t *worst);

#define TDS3_MODEL_CLASSES 32
void tds3_model_class_mix(uint16_t out[TDS3_MODEL_CLASSES]);

int tds3_model_history(tds3_session_t *out, int max);
