#pragma once

#include <stdint.h>

typedef enum {
    NR_TYPE_AP      = 1,
    NR_TYPE_BLE     = 2,
    NR_TYPE_SESSION = 3,
    NR_TYPE_FIX     = 4,
    NR_TYPE_TRACKER = 5,
    NR_TYPE_DRONE   = 6,
    NR_TYPE_SNIFF   = 7,
    NR_TYPE_CLUSTER = 8,
} nr_type_t;

typedef struct __attribute__((packed)) {
    uint8_t type;
    uint8_t len;
} nr_hdr_t;

#define NR_AP_RULE_KNOWN_MALICIOUS   (1u << 0)
#define NR_AP_RULE_OPEN_CLONE        (1u << 1)
#define NR_AP_RULE_KARMA             (1u << 2)
#define NR_AP_RULE_DEAUTH_BURST      (1u << 3)
#define NR_AP_RULE_PWNAGOTCHI        (1u << 4)
#define NR_AP_RULE_INVESTIGATION     (1u << 5)
#define NR_AP_RULE_TWIN              (1u << 6)
#define NR_AP_RULE_SURVEIL_VENDOR    (1u << 7)
#define NR_AP_RULE_VENDOR_MISMATCH   (1u << 8)
#define NR_AP_RULE_SURVEIL_OUI       (1u << 9)
#define NR_AP_RULE_WPS_ACTIVE        (1u << 10)
#define NR_AP_RULE_MFP_OFF           (1u << 11)
#define NR_AP_RULE_COUNT             12

#define NR_BLE_RULE_KNOWN_MALICIOUS  (1u << 0)
#define NR_BLE_RULE_INVESTIGATION    (1u << 1)
#define NR_BLE_RULE_ATTACK_SIGNAL    (1u << 2)
#define NR_BLE_RULE_SURVEIL_VENDOR   (1u << 3)
#define NR_BLE_RULE_SURVEIL_OUI      (1u << 4)
#define NR_BLE_RULE_FIND_MY_SEP      (1u << 5)
#define NR_BLE_RULE_AIRDROP          (1u << 6)
#define NR_BLE_RULE_COUNT            7

typedef enum { NR_SEV_LOW = 0, NR_SEV_MEDIUM, NR_SEV_HIGH } nr_severity_t;

static inline const char *nr_ap_rule_id(int bit)
{
    switch (bit) {
    case 0:  return "known_malicious";
    case 1:  return "open_clone";
    case 2:  return "karma_signature";
    case 3:  return "deauth_burst";
    case 4:  return "pwnagotchi";
    case 5:  return "investigation";
    case 6:  return "twin_detected";
    case 7:  return "surveillance_vendor";
    case 8:  return "vendor_mismatch";
    case 9:  return "surveillance_oui_hint";
    case 10: return "wps_active";
    case 11: return "mfp_off";
    default: return "?";
    }
}

static inline const char *nr_ap_rule_text(int bit)
{
    switch (bit) {
    case 0:  return "Vendor on the known-malicious overlay";
    case 1:  return "Open AP cloning a protected SSID";
    case 2:  return "AP responds to probe-requests for arbitrary SSIDs";
    case 3:  return "Deauth frame burst observed";
    case 4:  return "Pwnagotchi beacon (handshake harvester)";
    case 5:  return "Identifier flagged for investigation";
    case 6:  return "Possible Evil-Twin pattern. Be cautious";
    case 7:  return "Vendor on FCC-covered / surveillance list";
    case 8:  return "Second vendor sharing this SSID - verify ownership";
    case 9:  return "OUI appears on a surveillance-hardware list (unconfirmed)";
    case 10: return "WPS enabled and reachable";
    case 11: return "WPA2/3 AP not requiring management-frame protection";
    default: return "?";
    }
}

static inline nr_severity_t nr_ap_rule_severity(int bit)
{
    if (bit <= 5) {
        return NR_SEV_HIGH;
    }
    if (bit <= 7) {
        return NR_SEV_MEDIUM;
    }
    return NR_SEV_LOW;
}

static inline const char *nr_ble_rule_id(int bit)
{
    switch (bit) {
    case 0:  return "known_malicious";
    case 1:  return "investigation";
    case 2:  return "attack_signal";
    case 3:  return "surveillance_vendor";
    case 4:  return "surveillance_oui_hint";
    case 5:  return "find_my_separated";
    case 6:  return "airdrop_discoverable";
    default: return "?";
    }
}

static inline const char *nr_ble_rule_text(int bit)
{
    switch (bit) {
    case 0:  return "Identifier on the known-malicious overlay";
    case 1:  return "Identifier flagged for investigation";
    case 2:  return "Advertises a service UUID associated with attack tooling";
    case 3:  return "Identifier on FCC-covered / surveillance list";
    case 4:  return "OUI appears on a surveillance-hardware list (unconfirmed)";
    case 5:  return "Tracker broadcasting separated-from-owner subtype";
    case 6:  return "Apple AirDrop subtype broadcast";
    default: return "?";
    }
}

static inline nr_severity_t nr_ble_rule_severity(int bit)
{
    if (bit <= 2) {
        return NR_SEV_HIGH;
    }
    if (bit == 3) {
        return NR_SEV_MEDIUM;
    }
    return NR_SEV_LOW;
}

static inline const char *nr_severity_name(nr_severity_t s)
{
    return s == NR_SEV_HIGH ? "high" : s == NR_SEV_MEDIUM ? "medium" : "low";
}

static inline const char *nr_threat_name(uint8_t lvl)
{
    switch (lvl) {
    case 0:  return "none";
    case 1:  return "low";
    case 2:  return "medium";
    case 3:  return "high";
    default: return "?";
    }
}

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint8_t  bssid[6];
    int8_t   rssi;
    uint8_t  channel;
    uint8_t  band_5g;
    uint8_t  ssid_len;
    char     ssid[33];

    uint8_t  device_class;
    uint8_t  threat_level;
    uint8_t  identity_score;
    uint8_t  identity_conf;
    uint8_t  auth;
    uint8_t  ap_flags;
    uint16_t rules;
    uint16_t eui_flags;
    uint16_t hit_count;
    uint8_t  radio_count;
    uint8_t  _pad;
    char     vendor[24];
} nr_ap_t;

#define NR_APF_WPS         (1u << 0)
#define NR_APF_RSN         (1u << 1)
#define NR_APF_PMF_REQ     (1u << 2)
#define NR_APF_TWIN        (1u << 3)
#define NR_APF_SUPPRESSED  (1u << 4)
#define NR_APF_MULTIBAND   (1u << 5)

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint8_t  addr[6];
    int8_t   rssi;
    int8_t   tx_power;
    uint16_t distance_dm;
    uint8_t  device_class;
    uint8_t  name_len;
    char     name[33];

    uint8_t  threat_level;
    uint8_t  identity_score;
    uint8_t  identity_conf;
    uint8_t  vendor_conf;
    uint8_t  class_source;
    uint8_t  ble_flags;
    uint8_t  rules;
    uint8_t  _pad;
    uint16_t eui_flags;
    uint16_t company_id;
    uint16_t adv_frames;
    uint16_t itvl_mean_ms;
    int8_t   rssi_min;
    int8_t   rssi_max;
    char     vendor[24];
} nr_ble_t;

#define NR_BLEF_AIRTAG       (1u << 0)
#define NR_BLEF_FINDMY_SEP   (1u << 1)
#define NR_BLEF_SCANNABLE    (1u << 2)
#define NR_BLEF_SUPPRESSED   (1u << 3)
#define NR_BLEF_HAS_RID      (1u << 4)
#define NR_BLEF_RANDOM_ADDR  (1u << 5)

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint32_t seq;
    uint32_t uptime_s;
    uint16_t wifi_count;
    uint16_t ble_count;
} nr_session_t;

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    int32_t  lat_e7;
    int32_t  lon_e7;
    int32_t  alt_cm;
    uint16_t hdop_e2;
    uint8_t  quality;
    uint8_t  sats;
    uint8_t  valid;
    uint8_t  _pad;
    uint32_t age_ms;
} nr_fix_t;

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint8_t  addr[6];
    int8_t   rssi;
    uint8_t  kind;
    uint8_t  separated;
    uint8_t  apple_state;
    uint16_t distance_dm;
    uint16_t seen;
    char     name[24];
    char     evidence[24];
} nr_tracker_t;

#define NR_TRK_UNKNOWN   0
#define NR_TRK_FIND_MY   1
#define NR_TRK_TILE      2
#define NR_TRK_SMARTTAG  3
#define NR_TRK_CHIPOLO   4

static inline const char *nr_tracker_kind_name(uint8_t k)
{
    switch (k) {
    case NR_TRK_FIND_MY:  return "Find My";
    case NR_TRK_TILE:     return "Tile";
    case NR_TRK_SMARTTAG: return "SmartTag";
    case NR_TRK_CHIPOLO:  return "Chipolo";
    default:              return "unknown";
    }
}

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint8_t  addr[6];
    int8_t   rssi;
    uint8_t  ua_type;
    uint8_t  id_type;
    uint8_t  bearer;
    uint8_t  msg_mask;
    uint8_t  has_op_loc;
    int32_t  lat_e7;
    int32_t  lon_e7;
    int32_t  alt_m;
    int32_t  op_lat_e7;
    int32_t  op_lon_e7;
    int16_t  speed;
    int16_t  track;
    char     uas_id[21];
    char     op_id[21];
} nr_drone_t;

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint16_t dwell_ms;

    uint16_t probe_total;
    uint16_t probe_directed;
    uint16_t probe_cat[8];

    uint16_t seq_macs;
    uint16_t seq_linked;
    uint16_t seq_devices;

    uint16_t ie_macs;
    uint16_t ie_hashes;
    uint16_t ie_top_macs;
    uint16_t ie_mismatched;

    uint16_t anqp_queries;
    uint16_t anqp_macs;
    uint16_t anqp_universal;
} nr_sniff_t;

#define NR_CL_MEMBERS   8

#define NR_CL_PHYSICAL  0
#define NR_CL_VEHICLE   1

#define NR_CL_LAYER_WIFI 0
#define NR_CL_LAYER_BLE  1

typedef struct __attribute__((packed)) {
    uint8_t layer;
    uint8_t mac[6];
} nr_cl_member_t;

typedef struct __attribute__((packed)) {
    nr_hdr_t h;
    uint8_t  index;
    uint8_t  kind;
    uint8_t  confidence;
    uint8_t  member_count;
    uint8_t  total_members;
    uint8_t  evidence;
    uint8_t  evclass;
    uint8_t  merged;
    nr_cl_member_t members[NR_CL_MEMBERS];
} nr_cluster_t;

static inline const char *nr_cl_evidence_id(uint8_t ev)
{
    switch (ev) {
    case 0:  return "nearby_mac_suffix";
    case 1:  return "conserved_nic_bytes";
    case 2:  return "same_product_model";
    case 3:  return "l2l3_id";
    case 4:  return "name_match";
    case 5:  return "fast_pair_model";
    case 6:  return "shared_service_uuid";
    case 7:  return "ble_local_name";
    case 8:  return "remote_id_serial";
    case 9:  return "vehicle_make";
    case 10: return "ecosystem_copresence";
    default: return "unknown";
    }
}

static inline const char *nr_cl_evidence_text(uint8_t ev)
{
    switch (ev) {
    case 0:  return "Addresses differ only in their last bytes";
    case 1:  return "The bytes a NIC keeps across its radios match";
    case 2:  return "Same vendor and model in the WPS record";
    case 3:  return "The same layer-2/3 identifier on both";
    case 4:  return "The same network name";
    case 5:  return "The same Fast Pair model id";
    case 6:  return "The same set of advertised services";
    case 7:  return "The same advertised local name";
    case 8:  return "The same Remote ID serial";
    case 9:  return "Both name the same vehicle make";
    case 10: return "Same-ecosystem devices heard together";
    default: return "Unlabelled evidence";
    }
}

static inline const char *nr_cl_evidence_short(uint8_t ev)
{
    switch (ev) {
    case 0:  return "near mac";
    case 1:  return "nic match";
    case 2:  return "product";
    case 3:  return "l2l3 id";
    case 4:  return "name";
    case 5:  return "fp mdl";
    case 6:  return "svc set";
    case 7:  return "ble name";
    case 8:  return "rid id";
    case 9:  return "vehicle";
    case 10: return "eco co";
    default: return "?";
    }
}

static inline const char *nr_cl_class_label(uint8_t evclass)
{
    switch (evclass) {
    case 0:  return "physical_strong";
    case 1:  return "physical_candidate";
    case 2:  return "relationship";
    case 3:  return "product_family";
    case 4:  return "context";
    default: return "unknown";
    }
}

static inline const char *nr_cl_class_short(uint8_t evclass)
{
    switch (evclass) {
    case 0:  return "phys";
    case 1:  return "cand";
    case 2:  return "rel";
    case 3:  return "prod";
    case 4:  return "ctx";
    default: return "?";
    }
}

_Static_assert(sizeof(nr_ap_t) <= 240, "nr_ap_t must fit one chunk payload");
_Static_assert(sizeof(nr_ble_t) <= 240, "nr_ble_t must fit one chunk payload");
_Static_assert(sizeof(nr_session_t) <= 240, "nr_session_t must fit one chunk payload");
_Static_assert(sizeof(nr_fix_t) <= 240, "nr_fix_t must fit one chunk payload");
_Static_assert(sizeof(nr_tracker_t) <= 240, "nr_tracker_t must fit one chunk payload");
_Static_assert(sizeof(nr_drone_t) <= 240, "nr_drone_t must fit one chunk payload");
_Static_assert(sizeof(nr_sniff_t) <= 240, "nr_sniff_t must fit one chunk payload");
_Static_assert(sizeof(nr_cluster_t) <= 240, "nr_cluster_t must fit one chunk payload");
