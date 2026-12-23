#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "drone_rid.h"

typedef enum {
    MGMT_BEACON     = 0,
    MGMT_PROBE_RESP = 1,
    MGMT_PROBE_REQ  = 2,
    MGMT_DEAUTH     = 3,
    MGMT_DISASSOC   = 4,
    MGMT_OTHER      = 5,
    MGMT_ANQP       = 6,
    MGMT_NOT_MGMT   = 7,

    MGMT_ASSOC_REQ   = 8,
    MGMT_REASSOC_REQ = 9,
} mgmt_type_t;

#define RSN_SUITE_MAX 4

#define SUITE_VENDOR  0xFF

#define AKM_8021X            1
#define AKM_PSK              2
#define AKM_FT_8021X         3
#define AKM_FT_PSK           4
#define AKM_8021X_SHA256     5
#define AKM_PSK_SHA256       6
#define AKM_SAE              8
#define AKM_FT_SAE           9
#define AKM_8021X_SUITEB     11
#define AKM_8021X_SUITEB_192 12
#define AKM_FT_8021X_SHA384  13
#define AKM_OWE              18

#define CIPHER_USE_GROUP     0
#define CIPHER_WEP40         1
#define CIPHER_TKIP          2
#define CIPHER_CCMP128       4
#define CIPHER_WEP104        5
#define CIPHER_BIP_CMAC128   6
#define CIPHER_GCMP128       8
#define CIPHER_GCMP256       9
#define CIPHER_CCMP256       10

typedef struct {
    mgmt_type_t type;
    uint8_t     bssid[6];
    char        ssid[33];
    uint16_t    beacon_interval;
    bool        has_rsn;
    bool        privacy;
    bool        rsn_pmf_required;
    bool        rsn_pmf_capable;
    bool        rsn_malformed;
    bool        has_wps;
    uint8_t     ds_channel;
    uint8_t     vendor_ie_ouis[4][3];

    uint8_t     vendor_ie_subtypes[4];
    uint8_t     vendor_ie_lens[4];
    uint8_t     vendor_ie_count;
    const char *vendor_ie_names[4];

    bool        has_p2p;
    char        p2p_device_name[33];

    bool        has_nan;

    char        country_code[3];
    uint8_t     rsn_group_oui[3];
    uint8_t     rsn_group_suite;

    uint8_t     rsn_akm[RSN_SUITE_MAX];
    uint8_t     rsn_akm_count;
    uint8_t     rsn_akm_total;
    uint8_t     rsn_pair[RSN_SUITE_MAX];
    uint8_t     rsn_pair_count;
    uint8_t     rsn_pair_total;

    bool        has_wpa1;
    uint8_t     wpa1_group;
    uint8_t     wpa1_akm[RSN_SUITE_MAX];
    uint8_t     wpa1_akm_count;
    uint8_t     wpa1_akm_total;
    char        wps_manufacturer[33];
    char        wps_model_name[33];
    char        wps_device_name[33];

    uint32_t    ie_order_hash;

    uint32_t    ie_pattern_hash;

    uint8_t     ie_sig_version;

    uint16_t    seq_num;

    bool        has_ht;
    bool        has_vht;
    bool        has_he;
    bool        has_ext_cap;
    bool        has_bss_load;
    bool        has_mobility_dom;
    bool        has_interworking;
    bool        has_roam_consort;
    bool        has_op_classes;

    bool        ht_40mhz;
    uint8_t     ht_sec_offset;
    uint8_t     vht_chan_width;

    uint16_t    bss_stations;
    uint8_t     bss_util;
    uint8_t     dtim_period;

    uint8_t     max_rate_mbps;
    uint16_t    mobility_dom_id;
    uint8_t     access_net_type;
    uint8_t     op_class;

    uint8_t     ext_cap[8];
    uint8_t     ext_cap_len;

    uint8_t     likely_wifi_generation;
    uint8_t     wifi_generation_conf;

    uint8_t     target_ap[6];

    bool        has_prev_ap;
    uint8_t     prev_ap[6];

    bool        has_rid;
    drone_rid_t rid;

    bool        has_multiap;
    uint8_t     multiap_ext;
    uint8_t     multiap_profile;
    bool        has_mesh_id;
    char        mesh_id[33];
    bool        has_mesh_cfg;
    uint8_t     mesh_cfg[7];
} parsed_mgmt_t;

#define MULTIAP_BACKHAUL_STA  0x80
#define MULTIAP_BACKHAUL_BSS  0x40
#define MULTIAP_FRONTHAUL_BSS 0x20
#define MULTIAP_TEARDOWN      0x10

bool frame_parse_mgmt(const uint8_t *data, uint16_t len, parsed_mgmt_t *out);

#define IE_SIG_VERSION 2

void ie_sig_str(uint32_t hash, char *out, size_t len);

const char *akm_label(uint8_t akm);
const char *cipher_label(uint8_t cipher);

void security_profile_str(const parsed_mgmt_t *p, char *out, size_t len);
