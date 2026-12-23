#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "node_records.h"

#include "analyzer.h"
#include "apple_continuity.h"
#include "ble_scanner.h"
#include "eui_db.h"
#include "physical_device_cluster.h"
#include "threat_rules.h"

_Static_assert(NR_AP_RULE_KNOWN_MALICIOUS == THREAT_AP_KNOWN_MALICIOUS, "AP rule bit drift");
_Static_assert(NR_AP_RULE_OPEN_CLONE      == THREAT_AP_OPEN_CLONE,      "AP rule bit drift");
_Static_assert(NR_AP_RULE_KARMA           == THREAT_AP_KARMA,           "AP rule bit drift");
_Static_assert(NR_AP_RULE_DEAUTH_BURST    == THREAT_AP_DEAUTH_BURST,    "AP rule bit drift");
_Static_assert(NR_AP_RULE_PWNAGOTCHI      == THREAT_AP_PWNAGOTCHI,      "AP rule bit drift");
_Static_assert(NR_AP_RULE_INVESTIGATION   == THREAT_AP_INVESTIGATION,   "AP rule bit drift");
_Static_assert(NR_AP_RULE_TWIN            == THREAT_AP_TWIN,            "AP rule bit drift");
_Static_assert(NR_AP_RULE_SURVEIL_VENDOR  == THREAT_AP_SURVEIL_VENDOR,  "AP rule bit drift");
_Static_assert(NR_AP_RULE_VENDOR_MISMATCH == THREAT_AP_VENDOR_MISMATCH, "AP rule bit drift");
_Static_assert(NR_AP_RULE_SURVEIL_OUI     == THREAT_AP_SURVEIL_OUI,     "AP rule bit drift");
_Static_assert(NR_AP_RULE_WPS_ACTIVE      == THREAT_AP_WPS_ACTIVE,      "AP rule bit drift");
_Static_assert(NR_AP_RULE_MFP_OFF         == THREAT_AP_MFP_OFF,         "AP rule bit drift");
_Static_assert(NR_AP_RULE_COUNT           == THREAT_AP_RULE_COUNT,      "AP rule count drift");

_Static_assert(NR_BLE_RULE_KNOWN_MALICIOUS == THREAT_BLE_KNOWN_MALICIOUS, "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_INVESTIGATION   == THREAT_BLE_INVESTIGATION,   "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_ATTACK_SIGNAL   == THREAT_BLE_ATTACK_SIGNAL,   "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_SURVEIL_VENDOR  == THREAT_BLE_SURVEIL_VENDOR,  "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_SURVEIL_OUI     == THREAT_BLE_SURVEIL_OUI,     "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_FIND_MY_SEP     == THREAT_BLE_FIND_MY_SEP,     "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_AIRDROP         == THREAT_BLE_AIRDROP,         "BLE rule bit drift");
_Static_assert(NR_BLE_RULE_COUNT           == THREAT_BLE_RULE_COUNT,      "BLE rule count drift");

_Static_assert(PDC_EV_MAC_ADJACENT        == 0,  "PDC evidence order drift");
_Static_assert(PDC_EV_SAME_PHYSICAL_ROUTER == 1, "PDC evidence order drift");
_Static_assert(PDC_EV_WPS_VENDOR_MODEL    == 2,  "PDC evidence order drift");
_Static_assert(PDC_EV_L2L3_ID             == 3,  "PDC evidence order drift");
_Static_assert(PDC_EV_NAME_MATCH          == 4,  "PDC evidence order drift");
_Static_assert(PDC_EV_BLE_FASTPAIR_MODEL  == 5,  "PDC evidence order drift");
_Static_assert(PDC_EV_BLE_SERVICE_UUID    == 6,  "PDC evidence order drift");
_Static_assert(PDC_EV_BLE_LOCAL_NAME      == 7,  "PDC evidence order drift");
_Static_assert(PDC_EV_BLE_RID_ID          == 8,  "PDC evidence order drift");
_Static_assert(PDC_EV_VEHICLE_NAME        == 9,  "PDC evidence order drift");
_Static_assert(PDC_EV_ECOSYSTEM_COPRESENCE == 10, "PDC evidence order drift");
_Static_assert(PDC_EV_COUNT               == 11, "PDC evidence count drift");

_Static_assert(PDC_CLASS_PHYSICAL_STRONG    == 0, "PDC class order drift");
_Static_assert(PDC_CLASS_PHYSICAL_CANDIDATE == 1, "PDC class order drift");
_Static_assert(PDC_CLASS_RELATIONSHIP       == 2, "PDC class order drift");
_Static_assert(PDC_CLASS_PRODUCT_FAMILY     == 3, "PDC class order drift");
_Static_assert(PDC_CLASS_CONTEXT            == 4, "PDC class order drift");

_Static_assert(PDC_NODE_WIFI == NR_CL_LAYER_WIFI, "PDC layer drift");
_Static_assert(PDC_NODE_BLE  == NR_CL_LAYER_BLE,  "PDC layer drift");
_Static_assert(PDC_CLUSTER_PHYSICAL == NR_CL_PHYSICAL, "PDC cluster kind drift");
_Static_assert(PDC_CLUSTER_VEHICLE  == NR_CL_VEHICLE,  "PDC cluster kind drift");

static inline uint16_t nr_ap_rules_of(const ap_score_t *ap)
{
    return threat_rules_ap_mask(ap);
}

static inline uint8_t nr_ble_rules_of(const ble_device_t *d)
{
    return threat_rules_ble_mask(d);
}

static inline uint8_t nr_tracker_kind_of(const ble_device_t *d)
{
    if (d->is_airtag || d->apple_subtype == APPLE_SUB_FIND_MY_SEP) {
        return NR_TRK_FIND_MY;
    }
    return NR_TRK_UNKNOWN;
}

static inline bool nr_is_tracker(const ble_device_t *d)
{
    return d->device_class == EUI_CLASS_TRACKER
        || nr_tracker_kind_of(d) != NR_TRK_UNKNOWN;
}
