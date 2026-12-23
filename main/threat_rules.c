#include "threat_rules.h"

#include <stdbool.h>

#include "apple_continuity.h"
#include "eui_db.h"

uint16_t threat_rules_ap_mask(const ap_score_t *ap)
{
    if (!ap) {
        return 0;
    }

    uint16_t m = 0;

    if (ap->eui_flags & EUI_FLAG_KNOWN_MALICIOUS) {
        m |= THREAT_AP_KNOWN_MALICIOUS;
    }
    if (ap->open_clone) {
        m |= THREAT_AP_OPEN_CLONE;
    }
    if (ap->karma_suspect) {
        m |= THREAT_AP_KARMA;
    }
    if (ap->deauth_flood) {
        m |= THREAT_AP_DEAUTH_BURST;
    }
    if (ap->pwnagotchi) {
        m |= THREAT_AP_PWNAGOTCHI;
    }
    if (ap->eui_flags & EUI_FLAG_INVESTIGATION) {
        m |= THREAT_AP_INVESTIGATION;
    }
    if (ap->twin_detected) {
        m |= THREAT_AP_TWIN;
    }
    if (ap->eui_flags & (EUI_FLAG_FCC_COVERED | EUI_FLAG_SURVEILLANCE)) {
        m |= THREAT_AP_SURVEIL_VENDOR;
    }
    if (ap->vendor_mismatch) {
        m |= THREAT_AP_VENDOR_MISMATCH;
    }
    if (ap->device_class == EUI_CLASS_SURVEILLANCE_OUI) {
        m |= THREAT_AP_SURVEIL_OUI;
    }
    if (ap->has_wps) {
        m |= THREAT_AP_WPS_ACTIVE;
    }
    if (ap->has_rsn && !ap->rsn_pmf_required) {
        m |= THREAT_AP_MFP_OFF;
    }
    return m;
}

uint8_t threat_rules_ble_mask(const ble_device_t *d)
{
    if (!d) {
        return 0;
    }

    const uint16_t combined = d->eui_flags | d->bt_company_flags | d->mfg_rule_flags
                            | d->uuid128_flags | d->name_rule_flags
                            | d->apple_subtype_flags | d->ms_subtype_flags
                            | d->uuid32_flags | d->fastpair_flags | d->uuid16_flags;

    bool attack_uuid = false;
    for (uint8_t i = 0; i < d->num_uuids16; i++) {
        uint16_t f = 0;
        uint8_t c = EUI_CLASS_UNKNOWN;
        eui_lookup_uuid16(d->uuids16[i], &f, &c);
        if (c == EUI_CLASS_ATTACK_SIGNAL) {
            attack_uuid = true;
        }
    }

    const bool investigation = (combined & EUI_FLAG_INVESTIGATION)
                            || d->uuid128_class == EUI_CLASS_INVESTIGATION
                            || d->name_rule_class == EUI_CLASS_INVESTIGATION;
    const bool surveillance = (combined & (EUI_FLAG_SURVEILLANCE | EUI_FLAG_FCC_COVERED))
                            || d->uuid128_class == EUI_CLASS_SURVEILLANCE_CAM;
    const bool find_my_separated = d->is_airtag
                                || d->apple_subtype == APPLE_SUB_FIND_MY_SEP;

    uint8_t m = 0;

    if (combined & EUI_FLAG_KNOWN_MALICIOUS) {
        m |= THREAT_BLE_KNOWN_MALICIOUS;
    }
    if (investigation) {
        m |= THREAT_BLE_INVESTIGATION;
    }
    if (attack_uuid) {
        m |= THREAT_BLE_ATTACK_SIGNAL;
    }
    if (surveillance) {
        m |= THREAT_BLE_SURVEIL_VENDOR;
    }
    if (d->device_class == EUI_CLASS_SURVEILLANCE_OUI) {
        m |= THREAT_BLE_SURVEIL_OUI;
    }
    if (find_my_separated) {
        m |= THREAT_BLE_FIND_MY_SEP;
    }
    if (d->mfg_company_id == 0x004C && d->apple_subtype == APPLE_SUB_AIRDROP) {
        m |= THREAT_BLE_AIRDROP;
    }
    return m;
}

static const threat_rule_t AP_RULES[] = {
    { THREAT_AP_KNOWN_MALICIOUS, "known_malicious", "high", "wifi_ap",
      "Vendor on the known-malicious overlay" },
    { THREAT_AP_OPEN_CLONE, "open_clone", "high", "wifi_ap",
      "Open AP cloning a protected SSID" },
    { THREAT_AP_KARMA, "karma_signature", "high", "wifi_ap",
      "AP responds to probe-requests for arbitrary SSIDs" },
    { THREAT_AP_DEAUTH_BURST, "deauth_burst", "high", "wifi_ap",
      "Deauth frame burst observed" },
    { THREAT_AP_PWNAGOTCHI, "pwnagotchi", "high", "wifi_ap",
      "Pwnagotchi beacon (de:ad:be:ef:de:ad handshake harvester)" },
    { THREAT_AP_INVESTIGATION, "investigation", "high", "wifi_ap",
      "Identifier flagged for investigation" },

    { THREAT_AP_TWIN, "twin_detected", "medium", "wifi_ap",
      "Possible Evil-Twin pattern. Be cautious" },
    { THREAT_AP_SURVEIL_VENDOR, "surveillance_vendor", "medium", "wifi_ap",
      "Vendor on FCC-covered / surveillance list" },

    { THREAT_AP_VENDOR_MISMATCH, "vendor_mismatch", "low", "wifi_ap",
      "Second vendor sharing this SSID — verify ownership" },
    { THREAT_AP_SURVEIL_OUI, "surveillance_oui_hint", "low", "wifi_ap",
      "OUI appears on a surveillance-hardware list (unconfirmed)" },
    { THREAT_AP_WPS_ACTIVE, "wps_active", "low", "wifi_ap",
      "WPS enabled and reachable" },
    { THREAT_AP_MFP_OFF, "mfp_off", "low", "wifi_ap",
      "WPA2/3 AP not requiring management-frame protection" },
};

static const threat_rule_t BLE_RULES[] = {
    { THREAT_BLE_KNOWN_MALICIOUS, "known_malicious", "high", "ble_device",
      "Identifier on the known-malicious overlay" },
    { THREAT_BLE_INVESTIGATION, "investigation", "high", "ble_device",
      "Identifier flagged for investigation" },
    { THREAT_BLE_ATTACK_SIGNAL, "attack_signal", "high", "ble_device",
      "Advertises a service UUID associated with attack tooling" },

    { THREAT_BLE_SURVEIL_VENDOR, "surveillance_vendor", "medium", "ble_device",
      "Identifier on FCC-covered / surveillance list" },

    { THREAT_BLE_SURVEIL_OUI, "surveillance_oui_hint", "low", "ble_device",
      "OUI appears on a surveillance-hardware list (unconfirmed)" },
    { THREAT_BLE_FIND_MY_SEP, "find_my_separated", "low", "tracker",
      "Tracker broadcasting separated-from-owner subtype" },
    { THREAT_BLE_AIRDROP, "airdrop_discoverable", "low", "ble_device",
      "Apple AirDrop subtype broadcast" },
};

_Static_assert(sizeof(AP_RULES) / sizeof(AP_RULES[0]) == THREAT_AP_RULE_COUNT,
               "AP rule table and bit count disagree");
_Static_assert(sizeof(BLE_RULES) / sizeof(BLE_RULES[0]) == THREAT_BLE_RULE_COUNT,
               "BLE rule table and bit count disagree");

static int expand(const threat_rule_t *table, int count, uint16_t mask,
                  threat_rule_t *out, int max)
{
    int n = 0;
    for (int i = 0; i < count && n < max; i++) {
        if (mask & table[i].bit) {
            out[n++] = table[i];
        }
    }
    return n;
}

int threat_rules_ap_expand(uint16_t mask, threat_rule_t *out, int max)
{
    if (!out || max <= 0) {
        return 0;
    }
    return expand(AP_RULES, THREAT_AP_RULE_COUNT, mask, out, max);
}

int threat_rules_ble_expand(uint8_t mask, threat_rule_t *out, int max)
{
    if (!out || max <= 0) {
        return 0;
    }
    return expand(BLE_RULES, THREAT_BLE_RULE_COUNT, mask, out, max);
}
