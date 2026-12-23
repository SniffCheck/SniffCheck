#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    SV_CAT_NONE = 0,
    SV_CAT_ALPR,
    SV_CAT_AUDIO,
    SV_CAT_BODYCAM,
    SV_CAT_FLEET,
    SV_CAT_WEAPON,
    SV_CAT_CCTV,
    SV_CAT_HOMECAM,
    SV_CAT_HIDDEN,
    SV_CAT_DASHCAM,
    SV_CAT_GLASSES,
    SV_CAT_DRONE,
    SV_CAT_TRACKER,
    SV_CAT_LAW,
    SV_CAT_GENERIC,
    SV_CAT_BEACON,
    SV_CAT_COUNT,
} sv_cat_t;

typedef enum {
    SV_SRC_AP = 0,
    SV_SRC_STA,
    SV_SRC_PROBE,
    SV_SRC_BLE,
    SV_SRC_COUNT,
} sv_src_t;

typedef enum {
    SV_CONF_POSSIBLE = 0,
    SV_CONF_LIKELY,
    SV_CONF_CONFIRMED,
} sv_conf_t;

#define SV_MAX_UUID16 8

typedef struct {
    uint8_t        src;
    const uint8_t *mac;
    const char    *name;
    const char    *vendor;
    const char    *company;
    uint16_t       company_id;
    uint16_t       eui_flags;
    uint8_t        eui_class;
    uint8_t        adv_class;
    const char    *adv_label;
    uint16_t       uuid16[SV_MAX_UUID16];
    uint8_t        n_uuid16;
    bool           wildcard_probe;
    bool           rid;
    uint8_t        tracker_kind;
    bool           separated;

    bool           random_addr;

    bool           personal_audio;

    bool           ibeacon;
    uint8_t        ibeacon_id[20];

    uint16_t       appearance;
} sv_obs_t;

#define SV_APPEAR_CAT(a)        ((uint16_t)(a) >> 6)
#define SV_APPEAR_EYEGLASSES    0x07
#define SV_APPEAR_TAG           0x08
#define SV_APPEAR_KEYRING       0x09
#define SV_APPEAR_AUDIO_SOURCE  0x22
#define SV_APPEAR_MICROPHONE    ((0x22 << 6) | 0x01)
#define SV_APPEAR_WEAR_AUDIO    0x25
#define SV_APPEAR_HEARING_AID   0x29

typedef struct {
    uint8_t cat;
    uint8_t conf;
    char    label[28];
    char    why[48];
} sv_verdict_t;

bool sv_classify(const sv_obs_t *obs, sv_verdict_t *out);

sv_conf_t   sv_conf_bucket(uint8_t conf);
const char *sv_conf_name(uint8_t conf);
const char *sv_cat_name(uint8_t cat);
const char *sv_cat_short(uint8_t cat);
const char *sv_cat_key(uint8_t cat);
const char *sv_cat_blurb(uint8_t cat);
const char *sv_src_name(uint8_t src);

int sv_rule_count(void);
