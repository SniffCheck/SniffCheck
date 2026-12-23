#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef enum {
    SVC_DATA_NONE = 0,
    SVC_DATA_UNKNOWN,
    SVC_DATA_FAST_PAIR,
    SVC_DATA_EXPOSURE_NOTIF,
    SVC_DATA_TILE,
    SVC_DATA_SAMSUNG_FIND,
    SVC_DATA_EDDYSTONE,
    SVC_DATA_DRONE_RID,
} svc_data_kind_t;

#define SVC_UUID_FAST_PAIR       0xFE2Cu
#define SVC_UUID_EXPOSURE_NOTIF  0xFD6Fu
#define SVC_UUID_TILE            0xFEEDu
#define SVC_UUID_SAMSUNG_FIND    0xFD5Au
#define SVC_UUID_EDDYSTONE       0xFEAAu
#define SVC_UUID_DRONE_RID       0xFFFAu

typedef enum {
    EDDYSTONE_NONE = 0,
    EDDYSTONE_UID,
    EDDYSTONE_URL,
    EDDYSTONE_TLM,
    EDDYSTONE_EID,
} eddystone_frame_t;

typedef struct {
    svc_data_kind_t kind;
    uint16_t        uuid;
    uint8_t         payload_len;

    bool paired;
    bool pairing_known;

    bool ephemeral_id;

    uint32_t fp_model_id;
    bool     fp_model_id_valid;
    uint8_t  fp_account_key_filter_len;
    uint8_t  fp_version;

    eddystone_frame_t eddystone_frame;
} svc_data_t;

bool svc_data_decode(const uint8_t *sd, size_t len, svc_data_t *out);

const char *svc_data_kind_name(svc_data_kind_t k);

const char *svc_data_finding(const svc_data_t *sd);

bool svc_data_is_exposure(const svc_data_t *sd);
