#pragma once

#include <stdint.h>
#include <stddef.h>

#define CL_MAGIC      0x5C

#define CL_PROTO_VER  3

typedef enum {
    CL_CMD_PING        = 0x01,
    CL_CMD_SCAN        = 0x02,
    CL_CMD_GET_SCANSET = 0x03,
    CL_CMD_SET_MODE    = 0x04,
    CL_CMD_WALK        = 0x05,
    CL_CMD_GET_VERDICT = 0x06,
    CL_CMD_GET_EPUP    = 0x07,
    CL_CMD_SET_PLAN    = 0x08,
    CL_CMD_SET_PLACELABEL = 0x09,
    CL_CMD_GET_CKPT    = 0x0A,
    CL_CMD_GET_PLACES  = 0x0B,
    CL_CMD_RESET_BRAIN = 0x0C,

    CL_CMD_GET_SENT    = 0x0D,
    CL_CMD_GET_HITS    = 0x0E,
    CL_CMD_STATUS_SEL  = 0x0F,
    CL_CMD_SET_CLOCK   = 0x10,
    CL_CMD_TRACKER_SOUND = 0x11,
    CL_CMD_GET_TRACKER   = 0x12,
    CL_CMD_START_LOCATE  = 0x13,
    CL_CMD_STOP_LOCATE   = 0x14,
    CL_CMD_GET_LOCATE    = 0x15,

    CL_CMD_READDR        = 0x17,

    NODE_CMD_GPS         = 0x40,

    NODE_CMD_SCAN_EN     = 0x41,

    NODE_CMD_SENTINEL    = 0x42,

    NODE_CMD_SCANPLAN    = 0x43,

    NODE_CMD_ENV         = 0x44,
} cl_cmd_t;

typedef enum {
    NODE_SCAN_CONTINUOUS = 0,
    NODE_SCAN_ADV        = 1,
    NODE_SCAN_TIMED      = 2,
    NODE_SCAN_TARGETED   = 3,
} node_scan_mode_t;

#define NODE_SCAN_CH_5G  (1u << 15)

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  mode;
    uint8_t  ble_every;
    uint16_t dwell_ms;
    uint16_t chan_mask;
    uint16_t secs;
    uint16_t crc;
} node_plan_t;

void cl_scanplan_seal(node_plan_t *p);
int  cl_scanplan_valid(const node_plan_t *p);

typedef enum {
    NODE_ENV_GET_LIST  = 0,
    NODE_ENV_GET_MARKS = 1,
    NODE_ENV_LABEL     = 2,
    NODE_ENV_FORGET    = 3,
    NODE_ENV_PIN       = 4,
    NODE_ENV_DROP      = 5,
    NODE_ENV_LEARN     = 6,
    NODE_ENV_CANCEL    = 7,
    NODE_ENV_GET_RUN   = 8,
} node_env_op_t;

#define NODE_ENV_F_REPOSITION  0x01u
#define NODE_ENV_F_FRESH       0x02u

#define NODE_ENV_LABEL_MAX  16
#define NODE_ENV_NAME_MAX   20
#define NODE_ENV_MAX         6
#define NODE_ENV_PAGE        6

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  op;
    int8_t   idx;
    uint8_t  arg;
    uint8_t  flags;
    uint64_t unit;
    char     text[NODE_ENV_LABEL_MAX];
    uint16_t crc;
} node_env_req_t;

typedef struct __attribute__((packed)) {
    char     label[NODE_ENV_LABEL_MAX];
    uint32_t scans;
    uint16_t landmarks;
    uint8_t  quality;
    uint8_t  flags;
    uint8_t  idx;
} node_env_entry_t;

#define NODE_ENV_E_KNOWN    0x01u
#define NODE_ENV_E_CURRENT  0x02u

typedef struct __attribute__((packed)) {
    uint64_t unit;
    uint16_t hits;
    uint8_t  scans_seen;
    uint8_t  flags;
    char     name[NODE_ENV_NAME_MAX];
} node_env_mark_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  op;
    uint8_t  count;
    int8_t   cur;
    uint8_t  total;
    uint8_t  similarity;
    uint8_t  run_active;
    uint8_t  run_want, run_done;
    int8_t   run_target;
    uint8_t  _pad;
    union {
        node_env_entry_t entries[NODE_ENV_MAX];
        node_env_mark_t  marks[NODE_ENV_PAGE];
    } u;
    uint16_t crc;
} node_env_rsp_t;

void cl_env_req_seal(node_env_req_t *r);
int  cl_env_req_valid(const node_env_req_t *r);
void cl_env_rsp_seal(node_env_rsp_t *r);
int  cl_env_rsp_valid(const node_env_rsp_t *r);

typedef enum {
    NODE_GPS_ARG_COLD_RESTART = 2,
} node_gps_arg_t;

typedef enum { CL_SCAN_REGULAR = 0, CL_SCAN_ADV = 1 } cl_scan_mode_t;

typedef enum { CL_BAND_24_BLE = 1, CL_BAND_5_BLE = 2 } cl_band_t;

typedef enum { CL_STATE_IDLE = 0, CL_STATE_SCANNING = 1, CL_STATE_WALKING = 2 } cl_state_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  proto_ver;
    uint8_t  arm_index;
    uint8_t  band;
    uint8_t  state;
    uint8_t  scanset_ready;
    uint16_t wifi_seen;
    uint16_t ble_seen;
    uint32_t scan_seq;
    uint32_t scanset_len;

    uint8_t  node_id[3];

    uint32_t heap_free_b;
    uint32_t psram_free_b;

    uint16_t crc;
} cl_status_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  arg;
    uint8_t  crc;
} cl_cmd_frame_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  n_arms;
    uint8_t  arm_slot;
    uint16_t dwell_ms;
    uint16_t dwell_adv_ms;
    uint8_t  ble_every_n;
    uint8_t  flags;
    uint16_t crc;
} cl_plan_t;

#define CL_PLAN_FLAG_DFS  0x01

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    int8_t   idx;
    uint8_t  _pad;
    char     label[16];
    uint16_t crc;
} cl_placelabel_t;

#define CL_PLACE_MAX  6
typedef struct __attribute__((packed)) {
    char     label[16];
    uint32_t scans;
    uint16_t landmarks;
    uint8_t  flags;
    uint8_t  idx;
} cl_place_entry_t;
#define CL_PLACE_F_KNOWN    0x01u
#define CL_PLACE_F_CURRENT  0x02u
typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  count;
    int8_t   cur;
    cl_place_entry_t entries[CL_PLACE_MAX];
    uint16_t crc;
} cl_places_t;

typedef enum {
    CL_TSND_START  = 0,
    CL_TSND_STOP   = 1,
    CL_TSND_CANCEL = 2,
} cl_tracker_action_t;

typedef enum {
    CL_TSND_PROTO_AUTO   = 0,
    CL_TSND_PROTO_DULT   = 1,
    CL_TSND_PROTO_FINDMY = 2,
    CL_TSND_PROTO_AIRTAG = 3,
} cl_tracker_proto_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  addr_type;
    uint8_t  action;
    uint8_t  proto_hint;
    uint8_t  mac[6];
    uint16_t crc;
} cl_tracker_sound_t;

typedef enum {
    CL_LOCATE_BLE  = 0,
    CL_LOCATE_WIFI = 1,
} cl_locate_kind_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  kind;
    uint8_t  channel;
    uint8_t  mac[6];
    uint16_t crc;
} cl_locate_req_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint8_t  active;
    uint8_t  found;
    int8_t   rssi;
    uint8_t  age_ds;
    uint32_t samples;
    uint8_t  channel;
    uint8_t  kind;
    uint8_t  mac[6];
    uint16_t crc;
} cl_locate_state_t;

#define CL_CHUNK_PAYLOAD  240

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  cmd;
    uint32_t offset;
    uint16_t crc;
} cl_getreq_t;

typedef struct __attribute__((packed)) {
    uint8_t  magic;
    uint8_t  type;
    uint32_t scan_seq;
    uint32_t total_len;
    uint32_t offset;
    uint16_t len;
    uint8_t  payload[CL_CHUNK_PAYLOAD];
    uint16_t crc;
} cl_chunk_t;

#define CL_RESP_CHUNK  1

#define CL_PUT_BASE       0x20
#define CL_PUT_TYPE(arm)  (uint8_t)(CL_PUT_BASE | ((arm) & 0x0F))
#define CL_PUT_IS(t)      (((t) & 0xF0) == CL_PUT_BASE)
#define CL_PUT_ARM(t)     ((t) & 0x0F)

#define CL_PUT_CKPT       0x30

#define CL_PUT_S3MERGE    0x32

#define CL_PUT_SENTCFG    0x34

#define CL_UI_ITEMS   5
#define CL_UI_TITLE  18
#define CL_UI_ITEM   18
#define CL_UI_HINT   24
#define CL_UI_EXTRA  26
#define CL_UI_QR     64

typedef enum {
    CL_UI_SCR_MENU = 0,
    CL_UI_SCR_QR   = 1,
} cl_ui_screen_t;

#define CL_UI_F_EXTRA_OK  0x01u

typedef struct __attribute__((packed)) {
    uint8_t  screen;
    uint8_t  n_items;
    int8_t   sel;
    uint8_t  flags;
    char     title[CL_UI_TITLE];
    char     items[CL_UI_ITEMS][CL_UI_ITEM];
    char     hint[CL_UI_HINT];
    char     extra[CL_UI_EXTRA];
    char     qr[CL_UI_QR];
} cl_uiframe_t;

_Static_assert(sizeof(cl_uiframe_t) <= CL_CHUNK_PAYLOAD,
               "cl_uiframe_t must fit one cl_chunk_t payload");

typedef enum {
    CL_UI_EV_NONE   = 0,
    CL_UI_EV_SINGLE = 1,
    CL_UI_EV_DOUBLE = 2,
    CL_UI_EV_LONG   = 3,
} cl_ui_event_t;

uint16_t cl_crc16(const uint8_t *data, size_t len);

void cl_status_seal(cl_status_t *s);
int  cl_status_valid(const cl_status_t *s);

void cl_cmd_build(cl_cmd_frame_t *f, cl_cmd_t cmd, uint8_t arg);
int  cl_cmd_valid(const cl_cmd_frame_t *f);

void cl_plan_seal(cl_plan_t *p);
int  cl_plan_valid(const cl_plan_t *p);

void cl_placelabel_seal(cl_placelabel_t *p);
int  cl_placelabel_valid(const cl_placelabel_t *p);

void cl_places_seal(cl_places_t *p);
int  cl_places_valid(const cl_places_t *p);

void cl_getreq_build(cl_getreq_t *g, uint32_t offset);
int  cl_getreq_valid(const cl_getreq_t *g);

void cl_tracker_sound_seal(cl_tracker_sound_t *t);
int  cl_tracker_sound_valid(const cl_tracker_sound_t *t);

void cl_locate_req_seal(cl_locate_req_t *r);
int  cl_locate_req_valid(const cl_locate_req_t *r);
void cl_locate_state_seal(cl_locate_state_t *s);
int  cl_locate_state_valid(const cl_locate_state_t *s);
void cl_getreq_build_cmd(cl_getreq_t *g, uint8_t cmd, uint32_t offset);
int  cl_getreq_valid_cmd(const cl_getreq_t *g, uint8_t cmd);

void cl_chunk_seal(cl_chunk_t *c);
int  cl_chunk_valid(const cl_chunk_t *c);
