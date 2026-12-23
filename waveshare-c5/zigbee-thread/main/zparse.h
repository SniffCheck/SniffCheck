#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum { ZK_UNKNOWN = 0, ZK_ZIGBEE, ZK_THREAD } zkind_t;

enum { ZF_BEACON = 0, ZF_DATA = 1, ZF_ACK = 2, ZF_CMD = 3 };

typedef struct {
    uint8_t  ftype, version;
    bool     secured, ack_req, ie_present;
    bool     has_pan;  uint16_t pan;
    uint8_t  src_mode;
    uint16_t src_short;
    uint8_t  src_ext[8];
    zkind_t  kind;
    const char *why;

    bool     assoc_permit;
    bool     has_ext_pan; uint8_t ext_pan[8];
    char     name[17];
} zframe_t;

bool zparse(const uint8_t *psdu, unsigned len, zframe_t *f);

const char *zkind_name(zkind_t k);
