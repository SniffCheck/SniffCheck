#pragma once

#include <stdbool.h>
#include <stdint.h>

#define WMESH_MAX        8
#define WMESH_NODE_MAX   8
#define WMESH_BSS_MAX    6

enum { WMESH_SYSTEM = 0, WMESH_LIKELY = 1, WMESH_CONFIRMED = 2 };

#define WMESH_EV_MULTIAP   0x01
#define WMESH_EV_80211S    0x02
#define WMESH_EV_NODES     0x04
#define WMESH_EV_HIDDEN    0x08
#define WMESH_EV_FT        0x10
#define WMESH_EV_CHANNELS  0x20
#define WMESH_EV_BACKHAUL  0x40

enum { WMESH_ROLE_CLIENTS = 0, WMESH_ROLE_BACKHAUL, WMESH_ROLE_HIDDEN, WMESH_ROLE_BOTH };

typedef struct {
    uint8_t bssid[6];
    char    ssid[33];
    uint8_t ch;
    int8_t  rssi;
    uint8_t role;
    uint8_t multiap_ext;
} wmesh_bss_t;

typedef struct {
    uint8_t     n_bss;
    wmesh_bss_t bss[WMESH_BSS_MAX];
    int8_t      rssi;
} wmesh_node_t;

typedef struct {
    char         ssid[33];
    char         mesh_id[33];
    const char  *vendor;
    uint8_t      oui[3];
    uint8_t      level;
    uint8_t      evidence;
    uint8_t      profile;
    uint8_t      peerings;
    int8_t       rssi;
    uint8_t      n_bss;
    uint8_t      n_nodes;
    wmesh_node_t node[WMESH_NODE_MAX];
} wmesh_t;

void wifi_mesh_build(void);
unsigned wifi_mesh_count(void);
const wmesh_t *wifi_mesh_at(unsigned i);

const char *wifi_mesh_level_name(uint8_t level);
const char *wifi_mesh_role_name(uint8_t role);
