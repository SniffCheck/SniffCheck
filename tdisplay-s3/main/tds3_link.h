#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "cluster_proto.h"

esp_err_t tds3_link_init(void);

int tds3_link_scan(uint8_t *first);

esp_err_t tds3_link_attach(uint8_t addr);

esp_err_t tds3_link_status(cl_status_t *out);

esp_err_t tds3_link_send_cmd(uint8_t cmd, uint8_t arg);

esp_err_t tds3_link_send_plan(const node_plan_t *plan);

esp_err_t tds3_link_env(const node_env_req_t *req, node_env_rsp_t *rsp);

typedef struct {
    uint32_t seq;
    uint32_t off;
} tds3_link_cursor_t;

esp_err_t tds3_link_pull(tds3_link_cursor_t *cursor, uint8_t *buf, uint32_t cap,
                         uint32_t *out_got, uint32_t *out_ms);
