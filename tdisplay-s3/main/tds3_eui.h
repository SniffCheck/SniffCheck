#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

void tds3_eui_init(void);

bool tds3_eui_ready(void);

const char *tds3_eui_vendor(const uint8_t mac[6]);

const char *tds3_eui_company(uint16_t cid);

const char *tds3_eui_appearance(uint16_t appearance);

void tds3_eui_fill(char *dst, size_t dst_sz, const char *from_node,
                   const uint8_t mac[6], uint16_t company_id);
