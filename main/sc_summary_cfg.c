#include "sc_summary_cfg.h"
#include "sc_nvs.h"

#include <string.h>

#ifndef SC_SUMMARY_CFG_HOSTTEST
#include "nvs.h"
#include "esp_log.h"
static const char *TAG = "sc_sumcfg";
#define CFG_NS   "sccfg"
#define CFG_KEY  "sumblocks"
#endif

#define CFG_VERSION  1

typedef struct __attribute__((packed)) {
    uint8_t  version;
    uint16_t enabled;
    uint8_t  order[SUM_BLOCK_MAX];
} sum_cfg_blob_t;

static sum_cfg_blob_t s_cfg;

static void set_defaults(void)
{
    s_cfg.version = CFG_VERSION;
    s_cfg.enabled = (uint16_t)((1u << SUM_BLOCK_MAX) - 1u);
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++) s_cfg.order[i] = i;
}

static bool order_is_permutation(const sum_cfg_blob_t *b)
{
    uint16_t seen = 0;
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++) {
        if (b->order[i] >= SUM_BLOCK_MAX) return false;
        uint16_t bit = (uint16_t)(1u << b->order[i]);
        if (seen & bit) return false;
        seen |= bit;
    }
    return true;
}

#ifndef SC_SUMMARY_CFG_HOSTTEST
static void cfg_save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_blob(h, CFG_KEY, &s_cfg, sizeof(s_cfg));
    nvs_commit(h);
    nvs_close(h);
}

static void cfg_load(void)
{
    set_defaults();

    nvs_handle_t h;
    if (sc_nvs_open(CFG_NS, NVS_READONLY, &h) != ESP_OK) return;

    sum_cfg_blob_t got;
    size_t len = sizeof(got);
    esp_err_t r = nvs_get_blob(h, CFG_KEY, &got, &len);
    nvs_close(h);

    if (r != ESP_OK || len != sizeof(got)) return;
    if (got.version != CFG_VERSION) {
        ESP_LOGW(TAG, "summary config v%u ignored (want v%u) — defaults",
                 (unsigned)got.version, (unsigned)CFG_VERSION);
        return;
    }
    if (!order_is_permutation(&got)) {
        ESP_LOGW(TAG, "summary config order is not a permutation — defaults");
        return;
    }
    s_cfg = got;
    ESP_LOGI(TAG, "summary config: %u of %u blocks shown",
             (unsigned)sc_summary_cfg_shown(), SUM_BLOCK_MAX);
}
#else
void sc_summary_cfg_test_save(void);
void sc_summary_cfg_test_load(void);
#define cfg_save sc_summary_cfg_test_save
#define cfg_load sc_summary_cfg_test_load

void *sc_summary_cfg_test_blob(size_t *sz);
void *sc_summary_cfg_test_blob(size_t *sz)
{
    if (sz) *sz = sizeof(s_cfg);
    return &s_cfg;
}
bool sc_summary_cfg_test_order_ok(void);
bool sc_summary_cfg_test_order_ok(void) { return order_is_permutation(&s_cfg); }
void sc_summary_cfg_test_defaults(void);
void sc_summary_cfg_test_defaults(void) { set_defaults(); }
#endif

void sc_summary_cfg_init(void)
{
    cfg_load();
}

bool sc_summary_cfg_enabled(uint8_t block)
{

    if (block >= SUM_BLOCK_MAX) return true;
    return (s_cfg.enabled & (uint16_t)(1u << block)) != 0;
}

uint8_t sc_summary_cfg_shown(void)
{
    uint8_t n = 0;
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++)
        if (sc_summary_cfg_enabled(i)) n++;
    return n;
}

uint8_t sc_summary_cfg_hidden(void)
{
    return (uint8_t)(SUM_BLOCK_MAX - sc_summary_cfg_shown());
}

uint8_t sc_summary_cfg_order_at(uint8_t pos)
{
    if (pos >= SUM_BLOCK_MAX) return SUM_BLOCK_MAX;
    return s_cfg.order[pos];
}

uint8_t sc_summary_cfg_at(uint8_t slot)
{
    uint8_t n = 0;
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++) {
        uint8_t b = s_cfg.order[i];
        if (!sc_summary_cfg_enabled(b)) continue;
        if (n == slot) return b;
        n++;
    }
    return SUM_BLOCK_MAX;
}

uint8_t sc_summary_cfg_hidden_at(uint8_t n)
{
    uint8_t k = 0;
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++) {
        uint8_t b = s_cfg.order[i];
        if (sc_summary_cfg_enabled(b)) continue;
        if (k == n) return b;
        k++;
    }
    return SUM_BLOCK_MAX;
}

bool sc_summary_cfg_is_default(void)
{
    if (s_cfg.enabled != (uint16_t)((1u << SUM_BLOCK_MAX) - 1u)) return false;
    for (uint8_t i = 0; i < SUM_BLOCK_MAX; i++)
        if (s_cfg.order[i] != i) return false;
    return true;
}

void sc_summary_cfg_set_enabled(uint8_t block, bool on)
{
    if (block >= SUM_BLOCK_MAX) return;
    uint16_t bit = (uint16_t)(1u << block);
    uint16_t was = s_cfg.enabled;
    if (on) s_cfg.enabled |= bit;
    else    s_cfg.enabled &= (uint16_t)~bit;
    if (s_cfg.enabled != was) cfg_save();
}

void sc_summary_cfg_toggle(uint8_t block)
{
    sc_summary_cfg_set_enabled(block, !sc_summary_cfg_enabled(block));
}

bool sc_summary_cfg_move_up(uint8_t pos)
{
    if (pos == 0 || pos >= SUM_BLOCK_MAX) return false;
    uint8_t tmp = s_cfg.order[pos - 1];
    s_cfg.order[pos - 1] = s_cfg.order[pos];
    s_cfg.order[pos] = tmp;
    cfg_save();
    return true;
}

void sc_summary_cfg_reset(void)
{
    set_defaults();
    cfg_save();
}
