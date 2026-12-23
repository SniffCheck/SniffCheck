#include "esp_rom_sys.h"
#include "dump.h"
#include <stdbool.h>
#include "esp_timer.h"
#include "heap_memory_layout.h"
#include "soc/soc.h"

#define DUMP_CTRL       0x600a9004u
#define DUMP_MODE       0x600a9008u
#define DUMP_PACK       0x600a9018u
#define DUMP_CLK_EN     0x600a9c04u
#define DUMP_CLK_GATE   0x600a0800u
#define DUMP_SRC_GATE   0x600a20b4u
#define SRAM_OWNER      0x60095004u

#define CTRL_DONE       (1u << 18)
#define CTRL_TRIGGER    (1u << 19)
#define CTRL_ENABLE     (1u << 31)
#define OWNER_FIELD     0x10f00u
#define OWNER_MODEM_B1  0x00200u
#define SOURCE_RAW      15u

#define BANK1_START     0x40820000u
#define BANK1_END       0x40840000u
#define SENTINEL        0xa5a0055au
#define GUARD(j)        (0x5a5aa5a5u ^ (j))
#define GUARD_WORDS     4u
#define TIMEOUT_US      20000

SOC_RESERVE_MEMORY_REGION(BANK1_START, BANK1_END, sc_rf_dump);

static volatile uint32_t *const s_words = (volatile uint32_t *)BANK1_START;

uint32_t dump_rate_hz(dump_rate_t r)
{
    static const uint32_t hz[] = { 80000000, 40000000, 20000000, 10000000, 8000000, 4000000 };
    return (unsigned)r < sizeof(hz) / sizeof(hz[0]) ? hz[r] : 0;
}

static inline void fence_owner(void)
{
    __asm__ volatile("fence rw,rw" ::: "memory");
    (void)REG_READ(SRAM_OWNER);
}

static void source_gate_once(void)
{
    static bool checked;
    if (checked) return;
    if (REG_READ(DUMP_SRC_GATE) & 1u) REG_CLR_BIT(DUMP_SRC_GATE, 1u);
    checked = true;
}

static uint32_t s_boot_owner, s_boot_clk_en, s_boot_clk_gate, s_boot_mode, s_boot_pack;
static bool     s_snap;

void dump_snapshot(void)
{
    if (s_snap) return;
    s_boot_owner = REG_READ(SRAM_OWNER);
    s_boot_clk_en = REG_READ(DUMP_CLK_EN);
    s_boot_clk_gate = REG_READ(DUMP_CLK_GATE);
    s_boot_mode = REG_READ(DUMP_MODE);
    s_boot_pack = REG_READ(DUMP_PACK);
    s_snap = true;
}

void dump_shutdown(void)
{
    if (!s_snap) return;
    uint32_t owner = REG_READ(SRAM_OWNER), en = REG_READ(DUMP_CLK_EN), gate = REG_READ(DUMP_CLK_GATE);
    REG_WRITE(DUMP_CTRL, 0);
    REG_WRITE(DUMP_PACK, s_boot_pack);
    REG_WRITE(DUMP_MODE, s_boot_mode & ~0x1ffffu);
    REG_WRITE(SRAM_OWNER, s_boot_owner);
    fence_owner();
    REG_WRITE(DUMP_CLK_GATE, s_boot_clk_gate);
    REG_WRITE(DUMP_CLK_EN, s_boot_clk_en);
    esp_rom_printf("DUMP shutdown owner %08x->%08x clk_en %08x->%08x gate %08x->%08x\n",
                   (unsigned)owner, (unsigned)s_boot_owner, (unsigned)en, (unsigned)s_boot_clk_en,
                   (unsigned)gate, (unsigned)s_boot_clk_gate);
}

dump_err_t dump_capture(unsigned n, dump_rate_t rate, const uint32_t **out, uint32_t *elapsed_us)
{
    if (n < 16 || n > DUMP_MAX_SAMPLES || (unsigned)rate > DUMP_4MSPS) return DUMP_BAD_ARGS;

    for (unsigned j = 0; j < n; j++) s_words[j] = SENTINEL;
    for (unsigned j = 0; j < GUARD_WORDS; j++) s_words[n + j] = GUARD(j);

    uint32_t owner = REG_READ(SRAM_OWNER);
    REG_WRITE(DUMP_CTRL, 0);
    REG_WRITE(DUMP_MODE, (REG_READ(DUMP_MODE) & ~0x00e00000u) | ((unsigned)rate << 21));

    REG_WRITE(DUMP_CLK_EN, 0xffffffffu);
    REG_SET_BIT(DUMP_CLK_GATE, 1u << 2);
    REG_WRITE(DUMP_CTRL, n & 0x1ffffu);

    REG_WRITE(DUMP_PACK, (REG_READ(DUMP_PACK) & ~0x00ffffffu) | 24u | (25u << 6) | (26u << 12) | (27u << 18));
    REG_SET_BIT(DUMP_PACK, 1u << 24);
    REG_WRITE(SRAM_OWNER, (owner & ~OWNER_FIELD) | OWNER_MODEM_B1);
    fence_owner();
    source_gate_once();
    REG_WRITE(DUMP_MODE, (REG_READ(DUMP_MODE) & ~0x001e0000u) | (SOURCE_RAW << 17));

    int64_t t0 = esp_timer_get_time();
    REG_SET_BIT(DUMP_CTRL, CTRL_ENABLE);
    REG_SET_BIT(DUMP_CTRL, CTRL_TRIGGER);
    REG_CLR_BIT(DUMP_CTRL, CTRL_TRIGGER);
    while (!(REG_READ(DUMP_CTRL) & CTRL_DONE) && esp_timer_get_time() - t0 < TIMEOUT_US) {}
    bool done = (REG_READ(DUMP_CTRL) & CTRL_DONE) != 0;
    if (elapsed_us) *elapsed_us = (uint32_t)(esp_timer_get_time() - t0);

    REG_CLR_BIT(DUMP_CTRL, CTRL_ENABLE);
    REG_WRITE(DUMP_CTRL, 0);
    REG_WRITE(SRAM_OWNER, owner);
    fence_owner();

    if (!done) return DUMP_TIMEOUT;
    for (unsigned j = 0; j < n; j++) if (s_words[j] == SENTINEL) return DUMP_TIMEOUT;
    for (unsigned j = 0; j < GUARD_WORDS; j++) if (s_words[n + j] != GUARD(j)) return DUMP_OVERRUN;
    *out = (const uint32_t *)s_words;
    return DUMP_OK;
}

const char *dump_err_str(dump_err_t e)
{
    switch (e) {
    case DUMP_OK:       return "ok";
    case DUMP_TIMEOUT:  return "timeout";
    case DUMP_OVERRUN:  return "overrun";
    case DUMP_BAD_ARGS: return "bad_args";
    }
    return "?";
}
