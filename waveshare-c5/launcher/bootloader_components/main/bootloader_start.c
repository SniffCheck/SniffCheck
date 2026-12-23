
#include <stdbool.h>
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "bootloader_init.h"
#include "bootloader_utility.h"
#include "bootloader_common.h"
#include "bootloader_hooks.h"
#include "soc/reset_reasons.h"

static const char *TAG = "boot";

static int select_partition_number(bootloader_state_t *bs);

void __attribute__((noreturn)) call_start_cpu0(void)
{
    if (bootloader_before_init) bootloader_before_init();
    if (bootloader_init() != ESP_OK) bootloader_reset();
    if (bootloader_after_init) bootloader_after_init();

#ifdef CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP
    bootloader_utility_load_boot_image_from_deep_sleep();
#endif

    bootloader_state_t bs = {0};
    int boot_index = select_partition_number(&bs);
    if (boot_index == INVALID_INDEX) bootloader_reset();

#if CONFIG_SECURE_ENABLE_TEE
    bootloader_utility_load_tee_image(&bs);
#endif
    bootloader_utility_load_boot_image(&bs, boot_index);
}

static bool cold_reset(void)
{
    switch (esp_rom_get_reset_reason(0)) {
    case RESET_REASON_CORE_SW:
    case RESET_REASON_CPU0_SW:
    case RESET_REASON_CORE_DEEP_SLEEP:
        return false;
    default:
        return true;
    }
}

static int select_partition_number(bootloader_state_t *bs)
{
    if (!bootloader_utility_load_partition_table(bs)) {
        ESP_LOGE(TAG, "load partition table error!");
        return INVALID_INDEX;
    }
    int boot_index = bootloader_utility_get_selected_boot_partition(bs);
    if (boot_index == INVALID_INDEX || !cold_reset()) return boot_index;

    if (bs->app_count == 0 || bs->ota[0].offset == 0) return boot_index;
    if (boot_index != 0) ESP_LOGI(TAG, "cold boot: sniffcheck");
    return 0;
}

#if CONFIG_LIBC_NEWLIB
struct _reent *__getreent(void)
{
    return _GLOBAL_REENT;
}
#endif
