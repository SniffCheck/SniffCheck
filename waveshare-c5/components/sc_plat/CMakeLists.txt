idf_component_register(SRCS "sc_plat.c"
                       INCLUDE_DIRS "include"
                       REQUIRES nvs_flash app_update esp_partition esp_system esp_hw_support hal riscv esp_rom esp_app_format esp_driver_gpio soc)
