idf_component_register(
    SRCS "launcher_main.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_driver_gpio esp_driver_usb_serial_jtag app_update esp_partition
                  esp_timer spi_flash nvs_flash sc_plat sc_plat_lcd
)
