idf_component_register(
    SRCS "sdr_main.c" "rx.c" "dump.c" "spec.c" "band.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_wifi esp_phy esp_event esp_timer heap
                  esp_driver_usb_serial_jtag esp_hw_support
                  esp_driver_gpio sc_plat sc_plat_lcd)

target_link_options(${COMPONENT_LIB} INTERFACE "-T${CMAKE_CURRENT_LIST_DIR}/dump_guard.ld")
