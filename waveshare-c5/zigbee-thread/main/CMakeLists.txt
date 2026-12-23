idf_component_register(
    SRCS "ieee154_main.c" "zparse.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES ieee802154 hal esp_driver_gpio esp_driver_usb_serial_jtag esp_timer
                  sc_plat sc_plat_lcd
)
