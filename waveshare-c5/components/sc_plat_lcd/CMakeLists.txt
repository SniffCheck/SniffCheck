set(board_dir  "${CMAKE_CURRENT_SOURCE_DIR}/../../../sniffcheck-wsc5/main")
set(engine_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../../main")
idf_component_register(
    SRCS "lcd.c" "sniff.c" "${board_dir}/wsc5_board.c"
    INCLUDE_DIRS "include" "${board_dir}" "${engine_dir}"
    REQUIRES esp_driver_spi esp_driver_gpio esp_driver_i2c esp_lcd esp_timer esp_hw_support sc_plat
)
target_compile_definitions(${COMPONENT_LIB} PUBLIC SC_BUILD_WSC5=1)
