set(engine_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../../main")
if("$ENV{SC_PLAT_BOARD}" STREQUAL "cyd")
    set(board_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../../nm-cyd-c5/main")
    idf_component_register(
        SRCS "lcd.c" "sniff.c"
        INCLUDE_DIRS "include" "${board_dir}" "${engine_dir}"
        REQUIRES esp_driver_spi esp_driver_gpio esp_lcd esp_timer esp_hw_support sc_plat
    )
    target_compile_definitions(${COMPONENT_LIB} PUBLIC SC_PLAT_CYD=1)
else()
    set(board_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../wifi-bt/main")
    idf_component_register(
        SRCS "lcd.c" "sniff.c" "${board_dir}/wsc5_board.c"
        INCLUDE_DIRS "include" "${board_dir}" "${engine_dir}"
        REQUIRES esp_driver_spi esp_driver_gpio esp_driver_i2c esp_lcd esp_timer esp_hw_support sc_plat
    )
    target_compile_definitions(${COMPONENT_LIB} PUBLIC SC_BUILD_WSC5=1)
    get_filename_component(src_root "${engine_dir}/.." REALPATH)
    target_compile_options(${COMPONENT_LIB} PRIVATE "-fmacro-prefix-map=${src_root}/=")
endif()
