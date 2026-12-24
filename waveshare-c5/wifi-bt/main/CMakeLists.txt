
set(engine_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../../main")

if(WSC5_BRINGUP)

    idf_component_register(
        SRCS "wsc5_bringup.c" "wsc5_board.c"
        INCLUDE_DIRS "." "${engine_dir}"
        PRIV_REQUIRES
            esp_driver_spi
            esp_driver_gpio
            esp_driver_i2c
            esp_driver_sdspi
            sdmmc
            fatfs
            esp_lcd
    )

    target_compile_definitions(${COMPONENT_LIB} PUBLIC SC_BUILD_WSC5=1)

else()

    set(engine_srcs
        "${engine_dir}/app_main.c"
        "${engine_dir}/ui_activity.c"
        "${engine_dir}/display.c"
        "${engine_dir}/usb_console.c"
        "${engine_dir}/wifi_scanner.c"
        "${engine_dir}/wifi_owner.c"
        "${engine_dir}/canary.c"
        "${engine_dir}/canary_hygiene.c"
        "${engine_dir}/canary_assoc.c"
        "${engine_dir}/canary_sched.c"
        "${engine_dir}/canary_keypad.c"
        "${engine_dir}/canary_tests.c"
        "${engine_dir}/canary_seen.c"
        "${engine_dir}/eui_db.c"
        "${engine_dir}/frame_parser.c"
        "${engine_dir}/wifi_sniffer.c"
        "${engine_dir}/analyzer.c"
        "${engine_dir}/infra_cluster.c"
        "${engine_dir}/wifi_mesh.c"
        "${engine_dir}/sc_gps.c"
        "${engine_dir}/sc_batt.c"
        "${engine_dir}/physical_device_cluster.c"
        "${engine_dir}/ble_scanner.c"
        "${engine_dir}/ble_advise.c"
        "${engine_dir}/drone_rid.c"
        "${engine_dir}/apple_continuity.c"
        "${engine_dir}/probe_req_log.c"
        "${engine_dir}/pii.c"
        "${engine_dir}/svc_data.c"
        "${engine_dir}/ble_rotation.c"
        "${engine_dir}/sc_motion.c"
        "${engine_dir}/sc_tour.c"
        "${engine_dir}/sc_nvs.c"
        "${engine_dir}/sc_summary_cfg.c"
        "${engine_dir}/probe_frame_ring.c"
        "${engine_dir}/ble_adv_ring.c"
        "${engine_dir}/flock_detect.c"
        "${engine_dir}/public_safety_detect.c"
        "${engine_dir}/medical_responder_detect.c"
        "${engine_dir}/sta_tracker.c"
        "${engine_dir}/wifi_csi_probe.c"
        "${engine_dir}/pcap_capture.c"
        "${engine_dir}/seq_analyzer.c"
        "${engine_dir}/ie_signature.c"
        "${engine_dir}/anqp_analyzer.c"
        "${engine_dir}/vetter.c"
        "${engine_dir}/capture_ring.c"
        "${engine_dir}/sc_icons.c"
        "${engine_dir}/sc_views.c"
        "${engine_dir}/sc_privacy.c"
        "${engine_dir}/sc_env_cluster.c"
        "${engine_dir}/sc_compare.c"
        "${engine_dir}/sc_summary.c"
        "${engine_dir}/session_replay.c"
        "${engine_dir}/sc_adv_ui.c"
        "${engine_dir}/sc_adv_pages.c"
        "${engine_dir}/sd_store.c"
        "${engine_dir}/env_learn.c"
        "${engine_dir}/device_identity.c"
        "${engine_dir}/passive_correlation.c"
        "${engine_dir}/tracker_sound.c"
        "${engine_dir}/action_sched.c"
        "${engine_dir}/driver_dult.c"
        "${engine_dir}/threat_rules.c"
        "${engine_dir}/capture_writer.c"
        "${engine_dir}/download_mode.c"
        "${engine_dir}/download_http.c"
        "${engine_dir}/viewer_gz.c"
        "${engine_dir}/self_test.c"
        "${engine_dir}/virtual_pup.c"
        "${engine_dir}/virtual_pup_walk.c"
        "${engine_dir}/pup_trophy.c"
    )

    set(platform_srcs
        "wsc5_led.c"
        "wsc5_touch.c"
        "wsc5_board.c"
        "wsc5_survey.c"
    )

    idf_component_register(
        SRCS ${engine_srcs} ${platform_srcs}
        INCLUDE_DIRS "." "${engine_dir}"
        PRIV_REQUIRES
            esp_driver_spi
            esp_driver_sdspi
            sdmmc
            fatfs
            esp_driver_gpio
            esp_driver_ledc
            esp_driver_i2c
            esp_lcd
            nvs_flash
            esp_wifi
            esp_event
            esp_netif
            esp_http_server
            esp_partition
            spi_flash
            esp_psram
            bt
            lwip
            mbedtls
            esp_timer
            esp_hw_support
            opendroneid
            esp_http_client
            esp-tls
            app_update
            sc_plat
    )

    target_compile_definitions(${COMPONENT_LIB} PUBLIC SC_BUILD_WSC5=1)
    get_filename_component(src_root "${engine_dir}/.." REALPATH)
    target_compile_options(${COMPONENT_LIB} PRIVATE "-fmacro-prefix-map=${src_root}/=")

    set(VIEWER_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/viewer_gen")
    set(VIEWER_SRC     "${engine_dir}/../tools/capture_viewer/index.html")
    set(VIEWER_GEN
        "${VIEWER_GEN_DIR}/viewer_head.deflate"
        "${VIEWER_GEN_DIR}/viewer_tail.deflate"
        "${VIEWER_GEN_DIR}/viewer_gz_meta.h")

    add_custom_command(
        OUTPUT ${VIEWER_GEN}
        COMMAND ${CMAKE_COMMAND} -E env python3
                "${engine_dir}/../tools/gen_viewer_gz.py"
                "${VIEWER_SRC}" "${VIEWER_GEN_DIR}"
        DEPENDS "${VIEWER_SRC}"
                "${engine_dir}/../tools/gen_viewer_gz.py"
        COMMENT "Pre-compressing capture viewer (gzip, split at data island)"
        VERBATIM)

    add_custom_target(viewer_gz_gen DEPENDS ${VIEWER_GEN})
    add_dependencies(${COMPONENT_LIB} viewer_gz_gen)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${VIEWER_GEN_DIR}")

    target_add_binary_data(${COMPONENT_LIB}
        "${VIEWER_GEN_DIR}/viewer_head.deflate" BINARY
        RENAME_TO viewer_head_deflate)
    target_add_binary_data(${COMPONENT_LIB}
        "${VIEWER_GEN_DIR}/viewer_tail.deflate" BINARY
        RENAME_TO viewer_tail_deflate)

    target_add_binary_data(${COMPONENT_LIB}
        "${engine_dir}/webap_logo.png" BINARY
        RENAME_TO webap_logo_png)
    target_add_binary_data(${COMPONENT_LIB}
        "${engine_dir}/webap_favicon.png" BINARY
        RENAME_TO webap_favicon_png)
    target_add_binary_data(${COMPONENT_LIB}
        "${engine_dir}/webap_pup.png" BINARY
        RENAME_TO webap_pup_png)

endif()
