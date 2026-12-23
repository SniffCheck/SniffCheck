
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct canary_assoc_result canary_assoc_result_t;
typedef struct canary_tests_result canary_tests_result_t;
typedef struct canary_disconnect_proof canary_disconnect_proof_t;

typedef enum {
    CANARY_IDLE = 0,
    CANARY_ENTERING,
    CANARY_READY,
    CANARY_ASSOCIATING,
    CANARY_ASSOCIATED,
    CANARY_EXITING,
} canary_state_t;

typedef enum {
    CANARY_END_NONE = 0,
    CANARY_END_USER_CANCEL,
    CANARY_END_DONE,
    CANARY_END_NO_RADIO,
    CANARY_END_TARGET_GONE,
    CANARY_END_TIMEOUT,
    CANARY_END_ERROR,
    CANARY_END_DISABLED,
    CANARY_END_NOT_ELIGIBLE,
    CANARY_END_JOIN_FAILED,
    CANARY_END_WRONG_AP,
} canary_end_t;

typedef struct {
    uint8_t  bssid[6];
    char     ssid[33];
    uint8_t  channel;
    bool     band_5g;
    uint32_t authmode;
} canary_target_t;

bool canary_is_enabled(void);
void canary_set_enabled(bool on);

bool canary_auto_is_enabled(void);
void canary_auto_set_enabled(bool on);

typedef enum {
    CANARY_LAUNCH_AUTO = 0,
    CANARY_LAUNCH_USER,
} canary_launch_t;

typedef enum {
    CANARY_ELIGIBLE = 0,
    CANARY_INELIGIBLE_DISARMED,
    CANARY_INELIGIBLE_NEEDS_PASS,
    CANARY_INELIGIBLE_AUTO_CLOSED,
    CANARY_INELIGIBLE_AUTO_OFF,
    CANARY_INELIGIBLE_NO_TARGET,
} canary_eligibility_t;

canary_eligibility_t canary_eligible(const canary_target_t *t,
                                     canary_launch_t how,
                                     bool have_credential);
const char *canary_eligibility_str(canary_eligibility_t e);

bool canary_target_is_open(const canary_target_t *t);

typedef enum {
    CANARY_PHASE_IDLE = 0,
    CANARY_PHASE_STARTING,
    CANARY_PHASE_VERIFYING,
    CANARY_PHASE_JOINING,
    CANARY_PHASE_ADDRESS,
    CANARY_PHASE_TESTING,
    CANARY_PHASE_DONE,
    CANARY_PHASE_FAILED,
} canary_phase_t;

canary_phase_t canary_phase(void);
const char    *canary_phase_str(canary_phase_t p);

esp_err_t canary_start_async(const canary_target_t *t, canary_launch_t how);
bool      canary_busy(void);

void      canary_phase_seen(void);

void           canary_init(void);
canary_state_t canary_state(void);
canary_end_t   canary_last_end(void);
const char    *canary_end_str(canary_end_t e);
const canary_target_t *canary_target(void);

const canary_target_t *canary_last_target(void);

esp_err_t canary_enter(const canary_target_t *target, canary_launch_t how,
                       uint32_t acquire_ms);

void canary_exit(canary_end_t reason);

esp_err_t canary_associate(uint32_t timeout_ms);

const canary_assoc_result_t *canary_assoc_result(void);

const canary_disconnect_proof_t *canary_disconnect_proof(void);

esp_err_t canary_run_tests(uint32_t timeout_ms);
const canary_tests_result_t *canary_tests_result(void);

esp_err_t canary_set_credential(const char *pass);
bool      canary_has_credential(void);
