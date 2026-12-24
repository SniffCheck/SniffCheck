#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t sc_plat_init(void);

bool      sc_plat_autoboot(char *label, size_t n);
esp_err_t sc_plat_set_autoboot(const char *label);

esp_err_t sc_plat_switch_to(const char *label);

void      sc_plat_to_launcher(void);

typedef struct { int16_t x; int8_t dir; uint8_t frame, lane, lane_n; } sc_dog_t;
void      sc_plat_screen_keep(const sc_dog_t *dog, int pin_bl, int pin_cs);
bool      sc_plat_screen_kept(sc_dog_t *dog);
void      sc_plat_screen_release(int pin);

#define SC_SURVEY_MAX      6
#define SC_SURVEY_TRIES    2
#define SC_SURVEY_RES_MAX  3072

typedef struct {
    uint32_t id;
    uint8_t  n, cur;
    uint8_t  tries[SC_SURVEY_MAX];
    uint8_t  skipped[SC_SURVEY_MAX];
    char     stage[SC_SURVEY_MAX][17];
    char     env[24];
    uint8_t  action;
    uint8_t  _r[3];
} sc_survey_t;

enum {
    SC_SURVEY_ACT_REPORT = 0,
    SC_SURVEY_ACT_ADV    = 1,
    SC_SURVEY_ACT_LEARN_WALK = 2,
    SC_SURVEY_ACT_LEARN_STAY = 3,
};

bool      sc_plat_survey_get(sc_survey_t *s);

esp_err_t sc_plat_survey_start(const char *const *stages, uint8_t n, const char *env);
esp_err_t sc_plat_survey_start_act(const char *const *stages, uint8_t n, const char *env, uint8_t action);

int       sc_plat_survey_begin(const char *me);

esp_err_t sc_plat_survey_finish(int idx, const void *res, size_t len);

esp_err_t sc_plat_survey_result(int idx, void *buf, size_t *len);

void      sc_plat_survey_close(void);
