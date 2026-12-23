
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "analyzer.h"
#include "canary.h"

#define CANARY_SCHED_COOLDOWN_MIN   30u
#define CANARY_SCHED_MAX_PER_BOOT   8u
#define CANARY_SCHED_TRACKED        24u

void canary_sched_init(void);

bool canary_sched_would_pick(const ap_score_t *scores, uint16_t count,
                             canary_target_t *out);

bool canary_sched_after_scan(const ap_score_t *scores, uint16_t count);

uint16_t canary_sched_runs(void);
uint16_t canary_sched_remaining(void);

const char *canary_sched_last_note(void);

void canary_sched_reset(void);
