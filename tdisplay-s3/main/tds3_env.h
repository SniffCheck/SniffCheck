#pragma once

#include <stdbool.h>
#include <stdint.h>

void tds3_env_open(void);

void tds3_env_known_open(void);
void tds3_env_new_open(void);

bool tds3_env_run_active(void);
int  tds3_env_run_done(void);
int  tds3_env_run_want(void);
