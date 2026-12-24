#pragma once

#include <stdbool.h>

void sniff_begin(const char *subject, const char *note);

void sniff_keep(void);

void sniff_subject(const char *subject);
void sniff_note(const char *note);

void sniff_tick(void);
