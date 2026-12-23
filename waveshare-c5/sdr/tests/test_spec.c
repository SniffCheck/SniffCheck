
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include "../main/spec.h"
#include "../main/dump.h"

static uint32_t w[16384];
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL " __VA_ARGS__); printf("\n"); } } while (0)

static uint32_t word(int i, int q) { return ((uint32_t)i & 0x3ff) | (((uint32_t)(-q) & 0x3ff) << 10) | 0xabc00000u; }

static double gauss(void) { double u = (rand() + 1.0) / (RAND_MAX + 2.0), v = rand() / (RAND_MAX + 1.0); return sqrt(-2 * log(u)) * cos(2 * M_PI * v); }

static void make(unsigned n, double amp, double f_over_fs, double noise, int dci, int dcq)
{
    for (unsigned j = 0; j < n; j++) {
        double ph = 2 * M_PI * f_over_fs * j;
        int i = (int)lrint(amp * cos(ph) + noise * gauss()) + dci;
        int q = (int)lrint(amp * sin(ph) + noise * gauss()) + dcq;
        i = i > 511 ? 511 : i < -512 ? -512 : i;
        q = q > 511 ? 511 : q < -512 ? -512 : q;
        w[j] = word(i, q);
    }
}

int main(void)
{
    spec_t s; uint16_t pk[5];
    const uint32_t fs = 40000000;
    spec_init();

    CHECK(dump_i(word(-512, 0)) == -512 && dump_i(word(511, 0)) == 511, "dump_i sign");
    CHECK(dump_q(word(0, 300)) == 300 && dump_q(word(0, -300)) == -300, "dump_q orientation");

    make(4096, 256, 40.0 / SPEC_NFFT, 0, 0, 0);
    spec_compute(w, 4096, &s);
    unsigned np = spec_peaks(&s, 5, 600, pk);
    CHECK(np >= 1 && pk[0] == SPEC_NFFT / 2 + 40, "tone bin %u want %u", np ? pk[0] : 0, SPEC_NFFT / 2 + 40);
    CHECK(np >= 1 && abs(spec_bin_hz(pk[0], fs) - 6250000) < 1, "tone hz %ld", (long)(np ? spec_bin_hz(pk[0], fs) : 0));
    CHECK(np >= 1 && abs(s.bin_cdb[pk[0]] - (-602)) < 30, "tone level %d cdB want -602", np ? s.bin_cdb[pk[0]] : 0);
    CHECK(abs(s.total_cdb - (-602)) < 30, "time-domain power %d want -602", s.total_cdb);

    make(4096, 256, -25.0 / SPEC_NFFT, 0, 0, 0);
    spec_compute(w, 4096, &s); np = spec_peaks(&s, 1, 600, pk);
    CHECK(np == 1 && pk[0] == SPEC_NFFT / 2 - 25, "negative tone bin %u", np ? pk[0] : 0);

    srand(1);
    make(4096, 0, 0, 4, 0, 0);
    spec_compute(w, 4096, &s);
    double want = 10 * log10(2 * 16.0 * (3.0 / 8.0) / SPEC_NFFT / (256.0 * 256.0)) * 100;

    CHECK(s.floor_cdb > -11000 && fabs(s.floor_cdb - want) < 150, "noise floor %d cdB want ~%.0f", s.floor_cdb, want);
    CHECK(spec_peaks(&s, 5, 600, pk) == 0, "noise produced peaks");

    make(4096, 100, 10.0 / SPEC_NFFT, 2, 37, -21);
    spec_compute(w, 4096, &s); np = spec_peaks(&s, 5, 600, pk);
    CHECK(abs(s.dc_i - 37) <= 1 && abs(s.dc_q + 21) <= 1, "dc %d %d", s.dc_i, s.dc_q);
    CHECK(np >= 1 && pk[0] == SPEC_NFFT / 2 + 10, "strongest peak not the tone (np=%u)", np);
    for (unsigned j = 0; j < np; j++)
        CHECK(abs((int)pk[j] - (int)(SPEC_NFFT / 2)) > 2, "peak at DC bin %u", pk[j]);
    CHECK(s.bin_cdb[SPEC_NFFT / 2] < s.floor_cdb + 600, "DC offset survived removal (%d vs floor %d)",
          s.bin_cdb[SPEC_NFFT / 2], s.floor_cdb);

    make(4096, 700, 3.0 / SPEC_NFFT, 0, 0, 0);
    spec_compute(w, 4096, &s);
    CHECK(s.clipped > 1000, "clipping not counted (%u)", s.clipped);

    printf(fails ? "%d FAILED\n" : "spec: all checks passed\n", fails);
    return fails != 0;
}
