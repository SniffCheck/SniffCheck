#include <stdio.h>
#include <string.h>
#include "../main/band.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __func__, __LINE__, #c); fails++; } } while (0)

static void make(spec_t *s, double offset_mhz, int db)
{
    memset(s, 0, sizeof(*s));
    for (unsigned j = 0; j < SPEC_NFFT; j++) s->bin_cdb[j] = -5000;
    if (db > -100) {
        int j = (int)(SPEC_NFFT / 2 + offset_mhz * SPEC_NFFT / 40.0 + 0.5);
        s->bin_cdb[j] = (int16_t)(db * 100);
    }
}

static void tone_lands_in_its_cell(void)
{
    band_t b; spec_t s;
    band_init(&b, B24_F0, B24_RES, B24_N);
    make(&s, 7.0, -10);
    band_fold(&b, &s, 2430, 40000000);
    CHECK(b.peak[37] == -10);
    CHECK(b.peak[36] == -50 && b.peak[38] == -50);
    CHECK(b.peak[10] == BAND_DB_MIN);
}

static void edges_and_dc_ignored(void)
{
    band_t b; spec_t s;
    band_init(&b, B24_F0, B24_RES, B24_N);
    make(&s, 15.0, -5);
    band_fold(&b, &s, 2450, 40000000);
    CHECK(b.peak[65] == BAND_DB_MIN);
    make(&s, 0.0, -5);
    band_fold(&b, &s, 2450, 40000000);
    CHECK(b.peak[50] != -5);
}

static void pass_covers_band_and_busy_counts(void)
{
    band_t b; spec_t s; unsigned c[96];
    band_init(&b, B5_F0, B5_RES, B5_N);
    unsigned n = band_centres(&b, c, 96);
    CHECK(c[0] == 5150 && c[n - 1] >= 5850 - 10);
    for (int pass = 0; pass < 3; pass++) {
        for (unsigned k = 0; k < n; k++) {
            make(&s, 5180.0 - c[k], (c[k] >= 5170 && c[k] <= 5190 && pass < 2) ? -20 : -101);
            band_fold(&b, &s, c[k], 40000000);
        }
        band_end_pass(&b);
    }
    int none = 0;
    for (unsigned i = 0; i < b.n; i++) if (b.live[i] == BAND_DB_MIN) none++;
    CHECK(none == 0);
    CHECK(b.floor_db == -50 && b.passes == 3);
    CHECK(b.peak[(5180 - 5150 + 2) / 4] == -20);
    CHECK(b.busy[(5180 - 5150 + 2) / 4] == 2);
    CHECK(b.busy[100] == 0);
}

int main(void)
{
    tone_lands_in_its_cell(); edges_and_dc_ignored(); pass_covers_band_and_busy_counts();
    printf(fails ? "%d FAILED\n" : "all band tests pass\n", fails);
    return fails != 0;
}
