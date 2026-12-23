#include "band.h"
#include <string.h>

void band_init(band_t *b, uint16_t f0, uint16_t res, uint16_t n)
{
    memset(b, 0, sizeof(*b));
    b->f0 = f0; b->res = res; b->n = n > B5_N ? B5_N : n;
    memset(b->live, BAND_DB_MIN, sizeof(b->live));
    memset(b->peak, BAND_DB_MIN, sizeof(b->peak));
    b->floor_db = BAND_DB_MIN;
}

void band_clear_peaks(band_t *b)
{
    memset(b->peak, BAND_DB_MIN, sizeof(b->peak));
    memset(b->busy, 0, sizeof(b->busy));
    b->passes = 0;
}

unsigned band_centres(const band_t *b, unsigned *out, unsigned max)
{

    unsigned n = 0, top = b->f0 + (unsigned)(b->n - 1) * b->res;
    for (unsigned f = b->f0; f <= top + 5 && n < max; f += 10) out[n++] = f;
    return n;
}

static int8_t clamp_db(int cdb)
{
    int db = cdb >= 0 ? (cdb + 50) / 100 : (cdb - 50) / 100;
    return (int8_t)(db < BAND_DB_MIN ? BAND_DB_MIN : db > 20 ? 20 : db);
}

void band_fold(band_t *b, const spec_t *s, unsigned centre_mhz, uint32_t fs_hz)
{
    static int8_t fresh[B5_N];
    static uint8_t hit[B5_N];
    memset(hit, 0, sizeof(hit));
    for (unsigned j = 0; j < SPEC_NFFT; j++) {
        int32_t off = spec_bin_hz(j, fs_hz);
        if (off > -400000 && off < 400000) continue;
        if (off < -BAND_USE_MHZ * 1000000 || off > BAND_USE_MHZ * 1000000) continue;
        int64_t f_khz = (int64_t)centre_mhz * 1000 + off / 1000;
        int64_t rel = f_khz - (int64_t)b->f0 * 1000 + (int64_t)b->res * 500;
        if (rel < 0) continue;
        unsigned idx = (unsigned)(rel / ((int64_t)b->res * 1000));
        if (idx >= b->n) continue;
        int8_t v = clamp_db(s->bin_cdb[j]);
        if (!hit[idx] || v > fresh[idx]) { fresh[idx] = v; hit[idx] = 1; }
    }
    for (unsigned i = 0; i < b->n; i++) {
        if (!hit[i]) continue;
        b->live[i] = fresh[i];
        if (fresh[i] > b->peak[i]) b->peak[i] = fresh[i];
    }
}

void band_end_pass(band_t *b)
{

    int cnt[121] = {0};
    for (unsigned i = 0; i < b->n; i++) cnt[b->live[i] - BAND_DB_MIN]++;
    unsigned half = b->n / 2, acc = 0;
    int med = BAND_DB_MIN;
    for (int v = 0; v <= 120; v++) { acc += cnt[v]; if (acc > half) { med = v + BAND_DB_MIN; break; } }
    b->floor_db = (int8_t)med;
    for (unsigned i = 0; i < b->n; i++)
        if (b->live[i] >= med + BAND_BUSY_DB && b->busy[i] < 0xFFFF) b->busy[i]++;
    if (b->passes < 0xFFFF) b->passes++;
}
