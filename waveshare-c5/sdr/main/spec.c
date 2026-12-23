#include "spec.h"
#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "dump.h"

#define LOG2N    8u
#define FULLSCALE 512.0f
#define DC_GUARD  2u
#define INPUT_SHIFT 8u

static int16_t s_cos[SPEC_NFFT / 2], s_sin[SPEC_NFFT / 2];
static int16_t s_win[SPEC_NFFT];
static uint8_t s_rev[SPEC_NFFT];
static float   s_ref;
static int32_t s_re[SPEC_NFFT], s_im[SPEC_NFFT];
static uint64_t s_acc[SPEC_NFFT];

void spec_init(void)
{
    const float pi = 3.14159265358979f;
    for (unsigned k = 0; k < SPEC_NFFT / 2; k++) {
        s_cos[k] = (int16_t)lrintf(32767.0f * cosf(2 * pi * k / SPEC_NFFT));
        s_sin[k] = (int16_t)lrintf(-32767.0f * sinf(2 * pi * k / SPEC_NFFT));
    }
    for (unsigned k = 0; k < SPEC_NFFT; k++) {
        s_win[k] = (int16_t)lrintf(32767.0f * 0.5f * (1.0f - cosf(2 * pi * k / SPEC_NFFT)));
        unsigned r = 0;
        for (unsigned b = 0; b < LOG2N; b++) if (k & (1u << b)) r |= 1u << (LOG2N - 1 - b);
        s_rev[k] = (uint8_t)r;
    }

    const float a = FULLSCALE * 0.5f * (float)(1u << INPUT_SHIFT);
    s_ref = a * a;
}

static void fft(void)
{
    for (unsigned half = 1, step = SPEC_NFFT / 2; half < SPEC_NFFT; half <<= 1, step >>= 1) {
        for (unsigned j = 0; j < SPEC_NFFT; j += 2 * half) {
            for (unsigned k = 0; k < half; k++) {
                int32_t c = s_cos[k * step], s = s_sin[k * step];
                int32_t *ar = &s_re[j + k], *ai = &s_im[j + k];
                int32_t *br = &s_re[j + k + half], *bi = &s_im[j + k + half];
                int32_t tr = (int32_t)(((int64_t)*br * c - (int64_t)*bi * s) >> 15);
                int32_t ti = (int32_t)(((int64_t)*br * s + (int64_t)*bi * c) >> 15);
                *br = (*ar - tr) >> 1; *bi = (*ai - ti) >> 1;
                *ar = (*ar + tr) >> 1; *ai = (*ai + ti) >> 1;
            }
        }
    }
}

static int16_t cdb(float p)
{
    if (p <= 1e-12f) return -12000;
    float v = 1000.0f * log10f(p);
    return (int16_t)(v < -12000 ? -12000 : v > 3000 ? 3000 : v);
}

static int cmp_i16(const void *a, const void *b)
{
    return *(const int16_t *)a - *(const int16_t *)b;
}

void spec_compute(const uint32_t *w, unsigned n, spec_t *out)
{
    memset(out, 0, sizeof(*out));
    int64_t si = 0, sq = 0;
    for (unsigned j = 0; j < n; j++) {
        int i = dump_i(w[j]), q = dump_q(w[j]);
        si += i; sq += q;
        if (i <= -512 || i >= 511 || q <= -511 || q >= 511) out->clipped++;
    }
    int32_t mi = n ? (int32_t)(si / (int64_t)n) : 0, mq = n ? (int32_t)(sq / (int64_t)n) : 0;
    out->dc_i = (int16_t)mi; out->dc_q = (int16_t)mq;

    uint64_t ptot = 0;
    for (unsigned j = 0; j < n; j++) {
        int32_t i = dump_i(w[j]) - mi, q = dump_q(w[j]) - mq;
        ptot += (uint64_t)(i * i + q * q);
    }
    out->total_cdb = cdb(n ? (float)ptot / n / (FULLSCALE * FULLSCALE) : 0);

    memset(s_acc, 0, sizeof(s_acc));
    unsigned blocks = n / SPEC_NFFT;
    for (unsigned b = 0; b < blocks; b++) {
        const uint32_t *blk = w + b * SPEC_NFFT;
        for (unsigned k = 0; k < SPEC_NFFT; k++) {
            unsigned r = s_rev[k];
            s_re[r] = ((dump_i(blk[k]) - mi) * s_win[k]) >> (15 - INPUT_SHIFT);
            s_im[r] = ((dump_q(blk[k]) - mq) * s_win[k]) >> (15 - INPUT_SHIFT);
        }
        fft();
        for (unsigned k = 0; k < SPEC_NFFT; k++)
            s_acc[k] += (uint64_t)((int64_t)s_re[k] * s_re[k] + (int64_t)s_im[k] * s_im[k]);
    }
    out->blocks = (uint16_t)blocks;
    if (!blocks) return;

    const float norm = (float)blocks * s_ref;
    for (unsigned k = 0; k < SPEC_NFFT; k++) {
        unsigned src = (k + SPEC_NFFT / 2) % SPEC_NFFT;
        out->bin_cdb[k] = cdb((float)s_acc[src] / norm);
    }
    int16_t tmp[SPEC_NFFT];
    memcpy(tmp, out->bin_cdb, sizeof(tmp));
    qsort(tmp, SPEC_NFFT, sizeof(tmp[0]), cmp_i16);
    out->floor_cdb = tmp[SPEC_NFFT / 2];
}

int32_t spec_bin_hz(unsigned bin, uint32_t fs_hz)
{
    return (int32_t)(((int64_t)bin - (int64_t)(SPEC_NFFT / 2)) * (int64_t)fs_hz / (int64_t)SPEC_NFFT);
}

unsigned spec_peaks(const spec_t *s, unsigned k, int16_t min_cdb, uint16_t *bins)
{
    unsigned found = 0;
    bool used[SPEC_NFFT] = { 0 };
    while (found < k) {
        int best = -1;
        for (unsigned b = 1; b + 1 < SPEC_NFFT; b++) {
            if (used[b]) continue;
            if (b >= SPEC_NFFT / 2 - DC_GUARD && b <= SPEC_NFFT / 2 + DC_GUARD) continue;
            if (s->bin_cdb[b] < s->floor_cdb + min_cdb) continue;
            if (s->bin_cdb[b] < s->bin_cdb[b - 1] || s->bin_cdb[b] < s->bin_cdb[b + 1]) continue;
            if (best < 0 || s->bin_cdb[b] > s->bin_cdb[best]) best = (int)b;
        }
        if (best < 0) break;
        bins[found++] = (uint16_t)best;
        for (int d = -3; d <= 3; d++)
            if (best + d >= 0 && best + d < (int)SPEC_NFFT) used[best + d] = true;
    }
    return found;
}
