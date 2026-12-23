#include "sv_segpack.h"

#include <stdlib.h>
#include <string.h>

#ifdef SV_SEG_HOST
#include <zlib.h>
#define ALLOC(n)  calloc(1, (n))
#else
#include "esp_heap_caps.h"
#include "miniz.h"
#define ALLOC(n)  heap_caps_calloc(1, (n), MALLOC_CAP_SPIRAM)
#endif

_Static_assert(sizeof(segpack_hdr_t) == SEGPACK_HDR, "frame header is 36 bytes");

uint32_t sv_segpack_crc32(uint32_t crc, const void *data, size_t n)
{
    static uint32_t tab[256];
    if (!tab[1]) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
            }
            tab[i] = c;
        }
    }
    const uint8_t *p = data;
    crc = ~crc;
    while (n--) {
        crc = tab[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

void sv_segpack_hex(const uint8_t *b, size_t len, char *hex)
{
    static const char d[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        hex[2 * i] = d[b[i] >> 4];
        hex[2 * i + 1] = d[b[i] & 15];
    }
    hex[2 * len] = 0;
}

static int nib(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

size_t sv_segpack_unhex(const char *hex, uint8_t *b, size_t cap)
{
    size_t n = 0;
    while (hex[0] && hex[1] && n < cap) {
        const int hi = nib(hex[0]), lo = nib(hex[1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        b[n++] = (uint8_t)(hi << 4 | lo);
        hex += 2;
    }
    return hex[0] ? 0 : n;
}

static size_t z_deflate(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
#ifdef SV_SEG_HOST
    z_stream z = {0};
    if (deflateInit2(&z, 9, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY) != Z_OK) {
        return 0;
    }
    z.next_in = (Bytef *)in;
    z.avail_in = (uInt)n;
    z.next_out = out;
    z.avail_out = (uInt)cap;
    const int rc = deflate(&z, Z_FINISH);
    const size_t got = z.total_out;
    deflateEnd(&z);
    return rc == Z_STREAM_END ? got : 0;
#else

    static tdefl_compressor *c;
    if (!c) {
        c = ALLOC(sizeof(tdefl_compressor));
        if (!c) {
            return 0;
        }
    }
    if (tdefl_init(c, NULL, NULL, TDEFL_DEFAULT_MAX_PROBES) != TDEFL_STATUS_OKAY) {
        return 0;
    }
    size_t in_n = n, out_n = cap;
    const tdefl_status st = tdefl_compress(c, in, &in_n, out, &out_n, TDEFL_FINISH);
    return st == TDEFL_STATUS_DONE ? out_n : 0;
#endif
}

static bool z_inflate(const uint8_t *in, size_t n, uint8_t *out, size_t want)
{
#ifdef SV_SEG_HOST
    z_stream z = {0};
    if (inflateInit2(&z, -15) != Z_OK) {
        return false;
    }
    z.next_in = (Bytef *)in;
    z.avail_in = (uInt)n;
    z.next_out = out;
    z.avail_out = (uInt)want;
    const int rc = inflate(&z, Z_FINISH);
    const size_t got = z.total_out;
    inflateEnd(&z);
    return rc == Z_STREAM_END && got == want;
#else
    static tinfl_decompressor *d;
    if (!d) {
        d = ALLOC(sizeof(tinfl_decompressor));
        if (!d) {
            return false;
        }
    }
    tinfl_init(d);
    size_t in_n = n, out_n = want;
    const tinfl_status st = tinfl_decompress(d, in, &in_n, out, out, &out_n,
                                             TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
    return st == TINFL_STATUS_DONE && out_n == want;
#endif
}

typedef struct {
    uint8_t *b;
    size_t   n, cap;
    bool     bad;
} wbuf_t;

static void put(wbuf_t *w, const void *d, size_t n)
{
    if (w->n + n > w->cap) {
        w->bad = true;
        return;
    }
    memcpy(w->b + w->n, d, n);
    w->n += n;
}

static void put8(wbuf_t *w, uint8_t v)
{
    put(w, &v, 1);
}

static void putv(wbuf_t *w, uint32_t v)
{
    while (v >= 0x80) {
        put8(w, (uint8_t)(v | 0x80));
        v >>= 7;
    }
    put8(w, (uint8_t)v);
}

static void putz(wbuf_t *w, int32_t v)
{
    putv(w, ((uint32_t)v << 1) ^ (uint32_t)(v >> 31));
}

typedef struct {
    const uint8_t *b;
    size_t n, at;
    bool bad;
} rbuf_t;

static void get(rbuf_t *r, void *d, size_t n)
{
    if (r->at + n > r->n) {
        r->bad = true;
        memset(d, 0, n);
        return;
    }
    memcpy(d, r->b + r->at, n);
    r->at += n;
}

static uint8_t get8(rbuf_t *r)
{
    uint8_t v;
    get(r, &v, 1);
    return v;
}

static uint32_t getv(rbuf_t *r)
{
    uint32_t v = 0;
    for (int s = 0; s < 35; s += 7) {
        const uint8_t b = get8(r);
        v |= (uint32_t)(b & 0x7F) << s;
        if (!(b & 0x80)) {
            return v;
        }
    }
    r->bad = true;
    return 0;
}

static int32_t getz(rbuf_t *r)
{
    const uint32_t v = getv(r);
    return (int32_t)((v >> 1) ^ (0u - (v & 1u)));
}

#define D_SRC_MASK   0x03u
#define D_FLAG_SHIFT 2
#define D_NAME       0x20u
#define D_SAME_NAME  0x40u
#define D_CAT        0x80u

static size_t body_bound(const seg_closed_t *c)
{
    return 64 + 5 * 6 + SEG_PLACES_MAX * 4 + SEG_LM_MAX * 10 +
           (size_t)c->n_dev * (1 + 1 + 6 + 2 + 1 + 5 * 3 + 1 + SEG_NAME_LEN);
}

static size_t body_encode(const seg_closed_t *c, uint8_t *buf, size_t cap)
{
    wbuf_t w = { buf, 0, cap, false };
    putv(&w, c->start_s);
    if (c->has_pos) {
        putz(&w, c->lat_e7);
        putz(&w, c->lon_e7);
        putz(&w, c->end_lat_e7 - c->lat_e7);
        putz(&w, c->end_lon_e7 - c->lon_e7);
        putv(&w, c->radius_m);
        putv(&w, c->path_m);
    }
    putv(&w, c->crowd_peak);
    putv(&w, c->crowd_avg_x10);
    put8(&w, c->n_places);
    for (int i = 0; i < c->n_places; i++) {
        put(&w, &c->places[i], 4);
    }
    put8(&w, c->n_lm);
    for (int i = 0; i < c->n_lm; i++) {
        put(&w, &c->lm[i].unit, 8);
        put8(&w, c->lm[i].hits);
        put8(&w, (uint8_t)c->lm[i].rssi);
    }
    const seg_dev_t *prev = NULL;
    for (int i = 0; i < c->n_dev; i++) {
        const seg_dev_t *d = &c->dev[i];
        uint8_t b0 = (uint8_t)((d->src & D_SRC_MASK) | ((d->flags & 7u) << D_FLAG_SHIFT));
        const bool named = d->name[0] != 0;
        const bool same = named && prev && strcmp(prev->name, d->name) == 0;
        if (named) b0 |= D_NAME;
        if (same) b0 |= D_SAME_NAME;
        if (d->cat || d->conf) b0 |= D_CAT;
        put8(&w, b0);
        uint8_t pre = 0;
        if (prev && prev->src == d->src) {
            while (pre < 6 && prev->mac[pre] == d->mac[pre]) {
                pre++;
            }
            if (pre == 6) {
                pre = 5;
            }
        }
        put8(&w, pre);
        put(&w, d->mac + pre, (size_t)(6 - pre));
        if (b0 & D_CAT) {
            put8(&w, d->cat);
            put8(&w, d->conf);
        }
        put8(&w, (uint8_t)d->rssi_max);
        const uint32_t f = d->first_s > c->start_s ? (d->first_s - c->start_s) / 60 : 0;
        const uint32_t span = d->last_s > d->first_s ? (d->last_s - d->first_s) / 60 : 0;
        putv(&w, f);
        putv(&w, span);
        putv(&w, d->slices);
        if (named && !same) {
            const uint8_t l = (uint8_t)strnlen(d->name, SEG_NAME_LEN);
            put8(&w, l);
            put(&w, d->name, l);
        }
        prev = d;
    }
    return w.bad ? 0 : w.n;
}

uint8_t *sv_segpack_encode(const seg_closed_t *c, size_t *len_out)
{
    const size_t bound = body_bound(c);
    uint8_t *raw = ALLOC(bound);
    if (!raw) {
        return NULL;
    }
    const size_t raw_n = body_encode(c, raw, bound);

    const size_t zcap = raw_n + raw_n / 8 + 64;
    uint8_t *frame = raw_n ? ALLOC(SEGPACK_HDR + zcap) : NULL;
    if (!frame) {
        free(raw);
        return NULL;
    }
    const size_t z_n = z_deflate(raw, raw_n, frame + SEGPACK_HDR, zcap);
    free(raw);
    if (!z_n) {
        free(frame);
        return NULL;
    }
    segpack_hdr_t h = {
        .magic = SEGPACK_MAGIC,
        .ver = SEGPACK_VER,
        .kind_flags = (uint8_t)((c->kind & SEGPACK_KIND) | (c->open ? SEGPACK_F_OPEN : 0) |
                                (c->area ? SEGPACK_F_AREA : 0) |
                                (c->env_new ? SEGPACK_F_NEWENV : 0) |
                                (c->dev_full ? SEGPACK_F_FULL : 0) |
                                (c->has_pos ? SEGPACK_F_POS : 0)),
        .seq = c->seq,
        .env_id = c->env_id,
        .start_utc = c->start_utc,
        .dur_s = c->dur_s,
        .n_dev = c->n_dev,
        .boot = c->boot,
        .raw_len = (uint32_t)raw_n,
        .z_len = (uint32_t)z_n,
    };
    h.crc = sv_segpack_crc32(0, &h, SEGPACK_HDR - 4);
    h.crc = sv_segpack_crc32(h.crc, frame + SEGPACK_HDR, z_n);
    memcpy(frame, &h, SEGPACK_HDR);
    *len_out = SEGPACK_HDR + z_n;
    return frame;
}

bool sv_segpack_hdr_ok(const segpack_hdr_t *h)
{
    return h->magic == SEGPACK_MAGIC && h->ver == SEGPACK_VER &&
           (h->kind_flags & SEGPACK_KIND) >= SEG_VISIT &&
           (h->kind_flags & SEGPACK_KIND) <= SEG_DRIVE &&
           h->n_dev <= SEG_DEV_MAX && h->z_len > 0 && h->z_len < 512u * 1024u &&
           h->raw_len > 0 && h->raw_len < 1024u * 1024u;
}

bool sv_segpack_decode(const uint8_t *frame, size_t len, seg_closed_t *out)
{
    memset(out, 0, sizeof(*out));
    if (len < SEGPACK_HDR) {
        return false;
    }
    segpack_hdr_t h;
    memcpy(&h, frame, SEGPACK_HDR);
    if (!sv_segpack_hdr_ok(&h) || len < SEGPACK_HDR + h.z_len) {
        return false;
    }
    uint32_t crc = sv_segpack_crc32(0, &h, SEGPACK_HDR - 4);
    crc = sv_segpack_crc32(crc, frame + SEGPACK_HDR, h.z_len);
    if (crc != h.crc) {
        return false;
    }
    uint8_t *raw = ALLOC(h.raw_len);
    if (!raw) {
        return false;
    }
    if (!z_inflate(frame + SEGPACK_HDR, h.z_len, raw, h.raw_len)) {
        free(raw);
        return false;
    }
    out->seq = h.seq;
    out->boot = h.boot;
    out->kind = h.kind_flags & SEGPACK_KIND;
    out->open = (h.kind_flags & SEGPACK_F_OPEN) != 0;
    out->area = (h.kind_flags & SEGPACK_F_AREA) != 0;
    out->env_new = (h.kind_flags & SEGPACK_F_NEWENV) != 0;
    out->dev_full = (h.kind_flags & SEGPACK_F_FULL) != 0;
    out->has_pos = (h.kind_flags & SEGPACK_F_POS) != 0;
    out->env_id = h.env_id;
    out->start_utc = h.start_utc;
    out->dur_s = h.dur_s;

    rbuf_t r = { raw, h.raw_len, 0, false };
    out->start_s = getv(&r);
    if (out->has_pos) {
        out->lat_e7 = getz(&r);
        out->lon_e7 = getz(&r);
        out->end_lat_e7 = out->lat_e7 + getz(&r);
        out->end_lon_e7 = out->lon_e7 + getz(&r);
        out->radius_m = (uint16_t)getv(&r);
        out->path_m = getv(&r);
    }
    out->crowd_peak = (uint16_t)getv(&r);
    out->crowd_avg_x10 = (uint16_t)getv(&r);
    out->n_places = get8(&r);
    if (out->n_places > SEG_PLACES_MAX) {
        r.bad = true;
        out->n_places = 0;
    }
    for (int i = 0; i < out->n_places; i++) {
        get(&r, &out->places[i], 4);
    }
    out->n_lm = get8(&r);
    if (out->n_lm > SEG_LM_MAX) {
        r.bad = true;
        out->n_lm = 0;
    }
    for (int i = 0; i < out->n_lm; i++) {
        get(&r, &out->lm[i].unit, 8);
        out->lm[i].hits = get8(&r);
        out->lm[i].rssi = (int8_t)get8(&r);
    }
    out->dev = ALLOC(sizeof(seg_dev_t) * (h.n_dev ? h.n_dev : 1));
    if (!out->dev) {
        free(raw);
        return false;
    }
    const seg_dev_t *prev = NULL;
    for (int i = 0; i < h.n_dev && !r.bad; i++) {
        seg_dev_t *d = &out->dev[i];
        const uint8_t b0 = get8(&r);
        d->src = b0 & D_SRC_MASK;
        d->flags = (uint8_t)((b0 >> D_FLAG_SHIFT) & 7u);
        const uint8_t pre = get8(&r);
        if (pre > 5 || (pre && !prev)) {
            r.bad = true;
            break;
        }
        if (pre) {
            memcpy(d->mac, prev->mac, pre);
        }
        get(&r, d->mac + pre, (size_t)(6 - pre));
        if (b0 & D_CAT) {
            d->cat = get8(&r);
            d->conf = get8(&r);
        }
        d->rssi_max = (int8_t)get8(&r);
        d->first_s = out->start_s + getv(&r) * 60;
        d->last_s = d->first_s + getv(&r) * 60;
        d->slices = (uint16_t)getv(&r);
        if (b0 & D_NAME) {
            if (b0 & D_SAME_NAME) {
                if (!prev) {
                    r.bad = true;
                    break;
                }
                memcpy(d->name, prev->name, sizeof(d->name));
            } else {
                const uint8_t l = get8(&r);
                if (l > SEG_NAME_LEN) {
                    r.bad = true;
                    break;
                }
                get(&r, d->name, l);
                d->name[l] = 0;
            }
        }
        out->n_dev++;
        prev = d;
    }
    free(raw);
    if (r.bad || r.at != r.n) {
        free(out->dev);
        out->dev = NULL;
        out->n_dev = 0;
        return false;
    }
    return true;
}
