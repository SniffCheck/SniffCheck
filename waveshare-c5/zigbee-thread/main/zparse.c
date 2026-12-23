#include "zparse.h"
#include <string.h>

const char *zkind_name(zkind_t k)
{
    return k == ZK_ZIGBEE ? "Zigbee" : k == ZK_THREAD ? "Thread" : "15.4";
}

static unsigned addr_len(unsigned mode) { return mode == 2 ? 2 : mode == 3 ? 8 : 0; }

static void pan_fields(unsigned ver, unsigned dm, unsigned sm, bool comp, bool *dpan, bool *span)
{
    if (ver < 2) {
        *dpan = dm != 0;
        *span = sm != 0 && !(comp && dm != 0);
        return;
    }
    if (!dm && !sm)       { *dpan = comp;  *span = false; }
    else if (dm && !sm)   { *dpan = !comp; *span = false; }
    else if (!dm && sm)   { *dpan = false; *span = !comp; }
    else if (dm == 3 && sm == 3) { *dpan = !comp; *span = false; }
    else                  { *dpan = true;  *span = !comp; }
}

static zkind_t classify_data(const uint8_t *p, unsigned n, const char **why)
{
    if (!n) return ZK_UNKNOWN;
    uint8_t b = p[0];

    if (b == 0x41 || (b & 0xE0) == 0x60 || (b & 0xC0) == 0x80 ||
        (b & 0xF8) == 0xC0 || (b & 0xF8) == 0xE0) { *why = "6LoWPAN"; return ZK_THREAD; }

    unsigned type = b & 3, pver = (b >> 2) & 0x0F;
    if (n >= 8 && type <= 1 && (pver == 2 || pver == 3)) { *why = "Zigbee NWK"; return ZK_ZIGBEE; }
    return ZK_UNKNOWN;
}

static void parse_beacon(const uint8_t *p, unsigned n, zframe_t *f)
{
    if (n < 4) return;
    uint16_t sf = (uint16_t)(p[0] | p[1] << 8);
    f->assoc_permit = (sf >> 15) & 1;
    unsigned i = 2;
    unsigned gts = p[i++] & 7;
    if (gts) i += 1 + 3 * gts;
    if (i >= n) return;
    uint8_t pend = p[i++];
    i += 2 * (pend & 7) + 8 * ((pend >> 4) & 7);
    if (i >= n) return;
    const uint8_t *b = p + i; unsigned bn = n - i;
    if (b[0] == 0x00 && bn >= 11 && (b[1] >> 4) >= 1) {

        f->kind = ZK_ZIGBEE; f->why = "Zigbee beacon";
        memcpy(f->ext_pan, b + 3, 8); f->has_ext_pan = true;
    } else if (b[0] == 0x03 && bn >= 26) {

        f->kind = ZK_THREAD; f->why = "Thread beacon";
        memcpy(f->name, b + 2, 16); f->name[16] = 0;
        for (int k = 0; k < 16; k++) if (f->name[k] && (f->name[k] < 0x20 || f->name[k] > 0x7E)) f->name[k] = '?';
        memcpy(f->ext_pan, b + 18, 8); f->has_ext_pan = true;
    }
}

bool zparse(const uint8_t *p, unsigned len, zframe_t *f)
{
    memset(f, 0, sizeof(*f));
    f->why = "";
    if (len < 3) return false;
    uint16_t fc = (uint16_t)(p[0] | p[1] << 8);
    f->ftype      = fc & 7;
    f->secured    = (fc >> 3) & 1;
    f->ack_req    = (fc >> 5) & 1;
    bool comp     = (fc >> 6) & 1;
    bool seq_supp = (fc >> 8) & 1;
    f->ie_present = (fc >> 9) & 1;
    unsigned dm = (fc >> 10) & 3, sm = (fc >> 14) & 3;
    f->version  = (fc >> 12) & 3;
    f->src_mode = (uint8_t)sm;
    if (dm == 1 || sm == 1) return false;

    unsigned i = 2;
    if (!(f->version == 2 && seq_supp)) i++;
    bool dpan, span;
    pan_fields(f->version, dm, sm, comp, &dpan, &span);
    if (dpan) { if (i + 2 > len) return false; f->pan = (uint16_t)(p[i] | p[i+1] << 8); f->has_pan = true; i += 2; }
    i += addr_len(dm);
    if (span) {
        if (i + 2 > len) return false;
        if (!f->has_pan) { f->pan = (uint16_t)(p[i] | p[i+1] << 8); f->has_pan = true; }
        i += 2;
    }
    if (i + addr_len(sm) > len) return false;
    if (sm == 2) f->src_short = (uint16_t)(p[i] | p[i+1] << 8);
    if (sm == 3) for (int k = 0; k < 8; k++) f->src_ext[k] = p[i + 7 - k];
    i += addr_len(sm);

    if (f->ftype == ZF_ACK) return true;

    if (f->secured) {

        if (f->ftype == ZF_DATA || f->ftype == ZF_CMD) { f->kind = ZK_THREAD; f->why = "MAC-secured"; }
        return true;
    }
    if (f->ie_present) return true;
    if (i > len) return false;
    const uint8_t *pl = p + i; unsigned pn = len - i;

    if (f->ftype == ZF_BEACON) parse_beacon(pl, pn, f);
    else if (f->ftype == ZF_DATA) f->kind = classify_data(pl, pn, &f->why);
    return true;
}
