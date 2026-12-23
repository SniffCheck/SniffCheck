#include <stdio.h>
#include <string.h>
#include "../main/zparse.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __func__, __LINE__, #c); fails++; } } while (0)

static void zigbee_data(void)
{

    const uint8_t f[] = {0x41,0x88, 0x2a, 0x62,0x1a, 0xff,0xff, 0x00,0x00,
                         0x08,0x02, 0xfd,0xff, 0x00,0x00, 0x1e, 0x01};
    zframe_t z;
    CHECK(zparse(f, sizeof f, &z));
    CHECK(z.ftype == ZF_DATA && !z.secured);
    CHECK(z.has_pan && z.pan == 0x1a62);
    CHECK(z.src_mode == 2 && z.src_short == 0x0000);
    CHECK(z.kind == ZK_ZIGBEE);
}

static void thread_secured(void)
{

    uint8_t f[40] = {0x69,0xdc, 0x10, 0xce,0xfa};
    for (int i = 0; i < 8; i++) { f[5+i] = (uint8_t)(0xa0+i); f[13+i] = (uint8_t)(0xb0+i); }
    f[21] = 0x0d;
    zframe_t z;
    CHECK(zparse(f, 30, &z));
    CHECK(z.secured && z.ack_req && z.version == 1);
    CHECK(z.pan == 0xface && z.src_mode == 3);
    CHECK(z.src_ext[0] == 0xb7 && z.src_ext[7] == 0xb0);
    CHECK(z.kind == ZK_THREAD);
}

static void thread_beacon(void)
{
    uint8_t f[64] = {0x00,0x80, 0x01, 0x34,0x12, 0x00,0x00,  0xff,0xcf, 0x00, 0x00, 0x03, 0x20};
    memcpy(f + 13, "OpenThread-ab12", 15);
    for (int i = 0; i < 8; i++) f[29 + i] = (uint8_t)(0xde + i);
    zframe_t z;
    CHECK(zparse(f, 37, &z));
    CHECK(z.ftype == ZF_BEACON && z.pan == 0x1234);
    CHECK(z.kind == ZK_THREAD);
    CHECK(!strcmp(z.name, "OpenThread-ab12"));
    CHECK(z.assoc_permit);
    CHECK(z.has_ext_pan && z.ext_pan[0] == 0xde);
}

static void zigbee_beacon(void)
{
    const uint8_t f[] = {0x00,0x80, 0x07, 0xcd,0xab, 0x00,0x00,  0xff,0x4f, 0x00, 0x00,
                         0x00, 0x22, 0x84, 1,2,3,4,5,6,7,8, 0xff,0xff,0xff, 0x00};
    zframe_t z;
    CHECK(zparse(f, sizeof f, &z));
    CHECK(z.kind == ZK_ZIGBEE && z.pan == 0xabcd);
    CHECK(!z.assoc_permit);
    CHECK(z.ext_pan[0] == 1 && z.ext_pan[7] == 8);
}

static void lowpan_plain(void)
{
    const uint8_t f[] = {0x41,0xcc, 0x05, 0xce,0xfa, 1,2,3,4,5,6,7,8, 9,10,11,12,13,14,15,16,
                         0x7a,0x33, 0x3a};
    zframe_t z;
    CHECK(zparse(f, sizeof f, &z));
    CHECK(z.kind == ZK_THREAD && !strcmp(z.why, "6LoWPAN"));
}

static void ack_and_bad(void)
{
    const uint8_t ack[] = {0x02,0x00,0x2a};
    zframe_t z;
    CHECK(zparse(ack, 3, &z) && z.ftype == ZF_ACK && !z.has_pan);
    const uint8_t trunc[] = {0x41,0x88,0x2a,0x62};
    CHECK(!zparse(trunc, sizeof trunc, &z));
    const uint8_t resv[] = {0x41,0x84,0x2a,0x62,0x1a,0,0,0};
    CHECK(!zparse(resv, sizeof resv, &z));
    CHECK(!zparse(ack, 2, &z));
}

static void v2_pan_rules(void)
{

    uint8_t f[24] = {0x41,0xec, 0x01};
    zframe_t z;
    CHECK(zparse(f, 19, &z));
    CHECK(z.version == 2 && !z.has_pan);

    f[0] = 0x01; f[3] = 0x11; f[4] = 0x22;
    CHECK(zparse(f, 21, &z) && z.has_pan && z.pan == 0x2211);
}

int main(void)
{
    zigbee_data(); thread_secured(); thread_beacon(); zigbee_beacon();
    lowpan_plain(); ack_and_bad(); v2_pan_rules();
    printf(fails ? "%d FAILED\n" : "all zparse tests pass\n", fails);
    return fails != 0;
}
