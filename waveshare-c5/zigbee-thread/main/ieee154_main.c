
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_attr.h"
#include "esp_ieee802154.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hal/ieee802154_ll.h"
#include "lcd.h"
#include "sc_plat_sniff.h"
#include "sc_plat.h"
#include "sc_plat_results.h"
#include "plat_board.h"
#include "zparse.h"

static const char *TAG = "ieee154";

void ieee802154_pib_set_auto_ack_tx(bool enable);
void ieee802154_pib_set_auto_ack_rx(bool enable);
void ieee802154_pib_set_enhance_ack_tx(bool enable);

#define CH_MIN           11
#define CH_MAX           26
#define NCH              16
#define DWELL_MS         1500
#define SURVEY_DWELL_MS  3000
#define REVISIT_MS       12000
#define REVISITS         4
#define MAX_NETS         32
#define MAX_DEV          16
#define HOLD_MS          1000

typedef struct { uint8_t len, ch; int8_t rssi; uint8_t lqi; uint8_t data[127]; } rx_item_t;

static QueueHandle_t s_rxq;
static volatile uint32_t s_tx_events, s_ack_refused, s_rx_dropped;

static IRAM_ATTR void on_rx(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    rx_item_t it;
    it.len = frame[0] > 127 ? 127 : frame[0];
    it.ch = info->channel; it.rssi = info->rssi; it.lqi = info->lqi;
    memcpy(it.data, frame + 1, it.len);
    BaseType_t woke = pdFALSE;
    if (xQueueSendFromISR(s_rxq, &it, &woke) != pdTRUE) s_rx_dropped++;
    esp_ieee802154_receive_handle_done(frame);
    if (woke) portYIELD_FROM_ISR();
}
static IRAM_ATTR void on_rx_sfd(void) {}
static IRAM_ATTR void on_tx_done(const uint8_t *f, const uint8_t *a, esp_ieee802154_frame_info_t *i)
{ (void)f; (void)a; (void)i; s_tx_events++; }
static IRAM_ATTR void on_tx_failed(const uint8_t *f, esp_ieee802154_tx_error_t e) { (void)f; (void)e; s_tx_events++; }
static IRAM_ATTR void on_tx_sfd(uint8_t *f) { (void)f; s_tx_events++; }
static volatile int8_t s_ed_dbm; static volatile bool s_ed_done;
static IRAM_ATTR void on_ed(int8_t p) { s_ed_dbm = p; s_ed_done = true; }
static IRAM_ATTR esp_err_t on_enh_ack(uint8_t *f, esp_ieee802154_frame_info_t *i, uint8_t *ack)
{ (void)f; (void)i; (void)ack; s_ack_refused++; return ESP_FAIL; }

typedef struct {
    uint16_t pan; uint8_t ch; uint8_t permit;
    uint32_t frames, kind_n[3];
    int8_t   rssi_max;
    uint8_t  ndev; uint32_t dev[MAX_DEV];
    bool     has_ext; uint8_t ext[8]; char name[17];
} net_t;

static net_t    s_net[MAX_NETS];
static int      s_nnet;
static uint32_t s_ch_frames[NCH], s_frames;
static int8_t   s_ch_rssi[NCH];
static SemaphoreHandle_t s_lock;

static zkind_t net_kind(const net_t *n)
{
    if (n->kind_n[ZK_THREAD] > n->kind_n[ZK_ZIGBEE]) return ZK_THREAD;
    if (n->kind_n[ZK_ZIGBEE]) return ZK_ZIGBEE;
    return ZK_UNKNOWN;
}

static void ingest(const rx_item_t *it)
{
    if (it->len < 5 || it->ch < CH_MIN || it->ch > CH_MAX) return;
    zframe_t z;
    if (!zparse(it->data, it->len - 2u, &z)) return;
    int c = it->ch - CH_MIN;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_frames++; s_ch_frames[c]++;
    if (it->rssi > s_ch_rssi[c]) s_ch_rssi[c] = it->rssi;
    if (z.has_pan && z.pan != 0xFFFF) {
        net_t *n = NULL;
        for (int i = 0; i < s_nnet; i++) if (s_net[i].pan == z.pan && s_net[i].ch == it->ch) { n = &s_net[i]; break; }
        if (!n && s_nnet < MAX_NETS) {
            n = &s_net[s_nnet++]; memset(n, 0, sizeof(*n));
            n->pan = z.pan; n->ch = it->ch; n->rssi_max = -128;
            printf("NEW ch=%u pan=%04x %s\n", it->ch, z.pan, z.why);
        }
        if (n) {
            n->frames++; n->kind_n[z.kind]++;
            if (it->rssi > n->rssi_max) n->rssi_max = it->rssi;
            if (z.ftype == ZF_BEACON && z.assoc_permit) n->permit = 1;
            if (z.has_ext_pan) { n->has_ext = true; memcpy(n->ext, z.ext_pan, 8); }
            if (z.name[0]) snprintf(n->name, sizeof(n->name), "%s", z.name);
            if (z.src_mode) {
                uint32_t id = z.src_mode == 2 ? 0x10000u | z.src_short
                            : (uint32_t)z.src_ext[4] << 24 | z.src_ext[5] << 16 | z.src_ext[6] << 8 | z.src_ext[7];
                bool seen = false;
                for (int k = 0; k < n->ndev; k++) if (n->dev[k] == id) { seen = true; break; }
                if (!seen && n->ndev < MAX_DEV) n->dev[n->ndev++] = id;
            }
        }
    }
    xSemaphoreGive(s_lock);
}

static void rx_task(void *arg)
{
    (void)arg;
    rx_item_t it;
    for (;;) if (xQueueReceive(s_rxq, &it, portMAX_DELAY) == pdTRUE) ingest(&it);
}

static uint8_t s_ch = CH_MIN;
static bool    s_hold, s_radio_ok;

static void tune(uint8_t ch)
{
    s_ch = ch;
    esp_ieee802154_set_channel(ch);
    esp_ieee802154_receive();
}

static void radio_stop(const char *why)
{
    esp_ieee802154_disable();
    s_radio_ok = false;
    printf("ERR radio stopped: %s\n", why);
    ESP_LOGE(TAG, "radio stopped: %s", why);
}

static esp_err_t radio_start(void)
{
    esp_ieee802154_event_cb_list_t cb = {
        .rx_done_cb = on_rx, .rx_sfd_done_cb = on_rx_sfd,
        .tx_done_cb = on_tx_done, .tx_failed_cb = on_tx_failed, .tx_sfd_done_cb = on_tx_sfd,
        .ed_done_cb = on_ed, .enh_ack_generator_cb = on_enh_ack,
    };
    ESP_ERROR_CHECK(esp_ieee802154_event_callback_list_register(cb));
    ESP_ERROR_CHECK(esp_ieee802154_enable());
    esp_ieee802154_set_coordinator(false);
    esp_ieee802154_set_promiscuous(true);
    ieee802154_pib_set_auto_ack_tx(false);
    ieee802154_pib_set_auto_ack_rx(false);
    ieee802154_pib_set_enhance_ack_tx(false);
    esp_ieee802154_set_rx_when_idle(true);
    tune(CH_MIN);
    vTaskDelay(pdMS_TO_TICKS(20));

    bool ack_tx = ieee802154_ll_get_tx_auto_ack(), ack_rx = ieee802154_ll_get_rx_auto_ack();
    bool enh = ieee802154_ll_get_tx_enhance_ack();
    printf("RADIO promiscuous=%d tx_auto_ack=%d rx_auto_ack=%d enh_ack=%d\n",
           esp_ieee802154_get_promiscuous(), ack_tx, ack_rx, enh);
    if (ack_tx || enh) { radio_stop("an ACK path is still enabled"); return ESP_FAIL; }
    s_radio_ok = true;
    return ESP_OK;
}

#define BAR_H     30
#define STRIP_Y   (BAR_H + 6)
#define STRIP_H   70
#define LBL_Y     (STRIP_Y + STRIP_H + 3)
#define LIST_Y    (LBL_Y + 14)
#define CARD_H    34
#define CARDS     4
#define STATUS_Y  (LIST_Y + CARDS * (CARD_H + 3) + 2)
#define FOOT_Y    (LCD_H - 22)

static int s_page;
static char s_status[48];

static uint16_t kind_colour(zkind_t k)
{
    return k == ZK_ZIGBEE ? SCP_SAFE : k == ZK_THREAD ? SCP_BLE : SCP_MUTED;
}

static void draw_static(void)
{
    lcd_fill(0, 0, LCD_W, LCD_H, SCP_PAGE);
    lcd_fill(0, 0, LCD_W, BAR_H, SCP_ACCENT);
    lcd_text(8, 7, "Zigbee/Thread", 2, SCP_INK, SCP_ACCENT);
    lcd_text(176, 11, "802.15.4", 1, SCP_INK, SCP_ACCENT);
    for (int c = 0; c < NCH; c++) {
        char l[3]; snprintf(l, sizeof(l), "%d", (CH_MIN + c) % 100);
        if (c % 2 == 0) lcd_text(8 + c * 14, LBL_Y, l, 1, SCP_MUTED, SCP_PAGE);
    }
}

static void draw_strip(void)
{
    uint32_t mx = 1;
    for (int c = 0; c < NCH; c++) if (s_ch_frames[c] > mx) mx = s_ch_frames[c];
    lcd_fill(0, STRIP_Y, LCD_W, STRIP_H, SCP_PAGE);
    for (int c = 0; c < NCH; c++) {
        int x = 8 + c * 14;

        int h = s_ch_frames[c] ? 4 + (int)((STRIP_H - 10) * __builtin_sqrtf((float)s_ch_frames[c] / mx)) : 1;
        zkind_t k = ZK_UNKNOWN; uint32_t best = 0;
        for (int i = 0; i < s_nnet; i++)
            if (s_net[i].ch == CH_MIN + c && s_net[i].frames > best) { best = s_net[i].frames; k = net_kind(&s_net[i]); }
        lcd_fill(x, STRIP_Y + STRIP_H - 4 - h, 12, h, s_ch_frames[c] ? kind_colour(k) : SCP_DEAD);
        if (CH_MIN + c == s_ch) lcd_fill(x, STRIP_Y + STRIP_H - 2, 12, 2, SCP_ACCENT);
    }
}

static void draw_list(void)
{
    for (int r = 0; r < CARDS; r++) {
        int y = LIST_Y + r * (CARD_H + 3), i = s_page * CARDS + r;
        lcd_fill(8, y, LCD_W - 16, CARD_H, i < s_nnet ? SCP_CARD : SCP_PAGE);
        if (i >= s_nnet) {
            if (r == 0 && s_nnet == 0) lcd_text(12, y + 12, "Listening. Nothing heard yet.", 1, SCP_MUTED, SCP_PAGE);
            continue;
        }
        const net_t *n = &s_net[i];
        zkind_t k = net_kind(n);
        lcd_fill(8, y, 5, CARD_H, kind_colour(k));
        char a[40], b[48];
        snprintf(a, sizeof(a), "%s  PAN %04X  ch%u", zkind_name(k), n->pan, n->ch);
        if (n->name[0]) snprintf(b, sizeof(b), "\"%s\"  %d dBm", n->name, n->rssi_max);
        else snprintf(b, sizeof(b), "%d dBm  %u dev  %lu fr%s", n->rssi_max, n->ndev,
                      (unsigned long)n->frames, n->permit ? "  JOIN" : "");
        lcd_text(18, y + 5, a, 1, SCP_INK, SCP_CARD);
        lcd_text(18, y + 19, b, 1, SCP_MUTED, SCP_CARD);
    }
}

static void draw_status(void)
{
    lcd_fill(0, STATUS_Y, LCD_W, 10, SCP_PAGE);
    lcd_text(8, STATUS_Y, s_status, 1, SCP_CARD, SCP_PAGE);
    char f[48];
    uint32_t tx = s_tx_events + s_ack_refused;
    snprintf(f, sizeof(f), "receive-only  TX %lu", (unsigned long)tx);
    lcd_fill(0, FOOT_Y, LCD_W, 20, SCP_PAGE);
    lcd_text(8, FOOT_Y, f, 1, tx ? SCP_AVOID : SCP_SAFE, SCP_PAGE);
    lcd_text(8, FOOT_Y + 11, s_radio_ok ? "BOOT page  hold: sweep/hold" : "RADIO STOPPED", 1,
             s_radio_ok ? SCP_MUTED : SCP_AVOID, SCP_PAGE);
}

static void draw_dynamic(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    draw_strip(); draw_list();
    xSemaphoreGive(s_lock);
    draw_status();
}

static void print_nets(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < s_nnet; i++) {
        const net_t *n = &s_net[i];
        printf("NET ch=%u pan=%04x kind=%s frames=%lu rssi=%d dev=%u permit=%u name=\"%s\"\n",
               n->ch, n->pan, zkind_name(net_kind(n)), (unsigned long)n->frames, n->rssi_max,
               n->ndev, n->permit, n->name);
    }
    for (int c = 0; c < NCH; c++)
        printf("CH %d frames=%lu rssi_max=%d\n", CH_MIN + c, (unsigned long)s_ch_frames[c], s_ch_rssi[c]);
    printf("END nets=%d frames=%lu tx_events=%lu ack_refused=%lu dropped=%lu\n", s_nnet,
           (unsigned long)s_frames, (unsigned long)s_tx_events, (unsigned long)s_ack_refused,
           (unsigned long)s_rx_dropped);
    xSemaphoreGive(s_lock);
}

static void ed_sweep(void)
{
    uint8_t keep = s_ch;
    for (int c = CH_MIN; c <= CH_MAX; c++) {
        int8_t best = -128;
        for (int k = 0; k < 8; k++) {
            s_ed_done = false;
            esp_ieee802154_set_channel((uint8_t)c);
            if (esp_ieee802154_energy_detect(500) != ESP_OK) break;
            for (int w = 0; w < 50 && !s_ed_done; w++) vTaskDelay(1);
            if (s_ed_done && s_ed_dbm > best) best = s_ed_dbm;
        }
        printf("ED ch=%d max_dbm=%d\n", c, best);
    }
    tune(keep);
    printf("END ed tx_events=%lu\n", (unsigned long)s_tx_events);
}

static void handle(char *l)
{
    if (!strcmp(l, "ed")) { ed_sweep(); return; }
    if (!strcmp(l, "ls") || !strcmp(l, "stats")) { print_nets(); return; }
    if (!strcmp(l, "sweep")) { s_hold = false; printf("OK sweep\n"); return; }
    if (!strncmp(l, "ch ", 3)) {
        int c = atoi(l + 3);
        if (c < CH_MIN || c > CH_MAX) { printf("ERR channel 11-26\n"); return; }
        s_hold = true; tune((uint8_t)c); printf("OK hold ch=%d\n", c); return;
    }
    if (l[0]) printf("ERR command (ls | ch <11-26> | sweep | ed)\n");
}

static bool console_poll(char *line, unsigned *len)
{
    uint8_t c;
    while (usb_serial_jtag_read_bytes(&c, 1, 0) == 1) {
        if (c == '\n' || c == '\r') { line[*len] = 0; bool any = *len; *len = 0; if (any) return true; }
        else if (*len < 47) line[(*len)++] = (char)c;
    }
    return false;
}

static void survey_result(scr_154_t *r)
{
    memset(r, 0, sizeof(*r));
    r->kind = SCR_IEEE154; r->ver = 1; r->dwell_s = SURVEY_DWELL_MS / 1000;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    r->frames = s_frames; r->tx_events = s_tx_events + s_ack_refused;
    for (int c = 0; c < NCH; c++) { r->ch_frames[c] = s_ch_frames[c] > 0xFFFF ? 0xFFFF : s_ch_frames[c]; r->ch_rssi_max[c] = s_ch_rssi[c]; }
    for (int i = 0; i < s_nnet && r->nnet < SCR_154_NETS; i++) {
        const net_t *n = &s_net[i]; scr_154_net_t *o = &r->net[r->nnet++];
        o->pan = n->pan; o->channel = n->ch; o->kind = (uint8_t)net_kind(n); o->devices = n->ndev;
        o->permit_join = n->permit; o->rssi_max = n->rssi_max; o->frames = n->frames;
        o->has_ext_pan = n->has_ext; memcpy(o->ext_pan, n->ext, 8);
        snprintf(o->name, sizeof(o->name), "%s", n->name);
    }
    xSemaphoreGive(s_lock);
}

static uint8_t  s_sched_ch[NCH + REVISITS];
static uint16_t s_sched_ms[NCH + REVISITS];
static int      s_sched_n, s_sched_i;

static void sched_add(uint8_t ch, uint16_t ms)
{
    for (int i = NCH; i < s_sched_n; i++) if (s_sched_ch[i] == ch) return;
    if (s_sched_n < NCH + REVISITS) { s_sched_ch[s_sched_n] = ch; s_sched_ms[s_sched_n++] = ms; }
}

static void sched_revisits(void)
{
    bool used[NCH] = { 0 };
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int k = 0; k < REVISITS; k++) {
        int best = -1;
        for (int c = 0; c < NCH; c++)
            if (!used[c] && s_ch_frames[c] && (best < 0 || s_ch_frames[c] > s_ch_frames[best])) best = c;
        if (best < 0) break;
        used[best] = true;
        sched_add((uint8_t)(CH_MIN + best), REVISIT_MS);
    }
    xSemaphoreGive(s_lock);
    const uint8_t common[] = { 25, 20, 15, 11 };
    for (unsigned k = 0; k < sizeof(common); k++) sched_add(common[k], REVISIT_MS);
    printf("SURVEY revisit");
    for (int i = NCH; i < s_sched_n; i++) printf(" ch%u", s_sched_ch[i]);
    printf("\n");
}

void app_main(void)
{
    usb_serial_jtag_driver_config_t usb = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    usb_serial_jtag_vfs_use_driver();
    gpio_config_t btn = { .pin_bit_mask = 1ULL << PLAT_PIN_BOOT_BTN, .mode = GPIO_MODE_INPUT, .pull_up_en = 1 };
    gpio_config(&btn);

    sc_plat_init();
    s_lock = xSemaphoreCreateMutex();
    s_rxq = xQueueCreate(32, sizeof(rx_item_t));
    for (int c = 0; c < NCH; c++) s_ch_rssi[c] = -128;
    xTaskCreate(rx_task, "rx154", 4096, NULL, 6, NULL);

    bool screen = lcd_init() == ESP_OK;

    int stage = sc_plat_survey_begin("ieee154");

    sc_survey_t plan;
    bool bg = stage >= 0 && sc_plat_survey_get(&plan);
    if (screen) { if (bg) sniff_begin("ZIGBEE", NULL); else draw_static(); }
    int dwell = stage >= 0 ? SURVEY_DWELL_MS : DWELL_MS;
    if (stage >= 0) {
        for (int c = 0; c < NCH; c++) { s_sched_ch[c] = (uint8_t)(CH_MIN + c); s_sched_ms[c] = SURVEY_DWELL_MS; }
        s_sched_n = NCH; s_sched_i = 0;
    }
    if (radio_start() != ESP_OK) stage = -1;
    printf("READY ieee154 survey=%d\n", stage);

    char line[48]; unsigned len = 0;
    int64_t next_hop = esp_timer_get_time() + dwell * 1000LL, next_draw = 0;
    int64_t down_at = 0; bool fired = false; int low_ms = 0;
    int swept = 0;

    for (;;) {
        int64_t now = esp_timer_get_time();
        if (s_radio_ok && (s_tx_events || s_ack_refused)) {
            radio_stop("a transmit event was seen");
            stage = -1;
        }
        if (s_radio_ok && !s_hold && now >= next_hop) {
            next_hop = now + dwell * 1000LL;
            uint8_t nx = s_ch >= CH_MAX ? CH_MIN : s_ch + 1;
            if (stage >= 0) {
                if (++s_sched_i == NCH) sched_revisits();
                if (s_sched_i < s_sched_n) {
                    nx = s_sched_ch[s_sched_i];
                    next_hop = now + s_sched_ms[s_sched_i] * 1000LL;
                }
                swept = s_sched_i;
                printf("SURVEY 154 step %d/%d ch %u frames %lu nets %d\n", s_sched_i + 1, s_sched_n,
                       nx, (unsigned long)s_frames, s_nnet);
            }
            if (stage >= 0 && s_sched_i >= s_sched_n) {
                static scr_154_t res;
                survey_result(&res);
                printf("SURVEY done nets=%u frames=%lu\n", res.nnet, (unsigned long)res.frames);
                print_nets();
                fflush(stdout);
                if (screen) sniff_keep();
                sc_plat_survey_finish(stage, &res, sizeof(res));
                stage = -1;
            }
            tune(nx);
        }
        if (stage >= 0) snprintf(s_status, sizeof(s_status), "Survey: ch %u, step %d of %d", s_ch, swept + 1, s_sched_n > NCH ? s_sched_n : NCH + REVISITS);
        else snprintf(s_status, sizeof(s_status), "%s ch %u  %d nets", s_hold ? "Holding" : "Sweeping", s_ch, s_nnet);

        bool low = gpio_get_level(PLAT_PIN_BOOT_BTN) == 0;
        low_ms = low ? low_ms + 10 : 0;
        if (low_ms == 30) { down_at = now; fired = false; }
        if (low_ms >= 30 && !fired && now - down_at >= HOLD_MS * 1000LL) { fired = true; s_hold = !s_hold; }
        if (!low && down_at) {
            if (!fired) { int pages = (s_nnet + CARDS - 1) / CARDS; s_page = pages ? (s_page + 1) % pages : 0; }
            down_at = 0;
        }

        if (console_poll(line, &len)) handle(line);
        if (screen && bg) {
            sniff_tick();
            if (now >= next_draw) {
                next_draw = now + 500000;

                static const char *const subj[] = { "ZIGBEE", "THREAD", "MESH" };
                sniff_subject(subj[(now / 2000000) % 3]);
                char note[40];
                snprintf(note, sizeof(note), "step %u/%u  ch %u  %d nets", plan.cur + 1, plan.n, s_ch, s_nnet);
                sniff_note(note);
            }
        } else if (screen && now >= next_draw) { next_draw = now + 500000; draw_dynamic(); }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
