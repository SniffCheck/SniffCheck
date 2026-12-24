
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "band.h"
#include "dump.h"
#include "lcd.h"
#include "rx.h"
#include "sc_plat.h"
#include "sc_plat_results.h"
#include "sc_plat_sniff.h"
#include "spec.h"
#include "plat_board.h"

static const char *TAG = "sdr";

_Static_assert(B24_F0 == SCR_SDR24_F0 && B24_RES == SCR_SDR24_RES && B24_N == SCR_SDR24_N, "2.4 grid");
_Static_assert(B5_F0 == SCR_SDR5_F0 && B5_RES == SCR_SDR5_RES && B5_N == SCR_SDR5_N, "5 GHz grid");

#define SURVEY_PASSES  12
#define SURVEY_GAIN    50
#define HOLD_MS        1000

static dump_rate_t s_rate = DUMP_40MSPS;
static spec_t s_spec;

static band_t   s_b24, s_b5;
static unsigned s_c24[16], s_c5[96], s_n24, s_n5, s_step;
static bool     s_live = true, s_paused;
static uint32_t s_clipped, s_draw_us, s_step_us, s_steps;

static void live_set(bool on) { s_live = on; }

static bool band_step(void)
{
    unsigned total = s_n24 + s_n5;
    bool five = s_step >= s_n24;
    unsigned f = five ? s_c5[s_step - s_n24] : s_c24[s_step];
    band_t *b = five ? &s_b5 : &s_b24;
    if (rx_tune(f, 0)) {
        const uint32_t *w; uint32_t us;
        if (dump_capture(4096, s_rate, &w, &us) == DUMP_OK) {
            spec_compute(w, 4096, &s_spec);
            s_clipped += s_spec.clipped;
            band_fold(b, &s_spec, f, dump_rate_hz(s_rate));
        }
    }
    if (++s_step < total) return false;
    s_step = 0;
    band_end_pass(&s_b24);
    band_end_pass(&s_b5);
    return true;
}

static void print_band(const char *tag, const band_t *b)
{
    printf("%s floor=%d passes=%u", tag, b->floor_db, b->passes);
    for (unsigned i = 0; i < b->n; i++) {
        unsigned busy = b->passes ? b->busy[i] * 100u / b->passes : 0;
        if (b->peak[i] >= b->floor_db + BAND_BUSY_DB)
            printf(" %u:%d/%u", b->f0 + i * b->res, b->peak[i], busy);
    }
    printf("\n");
}

static void print_bands(void)
{
    print_band("BAND24", &s_b24);
    print_band("BAND5", &s_b5);
    printf("END bands clipped=%lu gain=%d draw_us=%lu step_us=%lu steps=%lu\n", (unsigned long)s_clipped, rx_gain(),
           (unsigned long)s_draw_us, (unsigned long)s_step_us, (unsigned long)s_steps);
    printf("LCD pushes=%lu timeouts=%lu\n", (unsigned long)lcd_stat_pushes(), (unsigned long)lcd_stat_timeouts());
}

#define BAR_H    30
#define PLOT_X   8
#define PLOT_W   224
#define PLOT_H   84
#define A_Y      46
#define B_Y      (A_Y + PLOT_H + 26)
#define STATUS_Y (B_Y + PLOT_H + 16)
#define FOOT_Y   (LCD_H - 22)
#define DB_TOP   (-10)
#define DB_BOT   (-70)

static int db_px(int db)
{
    if (db <= DB_BOT) return 0;
    if (db >= DB_TOP) return PLOT_H;
    return (db - DB_BOT) * PLOT_H / (DB_TOP - DB_BOT);
}

static void draw_static(void)
{
    lcd_fill(0, 0, LCD_W, LCD_H, SCP_PAGE);
    lcd_fill(0, 0, LCD_W, BAR_H, SCP_ACCENT);
    lcd_text(8, 7, "SDR", 2, SCP_INK, SCP_ACCENT);
    lcd_text(52, 11, "2.4 + 5 GHz energy", 1, SCP_INK, SCP_ACCENT);
    lcd_text(PLOT_X, A_Y - 10, "2.4 GHz", 1, SCP_CARD, SCP_PAGE);
    lcd_text(PLOT_X, B_Y - 10, "5 GHz", 1, SCP_CARD, SCP_PAGE);

    const struct { unsigned mhz; const char *l; } m24[] = {{2412,"1"},{2437,"6"},{2462,"11"},{2480,"BLE39"}};
    for (unsigned k = 0; k < 4; k++) {
        int x = PLOT_X + (int)(m24[k].mhz - B24_F0) * PLOT_W / (B24_N - 1);
        lcd_text(x - 3, A_Y + PLOT_H + 2, m24[k].l, 1, SCP_MUTED, SCP_PAGE);
    }
    const struct { unsigned mhz; const char *l; } m5[] = {{5180,"36"},{5500,"100"},{5745,"149"},{5825,"165"}};
    for (unsigned k = 0; k < 4; k++) {
        int x = PLOT_X + (int)(m5[k].mhz - B5_F0) * PLOT_W / ((B5_N - 1) * B5_RES);
        lcd_text(x - 6, B_Y + PLOT_H + 2, m5[k].l, 1, SCP_MUTED, SCP_PAGE);
    }
}

static void draw_plot(int y0, const band_t *b)
{
    static uint8_t pk[PLOT_W], lv[PLOT_W];
    int fl = db_px(b->floor_db);
    for (int x = 0; x < PLOT_W; x++) {
        unsigned i = (unsigned)x * b->n / PLOT_W;
        pk[x] = (uint8_t)db_px(b->peak[i]);
        lv[x] = (uint8_t)db_px(b->live[i]);
        if (lv[x] > pk[x]) lv[x] = pk[x];
    }
    for (int r0 = 0; r0 < PLOT_H; r0 += LCD_STRIP_ROWS) {
        int rows = PLOT_H - r0 < LCD_STRIP_ROWS ? PLOT_H - r0 : LCD_STRIP_ROWS;
        uint16_t *px = lcd_strip(PLOT_W, rows);
        if (!px) return;
        for (int r = 0; r < rows; r++) {
            int h = PLOT_H - (r0 + r);
            for (int x = 0; x < PLOT_W; x++) {
                uint16_t c = SCP_PAGE;
                if (h <= lv[x]) c = SCP_CARD;
                else if (h <= pk[x]) c = SCP_ACCENT;
                if (h == fl && c == SCP_PAGE) c = SCP_MUTED;
                px[r * PLOT_W + x] = c;
            }
        }
        lcd_strip_push(PLOT_X, y0 + r0, PLOT_W, rows);
    }
}

static void draw_status(const char *st)
{
    lcd_fill(0, STATUS_Y, LCD_W, 10, SCP_PAGE);
    lcd_text(8, STATUS_Y, st, 1, SCP_CARD, SCP_PAGE);
    lcd_fill(0, FOOT_Y, LCD_W, 22, SCP_PAGE);
    lcd_text(8, FOOT_Y, "receive-only  yellow live, orange peak", 1, SCP_SAFE, SCP_PAGE);
    lcd_text(8, FOOT_Y + 11, "BOOT clear peaks  hold: pause", 1, SCP_MUTED, SCP_PAGE);
}

static void help(void)
{
    printf("HELP f <MHz> [kHz]   tune (2130-2730, 4790-5990)\n"
           "HELP g <code> | g a  manual gain index / hardware AGC; g? shows max\n"
           "HELP r <0-5>         rate 80/40/20/10/8/4 MS/s\n"
           "HELP c [n]           capture n samples (<=16380): DC, power, clipping\n"
           "HELP s [n]           spectrum: floor and the five strongest peaks\n"
           "HELP w <f0> <f1> <step>  sweep MHz at the current rate\n"
           "HELP live 0|1        the band view (on at boot; bench scripts turn it off)\n"
           "HELP bands           print the band view (peak dB, busy %%)\n");
}

static void print_rx(void)
{
    printf("RX mhz=%u rate=%lu gain=%d gmax=%u tune_us=%lu\n", rx_mhz(),
           (unsigned long)dump_rate_hz(s_rate), rx_gain(), rx_gain_max(),
           (unsigned long)rx_last_tune_us());
}

static bool grab(unsigned n, const uint32_t **w, uint32_t *us)
{
    dump_err_t e = dump_capture(n, s_rate, w, us);
    if (e != DUMP_OK) { printf("ERR capture %s\n", dump_err_str(e)); return false; }
    return true;
}

static void cmd_capture(unsigned n)
{
    const uint32_t *w; uint32_t us;
    if (!grab(n, &w, &us)) return;
    spec_compute(w, n, &s_spec);
    printf("CAP n=%u us=%lu dc_i=%d dc_q=%d pwr=%.2fdBFS clip=%u raw0=%08lx\n", n,
           (unsigned long)us, s_spec.dc_i, s_spec.dc_q, s_spec.total_cdb / 100.0,
           s_spec.clipped, (unsigned long)w[0]);
}

static void report_peaks(const char *tag, unsigned mhz)
{
    uint16_t pk[5];
    unsigned np = spec_peaks(&s_spec, 5, 600, pk);
    printf("%s mhz=%u floor=%.1f pwr=%.1f peaks=%u", tag, mhz, s_spec.floor_cdb / 100.0,
           s_spec.total_cdb / 100.0, np);
    for (unsigned j = 0; j < np; j++)
        printf(" %+.2fMHz:%.1f", spec_bin_hz(pk[j], dump_rate_hz(s_rate)) / 1e6,
               s_spec.bin_cdb[pk[j]] / 100.0);
    printf("\n");
}

static void cmd_spectrum(unsigned n)
{
    const uint32_t *w; uint32_t us;
    if (!grab(n, &w, &us)) return;
    int64_t t0 = esp_timer_get_time();
    spec_compute(w, n, &s_spec);
    uint32_t fft_us = (uint32_t)(esp_timer_get_time() - t0);
    report_peaks("SPEC", rx_mhz());
    printf("SPECT cap_us=%lu fft_us=%lu blocks=%u clip=%u\n", (unsigned long)us,
           (unsigned long)fft_us, s_spec.blocks, s_spec.clipped);
}

static void cmd_sweep(unsigned f0, unsigned f1, unsigned step)
{
    if (!step || f1 < f0 || (f1 - f0) / step > 400) { printf("ERR sweep_args\n"); return; }
    unsigned prev = rx_mhz();
    int64_t t0 = esp_timer_get_time();
    unsigned steps = 0;
    for (unsigned f = f0; f <= f1; f += step) {
        if (!rx_tune(f, 0)) continue;
        const uint32_t *w; uint32_t us;
        if (!grab(4096, &w, &us)) break;
        spec_compute(w, 4096, &s_spec);
        report_peaks("SWP", f);
        steps++;
    }
    printf("END SWEEP steps=%u ms=%lu\n", steps, (unsigned long)((esp_timer_get_time() - t0) / 1000));
    rx_tune(prev, 0);
}

static void handle(char *line)
{
    char *argv[5] = { 0 };
    int argc = 0;
    for (char *t = strtok(line, " \t"); t && argc < 5; t = strtok(NULL, " \t")) argv[argc++] = t;
    if (!argc) return;
    const char *c = argv[0];
    unsigned a = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 0) : 0;

    if (!strcmp(c, "?") || !strcmp(c, "help")) help();
    else if (!strcmp(c, "f") && argc >= 2) {
        int khz = argc > 2 ? atoi(argv[2]) : 0;
        if (rx_tune(a, khz)) print_rx(); else printf("ERR tune_range\n");
    }
    else if (!strcmp(c, "g?")) print_rx();
    else if (!strcmp(c, "g") && argc == 2 && !strcmp(argv[1], "a")) { rx_gain_auto(); print_rx(); }
    else if (!strcmp(c, "g") && argc == 2) {
        if (rx_gain_manual(a)) print_rx(); else printf("ERR gain_range max=%u\n", rx_gain_max());
    }
    else if (!strcmp(c, "r") && argc == 2 && a <= DUMP_4MSPS) { s_rate = (dump_rate_t)a; print_rx(); }
    else if (!strcmp(c, "c")) cmd_capture(argc > 1 ? a : 4096);
    else if (!strcmp(c, "s")) cmd_spectrum(argc > 1 ? a : 4096);
    else if (!strcmp(c, "w") && argc == 4)
        cmd_sweep(a, (unsigned)strtoul(argv[2], NULL, 0), (unsigned)strtoul(argv[3], NULL, 0));
    else if (!strcmp(c, "live") && argc == 2) { live_set(a != 0); printf("OK live=%u\n", a != 0); }
    else if (!strcmp(c, "bands")) print_bands();
    else printf("ERR command\n");
}

void app_main(void)
{
    usb_serial_jtag_driver_config_t usb = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    usb_serial_jtag_vfs_use_driver();
    gpio_config_t btn = { .pin_bit_mask = 1ULL << PLAT_PIN_BOOT_BTN, .mode = GPIO_MODE_INPUT, .pull_up_en = 1 };
    gpio_config(&btn);

    printf("SDR boot: start\n");
    sc_plat_init();
    printf("SDR boot: lcd\n");
    bool screen = lcd_init() == ESP_OK;
    printf("SDR boot: lcd %s, spec\n", screen ? "ok" : "FAILED");
    spec_init();
    printf("SDR boot: rx\n");
    ESP_ERROR_CHECK(rx_init());
    printf("SDR boot: rx ok\n");
    band_init(&s_b24, B24_F0, B24_RES, B24_N);
    band_init(&s_b5, B5_F0, B5_RES, B5_N);
    s_n24 = band_centres(&s_b24, s_c24, 16);
    s_n5  = band_centres(&s_b5, s_c5, 96);
    ESP_LOGI(TAG, "internal free %u largest %u",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));

    int stage = sc_plat_survey_begin("sdr");
    if (stage >= 0) { rx_gain_manual(SURVEY_GAIN); s_live = true; }

    sc_survey_t plan;
    bool bg = stage >= 0 && sc_plat_survey_get(&plan);
    if (screen) { if (bg) sniff_begin("SDR 2.4 GHz", NULL); else draw_static(); }
    printf("READY sdr stage1 survey=%d centres=%u+%u\n", stage, s_n24, s_n5);
    print_rx();

    char line[96], st[48];
    unsigned len = 0;
    int64_t next_draw = 0, down_at = 0; bool fired = false; int low_ms = 0;
    for (;;) {
        int64_t now = esp_timer_get_time();
        bool pass_done = false;
        if (s_live && !s_paused) {
            int64_t t = esp_timer_get_time();
            pass_done = band_step();
            s_step_us = (uint32_t)(esp_timer_get_time() - t); s_steps++;
        }
        if (pass_done && stage >= 0)
            printf("SURVEY sdr pass %u/%u floor %d/%d dB clipped %lu\n", s_b24.passes, SURVEY_PASSES,
                   s_b24.floor_db, s_b5.floor_db, (unsigned long)s_clipped);
        if (pass_done && stage >= 0 && s_b24.passes >= SURVEY_PASSES) {
            static scr_sdr_t r;
            memset(&r, 0, sizeof(r));
            r.kind = SCR_SDR; r.ver = 1; r.passes = s_b24.passes; r.gain = SURVEY_GAIN;
            r.floor24 = s_b24.floor_db; r.floor5 = s_b5.floor_db; r.clipped = s_clipped;
            for (unsigned i = 0; i < B24_N; i++) { r.peak24[i] = s_b24.peak[i]; r.busy24[i] = (uint8_t)(s_b24.busy[i] * 100u / s_b24.passes); }
            for (unsigned i = 0; i < B5_N; i++)  { r.peak5[i]  = s_b5.peak[i];  r.busy5[i]  = (uint8_t)(s_b5.busy[i] * 100u / s_b5.passes); }
            print_bands();
            printf("SURVEY done passes=%u\n", r.passes);
            fflush(stdout);
            if (screen) sniff_keep();
            sc_plat_survey_finish(stage, &r, sizeof(r));
            stage = -1;
        }

        bool low = gpio_get_level(PLAT_PIN_BOOT_BTN) == 0;
        low_ms = low ? low_ms + (s_live && !s_paused ? 15 : 10) : 0;
        if (low_ms >= 30 && !down_at) { down_at = now; fired = false; }
        if (down_at && !fired && now - down_at >= HOLD_MS * 1000LL) { fired = true; s_paused = !s_paused; }
        if (!low && down_at) {
            if (!fired) { band_clear_peaks(&s_b24); band_clear_peaks(&s_b5); s_clipped = 0; }
            down_at = 0;
        }

        uint8_t ch;
        while (usb_serial_jtag_read_bytes(&ch, 1, 0) == 1) {
            if (ch == '\r' || ch == '\n') { if (len) { line[len] = 0; handle(line); len = 0; } }
            else if (len < sizeof(line) - 1) line[len++] = (char)ch;
        }

        if (screen && bg) {
            sniff_tick();
            if (now >= next_draw) {
                next_draw = now + 1000000;

                sniff_subject((now / 2000000) & 1 ? "SDR 5 GHz" : "SDR 2.4 GHz");
                snprintf(st, sizeof(st), "step %u/%u  pass %u/%u", plan.cur + 1, plan.n,
                         s_b24.passes + 1 > SURVEY_PASSES ? SURVEY_PASSES : s_b24.passes + 1, SURVEY_PASSES);
                sniff_note(st);
            }
        } else if (screen && s_live && now >= next_draw) {
            next_draw = now + 1000000;
            int64_t t = esp_timer_get_time();
            draw_plot(A_Y, &s_b24);
            draw_plot(B_Y, &s_b5);
            if (stage >= 0) snprintf(st, sizeof(st), "Survey: pass %u of %u", s_b24.passes + 1, SURVEY_PASSES);
            else snprintf(st, sizeof(st), "%s  floor %d/%d dB  gain %s", s_paused ? "Paused" : "Live",
                          s_b24.floor_db, s_b5.floor_db, rx_gain() < 0 ? "auto" : "fixed");
            draw_status(st);
            s_draw_us = (uint32_t)(esp_timer_get_time() - t);
        }
        if (!s_live || s_paused) vTaskDelay(pdMS_TO_TICKS(10));
        else vTaskDelay(1);
    }
}
