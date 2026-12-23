
#include "sv_gps.h"
#include "tds3_pins.h"

#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "sv_gps";

#define GPS_RX_BUF 2048
#define NMEA_MAX   128

static sv_gps_fix_t s_fix = { .age_ms = UINT32_MAX, .sog_cms = UINT16_MAX };
static SemaphoreHandle_t s_mtx;
static int64_t s_last_sentence_us;

static volatile uint32_t s_pps_count;
static volatile int64_t  s_pps_last_us;

static void IRAM_ATTR pps_isr(void *arg)
{
    (void)arg;
    s_pps_count++;
    s_pps_last_us = esp_timer_get_time();
}

static int32_t nmea_to_e7(const char *field, const char *hemi)
{
    if (!field || !*field || !hemi || !*hemi) {
        return 0;
    }

    const char *dot = strchr(field, '.');
    if (!dot || (dot - field) < 3) {
        return 0;
    }

    const int deg_digits = (int)(dot - field) - 2;
    char degbuf[4] = {0};
    memcpy(degbuf, field, (size_t)deg_digits);

    const double deg = atof(degbuf);
    const double min = atof(dot - 2);
    double val = deg + (min / 60.0);

    if (*hemi == 'S' || *hemi == 'W') {
        val = -val;
    }
    return (int32_t)(val * 1e7);
}

static int nmea_split(char *s, char *out[], int max)
{
    int n = 0;
    char *p = s;
    out[n++] = p;
    while (*p && n < max) {
        if (*p == ',') {
            *p = '\0';
            out[n++] = p + 1;
        } else if (*p == '*') {
            *p = '\0';
            break;
        }
        p++;
    }
    return n;
}

static bool is_sentence(const char *s, const char *type)
{
    return s[0] == '$' && strncmp(s + 3, type, 3) == 0;
}

static void parse_gga(char *s)
{
    char *f[16] = {0};
    const int n = nmea_split(s, f, 16);
    if (n < 10) {
        return;
    }

    xSemaphoreTake(s_mtx, portMAX_DELAY);
    s_fix.quality = (uint8_t)atoi(f[6]);
    s_fix.sats = (uint8_t)atoi(f[7]);
    s_fix.hdop_e2 = (uint16_t)(atof(f[8]) * 100.0);

    if (s_fix.quality > 0) {
        s_fix.lat_e7 = nmea_to_e7(f[2], f[3]);
        s_fix.lon_e7 = nmea_to_e7(f[4], f[5]);
        s_fix.alt_cm = (int32_t)(atof(f[9]) * 100.0);
    }
    xSemaphoreGive(s_mtx);
}

static bool nmea_checksum_ok(const char *s)
{
    uint8_t x = 0;
    const char *p = s + 1;
    while (*p && *p != '*') {
        x ^= (uint8_t)*p++;
    }
    if (*p != '*' || !p[1] || !p[2]) {
        return false;
    }
    char hex[3] = { p[1], p[2], 0 };
    char *end;
    const long want = strtol(hex, &end, 16);
    return *end == 0 && want == x;
}

static int two(const char *s)
{
    return (s[0] - '0') * 10 + (s[1] - '0');
}

static bool digits(const char *s, int n)
{
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

static int64_t days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const int yoe = y - era * 400;
    const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + doe - 719468;
}

static void rmc_clock(char *const f[], int n)
{
    if (n < 10 || f[2][0] != 'A') {
        return;
    }
    const char *t = f[1], *d = f[9];
    if (strlen(t) < 6 || strlen(d) != 6 || !digits(t, 6) || !digits(d, 6)) {
        return;
    }
    const int hh = two(t), mi = two(t + 2), ss = two(t + 4);
    const int dd = two(d), mo = two(d + 2), yy = 2000 + two(d + 4);
    if (yy < 2024 || yy > 2079 || mo < 1 || mo > 12 || dd < 1 || dd > 31 ||
        hh > 23 || mi > 59 || ss > 60) {
        return;
    }
    const int64_t utc = days_from_civil(yy, mo, dd) * 86400 + hh * 3600 + mi * 60 + ss;

    const int64_t now_us = esp_timer_get_time();
    const int64_t pps_age = s_pps_last_us ? now_us - s_pps_last_us : INT64_MAX;
    const bool pps = pps_age >= 0 && pps_age < 1000000;
    const int64_t want_us = utc * 1000000LL + (pps ? pps_age : 0);

    struct timeval now;
    gettimeofday(&now, NULL);
    const int64_t off_us = want_us - ((int64_t)now.tv_sec * 1000000LL + now.tv_usec);
    const int64_t tol_us = pps ? 100000 : 2500000;
    if (off_us >= -tol_us && off_us <= tol_us) {
        return;
    }
    const struct timeval tv = { .tv_sec = (time_t)(want_us / 1000000),
                                .tv_usec = (suseconds_t)(want_us % 1000000) };
    if (settimeofday(&tv, NULL) == 0) {
        ESP_LOGI(TAG, "clock set from GPS%s: %04d-%02d-%02d %02d:%02d:%02d UTC "
                      "(was %+lld ms out)",
                 pps ? " + PPS" : "", yy, mo, dd, hh, mi, ss, (long long)(off_us / 1000));
    }
}

static void parse_rmc(char *s)
{
    const bool sum_ok = nmea_checksum_ok(s);
    char *f[16] = {0};
    const int n = nmea_split(s, f, 16);
    if (n < 3) {
        return;
    }

    uint16_t sog = UINT16_MAX;
    if (f[2][0] == 'A' && n > 7 && f[7] && f[7][0]) {
        const double cms = atof(f[7]) * 51.444;
        sog = cms < 0 ? 0 : cms > 65000 ? 65000 : (uint16_t)cms;
    }
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    s_fix.valid = (f[2][0] == 'A');
    s_fix.sog_cms = sog;
    xSemaphoreGive(s_mtx);

    if (sum_ok) {
        rmc_clock(f, n);
    }
}

static void send_cas(const char *body)
{
    uint8_t x = 0;
    for (const char *p = body; *p; p++) {
        x ^= (uint8_t)*p;
    }
    char cmd[48];
    const int n = snprintf(cmd, sizeof(cmd), "$%s*%02X\r\n", body, x);
    if (n > 0 && n < (int)sizeof(cmd)) {
        uart_write_bytes(TDS3_GPS_UART_NUM, cmd, (size_t)n);
    }
}

#define BAUD_SLOW      9600
#define BAUD_FAST    115200
#define PROBE_MS       3000

static volatile sv_gps_wire_t s_tx_wire = SV_GPS_WIRE_UNTESTED;
static uint32_t s_baud = BAUD_SLOW;

static void set_baud(uint32_t b)
{
    uart_wait_tx_done(TDS3_GPS_UART_NUM, pdMS_TO_TICKS(200));
    uart_set_baudrate(TDS3_GPS_UART_NUM, b);
    uart_flush_input(TDS3_GPS_UART_NUM);
    s_baud = b;
}

static void link_step(uint32_t good, int64_t now_us)
{
    static enum { FIND, SWITCHED, DONE } state = FIND;
    static int64_t t0;
    static uint32_t g0;
    if (!t0) {
        t0 = now_us;
    }
    const int64_t el = now_us - t0;
    switch (state) {
    case FIND:
        if (good - g0 >= 5) {
            if (s_baud == BAUD_FAST) {

                s_tx_wire = SV_GPS_WIRE_OK;
                ESP_LOGI(TAG, "link: module already at %d baud (kept from before "
                              "a warm reset) - GPIO3 -> module RX OK", BAUD_FAST);
                state = DONE;
                break;
            }
            send_cas("PCAS01,5");
            set_baud(BAUD_FAST);
            t0 = now_us;
            g0 = good;
            state = SWITCHED;
        } else if (el > PROBE_MS * 1000LL) {

            set_baud(s_baud == BAUD_SLOW ? BAUD_FAST : BAUD_SLOW);
            t0 = now_us;
            g0 = good;
        }
        break;
    case SWITCHED:
        if (good - g0 >= 5) {
            s_tx_wire = SV_GPS_WIRE_OK;
            ESP_LOGI(TAG, "link: %d baud - module followed the command, so "
                          "GPIO3 -> module RX OK; GPIO2 <- module TX OK", BAUD_FAST);
            state = DONE;
        } else if (el > PROBE_MS * 1000LL) {
            set_baud(BAUD_SLOW);
            s_tx_wire = SV_GPS_WIRE_NO_REPLY;
            ESP_LOGW(TAG, "link: module did not follow $PCAS01 - check GPIO3 -> "
                          "module RX; staying at %d baud, cold restart will not work",
                     BAUD_SLOW);
            state = DONE;
        }
        break;
    case DONE:
        break;
    }
}

static sv_gps_wire_t s_pps_wire = SV_GPS_WIRE_UNTESTED;

static void pps_check_step(int64_t now_us)
{
    static int64_t locked_since;
    if (s_pps_wire != SV_GPS_WIRE_UNTESTED) {
        return;
    }
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    const bool locked = s_fix.valid && s_fix.quality > 0;
    xSemaphoreGive(s_mtx);
    if (!locked) {
        locked_since = 0;
        return;
    }
    if (!locked_since) {
        locked_since = now_us;
    }
    if (s_pps_count >= 3) {
        s_pps_wire = SV_GPS_WIRE_OK;
        ESP_LOGI(TAG, "wiring: PPS -> GPIO%d OK (%" PRIu32 " pulses while locked)",
                 TDS3_GPS_PPS_GPIO, s_pps_count);
    } else if (now_us - locked_since > 10000000LL) {
        s_pps_wire = SV_GPS_WIRE_NO_REPLY;
        ESP_LOGW(TAG, "wiring: no PPS on GPIO%d after 10 s locked - check the "
                      "PPS wire (the rest of the GPS does not need it)",
                 TDS3_GPS_PPS_GPIO);
    }
}

void sv_gps_pps(uint32_t *count, uint32_t *age_ms, sv_gps_wire_t *wire)
{
    const int64_t last = s_pps_last_us;
    if (count) {
        *count = s_pps_count;
    }
    if (age_ms) {
        *age_ms = last ? (uint32_t)((esp_timer_get_time() - last) / 1000) : UINT32_MAX;
    }
    if (wire) {
        *wire = s_pps_wire;
    }
}

sv_gps_wire_t sv_gps_wire(uint32_t *baud)
{
    if (baud) {
        *baud = s_baud;
    }
    return s_tx_wire;
}

static void gps_task(void *arg)
{
    (void)arg;
    static char line[NMEA_MAX];
    int len = 0;
    uint8_t byte;
    uint32_t sentences = 0;
    int64_t last_report = 0;
    uint32_t silent_reports = 0;

    for (;;) {
        const int got = uart_read_bytes(TDS3_GPS_UART_NUM, &byte, 1, pdMS_TO_TICKS(1000));
        if (got == 1) {
            if (byte == '\n' || byte == '\r') {
                line[len] = '\0';

                if (len > 6 && line[0] == '$' && nmea_checksum_ok(line)) {
                    s_last_sentence_us = esp_timer_get_time();
                    sentences++;

                    if (is_sentence(line, "GGA")) {
                        parse_gga(line);
                    } else if (is_sentence(line, "RMC")) {
                        parse_rmc(line);
                    }
                }
                len = 0;
            } else if (len < NMEA_MAX - 1) {
                line[len++] = (char)byte;
            } else {
                len = 0;
            }
        }

        const int64_t now = esp_timer_get_time();
        link_step(sentences, now);
        pps_check_step(now);
        if (now - last_report > 10000000) {
            last_report = now;
            sv_gps_fix_t f;
            sv_gps_get(&f);

            if (sentences == 0 && (silent_reports++ < 3 || silent_reports % 60 == 0)) {
                ESP_LOGW(TAG, "no NMEA on RX=GPIO%d - check TX/RX are crossed, "
                              "and that the module has power",
                         TDS3_GPS_RX_GPIO);
            } else if (sentences) {
                ESP_LOGI(TAG, "%" PRIu32 " sentences, quality=%u sats=%u valid=%d "
                              "lat=%ld lon=%ld pps=%" PRIu32,
                         sentences, (unsigned)f.quality, (unsigned)f.sats,
                         (int)f.valid, (long)f.lat_e7, (long)f.lon_e7, s_pps_count);
            }
        }
    }
}

esp_err_t sv_gps_init(void)
{
    s_mtx = xSemaphoreCreateMutex();
    ESP_RETURN_ON_FALSE(s_mtx, ESP_ERR_NO_MEM, TAG, "mutex");

    const uart_config_t cfg = {
        .baud_rate = TDS3_GPS_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_RETURN_ON_ERROR(uart_driver_install(TDS3_GPS_UART_NUM, GPS_RX_BUF, 0, 0, NULL, 0),
                        TAG, "uart install");
    ESP_RETURN_ON_ERROR(uart_param_config(TDS3_GPS_UART_NUM, &cfg), TAG, "uart config");
    ESP_RETURN_ON_ERROR(uart_set_pin(TDS3_GPS_UART_NUM, TDS3_GPS_TX_GPIO, TDS3_GPS_RX_GPIO,
                                     UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE),
                        TAG, "uart pins");

    const gpio_config_t pps = {
        .pin_bit_mask = 1ULL << TDS3_GPS_PPS_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_down_en = GPIO_PULLDOWN_ENABLE,
        .intr_type = GPIO_INTR_POSEDGE,
    };
    esp_err_t perr = gpio_config(&pps);
    if (perr == ESP_OK) {
        perr = gpio_install_isr_service(0);
        if (perr == ESP_ERR_INVALID_STATE) {
            perr = ESP_OK;
        }
    }
    if (perr == ESP_OK) {
        perr = gpio_isr_handler_add(TDS3_GPS_PPS_GPIO, pps_isr, NULL);
    }
    if (perr != ESP_OK) {
        ESP_LOGW(TAG, "PPS on GPIO%d unavailable: %s", TDS3_GPS_PPS_GPIO,
                 esp_err_to_name(perr));
    }

    xTaskCreate(gps_task, "gps", 4096, NULL, 3, NULL);

    ESP_LOGI(TAG, "ATGM336H on UART%d: RX=GPIO%d TX=GPIO%d @ %d baud",
             TDS3_GPS_UART_NUM, TDS3_GPS_RX_GPIO, TDS3_GPS_TX_GPIO, TDS3_GPS_BAUD);
    return ESP_OK;
}

void sv_gps_get(sv_gps_fix_t *out)
{
    if (!out) {
        return;
    }
    xSemaphoreTake(s_mtx, portMAX_DELAY);
    *out = s_fix;
    out->age_ms = s_last_sentence_us
        ? (uint32_t)((esp_timer_get_time() - s_last_sentence_us) / 1000)
        : UINT32_MAX;
    xSemaphoreGive(s_mtx);
}

void sv_gps_cold_restart(void)
{

    static const char cmd[] = "$PCAS10,2*1E\r\n";

    uart_write_bytes(TDS3_GPS_UART_NUM, cmd, sizeof(cmd) - 1);

    xSemaphoreTake(s_mtx, portMAX_DELAY);
    memset(&s_fix, 0, sizeof(s_fix));
    xSemaphoreGive(s_mtx);

    ESP_LOGI(TAG, "cold restart sent - expect 30s+ to re-acquire");
}
