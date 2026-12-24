
#include <stdio.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lcd.h"
#include "sc_plat.h"
#include "sc_plat_style.h"
#include "plat_board.h"

static const char *TAG = "launcher";

#define MAX_SLOTS     8
#define CHIP_ID_C5    0x17
#define FLASH_16MB    4
#define HOLD_MS       1000
#define DEBOUNCE_MS   30
#define AUTOBOOT_MS   2000

typedef enum { SLOT_EMPTY, SLOT_OK, SLOT_BAD } slot_state_t;

typedef struct {
    const esp_partition_t *part;
    slot_state_t state;
    char project[32], version[32], why[40];
} slot_t;

static slot_t s_slot[MAX_SLOTS];
static int s_n, s_sel;
static const esp_partition_t *s_current;

static void check_slot(slot_t *s)
{
    uint8_t h[24];
    s->state = SLOT_EMPTY;
    s->project[0] = s->version[0] = s->why[0] = 0;
    if (esp_partition_read(s->part, 0, h, sizeof(h)) != ESP_OK) {
        snprintf(s->why, sizeof(s->why), "flash read failed"); return;
    }
    if (h[0] != 0xE9) {
        snprintf(s->why, sizeof(s->why), h[0] == 0xFF ? "nothing installed" : "no image (0x%02X)", h[0]);
        return;
    }

    esp_app_desc_t d;
    if (esp_ota_get_partition_description(s->part, &d) != ESP_OK) {
        s->state = SLOT_BAD; snprintf(s->why, sizeof(s->why), "no app descriptor"); return;
    }
    snprintf(s->project, sizeof(s->project), "%s", d.project_name);
    snprintf(s->version, sizeof(s->version), "%s", d.version);

    uint16_t chip = (uint16_t)(h[12] | (h[13] << 8));
    if (chip != CHIP_ID_C5) {
        s->state = SLOT_BAD; snprintf(s->why, sizeof(s->why), "built for chip 0x%x", chip); return;
    }
    if ((h[3] >> 4) != FLASH_16MB) {

        s->state = SLOT_BAD; snprintf(s->why, sizeof(s->why), "not a 16 MB build"); return;
    }
    s->state = SLOT_OK;
}

static void scan_slots(void)
{
    s_n = 0;
    s_current = NULL;
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, NULL);
    for (; it && s_n < MAX_SLOTS; it = esp_partition_next(it)) {
        const esp_partition_t *p = esp_partition_get(it);
        if (p->subtype == ESP_PARTITION_SUBTYPE_APP_FACTORY) continue;
        s_slot[s_n].part = p;
        check_slot(&s_slot[s_n]);
        if (boot && boot->address == p->address) s_current = p;
        s_n++;
    }
    esp_partition_iterator_release(it);
}

static void list_console(void)
{
    for (int i = 0; i < s_n; i++) {
        const slot_t *s = &s_slot[i];
        printf("LAUNCHER slot %s ota_%d at 0x%06lx size 0x%06lx: %s%s%s%s%s%s\n",
               s->part->label, s->part->subtype - ESP_PARTITION_SUBTYPE_APP_OTA_MIN,
               (unsigned long)s->part->address, (unsigned long)s->part->size,
               s->state == SLOT_EMPTY ? "empty" : s->state == SLOT_OK ? "ok" : "BAD",
               s->project[0] ? " project=" : "", s->project,
               s->why[0] ? " why=" : "", s->why,
               s_current == s->part ? " [last]" : "");
    }
    printf("LAUNCHER last=%s\n", s_current ? s_current->label : "none");
}

static char s_autoboot[17];

static const char *mode_name(const char *label)
{
    static const char *const names[][2] = {
        { "sniffcheck", "WiFi/BT" }, { "ieee154", "Zigbee/Thread" },
        { "sdr", "SDR" },            { "spare", "LoRa" },
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (!strcmp(label, names[i][0])) return names[i][1];
    return label;
}

static int slot_index(const char *label)
{
    for (int i = 0; i < s_n; i++) if (!strcmp(s_slot[i].part->label, label)) return i;
    return -1;
}

static void cycle_autoboot(void)
{
    int i = s_autoboot[0] ? slot_index(s_autoboot) : -1;
    for (i++; i < s_n && s_slot[i].state != SLOT_OK; i++) {}
    snprintf(s_autoboot, sizeof(s_autoboot), "%s", i < s_n ? s_slot[i].part->label : "");
    sc_plat_set_autoboot(s_autoboot);
    printf("LAUNCHER autoboot=%s\n", s_autoboot[0] ? s_autoboot : "launcher");
}

#define BAR_H    30
#define CARD_X   8
#define CARD_W   (LCD_W - 2 * CARD_X)
#define SLOT_Y0  38
#define SLOT_H   42
#define SLOT_GAP 4
#define BOOT_Y   (SLOT_Y0 + 4 * (SLOT_H + SLOT_GAP) + 2)
#define BOOT_H   30
#define STATUS_Y (BOOT_Y + BOOT_H + 8)
#define FOOT_Y   (LCD_H - 34)

static int row_count(void) { return s_n + 1; }
static bool on_boot_row(void) { return s_sel == s_n; }

static void card(int y, int h, bool sel)
{
    lcd_fill(CARD_X, y, CARD_W, h, sel ? SCP_CARD2 : SCP_CARD);
    if (sel) lcd_fill(CARD_X, y, 5, h, SCP_ACCENT);
}

static const char *fw_ident(const slot_t *s)
{
    static const struct { const char *proj, *name; } k[] = {
        { "sniffcheck_wsc5", "SniffCheck" }, { "sniffcheck_cyd", "SniffCheck" }, { "sc_ieee154", "802.15.4 sniffer" },
        { "sc_sdr", "SDR spectrum" },
    };
    const char *name = s->project;
    for (unsigned i = 0; i < sizeof(k) / sizeof(k[0]); i++)
        if (!strcmp(s->project, k[i].proj)) name = k[i].name;

    char ver[32];
    const char *g = strstr(s->version, "-g");
    snprintf(ver, sizeof(ver), "%s", g ? g + 2 : s->version);
    char *d = strstr(ver, "-dirt");
    if (d) *d = 0;
    static char out[64];
    snprintf(out, sizeof(out), "%s %s", name, ver);
    return out;
}

static void draw_slot(int i)
{
    const slot_t *s = &s_slot[i];
    bool sel = i == s_sel;
    uint16_t bg = sel ? SCP_CARD2 : SCP_CARD;
    int y = SLOT_Y0 + i * (SLOT_H + SLOT_GAP);
    card(y, SLOT_H, sel);
    lcd_text(CARD_X + 12, y + 6, mode_name(s->part->label), 2, s->state == SLOT_EMPTY ? SCP_DEAD : SCP_INK, bg);
    if (s_current == s->part) lcd_text(CARD_X + CARD_W - 6 * 9 - 6, y + 6, "last used", 1, SCP_MUTED, bg);
    if (s_autoboot[0] && !strcmp(s_autoboot, s->part->label))
        lcd_text(CARD_X + CARD_W - 6 * 7 - 6, y + 16, "on boot", 1, SCP_ACCENT, bg);
    char buf[80]; uint16_t fg = SCP_MUTED;
    if (s->state == SLOT_EMPTY && !strcmp(s->part->label, "spare"))
        snprintf(buf, sizeof(buf), "WIP, hardware req.");
    else if (s->state == SLOT_EMPTY) snprintf(buf, sizeof(buf), "%s", s->why[0] ? s->why : "nothing installed");
    else if (s->state == SLOT_BAD) { snprintf(buf, sizeof(buf), "won't run: %s", s->why); fg = SCP_AVOID; }
    else snprintf(buf, sizeof(buf), "%s", fw_ident(s));
    lcd_text(CARD_X + 12, y + 27, buf, 1, fg, bg);
}

static void draw_boot_row(void)
{
    bool sel = on_boot_row();
    uint16_t bg = sel ? SCP_CARD2 : SCP_CARD;
    card(BOOT_Y, BOOT_H, sel);
    int x = lcd_text(CARD_X + 12, BOOT_Y + 11, "On boot:  ", 1, SCP_INK, bg);
    lcd_fill(x, BOOT_Y + 8, CARD_X + CARD_W - x - 4, 16, bg);
    lcd_text(x, BOOT_Y + 8, s_autoboot[0] ? mode_name(s_autoboot) : "this menu", 2, SCP_INK, bg);
}

static void draw_row(int i) { if (i == s_n) draw_boot_row(); else if (i >= 0 && i < s_n) draw_slot(i); }

static void status(const char *msg, uint16_t fg)
{
    lcd_fill(0, STATUS_Y, LCD_W, 10, SCP_PAGE);
    lcd_text(CARD_X, STATUS_Y, msg, 1, fg, SCP_PAGE);
}

static void draw_footer(void)
{
    lcd_fill(0, FOOT_Y - 4, LCD_W, LCD_H - FOOT_Y + 4, SCP_PAGE);
    lcd_text(CARD_X, FOOT_Y,      "BOOT       next row", 1, SCP_CARD, SCP_PAGE);
    lcd_text(CARD_X, FOOT_Y + 11, on_boot_row() ? "hold BOOT  change it" : "hold BOOT  start it",
             1, SCP_CARD, SCP_PAGE);
    lcd_text(CARD_X, FOOT_Y + 22, "Back here: tap RESET", 1, SCP_MUTED, SCP_PAGE);
}

static void draw_all(void)
{
    lcd_fill(0, 0, LCD_W, LCD_H, SCP_PAGE);
    lcd_fill(0, 0, LCD_W, BAR_H, SCP_ACCENT);
    lcd_text(8, 7, "Firmware Modes", 2, SCP_INK, SCP_ACCENT);
    for (int i = 0; i < row_count(); i++) draw_row(i);
    draw_footer();
}

static void start(int i)
{
    if (i < 0 || i >= s_n) return;
    const slot_t *s = &s_slot[i];
    if (s->state != SLOT_OK) {
        printf("LAUNCHER ERR %s is %s\n", s->part->label, s->state == SLOT_EMPTY ? "empty" : s->why);
        status(s->state == SLOT_EMPTY ? "That slot is empty." : "That image can't run here.", SCP_AVOID);
        return;
    }
    printf("LAUNCHER boot %s (%s)\n", s->part->label, s->project);
    status("Starting...", SCP_CARD);
    fflush(stdout);
    vTaskDelay(pdMS_TO_TICKS(50));
    esp_err_t e = sc_plat_switch_to(s->part->label);
    printf("LAUNCHER ERR set_boot %s: %s\n", s->part->label, esp_err_to_name(e));
    status("Image failed verification.", SCP_AVOID);
}

static void select_next(void)
{
    int old = s_sel;
    s_sel = (s_sel + 1) % row_count();
    draw_row(old);
    draw_row(s_sel);
    draw_footer();
    printf("LAUNCHER sel %s\n", on_boot_row() ? "on-boot" : s_slot[s_sel].part->label);
}

static void hold(void)
{
    if (on_boot_row()) { cycle_autoboot(); draw_boot_row(); for (int i = 0; i < s_n; i++) draw_slot(i); }
    else start(s_sel);
}

static void handle(char *line)
{
    char *nl = strpbrk(line, "\r\n"); if (nl) *nl = 0;
    if (!strcmp(line, "ls")) { list_console(); printf("LAUNCHER autoboot=%s\n", s_autoboot[0] ? s_autoboot : "launcher"); return; }
    if (!strcmp(line, "resume")) {
        for (int i = 0; i < s_n; i++) if (s_slot[i].part == s_current) { start(i); return; }
        printf("LAUNCHER ERR nothing to resume\n"); return;
    }
    if (!strncmp(line, "boot ", 5)) {
        int i = slot_index(line + 5);
        if (i >= 0) start(i); else printf("LAUNCHER ERR no slot '%s'\n", line + 5);
        return;
    }
    if (!strncmp(line, "autoboot ", 9)) {
        const char *a = line + 9;
        if (!strcmp(a, "launcher")) a = "";
        else { int i = slot_index(a);
               if (i < 0 || s_slot[i].state != SLOT_OK) { printf("LAUNCHER ERR '%s' can't start on boot\n", a); return; } }
        snprintf(s_autoboot, sizeof(s_autoboot), "%s", a);
        sc_plat_set_autoboot(s_autoboot);
        printf("LAUNCHER autoboot=%s\n", s_autoboot[0] ? s_autoboot : "launcher");
        draw_all();
        return;
    }
    if (!strncmp(line, "survey ", 7)) {

        char *st[SC_SURVEY_MAX]; uint8_t n = 0;
        for (char *t = strtok(line + 7, ","); t && n < SC_SURVEY_MAX; t = strtok(NULL, ",")) {
            int i = slot_index(t);
            if (i < 0 || s_slot[i].state != SLOT_OK) { printf("LAUNCHER ERR '%s' can't run\n", t); return; }
            st[n++] = t;
        }
        if (!n || sc_plat_survey_start((const char *const *)st, n, "bench") != ESP_OK) { printf("LAUNCHER ERR survey\n"); return; }
        printf("LAUNCHER survey started: %u stages\n", n);
        fflush(stdout);
        sc_plat_switch_to(st[0]);
        printf("LAUNCHER ERR could not start %s\n", st[0]);
        return;
    }
    if (line[0]) printf("LAUNCHER ERR command (ls | boot <slot> | resume | autoboot <slot|launcher> | survey <slot,...>)\n");
}

typedef enum { EV_NONE, EV_PRESS, EV_HOLD } ev_t;

static ev_t button_poll(void)
{
    static int low_ms; static int64_t down_at; static bool fired;
    bool low = gpio_get_level(PLAT_PIN_BOOT_BTN) == 0;
    low_ms = low ? low_ms + 10 : 0;
    if (low_ms == DEBOUNCE_MS) { down_at = esp_timer_get_time(); fired = false; }
    if (low_ms >= DEBOUNCE_MS && !fired && esp_timer_get_time() - down_at >= HOLD_MS * 1000LL) {
        fired = true; return EV_HOLD;
    }
    if (!low && down_at) { down_at = 0; if (!fired) return EV_PRESS; }
    return EV_NONE;
}

static bool console_poll(char *line, unsigned *len)
{
    uint8_t c;
    while (usb_serial_jtag_read_bytes(&c, 1, 0) == 1) {
        if (c == '\n' || c == '\r') { line[*len] = 0; bool any = *len; *len = 0; if (any) return true; }
        else if (*len < 63) line[(*len)++] = (char)c;
    }
    return false;
}

static bool countdown(int i, char *line, unsigned *len)
{
    for (int left = AUTOBOOT_MS; left > 0; left -= 10) {
        if (left % 1000 == 0 || left == AUTOBOOT_MS) {
            char m[48];
            snprintf(m, sizeof(m), "Starting %s in %d. BOOT: stay", mode_name(s_slot[i].part->label), (left + 999) / 1000);
            status(m, SCP_CARD);
        }
        if (button_poll() != EV_NONE || console_poll(line, len)) {
            status("Staying in Firmware Modes.", SCP_CARD);
            printf("LAUNCHER autoboot cancelled\n");
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return true;
}

void app_main(void)
{
    usb_serial_jtag_driver_config_t usb = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    usb_serial_jtag_vfs_use_driver();

    gpio_config_t btn = { .pin_bit_mask = 1ULL << PLAT_PIN_BOOT_BTN, .mode = GPIO_MODE_INPUT,
                          .pull_up_en = GPIO_PULLUP_ENABLE };
    gpio_config(&btn);

    if (sc_plat_init() != ESP_OK) ESP_LOGE(TAG, "nvs unusable: no boot choice, no surveys");
    esp_err_t e = lcd_init();
    if (e != ESP_OK) ESP_LOGE(TAG, "display: %s (console still works)", esp_err_to_name(e));

    scan_slots();
    for (int i = 0; i < s_n; i++) if (s_slot[i].part == s_current) s_sel = i;
    if (!sc_plat_autoboot(s_autoboot, sizeof(s_autoboot))) s_autoboot[0] = 0;
    int boot_i = s_autoboot[0] ? slot_index(s_autoboot) : -1;

    esp_reset_reason_t why = esp_reset_reason();

    bool asked = why == ESP_RST_SW || why == ESP_RST_PANIC;

    if (e == ESP_OK) draw_all();
    printf("LAUNCHER ready reset_reason=%d\n", (int)why);
    list_console();
    printf("LAUNCHER autoboot=%s\n", s_autoboot[0] ? s_autoboot : "launcher");

    sc_survey_t sv;
    if (sc_plat_survey_get(&sv)) {
        sc_plat_survey_close();
        printf("LAUNCHER survey cancelled at stage %u/%u\n", sv.cur + 1, sv.n);
        status("Survey cancelled.", SCP_CAUTION);
        asked = true;
    }

    char line[64]; unsigned len = 0;
    if (!asked && boot_i >= 0) {
        if (s_slot[boot_i].state != SLOT_OK) {
            status("Boot choice can't run: staying here.", SCP_AVOID);
            printf("LAUNCHER ERR autoboot %s not runnable\n", s_autoboot);
        } else if (countdown(boot_i, line, &len)) {
            start(boot_i);
        }
    }

    for (;;) {
        ev_t ev = button_poll();
        if (ev == EV_PRESS) select_next();
        else if (ev == EV_HOLD) hold();
        if (console_poll(line, &len)) handle(line);
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
