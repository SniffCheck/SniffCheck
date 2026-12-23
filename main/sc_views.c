
#include "sc_views.h"
#include "sc_summary.h"
#include "display.h"
#include "physical_device_cluster.h"

#include <stdio.h>
#include <string.h>

#define ROW_Y0   22
#define ROW_H    10

#define ROWS_PER_PAGE  ((DISPLAY_H - ROW_Y0 - 20) / ROW_H)

static void row(int idx, const char *text, uint16_t fg)
{
    display_draw_string(2, ROW_Y0 + idx * ROW_H, text, fg, UI_THEME_BG, 1);
}

static void empty_view(const char *what)
{
    display_draw_string(2, ROW_Y0 + ROW_H, what, UI_THEME_MUTED, UI_THEME_BG, 1);
}

#define CHAN_MAX 200

static uint8_t chan_histogram(const sc_view_data_t *d,
                              uint8_t *chans, uint8_t *counts, uint8_t max_out)
{
    uint8_t seen[CHAN_MAX] = {0};

    for (uint16_t i = 0; i < d->score_count; i++) {
        uint8_t c = d->scores[i].channel;
        if (c < CHAN_MAX && seen[c] < 255) seen[c]++;
    }

    uint8_t n = 0;
    for (uint16_t c = 0; c < CHAN_MAX && n < max_out; c++) {
        if (!seen[c]) continue;
        chans[n]  = (uint8_t)c;
        counts[n] = seen[c];
        n++;
    }
    return n;
}

static uint8_t channels_pages(const sc_view_data_t *d)
{
    uint8_t chans[64], counts[64];
    uint8_t n = chan_histogram(d, chans, counts, 64);
    if (!n) return 0;
    return (uint8_t)((n + ROWS_PER_PAGE - 1) / ROWS_PER_PAGE);
}

static void channels_render(const sc_view_data_t *d, uint8_t page)
{
    uint8_t chans[64], counts[64];
    uint8_t n = chan_histogram(d, chans, counts, 64);

    display_page_begin();
    display_details_chrome("CHANNELS", page, channels_pages(d));

    if (!n) {
        empty_view("No networks scanned yet.");
        return;
    }

    uint8_t busiest = 1;
    for (uint8_t i = 0; i < n; i++)
        if (counts[i] > busiest) busiest = counts[i];

    const int bar_x   = 60;
    const int bar_max = DISPLAY_W - bar_x - 4;

    uint8_t first = (uint8_t)(page * ROWS_PER_PAGE);
    for (uint8_t i = 0; i < ROWS_PER_PAGE && (first + i) < n; i++) {
        uint8_t c   = chans[first + i];
        uint8_t cnt = counts[first + i];
        bool    is5 = (c > 14);

        char label[20];
        snprintf(label, sizeof(label), "%s %3u  %2u",
                 is5 ? "5G" : "2G", (unsigned)c, (unsigned)cnt);
        row(i, label, is5 ? UI_THEME_WIFI : UI_THEME_TITLE);

        int w = (bar_max * cnt) / busiest;
        if (w < 1) w = 1;
        display_fill_rect(bar_x, ROW_Y0 + i * ROW_H + 1, w, ROW_H - 3,
                          is5 ? UI_THEME_WIFI : UI_THEME_TITLE);
    }
}

static uint8_t clusters_pages(const sc_view_data_t *d)
{
    (void)d;
    uint8_t n = pdc_cluster_count();
    if (!n) return 0;
    return (uint8_t)((n + ROWS_PER_PAGE - 1) / ROWS_PER_PAGE);
}

static void clusters_render(const sc_view_data_t *d, uint8_t page)
{
    uint8_t n = pdc_cluster_count();

    display_page_begin();
    display_details_chrome("CLUSTERS", page, clusters_pages(d));

    if (!n) {
        empty_view("No device clusters found.");
        return;
    }

    uint8_t first = (uint8_t)(page * ROWS_PER_PAGE);
    for (uint8_t i = 0; i < ROWS_PER_PAGE && (first + i) < n; i++) {
        const pdc_cluster_t *c = pdc_cluster_get((uint8_t)(first + i));
        if (!c) continue;

        const uint8_t *mac = (c->member_count > 0)
                           ? pdc_node_mac(c->members[0].kind, c->members[0].idx)
                           : NULL;

        char label[28];
        if (mac)
            snprintf(label, sizeof(label), "%02X:%02X:%02X %ux %u%%",
                     mac[0], mac[1], mac[2],
                     (unsigned)c->total_members, (unsigned)c->confidence);
        else
            snprintf(label, sizeof(label), "cluster %u  %ux",
                     (unsigned)(first + i), (unsigned)c->total_members);

        row(i, label, (c->total_members > 1) ? UI_THEME_TITLE : UI_THEME_MUTED);
    }
}

static const sc_view_t s_views[] = {
    { "SUMMARY",  sc_summary_pages, sc_summary_render },
    { "CHANNELS", channels_pages, channels_render },
    { "CLUSTERS", clusters_pages, clusters_render },
};

uint8_t sc_view_count(void)
{
    return (uint8_t)(sizeof(s_views) / sizeof(s_views[0]));
}

const sc_view_t *sc_view_get(uint8_t i)
{
    if (i >= sc_view_count()) return NULL;
    return &s_views[i];
}
