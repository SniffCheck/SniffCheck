#include "tds3_theme.h"

static const tds3_theme_t s_themes[TDS3_THEME_COUNT] = {
    [TDS3_THEME_DARK] = {

        .name = "Dog Park dark",
        .bg = 0x241a0e, .panel = 0x3a2a18, .panel_alt = 0x4a3620,
        .border = 0xc8a25a, .border2 = 0x8a6a3a,
        .text = 0xf3e4bf, .muted = 0xc9ac7e,
        .accent = 0xffcf4a, .accent2 = 0xf0a83a, .on_accent = 0x3f2a14,
        .shadow = 0x100a04,
        .good = 0x5ec98a, .warn = 0xffc94a, .caution = 0xff9f5e, .bad = 0xff6b6b,
        .dead = 0x6b5a3e,
        .wifi = 0x6db3f2, .ble = 0xb79cf0, .track = 0xffab5e, .drone = 0xf07ac0,
        .series = { 0x6db3f2, 0xb79cf0, 0xffab5e, 0xf07ac0, 0x5ec98a, 0x4fd0d0 },
    },
    [TDS3_THEME_MIDNIGHT] = {

        .name = "Midnight",
        .bg = 0x05070d, .panel = 0x0e1424, .panel_alt = 0x141d33,
        .border = 0x1d2740, .border2 = 0x2b3a5c,
        .text = 0xdfe7f5, .muted = 0x7987a8,
        .accent = 0x7aa2ff, .accent2 = 0x9db9ff, .on_accent = 0x05070d,
        .shadow = 0x02040a,
        .good = 0x56d0a0, .warn = 0xf0c05a, .caution = 0xf0995a, .bad = 0xf06a63,
        .dead = 0x3b4560,
        .wifi = 0x6db3f2, .ble = 0xb79cf0, .track = 0xffab5e, .drone = 0xf07ac0,
        .series = { 0x6db3f2, 0xb79cf0, 0xffab5e, 0xf07ac0, 0x56d0a0, 0x4fd0d0 },
    },
    [TDS3_THEME_LIGHT] = {

        .name = "Dog Park",
        .bg = 0xffd93b, .panel = 0xfff7d6, .panel_alt = 0xffc24a,
        .border = 0x3f2a14, .border2 = 0x8a5a2e,
        .text = 0x3f2a14, .muted = 0x7a5a34,
        .accent = 0xff8a1e, .accent2 = 0xe0701a, .on_accent = 0x3f2a14,
        .shadow = 0x3f2a14,
        .good = 0x2fa85a, .warn = 0xe0a500, .caution = 0xe5701a, .bad = 0xd63838,
        .dead = 0xa8926c,
        .wifi = 0x2f7fd6, .ble = 0x7a52d6, .track = 0xe5701a, .drone = 0xd6489a,
        .series = { 0x2f7fd6, 0x7a52d6, 0xe5701a, 0xd6489a, 0x2fa85a, 0x0f9b9b },
    },
    [TDS3_THEME_CONTRAST] = {

        .name = "High contrast",
        .bg = 0x000000, .panel = 0x000000, .panel_alt = 0x1a1a1a,
        .border = 0xffffff, .border2 = 0xcccccc,
        .text = 0xffffff, .muted = 0xd0d0d0,
        .accent = 0x00e5ff, .accent2 = 0x00b4cc, .on_accent = 0x000000,
        .shadow = 0x000000,
        .good = 0x00ff6a, .warn = 0xffd400, .caution = 0xff9500, .bad = 0xff3b30,
        .dead = 0x707070,
        .wifi = 0x00e5ff, .ble = 0xff7bff, .track = 0xffd400, .drone = 0xff3b30,
        .series = { 0x00e5ff, 0x00ff6a, 0xffd400, 0xff7bff, 0xff3b30, 0xffffff },
    },
};

static tds3_theme_id_t s_active = TDS3_THEME_LIGHT;

const tds3_theme_t *tds3_theme(void)
{
    return &s_themes[s_active];
}

bool tds3_theme_set(tds3_theme_id_t id)
{

    if (id < 0 || id >= TDS3_THEME_COUNT) {
        return false;
    }
    s_active = id;
    return true;
}

tds3_theme_id_t tds3_theme_id(void)
{
    return s_active;
}

const char *tds3_theme_name(tds3_theme_id_t id)
{
    if (id < 0 || id >= TDS3_THEME_COUNT) {
        return "?";
    }
    return s_themes[id].name;
}
