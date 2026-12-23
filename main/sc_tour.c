#include "sc_tour.h"
#include "sc_nvs.h"

#include "display.h"
#include "nvs.h"
#include "esp_log.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "sc_tour";

#define TOUR_NS   "sctour"
#define TOUR_KEY  "done"

const sc_page_t *sc_adv_tour_open(uint8_t what);

enum {
    TOUR_OPEN_SECTIONS = 0, TOUR_OPEN_SUMMARY, TOUR_OPEN_SUMCFG,
    TOUR_OPEN_WIFI, TOUR_OPEN_BLE, TOUR_OPEN_PRIVACY, TOUR_OPEN_CLUSTERS,
    TOUR_OPEN_ENVIRONMENTS, TOUR_OPEN_WALKS, TOUR_OPEN_SD, TOUR_OPEN_TOOLS,
    TOUR_OPEN_SETTINGS, TOUR_OPEN_MOTION, TOUR_OPEN_THEME,
    TOUR_DO_SCAN, TOUR_DO_BASIC,
    TOUR_OPEN_ONE_WIFI, TOUR_OPEN_ONE_BLE, TOUR_OPEN_CANARY,
};

static const sc_page_t *open_summary(void)      { return sc_adv_tour_open(TOUR_OPEN_SUMMARY); }
static const sc_page_t *open_sumcfg(void)       { return sc_adv_tour_open(TOUR_OPEN_SUMCFG); }
static const sc_page_t *open_privacy(void)      { return sc_adv_tour_open(TOUR_OPEN_PRIVACY); }
static const sc_page_t *open_environments(void) { return sc_adv_tour_open(TOUR_OPEN_ENVIRONMENTS); }
static const sc_page_t *open_sd(void)           { return sc_adv_tour_open(TOUR_OPEN_SD); }
static const sc_page_t *open_tools(void)        { return sc_adv_tour_open(TOUR_OPEN_TOOLS); }
static const sc_page_t *open_settings(void)     { return sc_adv_tour_open(TOUR_OPEN_SETTINGS); }
static const sc_page_t *open_motion(void)       { return sc_adv_tour_open(TOUR_OPEN_MOTION); }
static const sc_page_t *open_basic(void)        { return sc_adv_tour_open(TOUR_DO_BASIC); }
static const sc_page_t *open_one_wifi(void)     { return sc_adv_tour_open(TOUR_OPEN_ONE_WIFI); }
static const sc_page_t *open_one_ble(void)      { return sc_adv_tour_open(TOUR_OPEN_ONE_BLE); }
static const sc_page_t *open_canary(void)      { return sc_adv_tour_open(TOUR_OPEN_CANARY); }

static bool s_scanned;

static const sc_page_t *do_scan(void)
{
    if (s_scanned) return NULL;
    s_scanned = true;
    return sc_adv_tour_open(TOUR_DO_SCAN);
}

typedef struct {
    const char        *name;
    const char *const *cards;
    uint8_t            n;

    const sc_page_t *(*open)(void);
    const char        *action;
} tour_section_t;

static const char *const c_start[] = {
  "A dog notices things you can't. It hears something down the street and "
  "lets you know long before you have any idea it's there.\n"
  "SniffCheck does that with radio. Every phone, laptop, tracker and router "
  "around you is broadcasting all the time and none of it is visible. This "
  "picks it up and shows you what it sniffed out.",

  "It only listens. It doesn't connect to anything and it doesn't transmit, "
  "unless you turn on a feature that says it will.\n"
  "Nothing has been scanned yet. It won't start on its own the first time. "
  "That part is up to you.",

  "Three buttons on every screen.\n"
  "[Next] moves through this walkthrough, and turns pages elsewhere.\n"
  "[Sel] does the one thing a card asks for, when it asks.\n"
  "[Back] goes up one level.\n"
  "Most cards do nothing on [Sel]. The last card of each part tells you when "
  "it does.",
};

static const char *const c_scan[] = {
  "A scan sweeps WiFi on 2.4 and 5 GHz then listens for Bluetooth.\n"
  "It's receive only. Nothing gets sent and nothing gets joined. The device "
  "is listening, the same way you would listen to a room.",

  "This one is short so the rest of the walkthrough has something real to "
  "point at. It hears less than a full scan does and that's the only "
  "difference.\n"
  "The screen shows the scan while it runs, then brings you back here and "
  "moves on.",
};

static const char *const c_boot[] = {
  "You can have it scan every time it powers on, or wait for you to ask.\n"
  "On is convenient. Off means the radio does nothing at all until you say "
  "so.",

  "Settings opens on [Sel]. Boot scan is the second row, tap it to switch "
  "it.\n"
  "Press [Back] when you're done and the walkthrough carries on.",
};

static const char *const c_wifi[] = {
  "Every network it heard, strongest first, coloured by how much attention "
  "it's worth.\n"
  "A colour is a judgement about evidence, not an accusation. The pages "
  "behind it show you what that evidence was.",

  "This opens the strongest network it found. You get its address, who made "
  "it, how it's secured, what it supports, and anything odd about it.\n"
  "[Next] turns those pages. [Back] comes out.",
};

static const char *const c_ble[] = {
  "Every Bluetooth device it heard, what it is and who made it.\n"
  "It reads the service data devices broadcast, so it picks out trackers "
  "like Tile and Samsung's, and Google Fast Pair. A Fast Pair device "
  "carrying an account key belongs to somebody, and that's what makes it "
  "findable.",

  "Private addresses are supposed to change every few minutes. If one hasn't "
  "changed in a long time it says so.\n"
  "This opens the closest device it found. [Back] comes out.",
};

static const char *const c_priv[] = {
  "What the devices around you are giving away. The networks phones ask for "
  "by name, the names devices call themselves, whether something can be "
  "followed even though it randomises its address.",

  "Every count on this screen opens the list behind it. There's no number "
  "here you can't check.\n"
  "[Back] comes out when you've had a look.",
};

static const char *const c_sum[] = {
  "The summary is the whole scan in a handful of pages. A verdict, what's "
  "around you, signal and channel use, how secure the networks are, and what "
  "kind of devices are in range.\n"
  "One block per page.",

  "[Next] turns the blocks once you're in. [Back] comes out.",
};

static const char *const c_sumcfg[] = {
  "You pick which blocks show up and what order they come in.\n"
  "Turn one off and it stops taking a page. It isn't hidden though. "
  "Everything you switched off is listed together at the end so you can "
  "always see what you're not being shown.",

  "Tap a block to switch it. Change the order moves a block up, so to move "
  "one down you move the one below it up.\n"
  "[Back] comes out.",
};

static const char *const c_env[] = {
  "It can learn a room and recognise it next time, off the access points "
  "that are always there.\n"
  "It's switched off until you ask for it. It remembers places across "
  "reboots so that's something to turn on deliberately.",

  "A place is remembered by a few nearby access points, not everything in "
  "earshot. A router three streets away is always there and tells you "
  "nothing about which room you're in. One has to turn up on several scans "
  "before it counts.",

  "You can overrule all of that. Open an environment, then Add from this "
  "scan, and pick whatever you want, including a faint one it would never "
  "have chosen on its own. If you always sit outside the same cafe then its "
  "WiFi is the best marker of that place and you're the only one who knows "
  "it.",
};

static const char *const c_move[] = {
  "It notices when your surroundings are changing fast, when almost nothing "
  "it heard a minute ago is still there.\n"
  "While that's true it won't learn places. A stretch of road isn't "
  "somewhere worth remembering.",

  "It can't tell a car from a train, so you can just tell it.\n"
  "Pick one, or leave it to work it out. What you say wins, and it still "
  "shows you what it measured.",
};

static const char *const c_store[] = {
  "A walk keeps scanning while you move and records everything it runs into, "
  "to the card if one is fitted. Counting never gets capped.\n"
  "Every scan and every walk gets written to the microSD card as a session "
  "you can open later.",

  "Opening a session replays it, so the screens fill with that session's "
  "results instead of the live ones. Every header says REPLAY so you always "
  "know which you're reading. You can compare two to see what changed.",
};

static const char *const c_tools[] = {
  "Trackers nearby, drones broadcasting the Remote ID they're required to, "
  "and this walkthrough.\n"
  "The Canary lives here too, and it gets its own section next.",
};

static const char *const c_canary[] = {
  "Everything else here only listens. The Canary is the exception: it joins "
  "one network you pick, looks at what that network does to a device on it, "
  "and leaves.\n"
  "It checks what you can't see from outside - whether names are being "
  "redirected, whether web traffic is intercepted, whether an encrypted "
  "connection is really end to end.",

  "There are two switches.\n"
  "Canary is the gate. Nothing transmits until you turn it on, and it's off "
  "when the device is new.\n"
  "Auto-test is what an armed device may do by itself: test OPEN networks, "
  "the ones anybody can join. Turn it off and the Canary only goes where you "
  "point it.",

  "To test one yourself, open a network from Networks and press "
  "[ CANARY TEST ] at the bottom of its first page - or use Test a network on "
  "the Canary page. Open networks need nothing. For one with a password, you "
  "type it in; it's held in memory for the test and erased afterwards.",

  "The result says whether it joined and what the network answered. [Next] "
  "turns the page, [Sel] opens the full evidence - every reading it took and "
  "what each one means - and [Back] brings you back here.\n"
  "It leaves the network as soon as the answers are in, and shows you the "
  "proof that it did.",

  "It sends four requests in total: two name lookups, one web request, one "
  "encrypted one. It never scans the network, never touches other devices on "
  "it, and never turns off certificate checking.\n"
  "A clean result means nothing looked wrong in that moment. It is not a "
  "promise that a network is safe.",
};

static const char *const c_basic[] = {
  "There are two ways to read this thing.\n"
  "The simple one is a short menu with the headline answers. Is anything "
  "wrong, what's around me, what did Bluetooth find. That's what comes up "
  "when it starts.\n"
  "The full one is these pages, everything filed into sections.",

  "This switches to the simple view.\n"
  "From there hold [Back] to get to the top, then Settings, then Adv UI to "
  "come back to these pages.",
};

static const char *const c_sleep[] = {
  "The screen can blank itself to the logo after a while and wake on a "
  "touch. It's off at the moment, and it stays off while you're reading this "
  "so it can't blank a card halfway through a sentence.",

  "Settings opens on [Sel]. Turn Sleep screen on if you want it, then "
  "[Back].",
};

static const char *const c_done[] = {
  "Names, addresses and the networks devices ask for get recorded so they "
  "can be shown to you. They stay on this device and on its card.\n"
  "Nothing is uploaded. No account, no cloud, no telemetry.",

  "Hold [Back] from anywhere to come out to the top.\n"
  "Run this again whenever you want. Tools, then Walkthrough.\n"
  "Have a look around. Nothing in here changes anything until you tell it "
  "to.",
};

#define SEC(nm, arr, fn, act) \
    { nm, arr, (uint8_t)(sizeof(arr) / sizeof(arr[0])), fn, act }

static const tour_section_t k_sections[] = {
    SEC("START",       c_start,  NULL,              NULL),
    SEC("SCAN",        c_scan,   do_scan,           "run the scan"),
    SEC("BOOT SCAN",   c_boot,   open_settings,     "open Settings"),
    SEC("NETWORKS",    c_wifi,   open_one_wifi,     "open a network"),
    SEC("BLUETOOTH",   c_ble,    open_one_ble,      "open a device"),
    SEC("PRIVACY",     c_priv,   open_privacy,      "open Privacy"),
    SEC("SUMMARY",     c_sum,    open_summary,      "read the summary"),
    SEC("YOUR VIEW",   c_sumcfg, open_sumcfg,       "choose the blocks"),
    SEC("PLACES",      c_env,    open_environments, "see the places"),
    SEC("MOVING",      c_move,   open_motion,       "open Movement"),
    SEC("STORAGE",     c_store,  open_sd,           "open the card"),
    SEC("TOOLS",       c_tools,  open_tools,        "open Tools"),
    SEC("THE CANARY",  c_canary, open_canary,       "open the Canary"),
    SEC("SIMPLE VIEW", c_basic,  open_basic,        "show the simple view"),
    SEC("SLEEP",       c_sleep,  open_settings,     "open Settings"),
    SEC("DONE",        c_done,   NULL,              NULL),
};

#define SECTIONS ((uint8_t)(sizeof(k_sections) / sizeof(k_sections[0])))

static uint8_t s_unlocked;
static bool    s_done;

uint8_t sc_tour_steps(void) { return SECTIONS; }

void sc_tour_init(void)
{
    s_done = false;
    nvs_handle_t h;
    if (sc_nvs_open(TOUR_NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t v = 0;
    if (nvs_get_u8(h, TOUR_KEY, &v) == ESP_OK) s_done = (v != 0);
    nvs_close(h);
}

bool sc_tour_done(void) { return s_done; }

static void save_done(bool done)
{
    s_done = done;
    nvs_handle_t h;
    if (sc_nvs_open(TOUR_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_u8(h, TOUR_KEY, done ? 1 : 0);
    nvs_commit(h);
    nvs_close(h);
}

void sc_tour_mark_done(void) { save_done(true); ESP_LOGI(TAG, "walkthrough done"); }
void sc_tour_reset(void)     { save_done(false); }

#define TOUR_LINE_H   9
#define TOUR_BODY_Y   (UI_WIN_Y + 12)

static int body_rows(void)
{
    int h = UI_WIN_Y1 - TOUR_BODY_Y - TOUR_LINE_H;
    int n = h / TOUR_LINE_H;
    return n < 1 ? 1 : n;
}

static int body_cols(void) { return UI_COLS_FROM(UI_WIN_X); }

static int card_screens(const char *text)
{
    int lines = display_wrap_count(text, body_cols());
    int rows  = body_rows();
    int n = (lines + rows - 1) / rows;
    return n < 1 ? 1 : n;
}

static int section_screens(uint8_t sec)
{
    int n = 0;
    for (uint8_t c = 0; c < k_sections[sec].n; c++)
        n += card_screens(k_sections[sec].cards[c]);
    return n;
}

static uint8_t section_first_page(uint8_t sec)
{
    int n = 0;
    for (uint8_t i = 0; i < sec && i < SECTIONS; i++) n += section_screens(i);
    return (uint8_t)(n > 255 ? 255 : n);
}

static void locate(uint8_t page, uint8_t *sec_out, const char **text_out,
                   int *first_line, bool *last_of_section)
{
    int rows = body_rows();
    uint8_t acc = 0;

    for (uint8_t sec = 0; sec < SECTIONS; sec++) {
        int secn = section_screens(sec);
        if (page < acc + secn) {
            uint8_t inner = (uint8_t)(page - acc);
            for (uint8_t c = 0; c < k_sections[sec].n; c++) {
                int cs = card_screens(k_sections[sec].cards[c]);
                if (inner < cs) {
                    if (sec_out)         *sec_out    = sec;
                    if (text_out)        *text_out   = k_sections[sec].cards[c];
                    if (first_line)      *first_line = inner * rows;
                    if (last_of_section) *last_of_section = (page + 1 == acc + secn);
                    return;
                }
                inner = (uint8_t)(inner - cs);
            }
        }
        acc = (uint8_t)(acc + secn);
    }

    if (sec_out)         *sec_out    = (uint8_t)(SECTIONS - 1);
    if (text_out)        *text_out   = k_sections[SECTIONS - 1].cards[0];
    if (first_line)      *first_line = 0;
    if (last_of_section) *last_of_section = true;
}

static uint8_t tour_pages(void)
{
    int total = 0;
    for (uint8_t i = 0; i <= s_unlocked && i < SECTIONS; i++)
        total += section_screens(i);
    return (uint8_t)(total > 255 ? 255 : total);
}

static void tour_unlock_next(void)
{
    if (s_unlocked + 1 < SECTIONS) s_unlocked++;
}

void sc_tour_next_step(void)
{
    uint8_t sec;
    locate(sc_adv_page_index(), &sec, NULL, NULL, NULL);
    if (s_unlocked == sec) tour_unlock_next();
    sc_adv_set_page_index(section_first_page((uint8_t)(sec + 1)));
}

static void tour_render(uint8_t page)
{
    uint8_t sec; const char *text; int first; bool last;
    locate(page, &sec, &text, &first, &last);

    display_page_begin();

    char title[28];
    snprintf(title, sizeof(title), "TUTORIAL: %s", k_sections[sec].name);
    display_details_chrome_actions(title, page, tour_pages(), "Next", "Back");

    display_draw_wrapped_from(UI_WIN_X, TOUR_BODY_Y, text,
                              UI_THEME_INK, UI_THEME_BG,
                              body_cols(), first, body_rows(), TOUR_LINE_H);

    if (last && k_sections[sec].open && k_sections[sec].action) {
        char hint[32];
        snprintf(hint, sizeof(hint), "[Sel] %s", k_sections[sec].action);
        display_draw_string(UI_WIN_X, UI_WIN_Y1 - TOUR_LINE_H,
                            hint, UI_THEME_OK, UI_THEME_BG, 1);
    }

    if (last && !k_sections[sec].open && sec == s_unlocked)
        tour_unlock_next();

    if (last && sec + 1 >= SECTIONS && !s_done) sc_tour_mark_done();
}

static const sc_page_t *tour_row(uint8_t idx)
{
    (void)idx;
    uint8_t sec; bool last;
    locate(sc_adv_page_index(), &sec, NULL, NULL, &last);

    if (!last || !k_sections[sec].open) { sc_adv_next(); return NULL; }

    const sc_page_t *p = k_sections[sec].open();
    if (s_unlocked == sec) tour_unlock_next();
    sc_adv_set_page_index(section_first_page((uint8_t)(sec + 1)));
    return p;
}

static const sc_page_t page_tour = {
    .title         = "WALKTHROUGH",
    .render_custom = tour_render,
    .page_count    = tour_pages,
    .on_row        = tour_row,

    .no_wrap       = true,
};

bool sc_tour_showing(void) { return sc_adv_top_page() == &page_tour; }

const sc_page_t *sc_tour_page(void)
{

    s_scanned  = false;
    s_unlocked = 0;
    return &page_tour;
}
