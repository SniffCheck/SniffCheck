#include "sv_classify.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "eui_db.h"
#include "flock_detect.h"
#include "node_records.h"

enum { F_ID = 1, F_NAME = 2 };
enum { M_CONTAINS = 0, M_PREFIX, M_EXACT };

typedef struct {
    uint8_t     field;
    uint8_t     match;
    uint8_t     cat;
    uint8_t     conf;
    const char *pat;
    const char *label;
} sv_rule_t;

#define ID(p, c, n, l)    { F_ID,   M_CONTAINS, SV_CAT_##c, n, p, l }
#define IP(p, c, n, l)    { F_ID,   M_PREFIX,   SV_CAT_##c, n, p, l }
#define IX(p, c, n, l)    { F_ID,   M_EXACT,    SV_CAT_##c, n, p, l }
#define NM(p, c, n, l)    { F_NAME, M_CONTAINS, SV_CAT_##c, n, p, l }
#define NP(p, c, n, l)    { F_NAME, M_PREFIX,   SV_CAT_##c, n, p, l }

static const sv_rule_t RULES[] = {

    ID("flock safety",        ALPR, 55, "Possible Flock camera"),
    NP("Flock-",              ALPR, 80, "Flock Safety camera"),
    NM("flock safety",        ALPR, 80, "Flock Safety device"),
    NM("fs ext battery",      ALPR, 85, "Flock camera battery"),
    NM("pigvision",           ALPR, 80, "Flock camera"),
    NP("Penguin-",            ALPR, 60, "Flock camera (Penguin)"),
    ID("vigilant solutions",  ALPR, 85, "Vigilant ALPR"),
    ID("rekor",               ALPR, 80, "Rekor ALPR"),
    IX("ELSAG",               ALPR, 70, "ELSAG ALPR"),
    ID("perceptics",          ALPR, 80, "Perceptics plate reader"),
    ID("adaptive recognition",ALPR, 80, "Adaptive Recognition ALPR"),
    ID("tattile",             ALPR, 80, "Tattile ALPR camera"),
    ID("neology",             ALPR, 60, "Neology ALPR / tolling"),
    ID("kapsch",              ALPR, 50, "Kapsch tolling / ALPR"),
    ID("jenoptik",            ALPR, 50, "Jenoptik traffic camera"),
    ID("redflex",             ALPR, 50, "Redflex traffic camera"),
    ID("verra mobility",      ALPR, 70, "Verra traffic camera"),
    ID("gatso",               ALPR, 70, "Gatso traffic camera"),

    ID("soundthinking",       AUDIO, 90, "ShotSpotter sensor"),
    ID("shotspotter",         AUDIO, 90, "ShotSpotter sensor"),
    NM("shotspotter",         AUDIO, 85, "ShotSpotter sensor"),
    NM("raven",               AUDIO, 50, "Possible Raven audio sensor"),
    ID("louroe",              AUDIO, 85, "Louroe audio monitor"),

    ID("amazon echo",         AUDIO, 60, "Amazon Echo"),
    ID("amazon technologies", AUDIO, 20, "Amazon device, maybe an Echo"),
    ID("amazon lab126",       AUDIO, 20, "Amazon device, maybe an Echo"),
    NP("Echo Dot",            AUDIO, 65, "Amazon Echo Dot"),
    NP("Echo Show",           AUDIO, 70, "Amazon Echo Show (camera)"),
    NP("Echo-",               AUDIO, 60, "Amazon Echo"),
    NP("Amazon-",             AUDIO, 45, "Amazon device (setup)"),
    NM("alexa",               AUDIO, 45, "Alexa device"),
    NM("google home",         AUDIO, 60, "Google Home speaker"),
    NM("nest mini",           AUDIO, 60, "Google Nest Mini"),
    NM("nest audio",          AUDIO, 60, "Google Nest Audio"),
    NM("nest hub",            AUDIO, 60, "Google Nest Hub"),
    NM("homepod",             AUDIO, 60, "Apple HomePod"),
    ID("sonos co",            AUDIO, 30, "Sonos (microphone)"),
    NM("voice recorder",      AUDIO, 65, "Voice recorder"),
    NM("recorder",            AUDIO, 40, "Possible audio recorder"),
    NM("audio bug",           AUDIO, 70, "Audio bug"),

    ID("axon enterprise",     BODYCAM, 80, "Axon body cam / Taser"),
    NM("axon body",           BODYCAM, 85, "Axon body camera"),
    NM("axon signal",         BODYCAM, 85, "Axon Signal (cam trigger)"),
    NM("axon dock",           BODYCAM, 60, "Axon camera dock"),
    NM("bodycam",             BODYCAM, 70, "Body camera"),
    NM("body cam",            BODYCAM, 70, "Body camera"),
    ID("digital ally",        BODYCAM, 85, "Digital Ally camera"),
    NM("digital ally",        BODYCAM, 75, "Digital Ally camera"),
    ID("reveal media",        BODYCAM, 85, "Reveal body camera"),
    ID("wolfcom",             BODYCAM, 85, "Wolfcom body camera"),
    NM("wolfcom",             BODYCAM, 75, "Wolfcom body camera"),
    ID("watchguard video",    BODYCAM, 85, "WatchGuard camera"),
    ID("zepcam",              BODYCAM, 85, "Zepcam body camera"),
    IX("Utility, Inc",        BODYCAM, 70, "Utility BodyWorn camera"),

    ID("taser",               WEAPON, 80, "Taser"),
    NM("taser",               WEAPON, 75, "Taser"),

    NM("axon fleet",          FLEET, 85, "Axon Fleet in-car camera"),
    NM("coban",               FLEET, 60, "Coban in-car video"),
    NM("arbitrator",          FLEET, 65, "Panasonic in-car video"),
    ID("motorola solutions",  FLEET, 60, "Motorola Solutions (radio/cam)"),
    NP("APX",                 FLEET, 45, "Possible Motorola APX radio"),
    ID("getac",               FLEET, 55, "Getac rugged / body cam"),
    NM("getac",               FLEET, 50, "Getac rugged device"),
    ID("hytera",              FLEET, 60, "Hytera radio"),
    ID("l3harris",            FLEET, 60, "L3Harris radio"),
    ID("harris corporation",  FLEET, 50, "Harris radio"),
    ID("cradlepoint",         FLEET, 45, "Cradlepoint vehicle router"),
    ID("sierra wireless",     FLEET, 40, "Sierra Wireless gateway"),

    ID("hikvision",           CCTV, 85, "Hikvision camera"),
    ID("zhejiang dahua",      CCTV, 85, "Dahua camera"),
    ID("dahua technology",    CCTV, 85, "Dahua camera"),
    ID("dahua camera",        CCTV, 85, "Dahua camera"),
    IX("Dahua",               CCTV, 80, "Dahua camera"),
    ID("axis communications", CCTV, 85, "Axis camera"),
    ID("hanwha vision",       CCTV, 85, "Hanwha Vision camera"),
    ID("samsung techwin",     CCTV, 80, "Samsung Techwin camera"),
    ID("uniview",             CCTV, 85, "Uniview camera"),
    ID("avigilon",            CCTV, 85, "Avigilon camera"),
    ID("verkada",             CCTV, 90, "Verkada camera"),
    ID("rhombus",             CCTV, 85, "Rhombus camera"),
    ID("eagle eye networks",  CCTV, 80, "Eagle Eye camera"),
    ID("arecont",             CCTV, 85, "Arecont camera"),
    ID("vicon industries",    CCTV, 80, "Vicon camera"),
    ID("costar video",        CCTV, 80, "Costar camera"),
    ID("digital watchdog",    CCTV, 80, "Digital Watchdog camera"),
    ID("geovision",           CCTV, 85, "GeoVision camera"),
    IP("acti corp",           CCTV, 80, "ACTi camera"),
    ID("march networks",      CCTV, 85, "March Networks camera"),
    ID("jovision",            CCTV, 80, "Jovision camera"),
    ID("zmodo",               CCTV, 80, "Zmodo camera"),
    ID("provision-isr",       CCTV, 85, "Provision-ISR camera"),
    IX("Night Owl SP",        CCTV, 80, "Night Owl camera"),
    ID("bosch security",      CCTV, 70, "Bosch security camera"),
    IX("Pelco",               CCTV, 80, "Pelco camera"),
    ID("vivotek",             CCTV, 85, "Vivotek camera"),
    ID("mobotix",             CCTV, 85, "Mobotix camera"),
    ID("idis co",             CCTV, 80, "IDIS camera"),
    ID("tiandy",              CCTV, 85, "Tiandy camera"),
    ID("sunell",              CCTV, 80, "Sunell camera"),
    ID("milesight",           CCTV, 45, "Milesight camera / IoT"),
    IP("i-pro",               CCTV, 75, "i-PRO camera"),
    IP("genetec",             CCTV, 75, "Genetec (CCTV / ALPR)"),
    ID("lorex technology",    CCTV, 80, "Lorex camera"),
    ID("swann communications",CCTV, 80, "Swann camera"),
    ID("amcrest",             CCTV, 80, "Amcrest camera"),
    ID("annke",               CCTV, 80, "Annke camera"),
    IP("flir systems",        CCTV, 50, "FLIR thermal camera"),
    NM("hikvision",           CCTV, 70, "Hikvision camera"),
    NP("HIK-",                CCTV, 50, "Possible Hikvision camera"),
    NM("dahua",               CCTV, 70, "Dahua camera"),
    NP("axis-",               CCTV, 55, "Possible Axis camera"),
    NM("verkada",             CCTV, 75, "Verkada camera"),
    NM("avigilon",            CCTV, 70, "Avigilon camera"),
    NM("uniview",             CCTV, 65, "Uniview camera"),
    NM("lorex",               CCTV, 65, "Lorex camera"),
    NM("amcrest",             CCTV, 65, "Amcrest camera"),
    NM("swann",               CCTV, 55, "Swann camera"),
    NM("rhombus",             CCTV, 65, "Rhombus camera"),
    NM("nvr",                 CCTV, 40, "Possible NVR recorder"),
    NM("dvr",                 CCTV, 35, "Possible DVR recorder"),
    NM("cctv",                CCTV, 60, "CCTV system"),

    IX("Ring LLC",            HOMECAM, 70, "Ring camera / doorbell"),
    ID("arlo technolog",      HOMECAM, 80, "Arlo camera"),
    ID("blink by amazon",     HOMECAM, 75, "Blink camera"),
    ID("wyze",                HOMECAM, 50, "Wyze device (cam family)"),
    ID("simplisafe",          HOMECAM, 50, "SimpliSafe (cam / alarm)"),
    ID("canary connect",      HOMECAM, 85, "Canary camera"),
    ID("nest labs",           HOMECAM, 40, "Nest device (cam family)"),
    ID("nest legacy",         HOMECAM, 40, "Nest device (cam family)"),
    ID("reolink",             HOMECAM, 85, "Reolink camera"),
    ID("ezviz",               HOMECAM, 85, "EZVIZ camera"),
    ID("shanghai xiaoyi",     HOMECAM, 80, "YI camera"),
    ID("nanit",               HOMECAM, 85, "Nanit baby camera"),
    ID("owlet baby",          HOMECAM, 50, "Owlet (cam / monitor)"),
    ID("binatone",            HOMECAM, 50, "Binatone baby monitor"),
    ID("vivint",              HOMECAM, 50, "Vivint (cam / alarm)"),
    ID("alarm.com",           HOMECAM, 50, "Alarm.com (cam / alarm)"),
    ID("abode systems",       HOMECAM, 50, "abode (cam / alarm)"),
    ID("deep sentinel",       HOMECAM, 85, "Deep Sentinel camera"),
    ID("eufycam",             HOMECAM, 80, "eufyCam"),
    NP("Ring-",               HOMECAM, 60, "Ring camera / doorbell"),
    NM("ring setup",          HOMECAM, 75, "Ring camera (setup mode)"),
    NM("ring doorbell",       HOMECAM, 80, "Ring doorbell"),
    NM("stick up cam",        HOMECAM, 80, "Ring Stick Up Cam"),
    NP("Arlo",                HOMECAM, 65, "Arlo camera"),
    NM("blink",               HOMECAM, 40, "Possible Blink camera"),
    NM("wyze cam",            HOMECAM, 75, "Wyze camera"),
    NM("wyzecam",             HOMECAM, 75, "Wyze camera"),
    NM("wyze",                HOMECAM, 45, "Wyze device (cam family)"),

    NM("eufycam",             HOMECAM, 75, "eufyCam"),
    NM("eufy cam",            HOMECAM, 75, "eufyCam"),
    NM("eufy security",       HOMECAM, 70, "eufy Security camera"),
    NM("eufy doorbell",       HOMECAM, 75, "eufy doorbell"),
    NM("eufy indoor",         HOMECAM, 70, "eufy indoor camera"),
    NM("homebase",            HOMECAM, 60, "eufy HomeBase (camera hub)"),
    NM("nest cam",            HOMECAM, 75, "Nest camera"),
    NM("nest doorbell",       HOMECAM, 75, "Nest doorbell"),
    NP("Tapo_C",              HOMECAM, 75, "TP-Link Tapo camera"),
    NM("tapo_cam",            HOMECAM, 75, "TP-Link Tapo camera"),
    NM("kasacam",             HOMECAM, 70, "Kasa camera"),
    NP("EZVIZ",               HOMECAM, 70, "EZVIZ camera"),
    NM("imou",                HOMECAM, 55, "Imou camera"),
    NM("reolink",             HOMECAM, 75, "Reolink camera"),
    NM("simplisafe cam",      HOMECAM, 75, "SimpliSafe camera"),
    NM("logi circle",         HOMECAM, 70, "Logitech Circle camera"),
    NM("petcube",             HOMECAM, 60, "Petcube camera"),
    NM("furbo",               HOMECAM, 60, "Furbo camera"),
    NM("nanit",               HOMECAM, 70, "Nanit baby camera"),
    NM("blurams",             HOMECAM, 65, "Blurams camera"),
    NM("wansview",            HOMECAM, 65, "Wansview camera"),
    NM("foscam",              HOMECAM, 70, "Foscam camera"),
    NM("yi home",             HOMECAM, 65, "YI camera"),
    NM("doorbell",            HOMECAM, 55, "Video doorbell"),
    NM("baby monitor",        HOMECAM, 60, "Baby monitor camera"),

    NM("v380",                HIDDEN, 65, "V380 P2P camera"),
    NM("ipcam",               HIDDEN, 60, "IP camera (setup AP)"),
    NP("IPC-",                HIDDEN, 50, "Generic IP camera"),
    NM("hdwificam",           HIDDEN, 70, "HDWiFiCam hidden camera"),
    NM("wificam",             HIDDEN, 55, "Wi-Fi camera"),
    NM("wifi-cam",            HIDDEN, 55, "Wi-Fi camera"),
    NM("wifi_cam",            HIDDEN, 55, "Wi-Fi camera"),
    NM("minicam",             HIDDEN, 70, "Mini camera"),
    NM("mini-cam",            HIDDEN, 70, "Mini camera"),
    NM("mini cam",            HIDDEN, 65, "Mini camera"),
    NM("spycam",              HIDDEN, 80, "Spy camera"),
    NM("spy-cam",             HIDDEN, 80, "Spy camera"),
    NM("spy cam",             HIDDEN, 80, "Spy camera"),
    NM("hiddencam",           HIDDEN, 80, "Hidden camera"),
    NM("hidden cam",          HIDDEN, 80, "Hidden camera"),
    NM("lookcam",             HIDDEN, 70, "LookCam P2P camera"),
    NM("ycc365",              HIDDEN, 65, "YCC365 P2P camera"),
    NM("icsee",               HIDDEN, 60, "iCSee P2P camera"),
    NM("camhi",               HIDDEN, 60, "CamHi P2P camera"),
    NM("cloudedge",           HIDDEN, 60, "CloudEdge P2P camera"),
    NM("vicohome",            HIDDEN, 60, "VicoHome P2P camera"),
    NM("cloudcam",            HIDDEN, 50, "Cloud camera"),
    NM("p2pcam",              HIDDEN, 60, "P2P camera"),
    NM("smartcam",            HIDDEN, 45, "Smart camera"),
    NM("little stars",        HIDDEN, 60, "Little Stars P2P camera"),

    ID("pittasoft",           DASHCAM, 85, "BlackVue dash cam"),
    ID("thinkware",           DASHCAM, 80, "Thinkware dash cam"),
    ID("70mai",               DASHCAM, 80, "70mai dash cam"),
    IP("gopro",               DASHCAM, 45, "GoPro action camera"),
    NM("blackvue",            DASHCAM, 80, "BlackVue dash cam"),
    NM("viofo",               DASHCAM, 80, "VIOFO dash cam"),
    NM("70mai",               DASHCAM, 80, "70mai dash cam"),
    NM("nextbase",            DASHCAM, 80, "Nextbase dash cam"),
    NM("thinkware",           DASHCAM, 80, "Thinkware dash cam"),
    NM("vantrue",             DASHCAM, 80, "Vantrue dash cam"),
    NM("garmin dash",         DASHCAM, 80, "Garmin dash cam"),
    NM("dashcam",             DASHCAM, 65, "Dash cam"),
    NM("dash cam",            DASHCAM, 65, "Dash cam"),
    NP("GoPro",               DASHCAM, 55, "GoPro action camera"),

    ID("luxottica",           GLASSES, 85, "Ray-Ban/Oakley Meta glasses"),
    ID("meta platforms",      GLASSES, 50, "Meta wearable / headset"),
    IX("Snap, Inc.",          GLASSES, 60, "Snap Spectacles"),
    ID("brilliant labs",      GLASSES, 70, "Brilliant Labs glasses"),
    NM("ray-ban",             GLASSES, 80, "Ray-Ban Meta glasses"),
    NM("rayban",              GLASSES, 75, "Ray-Ban Meta glasses"),
    NM("oakley meta",         GLASSES, 80, "Oakley Meta glasses"),
    NM("meta glasses",        GLASSES, 70, "Meta glasses"),
    NM("spectacles",          GLASSES, 60, "Snap Spectacles"),

    IP("DJI",                 DRONE, 80, "DJI drone / controller"),
    ID("sz dji technology",   DRONE, 80, "DJI drone / controller"),
    ID("skydio",              DRONE, 90, "Skydio drone"),
    IX("PARROT SA",           DRONE, 60, "Parrot drone"),

    ID("autel robotics",      DRONE, 80, "Autel drone"),
    IP("autel l",             DRONE, 75, "Autel drone"),
    ID("autel intelligent",   DRONE, 75, "Autel drone"),
    ID("yuneec",              DRONE, 80, "Yuneec drone"),
    ID("brinc",               DRONE, 90, "BRINC police drone"),
    NP("DJI-",                DRONE, 70, "DJI drone"),
    NM("mavic",               DRONE, 70, "DJI Mavic"),
    NP("TELLO-",              DRONE, 75, "Tello drone"),
    NM("skydio",              DRONE, 80, "Skydio drone"),
    NM("anafi",               DRONE, 70, "Parrot Anafi drone"),
    NM("brinc",               DRONE, 75, "BRINC drone"),

    NM("airtag",              TRACKER, 70, "AirTag"),
    NM("smarttag",            TRACKER, 70, "Samsung SmartTag"),
    NM("chipolo",             TRACKER, 70, "Chipolo tracker"),
    NM("pebblebee",           TRACKER, 70, "Pebblebee tracker"),
    NP("Tile",                TRACKER, 45, "Possible Tile tracker"),
    NM("gps tracker",         TRACKER, 70, "GPS tracker"),

    NM("police",              LAW, 35, "Network named 'police'"),
    NM("sheriff",             LAW, 35, "Network named 'sheriff'"),
    NM("state patrol",        LAW, 35, "Network named 'patrol'"),
    NM("trooper",             LAW, 30, "Network named 'trooper'"),
    NM("surveillance",        GENERIC, 30, "Network named 'surveillance'"),
};

#undef ID
#undef IP
#undef IX
#undef NM
#undef NP

#define RULE_COUNT ((int)(sizeof(RULES) / sizeof(RULES[0])))

int sv_rule_count(void)
{
    return RULE_COUNT;
}

static bool icontains(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) {
        return false;
    }
    const size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == n) {
            return true;
        }
    }
    return false;
}

static bool iprefix(const char *s, const char *pre)
{
    if (!s || !pre) {
        return false;
    }
    for (; *pre; s++, pre++) {
        if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*pre)) {
            return false;
        }
    }
    return true;
}

static bool rule_hits(const sv_rule_t *r, const char *s)
{
    if (!s || !s[0]) {
        return false;
    }
    switch (r->match) {
    case M_PREFIX: return iprefix(s, r->pat);
    case M_EXACT:  return strcasecmp(s, r->pat) == 0;
    default:       return icontains(s, r->pat);
    }
}

static bool is_v380_ssid(const char *s)
{
    if (!s || !iprefix(s, "MV")) {
        return false;
    }
    int digits = 0;
    for (const char *p = s + 2; *p; p++) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
        digits++;
    }
    return digits >= 6;
}

typedef struct {
    uint8_t     conf;
    uint8_t     kinds;
    const char *label;
    char        why[48];
} slot_t;

enum {
    K_OUI = 1, K_COMPANY = 2, K_NAME = 4, K_ADV = 8, K_RID = 16, K_BEHAVIOUR = 32,
    K_APPEAR = 64,
};

static const char *kind_word(uint8_t k)
{
    switch (k) {
    case K_OUI:       return "OUI";
    case K_COMPANY:   return "BT company";
    case K_NAME:      return "name";
    case K_ADV:       return "advert";
    case K_RID:       return "Remote ID";
    case K_BEHAVIOUR: return "behaviour";
    case K_APPEAR:    return "appearance";
    default:          return "?";
    }
}

static void offer(slot_t slot[SV_CAT_COUNT], uint8_t cat, uint8_t conf,
                  uint8_t kind, const char *label, const char *what)
{
    if (cat == SV_CAT_NONE || cat >= SV_CAT_COUNT) {
        return;
    }
    slot_t *s = &slot[cat];
    s->kinds |= kind;
    if (conf > s->conf) {
        s->conf = conf;
        s->label = label;
        if (what && what[0]) {
            snprintf(s->why, sizeof(s->why), "%s: %.36s", kind_word(kind), what);
        } else {
            snprintf(s->why, sizeof(s->why), "%s", kind_word(kind));
        }
    }
}

bool sv_classify(const sv_obs_t *o, sv_verdict_t *out)
{
    if (!o || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    static slot_t slot[SV_CAT_COUNT];
    memset(slot, 0, sizeof(slot));

    const bool flock_oui = o->mac && flock_oui_match(o->mac);
    const bool flock_overlay = o->vendor && icontains(o->vendor, "flock safety camera (oui)");

    for (int i = 0; i < RULE_COUNT; i++) {
        const sv_rule_t *r = &RULES[i];
        if (r->field == F_ID) {
            if (!flock_overlay && rule_hits(r, o->vendor)) {
                offer(slot, r->cat, r->conf, K_OUI, r->label, o->vendor);
            }
            if (rule_hits(r, o->company)) {
                offer(slot, r->cat, r->conf, K_COMPANY, r->label, o->company);
            }
        } else if (rule_hits(r, o->name)) {
            offer(slot, r->cat, r->conf, K_NAME, r->label, o->name);
        }
    }
    if (is_v380_ssid(o->name)) {
        offer(slot, SV_CAT_HIDDEN, 60, K_NAME, "V380 P2P camera", o->name);
    }

    if ((flock_oui || flock_overlay) && o->src != SV_SRC_BLE) {
        offer(slot, SV_CAT_ALPR, 35, K_OUI, "Possible Flock camera",
              "shared radio-module OUI");
        if (o->wildcard_probe) {
            offer(slot, SV_CAT_ALPR, 45, K_BEHAVIOUR, "Possible Flock camera",
                  "wildcard probe");
        }
    }
    switch (o->eui_class) {
    case EUI_CLASS_SURVEILLANCE_CAM:
        offer(slot, SV_CAT_CCTV, 75, K_OUI, "Surveillance camera", o->vendor);
        break;
    case EUI_CLASS_SURVEILLANCE_OUI:
        if (flock_overlay) {
            break;
        }
        offer(slot, SV_CAT_GENERIC, 55, K_OUI, "Surveillance-list OUI", o->vendor);
        break;
    case EUI_CLASS_DRONE:
        offer(slot, SV_CAT_DRONE, 75, K_OUI, "Drone", o->vendor);
        break;
    default:
        break;
    }
    if (o->eui_flags & EUI_FLAG_SURVEILLANCE) {
        offer(slot, SV_CAT_GENERIC, 60, K_OUI, "Surveillance vendor", o->vendor);
    }

    switch (o->adv_class) {
    case EUI_CLASS_SURVEILLANCE_CAM:
        if (o->adv_label && icontains(o->adv_label, "raven")) {
            offer(slot, SV_CAT_AUDIO, 85, K_ADV, "Raven gunshot detector",
                  o->adv_label);
        } else {
            offer(slot, SV_CAT_CCTV, 75, K_ADV,
                  o->adv_label ? o->adv_label : "Surveillance camera",
                  o->adv_label);
        }
        break;
    case EUI_CLASS_DRONE:
        offer(slot, SV_CAT_DRONE, 75, K_ADV, "Drone", o->adv_label);
        break;
    case EUI_CLASS_TRACKER:
        offer(slot, SV_CAT_TRACKER, 70, K_ADV,
              o->adv_label ? o->adv_label : "Tracker", o->adv_label);
        break;
    default:
        break;
    }

    for (int i = 0; i < o->n_uuid16; i++) {
        const uint16_t u = o->uuid16[i];
        if (u == 0x3100 || u == 0x3200 || u == 0x3300 || u == 0x3400 ||
            u == 0x3500) {
            offer(slot, SV_CAT_AUDIO, 85, K_ADV, "Raven gunshot detector",
                  "Raven service UUID");
        }
    }

    if (o->rid) {
        offer(slot, SV_CAT_DRONE, 95, K_RID, "Drone (Remote ID)", "decoded");
    }
    if (o->tracker_kind) {
        const char *k = nr_tracker_kind_name(o->tracker_kind);

        offer(slot, SV_CAT_TRACKER, o->separated ? 90 : 55, K_ADV,
              o->separated ? "Tracker away from owner" : "Tracker (with owner)",
              k);
    }

    if (o->ibeacon) {
        static const struct { uint8_t pfx[4]; const char *who; } FLEET[] = {
            { { 0xB9, 0x40, 0x7F, 0x30 }, "Estimote beacon" },
            { { 0xF7, 0x82, 0x6D, 0xA6 }, "Kontakt.io beacon" },
            { { 0xE2, 0xC5, 0x6D, 0xB5 }, "iBeacon (AirLocate default)" },
        };
        const char *label = "iBeacon";
        for (size_t i = 0; i < sizeof(FLEET) / sizeof(FLEET[0]); i++) {
            if (memcmp(o->ibeacon_id, FLEET[i].pfx, 4) == 0) {
                label = FLEET[i].who;
            }
        }
        static char what[40];
        const uint8_t *b = o->ibeacon_id;
        snprintf(what, sizeof(what), "iBeacon %02X%02X%02X%02X %u/%u", b[0], b[1],
                 b[2], b[3], (unsigned)(b[16] << 8 | b[17]),
                 (unsigned)(b[18] << 8 | b[19]));
        offer(slot, SV_CAT_BEACON, 65, K_ADV, label, what);
    }

    switch (SV_APPEAR_CAT(o->appearance)) {
    case SV_APPEAR_TAG:
    case SV_APPEAR_KEYRING:
        offer(slot, SV_CAT_TRACKER, 40, K_APPEAR, "Item finder (by appearance)",
              SV_APPEAR_CAT(o->appearance) == SV_APPEAR_TAG ? "Tag" : "Keyring");
        break;
    case SV_APPEAR_EYEGLASSES:
        offer(slot, SV_CAT_GLASSES, 30, K_APPEAR, "Eye-glasses (by appearance)",
              "Eye-glasses");
        break;
    default:
        if (o->appearance == SV_APPEAR_MICROPHONE) {
            offer(slot, SV_CAT_AUDIO, 35, K_APPEAR, "Microphone (by appearance)",
                  "Audio Source: Microphone");
        }
        break;
    }

    if (o->personal_audio && slot[SV_CAT_AUDIO].conf &&
        !(slot[SV_CAT_AUDIO].kinds & K_ADV)) {
        memset(&slot[SV_CAT_AUDIO], 0, sizeof(slot[SV_CAT_AUDIO]));
    }

    int best = SV_CAT_NONE;
    for (int c = 1; c < SV_CAT_COUNT; c++) {
        if (!slot[c].conf) {
            continue;
        }
        if (best == SV_CAT_NONE || slot[c].conf > slot[best].conf ||
            (slot[c].conf == slot[best].conf && best == SV_CAT_GENERIC)) {
            best = c;
        }
    }
    if (best == SV_CAT_NONE) {
        return false;
    }
    if (best != SV_CAT_GENERIC && slot[SV_CAT_GENERIC].conf) {
        slot[best].kinds |= slot[SV_CAT_GENERIC].kinds;
    }

    uint8_t conf = slot[best].conf;
    const int kinds = __builtin_popcount(slot[best].kinds);
    if (kinds >= 2) {
        conf = (uint8_t)(conf + 10 * (kinds - 1));
    }
    if (conf > 97) {
        conf = 97;
    }

    out->cat = (uint8_t)best;
    out->conf = conf;
    snprintf(out->label, sizeof(out->label), "%s",
             slot[best].label ? slot[best].label : sv_cat_name(best));
    if (kinds >= 2) {
        snprintf(out->why, sizeof(out->why), "%.30s +%d more", slot[best].why,
                 kinds - 1);
    } else {
        snprintf(out->why, sizeof(out->why), "%s", slot[best].why);
    }
    return true;
}

sv_conf_t sv_conf_bucket(uint8_t conf)
{
    return conf >= 80 ? SV_CONF_CONFIRMED : conf >= 60 ? SV_CONF_LIKELY
                                                       : SV_CONF_POSSIBLE;
}

const char *sv_conf_name(uint8_t conf)
{
    switch (sv_conf_bucket(conf)) {
    case SV_CONF_CONFIRMED: return "confirmed";
    case SV_CONF_LIKELY:    return "likely";
    default:                return "possible";
    }
}

static const struct {
    const char *name, *shrt, *key, *blurb;
} CAT[SV_CAT_COUNT] = {
    [SV_CAT_NONE]    = { "None", "-", "none", "" },
    [SV_CAT_ALPR]    = { "Plate readers", "ALPR", "alpr",
        "Automatic licence-plate readers and traffic enforcement cameras. They "
        "log every vehicle that passes, with time and place." },
    [SV_CAT_AUDIO]   = { "Audio / mics", "Audio", "audio",
        "Gunshot and audio sensors, voice recorders and always-listening "
        "smart speakers. It may be your own: check the evidence before "
        "treating it as someone else's. Earbuds and headphones are not "
        "counted here." },
    [SV_CAT_BODYCAM] = { "Body cameras", "Body", "bodycam",
        "Body-worn cameras and the triggers that start them recording." },
    [SV_CAT_FLEET]   = { "Police vehicles", "Fleet", "fleet",
        "In-car video, vehicle gateways and radios used by police and public "
        "safety fleets." },
    [SV_CAT_WEAPON]  = { "Tasers", "Taser", "weapon",
        "Conducted-energy weapons and holster sensors, which report their use." },
    [SV_CAT_CCTV]    = { "CCTV / IP cams", "CCTV", "cctv",
        "Professional IP cameras and recorders from the major surveillance "
        "vendors." },
    [SV_CAT_HOMECAM] = { "Home cameras", "Home", "homecam",
        "Consumer cameras and video doorbells. Many share footage with police "
        "on request." },
    [SV_CAT_HIDDEN]  = { "Hidden cameras", "Hidden", "hidden",
        "Cheap Wi-Fi cameras of the kind sold as hidden or mini cameras, "
        "recognised by the app they pair with." },
    [SV_CAT_DASHCAM] = { "Dash cameras", "Dash", "dashcam",
        "Vehicle dash cameras with Wi-Fi for offloading footage." },
    [SV_CAT_GLASSES] = { "Camera glasses", "Glass", "glasses",
        "Smart glasses and wearables with a built-in camera." },
    [SV_CAT_DRONE]   = { "Drones", "Drone", "drone",
        "Drones and their controllers, including Remote ID broadcasts that "
        "give the drone's and the pilot's position." },
    [SV_CAT_TRACKER] = { "Trackers", "Tracker", "tracker",
        "Personal location trackers. One away from its owner that stays near "
        "you is the case to worry about." },
    [SV_CAT_LAW]     = { "Law enforcement", "Law", "law",
        "Networks named for a police department. Names are easy to fake, so "
        "treat this as a lead." },
    [SV_CAT_GENERIC] = { "Other surveillance", "Other", "generic",
        "A vendor on a surveillance list whose product line is not known." },
    [SV_CAT_BEACON]  = { "Beacons", "Beacon", "beacon",
        "iBeacons: fixed transmitters that let a phone app know exactly where "
        "you are standing. Stores and venues use them to log visits." },
};

const char *sv_cat_name(uint8_t c)  { return c < SV_CAT_COUNT ? CAT[c].name : "?"; }
const char *sv_cat_short(uint8_t c) { return c < SV_CAT_COUNT ? CAT[c].shrt : "?"; }
const char *sv_cat_key(uint8_t c)   { return c < SV_CAT_COUNT ? CAT[c].key : "?"; }
const char *sv_cat_blurb(uint8_t c) { return c < SV_CAT_COUNT ? CAT[c].blurb : ""; }

const char *sv_src_name(uint8_t s)
{
    switch (s) {
    case SV_SRC_AP:    return "Wi-Fi AP";
    case SV_SRC_STA:   return "Wi-Fi client";
    case SV_SRC_PROBE: return "Wi-Fi probe";
    case SV_SRC_BLE:   return "Bluetooth LE";
    default:           return "?";
    }
}
