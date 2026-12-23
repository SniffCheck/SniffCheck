#include "pii.h"

#include <ctype.h>
#include <string.h>

typedef struct {
    const char     *token;
    ssid_category_t cat;
} pattern_t;

static const pattern_t s_patterns[] = {

    {"iphone",        SSID_CAT_PII},
    {"ipad",          SSID_CAT_PII},
    {"macbook",       SSID_CAT_PII},
    {"galaxy",        SSID_CAT_PII},
    {"-pixel",        SSID_CAT_PII},
    {"_pixel",        SSID_CAT_PII},
    {"-laptop",       SSID_CAT_PII},
    {"_laptop",       SSID_CAT_PII},
    {"-phone",        SSID_CAT_PII},
    {"_phone",        SSID_CAT_PII},
    {"-pc",           SSID_CAT_PII},
    {"_pc",           SSID_CAT_PII},
    {"'s ",           SSID_CAT_PII},
    {"'s_",           SSID_CAT_PII},
    {"-fitbit",       SSID_CAT_PII},

    {"-corp",         SSID_CAT_CORPORATE},
    {"_corp",         SSID_CAT_CORPORATE},
    {"corp-",         SSID_CAT_CORPORATE},
    {"-internal",     SSID_CAT_CORPORATE},
    {"_internal",     SSID_CAT_CORPORATE},
    {"office-",       SSID_CAT_CORPORATE},
    {"google-",       SSID_CAT_CORPORATE},
    {"-mfa",          SSID_CAT_CORPORATE},
    {"-prod",         SSID_CAT_CORPORATE},

    {"hilton",        SSID_CAT_HOTEL},
    {"marriott",      SSID_CAT_HOTEL},
    {"hyatt",         SSID_CAT_HOTEL},
    {"westin",        SSID_CAT_HOTEL},
    {"holiday inn",   SSID_CAT_HOTEL},
    {"holidayinn",    SSID_CAT_HOTEL},
    {"hampton",       SSID_CAT_HOTEL},
    {"sheraton",      SSID_CAT_HOTEL},
    {"ihg",           SSID_CAT_HOTEL},
    {"radisson",      SSID_CAT_HOTEL},
    {"hotel-",        SSID_CAT_HOTEL},
    {"hotel_",        SSID_CAT_HOTEL},
    {"_hotel",        SSID_CAT_HOTEL},

    {"airport",       SSID_CAT_AIRPORT},
    {"_aero",         SSID_CAT_AIRPORT},
    {"boingo",        SSID_CAT_AIRPORT},
    {"_lax",          SSID_CAT_AIRPORT},
    {"_jfk",          SSID_CAT_AIRPORT},
    {"_sfo",          SSID_CAT_AIRPORT},

    {"xfinity",       SSID_CAT_ISP},
    {"attwifi",       SSID_CAT_ISP},
    {"eduroam",       SSID_CAT_ISP},
    {"spectrum",      SSID_CAT_ISP},
    {"comcast",       SSID_CAT_ISP},
    {"verizon",       SSID_CAT_ISP},
    {"cox-wifi",      SSID_CAT_ISP},
    {"optimum-",      SSID_CAT_ISP},

    {"guest",         SSID_CAT_GENERIC},
    {"free wifi",     SSID_CAT_GENERIC},
    {"free_wifi",     SSID_CAT_GENERIC},
    {"public",        SSID_CAT_GENERIC},
    {"visitor",       SSID_CAT_GENERIC},
    {"hotspot",       SSID_CAT_GENERIC},
    {"starbucks",     SSID_CAT_GENERIC},
    {"mcdonalds",     SSID_CAT_GENERIC},
    {"target_wifi",   SSID_CAT_GENERIC},
    {"_open",         SSID_CAT_GENERIC},
};
#define N_PATTERNS (sizeof(s_patterns) / sizeof(s_patterns[0]))

static bool ci_contains(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *h = hay; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               (char)tolower((unsigned char)h[i]) ==
               (char)tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

ssid_category_t pii_classify(const char *name)
{

    if (!name || !name[0]) return SSID_CAT_HIDDEN;

    for (size_t i = 0; i < N_PATTERNS; i++)
        if (ci_contains(name, s_patterns[i].token)) return s_patterns[i].cat;

    return SSID_CAT_OTHER;
}

const char *ssid_category_label(ssid_category_t cat)
{
    switch (cat) {
        case SSID_CAT_PII:       return "PII";
        case SSID_CAT_CORPORATE: return "Corporate";
        case SSID_CAT_HOTEL:     return "Hotel";
        case SSID_CAT_AIRPORT:   return "Airport";
        case SSID_CAT_ISP:       return "ISP";
        case SSID_CAT_GENERIC:   return "OpenChain";
        case SSID_CAT_HIDDEN:    return "Hidden";
        case SSID_CAT_OTHER:     return "Other";
        default:                 return "?";
    }
}

uint8_t pii_severity(ssid_category_t cat)
{
    switch (cat) {
    case SSID_CAT_PII:       return 5;
    case SSID_CAT_CORPORATE: return 4;
    case SSID_CAT_HOTEL:     return 3;
    case SSID_CAT_AIRPORT:   return 3;
    case SSID_CAT_ISP:       return 2;
    case SSID_CAT_GENERIC:   return 1;
    default:                 return 0;
    }
}

ssid_category_t pii_worst(ssid_category_t a, ssid_category_t b)
{
    return (pii_severity(b) > pii_severity(a)) ? b : a;
}

const char *pii_severity_note(ssid_category_t cat)
{
    switch (cat) {
    case SSID_CAT_PII:
        return "Names a person or their device.";
    case SSID_CAT_CORPORATE:
        return "Names an employer or a private network.";
    case SSID_CAT_HOTEL:
    case SSID_CAT_AIRPORT:
        return "Says where this device has been.";
    case SSID_CAT_ISP:
        return "A carrier hotspot - shared by millions.";
    case SSID_CAT_GENERIC:
        return "A common name that identifies little.";
    default:
        return NULL;
    }
}
