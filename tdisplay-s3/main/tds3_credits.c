#include "tds3_credits.h"
#include "tds3_nav.h"
#include "tds3_qr.h"
#include "tds3_theme.h"
#include "tds3_widgets.h"

#include "lvgl.h"

static const struct {
    const char *role;
    const char *name;
    const char *url;
} s_credits[] = {
    { "Author",      "jLaHire",  "https://github.com/jlahire"   },
    { "Contributor", "Arty",     "https://github.com/Runndownn" },
    { "Contributor", "SedK-CSS", "https://github.com/SedK-CSS"  },
};

void tds3_credits_open(void)
{
    lv_obj_t *c = tds3_nav_open("Credits");

    for (size_t i = 0; i < sizeof(s_credits) / sizeof(s_credits[0]); i++) {
        lv_obj_t *card = tds3_w_card(c, s_credits[i].name, TDS3_IC_HOME);
        tds3_w_row(card, s_credits[i].role, "", tds3_col(tds3_theme()->muted));

        lv_obj_t *qr = tds3_qr_create(card, s_credits[i].url, 111);
        if (!qr) {
            lv_obj_t *l = tds3_w_label(card);
            lv_label_set_text(l, s_credits[i].url);
        }
    }

    lv_obj_t *l = tds3_w_label(c);
    lv_obj_set_style_text_color(l, tds3_col(tds3_theme()->muted), 0);
    lv_label_set_text(l, "SniffCheck - Apache-2.0. (c) Michael Pabst.");
}
