
#include "tds3_link.h"

#include <stdio.h>
#include <string.h>

#include "sv_env.h"
#include "sv_radio.h"

esp_err_t tds3_link_send_cmd(uint8_t cmd, uint8_t arg)
{
    switch (cmd) {
    case NODE_CMD_SCAN_EN:
        sv_radio_set_scanning(arg != 0);
        return ESP_OK;
    default:

        return ESP_ERR_NOT_SUPPORTED;
    }
}

esp_err_t tds3_link_send_plan(const node_plan_t *plan)
{
    sv_radio_set_plan(plan);
    return ESP_OK;
}

esp_err_t tds3_link_env(const node_env_req_t *req, node_env_rsp_t *rsp)
{
    static node_env_rsp_t r;
    if (!req) {
        return ESP_ERR_INVALID_ARG;
    }
    sv_radio_env_lock();
    memset(&r, 0, sizeof(r));
    r.op = req->op;

    sv_env_status_t st;
    sv_env_status(&st);
    r.cur = st.cur;
    r.similarity = st.score;

    sv_env_run_t run;
    sv_env_run(&run);
    r.run_active = run.active ? 1 : 0;
    r.run_want = run.want;
    r.run_done = run.done;
    r.run_target = run.target;

    switch (req->op) {
    case NODE_ENV_GET_LIST: {
        static sv_env_entry_t list[SV_ENV_MAX];
        const int n = sv_env_list(list, SV_ENV_MAX);
        for (int i = 0; i < n && i < NODE_ENV_MAX; i++) {
            node_env_entry_t *e = &r.u.entries[i];

            snprintf(e->label, sizeof(e->label), "%s", list[i].name);
            e->scans = list[i].scans;
            e->landmarks = list[i].landmarks;
            e->quality = list[i].quality;
            e->idx = list[i].idx;
            e->flags = (uint8_t)((list[i].known ? NODE_ENV_E_KNOWN : 0) |
                                 (list[i].current ? NODE_ENV_E_CURRENT : 0));
            r.count++;
        }
        r.total = (uint8_t)n;
        break;
    }
    case NODE_ENV_GET_MARKS: {
        static sv_env_mark_t marks[SV_ENV_LM];
        const int n = sv_env_marks(req->idx, marks, SV_ENV_LM);
        r.total = (uint8_t)n;
        const int first = (int)req->arg * NODE_ENV_PAGE;
        for (int i = 0; i < NODE_ENV_PAGE && first + i < n; i++) {
            node_env_mark_t *m = &r.u.marks[i];
            m->unit = marks[first + i].unit;
            m->hits = marks[first + i].hits;
            m->scans_seen = (uint8_t)(marks[first + i].hits > 255
                                          ? 255 : marks[first + i].hits);
            m->flags = marks[first + i].flags;
            snprintf(m->name, sizeof(m->name), "%s", marks[first + i].ssid);
            r.count++;
        }
        break;
    }
    case NODE_ENV_LABEL:
        sv_env_name(req->idx, req->text);
        break;
    case NODE_ENV_FORGET:
        sv_env_forget(req->idx);
        break;
    case NODE_ENV_PIN:
        sv_env_pin(req->idx, req->unit, req->arg != 0);
        break;
    case NODE_ENV_DROP:
        sv_env_drop(req->idx, req->unit);
        break;
    case NODE_ENV_LEARN:

        sv_env_learn(req->arg, (req->flags & NODE_ENV_F_REPOSITION) != 0,
                     (req->flags & NODE_ENV_F_FRESH) != 0,
                     req->text[0] ? req->text : NULL);
        sv_radio_set_scanning(true);
        break;
    case NODE_ENV_CANCEL:
        sv_env_cancel();
        break;
    default:
        break;
    }

    if (rsp) {
        *rsp = r;
    }
    sv_radio_env_unlock();
    return ESP_OK;
}
