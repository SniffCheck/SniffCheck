#include "tds3_sprites.h"

#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"

static const char *TAG = "tds3_sprite";

extern const uint8_t sprites_bin_start[] asm("_binary_sprites_bin_start");
extern const uint8_t sprites_bin_end[]   asm("_binary_sprites_bin_end");

#define POSE_MAX   40
#define BREED_MAX   8
#define NAME_LEN    8
#define BREED_LEN  12
#define FRAME_MAX  64

typedef struct {
    char     name[NAME_LEN];
    uint16_t first;
    uint16_t count;
} pose_t;

typedef struct {
    char     name[BREED_LEN];
    uint16_t first;
    uint16_t count;
} breed_t;

static bool     s_ready;
static int      s_cell;
static int      s_nframes;
static int      s_nposes;
static int      s_nbreeds;
static int      s_breed;
static pose_t   s_poses[POSE_MAX];
static breed_t  s_breeds[BREED_MAX];

static lv_image_dsc_t s_dsc[FRAME_MAX];

bool tds3_sprites_ready(void)
{
    return s_ready;
}

int tds3_sprites_cell(void)
{
    return s_cell;
}

bool tds3_sprites_init(void)
{
    if (s_ready) {
        return true;
    }

    const uint8_t *p = sprites_bin_start;
    const size_t n = (size_t)(sprites_bin_end - sprites_bin_start);

    if (n < 12 || memcmp(p, "SCSP", 4) != 0) {
        ESP_LOGW(TAG, "no sprite sheet embedded");
        return false;
    }
    const uint16_t ver    = (uint16_t)(p[4] | (p[5] << 8));
    const uint16_t cell   = (uint16_t)(p[6] | (p[7] << 8));
    const uint16_t frames = (uint16_t)(p[8] | (p[9] << 8));
    const uint16_t breeds = (uint16_t)(p[10] | (p[11] << 8));
    const uint16_t poses  = (uint16_t)(p[12] | (p[13] << 8));

    if (ver != 2) {
        ESP_LOGE(TAG, "sheet v%u, this build reads v2 - re-run "
                      "tools/gen-sprites.py", (unsigned)ver);
        return false;
    }
    if (!cell || !frames || !poses || !breeds ||
        poses > POSE_MAX || breeds > BREED_MAX || frames > FRAME_MAX) {
        ESP_LOGE(TAG, "sheet header out of range");
        return false;
    }

    const size_t frame_bytes = (size_t)cell * cell * 3;
    const size_t hdr = 14;
    const size_t btable = (size_t)breeds * (BREED_LEN + 4);
    const size_t table_bytes = (size_t)poses * (NAME_LEN + 4);
    if (n < hdr + btable + table_bytes + frame_bytes * frames) {
        ESP_LOGE(TAG, "sheet is shorter than its own header claims");
        return false;
    }

    const uint8_t *t = p + hdr;
    for (int i = 0; i < breeds; i++) {
        memcpy(s_breeds[i].name, t, BREED_LEN);
        s_breeds[i].name[BREED_LEN - 1] = '\0';
        s_breeds[i].first = (uint16_t)(t[BREED_LEN] | (t[BREED_LEN + 1] << 8));
        s_breeds[i].count = (uint16_t)(t[BREED_LEN + 2] | (t[BREED_LEN + 3] << 8));
        if (s_breeds[i].count == 0 ||
            s_breeds[i].first + s_breeds[i].count > poses) {
            ESP_LOGE(TAG, "breed '%s' points outside the pose table",
                     s_breeds[i].name);
            return false;
        }
        t += BREED_LEN + 4;
    }

    for (int i = 0; i < poses; i++) {
        memcpy(s_poses[i].name, t, NAME_LEN);
        s_poses[i].name[NAME_LEN - 1] = '\0';
        s_poses[i].first = (uint16_t)(t[NAME_LEN] | (t[NAME_LEN + 1] << 8));
        s_poses[i].count = (uint16_t)(t[NAME_LEN + 2] | (t[NAME_LEN + 3] << 8));
        if (s_poses[i].count == 0 ||
            s_poses[i].first + s_poses[i].count > frames) {
            ESP_LOGE(TAG, "pose '%s' points outside the sheet", s_poses[i].name);
            return false;
        }
        t += NAME_LEN + 4;
    }

    const uint8_t *base = t;
    for (int i = 0; i < frames; i++) {
        lv_image_dsc_t *d = &s_dsc[i];
        memset(d, 0, sizeof(*d));
        d->header.magic  = LV_IMAGE_HEADER_MAGIC;
        d->header.cf     = LV_COLOR_FORMAT_RGB565A8;
        d->header.w      = cell;
        d->header.h      = cell;
        d->header.stride = (uint32_t)cell * 2;
        d->data_size     = frame_bytes;
        d->data          = base + (size_t)i * frame_bytes;
    }

    s_cell    = cell;
    s_nframes = frames;
    s_nposes  = poses;
    s_nbreeds = breeds;
    s_ready   = true;
    ESP_LOGI(TAG, "sheet: %d frames, %d breeds, %d poses, %dx%d",
             frames, breeds, poses, cell, cell);
    return true;
}

int tds3_sprites_breeds(void)
{
    return s_ready ? s_nbreeds : 0;
}

const char *tds3_sprites_breed_name(int breed)
{
    if (!s_ready || breed < 0 || breed >= s_nbreeds) {
        return "";
    }
    return s_breeds[breed].name;
}

int tds3_sprites_breed(void)
{
    return s_breed;
}

void tds3_sprites_set_breed(int breed)
{
    if (!s_ready || breed < 0 || breed >= s_nbreeds) {
        return;
    }
    s_breed = breed;
}

static const pose_t *find_in(int breed, const char *name)
{
    if (breed < 0 || breed >= s_nbreeds) {
        return NULL;
    }
    const breed_t *b = &s_breeds[breed];
    for (int i = 0; i < b->count; i++) {
        if (strcmp(s_poses[b->first + i].name, name) == 0) {
            return &s_poses[b->first + i];
        }
    }
    return NULL;
}

static const pose_t *find_pose(const char *name)
{
    if (!s_ready || !name) {
        return NULL;
    }
    const pose_t *p = find_in(s_breed, name);
    return p ? p : find_in(0, name);
}

int tds3_sprite_frames(const char *pose)
{
    const pose_t *p = find_pose(pose);
    return p ? p->count : 0;
}

const lv_image_dsc_t *tds3_sprite_frame(const char *pose, int i)
{
    const pose_t *p = find_pose(pose);
    if (!p) {
        return NULL;
    }
    if (i < 0) {
        i = -i;
    }
    return &s_dsc[p->first + (uint16_t)(i % p->count)];
}

typedef struct {
    const pose_t *pose;
    lv_timer_t   *timer;
    uint16_t      i;
} anim_t;

static void anim_tick(lv_timer_t *t)
{
    lv_obj_t *img = lv_timer_get_user_data(t);
    anim_t *a = lv_obj_get_user_data(img);
    if (!a || !a->pose) {
        return;
    }
    a->i = (uint16_t)((a->i + 1) % a->pose->count);
    lv_image_set_src(img, &s_dsc[a->pose->first + a->i]);
}

static void anim_gone(lv_event_t *e)
{
    lv_obj_t *img = lv_event_get_target(e);
    anim_t *a = lv_obj_get_user_data(img);
    if (!a) {
        return;
    }
    if (a->timer) {
        lv_timer_delete(a->timer);
    }
    lv_free(a);
    lv_obj_set_user_data(img, NULL);
}

lv_obj_t *tds3_sprite_anim(lv_obj_t *parent, const char *pose,
                           uint32_t period_ms, int px)
{
    lv_obj_t *img = lv_image_create(parent);
    lv_obj_remove_flag(img, LV_OBJ_FLAG_SCROLLABLE);

    const pose_t *p = find_pose(pose);
    if (!p) {

        return img;
    }

    anim_t *a = lv_malloc(sizeof(anim_t));
    if (!a) {
        lv_image_set_src(img, &s_dsc[p->first]);
        return img;
    }
    a->pose = p;
    a->i = 0;
    a->timer = NULL;
    lv_obj_set_user_data(img, a);
    lv_obj_add_event_cb(img, anim_gone, LV_EVENT_DELETE, NULL);

    lv_image_set_src(img, &s_dsc[p->first]);

    if (px > 0 && px != s_cell) {
        lv_obj_set_size(img, px, px);
        lv_image_set_inner_align(img, LV_IMAGE_ALIGN_STRETCH);
    }

    if (p->count > 1 && period_ms) {
        a->timer = lv_timer_create(anim_tick, period_ms, img);
    }
    return img;
}

void tds3_sprite_anim_set(lv_obj_t *img, const char *pose, uint32_t period_ms)
{
    if (!img) {
        return;
    }
    const pose_t *p = find_pose(pose);
    anim_t *a = lv_obj_get_user_data(img);
    if (!p || !a) {
        return;
    }
    if (a->pose == p) {
        return;
    }
    a->pose = p;
    a->i = 0;
    lv_image_set_src(img, &s_dsc[p->first]);

    if (p->count > 1 && period_ms) {
        if (a->timer) {
            lv_timer_set_period(a->timer, period_ms);
        } else {
            a->timer = lv_timer_create(anim_tick, period_ms, img);
        }
    } else if (a->timer) {
        lv_timer_delete(a->timer);
        a->timer = NULL;
    }
}

extern const uint8_t logo_bin_start[] asm("_binary_logo_bin_start");
extern const uint8_t logo_bin_end[]   asm("_binary_logo_bin_end");

static lv_image_dsc_t s_logo_dsc;
static bool s_logo_tried;

const lv_image_dsc_t *tds3_logo_image(void)
{
    if (s_logo_tried) {
        return s_logo_dsc.data ? &s_logo_dsc : NULL;
    }
    s_logo_tried = true;

    const uint8_t *p = logo_bin_start;
    const size_t n = (size_t)(logo_bin_end - logo_bin_start);
    if (n < 12 || memcmp(p, "SCLG", 4) != 0) {
        return NULL;
    }
    const uint32_t w = (uint32_t)(p[4] | (p[5] << 8));
    const uint32_t h = (uint32_t)(p[6] | (p[7] << 8));
    const uint32_t frames = (uint32_t)(p[8] | (p[9] << 8));
    if (!w || !h || !frames) {
        return NULL;
    }

    const uint32_t px = w * h;
    const uint32_t mask_off = px * 2;
    const uint32_t stride = mask_off + (px + 7) / 8;
    if (n < 12 + stride * frames) {
        return NULL;
    }

    const uint8_t *fr = p + 12 + (frames - 1) * stride;
    const uint8_t *mask = fr + mask_off;

    uint8_t *buf = heap_caps_malloc(px * 3, MALLOC_CAP_SPIRAM);
    if (!buf) {
        ESP_LOGW(TAG, "no PSRAM for the logo image");
        return NULL;
    }
    uint8_t *colour = buf;
    uint8_t *alpha = buf + px * 2;

    for (uint32_t i = 0; i < px; i++) {
        const bool on = (mask[i >> 3] >> (7 - (i & 7))) & 1;

        colour[i * 2 + 0] = fr[i * 2 + 0];
        colour[i * 2 + 1] = fr[i * 2 + 1];
        alpha[i] = on ? 0xFF : 0x00;
    }

    s_logo_dsc.header.magic  = LV_IMAGE_HEADER_MAGIC;
    s_logo_dsc.header.cf     = LV_COLOR_FORMAT_RGB565A8;
    s_logo_dsc.header.w      = (uint32_t)w;
    s_logo_dsc.header.h      = (uint32_t)h;
    s_logo_dsc.header.stride = w * 2;
    s_logo_dsc.data_size     = px * 3;
    s_logo_dsc.data          = buf;
    return &s_logo_dsc;
}
