#include "canary_tests.h"
#include "esp_attr.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include <string.h>

static const char *TAG = "canary_t";

#define HTTP_URL   "http://connectivitycheck.gstatic.com/generate_204"
#define HTTPS_URL  "https://connectivitycheck.gstatic.com/generate_204"
#define DNS_KNOWN  "connectivitycheck.gstatic.com"

#define TESTS_STACK  16384
#define HTTP_TIMEOUT_MS 8000

const char *canary_portal_str(canary_portal_t p)
{
    switch (p) {
    case CANARY_PORTAL_NONE:     return "none";
    case CANARY_PORTAL_POSSIBLE: return "possible";
    case CANARY_PORTAL_DETECTED: return "detected";
    default:                     return "unknown";
    }
}

static bool resolve(const char *host, uint32_t *ip_out)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return false;
    bool ok = false;
    if (res->ai_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)res->ai_addr;
        if (ip_out) *ip_out = a->sin_addr.s_addr;
        ok = true;
    }
    freeaddrinfo(res);
    return ok;
}

static void run_dns(canary_tests_result_t *r)
{
    r->dns_ran = true;
    r->dns_known_ok = resolve(DNS_KNOWN, &r->dns_known_ip);

    char label[40];
    snprintf(label, sizeof(label), "sc-%08lx-%08lx.invalid",
             (unsigned long)esp_random(), (unsigned long)esp_random());
    r->dns_invalid_answered = resolve(label, &r->dns_invalid_ip);
    r->dns_rewrites = r->dns_invalid_answered;

    ESP_LOGI(TAG, "dns: known=%d invalid_answered=%d",
             (int)r->dns_known_ok, (int)r->dns_invalid_answered);
}

static esp_err_t http_evt(esp_http_client_event_t *e)
{
    canary_tests_result_t *r = (canary_tests_result_t *)e->user_data;
    if (!r) return ESP_OK;
    if (e->event_id == HTTP_EVENT_ON_HEADER && e->header_key) {
        if (strcasecmp(e->header_key, "Location") == 0)
            snprintf(r->http_location, sizeof(r->http_location), "%s",
                     e->header_value ? e->header_value : "");
        else if (strcasecmp(e->header_key, "Date") == 0)
            snprintf(r->http_date, sizeof(r->http_date), "%s",
                     e->header_value ? e->header_value : "");
    }
    return ESP_OK;
}

static void run_http(canary_tests_result_t *r)
{
    esp_http_client_config_t cfg = {
        .url = HTTP_URL,
        .method = HTTP_METHOD_GET,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .event_handler = http_evt,
        .user_data = r,

        .disable_auto_redirect = true,
    };
    esp_http_client_handle_t h = esp_http_client_init(&cfg);
    if (!h) return;

    esp_err_t e = esp_http_client_perform(h);
    if (e == ESP_OK) {
        r->http_ran = true;
        r->http_status = esp_http_client_get_status_code(h);

        if (r->http_status == 204)                   r->portal = CANARY_PORTAL_NONE;
        else if (r->http_status >= 300 && r->http_status < 400)
                                                     r->portal = CANARY_PORTAL_DETECTED;
        else                                         r->portal = CANARY_PORTAL_POSSIBLE;
        ESP_LOGI(TAG, "http: %d portal=%s", r->http_status,
                 canary_portal_str(r->portal));
    } else {
        ESP_LOGW(TAG, "http: %s", esp_err_to_name(e));
    }
    esp_http_client_cleanup(h);
}

static void run_tls(canary_tests_result_t *r)
{

    r->tls_no_trusted_clock = true;

    esp_http_client_config_t cfg = {
        .url = HTTPS_URL,
        .method = HTTP_METHOD_GET,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .disable_auto_redirect = true,
    };
    esp_http_client_handle_t h = esp_http_client_init(&cfg);
    if (!h) return;

    esp_err_t e = esp_http_client_perform(h);
    r->tls_ran = true;
    r->tls_ok  = (e == ESP_OK);
    r->tls_err = (int)e;
    ESP_LOGI(TAG, "tls: %s%s", r->tls_ok ? "chain verified" : esp_err_to_name(e),
             r->tls_no_trusted_clock ? " (no trusted clock: dates unchecked)" : "");
    esp_http_client_cleanup(h);
}

typedef struct {
    canary_tests_result_t *out;
    SemaphoreHandle_t      done;
} tests_ctx_t;

static void tests_task(void *arg)
{
    tests_ctx_t *c = (tests_ctx_t *)arg;
    int64_t t0 = esp_timer_get_time();

    run_dns(c->out);
    run_http(c->out);
    run_tls(c->out);

    c->out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    ESP_LOGW(TAG, "tests done in %ums (stack unused: %u B)",
             (unsigned)c->out->elapsed_ms,
             (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
    xSemaphoreGive(c->done);
    vTaskDelete(NULL);
}

esp_err_t canary_tests_run(canary_tests_result_t *out, uint32_t timeout_ms)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));

    SemaphoreHandle_t done = xSemaphoreCreateBinary();
    if (!done) return ESP_ERR_NO_MEM;

    static tests_ctx_t ctx;
    ctx.out = out;
    ctx.done = done;

    if (xTaskCreate(tests_task, "canarytest", TESTS_STACK, &ctx, 4, NULL) != pdPASS) {
        vSemaphoreDelete(done);
        return ESP_ERR_NO_MEM;
    }

    BaseType_t got = xSemaphoreTake(done, pdMS_TO_TICKS(timeout_ms ? timeout_ms : 30000));
    vSemaphoreDelete(done);
    return got == pdTRUE ? ESP_OK : ESP_ERR_TIMEOUT;
}
