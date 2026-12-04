/*
 * Simulated gn_remote.h (CONFIG_GN_REMOTE_SIMULATE): no radio, only a fake state and logs.
 * For building the sliders, buttons and LEDs before the aids are paired.
 */
#include "sdkconfig.h"
#if CONFIG_GN_REMOTE_SIMULATE

#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "gn_remote.h"
#include "gn_session.h"

static const char *TAG = "gn_sim";
static gn_remote_cb s_cb;
static bool s_paired[2] = { true, true }, s_conn[2];
static uint8_t s_att[2] = { 0x80, 0x80 }, s_prog = 0, s_batt[2] = { 8, 6 };

static void emit(gn_side_t side, gn_event_t ev, int v)
{
    ESP_LOGI(TAG, "%s: event %d (%d)", side == GN_LEFT ? "left" : "right", ev, v);
    if (s_cb) s_cb(side, ev, v);
}

const char *gn_err_name(int e) { return e == 0 ? "ok" : "simulated error"; }

int gn_remote_init(gn_remote_cb cb) { s_cb = cb; ESP_LOGW(TAG, "SIMULATION: nothing is sent to the aids"); return 0; }
bool gn_is_paired(gn_side_t side) { return s_paired[side]; }
bool gn_is_connected(gn_side_t side) { return s_conn[side]; }

int gn_connect_all(void)
{
    int n = 0;
    for (int i = 0; i < 2; i++) {
        if (!s_paired[i]) continue;
        emit((gn_side_t)i, GN_EV_CONNECTING, 0);
        vTaskDelay(pdMS_TO_TICKS(1200));          /* about what the real thing takes */
        s_conn[i] = true;
        emit((gn_side_t)i, GN_EV_CONNECTED, 4);
        n++;
    }
    return n;
}

void gn_disconnect_all(void)
{
    for (int i = 0; i < 2; i++) if (s_conn[i]) { s_conn[i] = false; emit((gn_side_t)i, GN_EV_DISCONNECTED, 0); }
}

int gn_get_volume(gn_side_t side, uint8_t *att)
{
    if (!s_conn[side]) return GN_ERR_ARG;
    *att = s_att[side];
    return 0;
}

int gn_set_volume(gn_side_t side, uint8_t att)
{
    if (!s_conn[side]) return GN_ERR_ARG;
    s_att[side] = att;
    ESP_LOGI(TAG, "%s volume: attenuation %u", side == GN_LEFT ? "left" : "right", att);
    return 0;
}

int gn_get_default_volume(gn_side_t side, uint8_t *att) { (void)side; *att = 0x80; return 0; }

int gn_get_program(uint8_t *p)
{
    if (!s_conn[0] && !s_conn[1]) return GN_ERR_ARG;
    *p = s_prog;
    return 0;
}

int gn_set_program(uint8_t p)
{
    if (!s_conn[0] && !s_conn[1]) return GN_ERR_ARG;
    s_prog = p;
    ESP_LOGI(TAG, "program %u", p);
    return 0;
}

int gn_get_programs_mask(uint32_t *mask) { *mask = 0x0F; return 0; }   /* 4 programs */

int gn_get_battery(gn_side_t side, uint8_t *level)
{
    if (!s_conn[side]) return GN_ERR_ARG;
    *level = s_batt[side];
    return 0;
}

int gn_pair(gn_side_t hint)
{
    emit(hint, GN_EV_PAIR_SEARCH, 0);          vTaskDelay(pdMS_TO_TICKS(2000));
    emit(hint, GN_EV_PAIR_RESTART_AID, 0);     vTaskDelay(pdMS_TO_TICKS(5000));
    emit(hint, GN_EV_PAIR_FINALIZING, 0);      vTaskDelay(pdMS_TO_TICKS(2000));
    s_paired[hint] = true;
    emit(hint, GN_EV_PAIR_DONE, hint);
    return 0;
}

void gn_forget(gn_side_t side) { s_paired[side] = false; s_conn[side] = false; }

#endif /* CONFIG_GN_REMOTE_SIMULATE */
