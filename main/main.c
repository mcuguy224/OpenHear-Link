/*
 * First-test firmware: control the aids by typing commands in the serial monitor
 * (idf.py monitor). The sliders, buttons and LEDs go in later, calling the same
 * gn_remote.h functions (see the project doc, "Împărțirea muncii").
 *
 *   pair L | pair R    pair the aid held next to the remote (then open/close its battery door)
 *   connect            connect + authenticate both aids
 *   disc               disconnect
 *   get                volumes, program, programs, batteries
 *   vol L 120          set attenuation 0..255 (lower = louder)
 *   prog 1             set the program on both aids
 *   forget L           forget one aid
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "gn_remote.h"

static const char *TAG = "main";
#define IDLE_DISCONNECT_US (30 * 1000000LL)

static void on_event(gn_side_t side, gn_event_t ev, int value)
{
    /* LEDs go here: CONNECTING = blink, CONNECTED = on, PAIR_RESTART_AID = "open the battery door" ... */
    if (ev == GN_EV_PAIR_RESTART_AID)
        printf(">>> Open and close the battery door of the %s aid now <<<\n", side == GN_LEFT ? "left" : "right");
    if (ev == GN_EV_CONNECT_FAILED || ev == GN_EV_PAIR_FAILED)
        printf("%s: %s (%d)\n", side == GN_LEFT ? "left" : "right", gn_err_name(value), value);
}

static gn_side_t side_of(const char *s) { return (s && (s[0] == 'R' || s[0] == 'r')) ? GN_RIGHT : GN_LEFT; }

static void show(void)
{
    for (int i = 0; i < 2; i++) {
        uint8_t v = 0, b = 0;
        int e1 = gn_get_volume((gn_side_t)i, &v), e2 = gn_get_battery((gn_side_t)i, &b);
        printf("%s: paired %d connected %d volume %s%u battery %s%u\n", i ? "right" : "left",
               gn_is_paired((gn_side_t)i), gn_is_connected((gn_side_t)i),
               e1 ? "? " : "", v, e2 ? "? " : "", b);
    }
    uint8_t p; uint32_t m;
    if (gn_get_program(&p) == 0) printf("program %u\n", p);
    if (gn_get_programs_mask(&m) == 0) printf("programs mask 0x%08lx\n", (unsigned long)m);
}

static void run(char *line, int64_t *last_op)
{
    char *cmd = strtok(line, " \t\r\n"), *a1 = strtok(NULL, " \t\r\n"), *a2 = strtok(NULL, " \t\r\n");
    if (!cmd) return;
    int e = 0;
    if (!strcmp(cmd, "pair")) e = gn_pair(side_of(a1));
    else if (!strcmp(cmd, "connect")) printf("%d aid(s) connected\n", gn_connect_all());
    else if (!strcmp(cmd, "disc")) gn_disconnect_all();
    else if (!strcmp(cmd, "get")) show();
    else if (!strcmp(cmd, "vol") && a2) e = gn_set_volume(side_of(a1), (uint8_t)atoi(a2));
    else if (!strcmp(cmd, "prog") && a1) e = gn_set_program((uint8_t)atoi(a1));
    else if (!strcmp(cmd, "forget")) gn_forget(side_of(a1));
    else printf("commands: pair L|R, connect, disc, get, vol L|R n, prog n, forget L|R\n");
    if (e) printf("error: %s (%d)\n", gn_err_name(e), e);
    *last_op = esp_timer_get_time();
}

void app_main(void)
{
    if (gn_remote_init(on_event)) { ESP_LOGE(TAG, "init failed"); return; }
    printf("ready. type 'help'\n");

    char line[64];
    size_t n = 0;
    int64_t last_op = esp_timer_get_time();
    for (;;) {
        int c = getchar();                       /* non-blocking on the default console */
        if (c >= 0) {
            if (c == '\n' || c == '\r') {
                line[n] = 0;
                if (n) { printf("\n"); run(line, &last_op); }
                n = 0;
            } else if (n + 1 < sizeof line) {
                line[n++] = (char)c;
                putchar(c);
            }
            fflush(stdout);
            continue;
        }
        /* sliders and buttons would be read here, every 20 ms */
        if ((gn_is_connected(GN_LEFT) || gn_is_connected(GN_RIGHT)) &&
            esp_timer_get_time() - last_op > IDLE_DISCONNECT_US) {
            printf("30 s idle: disconnecting\n");
            gn_disconnect_all();
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}
