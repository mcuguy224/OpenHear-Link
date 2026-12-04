/* NimBLE link to one hearing aid, exposed as a gn_transport_t. Internal to gn_remote. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "host/ble_hs.h"
#include "gn_session.h"

typedef struct {
    uint16_t len;
    uint8_t data[GN_FRAME_MAX];
} gn_notif_t;

typedef struct {
    volatile uint16_t conn;          /* BLE_HS_CONN_HANDLE_NONE when not connected */
    ble_addr_t peer;
    SemaphoreHandle_t op_done;       /* one GATT/GAP operation at a time */
    volatile int op_status;
    uint8_t *op_buf;
    size_t op_cap;
    volatile size_t op_len;
    uint16_t svc_start, svc_end;
    uint16_t val[GN_CH_COUNT];
    uint8_t props[GN_CH_COUNT];
    uint16_t def[24];                /* definition handles of all chars in the GN service */
    int ndef;
    uint16_t cccd;
    QueueHandle_t notif;
    volatile bool enc_done;
    volatile int enc_status;
} gn_link_t;

int  gn_ble_init(void);
void gn_ble_link_init(gn_link_t *l);

/* Passive scan (costs the aids nothing); strongest GN aid with rssi >= min_rssi. */
int  gn_ble_scan_best(uint32_t ms, int min_rssi, ble_addr_t *out, int8_t *rssi);

/* Connect + SMP bond/encrypt + MTU + discovery of the GN service. */
int  gn_ble_connect(gn_link_t *l, const ble_addr_t *addr, uint32_t timeout_ms);
void gn_ble_disconnect(gn_link_t *l);
bool gn_ble_connected(const gn_link_t *l);
/* After auth: slow, low-power connection parameters. */
void gn_ble_relax(gn_link_t *l);
void gn_ble_forget_bond(const ble_addr_t *addr);

void gn_ble_transport(gn_link_t *l, gn_transport_t *t);
