/*
 * NimBLE (ESP-IDF 5.x) central for GN hearing aids.
 * Turns the asynchronous NimBLE callbacks into blocking calls that gn_session.c can use,
 * one operation at a time per aid. Call everything from ONE task (the remote's task).
 */
#include <string.h>
#include "esp_log.h"
#include "nvs_flash.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "gn_ble.h"

void ble_store_config_init(void);   /* NimBLE bond store in NVS (CONFIG_BT_NIMBLE_NVS_PERSIST) */

static const char *TAG = "gn_ble";

#define OP_MS        8000
#define ENC_MS       15000
#define NOTIF_DEPTH  32
#define GN_COMPANY_ID 0x0089     /* "GN ReSound A/S" in the Bluetooth SIG company list */

/* ---------------------------------------------------------------- UUIDs */
static const char *const UUID_STR[GN_CH_COUNT] = {
    [GN_CH_VERSION]    = "97C1C193-EA53-4312-9BD9-E52207D5E03D",
    [GN_CH_SEC_CAP]    = "12257119-DDCB-4A12-9A08-1CD4DF7921BB",
    [GN_CH_CHALLENGE]  = "ADD69BFC-EDC7-40A4-BA5E-5F0107C3B3AC",
    [GN_CH_PUBLIC_KEY] = "98E3949E-D4DD-421C-87B2-5A5DDC1AC26F",
    [GN_CH_COMMAND]    = "1959A468-3234-4C18-9E78-8DAF8D9DBF61",
    [GN_CH_NOTIFY]     = "8B51A2CA-5BED-418B-B54B-22FE666AADD2",
    [GN_CH_FIT_CONFIG] = "E09369EC-150B-40B0-ABD5-841CA383D7FA",
};
static ble_uuid128_t s_uuid[GN_CH_COUNT];

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* "97C1C193-EA53-..." -> NimBLE 128-bit UUID (stored little-endian) */
static void uuid_parse(const char *s, ble_uuid128_t *u)
{
    uint8_t be[16];
    int n = 0;
    for (const char *p = s; *p && n < 32; p++) {
        int v = hexval(*p);
        if (v < 0) continue;
        if (n % 2 == 0) be[n / 2] = (uint8_t)(v << 4);
        else be[n / 2] |= (uint8_t)v;
        n++;
    }
    u->u.type = BLE_UUID_TYPE_128;
    for (int i = 0; i < 16; i++) u->value[i] = be[15 - i];
}

/* ---------------------------------------------------------------- host start */
static SemaphoreHandle_t s_sync;

static void on_sync(void)
{
    ble_hs_util_ensure_addr(0);
    xSemaphoreGive(s_sync);
}

static void on_reset(int reason) { ESP_LOGW(TAG, "host reset, reason %d", reason); }

static void host_task(void *p)
{
    (void)p;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

int gn_ble_init(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        e = nvs_flash_init();
    }
    if (e != ESP_OK) return -1;
    for (int i = 0; i < GN_CH_COUNT; i++) uuid_parse(UUID_STR[i], &s_uuid[i]);

    s_sync = xSemaphoreCreateBinary();
    if (nimble_port_init() != ESP_OK) return -1;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    /* Just Works bonding with LE Secure Connections; the aid binds to our identity. */
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_att_set_preferred_mtu(247);
    ble_svc_gap_init();
    ble_svc_gap_device_name_set("Telecomanda");
    ble_store_config_init();
    nimble_port_freertos_init(host_task);
    return xSemaphoreTake(s_sync, pdMS_TO_TICKS(5000)) == pdTRUE ? 0 : -1;
}

void gn_ble_link_init(gn_link_t *l)
{
    memset(l, 0, sizeof *l);
    l->conn = BLE_HS_CONN_HANDLE_NONE;
    l->op_done = xSemaphoreCreateBinary();
    l->notif = xQueueCreate(NOTIF_DEPTH, sizeof(gn_notif_t));
}

bool gn_ble_connected(const gn_link_t *l) { return l->conn != BLE_HS_CONN_HANDLE_NONE; }

/* ---------------------------------------------------------------- op helpers */
static void op_begin(gn_link_t *l)
{
    xSemaphoreTake(l->op_done, 0);      /* clear a stale give */
    l->op_status = 0;
}

static int op_wait(gn_link_t *l, uint32_t ms)
{
    if (xSemaphoreTake(l->op_done, pdMS_TO_TICKS(ms)) != pdTRUE) return GN_ERR_TIMEOUT;
    return l->op_status;
}

static int map_err(int st)
{
    if (st == 0) return 0;
    if (st == GN_ERR_TIMEOUT) return GN_ERR_TIMEOUT;
    if (st == BLE_HS_ATT_ERR(0x82)) return GN_ERR_BUSY;
    return GN_ERR_IO;
}

/* ---------------------------------------------------------------- scanning */
static struct {
    int min_rssi;
    bool found;
    ble_addr_t best;
    int8_t rssi;
    SemaphoreHandle_t done;
} s_scan;

static bool looks_like_gn_aid(const struct ble_hs_adv_fields *f)
{
    for (int i = 0; i < f->num_uuids16; i++) {
        uint16_t u = f->uuids16[i].value;
        if (u == 0xFEFE || u == 0xFDF0) return true;     /* GN service, ASHA */
    }
    if (f->svc_data_uuid16 && f->svc_data_uuid16_len >= 2) {
        uint16_t u = f->svc_data_uuid16[0] | (f->svc_data_uuid16[1] << 8);
        if (u == 0xFDF0 || u == 0xFEFE) return true;
    }
    if (f->mfg_data && f->mfg_data_len >= 2) {
        uint16_t c = f->mfg_data[0] | (f->mfg_data[1] << 8);
        if (c == GN_COMPANY_ID) return true;
    }
    return false;
}

static int scan_cb(struct ble_gap_event *ev, void *arg)
{
    (void)arg;
    if (ev->type == BLE_GAP_EVENT_DISC) {
        struct ble_hs_adv_fields f;
        if (ble_hs_adv_parse_fields(&f, ev->disc.data, ev->disc.length_data) != 0) return 0;
        if (!looks_like_gn_aid(&f)) return 0;
        if (ev->disc.rssi < s_scan.min_rssi) return 0;
        if (!s_scan.found || ev->disc.rssi > s_scan.rssi) {
            s_scan.found = true;
            s_scan.best = ev->disc.addr;
            s_scan.rssi = ev->disc.rssi;
        }
    } else if (ev->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        xSemaphoreGive(s_scan.done);
    }
    return 0;
}

int gn_ble_scan_best(uint32_t ms, int min_rssi, ble_addr_t *out, int8_t *rssi)
{
    if (!s_scan.done) s_scan.done = xSemaphoreCreateBinary();
    xSemaphoreTake(s_scan.done, 0);
    s_scan.found = false;
    s_scan.min_rssi = min_rssi;
    struct ble_gap_disc_params p = { 0 };
    p.passive = 1;                 /* listen only: no scan requests to the aids */
    p.filter_duplicates = 0;
    int rc = ble_gap_disc(BLE_OWN_ADDR_PUBLIC, (int32_t)ms, &p, scan_cb, NULL);
    if (rc) return GN_ERR_IO;
    xSemaphoreTake(s_scan.done, pdMS_TO_TICKS(ms + 2000));
    if (!s_scan.found) return GN_ERR_TIMEOUT;
    *out = s_scan.best;
    if (rssi) *rssi = s_scan.rssi;
    return 0;
}

/* ---------------------------------------------------------------- connection events */
static int gap_cb(struct ble_gap_event *ev, void *arg)
{
    gn_link_t *l = arg;
    switch (ev->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (ev->connect.status == 0) l->conn = ev->connect.conn_handle;
        l->op_status = ev->connect.status;
        xSemaphoreGive(l->op_done);
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGI(TAG, "disconnected, reason 0x%x", ev->disconnect.reason);
        l->conn = BLE_HS_CONN_HANDLE_NONE;
        l->enc_done = true;
        l->enc_status = BLE_HS_ENOTCONN;
        l->op_status = BLE_HS_ENOTCONN;
        xSemaphoreGive(l->op_done);
        break;
    case BLE_GAP_EVENT_ENC_CHANGE:
        l->enc_status = ev->enc_change.status;
        l->enc_done = true;
        xSemaphoreGive(l->op_done);
        break;
    case BLE_GAP_EVENT_NOTIFY_RX:
        if (ev->notify_rx.attr_handle == l->val[GN_CH_NOTIFY]) {
            gn_notif_t n;
            uint16_t len = 0;
            if (ble_hs_mbuf_to_flat(ev->notify_rx.om, n.data, sizeof n.data, &len) == 0) {
                n.len = len;
                if (xQueueSend(l->notif, &n, 0) != pdTRUE)
                    ESP_LOGE(TAG, "notify queue full: frames lost, session will desync");
            }
        }
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        /* The aid forgot us (e.g. reset): drop our old bond and pair again. */
        struct ble_gap_conn_desc d;
        if (ble_gap_conn_find(ev->repeat_pairing.conn_handle, &d) == 0)
            ble_store_util_delete_peer(&d.peer_id_addr);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    default:
        break;
    }
    return 0;
}

/* ---------------------------------------------------------------- GATT callbacks */
static int mtu_cb(uint16_t conn, const struct ble_gatt_error *err, uint16_t mtu, void *arg)
{
    gn_link_t *l = arg;
    (void)conn;
    ESP_LOGI(TAG, "mtu %u (status %d)", mtu, err->status);
    l->op_status = err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

static int svc_cb(uint16_t conn, const struct ble_gatt_error *err,
                  const struct ble_gatt_svc *svc, void *arg)
{
    gn_link_t *l = arg;
    (void)conn;
    if (err->status == 0 && svc) {
        l->svc_start = svc->start_handle;
        l->svc_end = svc->end_handle;
        return 0;
    }
    l->op_status = err->status == BLE_HS_EDONE ? 0 : err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

static int chr_cb(uint16_t conn, const struct ble_gatt_error *err,
                  const struct ble_gatt_chr *chr, void *arg)
{
    gn_link_t *l = arg;
    (void)conn;
    if (err->status == 0 && chr) {
        if (l->ndef < (int)(sizeof l->def / sizeof l->def[0])) l->def[l->ndef++] = chr->def_handle;
        for (int i = 0; i < GN_CH_COUNT; i++) {
            if (ble_uuid_cmp(&chr->uuid.u, &s_uuid[i].u) == 0) {
                l->val[i] = chr->val_handle;
                l->props[i] = chr->properties;
            }
        }
        return 0;
    }
    l->op_status = err->status == BLE_HS_EDONE ? 0 : err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

static int dsc_cb(uint16_t conn, const struct ble_gatt_error *err, uint16_t chr_val,
                  const struct ble_gatt_dsc *dsc, void *arg)
{
    gn_link_t *l = arg;
    (void)conn; (void)chr_val;
    if (err->status == 0 && dsc) {
        if (!l->cccd && ble_uuid_cmp(&dsc->uuid.u, BLE_UUID16_DECLARE(BLE_GATT_DSC_CLT_CFG_UUID16)) == 0)
            l->cccd = dsc->handle;
        return 0;
    }
    l->op_status = err->status == BLE_HS_EDONE ? 0 : err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

static int read_cb(uint16_t conn, const struct ble_gatt_error *err,
                   struct ble_gatt_attr *attr, void *arg)
{
    gn_link_t *l = arg;
    (void)conn;
    if (err->status == 0 && attr) {
        uint16_t n = OS_MBUF_PKTLEN(attr->om);
        if (l->op_len + n <= l->op_cap) {
            os_mbuf_copydata(attr->om, 0, n, l->op_buf + l->op_len);
            l->op_len += n;
        } else {
            l->op_status = BLE_HS_ENOMEM;
        }
        return 0;
    }
    if (err->status != BLE_HS_EDONE) l->op_status = err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

static int write_cb(uint16_t conn, const struct ble_gatt_error *err,
                    struct ble_gatt_attr *attr, void *arg)
{
    gn_link_t *l = arg;
    (void)conn; (void)attr;
    l->op_status = err->status;
    xSemaphoreGive(l->op_done);
    return 0;
}

/* ---------------------------------------------------------------- connect */
static int wait_encrypted(gn_link_t *l)
{
    struct ble_gap_conn_desc d;
    if (ble_gap_conn_find(l->conn, &d) == 0 && d.sec_state.encrypted) return 0;
    l->enc_done = false;
    op_begin(l);
    int rc = ble_gap_security_initiate(l->conn);
    if (rc && rc != BLE_HS_EALREADY) return GN_ERR_IO;
    TickType_t end = xTaskGetTickCount() + pdMS_TO_TICKS(ENC_MS);
    while (!l->enc_done && xTaskGetTickCount() < end)
        xSemaphoreTake(l->op_done, pdMS_TO_TICKS(200));
    if (!l->enc_done) return GN_ERR_TIMEOUT;
    return l->enc_status == 0 ? 0 : GN_ERR_IO;
}

static int discover(gn_link_t *l)
{
    memset(l->val, 0, sizeof l->val);
    l->ndef = 0;
    l->cccd = 0;
    l->svc_start = l->svc_end = 0;

    op_begin(l);
    if (ble_gattc_disc_svc_by_uuid(l->conn, BLE_UUID16_DECLARE(0xFEFE), svc_cb, l)) return GN_ERR_IO;
    if (op_wait(l, OP_MS) || !l->svc_start) return GN_ERR_PROTO;

    op_begin(l);
    if (ble_gattc_disc_all_chrs(l->conn, l->svc_start, l->svc_end, chr_cb, l)) return GN_ERR_IO;
    if (op_wait(l, OP_MS)) return GN_ERR_PROTO;
    for (int i = 0; i < GN_CH_COUNT; i++) {
        if (!l->val[i] && i != GN_CH_FIT_CONFIG) {
            ESP_LOGE(TAG, "GN characteristic %s missing", UUID_STR[i]);
            return GN_ERR_PROTO;
        }
    }
    /* the CCCD of GN Notify lies between its value and the next characteristic */
    uint16_t end = l->svc_end;
    for (int i = 0; i < l->ndef; i++)
        if (l->def[i] > l->val[GN_CH_NOTIFY] && l->def[i] - 1 < end) end = l->def[i] - 1;
    op_begin(l);
    if (ble_gattc_disc_all_dscs(l->conn, l->val[GN_CH_NOTIFY], end, dsc_cb, l)) return GN_ERR_IO;
    if (op_wait(l, OP_MS) || !l->cccd) return GN_ERR_PROTO;
    return 0;
}

int gn_ble_connect(gn_link_t *l, const ble_addr_t *addr, uint32_t timeout_ms)
{
    if (gn_ble_connected(l)) gn_ble_disconnect(l);
    xQueueReset(l->notif);
    l->peer = *addr;

    op_begin(l);
    int rc = ble_gap_connect(BLE_OWN_ADDR_PUBLIC, addr, (int32_t)timeout_ms, NULL, gap_cb, l);
    if (rc) { ESP_LOGW(TAG, "connect start failed %d", rc); return GN_ERR_IO; }
    rc = op_wait(l, timeout_ms + 1000);
    if (rc || !gn_ble_connected(l)) {
        ble_gap_conn_cancel();
        return rc == GN_ERR_TIMEOUT ? GN_ERR_TIMEOUT : GN_ERR_IO;
    }

    if ((rc = wait_encrypted(l))) {
        ESP_LOGW(TAG, "encryption failed (%d), forgetting old bond and retrying once", rc);
        ble_store_util_delete_peer(addr);
        if (!gn_ble_connected(l) || (rc = wait_encrypted(l))) { gn_ble_disconnect(l); return rc; }
    }

    op_begin(l);
    if (ble_gattc_exchange_mtu(l->conn, mtu_cb, l) == 0) op_wait(l, OP_MS);

    if ((rc = discover(l))) { gn_ble_disconnect(l); return rc; }
    return 0;
}

void gn_ble_disconnect(gn_link_t *l)
{
    if (!gn_ble_connected(l)) return;
    ble_gap_terminate(l->conn, BLE_ERR_REM_USER_CONN_TERM);
    for (int i = 0; i < 40 && gn_ble_connected(l); i++) vTaskDelay(pdMS_TO_TICKS(50));
    l->conn = BLE_HS_CONN_HANDLE_NONE;
}

void gn_ble_relax(gn_link_t *l)
{
    if (!gn_ble_connected(l)) return;
    /* 100-200 ms interval, the aid may skip 4 events: little radio time on the aid */
    struct ble_gap_upd_params p = {
        .itvl_min = 80, .itvl_max = 160, .latency = 4,
        .supervision_timeout = 600, .min_ce_len = 0, .max_ce_len = 0,
    };
    ble_gap_update_params(l->conn, &p);
}

void gn_ble_forget_bond(const ble_addr_t *addr) { ble_store_util_delete_peer(addr); }

/* ---------------------------------------------------------------- transport */
static int t_read(void *ctx, gn_char_t ch, uint8_t *buf, size_t cap, size_t *len)
{
    gn_link_t *l = ctx;
    if (!gn_ble_connected(l) || !l->val[ch]) return GN_ERR_IO;
    op_begin(l);
    l->op_buf = buf; l->op_cap = cap; l->op_len = 0;
    if (ble_gattc_read_long(l->conn, l->val[ch], 0, read_cb, l)) return GN_ERR_IO;
    int rc = map_err(op_wait(l, OP_MS));
    *len = l->op_len;
    return rc;
}

static int t_write(void *ctx, gn_char_t ch, const uint8_t *d, size_t n)
{
    gn_link_t *l = ctx;
    if (!gn_ble_connected(l) || !l->val[ch]) return GN_ERR_IO;
    uint16_t h = l->val[ch];
    if (!(l->props[ch] & BLE_GATT_CHR_PROP_WRITE) && (l->props[ch] & BLE_GATT_CHR_PROP_WRITE_NO_RSP))
        return ble_gattc_write_no_rsp_flat(l->conn, h, d, (uint16_t)n) ? GN_ERR_IO : 0;
    op_begin(l);
    int rc;
    if (n + 3 <= ble_att_mtu(l->conn)) {
        rc = ble_gattc_write_flat(l->conn, h, d, (uint16_t)n, write_cb, l);
    } else {
        struct os_mbuf *om = ble_hs_mbuf_from_flat(d, (uint16_t)n);
        rc = om ? ble_gattc_write_long(l->conn, h, 0, om, write_cb, l) : BLE_HS_ENOMEM;
    }
    if (rc) return GN_ERR_IO;
    return map_err(op_wait(l, OP_MS));
}

static int t_subscribe(void *ctx, gn_char_t ch)
{
    gn_link_t *l = ctx;
    if (ch != GN_CH_NOTIFY || !l->cccd) return GN_ERR_IO;
    uint8_t v[2] = { (l->props[ch] & BLE_GATT_CHR_PROP_NOTIFY) ? 1 : 2, 0 };
    op_begin(l);
    if (ble_gattc_write_flat(l->conn, l->cccd, v, 2, write_cb, l)) return GN_ERR_IO;
    return map_err(op_wait(l, OP_MS));
}

static int t_next(void *ctx, uint8_t *buf, size_t cap, size_t *len, uint32_t ms)
{
    gn_link_t *l = ctx;
    gn_notif_t n;
    if (xQueueReceive(l->notif, &n, gn_ble_connected(l) ? pdMS_TO_TICKS(ms) : 0) != pdTRUE)
        return gn_ble_connected(l) ? GN_ERR_TIMEOUT : GN_ERR_IO;
    if (n.len > cap) return GN_ERR_IO;
    memcpy(buf, n.data, n.len);
    *len = n.len;
    return 0;
}

static void t_sleep(void *ctx, uint32_t ms) { (void)ctx; vTaskDelay(pdMS_TO_TICKS(ms)); }

void gn_ble_transport(gn_link_t *l, gn_transport_t *t)
{
    t->ctx = l;
    t->read = t_read;
    t->write = t_write;
    t->subscribe = t_subscribe;
    t->next_notify = t_next;
    t->sleep_ms = t_sleep;
}
