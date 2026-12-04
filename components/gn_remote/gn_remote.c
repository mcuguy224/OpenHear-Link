/* gn_remote.h over NimBLE + gn_session. Not built with CONFIG_GN_REMOTE_SIMULATE. */
#include "sdkconfig.h"
#if !CONFIG_GN_REMOTE_SIMULATE

#include <string.h>
#include "esp_log.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "gn_remote.h"
#include "gn_session.h"
#include "gn_ble.h"

static const char *TAG = "gn_remote";

#define CONNECT_MS          6000
#define PAIR_SCAN_MS        8000
#define PAIR_MIN_RSSI       (-70)     /* the aid must be close to the remote */
#define PAIR_REBOOT_WAIT_MS 15000     /* time to open and close the battery door */
#define PAIR_DEADLINE_MS    120000
#define PAIR_FINAL_TRIES    5         /* code 21 again: retry 2..16 s apart, like i-hear-you */

/* What is kept in flash per side. Both candidate keys are kept, see gn_session_bond_any. */
typedef struct {
    uint8_t magic;                  /* PAIR_MAGIC when valid */
    uint8_t addr_type;
    uint8_t addr[6];
    uint8_t k_final[32];            /* derived at the final auth */
    uint8_t k_first[32];            /* derived at the first auth (ECDH) */
    uint8_t index;                  /* shared index from the aid */
    uint8_t choice;                 /* 0 unknown, 1 k_final works, 2 k_first works */
} gn_pairing_t;
#define PAIR_MAGIC 0xA7

typedef struct {
    gn_pairing_t pair;
    gn_link_t link;
    gn_session_t s;
    uint8_t program, att;
} gn_aid_t;

static gn_aid_t s_aid[2];
static gn_remote_cb s_cb;

static void emit(gn_side_t side, gn_event_t ev, int v)
{
    ESP_LOGI(TAG, "%s: event %d (%d)", side == GN_LEFT ? "left" : "right", ev, v);
    if (s_cb) s_cb(side, ev, v);
}

const char *gn_err_name(int e)
{
    switch (e) {
    case 0: return "ok";
    case GN_ERR_TIMEOUT: return "timeout";
    case GN_ERR_BUSY: return "busy";
    case GN_ERR_IO: return "bluetooth error";
    case GN_ERR_PROTO: return "unexpected answer";
    case GN_ERR_AID: return "aid refused";
    case GN_ERR_READONLY: return "not allowed (read-only)";
    case GN_ERR_DESYNC: return "another app took over";
    case GN_ERR_ARG: return "not connected / bad argument";
    case GN_AUTH_BLOCKED: return "auth blocked: power-cycle the aid and wait";
    case GN_AUTH_REJECTED: return "credentials rejected: pair again";
    case GN_AUTH_NOT_ACCEPTED: return "auth not accepted: pair again";
    case GN_AUTH_INDEX_UNSUPPORTED: return "shared index not supported: pair again";
    case GN_AUTH_WAIT_REBOOT: return "aid waits for a restart";
    default: return "error";
    }
}

/* ---------------------------------------------------------------- storage */
static const char *nvs_key(gn_side_t side) { return side == GN_LEFT ? "aidL" : "aidR"; }

static void load(gn_side_t side)
{
    nvs_handle_t h;
    size_t n = sizeof(gn_pairing_t);
    memset(&s_aid[side].pair, 0, n);
    if (nvs_open("gnremote", NVS_READONLY, &h) != ESP_OK) return;
    if (nvs_get_blob(h, nvs_key(side), &s_aid[side].pair, &n) != ESP_OK || n != sizeof(gn_pairing_t))
        memset(&s_aid[side].pair, 0, sizeof(gn_pairing_t));
    nvs_close(h);
}

static void save(gn_side_t side)
{
    nvs_handle_t h;
    if (nvs_open("gnremote", NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_blob(h, nvs_key(side), &s_aid[side].pair, sizeof(gn_pairing_t));
    nvs_commit(h);
    nvs_close(h);
}

static ble_addr_t pair_addr(const gn_pairing_t *p)
{
    ble_addr_t a;
    a.type = p->addr_type;
    memcpy(a.val, p->addr, 6);
    return a;
}

/* ---------------------------------------------------------------- events from the aid */
static void on_frame(void *arg, int type, const uint8_t *b, size_t n)
{
    gn_aid_t *a = arg;
    gn_side_t side = a == &s_aid[GN_LEFT] ? GN_LEFT : GN_RIGHT;
    if (type != GN_FT_NOTIFY) return;
    for (size_t i = 0; i + 2 <= n; ) {                 /* [handle][len][data]... */
        size_t dl = b[i + 1];
        if (i + 2 + dl > n) break;
        if (b[i] == GN_H_MIC_ATT && dl >= 2) {
            a->program = b[i + 2];
            a->att = b[i + 3];
            emit(side, GN_EV_VOLUME_CHANGED, a->att);
        }
        i += 2 + dl;
    }
}

/* ---------------------------------------------------------------- init / state */
int gn_remote_init(gn_remote_cb cb)
{
    s_cb = cb;
    if (gn_ble_init()) { ESP_LOGE(TAG, "bluetooth start failed"); return GN_ERR_IO; }
    for (int i = 0; i < 2; i++) {
        gn_ble_link_init(&s_aid[i].link);
        load((gn_side_t)i);
    }
    ESP_LOGI(TAG, "paired: left %d, right %d", gn_is_paired(GN_LEFT), gn_is_paired(GN_RIGHT));
    return 0;
}

bool gn_is_paired(gn_side_t side) { return s_aid[side].pair.magic == PAIR_MAGIC; }

bool gn_is_connected(gn_side_t side)
{
    return gn_ble_connected(&s_aid[side].link) && s_aid[side].s.keyed && !s_aid[side].s.desync;
}

static void start_session(gn_aid_t *a)
{
    gn_transport_t t;
    gn_ble_transport(&a->link, &t);
    gn_session_init(&a->s, &t);
    a->s.on_event = on_frame;
    a->s.event_arg = a;
}

/* ---------------------------------------------------------------- connect */
/*
 * Connection + session auth with one of the two stored keys (0 = final, 1 = first).
 * It is not yet confirmed which key i-hear-you keeps after the boot bond, so connect_one
 * tries the other key on a FRESH connection if the aid rejects the first one (13/19),
 * and remembers the one that worked.
 */
static int attempt(gn_side_t side, int key, int *code)
{
    gn_aid_t *a = &s_aid[side];
    ble_addr_t addr = pair_addr(&a->pair);
    *code = -1;
    int e = gn_ble_connect(&a->link, &addr, CONNECT_MS);
    if (e) e = gn_ble_connect(&a->link, &addr, CONNECT_MS);     /* one retry */
    if (e) return e;
    start_session(a);
    if ((e = gn_session_prepare(&a->s))) return e;
    if (!gn_session_platform_known(&a->s))
        ESP_LOGW(TAG, "unknown GN protocol %d: read-only", a->s.protocol_version);
    gn_bond_result_t r;
    if ((e = gn_session_bond(&a->s, key == 0 ? a->pair.k_final : a->pair.k_first, a->pair.index, &r)))
        return e;
    *code = r.code;
    return r.code == GN_AUTH_OK ? 0 : r.code;
}

static int connect_one(gn_side_t side)
{
    gn_aid_t *a = &s_aid[side];
    if (!gn_is_paired(side)) return GN_ERR_ARG;
    if (gn_is_connected(side)) return 0;
    emit(side, GN_EV_CONNECTING, 0);

    int key = a->pair.choice == 2 ? 1 : 0, code;
    int e = attempt(side, key, &code);
    if (e && a->pair.choice == 0 && (code == GN_AUTH_REJECTED || code == GN_AUTH_NOT_ACCEPTED)) {
        ESP_LOGW(TAG, "%s key rejected, trying the other one", key == 0 ? "final" : "first");
        gn_ble_disconnect(&a->link);
        key = 1 - key;
        e = attempt(side, key, &code);
    }
    if (e) goto fail;
    if (a->pair.choice != key + 1) {
        ESP_LOGI(TAG, "aid accepted the %s key", key == 0 ? "final" : "first");
        a->pair.choice = (uint8_t)(key + 1);
        save(side);
    }

    uint8_t b[16]; size_t n;
    if (gn_session_read_handle(&a->s, GN_H_MIC_ATT, b, sizeof b, &n, 0) == 0 && n >= 2) {
        a->program = b[0];
        a->att = b[1];
    }
    gn_ble_relax(&a->link);
    emit(side, GN_EV_CONNECTED, a->s.protocol_version);
    return 0;

fail:
    ESP_LOGW(TAG, "connect %s failed: %s (%d)", side == GN_LEFT ? "left" : "right", gn_err_name(e), e);
    gn_ble_disconnect(&a->link);
    emit(side, GN_EV_CONNECT_FAILED, e);
    return e;
}

int gn_connect_all(void)
{
    int ok = 0;
    for (int i = 0; i < 2; i++)
        if (gn_is_paired((gn_side_t)i) && connect_one((gn_side_t)i) == 0) ok++;
    return ok;
}

void gn_disconnect_all(void)
{
    for (int i = 0; i < 2; i++) {
        if (gn_ble_connected(&s_aid[i].link)) {
            gn_session_pump(&s_aid[i].s);
            gn_ble_disconnect(&s_aid[i].link);
            emit((gn_side_t)i, GN_EV_DISCONNECTED, 0);
        }
        s_aid[i].s.keyed = false;
    }
}

/* ---------------------------------------------------------------- commands */
static int check(gn_side_t side, int e)
{
    if (e == GN_ERR_DESYNC || s_aid[side].s.desync) {
        emit(side, GN_EV_DESYNC, 0);
        gn_ble_disconnect(&s_aid[side].link);
    }
    return e;
}

static int read_h(gn_side_t side, int h, uint8_t *b, size_t cap, size_t *n)
{
    if (!gn_is_connected(side)) return GN_ERR_ARG;
    return check(side, gn_session_read_handle(&s_aid[side].s, h, b, cap, n, 0));
}

int gn_get_volume(gn_side_t side, uint8_t *att)
{
    uint8_t b[8]; size_t n;
    int e = read_h(side, GN_H_MIC_ATT, b, sizeof b, &n);
    if (e) return e;
    if (n < 2) return GN_ERR_PROTO;
    s_aid[side].program = b[0];
    s_aid[side].att = b[1];
    *att = b[1];
    return 0;
}

int gn_set_volume(gn_side_t side, uint8_t att)
{
    if (!gn_is_connected(side)) return GN_ERR_ARG;
    gn_aid_t *a = &s_aid[side];
    gn_session_pump(&a->s);
    uint8_t d[2] = { a->program, att };
    int e = check(side, gn_session_write_handle(&a->s, GN_H_MIC_ATT, d, 2));
    if (!e) a->att = att;
    return e;
}

int gn_get_default_volume(gn_side_t side, uint8_t *att)
{
    uint8_t b[8]; size_t n;
    int e = read_h(side, GN_H_DEFAULTS, b, sizeof b, &n);
    if (e) return e;
    if (n < 1) return GN_ERR_PROTO;
    *att = b[0];
    return 0;
}

int gn_get_program(uint8_t *p)
{
    for (int i = 0; i < 2; i++) {
        uint8_t b[8]; size_t n;
        if (read_h((gn_side_t)i, GN_H_PROGRAM, b, sizeof b, &n) == 0 && n >= 1) {
            *p = b[0];
            return 0;
        }
    }
    return GN_ERR_ARG;
}

int gn_set_program(uint8_t p)
{
    int done = 0, last = GN_ERR_ARG;
    for (int i = 0; i < 2; i++) {
        gn_side_t side = (gn_side_t)i;
        if (!gn_is_connected(side)) continue;
        last = check(side, gn_session_write_handle(&s_aid[i].s, GN_H_PROGRAM, &p, 1));
        if (last == 0) {
            done++;
            uint8_t att;
            vTaskDelay(pdMS_TO_TICKS(150));
            gn_get_volume(side, &att);          /* each program has its own level */
        }
    }
    return done ? 0 : last;
}

int gn_get_programs_mask(uint32_t *mask)
{
    for (int i = 0; i < 2; i++) {
        uint8_t b[8]; size_t n;
        if (read_h((gn_side_t)i, GN_H_PROGRAMS, b, sizeof b, &n) == 0 && n >= 4) {
            /* PROTOCOL.md: a mask whose first two bytes are zero is stored bit- and byte-reversed */
            if (b[0] == 0 && b[1] == 0) {
                uint8_t r[4];
                for (int k = 0; k < 4; k++) {
                    uint8_t x = b[3 - k], y = 0;
                    for (int bit = 0; bit < 8; bit++) if (x & (1 << bit)) y |= (uint8_t)(0x80 >> bit);
                    r[k] = y;
                }
                memcpy(b, r, 4);
            }
            *mask = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
            return 0;
        }
    }
    return GN_ERR_ARG;
}

int gn_get_battery(gn_side_t side, uint8_t *level)
{
    uint8_t b[8]; size_t n;
    int e = read_h(side, GN_H_BATTERY, b, sizeof b, &n);
    if (e) return e;
    if (n < 1) return GN_ERR_PROTO;
    *level = b[0];
    return 0;
}

/* ---------------------------------------------------------------- pairing */
void gn_forget(gn_side_t side)
{
    gn_aid_t *a = &s_aid[side];
    if (gn_ble_connected(&a->link)) gn_ble_disconnect(&a->link);
    if (gn_is_paired(side)) {
        ble_addr_t addr = pair_addr(&a->pair);
        gn_ble_forget_bond(&addr);
    }
    memset(&a->pair, 0, sizeof a->pair);
    save(side);
}

static int pair_fail(gn_side_t side, gn_aid_t *a, int e)
{
    ESP_LOGW(TAG, "pairing failed: %s (%d)", gn_err_name(e), e);
    gn_ble_disconnect(&a->link);
    emit(side, GN_EV_PAIR_FAILED, e);
    return e;
}

int gn_pair(gn_side_t hint)
{
    gn_disconnect_all();
    gn_aid_t *a = &s_aid[hint];
    gn_bond_result_t r;
    int e;

    /* 1. find the aid next to the remote */
    emit(hint, GN_EV_PAIR_SEARCH, 0);
    ble_addr_t addr;
    int8_t rssi = 0;
    if ((e = gn_ble_scan_best(PAIR_SCAN_MS, PAIR_MIN_RSSI, &addr, &rssi))) return pair_fail(hint, a, e);
    ESP_LOGI(TAG, "aid found, rssi %d", rssi);

    /* 2. link-layer bond + first auth (ECDH) -> code 21 "waits for reboot" */
    if ((e = gn_ble_connect(&a->link, &addr, CONNECT_MS))) return pair_fail(hint, a, e);
    start_session(a);
    if ((e = gn_session_prepare(&a->s))) return pair_fail(hint, a, e);
    ESP_LOGI(TAG, "GN protocol %d.%d, security %d, key index %d, bond method %d, mic %d",
             a->s.protocol_version, a->s.handle_list_version, a->s.sec_version,
             a->s.app_key_index, a->s.bond_method, a->s.mic);
    if (a->s.bond_method != 1) {
        ESP_LOGE(TAG, "aid asks for bond method %d; only the boot bond (1) is supported", a->s.bond_method);
        return pair_fail(hint, a, GN_ERR_PROTO);
    }
    if ((e = gn_session_boot_first(&a->s, &r))) return pair_fail(hint, a, e);
    if (r.code != GN_AUTH_WAIT_REBOOT) return pair_fail(hint, a, r.code);
    uint8_t k_first[32];
    memcpy(k_first, r.shared_app_key, 32);

    /* the bonded identity address (stable even if the aid uses private addresses) */
    struct ble_gap_conn_desc d;
    if (ble_gap_conn_find(a->link.conn, &d) == 0) addr = d.peer_id_addr;
    gn_ble_disconnect(&a->link);

    /* 3. the person opens and closes the battery door */
    emit(hint, GN_EV_PAIR_RESTART_AID, 0);
    vTaskDelay(pdMS_TO_TICKS(PAIR_REBOOT_WAIT_MS));

    /* 4. final auth on a fresh connection; 21 again = not restarted yet */
    emit(hint, GN_EV_PAIR_FINALIZING, 0);
    TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(PAIR_DEADLINE_MS);
    int tries = 0;
    for (;;) {
        if (xTaskGetTickCount() > deadline) return pair_fail(hint, a, GN_ERR_TIMEOUT);
        if (gn_ble_connect(&a->link, &addr, CONNECT_MS)) {       /* still off: try again */
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        start_session(a);
        if ((e = gn_session_prepare(&a->s))) { gn_ble_disconnect(&a->link); vTaskDelay(pdMS_TO_TICKS(2000)); continue; }
        if ((e = gn_session_boot_final(&a->s, k_first, &r))) return pair_fail(hint, a, e);
        if (r.code == GN_AUTH_OK) break;
        if (r.code != GN_AUTH_WAIT_REBOOT || ++tries >= PAIR_FINAL_TRIES) return pair_fail(hint, a, r.code);
        gn_ble_disconnect(&a->link);
        vTaskDelay(pdMS_TO_TICKS(2000u << (tries - 1 > 3 ? 3 : tries - 1)));   /* 2, 4, 8, 16 s */
    }

    /* 5. which ear is it? (handle 2; 0 left, 1 right) */
    gn_side_t side = hint;
    uint8_t b[8]; size_t n;
    if (gn_session_read_handle(&a->s, GN_H_SIDE, b, sizeof b, &n, 0) == 0 && n >= 1)
        side = b[0] == 1 ? GN_RIGHT : GN_LEFT;

    gn_pairing_t p = { 0 };
    p.magic = PAIR_MAGIC;
    p.addr_type = addr.type;
    memcpy(p.addr, addr.val, 6);
    memcpy(p.k_final, r.shared_app_key, 32);
    memcpy(p.k_first, k_first, 32);
    p.index = (uint8_t)r.shared_index;
    gn_ble_disconnect(&a->link);

    /* another aid was stored on this side: drop its Bluetooth bond (never our new one) */
    if (gn_is_paired(side) && memcmp(s_aid[side].pair.addr, p.addr, 6) != 0) gn_forget(side);
    s_aid[side].pair = p;
    save(side);
    emit(side, GN_EV_PAIR_DONE, side);
    return 0;
}

#endif /* !CONFIG_GN_REMOTE_SIMULATE */
