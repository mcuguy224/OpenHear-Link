/*
 * gn_session.c against a simulated GN aid, on a PC.
 * The simulated aid follows PROTOCOL.md: boot bond with reboot, session bond, encrypted
 * handle reads/writes, change notifications, error frames. It checks the whole flow and
 * the frame/counter handling; it cannot prove that a real hearing aid behaves the same.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "gn_session.h"
#include "gn_port.h"
#include "vectors.h"

/* ------------------------------------------------------------------ simulated aid */
typedef struct {
    int proto, hlv, sv;
    bool mic, store_final;
    uint8_t priv[32], pub[64];
    uint8_t chal[42];
    bool cap_written;
    int busy_reads;
    bool pending, rebooted, bonded, keyed;
    uint8_t pending_key[32], key[32];
    int index;
    gn_encoder_t enc;
    uint8_t hv[64][16]; uint8_t hl[64];
    uint8_t q[64][GN_FRAME_MAX]; size_t ql[64]; int qh, qt;
    int tamper_next;
    int writes, reads;
} aid_t;

static void q_push(aid_t *a, const uint8_t *f, size_t n)
{
    memcpy(a->q[a->qt % 64], f, n);
    a->ql[a->qt % 64] = n;
    a->qt++;
}

/* [type] + encrypt(payload) */
static void q_enc(aid_t *a, int type, const uint8_t *p, size_t n)
{
    uint8_t f[GN_FRAME_MAX];
    f[0] = (uint8_t)type;
    int m = gn_encrypt(&a->enc, p, n, f + 1);
    if (a->tamper_next) { f[1] ^= 0x55; a->tamper_next--; }
    q_push(a, f, 1 + (size_t)m);
}

static void auth_reply(aid_t *a, int code, bool payload)
{
    uint8_t f[GN_FRAME_MAX] = { 1, (uint8_t)code };
    size_t n = 2;
    if (payload) {
        uint8_t p[11] = { (uint8_t)a->index, 'H','I',' ','s','a','y','s',' ','h','i' };
        n += (size_t)gn_encrypt(&a->enc, p, sizeof p, f + 2);
    }
    q_push(a, f, n);
}

static bool hello_ok(aid_t *a, const uint8_t *ct, size_t n)
{
    uint8_t pt[32];
    int r = gn_decrypt(&a->enc, ct, n, pt);
    return r == 12 && !memcmp(pt, "APP says hi ", 12);
}

static void aid_auth(aid_t *a, const uint8_t *pkt, size_t n)
{
    int type = pkt[4], idx = pkt[5];
    size_t hl = 12 + (a->mic ? 4 : 0);
    bool mic_type = type == 9 || type == 10 || type == 12;
    if (mic_type != a->mic || n < 6 + hl) { auth_reply(a, 19, false); return; }
    gn_derived_t d;
    gn_encoder_init(&a->enc, a->mic);
    a->keyed = false;

    if (type == 9 || type == 1) {                       /* boot start, ECDH */
        if (n != 6 + hl + 64) { auth_reply(a, 19, false); return; }
        gn_derive_keys(a->chal, 42, a->sv, pkt + 6 + hl, NULL, a->priv, &d);
        gn_encoder_set_keys(&a->enc, d.app_session, d.hi_session);
        if (!hello_ok(a, pkt + 6, hl)) { auth_reply(a, 13, false); return; }
        a->pending = true; a->rebooted = false;
        memcpy(a->pending_key, d.shared_app_key, 32);
        auth_reply(a, 21, false);
    } else if (type == 10 || type == 2) {               /* boot finalize */
        if (!a->pending) { auth_reply(a, 19, false); return; }
        if (!a->rebooted) { auth_reply(a, 21, false); return; }
        gn_derive_keys(a->chal, 42, a->sv, NULL, a->pending_key, NULL, &d);
        gn_encoder_set_keys(&a->enc, d.app_session, d.hi_session);
        if (!hello_ok(a, pkt + 6, hl)) { a->pending = false; auth_reply(a, 13, false); return; }
        memcpy(a->key, a->store_final ? d.shared_app_key : a->pending_key, 32);
        a->bonded = true; a->pending = false; a->index = 7; a->keyed = true;
        auth_reply(a, 0, true);
    } else {                                            /* session */
        if (!a->bonded) { auth_reply(a, 19, false); return; }
        if (idx != a->index) { auth_reply(a, 20, false); return; }
        gn_derive_keys(a->chal, 42, a->sv, NULL, a->key, NULL, &d);
        gn_encoder_set_keys(&a->enc, d.app_session, d.hi_session);
        if (!hello_ok(a, pkt + 6, hl)) { auth_reply(a, 13, false); return; }
        a->keyed = true;
        auth_reply(a, 0, true);
    }
}

static void aid_command(aid_t *a, const uint8_t *ct, size_t n)
{
    uint8_t c[GN_FRAME_MAX];
    if (!a->keyed) return;
    int m = gn_decrypt(&a->enc, ct, n, c);
    if (m < 0) { uint8_t f[1] = { 9 }; q_push(a, f, 1); return; }
    if (c[0] == 3 && m >= 2) {
        int h = c[1];
        a->hl[h] = (uint8_t)(m - 2);
        memcpy(a->hv[h], c + 2, (size_t)(m - 2));
        if (h == 5) {                                   /* change notification */
            uint8_t p[4] = { 5, 2, c[2], c[3] };
            q_enc(a, GN_FT_NOTIFY, p, 4);
        }
    } else if (c[0] == 4 && m == 2) {
        int h = c[1];
        if (!a->hl[h]) { uint8_t f[4] = { 8, 0, (uint8_t)h, 0x10 }; q_push(a, f, 4); return; }
        uint8_t p[20] = { (uint8_t)h, a->hl[h] };
        memcpy(p + 2, a->hv[h], a->hl[h]);
        q_enc(a, GN_FT_READ, p, 2 + (size_t)a->hl[h]);
    }
}

/* transport callbacks */
static int t_read(void *ctx, gn_char_t ch, uint8_t *b, size_t cap, size_t *len)
{
    aid_t *a = ctx;
    (void)cap;
    a->reads++;
    switch (ch) {
    case GN_CH_VERSION:
        if (a->busy_reads > 0) { a->busy_reads--; return GN_ERR_BUSY; }
        b[0] = (uint8_t)a->proto; b[1] = (uint8_t)a->hlv; *len = 2; return 0;
    case GN_CH_SEC_CAP:
        if (!a->cap_written) return GN_ERR_IO;
        b[0] = (uint8_t)a->sv; b[1] = 0; b[2] = 0; b[3] = 0; b[4] = 1; *len = 5; return 0;
    case GN_CH_CHALLENGE:
        for (int i = 0; i < 42; i++) a->chal[i] = (uint8_t)rand();
        memcpy(b, a->chal, 42); *len = 42; return 0;
    case GN_CH_PUBLIC_KEY: memcpy(b, a->pub, 64); *len = 64; return 0;
    case GN_CH_FIT_CONFIG: b[0] = a->mic ? 1 : 0; *len = 1; return 0;
    default: return GN_ERR_IO;
    }
}

static int t_write(void *ctx, gn_char_t ch, const uint8_t *d, size_t n)
{
    aid_t *a = ctx;
    a->writes++;
    if (ch == GN_CH_SEC_CAP) { a->cap_written = n == 5 && d[0] == 4; return 0; }
    if (ch == GN_CH_CHALLENGE) { aid_auth(a, d, n); return 0; }
    if (ch == GN_CH_COMMAND) { aid_command(a, d, n); return 0; }
    return GN_ERR_IO;
}

static int t_sub(void *ctx, gn_char_t ch) { (void)ctx; return ch == GN_CH_NOTIFY ? 0 : GN_ERR_IO; }

static int t_next(void *ctx, uint8_t *b, size_t cap, size_t *len, uint32_t ms)
{
    aid_t *a = ctx;
    (void)ms; (void)cap;
    if (a->qh == a->qt) return GN_ERR_TIMEOUT;
    *len = a->ql[a->qh % 64];
    memcpy(b, a->q[a->qh % 64], *len);
    a->qh++;
    return 0;
}

static void t_sleep(void *ctx, uint32_t ms) { (void)ctx; (void)ms; }

/* a fresh BLE connection: empty queue, aid not keyed */
static void connect(aid_t *a, gn_session_t *s)
{
    a->qh = a->qt = 0;
    a->keyed = false;
    a->cap_written = false;
    gn_transport_t t = { a, t_read, t_write, t_sub, t_next, t_sleep };
    gn_session_init(s, &t);
}

static void aid_init(aid_t *a, int proto, int sv, bool mic, bool store_final)
{
    memset(a, 0, sizeof *a);
    a->proto = proto; a->hlv = 1; a->sv = sv; a->mic = mic; a->store_final = store_final;
    memcpy(a->priv, V_OUR_PRIV, 32);
    a->priv[31] ^= 0x5A;
    uint8_t own[65], tmp[32];
    gn_ecdh(a->priv, V_HI_PUB, own, tmp);
    memcpy(a->pub, own + 1, 64);
    a->hv[5][0] = 1; a->hv[5][1] = 0x80; a->hl[5] = 2;   /* program 1, attenuation 0x80 */
    a->hv[8][0] = 1; a->hl[8] = 1;
    a->hv[2][0] = 1; a->hl[2] = 1;                        /* right side */
}

/* ------------------------------------------------------------------ tests */
static int fails, checks;
#define OK(name, c) do { checks++; if (!(c)) { fails++; printf("FAIL [%s] %s (line %d)\n", tag, name, __LINE__); } } while (0)

static int events;
static void on_event(void *arg, int type, const uint8_t *b, size_t n)
{ (void)arg; (void)b; (void)n; if (type == GN_FT_NOTIFY) events++; }

static void run(int sv, bool mic, bool store_final)
{
    char tag[32];
    snprintf(tag, sizeof tag, "sv%d mic%d final%d", sv, mic, store_final);
    aid_t a; gn_session_t s; gn_bond_result_t r; uint8_t b[32]; size_t n;
    aid_init(&a, 4, sv, mic, store_final);
    a.busy_reads = 2;

    /* 1. boot start */
    connect(&a, &s);
    OK("prepare", gn_session_prepare(&s) == 0);
    OK("version", s.protocol_version == 4 && s.sec_version == sv && s.mic == mic && s.bond_method == 1);
    OK("boot first", gn_session_boot_first(&s, &r) == 0 && r.code == GN_AUTH_WAIT_REBOOT);
    uint8_t k_first[32];
    memcpy(k_first, r.shared_app_key, 32);

    /* 2. finalize before the reboot -> 21, pending kept */
    connect(&a, &s);
    OK("prepare 2", gn_session_prepare(&s) == 0);
    OK("final early", gn_session_boot_final(&s, k_first, &r) == 0 && r.code == GN_AUTH_WAIT_REBOOT);

    /* 3. battery door open/close, finalize -> 0 */
    a.rebooted = true;
    connect(&a, &s);
    OK("prepare 3", gn_session_prepare(&s) == 0);
    OK("final", gn_session_boot_final(&s, k_first, &r) == 0 && r.code == 0 && r.shared_index == 7);
    uint8_t k_final[32];
    memcpy(k_final, r.shared_app_key, 32);
    OK("side after final", gn_session_read_handle(&s, GN_H_SIDE, b, sizeof b, &n, 0) == 0 && n == 1 && b[0] == 1);

    /* 4. daily session; as in gn_remote.c: final key first, the other on a fresh connection */
    connect(&a, &s);
    OK("prepare 4", gn_session_prepare(&s) == 0);
    OK("final key", gn_session_bond(&s, k_final, 7, &r) == 0 && r.code == (store_final ? 0 : GN_AUTH_REJECTED));
    if (!store_final) {
        connect(&a, &s);
        gn_session_prepare(&s);
        OK("first key", gn_session_bond(&s, k_first, 7, &r) == 0 && r.code == 0);
    }
    OK("wrong index", ({ gn_session_t s2; connect(&a, &s2); gn_session_prepare(&s2);
        gn_session_bond(&s2, store_final ? k_final : k_first, 3, &r) == 0 && r.code == GN_AUTH_INDEX_UNSUPPORTED; }));
    connect(&a, &s);
    s.on_event = on_event; events = 0;
    gn_session_prepare(&s);
    OK("session", gn_session_bond(&s, store_final ? k_final : k_first, 7, &r) == 0 && r.code == 0 && s.keyed);

    /* 5. volume */
    OK("read vol", gn_session_read_handle(&s, 5, b, sizeof b, &n, 0) == 0 && n == 2 && b[0] == 1 && b[1] == 0x80);
    uint8_t v[2] = { 1, 0x40 };
    OK("write vol", gn_session_write_handle(&s, 5, v, 2) == 0);
    OK("read back", gn_session_read_handle(&s, 5, b, sizeof b, &n, 0) == 0 && b[1] == 0x40);
    OK("change event", events == 1);
    uint8_t p = 2;
    OK("write program", gn_session_write_handle(&s, 8, &p, 1) == 0);
    OK("read program", gn_session_read_handle(&s, 8, b, sizeof b, &n, 0) == 0 && b[0] == 2);

    /* 6. refusals */
    OK("aid error", gn_session_read_handle(&s, 30, b, sizeof b, &n, 0) == GN_ERR_AID && s.last_aid_error == 0x10);
    OK("dfu refused", gn_session_write_handle(&s, 49, v, 1) == GN_ERR_READONLY);
    OK("bad len refused", gn_session_write_handle(&s, 5, v, 1) == GN_ERR_READONLY);

    /* 7. a damaged frame is dropped, counters stay in step */
    if (mic) {
        a.tamper_next = 1;
        OK("tampered dropped", gn_session_read_handle(&s, 5, b, sizeof b, &n, 0) == GN_ERR_TIMEOUT);
        OK("still in sync", gn_session_read_handle(&s, 5, b, sizeof b, &n, 0) == 0 && b[1] == 0x40);
        a.tamper_next = 4;
        for (int i = 0; i < 4; i++) gn_session_read_handle(&s, 5, b, sizeof b, &n, 0);
        OK("desync after 4", s.desync);
        OK("desync blocks writes", gn_session_write_handle(&s, 5, v, 2) == GN_ERR_DESYNC);
    }

    /* 8. wrong key */
    connect(&a, &s);
    gn_session_prepare(&s);
    uint8_t bad[32] = { 1, 2, 3 };
    OK("wrong key rejected", gn_session_bond(&s, bad, 7, &r) == 0 && r.code == GN_AUTH_REJECTED && !s.keyed);
    OK("no write without auth", gn_session_write_handle(&s, 5, v, 2) == GN_ERR_ARG);

    /* 9. unknown generation stays read-only */
    a.proto = 9;
    connect(&a, &s);
    gn_session_prepare(&s);
    OK("unknown platform", !gn_session_platform_known(&s));
    OK("bond unknown", gn_session_bond(&s, store_final ? k_final : k_first, 7, &r) == 0 && r.code == 0);
    OK("read ok", gn_session_read_handle(&s, 5, b, sizeof b, &n, 0) == 0);
    OK("write refused", gn_session_write_handle(&s, 5, v, 2) == GN_ERR_READONLY);
}

int main(void)
{
    srand(42);
    for (int sv = 1; sv <= 2; sv++)
        for (int mic = 0; mic <= 1; mic++)
            for (int fin = 0; fin <= 1; fin++)
                run(sv, mic, fin);
    printf("%d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
