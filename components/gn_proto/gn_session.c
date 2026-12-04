/*
 * C port of i-hear-you's GnSession.kt (MIT licence, https://github.com/jooray/i-hear-you).
 * Comments name the Kotlin function each part mirrors.
 */
#include <string.h>
#include "gn_session.h"

#define BUSY_TRIES     8
#define BUSY_DELAY_MS  1500
#define AUTH_WAIT_MS   25000
#define READ_WAIT_MS   7000
#define WRITE_TRIES    4
#define MIC_FAIL_LIMIT 4

static const uint8_t HI_SAYS_HI[10] = { 'H','I',' ','s','a','y','s',' ','h','i' };

void gn_session_init(gn_session_t *s, const gn_transport_t *t)
{
    memset(s, 0, sizeof(*s));
    s->t = *t;
    gn_encoder_init(&s->enc, false);
}

bool gn_session_platform_known(const gn_session_t *s)
{
    /* Platform.of(): GN protocols 1, 2, 3, 4, 5.0, 5.1 */
    return s->prepared && s->protocol_version >= 1 && s->protocol_version <= 5;
}

/* readBusyRetry: the aid answers 0x82 (busy) when not ready; Kotlin retries on any error. */
static int read_retry(gn_session_t *s, gn_char_t ch, uint8_t *buf, size_t cap, size_t *len)
{
    int r = GN_ERR_IO;
    for (int i = 0; i < BUSY_TRIES; i++) {
        r = s->t.read(s->t.ctx, ch, buf, cap, len);
        if (r == 0) return 0;
        s->t.sleep_ms(s->t.ctx, BUSY_DELAY_MS);
    }
    return r;
}

static int write_retry(gn_session_t *s, gn_char_t ch, const uint8_t *d, size_t n, int tries)
{
    int r = GN_ERR_IO;
    for (int i = 0; i < tries; i++) {
        r = s->t.write(s->t.ctx, ch, d, n);
        if (r == 0) return 0;
    }
    return r;
}

/* decryptOrNull: a frame that fails the MIC is dropped; 4 in a row = another app took over. */
static int decrypt_or_drop(gn_session_t *s, const uint8_t *in, size_t n, uint8_t *out)
{
    int r = gn_decrypt(&s->enc, in, n, out);
    if (r < 0) {
        if (++s->mic_failures >= MIC_FAIL_LIMIT) s->desync = true;
        return -1;
    }
    s->mic_failures = 0;
    return r;
}

/*
 * onNotify + waitFrame: pull the next frame, decrypting in arrival order.
 * Change notifications (type 4) go to on_event only; every other frame is returned.
 */
static int next_frame(gn_session_t *s, uint32_t timeout_ms, int *type, uint8_t *body, size_t *blen)
{
    uint8_t raw[GN_FRAME_MAX];
    for (;;) {
        size_t n = 0;
        int r = s->t.next_notify(s->t.ctx, raw, sizeof raw, &n, timeout_ms);
        if (r < 0) return r;
        if (n == 0) continue;
        int t = raw[0];
        int bl;
        if (t >= 2 && t <= 7) {
            bl = decrypt_or_drop(s, raw + 1, n - 1, body);
            if (bl < 0) continue;
        } else if (t == GN_FT_AUTH && n > 2) {
            body[0] = raw[1];
            bl = decrypt_or_drop(s, raw + 2, n - 2, body + 1);
            if (bl < 0) continue;
            bl += 1;
        } else {
            bl = (int)n - 1;
            memcpy(body, raw + 1, (size_t)bl);
        }
        if (t == GN_FT_NOTIFY) {
            if (s->on_event) s->on_event(s->event_arg, t, body, (size_t)bl);
            continue;
        }
        *type = t;
        *blen = (size_t)bl;
        return 0;
    }
}

void gn_session_pump(gn_session_t *s)
{
    int t; uint8_t b[GN_FRAME_MAX]; size_t n;
    while (next_frame(s, 0, &t, b, &n) == 0) { /* drained and decrypted */ }
}

/* prepare() */
int gn_session_prepare(gn_session_t *s)
{
    uint8_t b[16];
    size_t n = 0;
    int r = s->t.subscribe(s->t.ctx, GN_CH_NOTIFY);
    if (r) return r;
    if ((r = read_retry(s, GN_CH_VERSION, b, sizeof b, &n))) return r;
    if (n < 2) return GN_ERR_PROTO;
    s->protocol_version = b[0];
    s->handle_list_version = b[1];

    static const uint8_t cap_req[5] = { 4, 0, 0, 0, 0 };
    if ((r = write_retry(s, GN_CH_SEC_CAP, cap_req, sizeof cap_req, 3))) return r;
    if ((r = s->t.read(s->t.ctx, GN_CH_SEC_CAP, b, sizeof b, &n))) return r;
    if (n < 5) return GN_ERR_PROTO;
    s->sec_version = b[0] | (b[1] << 8);
    s->app_key_index = b[2] | (b[3] << 8);
    s->bond_method = b[4] & 3;

    s->mic = false;
    if (s->t.read(s->t.ctx, GN_CH_FIT_CONFIG, b, sizeof b, &n) == 0 && n > 0)
        s->mic = (b[0] & 3) != 0;

    gn_encoder_init(&s->enc, s->mic);
    s->prepared = true;
    s->keyed = false;
    return 0;
}

/* authenticate() */
static int authenticate(gn_session_t *s, int conn_type, int shared_index,
                        const uint8_t *hi_public, const uint8_t *shared, gn_bond_result_t *res)
{
    if (!s->prepared) return GN_ERR_ARG;
    uint8_t ch[64];
    size_t n = 0;
    int r = read_retry(s, GN_CH_CHALLENGE, ch, sizeof ch, &n);
    if (r) return r;
    if (n < 36) return GN_ERR_PROTO;

    gn_derived_t d;
    if (gn_derive_keys(ch, n, s->sec_version, hi_public, shared, NULL, &d)) return GN_ERR_IO;
    gn_encoder_set_from_derived(&s->enc, &d);   /* setKeys(hiSession, appSession) */

    uint8_t pkt[96];
    int plen = gn_auth_payload(&s->enc, conn_type, shared_index,
                               d.has_own_point ? d.own_point : NULL, pkt, sizeof pkt);
    if (plen < 0) return GN_ERR_IO;
    if ((r = s->t.write(s->t.ctx, GN_CH_CHALLENGE, pkt, (size_t)plen))) return r;

    int type; uint8_t body[GN_FRAME_MAX]; size_t bl;
    do {
        if ((r = next_frame(s, AUTH_WAIT_MS, &type, body, &bl))) return r;
    } while (type != GN_FT_AUTH);
    if (bl < 1) return GN_ERR_PROTO;

    memset(res, 0, sizeof *res);
    res->code = body[0];
    memcpy(res->shared_app_key, d.shared_app_key, 32);
    if (res->code == 0 && bl > 1) {
        const uint8_t *dec = body + 1;      /* already decrypted by next_frame */
        size_t dl = bl - 1;
        if (dl != 1 + sizeof HI_SAYS_HI || memcmp(dec + 1, HI_SAYS_HI, sizeof HI_SAYS_HI))
            return GN_ERR_PROTO;
        res->shared_index = dec[0];
    }
    s->keyed = (res->code == 0);
    return 0;
}

int gn_session_bond(gn_session_t *s, const uint8_t shared[32], int index, gn_bond_result_t *r)
{
    return authenticate(s, s->mic ? GN_CONN_SESSION_MIC : GN_CONN_SESSION, index, NULL, shared, r);
}

int gn_session_boot_first(gn_session_t *s, gn_bond_result_t *r)
{
    uint8_t pub[80];
    size_t n = 0;
    int e = read_retry(s, GN_CH_PUBLIC_KEY, pub, sizeof pub, &n);
    if (e) return e;
    if (n != 64 && n != 65) return GN_ERR_PROTO;
    const uint8_t *xy = n == 65 ? pub + 1 : pub;
    return authenticate(s, s->mic ? GN_CONN_BOOT_START_MIC : GN_CONN_BOOT_START, 0, xy, NULL, r);
}

int gn_session_boot_final(gn_session_t *s, const uint8_t shared[32], gn_bond_result_t *r)
{
    return authenticate(s, s->mic ? GN_CONN_BOOT_FINAL_MIC : GN_CONN_BOOT_FINAL, 0, NULL, shared, r);
}

/* send(): encrypt once, then write with retries (same ciphertext). */
static int send_cmd(gn_session_t *s, const uint8_t *plain, size_t len)
{
    if (s->desync) return GN_ERR_DESYNC;
    uint8_t ct[GN_FRAME_MAX];
    if (len + GN_MIC_LEN > sizeof ct) return GN_ERR_ARG;
    int n = gn_encrypt(&s->enc, plain, len, ct);
    if (n < 0) return GN_ERR_IO;
    return write_retry(s, GN_CH_COMMAND, ct, (size_t)n, WRITE_TRIES);
}

int gn_session_set_notify_vector(gn_session_t *s, const int *handles, size_t n)
{
    if (!s->keyed) return GN_ERR_ARG;
    uint8_t cmd[17] = { 1 };
    for (size_t i = 0; i < n; i++) {
        int bit = handles[i] - 1;
        if (bit < 0 || bit >= 128) return GN_ERR_ARG;
        cmd[1 + bit / 8] |= (uint8_t)(1 << (bit % 8));
    }
    return send_cmd(s, cmd, sizeof cmd);
}

/* readHandle(): type 3 = [handle][len][data]..., type 8 = [source][handle][code]... */
int gn_session_read_handle(gn_session_t *s, int handle, uint8_t *buf, size_t cap, size_t *len,
                           uint32_t timeout_ms)
{
    if (!s->keyed) return GN_ERR_ARG;
    if (timeout_ms == 0) timeout_ms = READ_WAIT_MS;
    gn_session_pump(s);                 /* leftovers from an earlier read */
    uint8_t cmd[2] = { 4, (uint8_t)handle };
    int r = send_cmd(s, cmd, sizeof cmd);
    if (r) return r;

    int type; uint8_t body[GN_FRAME_MAX]; size_t bl;
    for (;;) {
        if (s->desync) return GN_ERR_DESYNC;
        if ((r = next_frame(s, timeout_ms, &type, body, &bl))) return r;
        if (type == GN_FT_READ) {
            for (size_t i = 0; i + 2 <= bl; ) {
                size_t dl = body[i + 1];
                if (i + 2 + dl > bl) break;
                if (body[i] == handle) {
                    if (dl > cap) return GN_ERR_ARG;
                    memcpy(buf, body + i + 2, dl);
                    *len = dl;
                    return 0;
                }
                i += 2 + dl;
            }
        } else if (type == GN_FT_ERROR) {
            for (size_t i = 0; i + 3 <= bl; i += 3) {
                if (body[i + 1] == handle) {
                    s->last_aid_error = body[i + 2];
                    return GN_ERR_AID;
                }
            }
        }
    }
}

/*
 * writeHandle(): refused unless the platform is known and the handle and payload are allowed,
 * so firmware, DFU and fitting handles can never be reached from here.
 */
int gn_session_write_handle(gn_session_t *s, int handle, const uint8_t *data, size_t len)
{
    if (!s->keyed) return GN_ERR_ARG;
    if (!gn_session_platform_known(s)) return GN_ERR_READONLY;
    switch (handle) {
    case GN_H_MIC_ATT:      if (len != 2) return GN_ERR_READONLY; break;  /* [program, attenuation] */
    case GN_H_PROGRAM:      if (len != 1) return GN_ERR_READONLY; break;  /* TODO confirm (Platform.kt) */
    case GN_H_PROG_SELECT:  if (len != 1) return GN_ERR_READONLY; break;
    default:                return GN_ERR_READONLY;
    }
    uint8_t cmd[2 + 8];
    cmd[0] = 3;
    cmd[1] = (uint8_t)handle;
    memcpy(cmd + 2, data, len);
    return send_cmd(s, cmd, 2 + len);
}
