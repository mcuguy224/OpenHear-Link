/*
 * C port of i-hear-you's Crypto.kt (MIT licence, https://github.com/jooray/i-hear-you).
 * Function by function, same behaviour; see test/ for the byte-exact check.
 */
#include <string.h>
#include "gn_crypto.h"
#include "gn_port.h"

static const uint8_t BASE_V1[32] = {
    0xD5,0xE8,0xE5,0x0C,0x3E,0x8B,0x64,0x85,0x86,0x26,0xEA,0x43,0xF7,0x24,0x7A,0xE6,
    0xD6,0x65,0x3D,0xDB,0x3E,0x88,0xD5,0x57,0xC1,0x89,0x8A,0xE5,0x2D,0xF6,0x68,0x93};
static const uint8_t BASE_V2[32] = {
    0x54,0x68,0xA9,0x8A,0xFF,0x90,0xD9,0x55,0xC4,0x8B,0x7F,0x1F,0x98,0x17,0x0F,0x53,
    0xE9,0x51,0xC6,0xE1,0x7E,0x55,0xA2,0xD0,0x5B,0xD1,0x8B,0x7E,0x41,0x56,0x2F,0x64};

/* Increment the last 4 bytes as a big-endian integer. Returns -1 on overflow. */
static int increment(uint8_t c[16])
{
    for (int i = 15; i >= 12; i--) {
        if (++c[i] != 0) return 0;
    }
    return -1;
}

static int ctr_xor(const uint8_t *data, size_t len, const uint8_t key[16],
                   uint8_t counter[16], uint8_t *out)
{
    uint8_t ks[16];
    for (size_t i = 0; i < len; i += 16) {
        if (gn_aes_block(key, counter, ks)) return -1;
        if (increment(counter)) return -1;
        size_t n = len - i < 16 ? len - i : 16;
        for (size_t j = 0; j < n; j++) out[i + j] = data[i + j] ^ ks[j];
    }
    return 0;
}

/* MIC: CBC-MAC over B0 = 09 | ctr[12:16] | "AppLayer-" | len_be16, then the data. */
static int mac(const uint8_t *data, size_t len, const uint8_t key[16],
               const uint8_t counter[16], uint8_t out4[4])
{
    uint8_t b0[16], x[16], blk[16];
    b0[0] = 9;
    memcpy(b0 + 1, counter + 12, 4);
    memcpy(b0 + 5, "AppLayer-", 9);
    b0[14] = (uint8_t)(len >> 8);
    b0[15] = (uint8_t)len;
    if (gn_aes_block(key, b0, x)) return -1;
    for (size_t i = 0; i < len; i += 16) {
        memset(blk, 0, 16);
        size_t n = len - i < 16 ? len - i : 16;
        memcpy(blk, data + i, n);
        for (int j = 0; j < 16; j++) blk[j] ^= x[j];
        if (gn_aes_block(key, blk, x)) return -1;
    }
    memcpy(out4, x, 4);
    return 0;
}

void gn_encoder_init(gn_encoder_t *e, bool mic)
{
    memset(e, 0, sizeof(*e));
    e->mic = mic;
}

void gn_encoder_set_keys(gn_encoder_t *e, const uint8_t dkey[32], const uint8_t ekey[32])
{
    memcpy(e->ek, ekey, 16);
    memcpy(e->ectr, ekey + 16, 16);
    memcpy(e->dk, dkey, 16);
    memcpy(e->dctr, dkey + 16, 16);
    static const uint8_t one[4] = {0, 0, 0, 1};
    memcpy(e->ectr + 12, one, 4);
    memcpy(e->dctr + 12, one, 4);
}

void gn_encoder_set_from_derived(gn_encoder_t *e, const gn_derived_t *d)
{
    gn_encoder_set_keys(e, d->hi_session, d->app_session);
}

int gn_encrypt(gn_encoder_t *e, const uint8_t *plain, size_t len, uint8_t *out)
{
    if (!e->mic) return ctr_xor(plain, len, e->ek, e->ectr, out) ? -1 : (int)len;
    uint8_t m[4], ks[16];
    if (mac(plain, len, e->ek, e->ectr, m)) return -1;
    if (gn_aes_block(e->ek, e->ectr, ks)) return -1;
    if (increment(e->ectr)) return -1;
    if (ctr_xor(plain, len, e->ek, e->ectr, out)) return -1;
    for (int i = 0; i < 4; i++) out[len + i] = m[i] ^ ks[i];
    return (int)(len + 4);
}

int gn_decrypt(gn_encoder_t *e, const uint8_t *data, size_t len, uint8_t *out)
{
    if (!e->mic) return ctr_xor(data, len, e->dk, e->dctr, out) ? -1 : (int)len;
    if (len < 5) return -1;
    size_t ctlen = len - 4;
    uint8_t start[16], ks[16], m[4];
    memcpy(start, e->dctr, 16);
    if (gn_aes_block(e->dk, start, ks)) return -1;
    if (increment(e->dctr)) return -1;
    if (ctr_xor(data, ctlen, e->dk, e->dctr, out)) return -1;
    if (mac(out, ctlen, e->dk, start, m)) return -1;
    uint8_t diff = 0;
    for (int i = 0; i < 4; i++) diff |= (uint8_t)((m[i] ^ ks[i]) ^ data[ctlen + i]);
    return diff ? -2 : (int)ctlen;
}

int gn_derive_keys(const uint8_t *ch, size_t chal_len, int sec_version,
                   const uint8_t *hi_public_key, const uint8_t *shared_app_key,
                   const uint8_t *fixed_priv, gn_derived_t *out)
{
    if (chal_len < 36) return -1;
    uint8_t hikey[32], secret[32], tmp[32];
    const uint8_t *base = sec_version == 1 ? BASE_V1 : BASE_V2;
    int r = sec_version == 1
        ? gn_sha256(hikey, ch, 20, base, 32, NULL, 0, NULL, 0)
        : gn_sha256(hikey, base, 32, ch, 20, NULL, 0, NULL, 0);
    if (r) return -1;
    if (gn_sha256(secret, hikey, 32, ch + 20, 16, NULL, 0, NULL, 0)) return -1;

    out->has_own_point = false;
    if (hi_public_key) {
        uint8_t dh[32];
        if (gn_ecdh(fixed_priv, hi_public_key, out->own_point, dh)) return -1;
        size_t z = 0;                       /* Kotlin strips leading zero bytes */
        while (z < 31 && dh[z] == 0) z++;
        if (gn_sha256(tmp, secret, 32, dh + z, 32 - z, NULL, 0, NULL, 0)) return -1;
        memcpy(secret, tmp, 32);
        out->has_own_point = true;
    }
    if (shared_app_key) {
        if (gn_sha256(tmp, secret, 32, shared_app_key, 16, NULL, 0, NULL, 0)) return -1;
        memcpy(secret, tmp, 32);
    }
    if (gn_sha256(out->app_session, secret, 32, (const uint8_t *)"appsession", 10, NULL, 0, NULL, 0) ||
        gn_sha256(out->hi_session, secret, 32, (const uint8_t *)"hisession ", 10, NULL, 0, NULL, 0) ||
        gn_sha256(out->shared_app_key, secret, 32, (const uint8_t *)"appSharedBaseKey", 16, NULL, 0, NULL, 0))
        return -1;
    return 0;
}

int gn_auth_payload(gn_encoder_t *e, int conn_type, int shared_index,
                    const uint8_t *our_point, uint8_t *out, size_t out_size)
{
    static const uint8_t hello[12] = "APP says hi ";   /* 12 bytes, no NUL */
    size_t need = 6 + 12 + (e->mic ? 4 : 0) + (our_point ? 64 : 0);
    if (out_size < need) return -1;
    out[0] = 0; out[1] = 0; out[2] = 4; out[3] = 0;
    out[4] = (uint8_t)conn_type;
    out[5] = (uint8_t)shared_index;
    int n = gn_encrypt(e, hello, sizeof(hello), out + 6);
    if (n < 0) return -1;
    size_t len = 6 + (size_t)n;
    if (our_point) {
        memcpy(out + len, our_point + 1, 64);
        len += 64;
    }
    return (int)len;
}

int gn_parse_auth_reply(gn_encoder_t *e, const uint8_t *body, size_t len,
                        uint8_t *payload, size_t *payload_len)
{
    if (len < 1) return -1;
    int code = body[0];
    *payload_len = 0;
    if (code != 0 || len <= 1) return code;
    int n = gn_decrypt(e, body + 1, len - 1, payload);
    if (n < 0) return -1;
    *payload_len = (size_t)n;
    return code;
}
