/*
 * GN hearing-aid link crypto: C port of i-hear-you's Crypto.kt
 * (https://github.com/jooray/i-hear-you, MIT licence).
 *
 * AES-128-CTR (+ optional 4-byte MIC), SHA-256 key schedule, ECDH P-256.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GN_CHALLENGE_LEN   42   /* HI ID 20 | nonce 16 | BT address 6 */
#define GN_KEY_LEN         32   /* 16-byte AES key + 16-byte initial counter */
#define GN_MIC_LEN         4

/* Connection types written in the auth packet */
enum {
    GN_CONN_BOOT_START_MIC = 9,  GN_CONN_BOOT_START = 1,
    GN_CONN_BOOT_FINAL_MIC = 10, GN_CONN_BOOT_FINAL = 2,
    GN_CONN_SESSION_MIC    = 12, GN_CONN_SESSION    = 4,
};

/* Auth result codes (type 1 frame on GN Notify) */
enum {
    GN_AUTH_OK = 0, GN_AUTH_BLOCKED = 3, GN_AUTH_REJECTED = 13,
    GN_AUTH_NOT_ACCEPTED = 19, GN_AUTH_INDEX_UNSUPPORTED = 20,
    GN_AUTH_WAIT_REBOOT = 21,
};

/* One connection's encrypt/decrypt state (Kotlin class Encoder). */
typedef struct {
    bool mic;
    uint8_t ek[16], ectr[16];   /* we -> aid */
    uint8_t dk[16], dctr[16];   /* aid -> we */
} gn_encoder_t;

typedef struct {
    uint8_t app_session[32];     /* our encrypt key+counter */
    uint8_t hi_session[32];      /* our decrypt key+counter */
    uint8_t shared_app_key[32];  /* long-term key after boot bond */
    uint8_t own_point[65];       /* only valid after an ECDH derive */
    bool has_own_point;
} gn_derived_t;

void gn_encoder_init(gn_encoder_t *e, bool mic);
void gn_encoder_set_keys(gn_encoder_t *e, const uint8_t decrypt_key[32],
                         const uint8_t encrypt_key[32]);
/* Convenience: our side of a link (encrypt with app_session, decrypt with hi_session). */
void gn_encoder_set_from_derived(gn_encoder_t *e, const gn_derived_t *d);

/* out must hold len + 4 bytes when mic. Returns output length, <0 on error. */
int gn_encrypt(gn_encoder_t *e, const uint8_t *plain, size_t len, uint8_t *out);
/* out must hold len bytes. Returns plaintext length, <0 on error/MIC mismatch.
 * Decrypt EVERY encrypted frame in order, or the counters drift. */
int gn_decrypt(gn_encoder_t *e, const uint8_t *data, size_t len, uint8_t *out);

/*
 * Session key schedule (Kotlin deriveKeys).
 *  hi_public_key (64 B): pass only for the first boot auth (ECDH mixed in).
 *  shared_app_key (>=16 B): pass only for finalize / session auth.
 *  fixed_priv: NULL in normal use; tests pass a fixed private key.
 */
int gn_derive_keys(const uint8_t *challenge, size_t chal_len, int sec_version,
                   const uint8_t *hi_public_key, const uint8_t *shared_app_key,
                   const uint8_t *fixed_priv, gn_derived_t *out);

/*
 * Auth packet for the Trusted App Challenge characteristic.
 * our_point: 65-byte point for boot start, else NULL.
 * out needs 6 + 12 + 4 + 64 = 86 bytes max. Returns length.
 */
int gn_auth_payload(gn_encoder_t *e, int conn_type, int shared_index,
                    const uint8_t *our_point, uint8_t *out, size_t out_size);

/*
 * Parse a type-1 frame body ([code][encrypted payload]).
 * On code 0 decrypts the payload into payload (size >= len-1) and sets *payload_len.
 * Returns the code, or <0 if decryption failed.
 */
int gn_parse_auth_reply(gn_encoder_t *e, const uint8_t *body, size_t len,
                        uint8_t *payload, size_t *payload_len);

#ifdef __cplusplus
}
#endif
