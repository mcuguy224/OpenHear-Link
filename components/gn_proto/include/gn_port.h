/*
 * Crypto primitives used by gn_crypto.c.
 * gn_port_mbedtls.c implements them on the ESP32 (ESP-IDF / mbedTLS);
 * test/gn_port_openssl.c implements them on a PC for the unit test.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* AES-128-ECB, one 16-byte block. Returns 0 on success. */
int gn_aes_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/* SHA-256 over up to 4 concatenated parts (NULL parts are skipped). */
int gn_sha256(uint8_t out[32],
              const uint8_t *p1, size_t l1, const uint8_t *p2, size_t l2,
              const uint8_t *p3, size_t l3, const uint8_t *p4, size_t l4);

/*
 * P-256 ECDH. If fixed_priv is NULL a fresh random key pair is made (normal use);
 * tests pass a fixed 32-byte big-endian private key.
 * peer_xy: aid public key X||Y (64 bytes).
 * own_point: our public key 04||X||Y (65 bytes).
 * secret: X coordinate of the shared point, 32 bytes, NOT stripped.
 */
int gn_ecdh(const uint8_t *fixed_priv, const uint8_t peer_xy[64],
            uint8_t own_point[65], uint8_t secret[32]);

#ifdef __cplusplus
}
#endif
