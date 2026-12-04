/* gn_port.h on ESP-IDF via mbedTLS (ESP-IDF 5.x). */
#include <string.h>
#include "gn_port.h"
#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "esp_random.h"

int gn_aes_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int r = mbedtls_aes_setkey_enc(&ctx, key, 128);
    if (!r) r = mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_aes_free(&ctx);
    return r ? -1 : 0;
}

int gn_sha256(uint8_t out[32],
              const uint8_t *p1, size_t l1, const uint8_t *p2, size_t l2,
              const uint8_t *p3, size_t l3, const uint8_t *p4, size_t l4)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    int r = mbedtls_sha256_starts(&ctx, 0);
    if (!r && p1) r = mbedtls_sha256_update(&ctx, p1, l1);
    if (!r && p2) r = mbedtls_sha256_update(&ctx, p2, l2);
    if (!r && p3) r = mbedtls_sha256_update(&ctx, p3, l3);
    if (!r && p4) r = mbedtls_sha256_update(&ctx, p4, l4);
    if (!r) r = mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
    return r ? -1 : 0;
}

static int rng(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);   /* true RNG while the radio is on */
    return 0;
}

int gn_ecdh(const uint8_t *fixed_priv, const uint8_t peer_xy[64],
            uint8_t own_point[65], uint8_t secret[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Q, peer;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d); mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Q); mbedtls_ecp_point_init(&peer);

    uint8_t peer65[65];
    peer65[0] = 0x04;
    memcpy(peer65 + 1, peer_xy, 64);
    size_t olen = 0;

    int r = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (!r) {
        if (fixed_priv) {
            r = mbedtls_mpi_read_binary(&d, fixed_priv, 32);
            if (!r) r = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, rng, NULL);
        } else {
            r = mbedtls_ecdh_gen_public(&grp, &d, &Q, rng, NULL);
        }
    }
    if (!r) r = mbedtls_ecp_point_read_binary(&grp, &peer, peer65, sizeof(peer65));
    if (!r) r = mbedtls_ecp_check_pubkey(&grp, &peer);
    if (!r) r = mbedtls_ecdh_compute_shared(&grp, &z, &peer, &d, rng, NULL);
    if (!r) r = mbedtls_mpi_write_binary(&z, secret, 32);
    if (!r) r = mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                               &olen, own_point, 65);

    mbedtls_ecp_point_free(&peer); mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&z); mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return (r || olen != 65) ? -1 : 0;
}
