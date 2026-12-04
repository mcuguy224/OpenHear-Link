/* gn_port.h on a PC via OpenSSL 3, for the unit test only. */
#include <string.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include "gn_port.h"

int gn_aes_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, ok = c && EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, key, NULL)
            && EVP_CIPHER_CTX_set_padding(c, 0) && EVP_EncryptUpdate(c, out, &n, in, 16);
    EVP_CIPHER_CTX_free(c);
    return ok && n == 16 ? 0 : -1;
}

int gn_sha256(uint8_t out[32],
              const uint8_t *p1, size_t l1, const uint8_t *p2, size_t l2,
              const uint8_t *p3, size_t l3, const uint8_t *p4, size_t l4)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    if (ok && p1) ok = EVP_DigestUpdate(c, p1, l1);
    if (ok && p2) ok = EVP_DigestUpdate(c, p2, l2);
    if (ok && p3) ok = EVP_DigestUpdate(c, p3, l3);
    if (ok && p4) ok = EVP_DigestUpdate(c, p4, l4);
    if (ok) ok = EVP_DigestFinal_ex(c, out, NULL);
    EVP_MD_CTX_free(c);
    return ok ? 0 : -1;
}

/* Low-level EC API: deprecated in OpenSSL 3 but fine for a test. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
int gn_ecdh(const uint8_t *fixed_priv, const uint8_t peer_xy[64],
            uint8_t own_point[65], uint8_t secret[32])
{
    int ok = 0;
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BN_CTX *bc = BN_CTX_new();
    BIGNUM *d = BN_new();
    EC_POINT *Q = EC_POINT_new(g), *P = EC_POINT_new(g), *S = EC_POINT_new(g);
    BIGNUM *x = BN_new();
    uint8_t peer65[65];
    peer65[0] = 4;
    memcpy(peer65 + 1, peer_xy, 64);
    if (fixed_priv) BN_bin2bn(fixed_priv, 32, d);
    else BN_rand_range(d, EC_GROUP_get0_order(g));
    if (EC_POINT_mul(g, Q, d, NULL, NULL, bc) &&
        EC_POINT_oct2point(g, P, peer65, 65, bc) &&
        EC_POINT_mul(g, S, NULL, P, d, bc) &&
        EC_POINT_get_affine_coordinates(g, S, x, NULL, bc) &&
        BN_bn2binpad(x, secret, 32) == 32 &&
        EC_POINT_point2oct(g, Q, POINT_CONVERSION_UNCOMPRESSED, own_point, 65, bc) == 65)
        ok = 1;
    BN_free(x); EC_POINT_free(S); EC_POINT_free(P); EC_POINT_free(Q);
    BN_free(d); BN_CTX_free(bc); EC_GROUP_free(g);
    return ok ? 0 : -1;
}
