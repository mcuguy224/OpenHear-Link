/* Byte-exact check of gn_crypto.c against vectors made by ref_crypto.py (Crypto.kt). */
#include <stdio.h>
#include <string.h>
#include "gn_crypto.h"
#include "vectors.h"

static int fails = 0, checks = 0;
#define EQ(name, got, exp, n) do { checks++; \
    if (memcmp((got), (exp), (n))) { fails++; printf("FAIL %s\n", name); } } while (0)
#define OK(name, cond) do { checks++; if (!(cond)) { fails++; printf("FAIL %s\n", name); } } while (0)

#define RUN(TAG, SV, MIC) do {                                                     \
    gn_derived_t d1, d2; gn_encoder_t app, aid;                                    \
    uint8_t buf[128]; int n;                                                       \
    OK(#TAG " derive boot", !gn_derive_keys(V_##TAG##_CHAL, 42, SV, V_HI_PUB,      \
                                            NULL, V_OUR_PRIV, &d1));               \
    EQ(#TAG " boot app", d1.app_session, V_##TAG##_BOOT_APP, 32);                  \
    EQ(#TAG " boot hi", d1.hi_session, V_##TAG##_BOOT_HI, 32);                     \
    EQ(#TAG " boot shared", d1.shared_app_key, V_##TAG##_BOOT_SHARED, 32);         \
    EQ(#TAG " our point", d1.own_point, V_##TAG##_OUR_PT, 65);                     \
    gn_encoder_init(&app, MIC); gn_encoder_set_from_derived(&app, &d1);            \
    n = gn_auth_payload(&app, MIC ? 9 : 1, 0, d1.own_point, buf, sizeof buf);      \
    OK(#TAG " boot auth len", n == (int)sizeof V_##TAG##_AUTH_BOOT);               \
    EQ(#TAG " boot auth", buf, V_##TAG##_AUTH_BOOT, sizeof V_##TAG##_AUTH_BOOT);   \
    OK(#TAG " derive sess", !gn_derive_keys(V_##TAG##_CHAL2, 42, SV, NULL,         \
                                            d1.shared_app_key, NULL, &d2));        \
    EQ(#TAG " sess app", d2.app_session, V_##TAG##_SESS_APP, 32);                  \
    EQ(#TAG " sess hi", d2.hi_session, V_##TAG##_SESS_HI, 32);                     \
    gn_encoder_init(&app, MIC); gn_encoder_set_from_derived(&app, &d2);            \
    n = gn_auth_payload(&app, MIC ? 12 : 4, 7, NULL, buf, sizeof buf);             \
    EQ(#TAG " sess auth", buf, V_##TAG##_AUTH_SESS, sizeof V_##TAG##_AUTH_SESS);   \
    CMD(TAG, 0); CMD(TAG, 1); CMD(TAG, 2); CMD(TAG, 3);                            \
    /* the aid's replies, decrypted by our side of a fresh session */             \
    gn_encoder_init(&aid, MIC); gn_encoder_set_from_derived(&aid, &d2);            \
    REP(TAG, 0); REP(TAG, 1);                                                      \
    { uint8_t bad[sizeof V_##TAG##_REP2_CT]; memcpy(bad, V_##TAG##_REP2_CT, sizeof bad); \
      if (MIC) { bad[3] ^= 1;                                                      \
        OK(#TAG " tampered frame rejected", gn_decrypt(&aid, bad, sizeof bad, buf) == -2); } \
      else REP(TAG, 2); }                                                          \
} while (0)

#define CMD(TAG, I) do { n = gn_encrypt(&app, V_##TAG##_CMD##I##_PT,               \
        sizeof V_##TAG##_CMD##I##_PT, buf);                                        \
    OK(#TAG " cmd" #I " len", n == (int)sizeof V_##TAG##_CMD##I##_CT);             \
    EQ(#TAG " cmd" #I, buf, V_##TAG##_CMD##I##_CT, sizeof V_##TAG##_CMD##I##_CT); } while (0)

#define REP(TAG, I) do { n = gn_decrypt(&aid, V_##TAG##_REP##I##_CT,               \
        sizeof V_##TAG##_REP##I##_CT, buf);                                        \
    OK(#TAG " rep" #I " len", n == (int)sizeof V_##TAG##_REP##I##_PT);             \
    EQ(#TAG " rep" #I, buf, V_##TAG##_REP##I##_PT, sizeof V_##TAG##_REP##I##_PT); } while (0)

int main(void)
{
    RUN(S1_M0, 1, 0);
    RUN(S1_M1, 1, 1);
    RUN(S2_M0, 2, 0);
    RUN(S2_M1, 2, 1);
    printf("%d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
