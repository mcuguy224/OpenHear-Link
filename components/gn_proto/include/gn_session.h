/*
 * One trusted session with one GN hearing aid: bond handshake + encrypted handle channel.
 * C port of i-hear-you's GnSession.kt (MIT licence, https://github.com/jooray/i-hear-you).
 *
 * Portable: it talks to the aid only through gn_transport_t, so the same code runs on the
 * ESP32 (gn_ble_nimble.c) and on a PC against a simulated aid (test/test_session.c).
 *
 * Use: gn_session_init -> gn_session_prepare -> either gn_session_bond (stored key)
 *      or the boot pair (gn_session_boot_first -> restart the aid -> new connection ->
 *      gn_session_prepare -> gn_session_boot_final).
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "gn_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Characteristics of the GN service 0xFEFE */
typedef enum {
    GN_CH_VERSION,      /* 97C1C193-EA53-4312-9BD9-E52207D5E03D  read 2 B */
    GN_CH_SEC_CAP,      /* 12257119-DDCB-4A12-9A08-1CD4DF7921BB  write 04 00 00 00 00, read 5 B */
    GN_CH_CHALLENGE,    /* ADD69BFC-EDC7-40A4-BA5E-5F0107C3B3AC  read 42 B, write auth packet */
    GN_CH_PUBLIC_KEY,   /* 98E3949E-D4DD-421C-87B2-5A5DDC1AC26F  read 64 B */
    GN_CH_COMMAND,      /* 1959A468-3234-4C18-9E78-8DAF8D9DBF61  write encrypted commands */
    GN_CH_NOTIFY,       /* 8B51A2CA-5BED-418B-B54B-22FE666AADD2  notify */
    GN_CH_FIT_CONFIG,   /* E09369EC-150B-40B0-ABD5-841CA383D7FA  read 1 B */
    GN_CH_COUNT
} gn_char_t;

/* Error codes (all < 0) */
#define GN_ERR_TIMEOUT   (-10)
#define GN_ERR_BUSY      (-11)   /* ATT 0x82, retried */
#define GN_ERR_IO        (-12)
#define GN_ERR_PROTO     (-13)   /* unexpected frame / payload */
#define GN_ERR_AID       (-14)   /* aid answered with an error frame (type 8) */
#define GN_ERR_READONLY  (-15)   /* unknown platform or handle not on the write list */
#define GN_ERR_DESYNC    (-16)   /* several frames failed the MIC: another app took over */
#define GN_ERR_ARG       (-17)

#define GN_FRAME_MAX 244

/* Frame types on GN Notify */
enum { GN_FT_AUTH = 1, GN_FT_VECTOR = 2, GN_FT_READ = 3, GN_FT_NOTIFY = 4, GN_FT_BLOB = 5,
       GN_FT_DISC = 6, GN_FT_DISC_LAST = 7, GN_FT_ERROR = 8, GN_FT_MIC_ERROR = 9 };

/* Handles the remote uses */
enum { GN_H_BATTERY = 1, GN_H_SIDE = 2, GN_H_MIC_ATT = 5, GN_H_PROGRAMS = 7,
       GN_H_PROGRAM = 8, GN_H_PROG_NAME = 10, GN_H_PROG_SELECT = 12, GN_H_DEFAULTS = 16 };

typedef struct {
    void *ctx;
    /* 0 = ok; GN_ERR_BUSY for ATT 0x82; other < 0 on failure */
    int  (*read)(void *ctx, gn_char_t ch, uint8_t *buf, size_t cap, size_t *len);
    int  (*write)(void *ctx, gn_char_t ch, const uint8_t *data, size_t len);
    int  (*subscribe)(void *ctx, gn_char_t ch);
    /* Next raw notification from GN Notify, in arrival order. GN_ERR_TIMEOUT if none. */
    int  (*next_notify)(void *ctx, uint8_t *buf, size_t cap, size_t *len, uint32_t timeout_ms);
    void (*sleep_ms)(void *ctx, uint32_t ms);
} gn_transport_t;

typedef struct {
    int code;                    /* aid result code, GN_AUTH_* */
    uint8_t shared_app_key[32];  /* derived in this auth */
    int shared_index;            /* valid when code == 0 */
} gn_bond_result_t;

typedef void (*gn_event_cb)(void *arg, int type, const uint8_t *body, size_t len);

typedef struct {
    gn_transport_t t;
    gn_encoder_t enc;
    bool prepared, keyed;
    int protocol_version, handle_list_version;
    int sec_version, app_key_index, bond_method;   /* bond_method: 1 boot, 2 passcode, 3 DFU */
    bool mic;
    int mic_failures;
    bool desync;
    int last_aid_error;          /* error code from the last type-8 frame */
    gn_event_cb on_event;        /* change notifications (type 4), optional */
    void *event_arg;
} gn_session_t;

void gn_session_init(gn_session_t *s, const gn_transport_t *t);
int  gn_session_prepare(gn_session_t *s);
/* Known GN protocol generation (1..5). Unknown = read-only, nothing is ever written. */
bool gn_session_platform_known(const gn_session_t *s);

int gn_session_boot_first(gn_session_t *s, gn_bond_result_t *r);
int gn_session_boot_final(gn_session_t *s, const uint8_t shared[32], gn_bond_result_t *r);
int gn_session_bond(gn_session_t *s, const uint8_t shared[32], int index, gn_bond_result_t *r);

int gn_session_read_handle(gn_session_t *s, int handle, uint8_t *buf, size_t cap, size_t *len,
                           uint32_t timeout_ms);
/* Only handles 5 (volume), 8 (program) and 12 (name selector); everything else is refused. */
int gn_session_write_handle(gn_session_t *s, int handle, const uint8_t *data, size_t len);
int gn_session_set_notify_vector(gn_session_t *s, const int *handles, size_t n);

/* Decrypt every frame already queued, in order (keeps the counters in step). */
void gn_session_pump(gn_session_t *s);

#ifdef __cplusplus
}
#endif
