/*
 * Remote control for a pair of GN hearing aids. The API main.c uses.
 *
 * Call every function from the SAME task. Calls block: connecting takes a few seconds,
 * pairing about a minute (it waits for the battery door to be opened and closed).
 *
 * With CONFIG_GN_REMOTE_SIMULATE (menuconfig -> GN remote) nothing is sent over the air:
 * the functions only keep a fake state and log, so the sliders, buttons and LEDs can be
 * built and tested before the Bluetooth part works with the real aids.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { GN_LEFT = 0, GN_RIGHT = 1 } gn_side_t;

typedef enum {
    GN_EV_CONNECTING,       /* value: - */
    GN_EV_CONNECTED,        /* value: protocol generation (1..5, other = read-only) */
    GN_EV_CONNECT_FAILED,   /* value: error code or aid auth code */
    GN_EV_DISCONNECTED,
    GN_EV_PAIR_SEARCH,      /* hold the aid next to the remote */
    GN_EV_PAIR_RESTART_AID, /* open and close the battery door now */
    GN_EV_PAIR_FINALIZING,
    GN_EV_PAIR_DONE,        /* value: side the aid reported */
    GN_EV_PAIR_FAILED,      /* value: error code or aid auth code */
    GN_EV_DESYNC,           /* another app took the aid over; pair again */
    GN_EV_VOLUME_CHANGED,   /* changed on the aid itself; value: attenuation */
} gn_event_t;

typedef void (*gn_remote_cb)(gn_side_t side, gn_event_t ev, int value);

/* Starts Bluetooth and loads the stored pairings. cb may be NULL. */
int  gn_remote_init(gn_remote_cb cb);

bool gn_is_paired(gn_side_t side);
bool gn_is_connected(gn_side_t side);

/* Connects and authenticates every paired aid. Returns how many are connected (0..2). */
int  gn_connect_all(void);
void gn_disconnect_all(void);

/* Volume = microphone attenuation, 0..255, LOWER = LOUDER (handle 5). */
int  gn_get_volume(gn_side_t side, uint8_t *attenuation);
int  gn_set_volume(gn_side_t side, uint8_t attenuation);
/* The aid's own default level for the active program (handle 16, byte 0). */
int  gn_get_default_volume(gn_side_t side, uint8_t *attenuation);

/* Active program (handle 8), set on both aids. */
int  gn_get_program(uint8_t *program);
int  gn_set_program(uint8_t program);
/* Bit mask of the programs the audiologist set up (handle 7). */
int  gn_get_programs_mask(uint32_t *mask);

/* Battery 1..10 (handle 1). */
int  gn_get_battery(gn_side_t side, uint8_t *level);

/*
 * Pairs the aid held closest to the remote. Blocking, about a minute.
 * Events: PAIR_SEARCH -> PAIR_RESTART_AID (open/close the battery door) -> PAIR_FINALIZING
 * -> PAIR_DONE or PAIR_FAILED. The aid tells its own side; side_hint is used if it cannot.
 */
int  gn_pair(gn_side_t side_hint);
void gn_forget(gn_side_t side);

const char *gn_err_name(int err);

#ifdef __cplusplus
}
#endif
