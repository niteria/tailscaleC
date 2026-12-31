#ifndef TAILSCALEC_DISCO_H
#define TAILSCALEC_DISCO_H

#include "tailscalec/tsc.h"

#ifdef __cplusplus
extern "C" {
#endif

#if TSC_ENABLE_DISCO
#if TSC_MAX_DATAGRAM_SIZE < 124
#error "DISCO needs datagram storage of at least 124 bytes"
#endif

/* One owner/event loop; callbacks must not reenter this object.
 * The application demultiplexes DISCO and WireGuard on the same UDP socket.
 * Peer records, endpoints and outstanding probes are owned by DISCO. Call
 * tsc_disco_clear before reinitializing or releasing it. Do not copy it. */
typedef struct {
    void *user;
    int (*relay_send)(void *user, const uint8_t node_key[32],
                      const void *packet, size_t length);
    void (*path_changed)(void *user, const uint8_t node_key[32],
                         const tsc_endpoint *endpoint, uint32_t rtt_ms);
    void (*observed_endpoint)(void *user, const tsc_endpoint *endpoint);
} tsc_disco_callbacks;

typedef struct {
    uint8_t active;
    uint8_t via_relay;
    tsc_endpoint destination;
    uint8_t txid[12];
    uint64_t sent_ms;
} tsc_disco_probe_state;

typedef struct {
    uint8_t active;
    uint8_t node_key[32];
    uint8_t disco_key[32];
    uint8_t shared_key[32];
    tsc_endpoint *endpoints;
    size_t endpoint_count, configured_count;
    tsc_disco_probe_state *probes;
    size_t probe_count;
    size_t probe_cursor;
    tsc_endpoint best_endpoint;
    uint64_t trusted_until_ms;
    uint64_t next_probe_ms;
    uint64_t active_until_ms;
    uint32_t best_rtt_ms;
    uint8_t has_best;
    uint8_t relay_next;
} tsc_disco_peer;

typedef struct {
    tsc_platform platform;
    tsc_disco_callbacks callbacks;
    uint8_t private_key[32];
    uint8_t public_key[32];
    uint8_t node_key[32];
    tsc_disco_peer *peers;
    size_t count, capacity;
    /* Per-peer pacing. Default two concurrent probes (direct and DERP).
     * Set after init to tune bandwidth. Extra candidates rotate on ticks. */
    size_t probe_window;
    size_t tick_cursor;
} tsc_disco;

int tsc_disco_init(tsc_disco *disco, const tsc_platform *platform,
                   const tsc_disco_callbacks *callbacks,
                   const uint8_t private_key[32], const uint8_t node_key[32]);
void tsc_disco_clear(tsc_disco *disco);
int tsc_disco_is_packet(const void *packet, size_t length);
int tsc_disco_set_peer(tsc_disco *disco, const uint8_t node_key[32],
                       const uint8_t disco_key[32],
                       const tsc_endpoint *endpoints, size_t endpoint_count);
/* Same trusted configuration API with a caller-cached NaCl shared key. */
int tsc_disco_set_peer_cached(tsc_disco *disco, const uint8_t node_key[32],
    const uint8_t disco_key[32], const tsc_endpoint *endpoints, size_t endpoint_count,
    const uint8_t shared_key[32]);
int tsc_disco_remove_peer(tsc_disco *disco, const uint8_t node_key[32]);
/* Returns TSC_AGAIN when no currently validated direct endpoint is available. */
int tsc_disco_endpoint(tsc_disco *disco, const uint8_t node_key[32],
                       tsc_endpoint *endpoint);
/* Record local demand or authenticated WireGuard traffic. A map entry
 * alone never starts periodic discovery. A peer goes quiet after two
 * minutes without demand, even if discovery heartbeats still succeed. */
void tsc_disco_touch(tsc_disco *disco, const uint8_t node_key[32]);
/* Mark active and probe candidates and the current path, optionally via DERP.
 * Candidates rotate when the transaction budget cannot cover every endpoint.
 * A relayed pong cannot select or refresh a direct endpoint. */
int tsc_disco_probe(tsc_disco *disco, const uint8_t node_key[32], int relay);
/* Call periodically. Probe at most one peer per call. */
int tsc_disco_tick(tsc_disco *disco);
/* direct source must be non-NULL; relay source must be NULL. Relayed packets
 * must additionally be bound to their DERP node key with the relay API below. */
int tsc_disco_receive(tsc_disco *disco, const tsc_endpoint *source,
                      const void *packet, size_t length);
int tsc_disco_receive_relay(tsc_disco *disco, const uint8_t relay_node_key[32],
                            const void *packet, size_t length);
/* CallMeMaybe is sent only through DERP. One announcement must fit a datagram. */
int tsc_disco_call_me_maybe(tsc_disco *disco, const uint8_t node_key[32],
                            const tsc_endpoint *endpoints, size_t count);

#endif /* TSC_ENABLE_DISCO */
#ifdef __cplusplus
}
#endif
#endif
