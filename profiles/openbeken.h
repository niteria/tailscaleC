#ifndef TAILSCALEC_OPENBEKEN_CONFIG_H
#define TAILSCALEC_OPENBEKEN_CONFIG_H
/* Native SDK lwIP owns inner TCP/UDP. Keep a compact directory for the full
 * coordinator map and a small, generic cache of authenticated sessions. */
#define TSC_ENABLE_CLIENT 1
#define TSC_APP_UDP 0
#define TSC_APP_TCP 0
#define TSC_ENABLE_TLS 1
#define TSC_ENABLE_DISCO 1
#define TSC_ENABLE_DERP 0
#define TSC_ENABLE_STUN 1
#define TSC_ENABLE_IPV6 0
#define TSC_MTU 1280
#define TSC_MAX_DATAGRAM_SIZE 1312
#define TSC_MAX_SESSIONS 2
#define TSC_CONTROL_COMPACT_PEERS 1
#define TSC_NOISE_TX_RECORD_SIZE 512
#endif
