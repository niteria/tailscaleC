#ifndef TAILSCALEC_CLIENT_PLAIN_CONFIG_H
#define TAILSCALEC_CLIENT_PLAIN_CONFIG_H
/* Authenticated Noise with a pinned coordinator key or trusted test LAN.
 * HTTPS and relay transport are deliberately excluded in this profile. */
#define TSC_ENABLE_CLIENT 1
#define TSC_APP_UDP 1
#define TSC_APP_TCP 0
#define TSC_ENABLE_TLS 0
#define TSC_ENABLE_DISCO 0
#define TSC_ENABLE_DERP 0
#define TSC_ENABLE_STUN 0
#define TSC_ENABLE_IPV6 0
#define TSC_MAX_SESSIONS 2
#define TSC_MTU 1280
#define TSC_MAX_DATAGRAM_SIZE 1536
#endif
