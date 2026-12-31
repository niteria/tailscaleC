#ifndef TAILSCALEC_PROJECT_CONFIG_H
#define TAILSCALEC_PROJECT_CONFIG_H

/* Select capabilities at build time. All consumers must use this same header. */
#define TSC_ENABLE_CLIENT 1
#define TSC_APP_UDP 1
#define TSC_APP_TCP 1
#define TSC_ENABLE_TLS 1
#define TSC_ENABLE_DISCO 1
#define TSC_ENABLE_DERP 1
#define TSC_ENABLE_STUN 1
#define TSC_ENABLE_IPV6 1
#define TSC_ENABLE_HYBRID 1
#define TSC_MAX_DATAGRAM_SIZE 1536
#define TSC_STUN_MAX_ATTEMPTS 4
#define TSC_STUN_INITIAL_RTO_MS 500
#define TSC_MTU 1280
#define TSC_TCP_SEND_BUFFER 2048
#define TSC_TCP_RECEIVE_BUFFER 2048

#endif
