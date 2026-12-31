#ifndef TAILSCALEC_POLICY_H
#define TAILSCALEC_POLICY_H

#include "tailscalec/tsc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t address[TSC_ENABLE_IPV6 ? 16 : 4];
    uint8_t end_address[TSC_ENABLE_IPV6 ? 16 : 4];
    uint8_t family; /* 0 means wildcard, otherwise TSC_AF_IPV4 or TSC_AF_IPV6. */
    uint8_t bits;
    uint8_t is_range; /* Inclusive address..end_address instead of a CIDR. */
} tsc_policy_prefix;

typedef struct {
    tsc_policy_prefix prefix;
    uint16_t first_port;
    uint16_t last_port;
} tsc_policy_destination;

typedef struct {
    tsc_policy_prefix *sources; /* Sorted, disjoint inclusive ranges or "*". */
    tsc_policy_destination *destinations;
    uint8_t protocols[32]; /* 256-bit IP protocol set. */
    size_t source_count;
    size_t destination_count;
} tsc_policy_rule;

/* Initialize to {0} (deny-all). Each policy owns its arrays. Do not copy
 * or modify parsed policies. Release with tsc_policy_clear() when done. */
typedef struct {
    tsc_policy_rule *rules;
    size_t rule_count;
    size_t rule_capacity;
    size_t unsupported_rule_count; /* Ignored capability rules. */
} tsc_policy;

/* Release all storage and reset to deny-all. Safe to repeat. */
void tsc_policy_clear(tsc_policy *policy);

/* Hash the compiled policy contents, excluding pointers and spare capacity.
 * Requires the SHA-256 platform hook. */
int tsc_policy_digest(const tsc_policy *policy, uint8_t out[32]);

/* Read the PacketFilter ARRAY itself, not the enclosing MapResponse.
 * Supports SrcIPs (addresses, CIDR prefixes, inclusive IP ranges or "*"),
 * DstPorts with inclusive
 * Ports.First/Last, and IPProto. An absent/empty IPProto selects TCP, UDP and
 * ICMP. An empty or null array denies everything. All failures clear policy,
 * including syntax, unsupported constructs, or allocation failures.
 * JSON escapes in ASCII strings are supported. Nonempty CapGrant or a cap:
 * source suppresses that entire rule, including any DstPorts. No capability
 * grants are applied. Other network rules still apply. Rules without sources
 * or destinations use no storage. Legacy nonempty SrcBits/Bits and unknown
 * fields reject the entire policy. IPv6 syntax is validated
 * in every build; IPv6 entries never match when TSC_ENABLE_IPV6 is disabled.
 * json must not overlap policy. */
int tsc_policy_parse_json(tsc_policy *policy, const uint8_t *json, size_t length);
/* Append a complete rule array (or null) to a validated policy without a second
 * policy-sized scratch buffer. Any error clears the ENTIRE policy. */
int tsc_policy_append_json(tsc_policy *policy, const uint8_t *json, size_t length);

/* Stateless inbound allow-rule check. src/dst are network-order bytes (4 or
 * 16). Pass host-order destination port for TCP/UDP/SCTP. ICMP has no port;
 * its port argument is ignored. Other protocols require a full 0..65535
 * destination range. Source ownership, local destination, framing, checksums
 * and fragmentation MUST be validated by the authenticated packet path first.
 * This function does not grant exceptions for TCP continuation or replies to
 * outbound traffic; connection tracking belongs to the client.
 * Returns 1 for allowed and 0 for denied, including invalid arguments. */
int tsc_policy_allows(const tsc_policy *policy, unsigned ip_version,
                      const uint8_t *src, const uint8_t *dst,
                      uint8_t ip_protocol, uint16_t destination_port);

#ifdef __cplusplus
}
#endif
#endif
