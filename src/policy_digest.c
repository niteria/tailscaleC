#include "tailscalec/policy.h"
#include "tailscalec/crypto.h"

#include <string.h>

/* The platform SHA-256 hook is one-shot. Chain fixed-size chunks as
 * SHA256(previous digest || chunk), starting with 32 zero bytes. Stream
 * fields explicitly to exclude padding, pointers and unused capacity. */
typedef struct {
    uint8_t bytes[512];
    size_t used;
} policy_hash;

static int put(policy_hash *hash, const uint8_t *bytes, size_t length)
{
    while (length) {
        size_t space = sizeof(hash->bytes) - hash->used;
        size_t n = length < space ? length : space;
        if (space == 0) {
            uint8_t digest[32];
            int result = tsc_crypto_sha256(hash->bytes, hash->used, digest);
            if (result != TSC_OK) return result;
            memcpy(hash->bytes, digest, sizeof(digest));
            hash->used = sizeof(digest);
            continue;
        }
        memcpy(hash->bytes + hash->used, bytes, n);
        hash->used += n;
        bytes += n;
        length -= n;
    }
    return TSC_OK;
}

static int put_count(policy_hash *hash, uint64_t count)
{
    uint8_t bytes[8];
    size_t i;
    for (i = sizeof(bytes); i; --i) {
        bytes[i - 1] = (uint8_t)count;
        count >>= 8;
    }
    return put(hash, bytes, sizeof(bytes));
}

static int put_prefix(policy_hash *hash, const tsc_policy_prefix *p)
{
    uint8_t fields[] = {p->family, p->bits, p->is_range};
    int r = put(hash, fields, sizeof(fields));
    if (r == TSC_OK) r = put(hash, p->address, sizeof(p->address));
    if (r == TSC_OK) r = put(hash, p->end_address, sizeof(p->end_address));
    return r;
}

int tsc_policy_digest(const tsc_policy *policy, uint8_t out[32])
{
    policy_hash hash = {{0}, 32};
    size_t i, j;
    int r;
    if (!policy || !out || policy->rule_count > policy->rule_capacity ||
        (policy->rule_count && !policy->rules)) return TSC_ERR_ARGUMENT;
    r = put_count(&hash, policy->rule_count);
    for (i = 0; r == TSC_OK && i < policy->rule_count; ++i) {
        const tsc_policy_rule *rule = &policy->rules[i];
        if ((rule->source_count && !rule->sources) ||
            (rule->destination_count && !rule->destinations)) return TSC_ERR_ARGUMENT;
        r = put(&hash, rule->protocols, sizeof(rule->protocols));
        if (r == TSC_OK) r = put_count(&hash, rule->source_count);
        if (r == TSC_OK) r = put_count(&hash, rule->destination_count);
        for (j = 0; r == TSC_OK && j < rule->source_count; ++j)
            r = put_prefix(&hash, &rule->sources[j]);
        for (j = 0; r == TSC_OK && j < rule->destination_count; ++j) {
            const tsc_policy_destination *dst = &rule->destinations[j];
            uint8_t ports[] = {
                (uint8_t)(dst->first_port >> 8), (uint8_t)dst->first_port,
                (uint8_t)(dst->last_port >> 8), (uint8_t)dst->last_port
            };
            r = put_prefix(&hash, &dst->prefix);
            if (r == TSC_OK) r = put(&hash, ports, sizeof(ports));
        }
    }
    if (r != TSC_OK) return r;
    return tsc_crypto_sha256(hash.bytes, hash.used, out);
}
