#include "tailscalec/client.h"

#if TSC_ENABLE_CLIENT
#include "tailscalec/crypto.h"
#include "tailscalec/packet.h"
#include "tailscalec/nacl.h"
#include <stdlib.h>
#include <string.h>

#define TSC_CLIENT_RECEIVE_BUDGET 16u

typedef struct tsc_peer_history {
    uint8_t key[32], timestamp[12], ipv4[4];
    uint64_t last_initiation_rx;
} tsc_peer_history;
static tsc_wg_peer *cached_resolve(void *, tsc_wg *, const uint8_t[32]);

static int nonzero(const uint8_t *bytes, size_t length)
{
    uint8_t any = 0;
    size_t i;
    for (i = 0; i < length; ++i) any |= bytes[i];
    return any != 0;
}

static int valid_endpoint(const tsc_endpoint *endpoint)
{
    if (!endpoint || !endpoint->port) return 0;
    if (endpoint->family == TSC_AF_IPV4)
        return nonzero(endpoint->address, 4) && endpoint->address[0] < 224;
#if TSC_ENABLE_IPV6
    if (endpoint->family == TSC_AF_IPV6)
        return nonzero(endpoint->address, 16) && endpoint->address[0] != 0xff;
#endif
    return 0;
}

int tsc_identity_generate(tsc_identity *identity)
{
    int rc;
    if (!identity) return TSC_ERR_ARGUMENT;
    rc = tsc_crypto_random(identity, sizeof(*identity));
    if (rc != TSC_OK) tsc_crypto_zero(identity, sizeof(*identity));
    return rc;
}

static int wg_random(void *user, void *buffer, size_t length)
{
    tsc_client *client = user;
    return client->platform.random_bytes(client->platform.user, buffer, length);
}

static uint64_t wg_now(void *user)
{
    tsc_client *client = user;
    return client->platform.monotonic_ms(client->platform.user);
}

static int wg_timestamp(void *user, uint8_t timestamp[12])
{
    tsc_client *client = user;
    return client->tai64n_now(client->clock_user, timestamp);
}

static size_t peer_by_key(const tsc_client *client, const uint8_t key[32])
{
    size_t i;
    for (i = 0; i < client->wireguard.peer_capacity; ++i)
        if (client->peers[i].active &&
            memcmp(client->peers[i].public_key, key, 32) == 0) return i;
    return client->wireguard.peer_capacity;
}

static void set_endpoint(tsc_client *client, size_t i, const tsc_endpoint *endpoint)
{
    client->peers[i].endpoint = *endpoint;
    client->peers[i].has_endpoint = 1;
    client->peers[i].endpoint_millis = wg_now(client);
    if (!client->wg_peers[i].active) client->peers[i].initiate_pending = 1;
}

#if TSC_ENABLE_DISCO
static void disco_path(void *user, const uint8_t key[32],
                        const tsc_endpoint *endpoint, uint32_t rtt)
{
    (void)rtt;
    tsc_client *client = user;
    size_t i = peer_by_key(client, key);
    if (i < client->wireguard.peer_capacity) set_endpoint(client, i, endpoint);
}

static int disco_relay(void *user, const uint8_t key[32],
                         const void *packet, size_t length)
{
    tsc_client *client = user;
    if (!client->relay_send) return TSC_AGAIN;
    return client->relay_send(client->relay_user, key, packet, length);
}
#endif

static int update_local_endpoints(tsc_client *client, const tsc_endpoint *endpoints,
                                  const uint8_t *types, size_t count)
{
    if (!endpoints && count) return TSC_ERR_ARGUMENT;
    if (count > SIZE_MAX / sizeof(*endpoints)) return TSC_ERR_SPACE;
    for (size_t i = 0; i < count; ++i)
        if (!valid_endpoint(&endpoints[i]) || (types && types[i] > 5)) return TSC_ERR_ARGUMENT;
    tsc_endpoint *copy = count ? malloc(count * sizeof(*copy)) : NULL;
    uint8_t *kinds = count ? malloc(count) : NULL;
    int rc = TSC_OK;
    if (count && (!copy || !kinds)) rc = TSC_ERR_SPACE;
    if (rc == TSC_OK && client->control.implementation)
        rc = tsc_control_set_endpoints_typed(&client->control, endpoints, types, count);
    if (rc != TSC_OK) {
        free(copy);
        free(kinds);
        return rc;
    }
    if (count) {
        memcpy(copy, endpoints, count * sizeof(*copy));
        if (types) memcpy(kinds, types, count);
        else memset(kinds, 1, count);
    }
    free(client->endpoints);
    free(client->endpoint_types);
    client->control_config.endpoints = client->endpoints = copy;
    client->control_config.endpoint_types = client->endpoint_types = kinds;
    client->control_config.endpoint_count = client->endpoint_count = count;
    return TSC_OK;
}

int tsc_client_init(tsc_client *client, const tsc_client_config *config)
{
    tsc_wg_hooks hooks;
    int rc;
    if (!client || !config || !config->identity || !config->control_url ||
        !config->hostname || !config->platform.udp_send ||
        !config->platform.udp_receive || !config->platform.monotonic_ms ||
        !config->platform.random_bytes || !config->tai64n_now ||
        (!config->endpoints && config->endpoint_count) ||
        !nonzero(config->identity->machine_private, 32) ||
        !nonzero(config->identity->node_private, 32) ||
        !nonzero(config->identity->disco_private, 32) || client->initialized)
        return TSC_ERR_ARGUMENT;
    memset(client, 0, sizeof(*client));
    client->identity = *config->identity;
    client->platform = config->platform;
    client->tai64n_now = config->tai64n_now;
    client->clock_user = config->clock_user;
    client->relay_send = config->relay_send;
    client->relay_user = config->relay_user;
    client->next_port = 49152;
    rc = update_local_endpoints(client, config->endpoints, config->endpoint_types,
                                config->endpoint_count);
    if (rc != TSC_OK) goto fail;
    client->control_config.url = config->control_url;
    client->control_config.auth_key = config->auth_key;
    if (config->server_public_key) {
        memcpy(client->server_public_key, config->server_public_key, 32);
        client->control_config.server_public_key = client->server_public_key;
    }
    client->control_config.hostname = config->hostname;
    client->control_config.ca_pem = config->ca_pem;
    client->control_config.ca_pem_length = config->ca_pem_length;
    client->control_config.idle = config->idle;
    client->control_config.idle_user = config->idle_user;
    client->control_config.bind_ipv4 = config->bind_ipv4;
    client->control_config.max_stale_ms = config->max_stale_ms;
    client->control_config.timeout_ms = config->control_timeout_ms;
    client->control_config.platform = &client->platform;
    client->control_config.preferred_derp = config->preferred_derp;
    memcpy(client->control_config.machine_private_key,
             client->identity.machine_private, 32);
    memcpy(client->control_config.node_private_key,
             client->identity.node_private, 32);
    rc = tsc_crypto_x25519_public(client->control_config.disco_public_key,
                                   client->identity.disco_private);
    if (rc != TSC_OK) goto fail;
    hooks.user = client;
    hooks.random_bytes = wg_random;
    hooks.monotonic_ms = wg_now;
    hooks.tai64n_now = wg_timestamp;
    client->session_capacity = config->session_capacity ? config->session_capacity : TSC_MAX_SESSIONS;
    rc = TSC_ERR_SPACE;
    if (client->session_capacity >= SIZE_MAX / sizeof(*client->wg_peers) ||
        client->session_capacity >= SIZE_MAX / sizeof(*client->peers)) goto fail;
    size_t slots = client->session_capacity + 1;
    client->wg_peers = calloc(slots, sizeof(*client->wg_peers));
    client->peers = calloc(slots, sizeof(*client->peers));
    if (!client->wg_peers || !client->peers) goto fail;
    rc = tsc_wg_init(&client->wireguard, client->wg_peers, slots,
                      client->identity.node_private, &hooks);
    if (rc != TSC_OK) goto fail;
    client->wireguard.resolve_peer = cached_resolve;
#if TSC_ENABLE_DISCO
    {
        tsc_disco_callbacks callbacks = {0};
        callbacks.user = client;
        callbacks.path_changed = disco_path;
        callbacks.relay_send = disco_relay;
        rc = tsc_disco_init(&client->disco, &client->platform, &callbacks,
                             client->identity.disco_private,
                             client->wireguard.public_key);
        if (rc != TSC_OK) goto fail;
    }
#endif
    client->initialized = 1;
    return TSC_OK;
fail:
    tsc_wg_destroy(&client->wireguard);
    free(client->wg_peers);
    free(client->peers);
    free(client->endpoints);
    free(client->endpoint_types);
    tsc_crypto_zero(client, sizeof(*client));
    return rc;
}

/* Each protocol has one idle timeout. Refreshing a tuple moves it to the
 * tail of its queue, so expiration visits only idle entries. The separate
 * hash index handles lookups in either direction. */
struct tsc_client_flow {
    uint64_t expires_ms;
    tsc_client_flow *chain, *older, *newer;
    uint8_t remote[4], protocol;
    uint16_t local_port, remote_port;
};

static size_t flow_hash(const tsc_client_flow *flow, size_t capacity)
{
    uint32_t hash = flow->protocol;
    for (size_t i = 0; i < 4; ++i)
        hash = (hash ^ flow->remote[i]) * UINT32_C(16777619);
    hash ^= (uint32_t)flow->local_port << 16 | flow->remote_port;
    hash = (hash ^ (hash >> 16)) * UINT32_C(0x7feb352d);
    return (hash ^ (hash >> 15)) & (capacity - 1);
}

static int resize_flows(tsc_client *client, size_t capacity)
{
    tsc_client_flow **buckets = NULL;
    if (capacity) {
        if (capacity > SIZE_MAX / sizeof(*buckets)) return TSC_ERR_SPACE;
        buckets = calloc(capacity, sizeof(*buckets));
        if (!buckets) return TSC_ERR_SPACE;
        for (size_t q = 0; q < 2; ++q) {
            for (tsc_client_flow *f = client->oldest[q]; f; f = f->newer) {
                size_t bucket = flow_hash(f, capacity);
                f->chain = buckets[bucket];
                buckets[bucket] = f;
            }
        }
    }
    free(client->flows);
    client->flows = buckets;
    client->flow_capacity = capacity;
    return TSC_OK;
}

static void clear_flows(tsc_client *client)
{
    for (size_t q = 0; q < 2; ++q) {
        while (client->oldest[q]) {
            tsc_client_flow *flow = client->oldest[q];
            client->oldest[q] = flow->newer;
            free(flow);
        }
        client->newest[q] = NULL;
    }
    client->flow_count = 0;
    (void)resize_flows(client, 0);
}

static void unlink_idle(tsc_client *client, tsc_client_flow *flow)
{
    size_t q = flow->protocol == 17;
    if (flow->older) flow->older->newer = flow->newer;
    else client->oldest[q] = flow->newer;
    if (flow->newer) flow->newer->older = flow->older;
    else client->newest[q] = flow->older;
}

static void remove_flow(tsc_client *client, tsc_client_flow *flow)
{
    size_t bucket = flow_hash(flow, client->flow_capacity);
    tsc_client_flow **link = &client->flows[bucket];
    while (*link != flow) link = &(*link)->chain;
    *link = flow->chain;
    unlink_idle(client, flow);
    free(flow);
    if (!--client->flow_count) (void)resize_flows(client, 0);
    else if (client->flow_count == client->flow_capacity / 4)
        (void)resize_flows(client, client->flow_capacity / 2);
}

static void expire_flows(tsc_client *client, uint64_t now)
{
    for (size_t q = 0; q < 2; ++q)
        while (client->oldest[q] && client->oldest[q]->expires_ms <= now)
            remove_flow(client, client->oldest[q]);
}

/* A generation owns sorted views into the control map. Never read old view
 * pointers after the controller has replaced or compacted the peer array. */
typedef struct {
    const tsc_control_peer *peer;
    const tsc_control_endpoint *address;
} endpoint_route;

typedef struct tsc_peer_directory {
    const tsc_control_peer **nodes, **addresses;
    size_t count, address_count;
#if TSC_ENABLE_DISCO
    const tsc_control_peer **discos;
    size_t disco_count;
#endif
    endpoint_route *routes;
    size_t route_count;
    tsc_peer_history **history;
} tsc_peer_directory;

static void directory_free(tsc_peer_directory *d)
{
    if (!d) return;
    if (d->history) for (size_t i = 0; i < d->count; ++i) {
        if (!d->history[i]) continue;
        tsc_crypto_zero(d->history[i], sizeof(*d->history[i]));
        free(d->history[i]);
    }
    free(d->history);
    free(d->nodes);
    free(d->addresses);
#if TSC_ENABLE_DISCO
    free(d->discos);
#endif
    free(d->routes);
    free(d);
}

#define PEER_COMPARE(name, field) \
    static int name(const void *a, const void *b) { \
        const tsc_control_peer *left = *(const tsc_control_peer *const *)a; \
        const tsc_control_peer *right = *(const tsc_control_peer *const *)b; \
        return memcmp(left->field, right->field, sizeof(left->field)); \
    }
PEER_COMPARE(by_node, public_key)
PEER_COMPARE(by_address, ipv4)
#if TSC_ENABLE_DISCO
PEER_COMPARE(by_disco, disco_key)
#endif
#undef PEER_COMPARE

static int by_endpoint(const void *a, const void *b)
{
    tsc_endpoint x = tsc_control_endpoint_load(((const endpoint_route *)a)->address);
    tsc_endpoint y = tsc_control_endpoint_load(((const endpoint_route *)b)->address);
    if (x.family != y.family) return x.family < y.family ? -1 : 1;
    if (x.port != y.port) return x.port < y.port ? -1 : 1;
    if (x.family == TSC_AF_IPV6 && x.scope_id != y.scope_id)
        return x.scope_id < y.scope_id ? -1 : 1;
    return memcmp(x.address, y.address, x.family == TSC_AF_IPV4 ? 4 : 16);
}

static int sort_unique(const tsc_control_peer **entries, size_t count,
                       int (*compare)(const void *, const void *))
{
    if (count < 2) return 1;
    qsort(entries, count, sizeof(*entries), compare);
    for (size_t i = 1; i < count; ++i)
        if (!compare(entries + i - 1, entries + i)) return 0;
    return 1;
}

static const tsc_control_peer *find_peer(const tsc_control_peer **entries, size_t count,
                                         size_t offset, const uint8_t *key, size_t length)
{
    size_t lo = 0;
    while (lo < count) {
        size_t mid = lo + (count - lo) / 2;
        int cmp = memcmp(key, (const uint8_t *)entries[mid] + offset, length);
        if (!cmp) return entries[mid];
        if (cmp < 0) count = mid;
        else lo = mid + 1;
    }
    return NULL;
}

static const tsc_control_peer *node_lookup(const tsc_peer_directory *d, const uint8_t key[32])
{
    return find_peer(d->nodes, d->count, offsetof(tsc_control_peer, public_key), key, 32);
}

static const tsc_control_peer *mapped_key(const tsc_client *client, const uint8_t key[32])
{
    return node_lookup(client->directory, key);
}

static int directory_build(tsc_client *c, const tsc_control_map *map)
{
    size_t endpoints = 0;
    if (map->peer_count && !map->peers) return TSC_ERR_PROTOCOL;
    if (map->peer_count > SIZE_MAX / sizeof(*map->peers)) return TSC_ERR_SPACE;
    for (size_t i = 0; i < map->peer_count; ++i) {
        const tsc_control_peer *p = &map->peers[i];
        if (!nonzero(p->public_key, 32) || !memcmp(p->public_key, c->wireguard.public_key, 32) ||
            (p->has_ipv4 && !memcmp(p->ipv4, map->ipv4, 4)) ||
            (p->endpoint_count && !p->endpoints)) return TSC_ERR_PROTOCOL;
        if (p->endpoint_count > SIZE_MAX / sizeof(endpoint_route) - endpoints)
            return TSC_ERR_SPACE;
        endpoints += p->endpoint_count;
    }
    tsc_peer_directory *d = calloc(1, sizeof(*d));
    if (!d) return TSC_ERR_SPACE;
    d->count = map->peer_count;
    if (d->count) {
        d->nodes = malloc(d->count * sizeof(*d->nodes));
        d->addresses = malloc(d->count * sizeof(*d->addresses));
        d->history = calloc(d->count, sizeof(*d->history));
        if (!d->nodes || !d->addresses || !d->history) goto oom;
#if TSC_ENABLE_DISCO
        d->discos = malloc(d->count * sizeof(*d->discos));
        if (!d->discos) goto oom;
#endif
    }
    if (endpoints) {
        d->routes = malloc(endpoints * sizeof(*d->routes));
        if (!d->routes) goto oom;
    }
    for (size_t i = 0; i < d->count; ++i) {
        const tsc_control_peer *p = &map->peers[i];
        d->nodes[i] = p;
        if (p->has_ipv4) d->addresses[d->address_count++] = p;
#if TSC_ENABLE_DISCO
        if (nonzero(p->disco_key, 32)) d->discos[d->disco_count++] = p;
#endif
        for (size_t j = 0; j < p->endpoint_count; ++j) {
            tsc_endpoint ep = tsc_control_endpoint_load(&p->endpoints[j]);
            if (valid_endpoint(&ep))
                d->routes[d->route_count++] = (endpoint_route){p, &p->endpoints[j]};
        }
    }
    if (!sort_unique(d->nodes, d->count, by_node) ||
        !sort_unique(d->addresses, d->address_count, by_address)) {
        directory_free(d);
        return TSC_ERR_PROTOCOL;
    }
#if TSC_ENABLE_DISCO
    /* Ambiguous discovery keys disable only those discovery paths. Node
     * identities and addresses remain usable for authenticated traffic. */
    if (d->disco_count > 1) {
        qsort(d->discos, d->disco_count, sizeof(*d->discos), by_disco);
        size_t used = 0;
        for (size_t i = 0; i < d->disco_count;) {
            size_t j = i + 1;
            while (j < d->disco_count && !by_disco(d->discos + i, d->discos + j)) ++j;
            if (j == i + 1) d->discos[used++] = d->discos[i];
            i = j;
        }
        d->disco_count = used;
    }
#endif
    if (d->route_count > 1)
        qsort(d->routes, d->route_count, sizeof(*d->routes), by_endpoint);

    /* Only contacted identities have replay state. Move it by public key,
     * including identities no longer occupying a session slot. */
    c->history_count = 0;
    if (c->directory) for (size_t i = 0; i < c->directory->count; ++i) {
        tsc_peer_history *h = c->directory->history[i];
        if (!h) continue;
        const tsc_control_peer *p = node_lookup(d, h->key);
        if (!p) continue;
        d->history[p - map->peers] = h;
        c->directory->history[i] = NULL;
        ++c->history_count;
    }
    /* Prune each reverse flow once. Keep only addresses still owned by
     * the same identity, including flows of recently evicted peers. */
    for (size_t q = 0; q < 2; ++q) {
        tsc_client_flow *next;
        for (tsc_client_flow *f = c->oldest[q]; f; f = next) {
            next = f->newer;
            const tsc_control_peer *p = find_peer(d->addresses, d->address_count,
                offsetof(tsc_control_peer, ipv4), f->remote, 4);
            tsc_peer_history *h = p ? d->history[p - map->peers] : NULL;
            if (!h || memcmp(h->ipv4, f->remote, 4)) remove_flow(c, f);
        }
    }
    for (size_t i = 0; i < d->count; ++i)
        if (d->history[i]) memcpy(d->history[i]->ipv4, map->peers[i].ipv4, 4);
    directory_free(c->directory);
    c->directory = d;
    return TSC_OK;
oom:
    directory_free(d);
    return TSC_ERR_SPACE;
}

/* Installs a mapped peer's key and handshake kind into a WireGuard slot. */
static int set_wg_peer(tsc_client *client, size_t slot, const tsc_control_peer *peer)
{
    int rc = tsc_wg_peer_set(&client->wireguard, slot, peer->public_key, NULL);
    if (rc != TSC_OK) return rc;
    return tsc_wg_peer_set_hybrid(&client->wireguard, slot,
                                  TSC_ENABLE_HYBRID && peer->hybrid);
}

static void fill_peer(tsc_client_peer *target, const tsc_control_peer *source)
{
    target->active = 1;
    target->has_ipv4 = source->has_ipv4;
    memcpy(target->public_key, source->public_key, 32);
    memcpy(target->ipv4, source->ipv4, 4);
    target->candidate_count = source->endpoint_count;
}

static void remember_handshake(tsc_client *c, size_t slot)
{
    tsc_wg_peer *p = &c->wg_peers[slot];
    tsc_peer_history *h = c->peers[slot].history;
    if (h && memcmp(p->greatest_timestamp, h->timestamp, 12) > 0) {
        memcpy(h->timestamp, p->greatest_timestamp, 12);
        h->last_initiation_rx = p->last_initiation_rx;
    }
}

static void clear_slot(tsc_client *c, size_t slot)
{
#if TSC_ENABLE_DISCO
    if (c->peers[slot].active)
        tsc_disco_remove_peer(&c->disco, c->peers[slot].public_key);
#endif
    tsc_wg_peer_remove(&c->wireguard, slot);
    memset(&c->peers[slot], 0, sizeof(c->peers[slot]));
}

static int prepare_slot(tsc_client *c, size_t slot, const tsc_control_peer *p, int initiate)
{
    const tsc_control_map *map = tsc_control_get_map(&c->control);
    size_t i = (size_t)(p - map->peers);
    tsc_peer_history *h = c->directory->history[i];
    if (!h) {
        h = calloc(1, sizeof(*h));
        if (!h) return TSC_ERR_SPACE;
        memcpy(h->key, p->public_key, 32);
        memcpy(h->ipv4, p->ipv4, 4);
        c->directory->history[i] = h;
        ++c->history_count;
    }
    int r = set_wg_peer(c, slot, p);
    if (r) return r;
    fill_peer(&c->peers[slot], p);
    c->peers[slot].history = h;
    c->peers[slot].initiate_pending = (unsigned)initiate;
    c->peers[slot].last_used_ms = wg_now(c);
    memcpy(c->wg_peers[slot].greatest_timestamp, h->timestamp, 12);
    c->wg_peers[slot].last_initiation_rx = h->last_initiation_rx;
    c->wg_peers[slot].initiation_received = nonzero(h->timestamp, 12) != 0;
    return TSC_OK;
}

#if TSC_ENABLE_DISCO
static int cache_disco(tsc_client *c, const tsc_control_peer *p);
#endif

static int stage_peer(tsc_client *c, const tsc_control_peer *p, int initiate, size_t *out)
{
    if (!p || !p->has_ipv4) return TSC_ERR_ARGUMENT;
    size_t slot = peer_by_key(c, p->public_key);
    if (slot < c->wireguard.peer_capacity) {
        *out = slot;
        return TSC_OK;
    }
    slot = c->session_capacity;
    if (initiate) {
        for (size_t i = 0; i < c->session_capacity; ++i)
            if (!c->peers[i].active) { slot = i; break; }
    }
    if (c->peers[slot].active) return TSC_AGAIN;
    if (slot == c->session_capacity) ++c->probe_generation;
    *out = slot;
    int rc = prepare_slot(c, slot, p, initiate);
#if TSC_ENABLE_DISCO
    /* Both outbound traffic and an explicit endpoint may open a session
     * for a cold peer. Inbound requests wait for authentication. */
    if (rc == TSC_OK && initiate) {
        rc = cache_disco(c, p);
        if (rc != TSC_OK) clear_slot(c, slot);
    }
#endif
    return rc;
}

static tsc_wg_peer *cached_resolve(void *user, tsc_wg *device, const uint8_t key[32])
{
    tsc_client *c = user;
    if (device != &c->wireguard || !c->allow_traffic) return NULL;
    const tsc_control_peer *p = mapped_key(c, key);
    if (!p) return NULL;
    size_t slot;
    return stage_peer(c, p, 0, &slot) == TSC_OK ? &c->wg_peers[slot] : NULL;
}
#if TSC_ENABLE_DISCO
static int cache_disco(tsc_client *c, const tsc_control_peer *p)
{
    if (!nonzero(p->disco_key, 32) || !find_peer(c->directory->discos,
        c->directory->disco_count, offsetof(tsc_control_peer, disco_key), p->disco_key, 32)) {
        tsc_disco_remove_peer(&c->disco, p->public_key);
        return TSC_OK;
    }
    tsc_endpoint *endpoints = NULL;
    size_t count = 0;
    if (p->endpoint_count) {
        if (p->endpoint_count > SIZE_MAX / sizeof(*endpoints)) return TSC_ERR_SPACE;
        endpoints = malloc(p->endpoint_count * sizeof(*endpoints));
        if (!endpoints) return TSC_ERR_SPACE;
    }
    for (size_t i = 0; i < p->endpoint_count; ++i) {
        tsc_endpoint ep = tsc_control_endpoint_load(&p->endpoints[i]);
        if (valid_endpoint(&ep)) endpoints[count++] = ep;
    }
    int rc = tsc_disco_set_peer(&c->disco, p->public_key, p->disco_key, endpoints, count);
    free(endpoints);
    return rc;
}
static void clear_temporary_disco(tsc_client *c)
{
    if (nonzero(c->temporary_disco_key, 32) && peer_by_key(c, c->temporary_disco_key) == c->wireguard.peer_capacity)
        tsc_disco_remove_peer(&c->disco, c->temporary_disco_key);
    memset(c->temporary_disco_key, 0, sizeof(c->temporary_disco_key));
}
static int cached_discovery(tsc_client *c, const tsc_endpoint *source,
    const uint8_t *relay, const uint8_t *packet, size_t length)
{
    if (length < 62) return TSC_ERR_PROTOCOL;
    const tsc_control_peer *p = find_peer(c->directory->discos, c->directory->disco_count,
        offsetof(tsc_control_peer, disco_key), packet + 6, 32);
    if (!p || (relay && memcmp(relay, p->public_key, 32))) return TSC_ERR_PROTOCOL;
    int temporary = peer_by_key(c, p->public_key) == c->wireguard.peer_capacity;
    if (temporary && memcmp(c->temporary_disco_key, p->public_key, 32)) clear_temporary_disco(c);
    int present = 0;
    for (size_t i = 0; i < c->disco.count; ++i)
        if (c->disco.peers[i].active && !memcmp(c->disco.peers[i].node_key, p->public_key, 32))
            present = 1;
    if (!present) {
        int r = cache_disco(c, p);
        if (r) return r;
    }
    if (temporary) memcpy(c->temporary_disco_key, p->public_key, 32);
    int rc = source ? tsc_disco_receive(&c->disco, source, packet, length) :
        tsc_disco_receive_relay(&c->disco, relay, packet, length);
    if (temporary && rc < 0) clear_temporary_disco(c);
    return rc;
}
#endif
static size_t promote_peer(tsc_client *c)
{
    size_t slot = 0;
    for (size_t i = 0; i < c->session_capacity; ++i) {
        if (!c->peers[i].active) { slot = i; break; }
        if (c->peers[i].last_used_ms < c->peers[slot].last_used_ms) slot = i;
    }
    clear_slot(c, slot);
    c->wg_peers[slot] = c->wg_peers[c->session_capacity];
    c->peers[slot] = c->peers[c->session_capacity];
    tsc_wg_peer_remove(&c->wireguard, c->session_capacity);
    memset(&c->peers[c->session_capacity], 0, sizeof(c->peers[c->session_capacity]));
#if TSC_ENABLE_DISCO
    const tsc_control_peer *p = mapped_key(c, c->peers[slot].public_key);
    if (p) (void)cache_disco(c, p);
#endif
    return slot;
}
static void recover_transport(tsc_client *c, const tsc_endpoint *source, const uint8_t *relay)
{
    const tsc_control_peer *p = NULL;
    if (relay) p = mapped_key(c, relay);
    else if (source && valid_endpoint(source) && c->directory->route_count) {
        tsc_control_endpoint address;
        tsc_control_endpoint_store(&address, source);
        endpoint_route needle = {NULL, &address};
        const endpoint_route *routes = c->directory->routes;
        size_t lo = 0, hi = c->directory->route_count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (by_endpoint(routes + mid, &needle) < 0) lo = mid + 1;
            else hi = mid;
        }
        if (lo < c->directory->route_count && !by_endpoint(routes + lo, &needle))
            p = routes[lo].peer;
    }
    if (!p || !p->has_ipv4 || peer_by_key(c, p->public_key) != c->wireguard.peer_capacity) return;
    /* Unauthenticated transport may trigger recovery, but cannot occupy
     * an established slot. Throttle by the single spare handshake. */
    size_t spare = c->session_capacity;
    if (c->peers[spare].active) return;
    ++c->probe_generation;
    (void)prepare_slot(c, spare, p, 1);
}

static int apply_map(tsc_client *client)
{
    const tsc_control_map *map = tsc_control_get_map(&client->control);
    uint8_t policy_digest[32];
    int rc;
    client->allow_traffic = 0;
    if (!map || !map->has_ipv4 || !nonzero(map->ipv4, 4)) return TSC_ERR_PROTOCOL;
    rc = tsc_policy_digest(&map->policy, policy_digest);
    if (rc != TSC_OK) return rc;
    rc = directory_build(client, map);
    if (rc != TSC_OK) return rc;
#if TSC_ENABLE_DISCO
    clear_temporary_disco(client);
    /* Release retired discovery keys before another mapped node can
     * claim one, independently of the session ordering. */
    for (size_t i = 0; i < client->disco.count; ++i) {
        const tsc_disco_peer *peer = &client->disco.peers[i];
        if (!peer->active) continue;
        const tsc_control_peer *p = mapped_key(client, peer->node_key);
        if (!p || memcmp(p->disco_key, peer->disco_key, 32))
            tsc_disco_remove_peer(&client->disco, peer->node_key);
    }
#endif
    for (size_t i = 0; i < client->wireguard.peer_capacity; ++i) {
        tsc_client_peer *slot = &client->peers[i];
        if (!slot->active) continue;
        const tsc_control_peer *p = mapped_key(client, slot->public_key);
        if (!p || !p->has_ipv4) {
            clear_slot(client, i);
            continue;
        }
        fill_peer(slot, p);
        rc = tsc_wg_peer_set_hybrid(&client->wireguard, i, TSC_ENABLE_HYBRID && p->hybrid);
        if (rc != TSC_OK) return rc;
#if TSC_ENABLE_DISCO
        rc = cache_disco(client, p);
        if (rc != TSC_OK) return rc;
#endif
    }
    /* A sole remote can have an old session after this listener restarts.
     * Larger maps recover on traffic rather than starting handshakes for
     * every mapped identity. */
    if (map->peer_count == 1 && map->peers[0].has_ipv4 &&
        peer_by_key(client, map->peers[0].public_key) == client->wireguard.peer_capacity) {
        rc = prepare_slot(client, 0, &map->peers[0], 1);
        if (rc != TSC_OK) return rc;
#if TSC_ENABLE_DISCO
        rc = cache_disco(client, &map->peers[0]);
        if (rc != TSC_OK) return rc;
#endif
    }
    if (memcmp(client->policy_digest, policy_digest, 32) != 0 ||
        memcmp(client->ipv4, map->ipv4, 4) != 0) {
        clear_flows(client);
        memcpy(client->policy_digest, policy_digest, 32);
    }
    memcpy(client->ipv4, map->ipv4, 4);
    client->map_generation = map->generation;
    client->joined = 1;
    client->allow_traffic = 1;
    return TSC_OK;
}

static void invalidate_dataplane(tsc_client *client)
{
    client->allow_traffic = 0;
#if TSC_ENABLE_DISCO
    clear_temporary_disco(client);
#endif
    clear_flows(client);
    for (size_t i = 0; i < client->wireguard.peer_capacity; ++i) clear_slot(client, i);
}

static int install_map(tsc_client *client)
{
    int rc = apply_map(client);
    if (rc != TSC_OK) invalidate_dataplane(client);
    return rc;
}

static int current_map(tsc_client *client)
{
    const tsc_control_map *map;
    int rc;
    if (!client->joined || !client->allow_traffic) return TSC_AGAIN;
    rc = tsc_control_expire(&client->control);
    if (rc != TSC_OK) {
        invalidate_dataplane(client);
        return rc;
    }
    map = tsc_control_get_map(&client->control);
    if (!map) {
        invalidate_dataplane(client);
        return TSC_ERR_PROTOCOL;
    }
    if (map->generation != client->map_generation) return install_map(client);
    return TSC_OK;
}

int tsc_client_set_peer_endpoint(tsc_client *client, const uint8_t node_key[32],
                                  const tsc_endpoint *endpoint)
{
    if (!client || !client->initialized || !node_key || !valid_endpoint(endpoint))
        return TSC_ERR_ARGUMENT;
    int rc = current_map(client);
    if (rc != TSC_OK) return rc;
    size_t slot;
    rc = stage_peer(client, mapped_key(client, node_key), 1, &slot);
    if (rc != TSC_OK) return rc;
#if TSC_ENABLE_DISCO
    tsc_disco_touch(&client->disco, client->peers[slot].public_key);
#endif
    set_endpoint(client, slot, endpoint);
    return TSC_OK;
}

int tsc_client_join(tsc_client *client)
{
    int rc;
    if (!client || !client->initialized) return TSC_ERR_ARGUMENT;
    client->allow_traffic = 0;
    client->joined = 0;
    if (client->control.implementation) tsc_control_close(&client->control);
    rc = tsc_control_join(&client->control, &client->control_config);
    if (rc != TSC_OK) return rc;
    return install_map(client);
}

static int refresh_failed(tsc_client *client, int rc)
{
    if (client->control_config.max_stale_ms &&
        (rc == TSC_ERR_IO || rc == TSC_ERR_TIMEOUT || rc == TSC_ERR_SPACE))
        (void)current_map(client); /* Enforce expiry even during an outage. */
    else
        invalidate_dataplane(client);
    return rc;
}

int tsc_client_rejoin(tsc_client *client)
{
    if (!client || !client->initialized || !client->joined)
        return TSC_ERR_ARGUMENT;
    int rc = tsc_control_reconnect(&client->control, client->control_config.auth_key);
    if (rc != TSC_OK) return refresh_failed(client, rc);
    return install_map(client);
}

int tsc_client_refresh_map(tsc_client *client)
{
    int rc;
    if (!client || !client->initialized || !client->joined)
        return TSC_ERR_ARGUMENT;
    rc = tsc_control_poll(&client->control);
    if (rc != TSC_OK) {
        return refresh_failed(client, rc);
    }
    return install_map(client);
}

int tsc_client_maintain(tsc_client *client, uint32_t max_age_ms)
{
    int rc;
    if (!client || !client->initialized || !client->joined || !max_age_ms)
        return TSC_ERR_ARGUMENT;
    rc = tsc_control_maintain(&client->control, max_age_ms);
    if (rc != TSC_OK) {
        return refresh_failed(client, rc);
    }
    if (!client->allow_traffic) return install_map(client);
    return current_map(client);
}

int tsc_client_set_endpoints(tsc_client *client, const tsc_endpoint *endpoints,
                               size_t count)
{
    return tsc_client_set_endpoints_typed(client, endpoints, NULL, count);
}
int tsc_client_set_endpoints_typed(tsc_client *client, const tsc_endpoint *endpoints,
                                  const uint8_t *types, size_t count)
{
    if (!client || !client->initialized) return TSC_ERR_ARGUMENT;
    return update_local_endpoints(client, endpoints, types, count);
}

void tsc_client_close(tsc_client *client)
{
    if (!client) return;
    if (client->initialized) {
#if TSC_APP_UDP
        for (size_t i = 0; i < client->udp_count; ++i)
            memset(client->udp_ports[i], 0, sizeof(*client->udp_ports[i]));
        free(client->udp_ports);
#endif
        clear_flows(client);
        free(client->endpoints);
        free(client->endpoint_types);
        tsc_control_close(&client->control);
#if TSC_ENABLE_DISCO
        tsc_disco_clear(&client->disco);
#endif
        tsc_wg_destroy(&client->wireguard);
        free(client->wg_peers);
        free(client->peers);
        directory_free(client->directory);
    }
    tsc_crypto_zero(client, sizeof(*client));
}

int tsc_client_address(const tsc_client *client, tsc_endpoint *address)
{
    if (!client || !address || !client->initialized) return TSC_ERR_ARGUMENT;
    if (!client->joined) return TSC_AGAIN;
    memset(address, 0, sizeof(*address));
    address->family = TSC_AF_IPV4;
    memcpy(address->address, client->ipv4, 4);
    return TSC_OK;
}

const char *tsc_client_last_error(const tsc_client *client)
{
    return client ? tsc_control_last_error(&client->control) : "invalid client";
}

static int transmit_current(tsc_client *client, size_t peer_index,
                            const void *packet, size_t length)
{
    tsc_client_peer *peer = &client->peers[peer_index];
    size_t i;
    int success = 0, rc, last = TSC_AGAIN;
    if (!peer->active) return TSC_AGAIN;
#if TSC_ENABLE_DISCO
    {
        tsc_endpoint endpoint;
        if (tsc_disco_endpoint(&client->disco, peer->public_key, &endpoint) == TSC_OK) {
            peer->endpoint = endpoint;
            peer->has_endpoint = 1;
            peer->endpoint_millis = wg_now(client);
        }
    }
#endif
    if (peer->has_endpoint && wg_now(client) - peer->endpoint_millis > 30000u)
        peer->has_endpoint = 0;
    if (peer->has_endpoint) {
        rc = client->platform.udp_send(client->platform.user, &peer->endpoint,
                                        packet, length);
        if (rc == TSC_OK) return rc;
        last = rc;
        peer->has_endpoint = 0;
    }
    const tsc_control_peer *mapped = mapped_key(client, peer->public_key);
    if (!mapped) return TSC_AGAIN;
    for (i = 0; i < mapped->endpoint_count; ++i) {
        tsc_endpoint ep = tsc_control_endpoint_load(&mapped->endpoints[i]);
        if (!valid_endpoint(&ep)) continue;
        rc = client->platform.udp_send(client->platform.user, &ep, packet, length);
        if (rc == TSC_OK) success = 1;
        else last = rc;
    }
    if (client->relay_send) {
        rc = client->relay_send(client->relay_user, peer->public_key,
                                 packet, length);
        if (rc == TSC_OK) success = 1;
        else last = rc;
    }
    return success ? TSC_OK : last;
}

static int transmit(tsc_client *client, size_t peer_index,
                    const void *packet, size_t length)
{
    int rc = current_map(client);
    if (rc != TSC_OK) return rc;
    return transmit_current(client, peer_index, packet, length);
}

/* Checks the IPv4 envelope before source routing or calling an optional stack.
 * Fragments cannot safely be checked against transport policies, so reject. */
static int ipv4_envelope(const uint8_t *packet, size_t length, size_t *actual)
{
    size_t header, total, i;
    uint32_t sum = 0;
    if (!packet || length < 20 || packet[0] >> 4 != 4) return TSC_ERR_PROTOCOL;
    header = (packet[0] & 15u) * 4u;
    total = ((size_t)packet[2] << 8) | packet[3];
    if (header < 20 || header > length || total < header || total > length ||
        total > TSC_MTU || (packet[6] & 0xbfu) || packet[7])
        return TSC_ERR_PROTOCOL;
    for (i = 0; i < header; i += 2)
        sum += ((uint32_t)packet[i] << 8) | packet[i + 1];
    while (sum >> 16) sum = (sum & 65535u) + (sum >> 16);
    if (sum != 65535u) return TSC_ERR_PROTOCOL;
    *actual = total;
    return TSC_OK;
}

static int transport_valid(const uint8_t *packet, size_t length)
{
    size_t header = (packet[0] & 15u) * 4u;
    const uint8_t *transport = packet + header;
    size_t count = length - header, i;
    uint32_t sum = 0;
    if (packet[9] == 17) {
        if (count < 8u || (((size_t)transport[4] << 8) | transport[5]) != count)
            return 0;
        if (!transport[6] && !transport[7]) return 1; /* IPv4 optional checksum. */
    } else if (packet[9] == 6) {
        if (count < 20u || (transport[12] >> 4) < 5u ||
            (size_t)(transport[12] >> 4) * 4u > count) return 0;
    } else if (packet[9] == 132) {
        /* SCTP requires its own CRC32c validation and association state; no
         * SCTP backend is included. Do not interpret it as a portless IP flow. */
        return 0;
    } else if (packet[9] != 1) return 1;
    if (packet[9] == 1) {
        if (count < 4u) return 0;
    } else {
        for (i = 12; i < 20; i += 2)
            sum += ((uint32_t)packet[i] << 8) | packet[i + 1];
        sum += packet[9] + (uint32_t)count;
    }
    for (i = 0; i + 1 < count; i += 2)
        sum += ((uint32_t)transport[i] << 8) | transport[i + 1];
    if (i < count) sum += (uint32_t)transport[i] << 8;
    while (sum >> 16) sum = (sum & 65535u) + (sum >> 16);
    return sum == 65535u;
}

/* Only validated TCP/UDP packets reach this function. A new outbound tuple
 * is reserved off-index; a failed transmit must grant no reply permission. */
static tsc_client_flow *find_flow(tsc_client *client, const uint8_t *packet, int reply)
{
    size_t header = (packet[0] & 15u) * 4u;
    const uint8_t *local = packet + header + (reply ? 2 : 0);
    const uint8_t *remote = packet + header + (reply ? 0 : 2);
    tsc_client_flow key = {0}, *flow;
    key.protocol = packet[9];
    key.local_port = (uint16_t)(((uint16_t)local[0] << 8) | local[1]);
    key.remote_port = (uint16_t)(((uint16_t)remote[0] << 8) | remote[1]);
    memcpy(key.remote, packet + (reply ? 12 : 16), 4);
    expire_flows(client, wg_now(client));
    if (client->flow_count) {
        size_t bucket = flow_hash(&key, client->flow_capacity);
        for (flow = client->flows[bucket]; flow; flow = flow->chain)
            if (flow->protocol == key.protocol && flow->local_port == key.local_port &&
                flow->remote_port == key.remote_port && !memcmp(flow->remote, key.remote, 4))
                return flow;
    }
    if (reply) return NULL;
    flow = malloc(sizeof(*flow));
    if (!flow) return NULL;
    if (client->flow_count == client->flow_capacity &&
        resize_flows(client, client->flow_capacity ? client->flow_capacity * 2 : 4) != TSC_OK) {
        free(flow);
        return NULL;
    }
    *flow = key;
    return flow;
}

static void refresh_flow(tsc_client *client, tsc_client_flow *flow)
{
    size_t q = flow->protocol == 17;
    if (flow->expires_ms) {
        unlink_idle(client, flow);
    } else {
        size_t bucket = flow_hash(flow, client->flow_capacity);
        flow->chain = client->flows[bucket];
        client->flows[bucket] = flow;
        ++client->flow_count;
    }
    flow->expires_ms = wg_now(client) + (q ? 30000u : 120000u);
    flow->older = client->newest[q];
    flow->newer = NULL;
    if (flow->older) flow->older->newer = flow;
    else client->oldest[q] = flow;
    client->newest[q] = flow;
}

static int reply_flow(tsc_client *client, const uint8_t *packet)
{
    size_t header = (packet[0] & 15u) * 4u;
    tsc_client_flow *flow;
    if (packet[9] != 6 && packet[9] != 17) return 0;
    /* A reverse TCP opening SYN must acknowledge our prior initiation. */
    if (packet[9] == 6 && (packet[header + 13] & 2u) &&
        !(packet[header + 13] & 16u)) return 0;
    flow = find_flow(client, packet, 1);
    if (!flow) return 0;
    refresh_flow(client, flow);
    return 1;
}

#if TSC_APP_UDP
/* Keep the bind table sorted. Delivery needs one binary search, and opening
 * consecutive ephemeral ports normally just appends a pointer. */
static size_t port_index(const tsc_client *client, uint16_t port)
{
    size_t lo = 0, hi = client->udp_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (client->udp_ports[mid]->port < port) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
#endif

static int deliver(tsc_client *client, size_t peer_index,
                     const uint8_t *packet, size_t length)
{
    size_t actual;
    int rc = ipv4_envelope(packet, length, &actual);
    const tsc_control_map *map;
    if (rc != TSC_OK) return rc;
    if (!transport_valid(packet, actual)) return TSC_ERR_PROTOCOL;
    if (!client->peers[peer_index].has_ipv4 ||
        memcmp(packet + 12, client->peers[peer_index].ipv4, 4) != 0 ||
        memcmp(packet + 16, client->ipv4, 4) != 0) return TSC_ERR_PROTOCOL;
    map = tsc_control_get_map(&client->control);
    if (!map) return TSC_AGAIN;
    {
        size_t header = (packet[0] & 15u) * 4u;
        uint16_t port = 0;
        if (packet[9] == 6 || packet[9] == 17) {
            if (actual < header + 4u) return TSC_ERR_PROTOCOL;
            port = (uint16_t)(((uint16_t)packet[header + 2] << 8) |
                              packet[header + 3]);
        }
        if (!tsc_policy_allows(&map->policy, 4, packet + 12, packet + 16,
                                packet[9], port) &&
            !reply_flow(client, packet)) return TSC_AGAIN;
    }
#if TSC_APP_UDP
    if (packet[9] == 17) {
        tsc_udp_packet_view view;
        size_t i;
        rc = tsc_packet_udp_decode(packet, actual, &view);
        if (rc != TSC_OK) return rc;
        i = port_index(client, view.dst_port);
        if (i < client->udp_count && client->udp_ports[i]->port == view.dst_port) {
            tsc_udp *socket = client->udp_ports[i];
            if (socket->receive) {
                tsc_endpoint from = {0};
                from.family = TSC_AF_IPV4;
                from.port = view.src_port;
                memcpy(from.address, view.src, 4);
                socket->receive(socket->user, socket, &from, view.payload, view.length);
            }
            return TSC_OK;
        }
    }
#endif
    if (client->ip_receive) client->ip_receive(client->ip_user, packet, actual);
    return TSC_OK;
}

static int receive_wireguard(tsc_client *client, const tsc_endpoint *source,
                               const uint8_t *relay_key,
                               const void *packet, size_t length)
{
    tsc_wg_event event;
    int rc = current_map(client);
    if (rc != TSC_OK) return rc;
    unsigned probe_generation = client->probe_generation;
    rc = tsc_wg_receive(&client->wireguard, packet, length,
                            client->inner_buffer, sizeof(client->inner_buffer),
                            &event);
    if (rc != TSC_OK) {
        if (probe_generation != client->probe_generation) clear_slot(client, client->session_capacity);
        if (length >= TSC_WG_OVERHEAD && ((const uint8_t *)packet)[0] == 4)
            recover_transport(client, source, relay_key);
        return rc;
    }
    if (event.authenticated) {
        if (event.peer_index >= client->wireguard.peer_capacity ||
            !client->peers[event.peer_index].active) return TSC_ERR_PROTOCOL;
        remember_handshake(client, event.peer_index);
        if (relay_key && memcmp(relay_key, client->peers[event.peer_index].public_key, 32)) {
            if (probe_generation != client->probe_generation)
                clear_slot(client, client->session_capacity);
            return TSC_ERR_PROTOCOL;
        }
        if (event.peer_index == client->session_capacity) event.peer_index = promote_peer(client);
        client->peers[event.peer_index].last_used_ms = wg_now(client);
        client->peers[event.peer_index].initiate_pending = 0;
#if TSC_ENABLE_DISCO
        tsc_disco_touch(&client->disco, client->peers[event.peer_index].public_key);
#endif
        if (source && valid_endpoint(source)) {
            client->peers[event.peer_index].endpoint = *source;
            client->peers[event.peer_index].has_endpoint = 1;
            client->peers[event.peer_index].endpoint_millis = wg_now(client);
        }
    }
    if (event.kind == TSC_WG_EVENT_TX) {
        if (source)
            return client->platform.udp_send(client->platform.user, source,
                                              client->inner_buffer,event.length);
        if (relay_key && client->relay_send)
            return client->relay_send(client->relay_user, relay_key,
                                       client->inner_buffer, event.length);
        return TSC_AGAIN;
    }
    if (event.kind == TSC_WG_EVENT_RX)
        return deliver(client, event.peer_index, client->inner_buffer,
                         event.length);
    return TSC_OK;
}

int tsc_client_receive_relay(tsc_client *client, const uint8_t node_key[32],
                              const void *packet, size_t length)
{
    int rc;
    if (!client || !client->initialized || !node_key || (!packet && length) ||
        length > TSC_MAX_DATAGRAM_SIZE) return TSC_ERR_ARGUMENT;
    rc = current_map(client);
    if (rc != TSC_OK) return rc;
    if (!mapped_key(client, node_key)) return TSC_ERR_PROTOCOL;
#if TSC_ENABLE_DISCO
    if (tsc_disco_is_packet(packet, length)) {
        return cached_discovery(client, NULL, node_key, packet, length);
    }
#endif
    return receive_wireguard(client, NULL, node_key, packet, length);
}

int tsc_client_poll(tsc_client *client)
{
    size_t i, length;
    unsigned budget;
    tsc_endpoint source;
    int rc, activity = 0;
    if (!client || !client->initialized) return TSC_ERR_ARGUMENT;
    rc = current_map(client);
    if (rc != TSC_OK) return rc;
    expire_flows(client, wg_now(client));
    for (budget = 0; budget < TSC_CLIENT_RECEIVE_BUDGET; ++budget) {
        rc = client->platform.udp_receive(client->platform.user, &source,
                  client->receive_buffer, sizeof(client->receive_buffer),&length);
        if (rc == TSC_AGAIN) break;
        if (rc == TSC_ERR_TRUNCATED) continue;
        if (rc != TSC_OK) return rc;
        rc = current_map(client);
        if (rc != TSC_OK) return rc;
        activity = 1;
#if TSC_ENABLE_DISCO
        if (tsc_disco_is_packet(client->receive_buffer, length)) {
            (void)cached_discovery(client, &source, NULL, client->receive_buffer, length);
            continue;
        }
#endif
        /* Unauthenticated network input may be malformed, duplicated, or for
         * another protocol. Drop it without stopping application polling. */
        rc = receive_wireguard(client, &source, NULL,
                                 client->receive_buffer, length);
        if (!client->allow_traffic) return rc;
    }
    for (i = 0; i < client->wireguard.peer_capacity; ++i) {
        if (!client->peers[i].active) continue;
        /* Only mapped identities are eligible to start a handshake. */
        if (client->peers[i].initiate_pending &&
            (client->peers[i].candidate_count || client->peers[i].has_endpoint ||
             client->relay_send)) {
            rc = tsc_wg_start(&client->wireguard, i, client->send_buffer,
                               sizeof(client->send_buffer), &length);
            if (rc == TSC_OK || rc == TSC_AGAIN)
                client->peers[i].initiate_pending = 0;
        } else {
            rc = tsc_wg_tick(&client->wireguard, i, client->send_buffer,
                              sizeof(client->send_buffer), &length);
        }
        if (rc == TSC_AGAIN) continue;
        if (rc != TSC_OK) return rc;
        if (length) {
            rc = transmit(client, i, client->send_buffer, length);
            if (rc < 0) return rc;
            activity = 1;
        }
    }
    if (client->peers[client->session_capacity].active &&
        wg_now(client) - client->peers[client->session_capacity].last_used_ms > 10000)
        clear_slot(client, client->session_capacity);
#if TSC_ENABLE_DISCO
    rc = tsc_disco_tick(&client->disco);
    if (rc < 0 && rc != TSC_ERR_PROTOCOL) return rc;
#endif
    return activity ? TSC_OK : TSC_AGAIN;
}

void tsc_client_set_ip_handler(tsc_client *client, tsc_ip_receive_fn receive,
                                void *user)
{
    if (!client || !client->initialized) return;
    client->ip_receive = receive;
    client->ip_user = user;
}

int tsc_client_send_ip(tsc_client *client, const void *packet, size_t length)
{
    const uint8_t *bytes = packet;
    size_t i, actual, written;
    int rc;
    if (!client || !client->initialized || !packet) return TSC_ERR_ARGUMENT;
    rc = current_map(client);
    if (rc != TSC_OK) return rc;
    rc = ipv4_envelope(bytes, length, &actual);
    if (rc != TSC_OK || actual != length || !transport_valid(bytes, length))
        return TSC_ERR_PROTOCOL;
    if (memcmp(bytes + 12, client->ipv4, 4) != 0) return TSC_ERR_ARGUMENT;
    for (i = 0; i < client->wireguard.peer_capacity; ++i)
        if (client->peers[i].active && client->peers[i].has_ipv4 &&
            memcmp(bytes + 16, client->peers[i].ipv4, 4) == 0) break;
    if (i == client->wireguard.peer_capacity) {
        const tsc_control_peer *peer = find_peer(client->directory->addresses,
            client->directory->address_count, offsetof(tsc_control_peer, ipv4), bytes + 16, 4);
        if (!peer) return TSC_AGAIN;
        rc = stage_peer(client, peer, 1, &i);
        if (rc != TSC_OK) return rc;
    }
#if TSC_ENABLE_DISCO
    tsc_disco_touch(&client->disco, client->peers[i].public_key);
#endif
    if (i != client->session_capacity) client->peers[i].last_used_ms = wg_now(client);
    rc = tsc_wg_encrypt(&client->wireguard, i, packet, length,
                         client->send_buffer, sizeof(client->send_buffer),
                         &written);
    if (rc == TSC_AGAIN || rc == TSC_WG_ERR_EXPIRED) {
        rc = tsc_wg_start(&client->wireguard, i, client->send_buffer,
                           sizeof(client->send_buffer), &written);
        if (rc != TSC_OK && rc != TSC_AGAIN) return rc;
        if (written) {
            rc = transmit(client, i, client->send_buffer, written);
            if (rc < 0) return rc;
        }
        return TSC_AGAIN;
    }
    if (rc != TSC_OK) return rc;
    /* Map expiry can revoke flows. Revalidate before borrowing a flow
     * pointer, then keep the map stable through the synchronous send. */
    rc = current_map(client);
    if (rc != TSC_OK) return rc;
    tsc_client_flow *flow = NULL;
    if (bytes[9] == 6 || bytes[9] == 17) {
        flow = find_flow(client, bytes, 0);
        if (!flow) return TSC_ERR_SPACE;
    }
    rc = transmit_current(client, i, client->send_buffer, written);
    if (flow) {
        if (rc == TSC_OK) refresh_flow(client, flow);
        else if (!flow->expires_ms) {
            free(flow);
            if (!client->flow_count) (void)resize_flows(client, 0);
        }
    }
    return rc;
}

#if TSC_APP_UDP
static int resize_udp(tsc_client *client, size_t capacity)
{
    if (!capacity) {
        free(client->udp_ports);
        client->udp_ports = NULL;
    } else {
        tsc_udp **ports;
        if (capacity > SIZE_MAX / sizeof(*ports)) return TSC_ERR_SPACE;
        ports = realloc(client->udp_ports, capacity * sizeof(*ports));
        if (!ports) return TSC_ERR_SPACE;
        client->udp_ports = ports;
    }
    client->udp_capacity = capacity;
    return TSC_OK;
}

int tsc_udp_open(tsc_client *client, tsc_udp *socket, uint16_t port,
                  tsc_udp_receive_fn receive, void *user)
{
    size_t i;
    if (!client || !client->initialized || !socket || socket->client)
        return TSC_ERR_ARGUMENT;
    if (port) {
        i = port_index(client, port);
        if (i < client->udp_count && client->udp_ports[i]->port == port)
            return TSC_ERR_ARGUMENT;
    } else {
        uint16_t start = client->next_port;
        for (;;) {
            port = client->next_port++;
            if (client->next_port < 49152) client->next_port = 49152;
            i = port_index(client, port);
            if (i == client->udp_count || client->udp_ports[i]->port != port) break;
            if (client->next_port == start) return TSC_ERR_SPACE;
        }
    }
    if (client->udp_count == client->udp_capacity &&
        resize_udp(client, client->udp_capacity ? client->udp_capacity * 2 : 4) != TSC_OK)
        return TSC_ERR_SPACE;
    memmove(client->udp_ports + i + 1, client->udp_ports + i,
            (client->udp_count - i) * sizeof(*client->udp_ports));
    socket->client = client;
    socket->port = port;
    socket->receive = receive;
    socket->user = user;
    client->udp_ports[i] = socket;
    ++client->udp_count;
    return TSC_OK;
}

void tsc_udp_close(tsc_udp *socket)
{
    tsc_client *client;
    tsc_client_flow *next;
    size_t i;
    if (!socket || !socket->client) return;
    client = socket->client;
    i = port_index(client, socket->port);
    if (i == client->udp_count || client->udp_ports[i] != socket) return;
    --client->udp_count;
    memmove(client->udp_ports + i, client->udp_ports + i + 1,
            (client->udp_count - i) * sizeof(*client->udp_ports));
    if (!client->udp_count) (void)resize_udp(client, 0);
    else if (client->udp_count == client->udp_capacity / 4)
        (void)resize_udp(client, client->udp_capacity / 2);
    for (tsc_client_flow *f = client->oldest[1]; f; f = next) {
        next = f->newer;
        if (f->local_port == socket->port) remove_flow(client, f);
    }
    memset(socket, 0, sizeof(*socket));
}

int tsc_udp_send(tsc_udp *socket, const tsc_endpoint *destination,
                  const void *payload, size_t length)
{
    tsc_client *client;
    size_t written;
    int rc;
    if (!socket || !socket->client || !destination || !destination->port ||
        (!payload && length)) return TSC_ERR_ARGUMENT;
    client = socket->client;
    if (destination->family != TSC_AF_IPV4) return TSC_ERR_UNSUPPORTED;
    rc = current_map(client);
    if (rc != TSC_OK) return rc;
    if (length > TSC_MTU - 28u) return TSC_ERR_SPACE;
    rc = tsc_packet_udp_encode(client->ipv4, destination->address, socket->port,
               destination->port, payload, length, client->next_identification++,
               client->packet_buffer, sizeof(client->packet_buffer), &written);
    if (rc != TSC_OK) return rc;
    return tsc_client_send_ip(client, client->packet_buffer, written);
}
#endif
#endif /* TSC_ENABLE_CLIENT */
