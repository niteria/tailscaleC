#include "tailscalec/config.h"
#if TSC_ENABLE_CLIENT
#define TEST_SESSIONS 2
#define TEST_NODES 4
#define main baseline_client_main
#include "test_client.c"
#undef main
#include "blake2s.h"

#if TSC_ENABLE_HYBRID
#define INITIATION_SIZE TSC_WG_HYBRID_INITIATION_SIZE
#else
#define INITIATION_SIZE TSC_WG_INITIATION_SIZE
#endif
static uint8_t captured[INITIATION_SIZE];
static int have_capture;

static int capture_send(void *user, const tsc_endpoint *to, const void *packet, size_t length)
{
    adapter *a = user;
    if (!have_capture && a->index == 1 && to->port == 41000 &&
        length == sizeof(captured) && ((const uint8_t *)packet)[0] == 1) {
        memcpy(captured, packet, length); have_capture = 1;
    }
    return send_packet(user, to, packet, length);
}
static int owns(size_t client, const uint8_t key[32])
{
    for (size_t i = 0; i < TEST_SESSIONS; ++i)
        if (clients[client].peers[i].active && !memcmp(clients[client].peers[i].public_key, key, 32)) return 1;
    return 0;
}
static void cache_receive(void *user, const void *packet, size_t length)
{
    size_t index = (size_t)(uintptr_t)user;
    tsc_udp_packet_view view;
    CHECK(tsc_packet_udp_decode(packet, length, &view) == TSC_OK);
    CHECK(view.length == sizeof(payload) - 1 && !memcmp(view.payload, payload, view.length));
    ++received[index];
    if (!index) {
        uint8_t reply[TSC_MTU]; size_t n;
        CHECK(tsc_packet_udp_encode(view.dst, view.src, view.dst_port, view.src_port,
            payload, sizeof(payload) - 1, 2, reply, sizeof(reply), &n) == TSC_OK);
        CHECK(tsc_client_send_ip(&clients[0], reply, n) == TSC_OK);
    }
}
static void pump_all(void)
{
    for (unsigned k = 0; k < 20; ++k) {
        for (unsigned i = 0; i < TEST_NODES; ++i) CHECK(tsc_client_poll(&clients[i]) >= 0);
        net.now += 10;
    }
}
static void echo_from(unsigned index)
{
    unsigned before = received[index];
    uint8_t packet[TSC_MTU]; size_t n;
    CHECK(tsc_packet_udp_encode(clients[index].ipv4, clients[0].ipv4,
        (uint16_t)(49000 + index), 32123, payload, sizeof(payload) - 1,
        1, packet, sizeof(packet), &n) == TSC_OK);
    for (unsigned i = 0; i < 100 && received[index] == before; ++i) {
        CHECK(tsc_client_send_ip(&clients[index], packet, n) >= 0);
        pump_all();
    }
    CHECK(received[index] > before);
}
static void unchanged_after_packet(const uint8_t *packet)
{
    uint8_t keys[TEST_SESSIONS][32], sessions[TEST_SESSIONS][32];
    for (unsigned i = 0; i < TEST_SESSIONS; ++i) {
        memcpy(keys[i], clients[0].peers[i].public_key, 32);
        memcpy(sessions[i], clients[0].wg_peers[i].curr_keypair.sending_key, 32);
    }
    CHECK(send_packet(&net.nodes[1], &net.nodes[0].outer, packet, sizeof(captured)) == TSC_OK);
    CHECK(tsc_client_poll(&clients[0]) >= 0);
    for (unsigned i = 0; i < TEST_SESSIONS; ++i) {
        CHECK(!memcmp(keys[i], clients[0].peers[i].public_key, 32));
        CHECK(!memcmp(sessions[i], clients[0].wg_peers[i].curr_keypair.sending_key, 32));
    }
    CHECK(!clients[0].peers[TEST_SESSIONS].active);
}
static void large_directory(void)
{
    const size_t count = 100000;
    configure();
    tsc_control_map *map = &net.nodes[0].map;
    tsc_control_peer *peers = calloc(count, sizeof(*peers));
    CHECK(peers);
    peers[count - 1] = map->peers[0];
    free(map->peers);
    map->peers = peers;
    map->peer_capacity = map->peer_count = count;
    for (size_t i = 0; i + 1 < count; ++i) {
        size_t id = i + 256;
        tsc_control_peer *p = &peers[i];
        p->id = id;
        p->has_ipv4 = 1;
        p->ipv4[0] = 100; p->ipv4[1] = (uint8_t)(64 + (id >> 16));
        p->ipv4[2] = (uint8_t)(id >> 8); p->ipv4[3] = (uint8_t)id;
        memcpy(p->public_key, &id, sizeof(id));
        memcpy(p->disco_key, &id, sizeof(id));
    }
    memcpy(peers[0].disco_key, peers[count - 1].disco_key, 32);
    CHECK(tsc_client_join(&clients[0]) == TSC_OK);
    CHECK(!clients[0].history_count);
    CHECK(tsc_client_poll(&clients[0]) >= 0);
    CHECK(!net.nodes[0].tx_count);
    CHECK(tsc_client_join(&clients[1]) == TSC_OK);
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_OK);
    uint8_t packet[TSC_MTU]; size_t n;
    CHECK(tsc_packet_udp_encode(clients[0].ipv4, clients[1].ipv4,
        49000, 32123, payload, sizeof(payload) - 1, 1, packet, sizeof(packet), &n) == TSC_OK);
    CHECK(tsc_client_send_ip(&clients[0], packet, n) == TSC_AGAIN);
    pump();
    CHECK(tsc_client_send_ip(&clients[0], packet, n) == TSC_OK);
    CHECK(owns(0, peers[count - 1].public_key));

    /* Refresh must reject duplicates even at the opposite ends of the map. */
    memcpy(peers[0].ipv4, peers[count - 1].ipv4, 4);
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_ERR_PROTOCOL);
    CHECK(!clients[0].allow_traffic);
    CHECK(!owns(0, peers[count-1].public_key));
    peers[0].ipv4[1] = 67;
    memcpy(peers[0].public_key, peers[count - 1].public_key, 32);
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_ERR_PROTOCOL);
    CHECK(!clients[0].allow_traffic);
    peers[0] = peers[count - 1];
    cleanup();
}
static void setup_cache(void)
{
    have_capture = 0;
    memset(received, 0, sizeof(received));
    memset(&net, 0, sizeof(net)); net.now = 100000;
    for (unsigned i = 0; i < TEST_NODES; ++i) CHECK(tsc_identity_generate(&identities[i]) == TSC_OK);
    for (unsigned i = 0; i < TEST_NODES; ++i) {
        adapter *a = &net.nodes[i];
        a->network = &net; a->index = i;
        a->outer.family = TSC_AF_IPV4; a->outer.address[0] = 127; a->outer.address[3] = 1;
        a->outer.port = (uint16_t)(41000 + i);
        a->map.has_ipv4 = 1; a->map.ipv4[0] = 100; a->map.ipv4[1] = 64;
        a->map.ipv4[3] = (uint8_t)(i + 1); a->map.generation = 1;
        a->map.peers = calloc(TEST_NODES, sizeof(*a->map.peers)); CHECK(a->map.peers);
        for (unsigned j = 0; j < TEST_NODES; ++j) {
            if (j == i || (i && j)) continue;
            tsc_control_peer *p = &a->map.peers[a->map.peer_count++];
            p->id = j + 1; p->has_ipv4 = 1; p->hybrid = TSC_ENABLE_HYBRID;
            memcpy(p->ipv4, a->map.ipv4, 4); p->ipv4[3] = (uint8_t)(j + 1);
            CHECK(tsc_crypto_x25519_public(p->public_key, identities[j].node_private) == TSC_OK);
            CHECK(tsc_crypto_x25519_public(p->disco_key, identities[j].disco_private) == TSC_OK);
            tsc_endpoint endpoint = a->outer; endpoint.port = (uint16_t)(41000 + j);
            p->endpoints = calloc(1, sizeof(*p->endpoints)); CHECK(p->endpoints);
            tsc_control_endpoint_store(&p->endpoints[0], &endpoint); p->endpoint_count = 1;
        }
        if (!i) {
            const char policy[] = "[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":32123,\"Last\":32123}}],\"IPProto\":[17]}]";
            CHECK(tsc_policy_parse_json(&a->map.policy, (const uint8_t *)policy, strlen(policy)) == TSC_OK);
        }
        tsc_client_config config = {
            .identity = &identities[i], .control_url = "http://fake.invalid",
            .hostname = "cache-test", .tai64n_now = timestamp, .clock_user = a,
            .platform = {a, capture_send, receive_packet, now_ms, random_bytes},
            .session_capacity = TEST_SESSIONS
        };
        CHECK(tsc_client_init(&clients[i], &config) == TSC_OK);
        CHECK(clients[i].wireguard.peer_capacity == TEST_SESSIONS + 1);
        CHECK(tsc_client_join(&clients[i]) == TSC_OK);
        tsc_client_set_ip_handler(&clients[i], cache_receive, (void *)(uintptr_t)i);
    }
    CHECK(!clients[0].history_count);
}

static void close_cache(void)
{
    for (unsigned i = 0; i < TEST_NODES; ++i) {
        tsc_client_close(&clients[i]);
        tsc_policy_clear(&net.nodes[i].map.policy);
        for (size_t j = 0; j < net.nodes[i].map.peer_count; ++j)
            free(net.nodes[i].map.peers[j].endpoints);
        free(net.nodes[i].map.peers);
    }
}

#if TSC_ENABLE_DISCO
static void cold_endpoint_discovery(void)
{
    setup_cache();
    const tsc_control_peer *peer = &net.nodes[0].map.peers[1];
    CHECK(!owns(0, peer->public_key));
    CHECK(tsc_client_set_peer_endpoint(&clients[0], peer->public_key,
                                        &net.nodes[2].outer) == TSC_OK);
    CHECK(owns(0, peer->public_key));
    CHECK(clients[0].disco.count == 1);
    CHECK(!memcmp(clients[0].disco.peers[0].node_key, peer->public_key, 32));
    CHECK(tsc_disco_tick(&clients[0].disco) == TSC_OK);
    net.nodes[2].head = net.nodes[2].count = 0; /* Drop the old probe. */
    net.now += 120000;
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_OK);
    CHECK(tsc_disco_tick(&clients[0].disco) == TSC_AGAIN);
    uint8_t packet[TSC_MTU];
    size_t n;
    CHECK(tsc_packet_udp_encode(clients[0].ipv4, clients[2].ipv4, 49000, 32123,
          payload, sizeof(payload)-1, 1, packet, sizeof(packet), &n) == TSC_OK);
    CHECK(tsc_client_send_ip(&clients[0], packet, n) == TSC_AGAIN);
    /* Node 2 has not requested any traffic. Its first authenticated
     * WireGuard initiation must activate local discovery for that peer. */
    CHECK(tsc_disco_tick(&clients[2].disco) == TSC_AGAIN);
    CHECK(tsc_client_poll(&clients[2]) >= 0);
    CHECK(tsc_disco_tick(&clients[0].disco) == TSC_OK);
    net.now += 5000;
    CHECK(tsc_disco_tick(&clients[2].disco) == TSC_OK);
    close_cache();
}
#endif

/* Two outbound initiations before the first response must retain both
 * handshake contexts. A third controller is not part of this exchange. */
static void delayed_responses(void)
{
    setup_cache();
    uint8_t packets[2][TSC_MTU];
    size_t lengths[2];
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(tsc_packet_udp_encode(clients[0].ipv4, clients[i+1].ipv4,
            49000, 32123, payload, sizeof(payload) - 1, 1, packets[i],
            sizeof(packets[i]), &lengths[i]) == TSC_OK);
    }
    for (unsigned i = 0; i < 10; ++i)
        CHECK(tsc_client_send_ip(&clients[0], packets[i%2], lengths[i%2]) == TSC_AGAIN);
    net.now += 250;
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned j = 0; j < 3; ++j) CHECK(tsc_client_poll(&clients[j]) >= 0);
        net.now += 250;
    }
    for (unsigned i = 0; i < 2; ++i)
        CHECK(tsc_client_send_ip(&clients[0], packets[i], lengths[i]) == TSC_OK);

    /* A mapped DERP sender can recover when its old receiver index has
     * gone away and no source UDP address is available. */
    uint8_t stale[TSC_WG_OVERHEAD] = {4};
    const uint8_t *third = net.nodes[0].map.peers[2].public_key;
    CHECK(tsc_client_receive_relay(&clients[0], third, stale, sizeof(stale)) == TSC_WG_ERR_AUTH);
    CHECK(!owns(0, third));
    CHECK(!memcmp(clients[0].peers[TEST_SESSIONS].public_key, third, 32));
    CHECK(tsc_client_poll(&clients[0]) >= 0);
    CHECK(net.nodes[3].count);
    pump_all();
    CHECK(owns(0, third));
    CHECK(clients[0].flow_count == 2);

    /* A cached reverse flow survives session eviction, but cannot follow
     * an address transferred to another identity on the next map. */
    tsc_control_peer *peers = net.nodes[0].map.peers;
    unsigned evicted = owns(0, peers[0].public_key) ? 1u : 0u;
    CHECK(!owns(0, peers[evicted].public_key));
    uint8_t address[4];
    memcpy(address, peers[evicted].ipv4, sizeof(address));
    memcpy(peers[evicted].ipv4, peers[2].ipv4, sizeof(address));
    memcpy(peers[2].ipv4, address, sizeof(address));
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_OK);
    CHECK(clients[0].flow_count == 1);
    CHECK(tsc_client_set_peer_endpoint(&clients[0], peers[evicted].public_key,
                                        &net.nodes[evicted+1].outer) == TSC_OK);
    close_cache();
}

int main(void)
{
#if TSC_ENABLE_DISCO
    cold_endpoint_discovery();
#endif
    large_directory();
    delayed_responses();
    setup_cache();
    echo_from(1); CHECK(have_capture);
    echo_from(2); echo_from(3);
    uint8_t first_key[32];
    CHECK(tsc_crypto_x25519_public(first_key, identities[1].node_private) == TSC_OK);
    CHECK(!owns(0, first_key));

    /* Replaying a valid old initiation cannot replace either cached session. */
    unchanged_after_packet(captured);
    /* Correct MAC1 and decryptable sender identity, but invalid timestamp AEAD:
     * admission must still leave both authenticated sessions untouched. */
    uint8_t forged[sizeof(captured)]; memcpy(forged, captured, sizeof(forged));
    forged[INITIATION_SIZE - 60] ^= 1;
    CHECK(blake2s(forged + INITIATION_SIZE - 32, 16, clients[0].wireguard.label_mac1_key, 32,
                  forged, INITIATION_SIZE - 32) == 0);
    unchanged_after_packet(forged);
    /* Replay protection follows identity, not directory or cache slot order. */
    tsc_control_peer tmp = net.nodes[0].map.peers[0];
    net.nodes[0].map.peers[0] = net.nodes[0].map.peers[2]; net.nodes[0].map.peers[2] = tmp;
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_OK);
    unchanged_after_packet(captured);
    echo_from(1); CHECK(owns(0, first_key));
    echo_from(2); echo_from(3); echo_from(1);

    /* Removing a node from the coordinator revokes both cached and cold use. */
    uint8_t removed[32]; CHECK(tsc_crypto_x25519_public(removed, identities[3].node_private) == TSC_OK);
    size_t keep = 0;
    for (size_t i = 0; i < net.nodes[0].map.peer_count; ++i)
        if (memcmp(net.nodes[0].map.peers[i].public_key, removed, 32))
            net.nodes[0].map.peers[keep++] = net.nodes[0].map.peers[i];
        else free(net.nodes[0].map.peers[i].endpoints);
    net.nodes[0].map.peer_count = keep;
    CHECK(tsc_client_refresh_map(&clients[0]) == TSC_OK);
    CHECK(!owns(0, removed) && clients[0].history_count == 2);
    net.now += 6000;
    size_t server_slot = 0, n;
    while (server_slot < TEST_SESSIONS && !clients[3].peers[server_slot].active) ++server_slot;
    CHECK(server_slot < TEST_SESSIONS);
    uint8_t init[TSC_MAX_DATAGRAM_SIZE];
    CHECK(tsc_wg_start(&clients[3].wireguard, server_slot, init, sizeof(init), &n) == TSC_OK);
    CHECK(send_packet(&net.nodes[3], &net.nodes[0].outer, init, n) == TSC_OK);
    CHECK(tsc_client_poll(&clients[0]) >= 0);
    CHECK(!owns(0, removed));
    close_cache();
    puts("100000 peers, delayed handshakes, relay recovery, eviction, replay and revocation PASS");
    return 0;
}
#else
int main(void) { return 77; }
#endif
