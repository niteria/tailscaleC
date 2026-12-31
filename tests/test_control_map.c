/* White-box tests exercise the complete control map decoder and its
 * transactional failure behavior without a live coordinator. */
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>

/* Exhaust the control decoder's heap at successive allocation sites. Allow
 * cleanup and the rest of the test suite to use the normal allocator. */
static size_t allocations_left = SIZE_MAX;
static int control_heap_available(void) {
  if (allocations_left == SIZE_MAX) return 1;
  if (!allocations_left) return 0;
  --allocations_left;
  return 1;
}
#define malloc(n) (control_heap_available() ? malloc(n) : NULL)
#define calloc(n, size) (control_heap_available() ? calloc(n, size) : NULL)
#define realloc(ptr, n) (control_heap_available() ? realloc(ptr, n) : NULL)
#include "../src/control/control.c"
#undef malloc
#undef calloc
#undef realloc

#define KEY1 "1111111111111111111111111111111111111111111111111111111111111111"
#define KEY2 "2222222222222222222222222222222222222222222222222222222222222222"
#define KEY3 "3333333333333333333333333333333333333333333333333333333333333333"
#define SELF                                                                   \
  "\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1                                 \
  "\",\"Addresses\":[\"100.64.0.10/32\",\"fd7a::a/"                            \
  "128\"],\"MachineAuthorized\":true}"
#define PEER                                                                   \
  "{\"ID\":2,\"Key\":\"nodekey:" KEY2 "\",\"DiscoKey\":\"discokey:" KEY2       \
  "\",\"Addresses\":[\"100.64.0.20/"                                           \
  "32\"],\"Endpoints\":[\"127.0.0.1:1234\",\"[::1]:1234\"],\"Name\":\"peer."   \
  "test.\",\"HomeDERP\":1}"
#define ALLOW                                                                  \
  "[{\"SrcIPs\":[\"100.64.0.20/32\"],\"DstPorts\":[{\"IP\":\"100.64.0.10/"     \
  "32\",\"Ports\":{\"First\":32123,\"Last\":32123}}],\"IPProto\":[17]}]"
static control_impl c;
static void reset(void) {
  map_storage_clear(&c);
  free(c.endpoints);
  free(c.endpoint_types);
  memset(&c, 0, sizeof(c));
  memset(c.node_public, 0x11, 32);
}
static int decode(const char *json) {
  int r = scratch_open(&c);
  if (r) {
    scratch_close(&c);
    return fail(&c, r, "scratch allocation failed");
  }
  tsc_json_project p;
  tsc_json_project_init(&p, NULL, 0);
  stream_begin(&c);
  p.peer_handler = projected_peer;
  p.peer_user = &c;
  for (size_t i = 0, len = strlen(json); i < len && !r; ++i)
    r = tsc_json_project_feed(&p, json + i, 1);
  if (!r) r = tsc_json_project_finish(&p);
  if (!r) r = parse_map(&c, p.output, p.used);
  else fail(&c, r, "projection failed");
  tsc_json_project_clear(&p);
  stream_cleanup(&c);
  scratch_close(&c);
  assert(!c.tokens && !c.request && !c.response);
  return r;
}

static void valid_maps(void) {
  reset();
  assert(decode("{" SELF ",\"PeersChanged\":[" PEER "]}") == TSC_OK);
  assert(c.map.peer_count == 1 && c.map.peers[0].home_derp == 1);
  assert(decode("{" SELF ",\"PeersChanged\":[]}") == TSC_OK);
  assert(c.map.peer_count == 0);
  reset();
  assert(decode("{" SELF ",\"Peers\":[" PEER "],\"PacketFilter\":" ALLOW "}") ==
         TSC_OK);
  assert(c.map.has_ipv4 && c.map.ipv4[3] == 10 && c.map.has_ipv6 &&
         c.map.node_id == 1);
  assert(c.map.peer_count == 1 && c.map.peers[0].ipv4[3] == 20 &&
         c.map.peers[0].home_derp == 1);
#if TSC_ENABLE_IPV6
  assert(c.map.peers[0].endpoint_count == 2);
#else
  assert(c.map.peers[0].endpoint_count == 1);
#endif
  uint8_t src[] = {100, 64, 0, 20}, dst[] = {100, 64, 0, 10};
  assert(tsc_policy_allows(&c.map.policy, 4, src, dst, 17, 32123));
  assert(!tsc_policy_allows(&c.map.policy, 4, src, dst, 17, 32124));
  assert(!tsc_policy_allows(&c.map.policy, 4, src, dst, 6, 32123));
  assert(c.map.generation == 1);
  assert(decode("{" SELF ",\"Peers\":[],\"PacketFilters\":{\"base\":" ALLOW
                "}}") == TSC_OK);
  assert(c.map.peer_count == 0 && c.map.policy.rule_count == 1 &&
         c.map.generation == 2);
  assert(decode("{" SELF ",\"PacketFilters\":{\"first\":" ALLOW
                ",\"second\":" ALLOW "}}") == TSC_OK);
  assert(c.map.policy.rule_count == 2);
  assert(decode("{" SELF ",\"PacketFilter\":[{\"SrcIPs\":[\"cap:unknown\"]}]}") == TSC_OK);
  assert(!c.map.policy.rule_count && c.map.policy.unsupported_rule_count == 1);
  assert(decode("{" SELF ",\"PacketFilter\":" ALLOW
                ",\"PacketFilters\":{\"*\":null}}") == TSC_OK);
  assert(c.map.policy.rule_count == 0);
  assert(decode("{" SELF ",\"PacketFilter\":" ALLOW
                ",\"PacketFilters\":{\"base\":null}}") == TSC_OK);
  assert(c.map.policy.rule_count == 0);
  assert(decode("{" SELF ",\"Peers\":[{\"ID\":2,\"Expired\":true}]}") ==
             TSC_OK &&
         c.map.peer_count == 0);
  assert(
      decode("{" SELF ",\"Peers\":[{\"ID\":2,\"MachineAuthorized\":false}]}") ==
          TSC_OK &&
      c.map.peer_count == 0);
  assert(decode("{" SELF "}") == TSC_OK && c.map.policy.rule_count == 0);
}
static void fail_closed(void) {
  const char *bad[] = {
      "[]",
      "{}",
      "{\"Node\":null}",
      "{" SELF ",\"Peers\":[" PEER "," PEER "]}",
      "{" SELF ",\"Peers\":[" PEER ",{\"ID\":3,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"100.64.0.30/32\"]}]}",
      "{" SELF ",\"Peers\":[" PEER ",{\"ID\":3,\"Key\":\"nodekey:" KEY3
      "\",\"Addresses\":[\"100.64.0.20/32\"]}]}",
      "{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"fd7a::c/128\"]},{\"ID\":3,\"Key\":\"nodekey:" KEY3
      "\",\"Addresses\":[\"fd7a::c/128\"]}]}",
      "{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"100.64.0.10/32\"]}]}",
      "{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"10.0.0.0/24\"]}]}",
      "{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"100.64.0.10/32\"]}}",
      "{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
      "\",\"Addresses\":[\"100.64.0.10/32\"],\"MachineAuthorized\":false}}",
      "{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
      "\",\"Addresses\":[\"100.64.0.10/32\"],\"Expired\":true}}",
      "{" SELF ",\"PacketFilter\":[{\"SrcIPs\":[\"cap:\"]}]}",
      "{" SELF ",\"PacketFilters\":{\"*\":[]}}",
      "{" SELF
      ",\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"UnknownAllow\":true}]}"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    reset();
    assert(decode("{" SELF ",\"Peers\":[" PEER "],\"PacketFilter\":" ALLOW
                  "}") == TSC_OK);
    assert(decode(bad[i]) < 0);
    assert(c.map.peer_count == 0 && c.map.policy.rule_count == 0 && c.error[0]);
  }
}
static void allocation_failures(void) {
  const char json[] = "{" SELF ",\"Peers\":[" PEER "],\"PacketFilter\":" ALLOW
      ",\"DERPMap\":{\"Regions\":{\"5\":{\"RegionID\":5,\"Nodes\":[{\"HostName\":\"derp.test\"}]}}}}";
  for (size_t budget = 0;; ++budget) {
    reset();
    assert(decode(json) == TSC_OK);
    allocations_left = budget;
    int r = decode(json);
    allocations_left = SIZE_MAX;
    if (r == TSC_OK) {
      assert(budget && c.map.peer_count == 1 && c.map.policy.rule_count == 1);
      break;
    }
    assert(r == TSC_ERR_SPACE && !c.map_valid && !c.map.peers && !c.map.policy.rules);
    assert(!c.next_map.peers && !c.next_map.policy.rules && !c.batches[0].data);
#if TSC_ENABLE_DERP
    assert(!c.map.derp_regions && !c.next_map.derp_regions);
#endif
  }
  reset();
}
static void large_directory(void) {
  reset();
  const unsigned peers = 100000;
  size_t capacity = (size_t)peers * 192 + sizeof(SELF) + 32;
  char *json = malloc(capacity);
  assert(json);
  size_t at = (size_t)snprintf(json, capacity, "{" SELF ",\"Peers\":[");
  for (unsigned i = 0; i < peers; ++i) {
    int n = snprintf(json + at, capacity - at,
        "%s{\"ID\":%u,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.%u.%u.%u/32\"]}",
        i ? "," : "", i + 2, i + 2, 65 + i / 65536, i / 256 % 256, i % 256);
    assert(n > 0 && (size_t)n < capacity - at);
    at += (size_t)n;
  }
  at += (size_t)snprintf(json + at, capacity - at, "],\"PacketFilter\":[{\"SrcIPs\":[");
  for (unsigned i = 0; i < peers; ++i) {
    int n = snprintf(json + at, capacity - at, "%s\"100.%u.%u.%u/32\"",
                     i ? "," : "", 65 + i / 65536, i / 256 % 256, i % 256);
    assert(n > 0 && (size_t)n < capacity - at);
    at += (size_t)n;
  }
  const char end[] = "],\"DstPorts\":[{\"IP\":\"100.64.0.10/32\","
                     "\"Ports\":{\"First\":80,\"Last\":80}}]}]}";
  assert(sizeof(end) <= capacity - at);
  memcpy(json + at, end, sizeof(end));
  assert(decode(json) == TSC_OK);
  assert(c.map.peer_count == peers);
  for (unsigned i = 0; i < peers; ++i)
    assert(c.map.peers[i].id == i + 2 && c.map.peers[i].ipv4[3] == i % 256);
  uint8_t outside[] = {100, 66, 134, 160};
  assert(tsc_policy_allows(&c.map.policy, 4, c.map.peers[peers - 1].ipv4, c.map.ipv4, 6, 80));
  assert(!tsc_policy_allows(&c.map.policy, 4, outside, c.map.ipv4, 6, 80));
  free(json);

  /* Keep the installed directory usable while the next response arrives.
   * Discarding an incomplete staging buffer must leave that directory intact. */
  tsc_control_peer *installed = c.map.peers;
  assert(scratch_open(&c) == TSC_OK);
  stream_begin(&c);
  assert(projected_peer(&c, PEER, sizeof(PEER) - 1, 1) == TSC_OK);
  assert(c.batches[0].count == 1 && c.map_valid && c.map.peers == installed);
  stream_cleanup(&c);
  scratch_close(&c);
  assert(c.map_valid && c.map.peer_count == peers && c.map.peers == installed);
  assert(decode("{" SELF ",\"Peers\":[" PEER "," PEER "]}") == TSC_ERR_PROTOCOL);
  assert(!c.map_valid && !c.map.peers && !c.map.policy.rules);
  reset();
}
static void large_named_filter(void) {
  reset();
  char json[2048];
  snprintf(json, sizeof(json), "{" SELF ",\"PacketFilters\":{\"%0512u\":" ALLOW "}}", 0u);
  assert(decode(json) == TSC_OK && c.map.policy.rule_count == 1);
}
static void large_relays(void) {
#if TSC_ENABLE_DERP
  reset();
  size_t capacity = 128 * 1024;
  char *json = malloc(capacity);
  assert(json);
  size_t at = (size_t)snprintf(json, capacity, "{" SELF ",\"DERPMap\":{\"Regions\":{");
  for (unsigned i = 1; i <= 257; ++i) {
    int n = snprintf(json + at, capacity - at,
        "%s\"%u\":{\"RegionID\":%u,\"Nodes\":[", i > 1 ? "," : "", i, i);
    assert(n > 0 && (size_t)n < capacity - at);
    at += (size_t)n;
    for (unsigned j = 0; j < (i == 257 ? 17u : 1u); ++j) {
      n = snprintf(json + at, capacity - at, "%s{\"HostName\":\"relay%u-%u.example.org\"}",
                   j ? "," : "", i, j);
      assert(n > 0 && (size_t)n < capacity - at);
      at += (size_t)n;
    }
    memcpy(json + at, "]}", 2);
    at += 2;
  }
  strcpy(json + at, "}}}");
  assert(decode(json) == TSC_OK);
  assert(c.map.derp_region_count == 257);
  const tsc_control_derp_region *last = &c.map.derp_regions[c.map.derp_region_count - 1];
  assert(last->node_count == 17);
  assert(!strcmp(last->nodes[last->node_count - 1].hostname, "relay257-16.example.org"));
  free(json);
  reset();
#endif
}
static void tailscale_relays(void) {
  reset();
  assert(decode("{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
                "\",\"Addresses\":[\"100.64.0.10/32\"],"
                "\"Name\":\"l310.example.ts.net.\",\"DERP\":\"127.3.3.40:22\"}}") == TSC_OK);
  assert(c.map.home_derp == 22 && !strcmp(c.map.name, "l310.example.ts.net."));
  assert(decode("{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
                "\",\"Addresses\":[\"100.64.0.10/32\"],"
                "\"DERP\":\"192.0.2.1:22\"}}") == TSC_ERR_PROTOCOL);
#if TSC_ENABLE_DERP
  reset();
  assert(decode("{" SELF ",\"DERPMap\":{\"Regions\":{\"22\":{\"RegionID\":22,"
                "\"Nodes\":[{\"HostName\":\"derp22.example.com\",\"IPv4\":\"192.0.2.22\"},"
                "{\"HostName\":\"stun.example.com\",\"STUNOnly\":true,\"STUNPort\":3479},"
                "{\"HostName\":\"relay.example.com\",\"IPv4\":\"none\",\"DERPPort\":8443,\"STUNPort\":-1}]}}}}") == TSC_OK);
  assert(c.map.derp_region_count == 1);
  const tsc_control_derp_region *region = &c.map.derp_regions[0];
  assert(region->id == 22 && region->node_count == 3);
  assert(region->nodes[0].has_ipv4 && region->nodes[0].ipv4[3] == 22 &&
         region->nodes[0].derp_port == 443 && region->nodes[0].stun_port == 3478);
  assert(region->nodes[1].stun_only && region->nodes[1].stun_port == 3479);
  assert(!region->nodes[2].has_ipv4 && region->nodes[2].derp_port == 8443 &&
         region->nodes[2].stun_port == 0);
  assert(decode("{" SELF ",\"DERPMap\":{\"Regions\":{\"22\":{\"RegionID\":22,"
                "\"Nodes\":[{\"HostName\":\"evil\\r\\nHost\"}]}}}}") == TSC_ERR_PROTOCOL);
  assert(decode("{" SELF ",\"DERPMap\":{\"Regions\":{\"22\":{\"RegionID\":22,"
                "\"Nodes\":[{\"HostName\":\"relay.example.com\",\"DERPPort\":65536}]}}}}") == TSC_ERR_PROTOCOL);
  assert(decode("{" SELF ",\"DERPMap\":{\"Regions\":{"
                "\"1\":{\"RegionID\":1,\"Nodes\":[]},"
                "\"2\":{\"RegionID\":1,\"Nodes\":[]}}}}") == TSC_ERR_PROTOCOL);
  assert(decode("{" SELF "}") == TSC_OK && c.map.derp_region_count == 0);
#endif
  reset(); c.config.preferred_derp = 22;
  assert(scratch_open(&c) == TSC_OK);
  writer w = {&c, 0, 0};
  hostinfo(&w, &c);
  assert(!w.error && strstr(c.request, "\"PreferredDERP\":22"));
  scratch_close(&c);
}
static void addresses_and_url(void) {
  uint8_t out[16];
  unsigned family;
  const char *good[] = {
      "0.0.0.0",         "255.255.255.255", "::", "::1", "2001:db8::a",
      "1:2:3:4:5:6:7:8", "::ffff:192.0.2.1"};
  for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
    assert(tsc_control_ip_parse(good[i], out, &family) == TSC_OK);
  const char *bad[] = {"",         "1.2.3",           "1.2.3.256",
                       "1.2.3.4x", "1::2::3",         ":::1",
                       "1:",       "1:2:3:4:5:6:7",   "1:2:3:4:5:6:7:8:9",
                       "00001::",  "::ffff:999.2.3.4"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    assert(tsc_control_ip_parse(bad[i], out, &family) < 0);
  tsc_endpoint ep, again;
  char encoded[100];
  assert(tsc_control_endpoint_parse("[2001:db8::1]:1234", &ep) == TSC_OK);
  assert(tsc_control_endpoint_format(&ep, encoded, sizeof(encoded)) == TSC_OK);
  assert(tsc_control_endpoint_parse(encoded, &again) == TSC_OK &&
         again.family == ep.family && again.port == ep.port &&
         !memcmp(again.address, ep.address, 16));
  assert(tsc_control_endpoint_parse("1.2.3.4:0", &ep) < 0);
  assert(tsc_control_endpoint_parse("1.2.3.4:65536", &ep) < 0);
  reset();
  assert(url(&c, "https://example.org:8443/") == TSC_OK && c.port == 8443 &&
         c.tls && strcmp(c.host, "example.org") == 0);
  assert(url(&c, "http://[::1]:1234") == TSC_OK && c.port == 1234 && !c.tls &&
         strcmp(c.host, "::1") == 0);
  assert(url(&c, "http://bad\r\nInjected") == TSC_ERR_ARGUMENT);
  assert(url(&c, "https://user:pass@host") < 0);
  assert(url(&c, "https://example.org/path") < 0);
  assert(url(&c, "https://example.org:99999999999999999999999") < 0);
  reset();
  tsc_control handle = {&c};
  tsc_endpoint endpoints[2] = {{.family=TSC_AF_IPV4,.address={192,168,1,5},.port=41641},
                               {.family=TSC_AF_IPV4,.address={203,0,113,5},.port=12345}};
  uint8_t types[2] = {1,2};
  assert(tsc_control_set_endpoints_typed(&handle, endpoints, types, 2) == TSC_OK);
  assert(scratch_open(&c) == TSC_OK);
  size_t request_length;
  assert(build_map_request(&c, 0, &request_length) == TSC_OK);
  assert(strstr(c.request, "\"EndpointTypes\":[1,2]"));
  types[1] = 6;
  assert(tsc_control_set_endpoints_typed(&handle, endpoints, types, 2) == TSC_ERR_ARGUMENT);
  assert(c.endpoint_types[1] == 2);
  scratch_close(&c);
}

static uint64_t fake_now;
static uint64_t clock_now(void *user) {
  (void)user;
  return fake_now;
}
static const tsc_platform fake_platform = {.monotonic_ms = clock_now};
#define SELF_EXPIRY                                                            \
  "\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1                                 \
  "\",\"Addresses\":[\"100.64.0.10/"                                           \
  "32\"],\"KeyExpiry\":\"2026-01-01T00:00:05Z\"}"
#define PEER_EXPIRY                                                            \
  "{\"ID\":2,\"Key\":\"nodekey:" KEY2                                          \
  "\",\"Addresses\":[\"100.64.0.20/"                                           \
  "32\"],\"KeyExpiry\":\"2026-01-01T00:00:02Z\"}"
#define CONTROL_TIME "\"ControlTime\":\"2026-01-01T00:00:00Z\""
static void reset_clock(uint64_t start, uint64_t received) {
  reset();
  c.config.platform = &fake_platform;
  c.request_has_clock = 1;
  c.request_started_ms = start;
  fake_now = received;
}
static void expiry_and_maintenance(void) {
  tsc_control handle = {&c};
  reset_clock(1000, 1100);
  assert(decode("{" SELF_EXPIRY "," CONTROL_TIME ",\"Peers\":[" PEER_EXPIRY
                "],\"PacketFilter\":" ALLOW "}") == TSC_OK);
  assert(c.map.has_expiry && c.map.expires_at_ms == 6000);
  assert(c.map.peer_count == 1 && c.map.peers[0].has_expiry &&
         c.map.peers[0].expires_at_ms == 3000);
  assert(c.next_peer_expiry_ms == 3000 && c.last_map_ms == 1100);
  uint64_t generation = c.map.generation;
  fake_now = 2999;
  assert(tsc_control_expire(&handle) == TSC_OK && c.map.peer_count == 1 &&
         c.map.generation == generation);
  fake_now = 3000;
  assert(tsc_control_expire(&handle) == TSC_OK && c.map.peer_count == 0 &&
         c.map.generation == generation + 1 && c.map.policy.rule_count == 1);
  assert(tsc_control_expire(&handle) == TSC_OK &&
         c.map.generation == generation + 1);
  assert(!c.next_peer_expiry_ms);
  fake_now = 5999;
  assert(tsc_control_expire(&handle) == TSC_OK);
  fake_now = 6000;
  assert(tsc_control_expire(&handle) == TSC_ERR_PROTOCOL &&
         c.map.policy.rule_count == 0 && !c.map_valid);
  assert(tsc_control_expire(&handle) == TSC_ERR_PROTOCOL);
  /* Request time anchors expiry before network delay, with both fractional
   * boundaries rounded conservatively. */
  reset_clock(1000, 1010);
  assert(decode("{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
                "\",\"Addresses\":[\"100.64.0.10/"
                "32\"],\"KeyExpiry\":\"2026-01-01T00:00:00.100999999Z\"},"
                "\"ControlTime\":\"2026-01-01T00:00:00.000000001Z\"}") ==
         TSC_OK);
  assert(c.map.expires_at_ms == 1099);
  fake_now = 1099;
  assert(tsc_control_expire(&handle) == TSC_ERR_PROTOCOL);
  reset_clock(1000, 7000);
  assert(decode("{" SELF_EXPIRY "," CONTROL_TIME "}") == TSC_ERR_PROTOCOL);
  reset_clock(1000, 1100);
  assert(decode("{" SELF "," CONTROL_TIME ",\"Peers\":[" PEER_EXPIRY
                ",{\"ID\":3,\"Key\":\"nodekey:" KEY3 "\",\"Name\":\"later\","
                "\"Addresses\":[\"100.64.0.30/32\"],"
                "\"KeyExpiry\":\"2026-01-01T00:00:04Z\"}]}") == TSC_OK);
  assert(c.map.peer_count == 2 && c.next_peer_expiry_ms == 3000);
  fake_now = 3000;
  assert(tsc_control_expire(&handle) == TSC_OK && c.map.peer_count == 1);
  assert(c.map.peers[0].id == 3 && !strcmp(c.map.peers[0].name, "later"));
  assert(c.next_peer_expiry_ms == 5000);
  fake_now = 5000;
  assert(tsc_control_expire(&handle) == TSC_OK && !c.map.peer_count && !c.next_peer_expiry_ms);
  reset_clock(1000, 4000);
  assert(decode("{" SELF "," CONTROL_TIME ",\"Peers\":[" PEER_EXPIRY "]}") ==
             TSC_OK &&
         c.map.peer_count == 0);
  reset_clock(1000, 1100);
  assert(decode("{" SELF_EXPIRY "}") == TSC_ERR_UNSUPPORTED);
  reset();
  assert(decode("{" SELF_EXPIRY "," CONTROL_TIME "}") == TSC_ERR_UNSUPPORTED);
  reset();
  assert(decode("{\"Node\":{\"ID\":1,\"Key\":\"nodekey:" KEY1
                "\",\"Addresses\":[\"100.64.0.10/"
                "32\"],\"KeyExpiry\":\"0001-01-01T00:00:00Z\"}}") == TSC_OK &&
         !c.map.has_expiry);
  assert(tsc_control_expire(&handle) == TSC_OK);
  assert(tsc_control_maintain(&handle, 1000) == TSC_ERR_UNSUPPORTED);
  reset_clock(1000, 1100);
  assert(decode("{" SELF "," CONTROL_TIME "}") == TSC_OK);
  c.connected = 1;
  generation = c.map.generation;
  assert(tsc_control_maintain(&handle, 1000) == TSC_OK &&
         c.map.generation == generation);
  assert(tsc_control_maintain(&handle, 0) == TSC_ERR_ARGUMENT);
  assert(tsc_control_set_preferred_derp(NULL, 22) == TSC_ERR_ARGUMENT);
  assert(tsc_control_set_preferred_derp(&handle, 0) == TSC_OK && !c.refresh_due);
  assert(tsc_control_set_preferred_derp(&handle, 22) == TSC_OK && c.refresh_due);
  assert(c.config.preferred_derp == 22);
  c.refresh_due = 0;
  assert(tsc_control_set_preferred_derp(&handle, 22) == TSC_OK && !c.refresh_due);
  fake_now = 1099;
  assert(tsc_control_expire(&handle) == TSC_ERR_PROTOCOL);
  fake_now = 1200;
  assert(tsc_control_expire(&handle) == TSC_ERR_PROTOCOL);
  reset_clock(UINT64_MAX - 5, UINT64_MAX - 5);
  assert(decode("{" SELF_EXPIRY "," CONTROL_TIME "}") == TSC_ERR_PROTOCOL);
}
static void peer_directory(void) {
  /* Every peer is retained, independently of hostname, order or activity. */
  const unsigned peers = 40;
  for (unsigned variant = 0; variant < 2; ++variant) {
    char json[16000];
    size_t at = (size_t)snprintf(json, sizeof(json), "{" SELF ",\"%s\":[",
                                variant == 0 ? "Peers" : "PeersChanged");
    for (unsigned i = 1; i <= peers; ++i) {
      int n = snprintf(json + at, sizeof(json) - at,
          "%s{\"ID\":%u,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.%u/32\"],"
          "\"Hostinfo\":{\"Unused\":[0,1,2,3,4,5,6,7,8,9]}}", i > 1 ? "," : "", i + 1, i + 1, i);
      assert(n > 0 && (size_t)n < sizeof(json) - at);
      at += (size_t)n;
    }
    strcpy(json + at, "],\"PacketFilter\":" ALLOW "}");
    reset();
    assert(decode(json) == TSC_OK);
    assert(c.map.peer_count == peers && c.map.peer_capacity >= peers);
    for (unsigned i = 0; i < peers; ++i) {
      assert(c.map.peers[i].ipv4[3] == i + 1 && c.map.peers[i].id == i + 2);
      assert(!tsc_policy_allows(&c.map.policy, 4, c.map.peers[i].ipv4,
                               c.map.ipv4, 17, 32123));
    }
  }
  reset();
  assert(decode("{" SELF ",\"PeersChanged\":[{}],\"Peers\":[" PEER "]}") == TSC_OK);
  assert(c.map.peer_count == 1);
  assert(decode("{" SELF ",\"Peers\":[],\"Peers\":[" PEER "]}") == TSC_OK);
  assert(c.map.peer_count == 0);
  assert(decode("{" SELF ",\"Peers\":null,\"Peers\":[{}],\"PeersChanged\":[" PEER "]}") == TSC_OK);
  assert(c.map.peer_count == 1);
  assert(decode("{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"100.64.0.20/32\"],\"Endpoints\":["
      "\"10.0.0.1:1234\",\"10.1.0.1:1234\",\"10.2.0.1:1234\",\"10.3.0.1:1234\","
      "\"10.4.0.1:1234\",\"203.0.113.1:1234\"]}]}") == TSC_OK);
  assert(c.map.peers[0].endpoint_count == 6);
  int public_candidate = 0;
  for (size_t i = 0; i < c.map.peers[0].endpoint_count; ++i) {
    tsc_endpoint ep = tsc_control_endpoint_load(&c.map.peers[0].endpoints[i]);
    if (ep.address[0] == 203) public_candidate = 1;
  }
  assert(public_candidate);
  reset();
}
static void hybrid_peers(void) {
  /* As wireguard-go's peerUsesHybridHandshakes: capability version 152 or
   * later, unless control grants the disable-hybrid-handshakes capability. */
#define CAP_PEER(rest)                                                         \
  "{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2                     \
  "\",\"Addresses\":[\"100.64.0.20/32\"]" rest "}]}"
  assert(TSC_CONTROL_VERSION == (TSC_ENABLE_HYBRID ? 152 : 131));
  assert(atoi(TSC_CONTROL_VERSION_TEXT) == TSC_CONTROL_VERSION);
  reset();
  assert(decode(CAP_PEER("")) == TSC_OK && !c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":151")) == TSC_OK && !c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":152")) == TSC_OK && c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"CapMap\":{\"https://tailscale.com/cap/other\":"
                         "[{\"x\":[1,2,3]}]},\"Cap\":160")) == TSC_OK &&
         c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":152,\"CapMap\":{\"" TSC_DISABLE_HYBRID_CAP
                         "\":null}")) == TSC_OK && !c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"CapMap\":{\"" TSC_DISABLE_HYBRID_CAP
                         "\":[]},\"Cap\":152")) == TSC_OK && !c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":152,\"CapMap\":null")) == TSC_OK &&
         c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":null")) == TSC_OK && !c.map.peers[0].hybrid);
  assert(decode(CAP_PEER(",\"Cap\":\"152\"")) != TSC_OK);
#undef CAP_PEER
}
/* Registration and server key responses are decoded without projection.
 * Cross both the old token budget and 16-bit offsets in that path. */
static void registration_tokens(void) {
  reset();
  assert(scratch_open(&c) == TSC_OK);
  const size_t count = 100000;
  assert(consume_response(&c, "[", 1) == TSC_OK);
  for (size_t i = 0; i < count; ++i)
    assert(consume_response(&c, i ? ",0" : "0", i ? 2 : 1) == TSC_OK);
  assert(consume_response(&c, "]", 1) == TSC_OK);
  assert(c.response_length == count * 2 + 1 && !c.response[c.response_length]);
  assert(parse(&c, c.response, c.response_length, 0) == TSC_OK);
  assert(c.token_count == count + 1 && c.tokens[count].end == c.response_length - 1);
  assert(consume_response(&c, "x", SIZE_MAX) == TSC_ERR_SPACE);
  scratch_close(&c);
  assert(!c.request && !c.tokens && !c.response);
}
#include "test_endpoints.h"
int main(void) {
  registration_tokens();
  endpoint_lists();
  large_directory();
  large_named_filter();
  large_relays();
  valid_maps();
  fail_closed();
  allocation_failures();
  tailscale_relays();
  addresses_and_url();
  expiry_and_maintenance();
  peer_directory();
  hybrid_peers();
  reset();
  puts("control map tests passed");
  return 0;
}
