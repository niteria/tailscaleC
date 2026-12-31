/* Scripted coordinator exercising the real join, refresh, map projection,
 * expiry and reconnect paths. Only transport and handshakes are replaced. */
#include "../src/control/control.c"
#include <assert.h>

static uint64_t clock_ms = UINT32_MAX - 90000u;
static int connect_error, post_error, eof, staging_error;
static unsigned http_status = 200;
static char registration[1024], text[65536], own_key[65];
static size_t used;
static unsigned connects, header_position;
static uint64_t monotonic(void *user) {
  (void)user;
  return clock_ms;
}

int tsc_stream_connect(tsc_stream *stream, const char *host, uint16_t port,
                       const tsc_stream_options *options) {
  (void)host;
  (void)port;
  (void)options;
  assert(!stream->implementation);
  if (connect_error)
    return connect_error;
  stream->implementation = &connects;
  ++connects;
  header_position = 0;
  return TSC_OK;
}
void tsc_stream_close(tsc_stream *stream) { stream->implementation = NULL; }
int tsc_stream_write(tsc_stream *stream, const void *data, size_t length,
                     size_t *written, uint32_t timeout) {
  (void)stream;
  (void)data;
  (void)timeout;
  *written = length;
  return TSC_OK;
}
int tsc_stream_read(tsc_stream *stream, void *data, size_t capacity,
                    size_t *received, uint32_t timeout) {
  static const char upgrade[] = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
  (void)stream;
  (void)timeout;
  assert(capacity == 1 && header_position < sizeof(upgrade) - 1);
  if (eof) { *received = 0; return TSC_OK; }
  *(char *)data = upgrade[header_position++];
  *received = 1;
  return TSC_OK;
}
int tsc_noise_handshake_start(tsc_noise *noise, tsc_stream *stream,
                              uint16_t version, const uint8_t machine[32],
                              const uint8_t server[32],
                              uint8_t initiation[101]) {
  (void)noise;
  (void)stream;
  (void)version;
  (void)machine;
  (void)server;
  memset(initiation, 0, 101);
  return TSC_OK;
}
int tsc_noise_handshake_finish(tsc_noise *noise) {
  (void)noise;
  return TSC_OK;
}
void tsc_noise_clear(tsc_noise *noise) { memset(noise, 0, sizeof(*noise)); }
int tsc_h2_start(tsc_h2 *h2, tsc_noise *noise) {
  memset(h2, 0, sizeof(*h2));
  h2->noise = noise;
  return TSC_OK;
}
int tsc_h2_post_stream(tsc_h2 *h2, const char *authority, const char *path,
                       const void *request, size_t request_length,
                       int (*sink)(void *, const void *, size_t), void *user,
                       unsigned *status) {
  (void)h2;
  (void)authority;
  if (post_error)
    return post_error;
  const char *body = "{}";
  if (!strcmp(path, "/machine/register")) {
    body = "{\"MachineAuthorized\":true}";
    assert(request_length < sizeof(registration));
    memcpy(registration, request, request_length);
    registration[request_length] = 0;
  } else {
    assert(!strcmp(path, "/machine/map"));
  }
  *status = http_status;
  int r = sink(user, body, 1);
  return r ? r : sink(user, body + 1, strlen(body) - 1);
}

static size_t expected_peers, progress;
static int service_packets(void *user) {
  tsc_control *control = user;
  assert(expected_peers && tsc_control_expire(control) == TSC_OK);
  const tsc_control_map *active = tsc_control_get_map(control);
  assert(active->peer_count == expected_peers && active->peers[0].id == 2);
  assert(active->policy.rule_count == 1);
  ++progress;
  return 0;
}

int tsc_h2_post_map_stream(tsc_h2 *h2, const char *authority, const char *path,
                           const void *request, size_t request_length,
                           size_t maximum_json,
                           int (*sink)(void *, const void *, size_t),
                           void *user, unsigned *status) {
  (void)h2;
  (void)authority;
  (void)request;
  (void)request_length;
  assert(!strcmp(path, "/machine/map"));
  if (maximum_json && used > maximum_json)
    return TSC_ERR_SPACE;
  *status = 200;
  for (size_t offset = 0; offset < used;) {
    size_t n = used - offset;
    if (n > 113)
      n = 113; /* Split keys and values across DATA chunks. */
    if (offset > 512 && staging_error) return staging_error;
    if (expected_peers) ++clock_ms; /* No blocked reads while data arrives. */
    int r = sink(user, text + offset, n);
    if (r)
      return r;
    offset += n;
  }
  return TSC_OK;
}

static void add(const char *format, ...) {
  va_list arguments;
  va_start(arguments, format);
  int n = vsnprintf(text + used, sizeof(text) - used, format, arguments);
  va_end(arguments);
  assert(n >= 0 && (size_t)n < sizeof(text) - used);
  used += (size_t)n;
}
static void begin(const char *node_extra) {
  used = 0;
  add("{\"Node\":{\"ID\":1,\"Key\":\"nodekey:%s\",\"Addresses\":[\"100.64.0.1/"
      "32\"],\"Name\":\"board.example.\"%s},\"Peers\":[",
      own_key, node_extra);
}
static void peer(unsigned id, unsigned endpoints) {
  add("%s{\"ID\":%u,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.%u/"
      "32\"],\"Endpoints\":[",
      id > 2 ? "," : "", id, id, id);
  for (unsigned i = 0; i < endpoints; ++i)
    add("%s\"192.0.2.%u:%u\"", i ? "," : "", id, 41641 + i);
  add("]}");
}
#define RULE                                                                   \
  "{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"100.64.0.1\",\"Ports\":{"       \
  "\"First\":22,\"Last\":22}}]}"

static void ordinary_map(void) {
  begin("");
  peer(2, 1);
  peer(3, 1);
  add("],\"PacketFilter\":[" RULE "]}");
}

static void large_map(void) {
  begin("");
  for (unsigned id = 2; id <= 102; ++id)
    peer(id, id == 2 ? 80 : 1);
  add("],\"PacketFilter\":[" RULE);
  for (unsigned i = 1; i < 81; ++i)
    add("," RULE);
  add("]");
#if TSC_ENABLE_DERP
  add(",\"DERPMap\":{\"Regions\":{");
  for (unsigned id = 1; id <= 70; ++id) {
    add("%s\"%u\":{\"RegionID\":%u,\"Nodes\":[", id > 1 ? "," : "", id, id);
    for (unsigned node = 0; node < 9; ++node)
      add("%s{\"HostName\":\"derp%u-%u.example\",\"IPv4\":\"192.0.2.9\"}",
          node ? "," : "", id, node);
    add("]}");
  }
  add("}}");
#endif
  add("}");
}

static void check_large_map(const tsc_control *control, uint64_t generation) {
  const tsc_control_map *map = tsc_control_get_map(control);
  assert(map && map->generation == generation);
  assert(map->peer_count == 101 && map->peers[100].id == 102);
  assert(map->peers[0].id == 2 && map->peers[0].endpoint_count == 80);
  assert(map->peers[0].endpoints[79].port == 41641 + 79);
  assert(map->policy.rule_count == 81);
  uint8_t stranger[4] = {198, 51, 100, 7}, self[4] = {100, 64, 0, 1};
  assert(tsc_policy_allows(&map->policy, 4, stranger, self, 6, 22));
  assert(!tsc_policy_allows(&map->policy, 4, stranger, self, 6, 23));
#if TSC_ENABLE_DERP
  assert(map->derp_region_count == 70 && map->derp_regions[69].id == 70);
  assert(map->derp_regions[69].node_count == 9);
  assert(!strcmp(map->derp_regions[69].nodes[8].hostname, "derp70-8.example"));
#endif
}

static void check_cleared(tsc_control *control) {
  const tsc_control_map *map = tsc_control_get_map(control);
  assert(map && !map->peer_count && !map->policy.rule_count);
#if TSC_ENABLE_DERP
  assert(!map->derp_region_count);
#endif
  assert(tsc_control_expire(control) < 0);
}

int main(void) {
  static const uint8_t pinned[32] = {9};
  tsc_platform platform = {.monotonic_ms = monotonic};
  tsc_control_config config = {.url = "https://control.example",
                               .hostname = "board",
                               .server_public_key = pinned,
                               .platform = &platform,
                               .timeout_ms = 5000,
                               .auth_key = "secret",
                               .max_stale_ms = 120000};
  memset(config.machine_private_key, 3, 32);
  memset(config.node_private_key, 5, 32);
  uint8_t public_key[32];
  assert(tsc_crypto_x25519_public(public_key, config.node_private_key) ==
         TSC_OK);
  hexkey(public_key, own_key);
  tsc_control control = {0};

  config.idle = service_packets;
  config.idle_user = &control;
  ordinary_map();
  assert(tsc_control_join(&control, &config) == TSC_OK);
  assert(strstr(registration, "\"AuthKey\":\"secret\""));
  const tsc_control_map *map = tsc_control_get_map(&control);
  assert(map && map->peer_count == 2 && map->policy.rule_count == 1);

#if TSC_ENABLE_HYBRID
  assert(strstr(registration, "\"Version\":152,"));

  /* Hybrid post-quantum handshakes, as wireguard-go decides them: peers at
   * capability version 152 or later, unless control disables them. */
  begin("");
  add("{\"ID\":2,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.2/"
      "32\"],\"Cap\":152}",
      2);
  add(",{\"ID\":3,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.3/"
      "32\"],\"Cap\":151}",
      3);
  add(",{\"ID\":4,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.4/"
      "32\"],\"Cap\":160,"
      "\"CapMap\":{\"https://tailscale.com/cap/"
      "disable-hybrid-handshakes\":null}}",
      4);
  add(",{\"ID\":5,\"Key\":\"nodekey:%064x\",\"Addresses\":[\"100.64.1.5/32\"]}",
      5);
  add("],\"PacketFilter\":[" RULE "]}");
  clock_ms += 30000;
  assert(tsc_control_maintain(&control, 30000) == TSC_OK);
  map = tsc_control_get_map(&control);
  assert(map->peer_count == 4);
  assert(map->peers[0].hybrid && !map->peers[1].hybrid &&
         !map->peers[2].hybrid && !map->peers[3].hybrid);
#else
  assert(strstr(registration, "\"Version\":131,"));
#endif
  uint64_t generation = map->generation;
  expected_peers = map->peer_count;
  large_map();
  clock_ms += 30000;
  assert(tsc_control_maintain(&control, 30000) == TSC_OK);
  assert(progress > 1);
  expected_peers = 0;
  ++generation;
  check_large_map(&control, generation);

  /* A transport failure must not extend the last committed map's lifetime,
   * even if disconnected maintenance or another connection attempt fails. */
  uint64_t committed = clock_ms;
  post_error = TSC_ERR_TIMEOUT;
  clock_ms += 30000;
  assert(tsc_control_maintain(&control, 30000) == TSC_ERR_TIMEOUT);
  assert(tsc_control_expire(&control) == TSC_OK);
  check_large_map(&control, generation);
  assert(tsc_control_maintain(&control, 30000) == TSC_ERR_IO);
  /* HTTP overload, a clean EOF and temporary heap exhaustion midway
   * through a new directory must leave the committed map untouched. */
  post_error = 0;
  eof = 1;
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_IO);
  eof = 0;
  check_large_map(&control, generation);
  http_status = 503;
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_IO);
  http_status = 429;
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_IO);
  http_status = 200;
  check_large_map(&control, generation);
  staging_error = TSC_ERR_SPACE;
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_SPACE);
  staging_error = 0;
  check_large_map(&control, generation);
  connect_error = TSC_ERR_TIMEOUT;
  clock_ms += 30000;
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_TIMEOUT);
  clock_ms = committed + config.max_stale_ms - 1;
  assert(tsc_control_expire(&control) == TSC_OK);
  check_large_map(&control, generation);
  ++clock_ms;
  assert(tsc_control_expire(&control) < 0);
  check_cleared(&control);

  /* Rejoin with the existing identity. The first auth key is single-use. */
  connect_error = post_error = 0;
  registration[0] = 0;
  ordinary_map();
  assert(tsc_control_reconnect(&control, NULL) == TSC_OK);
  assert(registration[0] && !strstr(registration, "AuthKey"));
  map = tsc_control_get_map(&control);
  assert(map->generation > generation && map->peer_count == 2 &&
         map->policy.rule_count == 1);

  /* An invalid named set during reconnect must immediately invalidate even
   * an unexpired map. Neither the old policy nor a partially parsed one may
   * survive. */
  post_error = TSC_ERR_TIMEOUT;
  clock_ms += 30000;
  assert(tsc_control_maintain(&control, 30000) == TSC_ERR_TIMEOUT);
  assert(tsc_control_expire(&control) == TSC_OK);
  post_error = 0;
  begin("");
  peer(2, 1);
  add("],\"PacketFilters\":{\"base\":[" RULE "],\"extra\":[" RULE
      "],\"broken\":[{\"SrcIPs\":7}]}}");
  assert(tsc_control_reconnect(&control, NULL) == TSC_ERR_PROTOCOL);
  check_cleared(&control);

  begin("");
  peer(2, 1);
  add("],\"PacketFilters\":{\"base\":[" RULE "],\"extra\":[" RULE "," RULE
      "," RULE "]}}");
  registration[0] = 0;
  assert(tsc_control_reconnect(&control, "replacement") == TSC_OK);
  assert(strstr(registration, "\"AuthKey\":\"replacement\""));
  map = tsc_control_get_map(&control);
  assert(map->peer_count == 1 && map->policy.rule_count == 4);
  generation = map->generation;
  clock_ms += 1000;
  assert(tsc_control_maintain(&control, 30000) == TSC_OK);
  assert(tsc_control_get_map(&control)->generation == generation);

  begin(",\"Expired\":true");
  peer(2, 1);
  add("]}");
  clock_ms += 30000;
  assert(tsc_control_maintain(&control, 30000) == TSC_ERR_PROTOCOL);
  assert(strstr(tsc_control_last_error(&control), "node key expired"));
  check_cleared(&control);
  tsc_control_close(&control);

  /* With default settings even a transient I/O failure clears policy. */
  config.max_stale_ms = 0;
  ordinary_map();
  assert(tsc_control_join(&control, &config) == TSC_OK);
  post_error = TSC_ERR_IO;
  assert(tsc_control_poll(&control) == TSC_ERR_IO);
  check_cleared(&control);
  tsc_control_close(&control);
  puts("Control map growth, transport grace, deadline, recovery and revocation "
       "passed");
  return 0;
}
