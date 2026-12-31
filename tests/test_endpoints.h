/* Included by test_control_map.c to exercise private request/decoder helpers. */
static void endpoint_lists(void) {
  reset();
  const char name[] =
      "012345678901234567890123456789012345678901234567890123456789."
      "012345678901234567890123456789012345678901234567890123456789."
      "machine.test.";
  char json[4096];
  size_t used = (size_t)snprintf(json, sizeof(json),
      "{" SELF ",\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:" KEY2
      "\",\"Addresses\":[\"100.64.0.20/32\"],\"Name\":\"%s\",\"Endpoints\":[", name);
  for (unsigned i = 0; i < 50; ++i)
    used += (size_t)snprintf(json + used, sizeof(json) - used,
        "%s\"192.168.1.1:%u\"", i ? "," : "", 10000 + i % 47);
  strcpy(json + used, "]}]}");
  assert(decode(json) == TSC_OK);
  assert(c.map.peer_count == 1 && c.map.peers[0].endpoint_count == 47);
  assert(!strcmp(c.map.peers[0].name, name));
  for (unsigned i = 0; i < 47; ++i)
    assert(c.map.peers[0].endpoints[i].port == 10000 + i);
  reset();

  tsc_control control = { .implementation = &c };
  tsc_endpoint local[320];
  uint8_t types[320];
  for (unsigned i = 0; i < 320; ++i) {
    local[i] = (tsc_endpoint){TSC_AF_IPV4, {192,168,1,1}, (uint16_t)(10000+i), 0};
    types[i] = (uint8_t)(1 + i % 2);
  }
  assert(tsc_control_set_endpoints_typed(&control, local, types, 320) == TSC_OK);
  types[319] = 9;
  assert(tsc_control_set_endpoints_typed(&control, local, types, 320) == TSC_ERR_ARGUMENT);
  assert(tsc_control_set_endpoints(&control, local, SIZE_MAX) == TSC_ERR_SPACE);
  assert(c.endpoint_count == 320 && c.endpoint_types[319] == 2);
  assert(scratch_open(&c) == TSC_OK);
  size_t length;
  assert(build_map_request(&c, 1, &length) == TSC_OK);
  assert(length > 4096 && strlen(c.request) == length);
  assert(strstr(c.request, "\"192.168.1.1:10319\"],\"EndpointTypes\":[1,2,1,2,"));
  scratch_close(&c);
  assert(tsc_control_set_endpoints(&control, NULL, 0) == TSC_OK);
  assert(!c.endpoint_count);
  reset();
}
