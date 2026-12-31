#include "../src/control/project.h"
#include "check.h"
#include <string.h>

static int project(const char *s, size_t n, char *out, size_t capacity, size_t chunk)
{
    tsc_json_project p;
    tsc_json_project_init(&p, out, capacity);
    int r = TSC_OK;
    for (size_t at = 0; at < n;) {
        size_t take = n - at < chunk ? n - at : chunk;
        r = tsc_json_project_feed(&p, s + at, take);
        if (r) break;
        at += take;
    }
    if (!r) r = tsc_json_project_finish(&p);
    tsc_json_project_clear(&p);
    return r;
}
static int count_peer(void *user, const char *json, size_t length, unsigned source)
{
    size_t *count = user;
    CHECK(source == 1 && length == 8 && !memcmp(json, "{\"ID\":7}", 8));
    ++*count;
    return TSC_OK;
}
int main(void)
{
    static const char input[] =
        " {\"UserProfiles\":[{\"x\":[true,false,null,-1.25e3,\"\\ud83d\\ude03\"]}],"
        "\"No\\u0064e\":{\"ID\":1,\"Hostinfo\":{\"anything\":2},\"MachineAuthorized\":false},"
        "\"PeersChanged\":[{\"ID\":2,\"Name\":\"a\\\"b\",\"Online\":true}],"
        "\"PacketFilters\":{\"base\":[{\"UnknownAllow\":true}]},\"ControlTime\":null} ";
    static const char expected[] =
        "{\"No\\u0064e\":{\"ID\":1,\"MachineAuthorized\":false},"
        "\"PeersChanged\":[{\"ID\":2,\"Name\":\"a\\\"b\",\"Online\":true}],"
        "\"PacketFilters\":{\"base\":[{\"UnknownAllow\":true}]},\"ControlTime\":null}";
    char out[2048];
    for (size_t chunk = 1; chunk <= sizeof(input); ++chunk) {
        CHECK(project(input, strlen(input), out, sizeof(out), chunk) == TSC_OK);
        CHECK(!strcmp(out, expected));
    }
    for (size_t capacity = 1; capacity < sizeof(expected); ++capacity)
        CHECK(project(input, strlen(input), out, capacity, 7) == TSC_ERR_SPACE);
    CHECK(project(input, strlen(input), out, sizeof(expected), 7) == TSC_OK);

    /* Metadata exceeds the retained buffer and token table, but each ignored
     * scalar/container is still checked. */
    tsc_json_project p;
    tsc_json_project_init(&p, out, sizeof(out));
    const char start[] = "{\"Unused\":[";
    CHECK(tsc_json_project_feed(&p, start, strlen(start)) == TSC_OK);
    for (unsigned i = 0; i < 10000; ++i)
        CHECK(tsc_json_project_feed(&p, i ? ",0" : "0", i ? 2 : 1) == TSC_OK);
    const char end[] = "],\"Node\":{\"ID\":7}}";
    CHECK(tsc_json_project_feed(&p, end, strlen(end)) == TSC_OK);
    CHECK(tsc_json_project_finish(&p) == TSC_OK);
    CHECK(!strcmp(out, "{\"Node\":{\"ID\":7}}"));

    tsc_json_project_clear(&p);

    /* Of a peer's capabilities only the hybrid handshake switch is retained. */
    static const char capabilities[] =
        "{\"Peers\":[{\"ID\":2,\"Cap\":152,\"CapMap\":{\"https://tailscale.com/cap/x\":"
        "[{\"big\":[1,2,3]}],\"" TSC_DISABLE_HYBRID_CAP "\":null,\"y\":[]}}]}";
    for (size_t chunk = 1; chunk <= sizeof(capabilities); ++chunk) {
        CHECK(project(capabilities, strlen(capabilities), out, sizeof(out), chunk) == TSC_OK);
        CHECK(!strcmp(out, "{\"Peers\":[{\"ID\":2,\"Cap\":152,\"CapMap\":{\""
                           TSC_DISABLE_HYBRID_CAP "\":null}}]}"));
    }

    const char *bad[] = {"{\"unused\":[1,]}", "{\"unused\":{\"x\":1,}}",
        "{\"unused\":01}", "{\"unused\":true false}", "{\"unused\":\"\\ud800\"}",
        "{\"unused\":\"\xc0\x80\"}", "{\"unused\":[1}", "{}{}", "{\"x\" 1}",
        "{\"unused\":[", "{\"Node\":{\"ID\":1}", "{\"unused\":\"unfinished"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        for (size_t chunk = 1; chunk <= strlen(bad[i]); ++chunk)
            CHECK(project(bad[i], strlen(bad[i]), out, sizeof(out), chunk) < 0);

    char deep[80];
    memset(deep, '[', 33); memset(deep + 33, ']', 33);
    CHECK(project(deep, 66, out, sizeof(out), 1) == TSC_OK);
    char huge[600]; memset(huge, 'a', sizeof(huge)); huge[0] = '"'; huge[599] = '"';
    CHECK(project(huge, sizeof(huge), out, sizeof(out), 1) == TSC_OK);

    /* A streaming consumer should pay for one peer and retained fields,
     * regardless of how many peers control sends. */
    size_t peers = 0;
    tsc_json_project_init(&p, NULL, 0);
    p.peer_user = &peers;
    p.peer_handler = count_peer;
    CHECK(tsc_json_project_feed(&p, "{\"Peers\":[", 10) == TSC_OK);
    for (size_t i = 0; i < 100000; ++i) {
        if (i) CHECK(tsc_json_project_feed(&p, ",", 1) == TSC_OK);
        CHECK(tsc_json_project_feed(&p, "{\"ID\":7}", 8) == TSC_OK);
    }
    CHECK(peers == 100000 && p.used == 10 && p.capacity < 1024);
    static const char policy[] = "],\"PacketFilter\":[\"";
    CHECK(tsc_json_project_feed(&p, policy, sizeof(policy)-1) == TSC_OK);
    memset(huge, 'x', sizeof(huge));
    for (size_t i = 0; i < 300; ++i)
        CHECK(tsc_json_project_feed(&p, huge, sizeof(huge)) == TSC_OK);
    CHECK(tsc_json_project_feed(&p, "\"]}", 3) == TSC_OK);
    CHECK(tsc_json_project_finish(&p) == TSC_OK);
    CHECK(p.used == strlen(p.output) && p.used == 10 + sizeof(policy)-1 + 180000 + 3);
    CHECK(!strncmp(p.output, "{\"Peers\":[],\"PacketFilter\":[\"", 29));

    tsc_json_project_clear(&p);

    /* Validate unknown fields incrementally, including large member names,
     * escaped characters and multibyte sequences split at every boundary. */
    tsc_json_project_init(&p, NULL, 0);
    CHECK(tsc_json_project_feed(&p, "{\"", 2) == TSC_OK);
    for (size_t i = 0; i < 2048; ++i)
        CHECK(tsc_json_project_feed(&p, huge, sizeof(huge)) == TSC_OK);
    CHECK(tsc_json_project_feed(&p, "\":\"", 3) == TSC_OK);
    for (size_t i = 0; i < 2048; ++i)
        CHECK(tsc_json_project_feed(&p, huge, sizeof(huge)) == TSC_OK);
    static const char tail[] = "\\ud83d\\ude03\xf0\x9f\x98\x83\",\"Node\":{}}";
    for (size_t i = 0; i < sizeof(tail)-1; ++i)
        CHECK(tsc_json_project_feed(&p, tail + i, 1) == TSC_OK);
    CHECK(tsc_json_project_finish(&p) == TSC_OK);
    CHECK(!strcmp(p.output, "{\"Node\":{}}"));
    CHECK(p.scalar_capacity < 1024);
    tsc_json_project_clear(&p);

    /* Move the internal string flush boundary across a surrogate pair,
     * escaped quote, and four-byte literal. Retained strings stay exact. */
    for (size_t offset = 0; offset < 320; ++offset) {
        char source[1024];
        int n = snprintf(source, sizeof(source),
            "{\"PacketFilters\":{\"first\":[],\"%0*u\":[\"%0*u"
            "\\ud83d\\ude03\\\"\xf0\x9f\x98\x83\"]}}",
            512, 0, (int)offset, 0);
        CHECK(n > 0 && (size_t)n < sizeof(source));
        CHECK(project(source, (size_t)n, out, sizeof(out), 1) == TSC_OK);
        CHECK(!strcmp(out, source));
        char *escape = strstr(source, "\\ude03");
        CHECK(escape);
        escape[2] = 'a';
        CHECK(project(source, (size_t)n, out, sizeof(out), 1) < 0);
    }

    /* The policy decoder consumes raw array ranges. A projected map should
     * need tokens for nesting depth, not every IP in those arrays. */
    static const char filters[] =
        "{\"PacketFilt\\u0065r\":[{\"SrcIPs\":[1,2,3,4,5,6,7,8,9,10,11,12]}],"
        "\"PacketFilters\":{\"base\":[1,2,3,4,5,6,7,8,9,10,11,12],\"next\":[]},"
        "\"Node\":{\"Addresses\":[1,2,3]}}";
    tsc_json_token compact[20];
    size_t items, legacy, group, base, node, addresses;
    CHECK(tsc_json_parse_map(filters, sizeof(filters)-1, compact, 20, &items) == TSC_OK);
    CHECK(tsc_json_object_find(filters, compact, items, 0, "PacketFilter", &legacy) == TSC_OK);
    CHECK(compact[legacy].next == legacy + 1 && filters[compact[legacy].end - 1] == ']');
    CHECK(tsc_json_object_find(filters, compact, items, 0, "PacketFilters", &group) == TSC_OK);
    CHECK(tsc_json_object_find(filters, compact, items, group, "base", &base) == TSC_OK);
    CHECK(compact[base].next == base + 1 && filters[compact[base].end - 1] == ']');
    CHECK(tsc_json_object_find(filters, compact, items, 0, "Node", &node) == TSC_OK);
    CHECK(tsc_json_object_find(filters, compact, items, node, "Addresses", &addresses) == TSC_OK);
    CHECK(compact[addresses].next == addresses + 4);
    static const char invalid[] = "{\"PacketFilter\":[[1,2,3,]]}";
    CHECK(tsc_json_parse_map(invalid, sizeof(invalid)-1, compact, 20, &items) == TSC_ERR_PROTOCOL);

    /* Differential grammar check: projection must never turn malformed
     * authenticated JSON (including skipped metadata) into an accepted map. */
    char mutation[sizeof(input)];
    for (size_t i = 0; i < strlen(input); ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            memcpy(mutation, input, sizeof(input));
            mutation[i] ^= (char)(1u << bit);
            int r = project(mutation, strlen(input), out, sizeof(out), 13);
            if (r == TSC_OK) {
                tsc_json_token tokens[256]; size_t count;
                CHECK(tsc_json_parse(mutation, strlen(input), tokens, 256, &count) == TSC_OK);
                CHECK(tsc_json_parse(out, strlen(out), tokens, 256, &count) == TSC_OK);
            }
        }
    }
    puts("streaming map projection tests passed");
    return 0;
}
