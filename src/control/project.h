#ifndef TSC_CONTROL_PROJECT_H
#define TSC_CONTROL_PROJECT_H
#include "json.h"

/* Peer CapMap entry by which control turns hybrid WireGuard handshakes off. */
#define TSC_DISABLE_HYBRID_CAP "https://tailscale.com/cap/disable-hybrid-handshakes"

typedef struct {
    unsigned char type, state, context, child, emitted;
} tsc_project_frame;

/* Validate the entire MapResponse while retaining only consumed fields.
 * Policy values are retained verbatim except for insignificant whitespace.
 * Unknown strings are validated in chunks, retaining partial escapes. */
typedef struct {
    char *output;
    size_t capacity, used, scalar_length;
    tsc_project_frame *frames;
    size_t depth, frame_capacity, scalar_capacity;
    unsigned owned, started, complete, scalar, escaped, key, selected, streamed;
    /* Consume complete peer objects (source 1=Peers, 2=PeersChanged). Return
     * zero to reuse their JSON space after decoding, one to retain it. */
    int (*peer_handler)(void *, const char *, size_t, unsigned);
    void *peer_user;
    size_t peer_mark, peer_start;
    size_t peer_depth;
    unsigned peer_prior;
    unsigned peer_source, peer_arrays_seen;
    int error;
    char *text;
} tsc_json_project;
/* Pass NULL, 0 to grow the output on demand, or supply a fixed destination.
 * Clear after every initialization, including failed feeds and finishes. */
void tsc_json_project_clear(tsc_json_project *p);
void tsc_json_project_init(tsc_json_project *p, char *out, size_t capacity);
int tsc_json_project_feed(void *user, const void *bytes, size_t length);
int tsc_json_project_finish(tsc_json_project *p);
#endif
