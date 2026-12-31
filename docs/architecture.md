# Architecture

An application supplies an existing network connection and drives the library
from one event loop. The library owns an embedded tailnet identity and protocol
state. Linux and ESP32 compile the same protocol sources; their clock, entropy,
crypto and underlying stream providers differ.

## Data flow

```text
application UDP API           optional private IPv4 TCP stack
         |                              |
         +-------- authenticated IPv4 --+
                         |
             client routing / policy / flows
                         |
                 WireGuard transport
                         |
       direct underlying UDP  /  caller-managed DERP

control registration + full maps --> peers, addresses, endpoint candidates,
                                     discovery keys and packet filters
```

`tsc_socket` is an **underlying network** UDP socket. `tsc_udp` is an
application port **inside the encrypted tailnet**. These are separate APIs;
the latter does not open an operating-system socket.

## Modules

| Module | Responsibilities and ownership |
| --- | --- |
| `client.h`, `src/client.c` | Caller-owned client, peer table, WireGuard/discovery integration, IPv4 source ownership, local delivery, policy and indexed reply-flow tracking |
| `control.h`, `src/control/` | Server key discovery, Noise/TS2021, sequential HTTP/2, registration, streaming map projection, peer/policy updates |
| `wireguard.h`, `src/wireguard/` | Packet engine: handshake, session keys, cookie replies, replay protection, rekey/keepalive timers; optional hybrid post-quantum handshake with ML-KEM-768 |
| `packet.h`, `src/packet.c` | IPv4/UDP framing, lengths and checksums |
| `policy.h`, `src/policy.c` | Dynamic allow rules with sorted, merged source intervals |
| `disco.h`, `src/discovery/` | Authenticated DISCO messages, paced probes and dynamic candidates, direct-path validation and relay message hooks |
| `derp.h`, `src/derp/` | Incremental DERP v2 HTTP upgrade and frame engine; borrowed input events and bounded output backpressure |
| `stun.h`, `src/stun.c` | Transaction-matched STUN requests, IPv4/IPv6 mapped-address parsing, retries and finite deadlines |
| `tcp.h`, `src/tcp/` | Optional isolated, namespaced lwIP IPv4 TCP implementation with heap-allocated connections and buffers |
| `tsc.h`, `socket.h`, `platform/` | Nonblocking underlying UDP, clocks, entropy, resolver and platform sockets |
| `crypto.h`, `stream.h` | Provider-backed crypto and underlying TCP/TLS; OpenSSL on POSIX, mbedTLS on ESP-IDF |

The public `tsc_platform` callbacks support custom UDP, time and entropy adapters.
A port of the complete client also needs `tsc_crypto_*` and `tsc_stream_*`
providers. Supplying UDP callbacks alone does not port control transport or TLS.

## Client lifecycle and scheduling

1. Initialize networking, a secure RNG and persistent storage. Restore an
   existing identity or generate and securely store a new one. Establish a clock
   suitable for TLS and WireGuard timestamps.
2. Open an underlying UDP socket. Supply its platform callbacks and reachable
   advertised endpoints to `tsc_client_init()`. Init performs local setup only.
3. `tsc_client_join()` discovers/authenticates the coordinator key, registers the
   node and installs its initial map. Only a successful join enables traffic.
4. Open application UDP ports and/or connect the TCP stack's IP hooks. Call
   `tsc_client_poll()` frequently; call `tsc_tcp_poll()` at least every 250 ms
   when TCP is enabled. These calls process bounded input and timers without
   waiting for network traffic.
5. Call `tsc_client_maintain(client, max_age_ms)` regularly during a separate
   control-maintenance step on the same task. It refreshes the map when the
   specified age is reached. Use `tsc_client_refresh_map()` for an immediate
   refresh. Set new underlying endpoints after DHCP/STUN changes with
   `tsc_client_set_endpoints()` before refresh.
6. Close application state, the client and the underlying transport.

Join and refresh use synchronous control I/O with configured timeouts. Platform
DNS resolution may block outside the stream connection deadline. The map stream
stays open between refreshes to retain server-side online status; packet polling
does not consume an automatic stream of control changes. Refresh opens a new
full-map request on the encrypted connection. The maximum age parameter only
applies when maintenance is actually called; scheduling it remains the
application's responsibility.

Every call on a client/TCP instance must be serialized by the caller. There is
no implicit worker thread or task. Borrowed callback packets expire when their
callback returns. `TSC_AGAIN` means no progress or transient backpressure; callers
must retain application data and retry when its contract requires delivery.
Public structures permit static allocation, not direct field mutation or copying
live objects.

## Trust and packet acceptance

HTTPS verifies both the certificate chain and requested host identity. Without
an explicit CA, POSIX uses OpenSSL trust paths; ESP-IDF needs its enabled
certificate bundle. HTTP control transport still uses Noise, but a server key
discovered over HTTP requires a trusted network or an independently pinned key.

WireGuard receives authenticate before reporting inner plaintext or endpoint
rebinding. The client additionally checks the authenticated peer's source
address, local destination, packet framing/checksums and policy before invoking
an application handler. Reverse flows are indexed by tuple and expire in
protocol-specific idle queues. A change to the compiled policy or local IP
clears them. Address reassignment removes the affected flows.

A failed refresh disables traffic by default. With a nonzero `max_stale_ms`,
the previous complete map can survive temporary transport errors and
allocation failures during staging. The grace period runs from the last
successful commit. A retry never resets this deadline. Rejected authorization,
malformed policy and failed installation of new indexes disable traffic.
Callers must service the client regularly, even during a coordinator outage.

Packet polling, sends, direct receives and relay receives enforce known key
expiration locally using authenticated control time and the monotonic clock.
Expired peers lose their routes, WireGuard state and tracked flows. Expiration
of this node's key disables the whole application path. Control maintenance
cannot extend an expired key without a valid new coordinator map or rejoin.

WireGuard requires a timestamp strictly increasing across restarts. A secure
wall clock or persisted monotonic counter satisfies the interface; elapsed time
since boot does not. Monotonic time used for protocol timers is a separate
callback. The provided wall-clock adapter rejects clearly unsynchronized dates,
but the application still owns clock rollback prevention and entropy setup.
The timer clock must also count time spent suspended so key-expiry deadlines
remain valid. Linux prefers `CLOCK_BOOTTIME`; its `CLOCK_MONOTONIC` fallback
and other POSIX/MCU clocks may pause. With such an adapter, refresh the
authenticated map before allowing tailnet traffic after wake.

## Feature selection and memory

CMake evaluates the selected C configuration header and excludes disabled
protocol sources. Consumers receive that same header through the target's public
compile definitions. Headers and library objects compiled with different
settings have incompatible layouts and must not be mixed.

The control plane decodes one peer at a time from the HTTP/2 stream. It
retains a projected map with policy JSON and the local node, reusing token
storage across peers. Only after validation does ownership move to the
installed map. The old map remains visible while receiving the replacement.
The control plane still opens a fresh full-map stream on each refresh.
It does not apply queued deltas.

The directory has sorted indexes for identities, IPv4, endpoints and discovery
keys. Peers with ambiguous discovery keys can use WireGuard but have no
discovery path. Active peers occupy a separate cache. Each contacted peer can
also own replay history after eviction. Expiry is checked against the next
deadline, avoiding a scan on each packet. The client owns these allocations
until close. A standalone policy must start zeroed and be released using
`tsc_policy_clear`. Treat a map obtained from `tsc_control_get_map` as a
borrow valid only until the next update, expiry or failure.

| Setting | Storage affected |
| --- | --- |
| `session_capacity` or default `TSC_MAX_SESSIONS` | Resident WireGuard sessions plus one candidate |
| `TSC_CONTROL_COMPACT_PEERS` | Compact IPv4 endpoint storage |
| `TSC_MAX_DATAGRAM_SIZE`, `TSC_MTU` | Packet scratch buffers and maximum inner packet |
| `TSC_DERP_MAX_FRAME_SIZE`, `TSC_DERP_MAX_HTTP_HEADER` | Per-transport DERP protocol buffers |
| `TSC_TCP_SEND_BUFFER`, `TSC_TCP_RECEIVE_BUFFER`, `TSC_TCP_MSS` | Per-connection buffers and segment size |
| `TSC_ENABLE_HYBRID` | Temporary heap during handshake processing and additional WireGuard state |

`tsc_control_memory_size()` reports the fixed context only.
`tsc_control_scratch_size()` reports the initial request buffer. Add both map
generations during refresh, projected JSON, indexes, policies and application
connections when sizing a deployment. Protocol length fields, address space
and the available heap remain real limits.

OpenSSL/mbedTLS, the platform stream adapter, OS/lwIP sockets and resolver have
their own heap/stack costs. A smaller feature header is therefore not by itself
a hard upper bound on total process or firmware RAM. Measure both code size and
peak heap/stack on the selected target and provider.

## Deliberate boundaries

The current application packet path and TCP stack handle IPv4 only. Outer IPv6,
STUN IPv6 decoding and IPv6 policy syntax are separate capabilities. IP
fragmentation/reassembly, automatic DERP selection/reconnection, complete NAT
orchestration, MagicDNS, subnet/exit routing, Tailscale SSH and Tailnet Lock are
outside the implemented application API.

WireGuard accepts responder cookie replies. Generating source-address-bound
responder cookie challenges is not exposed by the current packet API.

A LAN profile can remove STUN and DERP when peers have reachable direct
endpoints. It still needs coordinator registration, map updates, secure key
management and policy enforcement. DERP omission can prevent establishing a
path, not merely reduce throughput. The DERP engine accepts a caller-provided
authenticated stream and outputs encrypted packets through the client's relay
hooks; enabling the feature does not establish this stream automatically.
STUN must probe from the same underlying UDP socket whose mapped address is
advertised. Run it before the client's receive loop, or supply your own packet
demultiplexer; two independent pollers must not consume each other's datagrams.

The private TCP implementation supports one live stack per process/firmware.
It has its own namespaced lwIP symbols and private allocations, leaving ESP-IDF's native
network stack separate. See [TCP bounds and integration](../src/tcp/README.md).

## Validation boundaries

CTest exercises deterministic protocol, malformed-input, resource-bound and
transport cases. Independent Go fixtures use upstream WireGuard, Tailscale
DISCO and DERP implementations. The private Headscale lab tests control and
encrypted application traffic against a separate upstream client without
modifying the developer's own Tailscale daemon or identity.

ESP32 tests compile the same core for Xtensa and boot the resulting ESP32-S3
firmware under Espressif QEMU. Virtual Ethernet tests exercise the guest's actual
ESP-IDF networking; they do not emulate Wi-Fi radio behavior or validate physical
entropy. Linux is the verified POSIX target. Headscale compatibility does not
establish compatibility with every SaaS feature or future protocol version.

See [the interoperability lab](../tests/interop/README.md),
[verification evidence](verification.md),
[fuzz campaigns](../tests/fuzz/README.md), and
[ESP32 crypto vectors](../examples/esp32_crypto/README.md) for reproducible
commands, requirements and the specific scope of each check.
