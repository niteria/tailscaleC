# mlkem-native in tailscaleC

ML-KEM-768 (FIPS 203) for Tailscale's hybrid post-quantum WireGuard handshake,
compiled only when `TSC_ENABLE_HYBRID` is set.

- Upstream: https://github.com/pq-code-package/mlkem-native
- Release v2.1.0, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`
- License: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

Only the portable C sources are copied, unmodified: `mlkem/mlkem_native.{c,h}`,
`mlkem/src/*.{c,h,inc}` and `mlkem/src/fips202/*.{c,h}`. The assembly backends,
tests, proofs and the default `mlkem_native_config.h` are left out.

`src/wireguard/kem.c` compiles the single compilation unit with
`src/wireguard/mlkem_config.h`: ML-KEM-768 only, symbols prefixed
`tsc_mlkem768_`, deterministic (`_derand`) functions fed by the WireGuard
random hook, serial Keccak, and large temporaries on the heap rather than on
small RTOS task stacks.

To update, check out a release and copy the same files:

    cp LICENSE DEST/
    cp mlkem/mlkem_native.c mlkem/mlkem_native.h DEST/mlkem/
    cp mlkem/src/*.c mlkem/src/*.h mlkem/src/*.inc DEST/mlkem/src/
    cp mlkem/src/fips202/*.c mlkem/src/fips202/*.h DEST/mlkem/src/fips202/

Then run the `wireguard` CTest case, whose ML-KEM vectors were checked against
Go's `crypto/mlkem`, and `tests/wireguard_hybrid_interop` against Tailscale's
wireguard-go.
