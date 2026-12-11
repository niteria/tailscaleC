/* ML-KEM-768 for Tailscale's hybrid WireGuard handshake. Seeds and coins come
 * from the engine's random hook, so mlkem-native needs no RNG of its own. */
#include "tailscalec/config.h"

#if TSC_ENABLE_HYBRID
#include "crypto.h"
#include <stdlib.h>
#include <string.h>

#define MLK_CONFIG_FILE "mlkem_config.h"
#include "mlkem_native.h"
#define KEM_SECRET_LEN 2400
_Static_assert(MLKEM768_SECRETKEYBYTES == KEM_SECRET_LEN, "ML-KEM secret key size");
_Static_assert(MLKEM768_PUBLICKEYBYTES == TSC_WGI_KEM_PUBLIC_LEN, "ML-KEM key size");
_Static_assert(MLKEM768_CIPHERTEXTBYTES == TSC_WGI_KEM_CIPHERTEXT_LEN, "ML-KEM ciphertext size");
/* The single compilation unit #undefs the header's macros when it ends. */
#include "mlkem_native.c"

/* The decapsulation key is rebuilt from its 64-byte seed when needed rather
 * than stored per peer: 2400 bytes for each of up to 256 peers is too much. */
static uint8_t *expand(uint8_t public_key[TSC_WGI_KEM_PUBLIC_LEN], const uint8_t seed[64]) {
    uint8_t *secret = malloc(KEM_SECRET_LEN);
    if (!secret) return NULL;
    if (tsc_mlkem768_keypair_derand(public_key, secret, seed) != 0) {
        tsc_crypto_zero(secret, KEM_SECRET_LEN);
        free(secret);
        return NULL;
    }
    return secret;
}

static void release(uint8_t *secret) {
    tsc_crypto_zero(secret, KEM_SECRET_LEN);
    free(secret);
}

bool tsc_wgi_kem_public(uint8_t public_key[TSC_WGI_KEM_PUBLIC_LEN], const uint8_t seed[64]) {
    uint8_t *secret = expand(public_key, seed);
    if (!secret) return false;
    release(secret);
    return true;
}

bool tsc_wgi_kem_check(const uint8_t public_key[TSC_WGI_KEM_PUBLIC_LEN]) {
    return tsc_mlkem768_check_pk(public_key) == 0;
}

bool tsc_wgi_kem_encapsulate(uint8_t ciphertext[TSC_WGI_KEM_CIPHERTEXT_LEN], uint8_t secret[32],
        const uint8_t public_key[TSC_WGI_KEM_PUBLIC_LEN], const uint8_t coins[32]) {
    return tsc_mlkem768_enc_derand(ciphertext, secret, public_key, coins) == 0;
}

bool tsc_wgi_kem_decapsulate(uint8_t shared[32], const uint8_t ciphertext[TSC_WGI_KEM_CIPHERTEXT_LEN],
        const uint8_t seed[64]) {
    uint8_t *public_key = malloc(TSC_WGI_KEM_PUBLIC_LEN);
    uint8_t *secret = public_key ? expand(public_key, seed) : NULL;
    bool ok = secret && tsc_mlkem768_dec(shared, ciphertext, secret) == 0;
    if (secret) release(secret);
    free(public_key);
    return ok;
}
#else
typedef int tsc_wgi_kem_disabled; /* ISO C forbids an empty translation unit. */
#endif
