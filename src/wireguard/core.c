/*
 * Copyright (c) 2021 Daniel Hope (www.floorsense.nz)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *  list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 *  list of conditions and the following disclaimer in the documentation and/or
 *  other materials provided with the distribution.
 *
 * 3. Neither the name of "Floorsense Ltd", "Agile Workspace Ltd" nor the names of
 *  its contributors may be used to endorse or promote products derived from this
 *   software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Author: Daniel Hope <daniel.hope@smartalock.com>
 */

#include "core.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "crypto.h"

// For HMAC calculation
#define WIREGUARD_BLAKE2S_BLOCK_SIZE (64)

// 5.4 Messages
// Constants
static const uint8_t CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"; // The UTF-8 string literal "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", 37 bytes of output
#if TSC_ENABLE_HYBRID
// Tailscale's hybrid post-quantum construction (wireguard-go HybridNoiseConstruction)
static const uint8_t HYBRID_CONSTRUCTION[] = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
#endif
static const uint8_t IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com"; // The UTF-8 string literal "WireGuard v1 zx2c4 Jason@zx2c4.com", 34 bytes of output
static const uint8_t LABEL_MAC1[] = "mac1----"; // Label-Mac1 The UTF-8 string literal "mac1----", 8 bytes of output.
static const uint8_t LABEL_COOKIE[] = "cookie--"; // Label-Cookie The UTF-8 string literal "cookie--", 8 bytes of output



static const uint8_t zero_key[WIREGUARD_PUBLIC_KEY_LEN] = { 0 };

// Calculated in tsc_wgi_init




static void initial_hashes(const uint8_t *construction, size_t length, uint8_t *chaining_key, uint8_t *hash) {
	tsc_wgi_blake2s_ctx ctx;
	// Ci := Hash(Construction)
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_HASH_LEN, NULL, 0);
	tsc_wgi_blake2s_update(&ctx, construction, length);
	tsc_wgi_blake2s_final(&ctx, chaining_key);
	// Hi := Hash(Ci || Identifier)
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_HASH_LEN, NULL, 0);
	tsc_wgi_blake2s_update(&ctx, chaining_key, WIREGUARD_HASH_LEN);
	tsc_wgi_blake2s_update(&ctx, IDENTIFIER, (sizeof(IDENTIFIER) - 1));
	tsc_wgi_blake2s_final(&ctx, hash);
}

void tsc_wgi_init(struct tsc_wg *device) {
	initial_hashes(CONSTRUCTION, sizeof(CONSTRUCTION) - 1, device->construction_hash, device->identifier_hash);
#if TSC_ENABLE_HYBRID
	initial_hashes(HYBRID_CONSTRUCTION, sizeof(HYBRID_CONSTRUCTION) - 1,
		device->hybrid_construction_hash, device->hybrid_identifier_hash);
#endif
}

struct tsc_wg_peer *tsc_wgi_peer_alloc(struct tsc_wg *device) {
	struct tsc_wg_peer *result = NULL;
	struct tsc_wg_peer *tmp;
	size_t x;
	for (x=0; x < device->peer_capacity; x++) {
		tmp = &device->peers[x];
		if (!tmp->valid) {
			result = tmp;
			break;
		}
	}
	return result;
}

struct tsc_wg_peer *tsc_wgi_peer_lookup_by_pubkey(struct tsc_wg *device, uint8_t *public_key) {
	struct tsc_wg_peer *result = NULL;
	struct tsc_wg_peer *tmp;
	size_t x;
	for (x=0; x < device->peer_capacity; x++) {
		tmp = &device->peers[x];
		if (tmp->valid) {
			if (memcmp(tmp->public_key, public_key, WIREGUARD_PUBLIC_KEY_LEN) == 0) {
				result = tmp;
				break;
			}
		}
	}
	return result;
}

size_t tsc_wgi_peer_index(struct tsc_wg *device, struct tsc_wg_peer *peer) {
	size_t result = SIZE_MAX;
	size_t x;
	for (x=0; x < device->peer_capacity; x++) {
		if (peer == &device->peers[x]) {
			result = x;
			break;
		}
	}
	return result;
}

struct tsc_wg_peer *tsc_wgi_peer_lookup_by_peer_index(struct tsc_wg *device, size_t peer_index) {
	struct tsc_wg_peer *result = NULL;
	if (peer_index < device->peer_capacity) {
		if (device->peers[peer_index].valid) {
			result = &device->peers[peer_index];
		}
	}
	return result;
}

struct tsc_wg_peer *tsc_wgi_peer_lookup_by_receiver(struct tsc_wg *device, uint32_t receiver) {
	struct tsc_wg_peer *result = NULL;
	struct tsc_wg_peer *tmp;
	size_t x;
	for (x=0; x < device->peer_capacity; x++) {
		tmp = &device->peers[x];
		if (tmp->valid) {
			if ((tmp->curr_keypair.valid && (tmp->curr_keypair.local_index == receiver)) ||
				(tmp->next_keypair.valid && (tmp->next_keypair.local_index == receiver)) ||
				(tmp->prev_keypair.valid && (tmp->prev_keypair.local_index == receiver))
				) {
				result = tmp;
				break;
			}
		}
	}
	return result;
}

struct tsc_wg_peer *tsc_wgi_peer_lookup_by_handshake(struct tsc_wg *device, uint32_t receiver) {
	struct tsc_wg_peer *result = NULL;
	struct tsc_wg_peer *tmp;
	size_t x;
	for (x=0; x < device->peer_capacity; x++) {
		tmp = &device->peers[x];
		if (tmp->valid) {
			if (tmp->handshake.valid && tmp->handshake.initiator && (tmp->handshake.local_index == receiver)) {
				result = tmp;
				break;
			}
		}
	}
	return result;
}

bool tsc_wgi_expired(struct tsc_wg *device, uint64_t created_millis, uint32_t valid_seconds) {
	uint64_t diff = tsc_wgi_sys_now(device) - created_millis;
	return (diff >= (valid_seconds * 1000));
}


static void generate_cookie_secret(struct tsc_wg *device) {
	tsc_wgi_random_bytes(device, device->cookie_secret, WIREGUARD_HASH_LEN);
	device->cookie_secret_millis = tsc_wgi_sys_now(device);
}

static void generate_peer_cookie(struct tsc_wg *device, uint8_t *cookie, uint8_t *source_addr_port, size_t source_length) {
	tsc_wgi_blake2s_ctx ctx;

	if (tsc_wgi_expired(device, device->cookie_secret_millis, COOKIE_SECRET_MAX_AGE)) {
		// Generate new random bytes
		generate_cookie_secret(device);
	}

	// Mac(key, input) Keyed-Blake2s(key, input, 16), the keyed MAC variant of the BLAKE2s hash function, returning 16 bytes of output
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_COOKIE_LEN, device->cookie_secret, WIREGUARD_HASH_LEN);
	// 5.4.7 Under Load: Cookie Reply Message
	// Mix in the IP address and port - have the IP layer pass this in as byte array to avoid using Lwip specific APIs in this module
	if ((source_addr_port) && (source_length > 0)) {
		tsc_wgi_blake2s_update(&ctx, source_addr_port, source_length);
	}
	tsc_wgi_blake2s_final(&ctx, cookie);
}

static void tsc_wgi_mac(uint8_t *dst, const void *message, size_t len, const uint8_t *key, size_t keylen) {
	tsc_wgi_blake2s(dst, WIREGUARD_COOKIE_LEN, key, keylen, message, len);
}

static void tsc_wgi_mac_key(uint8_t *key, const uint8_t *public_key, const uint8_t *label, size_t label_len) {
	blake2s_ctx ctx;
	blake2s_init(&ctx, WIREGUARD_SESSION_KEY_LEN, NULL, 0);
	blake2s_update(&ctx, label, label_len);
	blake2s_update(&ctx, public_key, WIREGUARD_PUBLIC_KEY_LEN);
	blake2s_final(&ctx, key);
}

static void tsc_wgi_mix_hash(uint8_t *hash, const uint8_t *src, size_t src_len) {
	tsc_wgi_blake2s_ctx ctx;
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_HASH_LEN, NULL, 0);
	tsc_wgi_blake2s_update(&ctx, hash, WIREGUARD_HASH_LEN);
	tsc_wgi_blake2s_update(&ctx, src, src_len);
	tsc_wgi_blake2s_final(&ctx, hash);
}

static void tsc_wgi_hmac(uint8_t *digest, const uint8_t *key, size_t key_len, const uint8_t *text, size_t text_len) {
	// Adapted from appendix example in RFC2104 to use BLAKE2S instead of MD5 - https://tools.ietf.org/html/rfc2104
	tsc_wgi_blake2s_ctx ctx;
	uint8_t k_ipad[WIREGUARD_BLAKE2S_BLOCK_SIZE]; // inner padding - key XORd with ipad
	uint8_t k_opad[WIREGUARD_BLAKE2S_BLOCK_SIZE]; // outer padding - key XORd with opad

	uint8_t tk[WIREGUARD_HASH_LEN];
	int i;
	// if key is longer than BLAKE2S_BLOCK_SIZE bytes reset it to key=BLAKE2S(key)
	if (key_len > WIREGUARD_BLAKE2S_BLOCK_SIZE) {
		tsc_wgi_blake2s_ctx tctx;
		tsc_wgi_blake2s_init(&tctx, WIREGUARD_HASH_LEN, NULL, 0);
		tsc_wgi_blake2s_update(&tctx, key, key_len);
		tsc_wgi_blake2s_final(&tctx, tk);
		key = tk;
		key_len = WIREGUARD_HASH_LEN;
	}

	// the HMAC transform looks like:
	// HASH(K XOR opad, HASH(K XOR ipad, text))
	// where K is an n byte key
	// ipad is the byte 0x36 repeated BLAKE2S_BLOCK_SIZE times
	// opad is the byte 0x5c repeated BLAKE2S_BLOCK_SIZE times
	// and text is the data being protected
	memset(k_ipad, 0, sizeof(k_ipad));
	memset(k_opad, 0, sizeof(k_opad));
	memcpy(k_ipad, key, key_len);
	memcpy(k_opad, key, key_len);

	// XOR key with ipad and opad values
	for (i=0; i < WIREGUARD_BLAKE2S_BLOCK_SIZE; i++) {
		k_ipad[i] ^= 0x36;
		k_opad[i] ^= 0x5c;
	}
	// perform inner HASH
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_HASH_LEN, NULL, 0); // init context for 1st pass
	tsc_wgi_blake2s_update(&ctx, k_ipad, WIREGUARD_BLAKE2S_BLOCK_SIZE); // start with inner pad
	tsc_wgi_blake2s_update(&ctx, text, text_len); // then text of datagram
	tsc_wgi_blake2s_final(&ctx, digest); // finish up 1st pass

	// perform outer HASH
	tsc_wgi_blake2s_init(&ctx, WIREGUARD_HASH_LEN, NULL, 0); // init context for 2nd pass
	tsc_wgi_blake2s_update(&ctx, k_opad, WIREGUARD_BLAKE2S_BLOCK_SIZE); // start with outer pad
	tsc_wgi_blake2s_update(&ctx, digest, WIREGUARD_HASH_LEN); // then results of 1st hash
	tsc_wgi_blake2s_final(&ctx, digest); // finish up 2nd pass
    crypto_zero(&ctx, sizeof(ctx));
    crypto_zero(k_ipad, sizeof(k_ipad));
    crypto_zero(k_opad, sizeof(k_opad));
    crypto_zero(tk, sizeof(tk));
}

static void tsc_wgi_kdf1(uint8_t *tau1, const uint8_t *chaining_key, const uint8_t *data, size_t data_len) {
	uint8_t tau0[WIREGUARD_HASH_LEN];
	uint8_t output[WIREGUARD_HASH_LEN + 1];

	// tau0 = Hmac(key, input)
	tsc_wgi_hmac(tau0, chaining_key, WIREGUARD_HASH_LEN, data, data_len);
	// tau1 := Hmac(tau0, 0x1)
	output[0] = 1;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, 1);
	memcpy(tau1, output, WIREGUARD_HASH_LEN);

	// Wipe intermediates
	crypto_zero(tau0, sizeof(tau0));
	crypto_zero(output, sizeof(output));
}

static void tsc_wgi_kdf2(uint8_t *tau1, uint8_t *tau2, const uint8_t *chaining_key, const uint8_t *data, size_t data_len) {
	uint8_t tau0[WIREGUARD_HASH_LEN];
	uint8_t output[WIREGUARD_HASH_LEN + 1];

	// tau0 = Hmac(key, input)
	tsc_wgi_hmac(tau0, chaining_key, WIREGUARD_HASH_LEN, data, data_len);
	// tau1 := Hmac(tau0, 0x1)
	output[0] = 1;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, 1);
	memcpy(tau1, output, WIREGUARD_HASH_LEN);

	// tau2 := Hmac(tau0,tau1 || 0x2)
	output[WIREGUARD_HASH_LEN] = 2;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, WIREGUARD_HASH_LEN + 1);
	memcpy(tau2, output, WIREGUARD_HASH_LEN);

	// Wipe intermediates
	crypto_zero(tau0, sizeof(tau0));
	crypto_zero(output, sizeof(output));
}

static void tsc_wgi_kdf3(uint8_t *tau1, uint8_t *tau2, uint8_t *tau3, const uint8_t *chaining_key, const uint8_t *data, size_t data_len) {
	uint8_t tau0[WIREGUARD_HASH_LEN];
	uint8_t output[WIREGUARD_HASH_LEN + 1];

	// tau0 = Hmac(key, input)
	tsc_wgi_hmac(tau0, chaining_key, WIREGUARD_HASH_LEN, data, data_len);
	// tau1 := Hmac(tau0, 0x1)
	output[0] = 1;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, 1);
	memcpy(tau1, output, WIREGUARD_HASH_LEN);

	// tau2 := Hmac(tau0,tau1 || 0x2)
	output[WIREGUARD_HASH_LEN] = 2;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, WIREGUARD_HASH_LEN + 1);
	memcpy(tau2, output, WIREGUARD_HASH_LEN);

	// tau3 := Hmac(tau0,tau1,tau2 || 0x3)
	output[WIREGUARD_HASH_LEN] = 3;
	tsc_wgi_hmac(output, tau0, WIREGUARD_HASH_LEN, output, WIREGUARD_HASH_LEN + 1);
	memcpy(tau3, output, WIREGUARD_HASH_LEN);

	// Wipe intermediates
	crypto_zero(tau0, sizeof(tau0));
	crypto_zero(output, sizeof(output));
}

bool tsc_wgi_check_replay(struct tsc_wg_keypair *keypair, uint64_t seq) {
	// Implementation of packet replay window - as per RFC2401
	// Adapted from code in Appendix C at https://tools.ietf.org/html/rfc2401
	uint64_t diff;
	bool result = false;
	size_t ReplayWindowSize = sizeof(keypair->replay_bitmap) * CHAR_BIT;

	// WireGuard data packet counter starts from 0 but algorithm expects packet numbers to start from 1
	seq++;

	if (seq != 0) {
		if (seq > keypair->replay_counter) {
			// new larger sequence number
			diff = seq - keypair->replay_counter;
			if (diff < ReplayWindowSize) {
				// In window
				keypair->replay_bitmap <<= diff;
				// set bit for this packet
				keypair->replay_bitmap |= 1;
			} else {
				// This packet has a "way larger"
				keypair->replay_bitmap = 1;
			}
			keypair->replay_counter = seq;
			// larger is good
			result = true;
		} else {
			diff = keypair->replay_counter - seq;
			if (diff < ReplayWindowSize) {
				if (keypair->replay_bitmap & (UINT64_C(1) << diff)) {
					// already seen
				} else {
					// mark as seen
					keypair->replay_bitmap |= (UINT64_C(1) << diff);
					// out of order but good
					result = true;
				}
			} else {
				// too old or wrapped
			}
		}
	} else {
		// first == 0 or wrapped
	}
	return result;
}

struct tsc_wg_keypair *tsc_wgi_get_peer_keypair_for_idx(struct tsc_wg_peer *peer, uint32_t idx) {
	if (peer->curr_keypair.valid && peer->curr_keypair.local_index == idx) {
		return &peer->curr_keypair;
	} else if (peer->next_keypair.valid && peer->next_keypair.local_index == idx) {
		return &peer->next_keypair;
	} else if (peer->prev_keypair.valid && peer->prev_keypair.local_index == idx) {
		return &peer->prev_keypair;
	}
	return NULL;
}

static uint32_t tsc_wgi_generate_unique_index(struct tsc_wg *device) {
	// We need a random 32-bit number but make sure it's not already been used in the context of this device
	uint32_t result;
	uint8_t buf[4];
	size_t x;
	struct tsc_wg_peer *peer;
	bool existing;
    unsigned attempt;
    /* A failed or stuck RNG must never hang a microcontroller. */
    for (attempt = 0; attempt < 128; ++attempt) {
        tsc_wgi_random_bytes(device, buf, sizeof(buf));
        if (device->random_failed) return 0;
        result = U8TO32_LITTLE(buf);
        if (result == 0 || result == UINT32_MAX) continue;
        existing = false;
        for (x = 0; x < device->peer_capacity; ++x) {
            peer = &device->peers[x];
            existing = existing || (result == peer->curr_keypair.local_index) ||
                (result == peer->prev_keypair.local_index) ||
                (result == peer->next_keypair.local_index) ||
                (result == peer->handshake.local_index);
        }
        if (!existing) return result;
    }
    device->random_failed = true;
    return 0;
}

static void tsc_wgi_clamp_private_key(uint8_t *key) {
	key[0] &= 248;
	key[31] = (key[31] & 127) | 64;
}

static void tsc_wgi_generate_private_key(struct tsc_wg *device, uint8_t *key) {
	tsc_wgi_random_bytes(device, key, WIREGUARD_PRIVATE_KEY_LEN);
	tsc_wgi_clamp_private_key(key);
}

static bool tsc_wgi_generate_public_key(uint8_t *public_key, const uint8_t *private_key) {
	static const uint8_t basepoint[WIREGUARD_PUBLIC_KEY_LEN] = { 9 };
	bool result = false;
	if (memcmp(private_key, zero_key, WIREGUARD_PUBLIC_KEY_LEN) != 0) {
		result = (tsc_wgi_x25519(public_key, private_key, basepoint) == 0);
	}
	return result;
}

bool tsc_wgi_check_mac1(struct tsc_wg *device, const uint8_t *data, size_t len, const uint8_t *mac1) {
	bool result = false;
	uint8_t calculated[WIREGUARD_COOKIE_LEN];
	tsc_wgi_mac(calculated, data, len, device->label_mac1_key, WIREGUARD_SESSION_KEY_LEN);
	if (crypto_equal(calculated, mac1, WIREGUARD_COOKIE_LEN)) {
		result = true;
	}
	return result;
}

bool tsc_wgi_check_mac2(struct tsc_wg *device, const uint8_t *data, size_t len, uint8_t *source_addr_port, size_t source_length, const uint8_t *mac2) {
	bool result = false;
	uint8_t cookie[WIREGUARD_COOKIE_LEN];
	uint8_t calculated[WIREGUARD_COOKIE_LEN];

	generate_peer_cookie(device, cookie, source_addr_port, source_length);

	tsc_wgi_mac(calculated, data, len, cookie, WIREGUARD_COOKIE_LEN);
	if (crypto_equal(calculated, mac2, WIREGUARD_COOKIE_LEN)) {
		result = true;
	}
	return result;
}

void tsc_wgi_keypair_destroy(struct tsc_wg_keypair *keypair) {
	crypto_zero(keypair, sizeof(struct tsc_wg_keypair));
	keypair->valid = false;
}

void tsc_wgi_keypair_update(struct tsc_wg_peer *peer, struct tsc_wg_keypair *received_keypair) {
	bool key_is_next = (received_keypair == &peer->next_keypair);
	if (key_is_next) {
		peer->prev_keypair = peer->curr_keypair;
		peer->curr_keypair = peer->next_keypair;
		tsc_wgi_keypair_destroy(&peer->next_keypair);
	}
}

static void add_new_keypair(struct tsc_wg_peer *peer, struct tsc_wg_keypair new_keypair) {
	if (new_keypair.initiator) {
		if (peer->next_keypair.valid) {
			peer->prev_keypair = peer->next_keypair;
			tsc_wgi_keypair_destroy(&peer->next_keypair);
		} else  {
			peer->prev_keypair = peer->curr_keypair;
		}
		peer->curr_keypair = new_keypair;
	} else {
		peer->next_keypair =  new_keypair;
		tsc_wgi_keypair_destroy(&peer->prev_keypair);
	}
}

void tsc_wgi_start_session(struct tsc_wg_peer *peer, bool initiator) {
 struct tsc_wg *device = peer->device;
	struct tsc_wg_handshake *handshake = &peer->handshake;
	struct tsc_wg_keypair new_keypair;

	crypto_zero(&new_keypair, sizeof(struct tsc_wg_keypair));
	new_keypair.initiator = initiator;
	new_keypair.hybrid = handshake->hybrid;
	new_keypair.local_index = handshake->local_index;
	new_keypair.remote_index = handshake->remote_index;

	new_keypair.keypair_millis = tsc_wgi_sys_now(device);
	new_keypair.sending_valid = true;
	new_keypair.receiving_valid = true;

	// 5.4.5 Transport Data Key Derivation
	// (Tsendi = Trecvr, Trecvi = Tsendr) := Kdf2(Ci = Cr,E)
	if (new_keypair.initiator) {
		tsc_wgi_kdf2(new_keypair.sending_key, new_keypair.receiving_key, handshake->chaining_key, NULL, 0);
	} else {
		tsc_wgi_kdf2(new_keypair.receiving_key, new_keypair.sending_key, handshake->chaining_key, NULL, 0);
	}

	new_keypair.replay_bitmap = 0;
	new_keypair.replay_counter = 0;

	new_keypair.last_tx = 0;
	new_keypair.last_rx = 0; // No packets received yet

	new_keypair.valid = true;

	// Eprivi = Epubi = Eprivr = Epubr = Ci = Cr := E
	crypto_zero(handshake->ephemeral_private, WIREGUARD_PUBLIC_KEY_LEN);
	crypto_zero(handshake->remote_ephemeral, WIREGUARD_PUBLIC_KEY_LEN);
	crypto_zero(handshake->hash, WIREGUARD_HASH_LEN);
	crypto_zero(handshake->chaining_key, WIREGUARD_HASH_LEN);
#if TSC_ENABLE_HYBRID
	crypto_zero(handshake->kem_seed, sizeof(handshake->kem_seed));
#endif
	handshake->remote_index = 0;
	handshake->local_index = 0;
	handshake->hybrid = false;
	handshake->retry = false;
	handshake->valid = false;

	add_new_keypair(peer, new_keypair);
    crypto_zero(&new_keypair, sizeof(new_keypair));
}

/* Hybrid messages insert the encrypted ML-KEM field after the ephemeral key. */
static size_t initiation_kem_len(bool hybrid) {
	return hybrid ? TSC_WGI_KEM_PUBLIC_LEN + WIREGUARD_AUTHTAG_LEN : 0;
}

static size_t response_kem_len(bool hybrid) {
	return hybrid ? TSC_WGI_KEM_CIPHERTEXT_LEN + WIREGUARD_AUTHTAG_LEN : 0;
}

size_t tsc_wgi_initiation_size(bool hybrid) {
	return sizeof(struct message_handshake_initiation) + initiation_kem_len(hybrid);
}

size_t tsc_wgi_response_size(bool hybrid) {
	return sizeof(struct message_handshake_response) + response_kem_len(hybrid);
}

static void initial_state(struct tsc_wg *device, bool hybrid, uint8_t *chaining_key, uint8_t *hash) {
#if TSC_ENABLE_HYBRID
	if (hybrid) {
		memcpy(chaining_key, device->hybrid_construction_hash, WIREGUARD_HASH_LEN);
		memcpy(hash, device->hybrid_identifier_hash, WIREGUARD_HASH_LEN);
		return;
	}
#else
	(void)hybrid;
#endif
	memcpy(chaining_key, device->construction_hash, WIREGUARD_HASH_LEN);
	memcpy(hash, device->identifier_hash, WIREGUARD_HASH_LEN);
}

static void add_macs(struct tsc_wg *device, struct tsc_wg_peer *peer, uint8_t *message, size_t len) {
	// 5.4.4 Cookie MACs
	// msg.mac1 := Mac(Hash(Label-Mac1 || Spubm' ), msgA)
	tsc_wgi_mac(message + len - 2 * WIREGUARD_COOKIE_LEN, message, len - 2 * WIREGUARD_COOKIE_LEN, peer->label_mac1_key, WIREGUARD_SESSION_KEY_LEN);
	// if Lm = E or Lm >= 120: msg.mac2 := 0, otherwise msg.mac2 := Mac(Lm, msgB)
	if ((!peer->cookie_valid) || tsc_wgi_expired(device, peer->cookie_millis, COOKIE_SECRET_MAX_AGE)) {
		crypto_zero(message + len - WIREGUARD_COOKIE_LEN, WIREGUARD_COOKIE_LEN);
	} else {
		tsc_wgi_mac(message + len - WIREGUARD_COOKIE_LEN, message, len - WIREGUARD_COOKIE_LEN, peer->cookie, WIREGUARD_COOKIE_LEN);
	}
}

uint8_t tsc_wgi_get_message_type(const uint8_t *data, size_t len) {
	uint8_t result = MESSAGE_INVALID;
	// Tailscale marks retried handshakes in the top bit of the type field.
	// The flag is not authenticated; other message types must not carry it.
	const bool retry = len >= 4 && data[3] == 0x80;
	if (len >= 4 && data[1] == 0 && data[2] == 0 && (data[3] == 0 || retry)) {
		switch (data[0]) {
			case MESSAGE_HANDSHAKE_INITIATION:
				if (len == tsc_wgi_initiation_size(false) ||
						(TSC_ENABLE_HYBRID && len == tsc_wgi_initiation_size(true))) {
					result = MESSAGE_HANDSHAKE_INITIATION;
				}
				break;
			case MESSAGE_HANDSHAKE_RESPONSE:
				if (len == tsc_wgi_response_size(false) ||
						(TSC_ENABLE_HYBRID && len == tsc_wgi_response_size(true))) {
					result = MESSAGE_HANDSHAKE_RESPONSE;
				}
				break;
			case MESSAGE_COOKIE_REPLY:
				if (!retry && len == sizeof(struct message_cookie_reply)) {
					result = MESSAGE_COOKIE_REPLY;
				}
				break;
			case MESSAGE_TRANSPORT_DATA:
				if (!retry && len >= sizeof(struct message_transport_data) + WIREGUARD_AUTHTAG_LEN) {
					result = MESSAGE_TRANSPORT_DATA;
				}
				break;
			default:
				break;
		}
	}
	return result;
}

struct tsc_wg_peer *tsc_wgi_process_initiation_message(struct tsc_wg *device, const uint8_t *msg, size_t length) {
	struct tsc_wg_peer *ret_peer = NULL;
	struct tsc_wg_peer *peer = NULL;
	struct tsc_wg_handshake *handshake;
	const bool hybrid = length != tsc_wgi_initiation_size(false);
	const size_t kem_len = initiation_kem_len(hybrid);
	const uint8_t *ephemeral = msg + 8;
	const uint8_t *enc_static = ephemeral + WIREGUARD_PUBLIC_KEY_LEN + kem_len;
	const uint8_t *enc_timestamp = enc_static + WIREGUARD_PUBLIC_KEY_LEN + WIREGUARD_AUTHTAG_LEN;
	uint8_t key[WIREGUARD_SESSION_KEY_LEN];
	uint8_t chaining_key[WIREGUARD_HASH_LEN];
	uint8_t hash[WIREGUARD_HASH_LEN];
	uint8_t s[WIREGUARD_PUBLIC_KEY_LEN];
	uint8_t t[WIREGUARD_TAI64N_LEN];
	uint8_t dh_calculation[WIREGUARD_PUBLIC_KEY_LEN];
	uint64_t static_nonce = 0;
	uint64_t now;
	bool rate_limit;
	bool replay;

	// We are the responder, other end is the initiator
	if (length != tsc_wgi_initiation_size(hybrid) || (hybrid && !TSC_ENABLE_HYBRID)) return NULL;

	// Ci := Hash(Construction), Hi := Hash(Ci || Identifier) (precalculated)
	initial_state(device, hybrid, chaining_key, hash);

	// Hi := Hash(Hi || Spubr)
	tsc_wgi_mix_hash(hash, device->public_key, WIREGUARD_PUBLIC_KEY_LEN);

	// Ci := Kdf1(Ci, Epubi)
	tsc_wgi_kdf1(chaining_key, chaining_key, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Hi := Hash(Hi || msg.ephemeral)
	tsc_wgi_mix_hash(hash, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Calculate DH(Eprivi,Spubr)
	tsc_wgi_x25519(dh_calculation, device->private_key, ephemeral);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto cleanup;

	// (Ci,k) := Kdf2(Ci,DH(Eprivi,Spubr))
	tsc_wgi_kdf2(chaining_key, key, chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);

#if TSC_ENABLE_HYBRID
	if (hybrid) {
		// msg.kem := AEAD(k, 0, EKEMpubi, Hi); the key is kept for the response
		const uint8_t *enc_kem = ephemeral + WIREGUARD_PUBLIC_KEY_LEN;
		if (!tsc_wgi_aead_decrypt(device->kem_scratch, enc_kem, kem_len, hash, WIREGUARD_HASH_LEN, 0, key) ||
				!tsc_wgi_kem_check(device->kem_scratch)) goto cleanup;
		// Hi := Hash(Hi || msg.kem)
		tsc_wgi_mix_hash(hash, enc_kem, kem_len);
		static_nonce = 1;
	}
#endif

	// msg.static := AEAD(k, 0 (hybrid: 1), Spubi, Hi)
	if (!tsc_wgi_aead_decrypt(s, enc_static, WIREGUARD_PUBLIC_KEY_LEN + WIREGUARD_AUTHTAG_LEN, hash, WIREGUARD_HASH_LEN, static_nonce, key)) goto cleanup;
	// Hi := Hash(Hi || msg.static)
	tsc_wgi_mix_hash(hash, enc_static, WIREGUARD_PUBLIC_KEY_LEN + WIREGUARD_AUTHTAG_LEN);

	peer = tsc_wgi_peer_lookup_by_pubkey(device, s);
	if (!peer && device->resolve_peer)
		peer = device->resolve_peer(device->hooks.user, device, s);
	// Both ends must expect the same kind of handshake; there is no fallback.
	if (!peer || peer->hybrid != hybrid) goto cleanup;
	handshake = &peer->handshake;

	// (Ci,k) := Kdf2(Ci,DH(Sprivi,Spubr))
	tsc_wgi_kdf2(chaining_key, key, chaining_key, peer->public_key_dh, WIREGUARD_PUBLIC_KEY_LEN);

	// msg.timestamp := AEAD(k, 0, Timestamp(), Hi)
	if (!tsc_wgi_aead_decrypt(t, enc_timestamp, WIREGUARD_TAI64N_LEN + WIREGUARD_AUTHTAG_LEN, hash, WIREGUARD_HASH_LEN, 0, key)) goto cleanup;
	// Hi := Hash(Hi || msg.timestamp)
	tsc_wgi_mix_hash(hash, enc_timestamp, WIREGUARD_TAI64N_LEN + WIREGUARD_AUTHTAG_LEN);

	now = tsc_wgi_sys_now(device);

	// Check that timestamp is increasing and we haven't had too many initiations (should only get one per peer every 5 seconds max?)
	replay = (memcmp(t, peer->greatest_timestamp, WIREGUARD_TAI64N_LEN) <= 0); // tai64n is big endian so we can use memcmp to compare
	rate_limit = peer->initiation_received && (now - peer->last_initiation_rx) < 500;

	if (!replay && !rate_limit) {
		// Success! Copy everything to peer
		/* Crossed initiations replace the single Noise state.
		 * Preserve our retry intent until the responder keys
		 * are confirmed, rather than waiting for key expiry. */
		if (handshake->valid && handshake->initiator)
			peer->send_handshake = true;
		peer->last_initiation_rx = now;
		peer->initiation_received = true;
		memcpy(peer->greatest_timestamp, t, WIREGUARD_TAI64N_LEN);
		memcpy(handshake->remote_ephemeral, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);
		memcpy(handshake->hash, hash, WIREGUARD_HASH_LEN);
		memcpy(handshake->chaining_key, chaining_key, WIREGUARD_HASH_LEN);
		handshake->remote_index = U8TO32_LITTLE(msg + 4);
		handshake->valid = true;
		handshake->initiator = false;
		handshake->hybrid = hybrid;
		handshake->retry = (msg[3] & 0x80) != 0;
		ret_peer = peer;
	}

cleanup:
	crypto_zero(key, sizeof(key));
	crypto_zero(hash, sizeof(hash));
	crypto_zero(chaining_key, sizeof(chaining_key));
	crypto_zero(dh_calculation, sizeof(dh_calculation));

	return ret_peer;
}

bool tsc_wgi_process_handshake_response(struct tsc_wg *device, struct tsc_wg_peer *peer, const uint8_t *src, size_t length) {
	struct tsc_wg_handshake *handshake = &peer->handshake;
	const bool hybrid = length != tsc_wgi_response_size(false);
	const size_t kem_len = response_kem_len(hybrid);
	const uint8_t *ephemeral = src + 12;
	const uint8_t *enc_empty = ephemeral + WIREGUARD_PUBLIC_KEY_LEN + kem_len;
	bool result = false;
	uint8_t key[WIREGUARD_SESSION_KEY_LEN];
	uint8_t hash[WIREGUARD_HASH_LEN];
	uint8_t chaining_key[WIREGUARD_HASH_LEN];
	uint8_t dh_calculation[WIREGUARD_PUBLIC_KEY_LEN];
	uint8_t tau[WIREGUARD_PUBLIC_KEY_LEN];

	if (!handshake->valid || !handshake->initiator || length != tsc_wgi_response_size(hybrid) ||
			handshake->hybrid != hybrid || peer->hybrid != hybrid) return false;

	memcpy(hash, handshake->hash, WIREGUARD_HASH_LEN);
	memcpy(chaining_key, handshake->chaining_key, WIREGUARD_HASH_LEN);

	// Cr := Kdf1(Cr,Epubr)
	tsc_wgi_kdf1(chaining_key, chaining_key, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Hr := Hash(Hr || msg.ephemeral)
	tsc_wgi_mix_hash(hash, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Calculate DH(Eprivr, Epubi)
	tsc_wgi_x25519(dh_calculation, handshake->ephemeral_private, ephemeral);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto cleanup;

#if TSC_ENABLE_HYBRID
	if (hybrid) {
		const uint8_t *enc_kem = ephemeral + WIREGUARD_PUBLIC_KEY_LEN;
		uint8_t shared[32];
		bool decapsulated;
		// (Cr, k) := Kdf2(Cr, DH(Eprivr, Epubi)); msg.kem := AEAD(k, 0, ct, Hr)
		tsc_wgi_kdf2(chaining_key, key, chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);
		if (!tsc_wgi_aead_decrypt(device->kem_scratch, enc_kem, kem_len, hash, WIREGUARD_HASH_LEN, 0, key)) goto cleanup;
		// Hr := Hash(Hr || msg.kem)
		tsc_wgi_mix_hash(hash, enc_kem, kem_len);
		// Cr := Kdf1(Cr, Decapsulate(EKEMprivi, ct))
		decapsulated = tsc_wgi_kem_decapsulate(shared, device->kem_scratch, handshake->kem_seed);
		if (decapsulated) tsc_wgi_kdf1(chaining_key, chaining_key, shared, sizeof(shared));
		crypto_zero(shared, sizeof(shared));
		if (!decapsulated) goto cleanup;
	} else
#endif
	{
		// Cr := Kdf1(Cr, DH(Eprivr, Epubi))
		tsc_wgi_kdf1(chaining_key, chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);
	}

	// Cr := Kdf1(Cr, DH(Eprivr, Spubi))
	tsc_wgi_x25519(dh_calculation, device->private_key, ephemeral);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto cleanup;
	tsc_wgi_kdf1(chaining_key, chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);

	// (Cr, t, k) := Kdf3(Cr, Q)
	tsc_wgi_kdf3(chaining_key, tau, key, chaining_key, peer->preshared_key, WIREGUARD_SESSION_KEY_LEN);

	// Hr := Hash(Hr | t)
	tsc_wgi_mix_hash(hash, tau, WIREGUARD_HASH_LEN);

	// msg.empty := AEAD(k, 0, E, Hr)
	if (tsc_wgi_aead_decrypt(NULL, enc_empty, WIREGUARD_AUTHTAG_LEN, hash, WIREGUARD_HASH_LEN, 0, key)) {
		// Hr := Hash(Hr | msg.empty) is not required as it is discarded
		memcpy(handshake->remote_ephemeral, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);
		memcpy(handshake->hash, hash, WIREGUARD_HASH_LEN);
		memcpy(handshake->chaining_key, chaining_key, WIREGUARD_HASH_LEN);
		handshake->remote_index = U8TO32_LITTLE(src + 4);
		result = true;
	}

cleanup:
	crypto_zero(key, sizeof(key));
	crypto_zero(hash, sizeof(hash));
	crypto_zero(chaining_key, sizeof(chaining_key));
	crypto_zero(dh_calculation, sizeof(dh_calculation));
	crypto_zero(tau, sizeof(tau));

	return result;
}

bool tsc_wgi_process_cookie_message(struct tsc_wg *device, struct tsc_wg_peer *peer, struct message_cookie_reply *src) {
	uint8_t cookie[WIREGUARD_COOKIE_LEN];
	bool result = false;

	if (peer->handshake_mac1_valid) {

		result = tsc_wgi_xaead_decrypt(cookie, src->enc_cookie, sizeof(src->enc_cookie), peer->handshake_mac1, WIREGUARD_COOKIE_LEN, src->nonce, peer->label_cookie_key);

		if (result) {
			// 5.4.7 Under Load: Cookie Reply Message
			// Upon receiving this message, if it is valid, the only thing the recipient of this message should do is store the cookie along with the time at which it was received
			memcpy(peer->cookie, cookie, WIREGUARD_COOKIE_LEN);
			peer->cookie_millis = tsc_wgi_sys_now(device);
            peer->cookie_valid = true;
			peer->handshake_mac1_valid = false;
		}
	} else {
		// We didn't send any initiation packet so we shouldn't be getting a cookie reply!
	}
	return result;
}

bool tsc_wgi_create_handshake_initiation(struct tsc_wg *device, struct tsc_wg_peer *peer, uint8_t *dst, size_t *length, bool retry) {
	struct tsc_wg_handshake *handshake = &peer->handshake;
	const bool hybrid = peer->hybrid;
	const size_t kem_len = initiation_kem_len(hybrid);
	const size_t len = tsc_wgi_initiation_size(hybrid);
	uint8_t *ephemeral = dst + 8;
	uint8_t *enc_static = ephemeral + WIREGUARD_PUBLIC_KEY_LEN + kem_len;
	uint8_t *enc_timestamp = enc_static + WIREGUARD_PUBLIC_KEY_LEN + WIREGUARD_AUTHTAG_LEN;
	uint8_t timestamp[WIREGUARD_TAI64N_LEN];
	uint8_t key[WIREGUARD_SESSION_KEY_LEN];
	uint8_t dh_calculation[WIREGUARD_PUBLIC_KEY_LEN];
	uint64_t static_nonce = 0;
	bool result = false;

	memset(dst, 0, len);
	if (hybrid && !TSC_ENABLE_HYBRID) return false;

	// Ci := Hash(Construction), Hi := Hash(Ci || Identifier) (precalculated)
	initial_state(device, hybrid, handshake->chaining_key, handshake->hash);

	// Hi := Hash(Hi || Spubr)
	tsc_wgi_mix_hash(handshake->hash, peer->public_key, WIREGUARD_PUBLIC_KEY_LEN);

	// (Eprivi, Epubi) := DH-Generate()
	tsc_wgi_generate_private_key(device, handshake->ephemeral_private);
	if (!tsc_wgi_generate_public_key(ephemeral, handshake->ephemeral_private)) goto initiation_cleanup;

	// Ci := Kdf1(Ci, Epubi)
	tsc_wgi_kdf1(handshake->chaining_key, handshake->chaining_key, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Hi := Hash(Hi || msg.ephemeral)
	tsc_wgi_mix_hash(handshake->hash, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Calculate DH(Eprivi,Spubr)
	tsc_wgi_x25519(dh_calculation, handshake->ephemeral_private, peer->public_key);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto initiation_cleanup;

	// (Ci,k) := Kdf2(Ci,DH(Eprivi,Spubr))
	tsc_wgi_kdf2(handshake->chaining_key, key, handshake->chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);

#if TSC_ENABLE_HYBRID
	if (hybrid) {
		// (EKEMprivi, EKEMpubi) := KEM-Generate(); msg.kem := AEAD(k, 0, EKEMpubi, Hi)
		uint8_t *enc_kem = ephemeral + WIREGUARD_PUBLIC_KEY_LEN;
		tsc_wgi_random_bytes(device, handshake->kem_seed, sizeof(handshake->kem_seed));
		if (!tsc_wgi_kem_public(device->kem_scratch, handshake->kem_seed) ||
				!tsc_wgi_aead_encrypt(enc_kem, device->kem_scratch, TSC_WGI_KEM_PUBLIC_LEN, handshake->hash, WIREGUARD_HASH_LEN, 0, key))
			goto initiation_cleanup;
		// Hi := Hash(Hi || msg.kem)
		tsc_wgi_mix_hash(handshake->hash, enc_kem, kem_len);
		static_nonce = 1;
	}
#endif

	// msg.static := AEAD(k, 0 (hybrid: 1), Spubi, Hi)
	if (!tsc_wgi_aead_encrypt(enc_static, device->public_key, WIREGUARD_PUBLIC_KEY_LEN, handshake->hash, WIREGUARD_HASH_LEN, static_nonce, key)) goto initiation_cleanup;

	// Hi := Hash(Hi || msg.static)
	tsc_wgi_mix_hash(handshake->hash, enc_static, WIREGUARD_PUBLIC_KEY_LEN + WIREGUARD_AUTHTAG_LEN);

	// (Ci,k) := Kdf2(Ci,DH(Sprivi,Spubr))
	// note DH(Sprivi,Spubr) is precomputed per peer
	tsc_wgi_kdf2(handshake->chaining_key, key, handshake->chaining_key, peer->public_key_dh, WIREGUARD_PUBLIC_KEY_LEN);

	// msg.timestamp := AEAD(k, 0, Timestamp(), Hi)
	tsc_wgi_tai64n_now(device, timestamp);
	if (!tsc_wgi_aead_encrypt(enc_timestamp, timestamp, WIREGUARD_TAI64N_LEN, handshake->hash, WIREGUARD_HASH_LEN, 0, key)) goto initiation_cleanup;

	// Hi := Hash(Hi || msg.timestamp)
	tsc_wgi_mix_hash(handshake->hash, enc_timestamp, WIREGUARD_TAI64N_LEN + WIREGUARD_AUTHTAG_LEN);

	dst[0] = MESSAGE_HANDSHAKE_INITIATION;
	// wireguard-go flags retried hybrid initiations; MACs cover the flag.
	if (hybrid && retry) dst[3] = 0x80;
	U32TO8_LITTLE(dst + 4, tsc_wgi_generate_unique_index(device));

	handshake->valid = true;
	handshake->initiator = true;
	handshake->hybrid = hybrid;
	handshake->retry = false;
	handshake->local_index = U8TO32_LITTLE(dst + 4);

	add_macs(device, peer, dst, len);
	*length = len;
	result = true;

initiation_cleanup:
	crypto_zero(timestamp, sizeof(timestamp));
	crypto_zero(key, sizeof(key));
	crypto_zero(dh_calculation, sizeof(dh_calculation));
	return result;
}

bool tsc_wgi_create_handshake_response(struct tsc_wg *device, struct tsc_wg_peer *peer, uint8_t *dst, size_t *length) {
	struct tsc_wg_handshake *handshake = &peer->handshake;
	const bool hybrid = handshake->hybrid;
	const size_t kem_len = response_kem_len(hybrid);
	const size_t len = tsc_wgi_response_size(hybrid);
	uint8_t *ephemeral = dst + 12;
	uint8_t *enc_empty = ephemeral + WIREGUARD_PUBLIC_KEY_LEN + kem_len;
	uint8_t key[WIREGUARD_SESSION_KEY_LEN];
	uint8_t dh_calculation[WIREGUARD_PUBLIC_KEY_LEN];
	uint8_t tau[WIREGUARD_HASH_LEN];
	bool result = false;

	memset(dst, 0, len);

	if (!handshake->valid || handshake->initiator || (hybrid && !TSC_ENABLE_HYBRID)) return false;

	// (Eprivr, Epubr) := DH-Generate()
	tsc_wgi_generate_private_key(device, handshake->ephemeral_private);
	if (!tsc_wgi_generate_public_key(ephemeral, handshake->ephemeral_private)) goto response_cleanup;

	// Cr := Kdf1(Cr,Epubr)
	tsc_wgi_kdf1(handshake->chaining_key, handshake->chaining_key, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Hr := Hash(Hr || msg.ephemeral)
	tsc_wgi_mix_hash(handshake->hash, ephemeral, WIREGUARD_PUBLIC_KEY_LEN);

	// Calculate DH(Eprivr, Epubi)
	tsc_wgi_x25519(dh_calculation, handshake->ephemeral_private, handshake->remote_ephemeral);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto response_cleanup;

#if TSC_ENABLE_HYBRID
	if (hybrid) {
		// The initiation left the peer's encapsulation key in kem_scratch.
		uint8_t *enc_kem = ephemeral + WIREGUARD_PUBLIC_KEY_LEN;
		uint8_t coins[32], shared[32];
		bool encapsulated;
		// (Cr, k) := Kdf2(Cr, DH(Eprivr, Epubi))
		tsc_wgi_kdf2(handshake->chaining_key, key, handshake->chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);
		// (ct, ss) := Encapsulate(EKEMpubi); msg.kem := AEAD(k, 0, ct, Hr)
		tsc_wgi_random_bytes(device, coins, sizeof(coins));
		encapsulated = tsc_wgi_kem_encapsulate(enc_kem, shared, device->kem_scratch, coins) &&
			tsc_wgi_aead_encrypt(enc_kem, enc_kem, TSC_WGI_KEM_CIPHERTEXT_LEN, handshake->hash, WIREGUARD_HASH_LEN, 0, key);
		if (encapsulated) {
			// Hr := Hash(Hr || msg.kem); Cr := Kdf1(Cr, ss)
			tsc_wgi_mix_hash(handshake->hash, enc_kem, kem_len);
			tsc_wgi_kdf1(handshake->chaining_key, handshake->chaining_key, shared, sizeof(shared));
		}
		crypto_zero(coins, sizeof(coins));
		crypto_zero(shared, sizeof(shared));
		if (!encapsulated) goto response_cleanup;
	} else
#endif
	{
		// Cr := Kdf1(Cr, DH(Eprivr, Epubi))
		tsc_wgi_kdf1(handshake->chaining_key, handshake->chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);
	}

	// Cr := Kdf1(Cr, DH(Eprivr, Spubi))
	tsc_wgi_x25519(dh_calculation, handshake->ephemeral_private, peer->public_key);
	if (crypto_equal(dh_calculation, zero_key, WIREGUARD_PUBLIC_KEY_LEN)) goto response_cleanup;
	tsc_wgi_kdf1(handshake->chaining_key, handshake->chaining_key, dh_calculation, WIREGUARD_PUBLIC_KEY_LEN);

	// (Cr, t, k) := Kdf3(Cr, Q)
	tsc_wgi_kdf3(handshake->chaining_key, tau, key, handshake->chaining_key, peer->preshared_key, WIREGUARD_SESSION_KEY_LEN);

	// Hr := Hash(Hr | t)
	tsc_wgi_mix_hash(handshake->hash, tau, WIREGUARD_HASH_LEN);

	// msg.empty := AEAD(k, 0, E, Hr)
	if (!tsc_wgi_aead_encrypt(enc_empty, NULL, 0, handshake->hash, WIREGUARD_HASH_LEN, 0, key)) goto response_cleanup;

	// Hr := Hash(Hr | msg.empty)
	tsc_wgi_mix_hash(handshake->hash, enc_empty, WIREGUARD_AUTHTAG_LEN);

	dst[0] = MESSAGE_HANDSHAKE_RESPONSE;
	// wireguard-go echoes the retry flag of a hybrid initiation.
	if (hybrid && handshake->retry) dst[3] = 0x80;
	U32TO8_LITTLE(dst + 8, handshake->remote_index);
	U32TO8_LITTLE(dst + 4, tsc_wgi_generate_unique_index(device));
	// Update handshake object too
	handshake->local_index = U8TO32_LITTLE(dst + 4);

	add_macs(device, peer, dst, len);
	*length = len;
	result = true;

response_cleanup:
	crypto_zero(key, sizeof(key));
	crypto_zero(dh_calculation, sizeof(dh_calculation));
	crypto_zero(tau, sizeof(tau));
	return result;
}

void tsc_wgi_create_cookie_reply(struct tsc_wg *device, struct message_cookie_reply *dst, const uint8_t *mac1, uint32_t index, uint8_t *source_addr_port, size_t source_length) {
	uint8_t cookie[WIREGUARD_COOKIE_LEN];
	crypto_zero(dst, sizeof(struct message_cookie_reply));
	dst->type = MESSAGE_COOKIE_REPLY;
	U32TO8_LITTLE(dst->receiver, index);
	tsc_wgi_random_bytes(device, dst->nonce, COOKIE_NONCE_LEN);
	generate_peer_cookie(device, cookie, source_addr_port, source_length);
	tsc_wgi_xaead_encrypt(dst->enc_cookie, cookie, WIREGUARD_COOKIE_LEN, mac1, WIREGUARD_COOKIE_LEN, dst->nonce, device->label_cookie_key);
}

bool tsc_wgi_peer_init(struct tsc_wg *device, struct tsc_wg_peer *peer, const uint8_t *public_key, const uint8_t *preshared_key) {
	// Clear out structure
	memset(peer, 0, sizeof(struct tsc_wg_peer));
    peer->device = device;

	if (device->valid) {
		// Copy across the public key into our peer structure
		memcpy(peer->public_key, public_key, WIREGUARD_PUBLIC_KEY_LEN);
		if (preshared_key) {
			memcpy(peer->preshared_key, preshared_key, WIREGUARD_SESSION_KEY_LEN);
		} else {
			crypto_zero(peer->preshared_key, WIREGUARD_SESSION_KEY_LEN);
		}

		if (tsc_wgi_x25519(peer->public_key_dh, device->private_key, peer->public_key) == 0) {
			// Zero out handshake
			memset(&peer->handshake, 0, sizeof(struct tsc_wg_handshake));
			peer->handshake.valid = false;

			// Zero out any cookie info - we haven't received one yet
			peer->cookie_millis = 0;
			memset(&peer->cookie, 0, WIREGUARD_COOKIE_LEN);

			// Precompute keys to deal with mac1/2 calculation
			tsc_wgi_mac_key(peer->label_mac1_key, peer->public_key, LABEL_MAC1, (sizeof(LABEL_MAC1) - 1));
			tsc_wgi_mac_key(peer->label_cookie_key, peer->public_key, LABEL_COOKIE, (sizeof(LABEL_COOKIE) - 1));

			peer->valid = true;
		} else {
			crypto_zero(peer->public_key_dh, WIREGUARD_PUBLIC_KEY_LEN);
		}
	}
	return peer->valid;
}

bool tsc_wgi_device_init(struct tsc_wg *device, const uint8_t *private_key) {
	// Set the private key and calculate public key from it
	memcpy(device->private_key, private_key, WIREGUARD_PRIVATE_KEY_LEN);
	// Ensure private key is correctly "clamped"
	tsc_wgi_clamp_private_key(device->private_key);
	device->valid = tsc_wgi_generate_public_key(device->public_key, device->private_key);
	if (device->valid) {
		generate_cookie_secret(device);
		// 5.4.4 Cookie MACs - The value Hash(Label-Mac1 || Spubm' ) above can be pre-computed.
		tsc_wgi_mac_key(device->label_mac1_key, device->public_key, LABEL_MAC1, (sizeof(LABEL_MAC1) - 1));
		// 5.4.7 Under Load: Cookie Reply Message - The value Hash(Label-Cookie || Spubm) above can be pre-computed.
		tsc_wgi_mac_key(device->label_cookie_key, device->public_key, LABEL_COOKIE, (sizeof(LABEL_COOKIE) - 1));

	} else {
		crypto_zero(device->private_key, WIREGUARD_PRIVATE_KEY_LEN);
	}
	return device->valid;
}

void tsc_wgi_encrypt_packet(uint8_t *dst, const uint8_t *src, size_t src_len, struct tsc_wg_keypair *keypair) {
	tsc_wgi_aead_encrypt(dst, src, src_len, NULL, 0, keypair->sending_counter, keypair->sending_key);
	keypair->sending_counter++;
}

bool tsc_wgi_decrypt_packet(uint8_t *dst, const uint8_t *src, size_t src_len, uint64_t counter, struct tsc_wg_keypair *keypair) {
	return tsc_wgi_aead_decrypt(dst, src, src_len, NULL, 0, counter, keypair->receiving_key);
}
