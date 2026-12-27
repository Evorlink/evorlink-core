// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

// Private adapter for the pinned Noise-C revision. Only XK/25519/ChaChaPoly/SHA256
// is exposed. All primitive operations, including the DH result check, use sodium.
#include "noise_backend.h"
#include "internal.h"

#include <sodium.h>
#include <string.h>

// Noise-C's factories reference all these constructors even for a fixed suite.
NoiseCipherState *noise_aesgcm_new(void) { return NULL; }
NoiseHashState *noise_blake2s_new(void) { return NULL; }
NoiseHashState *noise_blake2b_new(void) { return NULL; }
NoiseHashState *noise_sha512_new(void) { return NULL; }
NoiseDHState *noise_curve448_new(void) { return NULL; }
NoiseDHState *noise_newhope_new(void) { return NULL; }

typedef struct {
    NoiseDHState base;
    uint8_t secret[32];
    uint8_t public_key[32];
} X25519State;

int evorlink_x25519_canonical(const uint8_t public_key[32])
{
    // Evorlink identities use the canonical little-endian u coordinate.
    uint8_t modulus[32];
    memset(modulus, 0xff, sizeof(modulus));
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    return sodium_compare(public_key, modulus, 32) < 0 && !sodium_is_zero(public_key, 32);
}

static int validate_public(const NoiseDHState *state, const uint8_t *key)
{
    (void)state;
    return evorlink_x25519_canonical(key) ? NOISE_ERROR_NONE : NOISE_ERROR_INVALID_PUBLIC_KEY;
}

static int generate(NoiseDHState *state, const NoiseDHState *other)
{
    (void)other;
    randombytes_buf(state->private_key, 32);
    return crypto_scalarmult_curve25519_base(state->public_key, state->private_key);
}

static int set_private(NoiseDHState *state, const uint8_t *secret)
{
    memcpy(state->private_key, secret, 32);
    return crypto_scalarmult_curve25519_base(state->public_key, secret);
}

static int set_pair(NoiseDHState *state, const uint8_t *secret, const uint8_t *pub)
{
    if (set_private(state, secret) || sodium_memcmp(state->public_key, pub, 32)) {
        return NOISE_ERROR_INVALID_PUBLIC_KEY;
    }
    return NOISE_ERROR_NONE;
}

static int copy_key(NoiseDHState *dst, const NoiseDHState *src, const NoiseDHState *other)
{
    (void)other;
    memcpy(dst->private_key, src->private_key, 32);
    memcpy(dst->public_key, src->public_key, 32);
    return NOISE_ERROR_NONE;
}

static int calculate(const NoiseDHState *local, const NoiseDHState *peer, uint8_t *shared)
{
    if (crypto_scalarmult_curve25519(shared, local->private_key, peer->public_key) != 0) {
        sodium_memzero(shared, 32);
        return NOISE_ERROR_INVALID_PUBLIC_KEY;
    }
    return NOISE_ERROR_NONE;
}

NoiseDHState *noise_curve25519_new(void)
{
    X25519State *state = noise_new(X25519State);
    if (!state) return NULL;
    NoiseDHState *dh = &state->base;
    dh->dh_id = NOISE_DH_CURVE25519;
    dh->nulls_allowed = 0;
    dh->private_key_len = dh->public_key_len = dh->shared_key_len = 32;
    dh->private_key = state->secret;
    dh->public_key = state->public_key;
    dh->generate_keypair = generate;
    dh->set_keypair = set_pair;
    dh->set_keypair_private = set_private;
    dh->validate_public_key = validate_public;
    dh->copy = copy_key;
    dh->calculate = calculate;
    return dh;
}

typedef struct {
    NoiseCipherState base;
    uint8_t key[crypto_aead_chacha20poly1305_ietf_KEYBYTES];
} ChaChaState;

static void init_key(NoiseCipherState *state, const uint8_t *key)
{
    memcpy(((ChaChaState *)state)->key, key, state->key_len);
}

// Noise-C owns the handshake counter. Noise encodes it little-endian.
static void noise_nonce(uint8_t nonce[12], uint64_t n)
{
    memset(nonce, 0, 4);
    for (unsigned i = 0; i < 8; ++i) nonce[i + 4] = (uint8_t)(n >> (8 * i));
}

static int encrypt_payload(NoiseCipherState *state, const uint8_t *ad, size_t ad_len,
                           uint8_t *data, size_t len)
{
    uint8_t nonce[12];
    noise_nonce(nonce, state->n);
    return crypto_aead_chacha20poly1305_ietf_encrypt(data, NULL, data, len, ad, ad_len,
        NULL, nonce, ((ChaChaState *)state)->key) == 0 ? NOISE_ERROR_NONE : NOISE_ERROR_SYSTEM;
}

static int decrypt_payload(NoiseCipherState *state, const uint8_t *ad, size_t ad_len,
                           uint8_t *data, size_t len)
{
    uint8_t nonce[12];
    noise_nonce(nonce, state->n);
    return crypto_aead_chacha20poly1305_ietf_decrypt(data, NULL, NULL, data, len + state->mac_len,
        ad, ad_len, nonce, ((ChaChaState *)state)->key) == 0 ? NOISE_ERROR_NONE : NOISE_ERROR_MAC_FAILURE;
}

NoiseCipherState *noise_chachapoly_new(void)
{
    ChaChaState *state = noise_new(ChaChaState);
    if (!state) return NULL;
    state->base.cipher_id = NOISE_CIPHER_CHACHAPOLY;
    state->base.key_len = sizeof(state->key);
    state->base.mac_len = crypto_aead_chacha20poly1305_ietf_ABYTES;
    state->base.create = noise_chachapoly_new;
    state->base.init_key = init_key;
    state->base.encrypt = encrypt_payload;
    state->base.decrypt = decrypt_payload;
    return &state->base;
}

// A failed Noise-C read consumes its state. Snapshot only at XK message boundaries.
// The prologue has already been mixed. Hash operations reset their scratch context.
// All allocated DH and symmetric objects belong exclusively to the new state.
int evorlink_noise_read_candidate(NoiseHandshakeState **dest, const NoiseHandshakeState *src)
{
    if (src->action != NOISE_ACTION_READ_MESSAGE || src->symmetric->id.pattern_id != NOISE_PATTERN_XK)
        return NOISE_ERROR_INVALID_STATE;
    int err = noise_handshakestate_new_by_id(dest, &src->symmetric->id, src->role);
    if (err) return err;
    NoiseHandshakeState *copy = *dest;
    copy->action = src->action;
    copy->tokens = src->tokens;
    copy->requirements = src->requirements;
    memcpy(copy->symmetric->ck, src->symmetric->ck, sizeof(src->symmetric->ck));
    memcpy(copy->symmetric->h, src->symmetric->h, sizeof(src->symmetric->h));
    *(ChaChaState *)copy->symmetric->cipher = *(const ChaChaState *)src->symmetric->cipher;
    if ((err = noise_dhstate_copy(copy->dh_local_static, src->dh_local_static)) ||
        (err = noise_dhstate_copy(copy->dh_remote_static, src->dh_remote_static)) ||
        (err = noise_dhstate_copy(copy->dh_local_ephemeral, src->dh_local_ephemeral)) ||
        (err = noise_dhstate_copy(copy->dh_remote_ephemeral, src->dh_remote_ephemeral))) {
        noise_handshakestate_free(copy);
        *dest = NULL;
    }
    return err;
}

// Noise-C returns role-relative ciphers. Evorlink's KDF always consumes k1 || k2.
int evorlink_noise_split(NoiseHandshakeState *state, uint8_t first[32], uint8_t second[32])
{
    NoiseCipherState *send = NULL, *receive = NULL;
    int err = noise_handshakestate_split(state, &send, &receive);
    if (err) return err;
    const int initiator = state->role == NOISE_ROLE_INITIATOR;
    memcpy(first, ((ChaChaState *)(initiator ? send : receive))->key, 32);
    memcpy(second, ((ChaChaState *)(initiator ? receive : send))->key, 32);
    noise_cipherstate_free(send);
    noise_cipherstate_free(receive);
    return NOISE_ERROR_NONE;
}
