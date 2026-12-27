// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int evorlink_x25519_canonical(const uint8_t public_key[32]);

struct NoiseHandshakeState_s;
int evorlink_noise_read_candidate(
    struct NoiseHandshakeState_s **dest, const struct NoiseHandshakeState_s *source);
int evorlink_noise_split(
    struct NoiseHandshakeState_s *state, uint8_t first[32], uint8_t second[32]);

#ifdef __cplusplus
}
#endif
