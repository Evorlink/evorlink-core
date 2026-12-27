// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto
{

// IETF ChaCha20-Poly1305, detached tag. Use a unique nonce for each seal under a key.
// Input and output must be equal in length and either disjoint or exactly in place.
[[nodiscard]]
auto seal(
    const SecretKey & key, const Nonce & nonce, std::span<const std::byte> aad,
    std::span<const std::byte> plaintext, std::span<std::byte> ciphertext
) -> common::Result<AuthTag>;

// Authentication failure clears the plaintext buffer, including for in-place calls.
[[nodiscard]]
auto open(
    const SecretKey & key, const Nonce & nonce, std::span<const std::byte> aad,
    std::span<const std::byte> ciphertext, const AuthTag & tag, std::span<std::byte> plaintext
) -> common::Status;

} // namespace evorlink::crypto
