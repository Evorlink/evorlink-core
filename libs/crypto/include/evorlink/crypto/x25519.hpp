// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto
{

// A private key can be generated with generate_key() or imported with SecretKey::from_bytes().
[[nodiscard]]
auto x25519_public_key(const SecretKey & private_key) -> common::Result<PublicKey>;

[[nodiscard]]
auto x25519(const SecretKey & private_key, const PublicKey & peer) -> common::Result<SecretKey>;

} // namespace evorlink::crypto
