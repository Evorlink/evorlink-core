// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/noise.hpp>

namespace evorlink::protocol::handshake
{

struct HandshakeKeys
{
    crypto::SecretKey finish;
    crypto::SecretKey c2s;
    crypto::SecretKey s2c;
};

[[nodiscard]]
auto derive_keys(const crypto::NoiseSplit & split) -> common::Result<HandshakeKeys>;

} // namespace evorlink::protocol::handshake
