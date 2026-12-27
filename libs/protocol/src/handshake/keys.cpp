// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/handshake/keys.hpp>

#include <utility>

#include <evorlink/crypto/hkdf.hpp>
#include <evorlink/protocol/protocol_error.hpp>

namespace evorlink::protocol::handshake
{

auto derive_keys(const crypto::NoiseSplit & split) -> common::Result<HandshakeKeys>
{
    if (split.first.bytes().empty() || split.second.bytes().empty()) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidState, "Missing Noise split keys."
        });
    }

    auto prk = crypto::hkdf_sha256_extract(split.handshake_hash, split.first.bytes(), split.second.bytes());
    if (!prk) [[unlikely]] {
        return std::unexpected(std::move(prk.error()));
    }

    auto finish = crypto::hkdf_sha256_expand_key(*prk, "Evorlink-UDP/v1 finish");
    if (!finish) [[unlikely]] {
        return std::unexpected(std::move(finish.error()));
    }

    auto c2s = crypto::hkdf_sha256_expand_key(*prk, "Evorlink-UDP/v1 c2s");
    if (!c2s) [[unlikely]] {
        return std::unexpected(std::move(c2s.error()));
    }

    auto s2c = crypto::hkdf_sha256_expand_key(*prk, "Evorlink-UDP/v1 s2c");
    if (!s2c) [[unlikely]] {
        return std::unexpected(std::move(s2c.error()));
    }

    return HandshakeKeys {
        .finish = std::move(*finish),
        .c2s = std::move(*c2s),
        .s2c = std::move(*s2c),
    };
}

} // namespace evorlink::protocol::handshake
