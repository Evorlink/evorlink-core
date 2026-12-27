// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <functional>
#include <memory>
#include <span>

#include <evorlink/crypto/types.hpp>

struct NoiseHandshakeState_s;

namespace evorlink::crypto
{

struct NoiseSplit
{
    Digest handshake_hash;
    PublicKey peer_static;
    SecretKey first;
    SecretKey second;
};

// One Noise_XK_25519_ChaChaPoly_SHA256 attempt. Serialize access to each instance.
class NoiseXK final
{
private:
    friend struct NoiseVectorTest;

    struct Deleter
    {
        void operator()(NoiseHandshakeState_s * state) const noexcept;
    };

private:
    NoiseXK() = default;

public:
    [[nodiscard]]
    static auto initiator(const SecretKey & local, const PublicKey & server, std::span<const std::byte> prologue)
        -> common::Result<NoiseXK>;

    [[nodiscard]]
    static auto responder(const SecretKey & local, std::span<const std::byte> prologue) -> common::Result<NoiseXK>;

    // Returns the actual number of bytes written. Cache these bytes for retransmissions.
    [[nodiscard]]
    auto write_message(std::span<const std::byte> payload, std::span<std::byte> message) -> common::Result<std::size_t>;

    // The optional validator receives the authenticated payload before state is committed.
    // A rejected read leaves both the state and caller's output unchanged.
    using Validator = std::function<bool(std::span<const std::byte>)>;

    [[nodiscard]]
    auto read_message(
        std::span<const std::byte> message,
        std::span<std::byte> payload,
        const Validator & validate = {}
    ) -> common::Result<std::size_t>;

    // One-shot. Returns Noise Split() keys in initiator-to-responder order on both peers.
    [[nodiscard]]
    auto split() -> common::Result<NoiseSplit>;

private:
    static auto start(
        const SecretKey & local,
        const PublicKey * peer,
        std::span<const std::byte> prologue
    ) -> common::Result<NoiseXK>;

private:
    std::unique_ptr<NoiseHandshakeState_s, Deleter> state_;
    unsigned step_ {};
};

} // namespace evorlink::crypto
