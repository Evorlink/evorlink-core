// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/crypto/noise.hpp>

#include <algorithm>
#include <array>
#include <utility>
#include <vector>

#include <noise/protocol.h>

#include <evorlink/crypto/random.hpp>
#include <evorlink/crypto/secure_memory.hpp>

#include "internal.hpp"
#include "noise_backend.h"

namespace evorlink::crypto
{

using detail::failure;
using detail::input;
using detail::KeyAccess;
using detail::output;

namespace
{

// XK steps 1 and 2 carry e and a tag. Step 3 carries encrypted s and a tag.
constexpr std::array<std::size_t, 3> OVERHEAD {48, 48, 64};
constexpr std::size_t MAX_MESSAGE = 65535;

struct Scratch
{
    explicit Scratch(std::size_t size) : bytes(std::max<std::size_t>(size, 1)) {}
    ~Scratch() { secure_zero(bytes); }

    std::vector<std::byte> bytes;
};

auto noise_error(int error)
{
    switch (error) {
    case NOISE_ERROR_INVALID_PUBLIC_KEY:
    case NOISE_ERROR_INVALID_PRIVATE_KEY:
        return failure(CryptoErrorCode::InvalidKey, "Invalid Noise key.");
    case NOISE_ERROR_MAC_FAILURE:
        return failure(CryptoErrorCode::AuthenticationFailed, "Noise authentication failed.");
    case NOISE_ERROR_INVALID_LENGTH:
        return failure(CryptoErrorCode::InvalidLength, "Invalid Noise message size.");
    case NOISE_ERROR_INVALID_STATE:
        return failure(CryptoErrorCode::InvalidState, "Unexpected Noise operation.");
    default:
        return failure(CryptoErrorCode::OperationFailed, "Noise operation failed.");
    }
}

} // namespace

void NoiseXK::Deleter::operator()(NoiseHandshakeState_s * state) const noexcept
{
    noise_handshakestate_free(state);
}

auto NoiseXK::initiator(const SecretKey & local, const PublicKey & server, std::span<const std::byte> prologue)
    -> common::Result<NoiseXK>
{
    return start(local, &server, prologue);
}

auto NoiseXK::responder(const SecretKey & local, std::span<const std::byte> prologue)
    -> common::Result<NoiseXK>
{
    return start(local, nullptr, prologue);
}

auto NoiseXK::start(const SecretKey & local, const PublicKey * peer, std::span<const std::byte> prologue)
    -> common::Result<NoiseXK>
{
    if (auto status = initialize(); !status) {
        return std::unexpected(std::move(status.error()));
    }
    if (local.bytes().empty()) {
        return failure(CryptoErrorCode::InvalidKey, "Missing local Noise key.");
    }
    NoiseHandshakeState * raw = nullptr;
    int err = noise_handshakestate_new_by_name(&raw, "Noise_XK_25519_ChaChaPoly_SHA256",
                                               peer ? NOISE_ROLE_INITIATOR : NOISE_ROLE_RESPONDER);
    if (err) return noise_error(err);
    NoiseXK handshake;
    handshake.state_.reset(raw);
    err = noise_dhstate_set_keypair_private(noise_handshakestate_get_local_keypair_dh(raw),
                                           input(local.bytes()), SecretKey::SIZE);
    if (err) return noise_error(err);
    if (peer) {
        err = noise_dhstate_set_public_key(noise_handshakestate_get_remote_public_key_dh(raw),
                                          input(*peer), peer->size());
        if (err) return noise_error(err);
    }
    if (!prologue.empty()) {
        err = noise_handshakestate_set_prologue(raw, prologue.data(), prologue.size());
        if (err) return noise_error(err);
    }
    err = noise_handshakestate_start(raw);
    if (err) return noise_error(err);
    return handshake;
}

auto NoiseXK::write_message(std::span<const std::byte> payload, std::span<std::byte> message)
    -> common::Result<std::size_t>
{
    if (step_ >= OVERHEAD.size() || noise_handshakestate_get_action(state_.get()) != NOISE_ACTION_WRITE_MESSAGE) {
        return noise_error(NOISE_ERROR_INVALID_STATE);
    }
    if (payload.size() > MAX_MESSAGE - OVERHEAD[step_] || message.size() < payload.size() + OVERHEAD[step_]) {
        return noise_error(NOISE_ERROR_INVALID_LENGTH);
    }

    // Noise-C requires disjoint buffers and uses a mutable pointer even for its input.
    Scratch copy(payload.size());
    std::ranges::copy(payload, copy.bytes.begin());
    NoiseBuffer src {output(copy.bytes), payload.size(), payload.size()};
    NoiseBuffer dst {output(message), 0, payload.size() + OVERHEAD[step_]};
    if (const auto err = noise_handshakestate_write_message(state_.get(), &dst, &src)) {
        secure_zero(message.first(dst.max_size));
        state_.reset();
        return noise_error(err);
    }
    ++step_;
    return dst.size;
}

auto NoiseXK::read_message(std::span<const std::byte> message, std::span<std::byte> payload,
                           const Validator & validate) -> common::Result<std::size_t>
{
    if (step_ >= OVERHEAD.size() || noise_handshakestate_get_action(state_.get()) != NOISE_ACTION_READ_MESSAGE) {
        return noise_error(NOISE_ERROR_INVALID_STATE);
    }
    if (message.size() > MAX_MESSAGE || message.size() < OVERHEAD[step_] ||
        payload.size() < message.size() - OVERHEAD[step_]) {
        return noise_error(NOISE_ERROR_INVALID_LENGTH);
    }

    NoiseHandshakeState * raw = nullptr;
    if (const auto err = evorlink_noise_read_candidate(&raw, state_.get())) {
        return noise_error(err);
    }
    decltype(state_) candidate(raw);
    Scratch copy(message.size());
    std::ranges::copy(message, copy.bytes.begin());
    Scratch plaintext(message.size() - OVERHEAD[step_]);
    NoiseBuffer src {output(copy.bytes), message.size(), message.size()};
    NoiseBuffer dst {output(plaintext.bytes), 0, message.size() - OVERHEAD[step_]};
    if (const auto err = noise_handshakestate_read_message(raw, &src, &dst)) {
        return noise_error(err);
    }
    auto result = std::span<const std::byte>(plaintext.bytes).first(dst.size);
    if (validate && !validate(result)) {
        return failure(CryptoErrorCode::AuthenticationFailed, "Noise payload rejected.");
    }
    std::ranges::copy(result, payload.begin());
    state_ = std::move(candidate);
    ++step_;
    return result.size();
}

auto NoiseXK::split() -> common::Result<NoiseSplit>
{
    if (noise_handshakestate_get_action(state_.get()) != NOISE_ACTION_SPLIT) {
        return noise_error(NOISE_ERROR_INVALID_STATE);
    }
    auto state = std::move(state_);
    NoiseSplit result {{}, {}, KeyAccess::create(), KeyAccess::create()};
    auto err = noise_handshakestate_get_handshake_hash(state.get(), output(result.handshake_hash),
                                                       result.handshake_hash.size());
    if (err) return noise_error(err);
    err = noise_dhstate_get_public_key(noise_handshakestate_get_remote_public_key_dh(state.get()),
                                      output(result.peer_static), result.peer_static.size());
    if (err) return noise_error(err);
    err = evorlink_noise_split(state.get(), output(KeyAccess::writable(result.first)),
                               output(KeyAccess::writable(result.second)));
    if (err) return noise_error(err);
    return result;
}

} // namespace evorlink::crypto
