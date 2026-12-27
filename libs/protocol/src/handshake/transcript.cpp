// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/handshake/transcript.hpp>

#include <evorlink/crypto/hash.hpp>

#include "internal.hpp"

namespace evorlink::protocol::handshake
{

namespace
{

auto validate_request(const RequestTranscript & request, const Random & random) -> bool
{
    const auto * initial = std::get_if<Init>(&request.initial.message);
    if (!initial || initial->cookie || initial->random != random || !detail::valid_frame(request.initial)) {
        return false;
    }
    if (!request.retry || !request.retried_init) {
        return !request.retry && !request.retried_init;
    }

    const auto * retry = std::get_if<Retry>(&request.retry->message);
    const auto * retried = std::get_if<Init>(&request.retried_init->message);
    return retry && retried && detail::valid_frame(*request.retry) && detail::valid_frame(*request.retried_init) &&
           retry->random == random && retried->random == random && retried->cookie == retry->cookie &&
           retried->noise_message == initial->noise_message &&
           std::ranges::equal(request.initial.extensions(), request.retried_init->extensions());
}

} // namespace

auto build_prologue(
    std::span<const std::byte> initial_header,
    const Random & random,
    std::span<std::byte> output
) -> common::Result<std::size_t>
{
    auto status = detail::check_header(initial_header, Init {});
    if (!status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }

    constexpr std::array type {static_cast<std::byte>(MessageType::Init)};
    constexpr std::array no_cookie {std::byte {}};

    return detail::concatenate(output, {detail::ascii("Evorlink-UDP/v1"), initial_header, type, random, no_cookie});
}

auto compute_binding(
    const RequestTranscript & request,
    std::span<const std::byte> response_header,
    const Random & random
) -> common::Result<crypto::Digest>
{
    if (!validate_request(request, random)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidTranscript, "Inconsistent handshake request."
        });
    }

    auto status = detail::check_header(response_header, Response {});
    if (!status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }

    constexpr std::array type {static_cast<std::byte>(MessageType::Response)};
    std::array<std::byte, 4 * wire::MAX_HANDSHAKE_SIZE> buffer;
    auto size = detail::concatenate(buffer, {
        request.initial.without_checksum(),
        request.retry ? request.retry->without_checksum() : detail::Bytes {},
        request.retried_init ? request.retried_init->without_checksum() : detail::Bytes {},
        response_header, type, random
    });
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }

    return crypto::sha256(std::span(buffer).first(*size));
}

auto compute_confirm_digest(std::span<const std::byte> confirm_header) -> common::Result<crypto::Digest>
{
    auto status = detail::check_header(confirm_header, Confirm {});
    if (!status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }

    constexpr std::array type {static_cast<std::byte>(MessageType::Confirm)};
    std::array<std::byte, wire::MAX_HANDSHAKE_SIZE> buffer;
    auto size = detail::concatenate(buffer, {confirm_header, type});
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }

    return crypto::sha256(std::span(buffer).first(*size));
}

} // namespace evorlink::protocol::handshake
