// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/handshake/proof.hpp>

#include <evorlink/crypto/hash.hpp>

#include "internal.hpp"

namespace evorlink::protocol::handshake
{

namespace
{

auto compute_proof(
    const crypto::SecretKey & finish_key,
    std::span<const std::byte> header,
    const Message & message
) -> common::Result<Proof>
{
    if (auto status = detail::check_header(header, message); !status) {
        return std::unexpected(std::move(status.error()));
    }

    std::array<std::byte, wire::MAX_HANDSHAKE_SIZE> buffer;
    std::ranges::copy(header, buffer.begin());
    if (auto status = encode_message(message, std::span(buffer).subspan(header.size())); !status) {
        return std::unexpected(std::move(status.error()));
    }
    const auto size = header.size() + message_size(message) - PROOF_LENGTH;
    return crypto::hmac_sha256(finish_key, std::span(buffer).first(size));
}

} // namespace

auto compute_ack_proof(const crypto::SecretKey & finish_key, std::span<const std::byte> header)
    -> common::Result<Proof>
{
    return compute_proof(finish_key, header, Ack {});
}

auto compute_reject_proof(
    const crypto::SecretKey & finish_key,
    std::span<const std::byte> header,
    std::uint16_t reason_code
) -> common::Result<Proof>
{
    return compute_proof(finish_key, header, Reject {.reason_code = reason_code});
}

auto verify_proof(const crypto::SecretKey & finish_key, const FrameView & frame) -> common::Status
{
    const auto * ack = std::get_if<Ack>(&frame.message);
    const auto * reject = std::get_if<Reject>(&frame.message);
    if ((!ack && !reject) || !detail::valid_frame(frame)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidMessageType, "Expected an ACK or REJECT frame."
        });
    }

    // Authenticate the exact wire prefix and ensure callers observe the same decoded result.
    const auto bytes = frame.without_checksum();
    const auto prefix = bytes.first(bytes.size() - PROOF_LENGTH);
    const auto & proof = ack ? ack->proof : reject->proof;
    if (auto status = crypto::verify_hmac_sha256(finish_key, prefix, proof); !status) {
        return status;
    }

    std::array<std::byte, wire::MAX_HANDSHAKE_SIZE> encoded;
    auto size = encode_frame(frame.message, frame.header.session_id, frame.extensions(), encoded);
    if (!size || !std::ranges::equal(frame.bytes, std::span(encoded).first(*size))) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidTranscript, "Handshake result does not match the received frame."
        });
    }
    return {};
}

} // namespace evorlink::protocol::handshake
