// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <array>
#include <utility>

#include <evorlink/crypto/random.hpp>
#include <evorlink/crypto/secure_memory.hpp>
#include <evorlink/protocol/handshake/codec.hpp>
#include <evorlink/protocol/handshake/keys.hpp>
#include <evorlink/protocol/handshake/proof.hpp>
#include <evorlink/protocol/handshake/transcript.hpp>
#include <evorlink/protocol/protocol_error.hpp>
#include <evorlink/session/session.hpp>

namespace evorlink::session::detail
{

namespace handshake = protocol::handshake;
using Bytes = std::span<const std::byte>;
using ResponsePayload = std::array<std::byte, std::tuple_size_v<crypto::Digest> + sizeof(std::uint16_t)>;
using protocol::ProtocolErrorCode;

inline auto failure(ProtocolErrorCode code, const char * message)
{
    return std::unexpected(common::Error {code, message});
}

inline auto unexpected_frame()
{
    return failure(ProtocolErrorCode::InvalidState, "Unexpected handshake frame.");
}

inline auto valid_limit(std::uint16_t limit) -> bool
{
    return limit >= 256 && limit <= protocol::wire::MAX_FRAME_SIZE;
}

inline auto encode_limit(std::uint16_t limit) -> std::array<std::byte, 2>
{
    return {static_cast<std::byte>(limit >> 8), static_cast<std::byte>(limit & 0xff)};
}

inline auto decode_limit(Bytes data) -> std::uint16_t
{
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(data[0]) << 8) | std::to_integer<unsigned>(data[1]));
}

inline auto encode(
    const handshake::Message & message,
    std::uint64_t session_id,
    Bytes extensions = {}
) -> common::Result<Datagram>
{
    Datagram buffer(protocol::wire::MAX_HANDSHAKE_SIZE);
    auto size = handshake::encode_frame(message, session_id, extensions, buffer);
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }
    buffer.resize(*size);
    return buffer;
}

inline auto encode_header(
    const handshake::Message & message,
    std::uint64_t session_id,
    Bytes extensions = {}
) -> common::Result<Datagram>
{
    Datagram buffer(protocol::wire::MAX_HANDSHAKE_SIZE);
    auto size = handshake::encode_frame_header(message, session_id, extensions, buffer);
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }
    buffer.resize(*size);
    return buffer;
}

} // namespace evorlink::session::detail
