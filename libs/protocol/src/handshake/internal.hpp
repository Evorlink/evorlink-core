// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <initializer_list>
#include <string_view>
#include <utility>

#include <evorlink/io/span_byte_writer.hpp>
#include <evorlink/protocol/handshake/codec.hpp>
#include <evorlink/protocol/protocol_error.hpp>
#include <evorlink/protocol/wire/codec.hpp>

namespace evorlink::protocol::handshake::detail
{

using Bytes = std::span<const std::byte>;

inline auto ascii(std::string_view text) -> Bytes
{
    return std::as_bytes(std::span(text));
}

template <std::unsigned_integral T>
auto big_endian(T value) -> std::array<std::byte, sizeof(T)>
{
    if constexpr (std::endian::native == std::endian::little) {
        value = std::byteswap(value);
    }
    return std::bit_cast<std::array<std::byte, sizeof(T)>>(value);
}

inline auto concatenate(std::span<std::byte> output, std::initializer_list<Bytes> fields)
    -> common::Result<std::size_t>
{
    io::SpanByteWriter buffer(output);
    for (auto field : fields) {
        if (auto status = buffer.write_bytes(field); !status) [[unlikely]] {
            return std::unexpected(std::move(status.error()));
        }
    }
    return buffer.size();
}

// Check the exact header authenticated by both the sender and the receiver.
inline auto check_header(Bytes bytes, const Message & message) -> common::Status
{
    auto header = wire::decode_header(bytes);
    if (!header || header->header_length != bytes.size()) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidHeaderLength, "Expected a complete handshake header."
        });
    }

    std::array<std::byte, wire::MAX_HANDSHAKE_SIZE> encoded;
    auto size = encode_frame_header(message, header->session_id, bytes.subspan(wire::FIXED_HEADER_LENGTH), encoded);
    if (!size || !std::ranges::equal(bytes, std::span(encoded).first(*size))) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidTranscript, "Header does not match handshake message."
        });
    }
    return {};
}

inline auto valid_frame(const FrameView & frame) -> bool
{
    return frame.header.type == wire::PacketType::Handshake &&
           frame.header.header_length >= wire::FIXED_HEADER_LENGTH &&
           frame.bytes.size() == wire::packet_size(frame.header) &&
           frame.bytes.size() <= wire::MAX_HANDSHAKE_SIZE &&
           frame.header.payload_length == message_size(frame.message);
}

} // namespace evorlink::protocol::handshake::detail
