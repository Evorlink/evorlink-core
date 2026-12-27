// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/protocol/wire/header.hpp>

namespace evorlink::protocol::wire
{

inline constexpr std::size_t CHECKSUM_LENGTH = 4;
inline constexpr std::size_t AUTH_TAG_LENGTH = 16;
inline constexpr std::size_t MAX_HANDSHAKE_SIZE = 256;
inline constexpr std::size_t MAX_FRAME_SIZE = 65507;

[[nodiscard]]
constexpr auto trailer_length(PacketType type) noexcept -> std::size_t
{
    switch (type) {
    case PacketType::Handshake:
        return CHECKSUM_LENGTH;
    case PacketType::Data:
    case PacketType::Control:
        return AUTH_TAG_LENGTH;
    default:
        return 0;
    }
}

[[nodiscard]]
constexpr auto packet_size(const FixedHeader & header) noexcept -> std::size_t
{
    return static_cast<std::size_t>(header.header_length) +
            static_cast<std::size_t>(header.payload_length) +
            trailer_length(header.type);
}

struct PacketView
{
    FixedHeader header {};
    std::span<const std::byte> extensions {};
    std::span<const std::byte> payload {};
    std::span<const std::byte> trailer {};
};

} // namespace evorlink::protocol::wire
