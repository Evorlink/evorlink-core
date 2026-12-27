// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>

namespace evorlink::protocol::wire
{

inline constexpr std::uint16_t MAGIC = 0x4556;
inline constexpr std::uint8_t VERSION = 0x01;
inline constexpr std::size_t FIXED_HEADER_LENGTH = 24;

enum class PacketType : std::uint8_t
{
    Handshake = 0x01,
    Data = 0x02,
    Control = 0x03,
};

constexpr auto is_valid_type(PacketType type) noexcept -> bool
{
    switch (type) {
    case PacketType::Handshake:
    case PacketType::Data:
    case PacketType::Control:
        return true;
    default:
        return false;
    }
}

struct FixedHeader
{
    std::uint16_t magic {MAGIC};
    std::uint8_t version {VERSION};
    PacketType type {PacketType::Handshake};
    std::uint8_t flags {};
    std::uint8_t header_length {FIXED_HEADER_LENGTH};
    std::uint16_t payload_length {};
    std::uint64_t session_id {};
    std::uint64_t sequence_number {};
};

} // namespace evorlink::protocol::wire
