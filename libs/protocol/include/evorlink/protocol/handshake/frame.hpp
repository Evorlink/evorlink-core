// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/protocol/handshake/message.hpp>
#include <evorlink/protocol/wire/packet.hpp>

namespace evorlink::protocol::handshake
{

struct FrameView
{
    [[nodiscard]]
    auto header_bytes() const noexcept -> std::span<const std::byte>
    {
        return bytes.first(header.header_length);
    }

    [[nodiscard]]
    auto extensions() const noexcept -> std::span<const std::byte>
    {
        return header_bytes().subspan(wire::FIXED_HEADER_LENGTH);
    }

    [[nodiscard]]
    auto without_checksum() const noexcept -> std::span<const std::byte>
    {
        return bytes.first(bytes.size() - wire::CHECKSUM_LENGTH);
    }

    wire::FixedHeader header;
    Message message;
    std::span<const std::byte> bytes;
};

} // namespace evorlink::protocol::handshake
