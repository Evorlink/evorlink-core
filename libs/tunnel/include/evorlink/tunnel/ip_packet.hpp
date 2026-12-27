// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include <asio/ip/address_v4.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::tunnel
{

// Borrows one IP packet. Keep the backing bytes alive and unchanged while using the view.
class IpPacketView final
{
private:
    explicit IpPacketView(std::span<const std::byte> packet) noexcept;

public:
    // Check IPv4 framing only. Options and payload remain opaque, checksums are not verified.
    [[nodiscard]]
    static auto parse(std::span<const std::byte> packet) -> common::Result<IpPacketView>;

    [[nodiscard]]
    auto version() const noexcept -> std::uint8_t;

    [[nodiscard]]
    auto header_length() const noexcept -> std::size_t;

    [[nodiscard]]
    auto total_length() const noexcept -> std::size_t;

    [[nodiscard]]
    auto protocol() const noexcept -> std::uint8_t;

    [[nodiscard]]
    auto source() const noexcept -> asio::ip::address_v4;

    [[nodiscard]]
    auto destination() const noexcept -> asio::ip::address_v4;

    // Includes the first fragment when the More Fragments flag is set.
    [[nodiscard]]
    auto is_fragment() const noexcept -> bool;

    [[nodiscard]]
    auto bytes() const noexcept -> std::span<const std::byte>;

    [[nodiscard]]
    auto header() const noexcept -> std::span<const std::byte>;

    [[nodiscard]]
    auto payload() const noexcept -> std::span<const std::byte>;

private:
    std::span<const std::byte> packet_;
};

} // namespace evorlink::tunnel
