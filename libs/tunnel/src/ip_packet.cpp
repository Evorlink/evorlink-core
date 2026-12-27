// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/tunnel/ip_packet.hpp>

#include <cstring>
#include <expected>

#include <evorlink/tunnel/tunnel_error.hpp>

namespace evorlink::tunnel
{

namespace
{

constexpr std::size_t IPV4_MIN_HEADER_LENGTH = 20;

auto read_u16(std::span<const std::byte, 2> bytes) noexcept -> std::uint16_t
{
    return (std::to_integer<std::uint16_t>(bytes[0]) << 8) | std::to_integer<std::uint16_t>(bytes[1]);
}

auto read_address(std::span<const std::byte, 4> bytes) noexcept -> asio::ip::address_v4
{
    asio::ip::address_v4::bytes_type address;
    std::memcpy(address.data(), bytes.data(), bytes.size());

    return asio::ip::address_v4(address);
}

} // namespace

IpPacketView::IpPacketView(std::span<const std::byte> packet) noexcept
    : packet_(packet)
{}

auto IpPacketView::parse(std::span<const std::byte> packet) -> common::Result<IpPacketView>
{
    if (packet.empty()) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::TruncatedIpHeader, "Empty IP packet."
        });
    }

    const IpPacketView view(packet);
    if (view.version() != 4) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::UnsupportedIpVersion, "Expected an IPv4 packet."
        });
    }
    if (view.header_length() < IPV4_MIN_HEADER_LENGTH) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidIpHeaderLength, "IPv4 header length is below 20 bytes."
        });
    }
    if (packet.size() < view.header_length()) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::TruncatedIpHeader, "Truncated IPv4 header or options."
        });
    }
    if (read_u16(packet.subspan<2, 2>()) != packet.size()) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidIpTotalLength, "IPv4 total length does not match the packet size."
        });
    }

    return view;
}

auto IpPacketView::version() const noexcept -> std::uint8_t
{
    return std::to_integer<std::uint8_t>(packet_[0]) >> 4;
}

auto IpPacketView::header_length() const noexcept -> std::size_t
{
    return (std::to_integer<std::size_t>(packet_[0]) & 0x0fU) * 4;
}

auto IpPacketView::total_length() const noexcept -> std::size_t
{
    return packet_.size();
}

auto IpPacketView::protocol() const noexcept -> std::uint8_t
{
    return std::to_integer<std::uint8_t>(packet_[9]);
}

auto IpPacketView::source() const noexcept -> asio::ip::address_v4
{
    return read_address(packet_.subspan<12, 4>());
}

auto IpPacketView::destination() const noexcept -> asio::ip::address_v4
{
    return read_address(packet_.subspan<16, 4>());
}

auto IpPacketView::is_fragment() const noexcept -> bool
{
    // More Fragments or a nonzero fragment offset. Ignore Don't Fragment.
    return (read_u16(packet_.subspan<6, 2>()) & 0x3fffU) != 0;
}

auto IpPacketView::bytes() const noexcept -> std::span<const std::byte>
{
    return packet_;
}

auto IpPacketView::header() const noexcept -> std::span<const std::byte>
{
    return packet_.first(header_length());
}

auto IpPacketView::payload() const noexcept -> std::span<const std::byte>
{
    return packet_.subspan(header_length());
}

} // namespace evorlink::tunnel
