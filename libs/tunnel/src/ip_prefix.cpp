// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/tunnel/ip_prefix.hpp>

#include <expected>

#include <asio/error_code.hpp>

#include <evorlink/tunnel/tunnel_error.hpp>

namespace evorlink::tunnel
{

auto parse_ipv4_cidr(std::string_view cidr) -> common::Result<asio::ip::network_v4>
{
    // Bound the decimal prefix length before Asio converts it to an integer.
    constexpr std::string_view longest_address = "255.255.255.255";
    constexpr std::string_view longest_suffix = "/32";
    const auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash > longest_address.size() ||
        cidr.size() - slash > longest_suffix.size() || cidr.contains('\0')) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidIpPrefix, "Expected an IPv4 address and CIDR prefix length."
        });
    }

    asio::error_code ec;
    const auto network = asio::ip::make_network_v4(cidr, ec);
    if (ec || network.to_string() != cidr) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidIpPrefix, "Invalid IPv4 CIDR notation."
        });
    }

    return network;
}

IpPrefix::IpPrefix(const asio::ip::network_v4 & network) noexcept
    : network_(network)
{}

auto IpPrefix::parse(std::string_view cidr) -> common::Result<IpPrefix>
{
    return parse_ipv4_cidr(cidr).and_then(from_network);
}

auto IpPrefix::from_network(const asio::ip::network_v4 & network) -> common::Result<IpPrefix>
{
    if (network.address() != network.network()) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidIpPrefix, "IPv4 prefix has nonzero host bits."
        });
    }

    return IpPrefix(network);
}

auto IpPrefix::network() const noexcept -> asio::ip::network_v4
{
    return network_;
}

auto IpPrefix::contains(const asio::ip::address_v4 & address) const noexcept -> bool
{
    return (address.to_uint() & network_.netmask().to_uint()) == network_.address().to_uint();
}

auto IpPrefix::overlaps(const IpPrefix & other) const noexcept -> bool
{
    // Two CIDR blocks overlap exactly when one contains the other's network address.
    return contains(other.network_.address()) || other.contains(network_.address());
}

} // namespace evorlink::tunnel
