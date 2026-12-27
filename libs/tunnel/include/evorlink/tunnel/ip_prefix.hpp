// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <string_view>

#include <asio/ip/address_v4.hpp>
#include <asio/ip/network_v4.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::tunnel
{

// Parse dotted IPv4/prefix notation while preserving the host bits of interface addresses.
[[nodiscard]]
auto parse_ipv4_cidr(std::string_view cidr) -> common::Result<asio::ip::network_v4>;

// A canonical IPv4 prefix for routing and peer authorization.
class IpPrefix final
{
private:
    explicit IpPrefix(const asio::ip::network_v4 & network) noexcept;

public:
    // Require an explicit prefix length and reject nonzero host bits.
    [[nodiscard]]
    static auto parse(std::string_view cidr) -> common::Result<IpPrefix>;

    [[nodiscard]]
    static auto from_network(const asio::ip::network_v4 & network) -> common::Result<IpPrefix>;

    [[nodiscard]]
    auto network() const noexcept -> asio::ip::network_v4;

    // Membership includes the first and last addresses of the prefix.
    [[nodiscard]]
    auto contains(const asio::ip::address_v4 & address) const noexcept -> bool;

    [[nodiscard]]
    auto overlaps(const IpPrefix & other) const noexcept -> bool;

    [[nodiscard]]
    auto operator==(const IpPrefix & other) const -> bool = default;

private:
    asio::ip::network_v4 network_;
};

} // namespace evorlink::tunnel
