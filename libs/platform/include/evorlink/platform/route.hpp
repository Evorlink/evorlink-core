// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <optional>

#include <asio/ip/address_v4.hpp>
#include <asio/ip/network_v4.hpp>

namespace evorlink::platform
{

// A static IPv4 route. Use a canonical prefix and a nonzero interface index and metric.
struct Route
{
    asio::ip::network_v4 destination;
    std::uint32_t interface_index {};
    std::optional<asio::ip::address_v4> gateway {};
    std::uint32_t metric {100};
};

// The current path to one destination. A direct path has no gateway.
struct RoutePath
{
    std::uint32_t interface_index {};
    std::optional<asio::ip::address_v4> gateway {};
    std::optional<asio::ip::address_v4> source {};
};

} // namespace evorlink::platform
