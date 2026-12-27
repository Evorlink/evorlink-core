// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <asio/ip/network_v4.hpp>

#include <evorlink/tunnel/ip_prefix.hpp>
#include <evorlink/tunnel/peer_table.hpp>

namespace evorlink::tunnel
{

struct TunnelOptions
{
    std::string name {"evor0"};
    // Preserve the local host bits. Only routes and allowed IPs are network prefixes.
    asio::ip::network_v4 address;
    std::uint32_t mtu {1400};
    std::vector<IpPrefix> routes;
    PeerTable peers;
};

} // namespace evorlink::tunnel
