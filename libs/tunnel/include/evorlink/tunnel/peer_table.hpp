// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <optional>
#include <span>
#include <vector>

#include <asio/ip/address_v4.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/types.hpp>
#include <evorlink/tunnel/ip_prefix.hpp>

namespace evorlink::tunnel
{

struct Peer
{
    crypto::PublicKey public_key {};
    std::vector<IpPrefix> allowed_ips;
};

// Static address authorization. The caller manages authenticated sessions separately.
class PeerTable final
{
private:
    struct Entry
    {
        IpPrefix prefix;
        crypto::PublicKey public_key;
    };

    PeerTable() = default;

public:
    // Own a snapshot of the configured bindings. Different keys cannot share an address.
    [[nodiscard]]
    static auto build(std::span<const Peer> peers) -> common::Result<PeerTable>;

    // Outbound: resolve the inner destination before selecting a ready session.
    [[nodiscard]]
    auto lookup(const asio::ip::address_v4 & destination) const noexcept
        -> std::optional<crypto::PublicKey>;

    // Inbound: supply the authenticated peer identity and the inner source address.
    [[nodiscard]]
    auto allows_source(
        const crypto::PublicKey & peer,
        const asio::ip::address_v4 & source
    ) const noexcept -> bool;

private:
    std::vector<Entry> entries_;
};

} // namespace evorlink::tunnel
