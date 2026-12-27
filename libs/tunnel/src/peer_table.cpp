// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/tunnel/peer_table.hpp>

#include <algorithm>
#include <expected>
#include <format>
#include <iterator>
#include <utility>

#include <evorlink/tunnel/tunnel_error.hpp>

namespace evorlink::tunnel
{

auto PeerTable::build(std::span<const Peer> peers) -> common::Result<PeerTable>
{
    std::vector<Entry> entries;
    for (const auto & peer : peers) {
        for (const auto & prefix : peer.allowed_ips) {
            entries.push_back({prefix, peer.public_key});
        }
    }

    // A containing prefix always precedes its subnets, including those with the same start.
    std::ranges::sort(entries, {}, [](const Entry & entry) {
        const auto network = entry.prefix.network();
        return std::pair {network.address().to_uint(), network.prefix_length()};
    });

    PeerTable table;
    table.entries_.reserve(entries.size());
    for (const auto & entry : entries) {
        if (!table.entries_.empty() && table.entries_.back().prefix.overlaps(entry.prefix)) {
            const auto & previous = table.entries_.back();
            if (previous.public_key != entry.public_key) [[unlikely]] {
                return std::unexpected(common::Error {
                    TunnelErrorCode::OverlappingPeerPrefixes,
                    std::format("Different peer keys claim overlapping prefixes {} and {}.",
                                previous.prefix.network().to_string(), entry.prefix.network().to_string())
                });
            }
            // This key already owns every address in the narrower prefix.
            continue;
        }
        table.entries_.push_back(entry);
    }

    return table;
}

auto PeerTable::lookup(const asio::ip::address_v4 & destination) const noexcept
    -> std::optional<crypto::PublicKey>
{
    // Disjoint prefixes leave only one candidate: the last start at or below destination.
    const auto next = std::ranges::upper_bound(entries_, destination.to_uint(), {}, [](const Entry & entry) {
        return entry.prefix.network().address().to_uint();
    });

    if (next == entries_.begin()) {
        return std::nullopt;
    }

    const auto & candidate = *std::prev(next);
    if (!candidate.prefix.contains(destination)) {
        return std::nullopt;
    }

    return candidate.public_key;
}

auto PeerTable::allows_source(
    const crypto::PublicKey & peer,
    const asio::ip::address_v4 & source
) const noexcept -> bool
{
    return lookup(source) == peer;
}

} // namespace evorlink::tunnel
