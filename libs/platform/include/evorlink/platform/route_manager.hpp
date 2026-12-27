// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <asio/ip/address_v4.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/platform/route.hpp>

namespace evorlink::platform
{

class RouteManager final
{
public:
    // Resolve a local, destination-only lookup using the current system routing policy.
    [[nodiscard]]
    auto lookup(const asio::ip::address_v4 & destination) const -> common::Result<RoutePath>;

    // Create an entry without replacing an existing one. The caller owns rollback.
    [[nodiscard]]
    auto add(const Route & route) const -> common::Status;

    // Pass the same route that was successfully added.
    [[nodiscard]]
    auto remove(const Route & route) const -> common::Status;
};

} // namespace evorlink::platform
