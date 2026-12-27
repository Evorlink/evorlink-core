// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>
#include <optional>

#include <toml++/toml.hpp>

#include <evorlink/config/config.hpp>

namespace evorlink::config::detail
{

using AuthorizePeer = std::function<bool(const crypto::PublicKey &)>;

[[nodiscard]]
auto load_tunnel(const toml::table & table, const AuthorizePeer & authorized)
    -> common::Result<std::optional<tunnel::TunnelOptions>>;

[[nodiscard]]
auto load_handshake(const toml::table & table) -> common::Result<HandshakeConfig>;

} // namespace evorlink::config::detail
