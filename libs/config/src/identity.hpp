// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <filesystem>
#include <optional>
#include <string_view>

#include <toml++/toml.hpp>

#include <evorlink/config/config.hpp>

namespace evorlink::config::detail
{

[[nodiscard]]
auto decode_public_key(const toml::node & node, std::string_view field) -> common::Result<crypto::PublicKey>;

[[nodiscard]]
auto load_client_identity(const toml::table & table, const std::filesystem::path & directory)
    -> common::Result<std::optional<ClientIdentity>>;

[[nodiscard]]
auto load_server_identity(const toml::table & table, const std::filesystem::path & directory)
    -> common::Result<std::optional<ServerIdentity>>;

} // namespace evorlink::config::detail
