// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include "tunnel.hpp"

#include <algorithm>
#include <expected>
#include <format>
#include <initializer_list>
#include <string_view>
#include <utility>
#include <vector>

#include <evorlink/config/config_error.hpp>

#include "identity.hpp"

namespace evorlink::config::detail
{

namespace
{

auto check_fields(
    const toml::node & node,
    std::string_view section,
    std::initializer_list<std::string_view> fields
) -> common::Status
{
    const auto * table = node.as_table();
    if (!table) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, std::format("{} must be a table.", section)
        });
    }
    for (const auto & [key, value] : *table) {
        if (std::ranges::find(fields, key.str()) == fields.end()) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidConfig, std::format("Unknown field {}.{}.", section, key.str())
            });
        }
    }
    return {};
}

auto load_prefixes(const toml::node & node, std::string_view field)
    -> common::Result<std::vector<tunnel::IpPrefix>>
{
    const auto * array = node.as_array();
    if (!array) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, std::format("{} must be an array.", field)
        });
    }

    std::vector<tunnel::IpPrefix> prefixes;
    prefixes.reserve(array->size());
    for (std::size_t i = 0; i < array->size(); ++i) {
        auto text = (*array)[i].value_exact<std::string_view>();
        if (!text) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType, std::format("{}[{}] must be a string.", field, i)
            });
        }
        auto prefix = tunnel::IpPrefix::parse(*text);
        if (!prefix) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                std::format("{}[{}] is invalid. {}", field, i, prefix.error().message())
            });
        }
        prefixes.push_back(*prefix);
    }
    return prefixes;
}

auto load_routes(const toml::table & root) -> common::Result<std::vector<tunnel::IpPrefix>>
{
    const auto * routing = root.get("routing");
    if (!routing) {
        return {};
    }
    if (auto status = check_fields(*routing, "[routing]", {"routes"}); !status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }
    const auto * routes = routing->as_table()->get("routes");
    if (!routes) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::MissingField, "Missing [routing].routes."
        });
    }
    return load_prefixes(*routes, "[routing].routes");
}

auto load_peers(const toml::table & root, const AuthorizePeer & authorized)
    -> common::Result<tunnel::PeerTable>
{
    const auto * node = root.get("peers");
    if (!node) {
        return tunnel::PeerTable::build({});
    }
    const auto * array = node->as_array();
    if (!array) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, "Expected an array of [[peers]] tables."
        });
    }

    std::vector<tunnel::Peer> peers;
    peers.reserve(array->size());
    for (std::size_t i = 0; i < array->size(); ++i) {
        const auto section = std::format("peers[{}]", i);
        const auto & entry = (*array)[i];
        if (auto status = check_fields(entry, section, {"public_key", "allowed_ips"}); !status) [[unlikely]] {
            return std::unexpected(std::move(status.error()));
        }
        const auto * key = entry.as_table()->get("public_key");
        const auto * allowed = entry.as_table()->get("allowed_ips");
        if (!key || !allowed) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::MissingField, std::format("{} requires public_key and allowed_ips.", section)
            });
        }

        auto peer = decode_public_key(*key, section + ".public_key");
        if (!peer) [[unlikely]] {
            return std::unexpected(std::move(peer.error()));
        }
        // Only keys already validated and admitted by the role's identity may own prefixes.
        if (!authorized(*peer)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidConfig, std::format("{}.public_key is not authorized by [identity].", section)
            });
        }
        auto prefixes = load_prefixes(*allowed, section + ".allowed_ips");
        if (!prefixes) [[unlikely]] {
            return std::unexpected(std::move(prefixes.error()));
        }
        peers.push_back({*peer, std::move(*prefixes)});
    }

    auto table = tunnel::PeerTable::build(peers);
    if (!table) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidConfig, std::format("Invalid [[peers]].allowed_ips. {}", table.error().message())
        });
    }
    return table;
}

auto load_address(const toml::table & section) -> common::Result<asio::ip::network_v4>
{
    const auto * node = section.get("address");
    if (!node) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::MissingField, "Missing [tunnel].address."
        });
    }
    const auto text = node->value_exact<std::string_view>();
    if (!text) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, "[tunnel].address must be a string."
        });
    }

    // An interface address keeps its host bits, unlike an authorization prefix.
    auto network = tunnel::parse_ipv4_cidr(*text);
    if (!network || network->address().is_unspecified() || network->address().is_multicast() ||
        network->address() == asio::ip::address_v4::broadcast()) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldValue, "[tunnel].address must be a local unicast IPv4 address with a prefix."
        });
    }
    return *network;
}

} // namespace

auto load_tunnel(const toml::table & table, const AuthorizePeer & authorized)
    -> common::Result<std::optional<tunnel::TunnelOptions>>
{
    const auto * node = table.get("tunnel");
    if (!node) {
        if (table.contains("routing") || table.contains("peers")) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::MissingField, "[routing] and [[peers]] require [tunnel]."
            });
        }
        return {};
    }
    if (auto status = check_fields(*node, "[tunnel]", {"name", "address", "mtu"}); !status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }
    if (!table.contains("identity")) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::MissingField, "[tunnel] requires [identity]."
        });
    }
    const auto & section = *node->as_table();
    auto address = load_address(section);
    if (!address) [[unlikely]] {
        return std::unexpected(std::move(address.error()));
    }

    auto routes = load_routes(table);
    if (!routes) [[unlikely]] {
        return std::unexpected(std::move(routes.error()));
    }
    auto peers = load_peers(table, authorized);
    if (!peers) [[unlikely]] {
        return std::unexpected(std::move(peers.error()));
    }
    tunnel::TunnelOptions config {
        .address = *address,
        .routes = std::move(*routes),
        .peers = std::move(*peers),
    };
    if (const auto * field = section.get("name")) {
        auto name = field->value_exact<std::string_view>();
        if (!name) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType, "[tunnel].name must be a string."
            });
        }
        if (name->empty() || name->size() > 15 || *name == "." || *name == ".." || name->contains('\0') ||
            name->find_first_of(":/ \t\n\v\f\r") != std::string_view::npos) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue, "Invalid [tunnel].name. Use an interface name of 1 to 15 bytes."
            });
        }
        config.name = *name;
    }
    if (const auto * field = section.get("mtu")) {
        const auto mtu = field->value_exact<std::int64_t>();
        if (!mtu) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType, "[tunnel].mtu must be an integer."
            });
        }
        if (*mtu < 68 || *mtu > 65535) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue, "[tunnel].mtu must be in the range [68, 65535]."
            });
        }
        config.mtu = static_cast<std::uint32_t>(*mtu);
    }
    return config;
}

auto load_handshake(const toml::table & table) -> common::Result<HandshakeConfig>
{
    const auto * node = table.get("handshake");
    if (!node) {
        return {};
    }
    if (auto status = check_fields(*node, "[handshake]", {"require_cookie"}); !status) [[unlikely]] {
        return std::unexpected(std::move(status.error()));
    }

    HandshakeConfig config;
    if (const auto * field = node->as_table()->get("require_cookie")) {
        const auto value = field->value_exact<bool>();
        if (!value) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType, "[handshake].require_cookie must be a boolean."
            });
        }
        config.require_cookie = *value;
    }
    return config;
}

} // namespace evorlink::config::detail
