// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include "identity.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <expected>
#include <format>
#include <fstream>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

#include <evorlink/config/config_error.hpp>
#include <evorlink/crypto/secure_memory.hpp>
#include <evorlink/crypto/x25519.hpp>

namespace evorlink::config::detail
{

namespace
{

constexpr std::size_t HEX_LENGTH = 2 * crypto::SecretKey::SIZE;

struct PrivateKeyBuffer
{
    // Allow a single LF or CRLF and read one extra byte to detect trailing data.
    std::array<char, HEX_LENGTH + 3> text {};
    std::array<std::byte, crypto::SecretKey::SIZE> bytes {};

    ~PrivateKeyBuffer()
    {
        crypto::secure_zero(std::as_writable_bytes(std::span(text)));
        crypto::secure_zero(bytes);
    }
};

auto decode_hex(std::string_view text, std::span<std::byte> output) -> bool
{
    if (text.size() != 2 * output.size()) {
        return false;
    }

    for (auto & byte : output) {
        unsigned char value {};
        const auto * end = text.data() + 2;
        const auto result = std::from_chars(text.data(), end, value, 16);
        if (result.ec != std::errc {} || result.ptr != end) {
            return false;
        }
        byte = static_cast<std::byte>(value);
        text.remove_prefix(2);
    }
    return true;
}

auto read_private_key(const std::filesystem::path & path) -> common::Result<crypto::SecretKey>
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::FileOperationFailed, "[identity].private_key_file must refer to a regular file."
        });
    }

    PrivateKeyBuffer buffer;
    std::ifstream file;
    file.rdbuf()->pubsetbuf(nullptr, 0);
    file.open(path, std::ios::binary);
    file.read(buffer.text.data(), buffer.text.size());
    if (file.bad() || (file.fail() && !file.eof())) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::FileOperationFailed, "Failed to read [identity].private_key_file."
        });
    }

    std::string_view text(buffer.text.data(), static_cast<std::size_t>(file.gcount()));
    if (text.ends_with("\r\n")) {
        text.remove_suffix(2);
    } else if (text.ends_with('\n')) {
        text.remove_suffix(1);
    }
    if (!decode_hex(text, buffer.bytes) ||
        std::ranges::all_of(buffer.bytes, [](auto byte) { return byte == std::byte {}; })) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldValue, "Expected a nonzero 32-byte private key in hexadecimal."
        });
    }
    return crypto::SecretKey::from_bytes(buffer.bytes);
}

struct LocalIdentity
{
    crypto::SecretKey private_key;
    crypto::PublicKey public_key;
    const toml::node & peers;
};

auto load_local_identity(
    const toml::node & identity,
    const std::filesystem::path & directory,
    std::string_view peer_field
) -> common::Result<LocalIdentity>
{
    const auto * table = identity.as_table();
    if (!table) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, "[identity] must be a table."
        });
    }
    for (const auto & [key, value] : *table) {
        if (key != "private_key_file" && key != peer_field) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidConfig, "Unexpected field in [identity] for this role."
            });
        }
    }

    const auto path_node = (*table)["private_key_file"];
    const auto * peers = table->get(peer_field);
    if (!path_node || !peers) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::MissingField,
            std::format("[identity] requires private_key_file and {}.", peer_field)
        });
    }
    const auto path = path_node.value_exact<std::string_view>();
    if (!path) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, "[identity].private_key_file must be a string."
        });
    }
    if (path->empty() || path->contains('\0')) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldValue, "Invalid [identity].private_key_file path."
        });
    }

    auto key = read_private_key(directory / *path);
    if (!key) [[unlikely]] {
        return std::unexpected(std::move(key.error()));
    }
    auto local = crypto::x25519_public_key(*key);
    if (!local) [[unlikely]] {
        return std::unexpected(std::move(local.error()));
    }
    return LocalIdentity {std::move(*key), *local, *peers};
}

auto load_peer_key(
    const toml::node & node,
    const LocalIdentity & local,
    std::string_view field
) -> common::Result<crypto::PublicKey>
{
    auto peer = decode_public_key(node, std::format("[identity].{}", field));
    if (!peer) [[unlikely]] {
        return peer;
    }

    // Reuse the protocol's X25519 checks. The temporary shared secret is erased immediately.
    if (*peer == local.public_key || !crypto::x25519(local.private_key, *peer)) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldValue,
            std::format("[identity].{} must be a valid remote X25519 public key in hexadecimal.", field)
        });
    }
    return peer;
}

} // namespace

auto decode_public_key(const toml::node & node, std::string_view field) -> common::Result<crypto::PublicKey>
{
    const auto text = node.value_exact<std::string_view>();
    if (!text) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, std::format("{} must be a string.", field)
        });
    }
    crypto::PublicKey peer;
    if (!decode_hex(*text, peer)) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldValue, std::format("{} must contain 64 hexadecimal digits.", field)
        });
    }
    return peer;
}

auto load_client_identity(const toml::table & table, const std::filesystem::path & directory)
    -> common::Result<std::optional<ClientIdentity>>
{
    const auto * identity = table.get("identity");
    if (!identity) {
        return {};
    }

    constexpr std::string_view field = "server_public_key";
    auto local = load_local_identity(*identity, directory, field);
    if (!local) [[unlikely]] {
        return std::unexpected(std::move(local.error()));
    }
    auto server = load_peer_key(local->peers, *local, field);
    if (!server) [[unlikely]] {
        return std::unexpected(std::move(server.error()));
    }

    return ClientIdentity {
        .private_key = std::move(local->private_key),
        .server_public_key = *server,
    };
}

auto load_server_identity(const toml::table & table, const std::filesystem::path & directory)
    -> common::Result<std::optional<ServerIdentity>>
{
    const auto * identity = table.get("identity");
    if (!identity) {
        return {};
    }

    constexpr std::string_view field = "allowed_client_public_keys";
    auto local = load_local_identity(*identity, directory, field);
    if (!local) [[unlikely]] {
        return std::unexpected(std::move(local.error()));
    }
    const auto * clients = local->peers.as_array();
    if (!clients) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType, "[identity].allowed_client_public_keys must be an array."
        });
    }

    std::set<crypto::PublicKey> allowed;
    for (std::size_t i = 0; i < clients->size(); ++i) {
        auto peer = load_peer_key((*clients)[i], *local, std::format("{}[{}]", field, i));
        if (!peer) [[unlikely]] {
            return std::unexpected(std::move(peer.error()));
        }
        if (!allowed.insert(*peer).second) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidConfig, std::format("Duplicate public key in [identity].{}[{}].", field, i)
            });
        }
    }
    return ServerIdentity {
        .private_key = std::move(local->private_key),
        .allowed_client_public_keys = std::move(allowed),
    };
}

} // namespace evorlink::config::detail
