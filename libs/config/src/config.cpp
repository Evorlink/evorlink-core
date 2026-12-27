// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/config/config.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

#include <toml++/toml.hpp>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/config/config_error.hpp>

#include "identity.hpp"
#include "tunnel.hpp"

namespace evorlink::config
{

namespace
{

[[nodiscard]]
auto is_valid_ipv4(std::string_view address) noexcept -> bool
{
    int parts = 0;
    std::size_t pos = 0;
    const std::size_t size = address.size();

    while (pos < size) {
        if (parts == 4) {
            return false;
        }

        std::size_t start = pos;
        int val = 0;
        int digits = 0;

        while (pos < size && address[pos] != '.') {
            if (address[pos] < '0' || address[pos] > '9') {
                return false;
            }

            val = val * 10 + (address[pos] - '0');

            if (++digits > 3) {
                return false;
            }

            ++pos;
        }

        if (digits == 0) {
            return false;
        }
        if (digits > 1 && address[start] == '0') {
            return false;
        }
        if (val > 255) {
            return false;
        }

        ++parts;

        if (pos < size && address[pos] == '.') {
            ++pos;
            if (pos == size) {
                return false;
            }
        }
    }

    return parts == 4;
}

[[nodiscard]]
auto is_valid_level(std::string_view level) noexcept -> bool
{
    return level == "off" || level == "trace" || level == "debug" || level == "info" ||
           level == "warn" || level == "err" || level == "critical";
}

[[nodiscard]]
auto load_toml(const std::filesystem::path & path) -> common::Result<toml::table>
{
    if (path.empty()) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::EmptyPath,
            "toml file path must be non-empty."
        });
    }

    try {
        toml::table table = toml::parse_file(path.c_str());
        return table;
    } catch (const toml::parse_error & err) {
        return std::unexpected(common::Error {ConfigErrorCode::FileOperationFailed, err.what()});
    }
}

[[nodiscard]]
auto load_network(const toml::table & table) -> common::Result<NetworkConfig>
{
    const auto network_node = table["network"];
    if (!network_node) {
        return {};
    }
    if (!network_node.is_table()) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType,
            "[network] must be a table."
        });
    }

    NetworkConfig config;

    const auto address_node = network_node["address"];
    if (address_node) {
        auto address = address_node.value_exact<std::string>();
        if (!address) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[network].address must be a string."
            });
        }
        if (!is_valid_ipv4(*address)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[network].address must be a valid IPv4 address."
            });
        }
        config.address = std::move(*address);
    }

    const auto port_node = network_node["port"];
    if (port_node) {
        const auto port = port_node.value_exact<std::int64_t>();
        if (!port) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[network].port must be an integer."
            });
        }
        if (*port < 1 || *port > 65535) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[network].port must be in the range [1, 65535]."
            });
        }
        config.port = static_cast<std::uint16_t>(*port);
    }

    return config;
}

// Check field types and conversions here. Logging::initialize() validates
// the settings for the enabled outputs and the asynchronous thread pool.
[[nodiscard]]
auto load_logging(const toml::table & table) -> common::Result<LoggingConfig>
{
    const auto logging_node = table["logging"];
    if (!logging_node) {
        return {};
    }
    if (!logging_node.is_table()) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidFieldType,
            "[logging] must be a table."
        });
    }

    LoggingConfig config;

    const auto name_node = logging_node["name"];
    if (name_node) {
        auto name = name_node.value_exact<std::string>();
        if (!name) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].name must be a string."
            });
        }
        config.name = std::move(*name);
    }

    const auto level_node = logging_node["level"];
    if (level_node) {
        auto level = level_node.value_exact<std::string>();
        if (!level) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].level must be a string."
            });
        }
        if (!is_valid_level(*level)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].level must be off, trace, debug, info, warn, err or critical."
            });
        }
        config.level = std::move(*level);
    }

    const auto async_enabled_node = logging_node["async_enabled"];
    if (async_enabled_node) {
        const auto async_enabled = async_enabled_node.value_exact<bool>();
        if (!async_enabled) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].async_enabled must be a boolean."
            });
        }
        config.async_enabled = *async_enabled;
    }

    const auto console_enabled_node = logging_node["console_enabled"];
    if (console_enabled_node) {
        const auto console_enabled = console_enabled_node.value_exact<bool>();
        if (!console_enabled) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].console_enabled must be a boolean."
            });
        }
        config.console_enabled = *console_enabled;
    }

    const auto file_enabled_node = logging_node["file_enabled"];
    if (file_enabled_node) {
        const auto file_enabled = file_enabled_node.value_exact<bool>();
        if (!file_enabled) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].file_enabled must be a boolean."
            });
        }
        config.file_enabled = *file_enabled;
    }

    const auto file_path_node = logging_node["file_path"];
    if (file_path_node) {
        auto file_path = file_path_node.value_exact<std::string>();
        if (!file_path) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].file_path must be a string."
            });
        }
        if (file_path->contains('\0')) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].file_path must not contain null characters."
            });
        }
        config.file_path = std::move(*file_path);
    }

    const auto max_file_size_node = logging_node["max_file_size"];
    if (max_file_size_node) {
        const auto max_file_size = max_file_size_node.value_exact<std::int64_t>();
        if (!max_file_size) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].max_file_size must be an integer."
            });
        }
        if (!std::in_range<std::size_t>(*max_file_size)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].max_file_size is out of range for std::size_t."
            });
        }
        config.max_file_size = static_cast<std::size_t>(*max_file_size);
    }

    const auto max_files_node = logging_node["max_files"];
    if (max_files_node) {
        const auto max_files = max_files_node.value_exact<std::int64_t>();
        if (!max_files) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].max_files must be an integer."
            });
        }
        if (!std::in_range<std::size_t>(*max_files)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].max_files is out of range for std::size_t."
            });
        }
        config.max_files = static_cast<std::size_t>(*max_files);
    }

    const auto pool_size_node = logging_node["pool_size"];
    if (pool_size_node) {
        const auto pool_size = pool_size_node.value_exact<std::int64_t>();
        if (!pool_size) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].pool_size must be an integer."
            });
        }
        if (!std::in_range<std::size_t>(*pool_size)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].pool_size is out of range for std::size_t."
            });
        }
        config.pool_size = static_cast<std::size_t>(*pool_size);
    }

    const auto thread_count_node = logging_node["thread_count"];
    if (thread_count_node) {
        const auto thread_count = thread_count_node.value_exact<std::int64_t>();
        if (!thread_count) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].thread_count must be an integer."
            });
        }
        if (!std::in_range<std::size_t>(*thread_count)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].thread_count is out of range for std::size_t."
            });
        }
        config.thread_count = static_cast<std::size_t>(*thread_count);
    }

    const auto flush_level_node = logging_node["flush_level"];
    if (flush_level_node) {
        auto flush_level = flush_level_node.value_exact<std::string>();
        if (!flush_level) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldType,
                "[logging].flush_level must be a string."
            });
        }
        if (!is_valid_level(*flush_level)) [[unlikely]] {
            return std::unexpected(common::Error {
                ConfigErrorCode::InvalidFieldValue,
                "[logging].flush_level must be off, trace, debug, info, warn, err or critical."
            });
        }
        config.flush_level = std::move(*flush_level);
    }

    return config;
}

} // namespace

auto ConfigLoader::load_client(const std::filesystem::path & path) -> common::Result<ClientConfig>
{
    auto table = load_toml(path);
    if (!table) [[unlikely]] {
        return std::unexpected(std::move(table.error()));
    }

    auto network = load_network(*table);
    if (!network) [[unlikely]] {
        return std::unexpected(std::move(network.error()));
    }

    auto logging = load_logging(*table);
    if (!logging) [[unlikely]] {
        return std::unexpected(std::move(logging.error()));
    }

    auto identity = detail::load_client_identity(*table, path.parent_path());
    if (!identity) [[unlikely]] {
        return std::unexpected(std::move(identity.error()));
    }

    if (table->contains("handshake")) [[unlikely]] {
        return std::unexpected(common::Error {
            ConfigErrorCode::InvalidConfig, "[handshake] is a server-only section."
        });
    }
    auto tunnel = detail::load_tunnel(*table, [&](const crypto::PublicKey & key) {
        return *identity && (*identity)->server_public_key == key;
    });
    if (!tunnel) [[unlikely]] {
        return std::unexpected(std::move(tunnel.error()));
    }

    return ClientConfig {
        .network = std::move(*network),
        .logging = std::move(*logging),
        .identity = std::move(*identity),
        .tunnel = std::move(*tunnel),
    };
}

auto ConfigLoader::load_server(const std::filesystem::path & path) -> common::Result<ServerConfig>
{
    auto table = load_toml(path);
    if (!table) [[unlikely]] {
        return std::unexpected(std::move(table.error()));
    }

    auto network = load_network(*table);
    if (!network) [[unlikely]] {
        return std::unexpected(std::move(network.error()));
    }

    auto logging = load_logging(*table);
    if (!logging) [[unlikely]] {
        return std::unexpected(std::move(logging.error()));
    }

    auto identity = detail::load_server_identity(*table, path.parent_path());
    if (!identity) [[unlikely]] {
        return std::unexpected(std::move(identity.error()));
    }

    auto handshake = detail::load_handshake(*table);
    if (!handshake) [[unlikely]] {
        return std::unexpected(std::move(handshake.error()));
    }
    auto tunnel = detail::load_tunnel(*table, [&](const crypto::PublicKey & key) {
        return *identity && (*identity)->allowed_client_public_keys.contains(key);
    });
    if (!tunnel) [[unlikely]] {
        return std::unexpected(std::move(tunnel.error()));
    }

    return ServerConfig {
        .network = std::move(*network),
        .logging = std::move(*logging),
        .identity = std::move(*identity),
        .handshake = *handshake,
        .tunnel = std::move(*tunnel),
    };
}

} // namespace evorlink::config
