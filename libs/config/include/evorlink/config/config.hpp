// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

#include <evorlink/common/result.hpp>

namespace evorlink::config
{

struct NetworkConfig
{
    std::string address {"127.0.0.1"};
    std::uint16_t port {7122};
};

struct LoggingConfig
{
    std::string name {"evorlink"};
    std::string level {"info"};
    bool async_enabled {false};
    bool console_enabled {true};
    bool file_enabled {false};
    std::filesystem::path file_path {"logs/evorlink.log"};
    std::size_t max_file_size {10 * 1024 * 1024};
    std::size_t max_files {3};
    std::size_t pool_size {8192};
    std::size_t thread_count {1};
    std::string flush_level {"err"};
};

struct ServerConfig
{
    NetworkConfig network {};
    LoggingConfig logging {};
};

struct ClientConfig
{
    NetworkConfig network {};
    LoggingConfig logging {};
};

class ConfigLoader final
{
public:
    ConfigLoader() = delete;

public:
    [[nodiscard]]
    static auto load_client(const std::filesystem::path & path) -> common::Result<ClientConfig>;

    [[nodiscard]]
    static auto load_server(const std::filesystem::path & path) -> common::Result<ServerConfig>;
};

} // namespace evorlink::config
