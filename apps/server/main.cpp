// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdlib>
#include <iostream>
#include <string>


#include <CLI/CLI.hpp>

#include <evorlink/config/config.hpp>
#include <evorlink/logging/logging.hpp>

int main(int argc, char ** argv)
{
    CLI::App app{"Evorlink server"};

    std::string config_file_path;
    app.add_option("-c,--config", config_file_path, "Path to the server configuration file.")->required();

    CLI11_PARSE(app, argc, argv);

    auto server_config = evorlink::config::ConfigLoader::load_server(config_file_path);
    if (!server_config) [[unlikely]] {
        std::cerr << "Error: " << server_config.error().encode() << ". " << server_config.error().message() << '\n';
        return EXIT_FAILURE;
    }

    evorlink::logging::Config logging_config {
        .level = evorlink::logging::from_string(server_config->logging.level),
        .async_enabled = server_config->logging.async_enabled,
        .console_enabled = server_config->logging.console_enabled,
        .file_enabled = server_config->logging.file_enabled,
        .file_path = server_config->logging.file_path,
        .max_file_size = server_config->logging.max_file_size,
        .max_files = server_config->logging.max_files,
        .pool_size = server_config->logging.pool_size,
        .thread_count = server_config->logging.thread_count,
        .flush_level = evorlink::logging::from_string(server_config->logging.flush_level)
    };
    auto logging = evorlink::logging::Logging::initialize(logging_config);
    if (!logging) [[unlikely]] {
        std::cerr << "Error: " << logging.error().encode() << ". " << logging.error().message() << '\n';
        return EXIT_FAILURE;
    }

    evorlink::logging::Logging::shutdown();

    return EXIT_SUCCESS;
}
