// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdlib>
#include <iostream>
#include <exception>
#include <stop_token>
#include <string>
#include <utility>

#include <asio/io_context.hpp>
#include <CLI/CLI.hpp>

#include <evorlink/config/config.hpp>
#include <evorlink/logging/logging.hpp>
#include <evorlink/server/server.hpp>

#include "../common/signals.hpp"

int main(int argc, char ** argv)
{
    CLI::App app{"Evorlink server"};

    std::string config_file_path;
    app.add_option("-c,--config", config_file_path, "Path to the server configuration file")->required();

    bool check_config = false;
    app.add_flag("--check-config", check_config, "Load the configuration and exit before opening a socket");

    CLI11_PARSE(app, argc, argv);

    auto server_config = evorlink::config::ConfigLoader::load_server(config_file_path);
    if (!server_config) [[unlikely]] {
        std::cerr << "Error: " << server_config.error().encode() << ". " << server_config.error().message() << '\n';
        return EXIT_FAILURE;
    }

    if (!server_config->identity) {
        std::cerr << "Missing required [identity] configuration.\n";
        return EXIT_FAILURE;
    }
    if (!server_config->tunnel) {
        std::cerr << "Missing required [tunnel] configuration.\n";
        return EXIT_FAILURE;
    }
    if (check_config) {
        std::cout << "Configuration, identity and tunnel settings loaded.\n";
        return EXIT_SUCCESS;
    }

    evorlink::logging::Config logging_config {
        .name = server_config->logging.name,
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

    int exit_code = EXIT_SUCCESS;

    try {
        asio::io_context io;
        std::stop_source stop_source;
        evorlink::server::Server server {std::move(*server_config), io};

        auto status = evorlink::apps::run_with_signals(io, server, stop_source);
        if (!status) [[unlikely]] {
            const auto & error = status.error();
            std::cerr << "Error: " << error.encode() << ". " << error.message() << '\n';
            exit_code = EXIT_FAILURE;
        }
    } catch (const std::exception & e) {
        std::cerr << "Error: " << e.what() << '\n';
        exit_code = EXIT_FAILURE;
    }

    evorlink::logging::Logging::shutdown();

    return exit_code;
}
