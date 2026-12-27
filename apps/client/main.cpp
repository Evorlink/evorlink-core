// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdlib>
#include <exception>
#include <iostream>
#include <stop_token>
#include <string>
#include <utility>

#include <asio/io_context.hpp>
#include <CLI/CLI.hpp>

#include <evorlink/client/client.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/logging/logging.hpp>

#include "../common/signals.hpp"

int main(int argc, char ** argv)
{
    CLI::App app{"Evorlink client"};

    std::string config_file_path;
    app.add_option("-c,--config", config_file_path, "Path to the client configuration file")->required();

    bool check_config = false;
    app.add_flag("--check-config", check_config, "Load the configuration and exit before opening a socket");

    CLI11_PARSE(app, argc, argv);

    auto client_config = evorlink::config::ConfigLoader::load_client(config_file_path);
    if (!client_config) [[unlikely]] {
        std::cerr << "Error: " << client_config.error().encode() << ". " << client_config.error().message() << '\n';
        return EXIT_FAILURE;
    }

    if (!client_config->identity) {
        std::cerr << "Missing required [identity] configuration.\n";
        return EXIT_FAILURE;
    }
    if (!client_config->tunnel) {
        std::cerr << "Missing required [tunnel] configuration.\n";
        return EXIT_FAILURE;
    }
    if (check_config) {
        std::cout << "Configuration, identity and tunnel settings loaded.\n";
        return EXIT_SUCCESS;
    }

    evorlink::logging::Config logging_config {
        .name = client_config->logging.name,
        .level = evorlink::logging::from_string(client_config->logging.level),
        .async_enabled = client_config->logging.async_enabled,
        .console_enabled = client_config->logging.console_enabled,
        .file_enabled = client_config->logging.file_enabled,
        .file_path = client_config->logging.file_path,
        .max_file_size = client_config->logging.max_file_size,
        .max_files = client_config->logging.max_files,
        .pool_size = client_config->logging.pool_size,
        .thread_count = client_config->logging.thread_count,
        .flush_level = evorlink::logging::from_string(client_config->logging.flush_level)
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
        evorlink::client::Client client {std::move(*client_config), io};

        auto status = evorlink::apps::run_with_signals(io, client, stop_source);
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
