// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stop_token>

#include <asio/io_context.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>

namespace evorlink::server
{

class Server final
{
public:
    explicit Server(config::ServerConfig config, asio::io_context & io);

    Server(const Server &) = delete;

    auto operator=(const Server &) -> Server & = delete;

public:
    [[nodiscard]]
    auto run(std::stop_token stop_token) -> common::Status;

private:
    config::ServerConfig config_;
    asio::io_context & io_;
};

} // namespace evorlink::server
