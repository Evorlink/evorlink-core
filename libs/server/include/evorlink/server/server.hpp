// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stop_token>

#include <asio/awaitable.hpp>
#include <asio/io_context.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/transport/udp_socket.hpp>

namespace evorlink::runtime
{

class DataPlane;

} // namespace evorlink::runtime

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
    [[nodiscard]]
    auto receive_loop(runtime::DataPlane & plane) -> asio::awaitable<common::Status>;

private:
    config::ServerConfig config_;
    asio::io_context & io_;
    transport::UdpSocket socket_;
    bool started_ {false};
};

} // namespace evorlink::server
