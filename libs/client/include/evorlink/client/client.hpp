// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stop_token>

#include <asio/awaitable.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/udp.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/transport/udp_socket.hpp>

namespace evorlink::runtime
{

class DataPlane;

} // namespace evorlink::runtime

namespace evorlink::client
{

class Client final
{
public:
    explicit Client(config::ClientConfig config, asio::io_context & io);

    Client(const Client &) = delete;

    auto operator=(const Client &) -> Client & = delete;

public:
    [[nodiscard]]
    auto run(std::stop_token stop_token) -> common::Status;

private:
    [[nodiscard]]
    auto receive_loop(runtime::DataPlane & plane) -> asio::awaitable<common::Status>;

private:
    config::ClientConfig config_;
    asio::io_context & io_;
    transport::UdpSocket socket_;
    asio::ip::udp::endpoint server_endpoint_;
    bool started_ {false};
};

} // namespace evorlink::client
