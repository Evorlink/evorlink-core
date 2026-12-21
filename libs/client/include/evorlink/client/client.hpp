// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stop_token>

#include <asio/io_context.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>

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
    config::ClientConfig config_;
    asio::io_context & io_;
};

} // namespace evorlink::client
