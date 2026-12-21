// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/server/server.hpp>

#include <expected>
#include <stop_token>
#include <utility>

#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/logging/logging.hpp>
#include <evorlink/server/server_error.hpp>

namespace evorlink::server
{

Server::Server(config::ServerConfig config, asio::io_context & io)
    : config_(std::move(config))
    , io_(io)
{}

auto Server::run(std::stop_token stop_token) -> common::Status
{
    if (!stop_token.stop_possible()) [[unlikely]] {
        return std::unexpected(common::Error {
            ServerErrorCode::InvalidStopToken,
            "stop_token must be stoppable."
        });
    }

    if (stop_token.stop_requested()) {
        return {};
    }

    auto work = asio::make_work_guard(io_);
    std::stop_callback on_stop {stop_token, [&work]() noexcept {
        work.reset();
    }};

    logging::Logging::info("Evorlink server started.");

    io_.run();

    logging::Logging::info("Evorlink server stopped.");

    return {};
}

} // namespace evorlink::server
