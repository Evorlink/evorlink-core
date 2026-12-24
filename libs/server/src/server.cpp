// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/server/server.hpp>

#include <array>
#include <exception>
#include <expected>
#include <cstddef>
#include <span>
#include <stop_token>
#include <utility>

#include <asio/awaitable.hpp>
#include <asio/co_spawn.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/udp.hpp>
#include <asio/post.hpp>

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
    , socket_(io_.get_executor())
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

    if (stopping_ || io_.stopped()) [[unlikely]] {
        return std::unexpected(common::Error {
            ServerErrorCode::InvalidRuntimeState,
            "Server cannot run in the current state."
        });
    }

    auto open = socket_.open();
    if (!open) [[unlikely]] {
        return open;
    }

    auto bind = socket_.bind(asio::ip::udp::endpoint(
        asio::ip::make_address_v4(config_.network.address),
        config_.network.port
    ));
    if (!bind) [[unlikely]] {
        socket_.close();
        return bind;
    }

    std::stop_callback on_stop {stop_token, [this]() noexcept {
        asio::post(io_, [this]() {
            stop();
        });
    }};

    common::Status result {};
    std::exception_ptr exception;

    asio::co_spawn(
        io_,
        receive_loop(),
        [this, &result, &exception](std::exception_ptr ep, common::Status status) {
            exception = ep;
            result = std::move(status);

            stop();
            io_.stop();
        }
    );

    logging::Logging::info(
        "Evorlink server started. Listening on {}:{}.",
        config_.network.address,
        config_.network.port
    );

    io_.run();

    logging::Logging::info("Evorlink server stopped.");

    if (exception) [[unlikely]] {
        std::rethrow_exception(exception);
    }

    return result;
}

auto Server::receive_loop() -> asio::awaitable<common::Status>
{
    std::array<std::byte, 65536> buffer;

    while (!stopping_) {
        auto received = co_await socket_.receive_from(buffer);

        if (stopping_) {
            break;
        }

        if (!received) [[unlikely]] {
            co_return std::unexpected(
                std::move(received.error())
            );
        }

        if (received->truncated) [[unlikely]] {
            logging::Logging::warn(
                "UDP echo truncated. Discarding truncated UDP datagram."
            );

            continue;
        }

        const auto payload = std::span {buffer}
            .first(received->bytes_received);

        auto sent = co_await socket_.send_to(
            payload,
            received->sender
        );

        if (stopping_) {
            break;
        }

        if (!sent) [[unlikely]] {
            logging::Logging::warn(
                "UDP echo failed. {}",
                sent.error().message()
            );

            continue;
        }

        if (*sent != payload.size()) [[unlikely]] {
            logging::Logging::warn(
                "Incomplete UDP echo ({} of {} bytes).",
                *sent,
                payload.size()
            );
        }
    }

    co_return common::Status {};
}

auto Server::stop() noexcept -> void
{
    if (stopping_) {
        return;
    }

    stopping_ = true;

    socket_.close();
}

} // namespace evorlink::server
