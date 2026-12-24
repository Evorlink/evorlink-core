// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/client/client.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <expected>
#include <cstddef>
#include <span>
#include <stop_token>
#include <string_view>
#include <utility>
#include <variant>

#include <asio/awaitable.hpp>
#include <asio/co_spawn.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_awaitable.hpp>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/logging/logging.hpp>
#include <evorlink/client/client_error.hpp>

namespace evorlink::client
{

Client::Client(config::ClientConfig config, asio::io_context & io)
    : config_(std::move(config))
    , io_(io)
    , socket_(io_.get_executor())
    , server_endpoint_(asio::ip::make_address_v4(config_.network.address), config_.network.port)
{}

auto Client::run(std::stop_token stop_token) -> common::Status
{
    if (!stop_token.stop_possible()) [[unlikely]] {
        return std::unexpected(common::Error {
            ClientErrorCode::InvalidStopToken,
            "stop_token must be stoppable."
        });
    }

    if (stop_token.stop_requested()) {
        return {};
    }

    if (stopping_ || io_.stopped()) [[unlikely]] {
        return std::unexpected(common::Error {
           ClientErrorCode::InvalidRuntimeState,
           "Client cannot run in the current state."
        });
    }

    auto open = socket_.open();
    if (!open) [[unlikely]] {
        return open;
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
        communication_loop(),
        [this, &result, &exception](std::exception_ptr ep, common::Status status) {
            exception = ep;
            result = std::move(status);

            stop();
            io_.stop();
        }
    );

    logging::Logging::info(
        "Evorlink client started. Server endpoint: {}:{}.",
        config_.network.address,
        config_.network.port
    );

    io_.run();

    logging::Logging::info("Evorlink client stopped.");

    if (exception) [[unlikely]] {
        std::rethrow_exception(exception);
    }

    return result;
}

auto Client::communication_loop() -> asio::awaitable<common::Status>
{
    using namespace asio::experimental::awaitable_operators;

    if (stopping_) {
        co_return common::Status {};
    }

    constexpr std::string_view message {"Hello Evorlink!"};
    const auto request = std::as_bytes(std::span {message});

    auto sent = co_await socket_.send_to(request, server_endpoint_);
    if (stopping_) {
        co_return common::Status {};
    }
    if (!sent) [[unlikely]] {
        co_return std::unexpected(std::move(sent.error()));
    }

    std::array<std::byte, 2048> buffer;

    asio::steady_timer deadline {io_};
    deadline.expires_after(std::chrono::seconds {3});

    while (std::chrono::steady_clock::now() < deadline.expiry()) {
        auto event = co_await (
            socket_.receive_from(buffer) ||
            deadline.async_wait(asio::use_awaitable)
        );

        if (stopping_) {
            co_return common::Status {};
        }

        if (event.index() == 1) {
            break;
        }

        auto & received = std::get<0>(event);

        if (!received) [[unlikely]] {
            co_return std::unexpected(std::move(received.error()));
        }

        if (received->sender != server_endpoint_) [[unlikely]] {
            logging::Logging::warn(
                "UDP echo received from unexpected source {}:{}. Discarding unexpected UDP datagram.",
                received->sender.address().to_string(),
                received->sender.port()
            );

            continue;
        }

        if (received->truncated) [[unlikely]] {
            logging::Logging::warn(
                "UDP echo truncated. Discarding truncated UDP datagram."
            );

            continue;
        }

        const auto reply = std::span {buffer}.first(received->bytes_received);

        if (!std::ranges::equal(reply, request)) {
            continue;
        }

        logging::Logging::info(
            "UDP echo verified ({} bytes).",
            reply.size()
        );

        co_return common::Status {};
    }

    co_return std::unexpected(common::Error {
        ClientErrorCode::EchoTimeout,
        "UDP echo timed out."
    });
}

auto Client::stop() noexcept -> void
{
    if (stopping_) {
        return;
    }

    stopping_ = true;

    socket_.close();
}

} // namespace evorlink::client
