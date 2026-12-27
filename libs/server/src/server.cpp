// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/server/server.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <stop_token>
#include <utility>

#include <asio/awaitable.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/udp.hpp>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/config/config_error.hpp>
#include <evorlink/logging/logging.hpp>
#include <evorlink/protocol/wire/codec.hpp>
#include <evorlink/runtime/data_plane.hpp>
#include <evorlink/server/server_error.hpp>
#include <evorlink/session/server_handshake.hpp>

namespace evorlink::server
{

using namespace std::chrono_literals;
using session::Clock;
namespace wire = protocol::wire;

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

    if (started_ || io_.stopped()) [[unlikely]] {
        return std::unexpected(common::Error {
            ServerErrorCode::InvalidRuntimeState,
            "Server cannot run in the current state."
        });
    }

    if (!config_.identity) [[unlikely]] {
        return std::unexpected(common::Error {
            config::ConfigErrorCode::MissingField, "Missing required [identity] configuration."
        });
    }

    if (!config_.tunnel) [[unlikely]] {
        return std::unexpected(common::Error {
            config::ConfigErrorCode::MissingField, "Missing required [tunnel] configuration."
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

    started_ = true;
    runtime::DataPlane plane(io_, socket_, std::move(*config_.tunnel));
    logging::Logging::info(
        "Evorlink server started. Listening on {}:{}.",
        config_.network.address,
        config_.network.port
    );

    auto result = plane.run(stop_token, receive_loop(plane), {.reason_code = 1});
    logging::Logging::info("Evorlink server stopped.");
    return result;
}

auto Server::receive_loop(runtime::DataPlane & plane) -> asio::awaitable<common::Status>
{
    auto status = plane.open();
    if (!status) {
        co_return status;
    }

    auto & identity = *config_.identity;
    session::ServerHandshake listener(
        std::move(identity.private_key),
        [&identity](const crypto::PublicKey & peer) {
            return identity.allowed_client_public_keys.contains(peer);
        },
        session::ServerOptions {.require_cookie = config_.handshake.require_cookie}
    );

    std::array<std::byte, wire::MAX_FRAME_SIZE> buffer;
    auto next_poll = Clock::now() + 1s;
    while (!plane.stopping()) {
        // Check elapsed time even when the socket never becomes idle.
        const auto now = Clock::now();
        if (now >= next_poll) {
            next_poll = now + 1s;
            listener.poll(now);
            if (auto poll = co_await plane.poll(now); !poll) {
                co_return poll;
            }
            continue;
        }

        auto received = co_await socket_.receive_until(buffer, next_poll);
        if (plane.stopping()) {
            break;
        }
        if (!received) [[unlikely]] {
            co_return std::unexpected(std::move(received.error()));
        }
        if (!*received || (**received).truncated) {
            continue;
        }
        const auto & packet = **received;
        const auto frame = std::span(buffer).first(packet.bytes_received);
        auto header = wire::decode_header(frame);
        if (!header) {
            continue;
        }

        // The outer header only selects the handler. Each handler authenticates the frame.
        if (header->type == wire::PacketType::Handshake) {
            const auto unix_time = std::chrono::system_clock::now().time_since_epoch();
            const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(unix_time).count();
            auto reply = listener.receive(packet.sender, frame, Clock::now(), static_cast<std::uint64_t>(seconds));
            if (reply && !reply->empty()) {
                co_await plane.send(packet.sender, *reply);
            }
        } else if (auto connection = listener.find_session(header->session_id)) {
            if (auto result = co_await plane.receive(connection, packet.sender, frame); !result) {
                co_return result;
            }
        }
    }
    co_return common::Status {};
}

} // namespace evorlink::server
