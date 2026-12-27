// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/client/client.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <utility>

#include <asio/awaitable.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>

#include <evorlink/client/client_error.hpp>
#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/config/config.hpp>
#include <evorlink/config/config_error.hpp>
#include <evorlink/logging/logging.hpp>
#include <evorlink/protocol/wire/codec.hpp>
#include <evorlink/runtime/data_plane.hpp>
#include <evorlink/session/client_handshake.hpp>

namespace evorlink::client
{

using namespace std::chrono_literals;
using session::Clock;
namespace wire = protocol::wire;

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

    if (started_ || io_.stopped()) [[unlikely]] {
        return std::unexpected(common::Error {
            ClientErrorCode::InvalidRuntimeState,
            "Client cannot run in the current state."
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

    started_ = true;
    runtime::DataPlane plane(io_, socket_, std::move(*config_.tunnel));
    logging::Logging::info(
        "Evorlink client started. Server endpoint: {}:{}.",
        config_.network.address,
        config_.network.port
    );

    auto result = plane.run(stop_token, receive_loop(plane));
    logging::Logging::info("Evorlink client stopped.");
    return result;
}

auto Client::receive_loop(runtime::DataPlane & plane) -> asio::awaitable<common::Status>
{
    const auto & identity = *config_.identity;
    std::array<std::byte, wire::MAX_FRAME_SIZE> buffer;
    std::optional<session::ClientHandshake> attempt;
    std::shared_ptr<session::Session> connection;
    auto next_attempt = Clock::now();
    auto next_poll = next_attempt + 1s;
    bool opened = false;

    while (!plane.stopping()) {
        const auto now = Clock::now();
        if (now >= next_poll) {
            next_poll = now + 1s;
            if (auto status = co_await plane.poll(now); !status) {
                co_return status;
            }
            continue;
        }
        if (connection && connection->closed()) {
            logging::Logging::info("Session closed. Reconnecting.");
            connection.reset();
            next_attempt = now + 1s;
        }

        // A single UDP reader keeps the current session usable while rekeying.
        const bool reconnect = !connection || connection->needs_rekey(now);
        if (!attempt && reconnect && now >= next_attempt) {
            auto initial = attempt.emplace().start(
                identity.private_key, identity.server_public_key, server_endpoint_, now
            );
            if (!initial) {
                if (!connection) {
                    co_return std::unexpected(std::move(initial.error()));
                }
                logging::Logging::warn("Cannot start rekey. {}", initial.error().message());
                attempt.reset();
                next_attempt = now + 5s;
                continue;
            }
            co_await plane.send(server_endpoint_, *initial);
            continue;
        }
        if (attempt && now >= attempt->next_wakeup()) {
            auto resend = attempt->poll(now);
            if (!resend) {
                logging::Logging::warn("Handshake failed. {}", resend.error().message());
                attempt.reset();
                next_attempt = now + 2s;
            } else if (!resend->empty()) {
                co_await plane.send(server_endpoint_, *resend);
            }
            continue;
        }

        auto deadline = next_poll;
        if (attempt) {
            deadline = std::min(deadline, attempt->next_wakeup());
        } else if (reconnect) {
            deadline = std::min(deadline, next_attempt);
        }
        auto received = co_await socket_.receive_until(buffer, deadline);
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
        if (header->type != wire::PacketType::Handshake) {
            if (connection) {
                if (auto status = co_await plane.receive(connection, packet.sender, frame); !status) {
                    co_return status;
                }
            }
            continue;
        }
        if (!attempt) {
            continue;
        }

        auto reply = attempt->receive(packet.sender, frame, Clock::now());
        if (auto reason = attempt->rejection(); reason && *reason != 2 && !connection) {
            co_return std::unexpected(common::Error {
                ClientErrorCode::HandshakeRejected,
                std::format("Server rejected the handshake (reason {}).", *reason)
            });
        }
        if (attempt->state() == session::ClientState::Closed) {
            attempt.reset();
            next_attempt = Clock::now() + 5s;
            continue;
        }
        if (!reply && attempt->session()) {
            // The ACK was valid but generating the first session frame failed.
            attempt.reset();
            next_attempt = Clock::now() + 2s;
            continue;
        }
        if (!reply || reply->empty()) {
            continue;
        }
        auto candidate = attempt->session();
        auto sent = co_await plane.send(server_endpoint_, *reply, candidate.get());
        if (!candidate) {
            continue;
        }

        // An authenticated ACK produces the first encrypted KEEPALIVE. Switch only after sending it.
        attempt.reset();
        if (!sent || plane.stopping()) {
            next_attempt = Clock::now() + 2s;
            continue;
        }
        if (!opened) {
            auto status = plane.open(server_endpoint_.address().to_v4());
            if (!status) {
                co_await plane.retire(*candidate);
                co_return status;
            }
            opened = true;
        }
        if (auto status = plane.activate(candidate); !status) {
            co_return status;
        }
        auto previous = std::exchange(connection, std::move(candidate));
        if (previous) {
            co_await plane.retire(*previous);
        }
        logging::Logging::info("Authenticated IPv4 session established.");
    }
    co_return common::Status {};
}

} // namespace evorlink::client
