// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/runtime/data_plane.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <expected>
#include <utility>

#include <asio/co_spawn.hpp>
#include <asio/post.hpp>

#include <evorlink/logging/logging.hpp>
#include <evorlink/tunnel/ip_packet.hpp>

namespace evorlink::runtime
{

using namespace std::chrono_literals;
using logging::Logging;
using session::Clock;

DataPlane::DataPlane(asio::io_context & io, transport::UdpSocket & socket, tunnel::TunnelOptions options)
    : io_(io)
    , socket_(socket)
    , configured_mtu_(options.mtu)
    , mtu_(options.mtu)
    , tunnel_(io.get_executor(), std::move(options))
{}

auto DataPlane::run(
    std::stop_token token,
    asio::awaitable<common::Status> receive_loop,
    protocol::control::Close on_shutdown
) -> common::Status
{
    on_shutdown_ = on_shutdown;
    // A stop posted concurrently with the last completion may outlive this run.
    auto lifetime = std::make_shared<int>();
    std::stop_callback on_stop {token, [this, weak = std::weak_ptr(lifetime)]() noexcept {
        asio::post(io_, [this, weak]() {
            if (!weak.expired()) {
                stop();
            }
        });
    }};

    spawn(std::move(receive_loop));
    io_.run();

    if (exception_) {
        std::rethrow_exception(exception_);
    }
    return std::move(result_);
}

auto DataPlane::spawn(asio::awaitable<common::Status> loop) -> void
{
    ++workers_;
    asio::co_spawn(io_, std::move(loop), [this](std::exception_ptr ep, common::Status status) {
        if (ep && !exception_) {
            exception_ = ep;
        }
        if (!stopping_) {
            result_ = std::move(status);
            stop();
        }
        if (--workers_ == 0) {
            asio::co_spawn(io_, shutdown(), [this](std::exception_ptr error) {
                if (error && !exception_) {
                    exception_ = error;
                }
                auto cleanup = tunnel_.close();
                if (!cleanup) {
                    Logging::warn("Tunnel cleanup failed. {}", cleanup.error().message());
                    if (result_) {
                        result_ = std::move(cleanup);
                    }
                }
                socket_.close();
                io_.stop();
            });
        }
    });
}

auto DataPlane::stopping() const noexcept -> bool
{
    return stopping_;
}

auto DataPlane::stop() noexcept -> void
{
    stopping_ = true;
    socket_.cancel();
    tunnel_.cancel();
}

auto DataPlane::shutdown() -> asio::awaitable<void>
{
    for (const auto & [key, connection] : sessions_) {
        co_await retire(*connection, on_shutdown_);
    }
    sessions_.clear();
}

auto DataPlane::open(std::optional<asio::ip::address_v4> endpoint) -> common::Status
{
    auto status = tunnel_.open(endpoint);
    if (status) {
        Logging::info("IPv4 tunnel {} opened.", tunnel_.name());
        spawn(forward_packets());
    }

    return status;
}

auto DataPlane::activate(const std::shared_ptr<session::Session> & connection) -> common::Status
{
    connection->set_udp_budget(socket_.payload_budget(connection->endpoint()));
    sessions_.emplace(connection->peer_static(), connection);

    return update_mtu();
}

auto DataPlane::update_mtu() -> common::Status
{
    auto mtu = configured_mtu_;
    for (const auto & [key, connection] : sessions_) {
        if (connection->ready()) {
            const auto limit = connection->max_payload_size();
            if (limit >= 68) {
                mtu = std::min(mtu, static_cast<std::uint32_t>(limit));
            }
        }
    }
    if (mtu != mtu_) {
        auto status = tunnel_.set_mtu(mtu);
        if (!status) {
            return status;
        }
        mtu_ = mtu;
        Logging::info("Tunnel MTU changed to {}.", mtu_);
    }

    return {};
}

auto DataPlane::send(
    const session::Endpoint & destination,
    const session::Datagram & frame,
    session::Session * connection
) -> asio::awaitable<bool>
{
    if (!connection && frame.size() > socket_.payload_budget(destination)) {
        Logging::debug("Dropped handshake above the UDP path budget.");

        co_return false;
    }
    auto sent = co_await socket_.send_to(frame, destination);
    if (!sent) {
        if (!stopping_) {
            Logging::debug("UDP send failed. {}", sent.error().message());
            next_refresh_ = {};
        }
    
        co_return false;
    }
    if (connection) {
        connection->on_sent(Clock::now());
    }

    co_return true;
}

auto DataPlane::retire(session::Session & connection, protocol::control::Close message) -> asio::awaitable<void>
{
    if (connection.ready()) {
        auto close = connection.send_control(message, Clock::now());
        if (close) {
            co_await send(connection.endpoint(), *close, &connection);
        }
    }
    connection.close();
}

auto DataPlane::poll(session::TimePoint now) -> asio::awaitable<common::Status>
{
    const bool refresh = now >= next_refresh_;
    if (refresh) {
        next_refresh_ = now + 5s;
    }

    for (const auto & [key, connection] : sessions_) {
        if (stopping_) {
            co_return common::Status {};
        }
        if (refresh && connection->ready()) {
            connection->set_udp_budget(socket_.payload_budget(connection->endpoint()));
        }
        auto event = connection->poll(Clock::now());
        if (event && !event->heartbeat.empty()) {
            co_await send(connection->endpoint(), event->heartbeat, connection.get());
        }
    }

    std::erase_if(sessions_, [](const auto & entry) {
        return entry.second->closed();
    });

    co_return update_mtu();
}

auto DataPlane::receive(
    const std::shared_ptr<session::Session> & connection,
    const session::Endpoint & source,
    std::span<const std::byte> frame
) -> asio::awaitable<common::Status>
{
    const bool was_ready = connection->ready();
    auto received = connection->receive(source, frame, Clock::now());
    if (!received) {
        co_return common::Status {};
    }
    if (!was_ready && connection->ready()) {
        if (auto status = activate(connection); !status) {
            co_return status;
        }
    }
    if (received->control) {
        if (!received->reply.empty()) {
            co_await send(connection->endpoint(), received->reply, connection.get());
        }
    
        co_return common::Status {};
    }

    auto packet = tunnel::IpPacketView::parse(received->data);
    if (!packet || !tunnel_.peers().allows_source(connection->peer_static(), packet->source())) {
        Logging::debug("Dropped invalid or unauthorized inbound IPv4 packet.");

        co_return common::Status {};
    }

    auto written = co_await tunnel_.write_packet(packet->bytes());
    if (!written && !stopping_) {
        co_return std::unexpected(std::move(written.error()));
    }

    co_return common::Status {};
}

auto DataPlane::select(const crypto::PublicKey & key) const -> std::shared_ptr<session::Session>
{
    auto [first, last] = sessions_.equal_range(key);
    while (first != last) {
        const auto & candidate = (--last)->second;
        if (candidate->ready()) {
            return candidate;
        }
    }

    return {};
}

auto DataPlane::forward_packets() -> asio::awaitable<common::Status>
{
    // Each direction waits for its write before reading again. No unbounded packet queue.
    std::array<std::byte, 65535> buffer;
    while (!stopping_) {
        auto size = co_await tunnel_.read_packet(buffer);
        if (stopping_) {
            break;
        }
        if (!size) {
            co_return std::unexpected(std::move(size.error()));
        }
        auto packet = tunnel::IpPacketView::parse(std::span(buffer).first(*size));
        if (!packet || *size > mtu_) {
            Logging::debug("Dropped invalid or oversized outbound IPv4 packet.");
            continue;
        }
        auto key = tunnel_.peers().lookup(packet->destination());
        if (!key) {
            Logging::debug("Dropped packet without a matching destination prefix.");
            continue;
        }
        auto connection = select(*key);
        if (!connection) {
            Logging::debug("Dropped packet without a ready session.");
            continue;
        }
        auto frame = connection->send_data(packet->bytes(), Clock::now());
        if (!frame) {
            Logging::debug("Dropped outbound DATA. {}", frame.error().message());
            continue;
        }
        co_await send(connection->endpoint(), *frame, connection.get());
    }

    co_return common::Status {};
}

} // namespace evorlink::runtime
