// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>

#include <asio/awaitable.hpp>
#include <asio/io_context.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/session/session.hpp>
#include <evorlink/transport/udp_socket.hpp>
#include <evorlink/tunnel/tunnel.hpp>

namespace evorlink::runtime
{

// One io_context thread owns the UDP dispatcher, TUN reader and ready sessions.
class DataPlane final
{
public:
    DataPlane(asio::io_context & io, transport::UdpSocket & socket, tunnel::TunnelOptions options);

public:
    [[nodiscard]]
    auto run(
        std::stop_token token,
        asio::awaitable<common::Status> receive_loop,
        protocol::control::Close on_shutdown = {}
    ) -> common::Status;

    [[nodiscard]]
    auto stopping() const noexcept -> bool;

    // Called once from the UDP loop. Clients wait for an authenticated handshake.
    [[nodiscard]]
    auto open(std::optional<asio::ip::address_v4> endpoint = std::nullopt) -> common::Status;

    [[nodiscard]]
    auto activate(const std::shared_ptr<session::Session> & connection) -> common::Status;

    [[nodiscard]]
    auto receive(
        const std::shared_ptr<session::Session> & connection,
        const session::Endpoint & source,
        std::span<const std::byte> frame
    ) -> asio::awaitable<common::Status>;

    [[nodiscard]]
    auto poll(session::TimePoint now) -> asio::awaitable<common::Status>;

    auto send(
        const session::Endpoint & destination,
        const session::Datagram & frame,
        session::Session * connection = nullptr
    ) -> asio::awaitable<bool>;

    auto retire(session::Session & connection, protocol::control::Close message = {}) -> asio::awaitable<void>;

private:
    auto forward_packets() -> asio::awaitable<common::Status>;

    [[nodiscard]]
    auto select(const crypto::PublicKey & key) const -> std::shared_ptr<session::Session>;

    auto update_mtu() -> common::Status;

    auto spawn(asio::awaitable<common::Status> loop) -> void;

    auto stop() noexcept -> void;

    auto shutdown() -> asio::awaitable<void>;

private:
    asio::io_context & io_;
    transport::UdpSocket & socket_;
    const std::uint32_t configured_mtu_;
    std::uint32_t mtu_;
    tunnel::Tunnel tunnel_;
    // Equal keys retain insertion order. Delayed traffic cannot promote an older session.
    std::multimap<crypto::PublicKey, std::shared_ptr<session::Session>> sessions_;
    session::TimePoint next_refresh_ {};
    protocol::control::Close on_shutdown_;
    bool stopping_ {};
    unsigned workers_ {};
    common::Status result_;
    std::exception_ptr exception_;
};

} // namespace evorlink::runtime
