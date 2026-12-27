// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <asio/any_io_executor.hpp>
#include <asio/awaitable.hpp>
#include <asio/ip/address_v4.hpp>

#include <evorlink/common/result.hpp>
#include <evorlink/platform/network_interface.hpp>
#include <evorlink/platform/route_manager.hpp>
#include <evorlink/platform/tun_device.hpp>
#include <evorlink/tunnel/tunnel_options.hpp>

namespace evorlink::tunnel
{

enum class TunnelState : std::uint8_t
{
    Closed,
    Opening,
    Open,
    Closing,
};

// Serialize calls on the owning executor. Keep the tunnel and I/O buffers alive
// until all operations complete. Session and UDP lifetimes belong to the caller.
class Tunnel final
{
public:
    explicit Tunnel(asio::any_io_executor executor, TunnelOptions options);

    Tunnel(const Tunnel &) = delete;

    auto operator=(const Tunnel &) -> Tunnel & = delete;

    ~Tunnel();

public:
    // Pass the outer IPv4 destination when it is known before startup.
    [[nodiscard]]
    auto open(std::optional<asio::ip::address_v4> endpoint = std::nullopt) -> common::Status;

    // Cancel outstanding I/O without releasing the interface or its routes.
    auto cancel() noexcept -> void;

    // Stop submitting I/O, cancel and drain outstanding operations, then close.
    // If operations are still pending, close enters Closing and must be retried.
    [[nodiscard]]
    auto close() -> common::Status;

    [[nodiscard]]
    auto state() const noexcept -> TunnelState;

    [[nodiscard]]
    auto is_open() const noexcept -> bool;

    [[nodiscard]]
    auto name() const noexcept -> std::string_view;

    // Change the effective MTU within the configured limit for this open instance.
    [[nodiscard]]
    auto set_mtu(std::uint32_t mtu) -> common::Status;

    [[nodiscard]]
    auto peers() const noexcept -> const PeerTable &;

    // Raw IP I/O. The caller must authorize inbound packets before writing them.
    [[nodiscard]]
    auto read_packet(std::span<std::byte> buffer) -> asio::awaitable<common::Result<std::size_t>>;

    [[nodiscard]]
    auto write_packet(std::span<const std::byte> packet) -> asio::awaitable<common::Result<std::size_t>>;

private:
    [[nodiscard]]
    auto start(std::optional<asio::ip::address_v4> endpoint) -> common::Status;

    [[nodiscard]]
    auto protect_endpoint(const asio::ip::address_v4 & endpoint, const platform::RoutePath & path)
        -> common::Status;

    [[nodiscard]]
    auto configure_interface() -> common::Status;

    [[nodiscard]]
    auto install_routes() -> common::Status;

    [[nodiscard]]
    auto rollback() -> common::Status;

private:
    TunnelState state_ {TunnelState::Closed};
    TunnelOptions options_;
    platform::TunDevice device_;
    std::optional<platform::NetworkInterface> interface_;
    platform::RouteManager route_manager_;
    std::vector<platform::Route> installed_routes_;
    std::optional<platform::Route> bypass_route_;
    std::uint32_t interface_index_ {};
    std::size_t pending_io_ {};
    bool address_added_ {};
    bool interface_activated_ {};
};

} // namespace evorlink::tunnel
