// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/tunnel/tunnel.hpp>

#include <algorithm>
#include <expected>
#include <format>
#include <ranges>
#include <utility>

#include <evorlink/platform/platform_error.hpp>
#include <evorlink/tunnel/tunnel_error.hpp>

namespace evorlink::tunnel
{

namespace
{

using platform::PlatformErrorCode;

auto is_error(const common::Error & error, PlatformErrorCode code) noexcept -> bool
{
    return error.category() == common::ErrorCategory::Platform && error.code() == std::to_underlying(code);
}

auto not_open()
{
    return std::unexpected(common::Error {TunnelErrorCode::InvalidState, "Tunnel is not open."});
}

auto invalid_mtu()
{
    return std::unexpected(common::Error {TunnelErrorCode::InvalidMtu, "MTU is outside the tunnel limits."});
}

struct PendingOperation
{
    explicit PendingOperation(std::size_t & pending) noexcept
        : count(pending)
    {
        ++count;
    }

    PendingOperation(const PendingOperation &) = delete;

    auto operator=(const PendingOperation &) -> PendingOperation & = delete;

    ~PendingOperation()
    {
        --count;
    }

    std::size_t & count;
};

} // namespace

Tunnel::Tunnel(asio::any_io_executor executor, TunnelOptions options)
    : options_(std::move(options))
    , device_(std::move(executor))
{}

Tunnel::~Tunnel()
{
    // The owner must have drained I/O before destruction. Explicit close reports errors.
    if (state_ != TunnelState::Closed) {
        try {
            (void)rollback();
        } catch (...) {
            device_.close();
        }
    }
}

auto Tunnel::open(std::optional<asio::ip::address_v4> endpoint) -> common::Status
{
    if (state_ != TunnelState::Closed) [[unlikely]] {
        return std::unexpected(common::Error {TunnelErrorCode::InvalidState, "Tunnel is not closed."});
    }
    if (options_.mtu < 68 || options_.mtu > 65535) [[unlikely]] {
        return invalid_mtu();
    }

    // Allocate before changing the system so recording a successful add cannot allocate.
    installed_routes_.reserve(options_.routes.size());
    state_ = TunnelState::Opening;
    common::Status status;
    try {
        status = start(endpoint);
    } catch (...) {
        (void)rollback();
        throw;
    }
    if (!status) [[unlikely]] {
        if (auto cleanup = rollback(); !cleanup) {
            return std::unexpected(common::Error {
                TunnelErrorCode::RollbackFailed,
                std::format("{} Cleanup failed. {}", status.error().message(), cleanup.error().message())
            });
        }
        return status;
    }
    state_ = TunnelState::Open;
    return {};
}

auto Tunnel::start(std::optional<asio::ip::address_v4> endpoint) -> common::Status
{
    std::optional<platform::RoutePath> original;
    if (endpoint) {
        if (*endpoint == options_.address.address()) [[unlikely]] {
            return std::unexpected(common::Error {
                TunnelErrorCode::EndpointConflict, "Outer endpoint equals the local tunnel address."
            });
        }
        auto path = route_manager_.lookup(*endpoint);
        if (!path) [[unlikely]] {
            return std::unexpected(std::move(path.error()));
        }
        original = *path;
    }

    if (auto status = device_.open(options_.name); !status) [[unlikely]] {
        return status;
    }
    interface_.emplace(device_.name());
    auto index = interface_->index();
    if (!index) [[unlikely]] {
        return std::unexpected(std::move(index.error()));
    }
    interface_index_ = *index;

    // Bringing the interface up can install a connected route before install_routes().
    if (endpoint) {
        if (auto status = protect_endpoint(*endpoint, *original); !status) [[unlikely]] {
            return status;
        }
    }
    if (auto status = configure_interface(); !status) [[unlikely]] {
        return status;
    }
    if (auto status = install_routes(); !status) [[unlikely]] {
        return status;
    }
    if (endpoint) {
        auto path = route_manager_.lookup(*endpoint);
        if (!path) [[unlikely]] {
            return std::unexpected(std::move(path.error()));
        }
        if (path->interface_index != original->interface_index || path->gateway != original->gateway ||
            path->source != original->source) [[unlikely]] {
            return std::unexpected(common::Error {
                TunnelErrorCode::EndpointConflict, "Tunnel changed the outer endpoint path."
            });
        }
    }

    return {};
}

auto Tunnel::protect_endpoint(const asio::ip::address_v4 & endpoint, const platform::RoutePath & path)
    -> common::Status
{
    const auto & local = options_.address;
    const bool connected = (endpoint.to_uint() & local.netmask().to_uint()) == local.network().to_uint();
    const bool routed = std::ranges::any_of(options_.routes, [&](const IpPrefix & route) {
        return route.contains(endpoint);
    });
    if (!connected && !routed) {
        return {};
    }

    const platform::Route bypass {{endpoint, 32}, path.interface_index, path.gateway};
    auto status = route_manager_.add(bypass);
    if (status) {
        bypass_route_ = bypass;
    } else if (!is_error(status.error(), PlatformErrorCode::RouteAlreadyExists)) {
        return status;
    }

    // Existing host routes remain unowned. The final lookup checks the effective path.
    return {};
}

auto Tunnel::configure_interface() -> common::Status
{
    if (auto status = interface_->set_mtu(options_.mtu); !status) [[unlikely]] {
        return status;
    }
    const auto & local = options_.address;
    auto status = interface_->add_address(local.address(), static_cast<std::uint8_t>(local.prefix_length()));
    if (!status) [[unlikely]] {
        return status;
    }
    address_added_ = true;
    if (auto up = interface_->set_up(true); !up) [[unlikely]] {
        return up;
    }
    interface_activated_ = true;

    return {};
}

auto Tunnel::install_routes() -> common::Status
{
    for (const auto & prefix : options_.routes) {
        const auto destination = prefix.network();
        if (destination == options_.address.canonical() && destination.prefix_length() != 0) {
            continue;
        }

        const platform::Route route {destination, interface_index_};
        if (auto status = route_manager_.add(route); !status) [[unlikely]] {
            return status;
        }
        installed_routes_.push_back(route);
    }

    return {};
}

auto Tunnel::cancel() noexcept -> void
{
    device_.cancel();
}

auto Tunnel::close() -> common::Status
{
    if (state_ == TunnelState::Closed) {
        return {};
    }
    if (pending_io_ != 0) {
        state_ = TunnelState::Closing;
        cancel();
        return std::unexpected(common::Error {
            TunnelErrorCode::OperationsPending, "Drain pending tunnel I/O before retrying close."
        });
    }

    return rollback();
}

auto Tunnel::rollback() -> common::Status
{
    state_ = TunnelState::Closing;
    common::Status result;
    const auto record = [&result](common::Status status) {
        if (!status && result) {
            result = std::move(status);
        }
    };

    for (const auto & route : installed_routes_ | std::views::reverse) {
        auto status = route_manager_.remove(route);
        if (!status && !is_error(status.error(), PlatformErrorCode::RouteNotFound)) {
            record(std::move(status));
        }
    }
    installed_routes_.clear();

    // An externally renamed device must not cause us to modify a replacement by name.
    if (interface_ && (interface_activated_ || address_added_)) {
        auto index = interface_->index();
        if (index && *index == interface_index_) {
            if (interface_activated_) {
                record(interface_->set_up(false));
            }
            if (address_added_) {
                const auto & local = options_.address;
                const auto length = static_cast<std::uint8_t>(local.prefix_length());
                record(interface_->remove_address(local.address(), length));
            }
        } else if (!index) {
            record(std::unexpected(std::move(index.error())));
        }
    }
    interface_activated_ = false;
    address_added_ = false;
    interface_.reset();
    interface_index_ = 0;
    // Destroy the exclusive interface and its connected routes before removing the bypass.
    device_.close();

    if (bypass_route_) {
        auto status = route_manager_.remove(*bypass_route_);
        if (status || is_error(status.error(), PlatformErrorCode::RouteNotFound)) {
            bypass_route_.reset();
        } else {
            // The bypass lives on another interface. Keep it for a subsequent close() retry.
            record(std::move(status));
            return result;
        }
    }

    state_ = TunnelState::Closed;

    return result;
}

auto Tunnel::state() const noexcept -> TunnelState
{
    return state_;
}

auto Tunnel::is_open() const noexcept -> bool
{
    return state_ == TunnelState::Open;
}

auto Tunnel::name() const noexcept -> std::string_view
{
    return device_.name();
}

auto Tunnel::set_mtu(std::uint32_t mtu) -> common::Status
{
    if (!is_open()) [[unlikely]] {
        return not_open();
    }

    if (mtu < 68 || mtu > options_.mtu) [[unlikely]] {
        return invalid_mtu();
    }

    const auto index = interface_->index();
    if (!index) [[unlikely]] {
        return std::unexpected(index.error());
    }
    if (*index != interface_index_) [[unlikely]] {
        return std::unexpected(common::Error {
            TunnelErrorCode::InvalidState, "Tunnel interface was replaced."
        });
    }

    return interface_->set_mtu(mtu);
}

auto Tunnel::peers() const noexcept -> const PeerTable &
{
    return options_.peers;
}

auto Tunnel::read_packet(std::span<std::byte> buffer) -> asio::awaitable<common::Result<std::size_t>>
{
    if (!is_open()) [[unlikely]] {
        co_return not_open();
    }

    PendingOperation operation(pending_io_);

    co_return co_await device_.read_packet(buffer);
}

auto Tunnel::write_packet(std::span<const std::byte> packet) -> asio::awaitable<common::Result<std::size_t>>
{
    if (!is_open()) [[unlikely]] {
        co_return not_open();
    }

    PendingOperation operation(pending_io_);

    co_return co_await device_.write_packet(packet);
}

} // namespace evorlink::tunnel
