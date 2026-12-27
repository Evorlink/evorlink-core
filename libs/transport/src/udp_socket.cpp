// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/transport/udp_socket.hpp>

#include <array>
#include <cerrno>
#include <expected>
#include <utility>
#include <variant>

#if defined(__linux__)
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <asio/as_tuple.hpp>
#include <asio/awaitable.hpp>
#include <asio/buffer.hpp>
#include <asio/error_code.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/ip/udp.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_awaitable.hpp>

#include <evorlink/common/error.hpp>
#include <evorlink/common/result.hpp>
#include <evorlink/transport/transport_error.hpp>

namespace evorlink::transport
{

UdpSocket::UdpSocket(asio::any_io_executor executor)
    : socket_(executor)
{}

auto UdpSocket::open() -> common::Status
{
    asio::error_code ec;
    socket_.open(asio::ip::udp::v4(), ec);
#if defined(__linux__)
    if (!ec) {
        // Reject oversized datagrams locally, even if a cached path has changed.
        const int mode = IP_PMTUDISC_DO;
        if (::setsockopt(socket_.native_handle(), IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) < 0) {
            ec.assign(errno, asio::error::get_system_category());
            close();
        }
    }
#endif
    if (ec) [[unlikely]] {
        return std::unexpected(common::Error {
            TransportErrorCode::OpenFailed,
            ec.message()
        });
    }

    return {};
}

auto UdpSocket::payload_budget(const asio::ip::udp::endpoint & destination) -> std::size_t
{
    constexpr int overhead = 20 + 8;
#if defined(__linux__)
    // IP_MTU needs a connected socket. Keep the shared listener unconnected.
    asio::ip::udp::socket probe(socket_.get_executor());
    asio::error_code ec;
    probe.connect(destination, ec);
    int mtu {};
    socklen_t length = sizeof(mtu);
    if (!ec && ::getsockopt(probe.native_handle(), IPPROTO_IP, IP_MTU, &mtu, &length) == 0) {
        return mtu > overhead ? static_cast<std::size_t>(mtu - overhead) : 0;
    }
#else
    (void)destination;
#endif
    return 576 - overhead;
}

auto UdpSocket::bind(asio::ip::udp::endpoint endpoint) -> common::Status
{
    asio::error_code ec;
    socket_.bind(endpoint, ec);
    if (ec) [[unlikely]] {
        return std::unexpected(common::Error {
            TransportErrorCode::BindFailed,
            ec.message()
        });
    }

    return {};
}

auto UdpSocket::send_to(
    std::span<const std::byte> data,
    asio::ip::udp::endpoint destination
) -> asio::awaitable<common::Result<std::size_t>>
{
    auto [ec, bytes] = co_await socket_.async_send_to(
        asio::buffer(data.data(), data.size()),
        destination,
        asio::as_tuple(asio::use_awaitable)
    );

    if (ec) [[unlikely]] {
        co_return std::unexpected(common::Error {
            TransportErrorCode::SendFailed,
            ec.message()
        });
    }

    if (bytes != data.size()) [[unlikely]] {
        co_return std::unexpected(common::Error {
            TransportErrorCode::SendFailed, "Incomplete UDP datagram send."
        });
    }

    co_return bytes;
}

auto UdpSocket::receive_from(std::span<std::byte> buffer) -> asio::awaitable<common::Result<ReceiveResult>>
{
    asio::ip::udp::endpoint sender;

    // Some platforms silently discard excess bytes. One extra byte distinguishes
    // an exact fit from overflow without copying the datagram.
    std::byte overflow;
    const std::array buffers {
        asio::buffer(buffer.data(), buffer.size()),
        asio::buffer(&overflow, 1)
    };

    auto [ec, bytes] = co_await socket_.async_receive_from(
        buffers,
        sender,
        asio::as_tuple(asio::use_awaitable)
    );

    if (ec && ec != asio::error::message_size) [[unlikely]] {
        co_return std::unexpected(common::Error {
            TransportErrorCode::ReceiveFailed,
            ec.message()
        });
    }

    const bool truncated = ec == asio::error::message_size || bytes > buffer.size();
    co_return ReceiveResult {
        .truncated = truncated,
        .bytes_received = truncated ? 0 : bytes,
        .sender = std::move(sender)
    };
}

auto UdpSocket::receive_until(std::span<std::byte> buffer, std::chrono::steady_clock::time_point deadline)
    -> asio::awaitable<common::Result<std::optional<ReceiveResult>>>
{
    using namespace asio::experimental::awaitable_operators;

    if (std::chrono::steady_clock::now() >= deadline) {
        co_return std::nullopt;
    }
    asio::steady_timer timer(socket_.get_executor(), deadline);
    auto event = co_await (receive_from(buffer) || timer.async_wait(asio::use_awaitable));
    if (event.index() == 1) {
        co_return std::nullopt;
    }

    co_return std::get<0>(std::move(event));
}

auto UdpSocket::local_endpoint() const -> common::Result<asio::ip::udp::endpoint>
{
    asio::error_code ec;
    auto endpoint = socket_.local_endpoint(ec);
    if (ec) [[unlikely]] {
        return std::unexpected(common::Error {
            TransportErrorCode::LocalEndpointFailed,
            ec.message()
        });
    }

    return endpoint;
}

auto UdpSocket::is_open() const noexcept -> bool
{
    return socket_.is_open();
}

auto UdpSocket::cancel() noexcept -> void
{
    asio::error_code ignored;
    socket_.cancel(ignored);
}

auto UdpSocket::close() noexcept -> void
{
    asio::error_code ignored;
    socket_.close(ignored);
}

} // namespace evorlink::transport
