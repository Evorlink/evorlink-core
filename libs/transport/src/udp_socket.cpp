// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/transport/udp_socket.hpp>

#include <expected>
#include <utility>

#include <asio/as_tuple.hpp>
#include <asio/awaitable.hpp>
#include <asio/buffer.hpp>
#include <asio/error_code.hpp>
#include <asio/ip/udp.hpp>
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
    if (ec) [[unlikely]] {
        return std::unexpected(common::Error {
            TransportErrorCode::OpenFailed,
            ec.message()
        });
    }

    return {};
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

    co_return bytes;
}

auto UdpSocket::receive_from(std::span<std::byte> buffer) -> asio::awaitable<common::Result<ReceiveResult>>
{
    asio::ip::udp::endpoint sender;

    auto [ec, bytes] = co_await socket_.async_receive_from(
        asio::buffer(buffer.data(), buffer.size()),
        sender,
        asio::as_tuple(asio::use_awaitable)
    );

    if (ec) [[unlikely]] {
        co_return std::unexpected(common::Error {
            TransportErrorCode::ReceiveFailed,
            ec.message()
        });
    }

    co_return ReceiveResult {
        .bytes_received = bytes,
        .sender = std::move(sender)
    };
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

auto UdpSocket::close() noexcept -> void
{
    asio::error_code ignored;
    socket_.close(ignored);
}

} // namespace evorlink::transport
