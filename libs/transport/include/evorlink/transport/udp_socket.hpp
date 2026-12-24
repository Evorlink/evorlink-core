// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <asio/any_io_executor.hpp>
#include <asio/awaitable.hpp>
#include <asio/ip/udp.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::transport
{

struct ReceiveResult
{
    // A truncated datagram is consumed but has no usable bytes.
    bool truncated {false};
    std::size_t bytes_received;
    asio::ip::udp::endpoint sender;
};

class UdpSocket final
{
public:
    explicit UdpSocket(asio::any_io_executor executor);

    UdpSocket(const UdpSocket &) = delete;

    auto operator=(const UdpSocket &) -> UdpSocket & = delete;

public:
    [[nodiscard]]
    auto open() -> common::Status;

    [[nodiscard]]
    auto bind(asio::ip::udp::endpoint endpoint) -> common::Status;

    // The caller must keep the underlying data alive until the asynchronous operation completes.
    [[nodiscard]]
    auto send_to(
        std::span<const std::byte> data,
        asio::ip::udp::endpoint destination
    ) -> asio::awaitable<common::Result<std::size_t>>;

    [[nodiscard]]
    auto receive_from(std::span<std::byte> buffer) -> asio::awaitable<common::Result<ReceiveResult>>;

    [[nodiscard]]
    auto local_endpoint() const -> common::Result<asio::ip::udp::endpoint>;

    [[nodiscard]]
    auto is_open() const noexcept -> bool;

    auto close() noexcept -> void;

private:
    asio::ip::udp::socket socket_;
};

} // namespace evorlink::transport
