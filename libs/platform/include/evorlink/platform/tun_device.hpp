// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <memory>
#include <span>
#include <string_view>

#include <asio/any_io_executor.hpp>
#include <asio/awaitable.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::platform
{

// Serialize access on the owning executor. Keep the device and buffers alive
// until outstanding operations complete, including after cancel() or close().
class TunDevice final
{
public:
    explicit TunDevice(asio::any_io_executor executor);

    TunDevice(const TunDevice &) = delete;

    auto operator=(const TunDevice &) -> TunDevice & = delete;

    ~TunDevice();

public:
    // Create a new temporary interface exclusively. An empty name requests a system-assigned name.
    [[nodiscard]]
    auto open(std::string_view name) -> common::Status;

    // One complete IP packet per call. An oversized packet is consumed and reported as an error.
    [[nodiscard]]
    auto read_packet(
        std::span<std::byte> buffer
    ) -> asio::awaitable<common::Result<std::size_t>>;

    [[nodiscard]]
    auto write_packet(
        std::span<const std::byte> packet
    ) -> asio::awaitable<common::Result<std::size_t>>;

    // The view is valid until close() or destruction.
    [[nodiscard]]
    auto name() const noexcept -> std::string_view;

    [[nodiscard]]
    auto is_open() const noexcept -> bool;

    auto cancel() noexcept -> void;

    auto close() noexcept -> void;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace evorlink::platform
