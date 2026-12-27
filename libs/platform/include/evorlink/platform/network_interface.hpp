// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <asio/ip/address_v4.hpp>

#include <evorlink/common/result.hpp>

namespace evorlink::platform
{

class NetworkInterface final
{
public:
    explicit NetworkInterface(std::string_view name);

public:
    [[nodiscard]]
    auto name() const noexcept -> std::string_view;

    [[nodiscard]]
    auto index() const -> common::Result<std::uint32_t>;

    [[nodiscard]]
    auto add_address(
        const asio::ip::address_v4 & address,
        std::uint8_t prefix_length
    ) -> common::Status;

    [[nodiscard]]
    auto remove_address(
        const asio::ip::address_v4 & address,
        std::uint8_t prefix_length
    ) -> common::Status;

    [[nodiscard]]
    auto set_mtu(std::uint32_t mtu) -> common::Status;

    [[nodiscard]]
    auto mtu() const -> common::Result<std::uint32_t>;

    [[nodiscard]]
    auto set_up(bool enabled) -> common::Status;

    [[nodiscard]]
    auto is_up() const -> common::Result<bool>;

private:
    std::string name_;
};

} // namespace evorlink::platform
