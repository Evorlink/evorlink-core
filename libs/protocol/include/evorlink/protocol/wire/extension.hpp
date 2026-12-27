// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace evorlink::protocol::wire
{

inline constexpr std::size_t EXTENSION_HEADER_LENGTH = 2;

struct ExtensionView
{
    [[nodiscard]]
    constexpr auto is_mandatory() const noexcept -> bool
    {
        return (type & 0x80U) != 0;
    }

    [[nodiscard]]
    constexpr auto id() const noexcept -> std::uint8_t
    {
        return type & 0x7fU;
    }

    [[nodiscard]]
    constexpr auto size() const noexcept -> std::size_t
    {
        return EXTENSION_HEADER_LENGTH + value.size();
    }

    std::uint8_t type {};
    std::span<const std::byte> value {};
};

} // namespace evorlink::protocol::wire
