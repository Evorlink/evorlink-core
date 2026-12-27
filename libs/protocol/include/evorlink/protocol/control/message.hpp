// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <variant>

namespace evorlink::protocol::control
{

enum class MessageType : std::uint8_t
{
    Close = 0x01,
    Keepalive = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    Error = 0x05,
    KeyUpdate = 0x06,  // Reserved. v1 update key by sending a new handshake message.
};

struct Close
{
    std::optional<std::uint16_t> reason_code {};
};

struct Keepalive
{};

struct Ping
{};

struct Pong
{
    std::uint64_t ping_sequence_number {};
};

struct Error
{
    std::uint16_t error_code {};
};

using Message = std::variant<
    Close,
    Keepalive,
    Ping,
    Pong,
    Error
>;

[[nodiscard]]
constexpr auto message_size(const Message & message) noexcept -> std::size_t
{
    return std::visit(
        [](const auto & value) -> std::size_t {
            using T = std::remove_cvref_t<decltype(value)>;

            if constexpr (std::same_as<T, Close>) {
                return value.reason_code.has_value() ? 3 : 1;
            } else if constexpr (std::same_as<T, Pong>) {
                return 9;
            } else if constexpr (std::same_as<T, Error>) {
                return 3;
            } else if constexpr (
                std::same_as<T, Ping> ||
                std::same_as<T, Keepalive>
            ) {
                return 1;
            } else {
                static_assert(false, "Unsupported message type.");
            }
        },
        message
    );
}

} // namespace evorlink::protocol::control
