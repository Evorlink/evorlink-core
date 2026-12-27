// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <variant>

namespace evorlink::protocol::handshake
{

inline constexpr std::size_t RANDOM_LENGTH = 16;
inline constexpr std::size_t COOKIE_LENGTH = 40;
inline constexpr std::size_t PROOF_LENGTH = 32;

inline constexpr std::size_t NOISE_M1_LENGTH = 50;
inline constexpr std::size_t NOISE_M2_LENGTH = 82;
inline constexpr std::size_t NOISE_M3_LENGTH = 96;

using Random = std::array<std::byte, RANDOM_LENGTH>;
using Cookie = std::array<std::byte, COOKIE_LENGTH>;
using Proof = std::array<std::byte, PROOF_LENGTH>;

using NoiseMessage1 = std::array<std::byte, NOISE_M1_LENGTH>;
using NoiseMessage2 = std::array<std::byte, NOISE_M2_LENGTH>;
using NoiseMessage3 = std::array<std::byte, NOISE_M3_LENGTH>;

enum class MessageType : std::uint8_t
{
    Init = 0x01,
    Response = 0x02,
    Confirm = 0x03,
    Ack = 0x04,
    Reject = 0x05,
    Retry = 0x06,
};

struct Init
{
    Random random {};
    std::optional<Cookie> cookie {};
    NoiseMessage1 noise_message {};
};

struct Response
{
    Random random {};
    NoiseMessage2 noise_message {};
};

struct Confirm
{
    NoiseMessage3 noise_message {};
};

struct Ack
{
    Proof proof {};
};

struct Reject
{
    std::uint16_t reason_code {};
    Proof proof {};
};

struct Retry
{
    Random random {};
    Cookie cookie {};
};

using Message = std::variant<
    Init,
    Response,
    Confirm,
    Ack,
    Reject,
    Retry
>;

[[nodiscard]]
constexpr auto message_size(const Message & message) noexcept -> std::size_t
{
    return std::visit(
        [](const auto & value) -> std::size_t {
            using T = std::remove_cvref_t<decltype(value)>;

            constexpr std::size_t type_length = 1;

            if constexpr (std::same_as<T, Init>) {
                return type_length
                     + RANDOM_LENGTH
                     + 1
                     + (value.cookie ? COOKIE_LENGTH : 0)
                     + NOISE_M1_LENGTH;
            } else if constexpr (std::same_as<T, Response>) {
                return type_length
                     + RANDOM_LENGTH
                     + NOISE_M2_LENGTH;
            } else if constexpr (std::same_as<T, Confirm>) {
                return type_length + NOISE_M3_LENGTH;
            } else if constexpr (std::same_as<T, Ack>) {
                return type_length + PROOF_LENGTH;
            } else if constexpr (std::same_as<T, Reject>) {
                return type_length
                     + sizeof(std::uint16_t)
                     + PROOF_LENGTH;
            } else if constexpr (std::same_as<T, Retry>) {
                return type_length
                     + RANDOM_LENGTH
                     + COOKIE_LENGTH;
            } else {
                static_assert(false, "Unsupported handshake message type.");
            }
        },
        message
    );
}

} // namespace evorlink::protocol::handshake
