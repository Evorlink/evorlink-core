// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <concepts>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace evorlink::common
{

// Categories of errors.
// All types of errors must be registered here with unique values.
enum class ErrorCategory : std::uint8_t
{
    Unknown = 0,
    Logging = 1,
    Config = 2,
    Client = 3,
    Server = 4,
    Transport = 5,
    Io = 6,
    Protocol = 7,
    Crypto = 8,
    Platform = 9,
    Tunnel = 10,
};

// Traits for error types.
// When a new error type is defined, a explicit specialization of this struct must be provided.
// For example:
// template<>
// struct ErrorTraits<my_error_type>
// {
//     static constexpr ErrorCategory category = ErrorCategory::MyError;
// };
template <typename E>
struct ErrorTraits;

// Concept for error types.
// A valid error type must be an enum type with underlying type std::uint8_t
// and a corresponding error_traits specialization.
template <typename E>
concept ErrorType = std::is_enum_v<E> && std::same_as<std::underlying_type_t<E>, std::uint8_t> && requires {
    { ErrorTraits<E>::category } -> std::same_as<const ErrorCategory &>;
};

// Error class.
// It provides encode() to combine category and code into a 16-bit value.
class Error final
{
public:
    template <ErrorType E>
    explicit Error(E code, std::string message = {}) noexcept
        : category_(ErrorTraits<E>::category)
        , code_(std::to_underlying(code))
        , message_(std::move(message))
    {}

public:
    [[nodiscard]]
    auto category() const noexcept -> ErrorCategory
    {
        return category_;
    }

    [[nodiscard]]
    auto code() const noexcept -> std::uint8_t
    {
        return code_;
    }

    [[nodiscard]]
    auto message() const noexcept -> std::string_view
    {
        return message_;
    }

    [[nodiscard]]
    auto encode() const noexcept -> std::uint16_t
    {
        return static_cast<std::uint16_t>(category_) << 8 | code_;
    }

private:
    ErrorCategory category_;
    std::uint8_t code_;
    std::string message_;
};

} // namespace evorlink::common
