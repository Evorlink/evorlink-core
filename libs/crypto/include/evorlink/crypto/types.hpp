// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>

namespace evorlink::crypto
{

using PublicKey = std::array<std::byte, 32>;
using Digest = std::array<std::byte, 32>;
using Mac = std::array<std::byte, 32>;
using Nonce = std::array<std::byte, 12>;
using AuthTag = std::array<std::byte, 16>;

namespace detail
{

struct KeyAccess;

} // namespace detail

// Moving a key erases the source. Bytes supplied to from_bytes remain caller-owned.
class SecretKey final
{
public:
    static constexpr std::size_t SIZE = 32;

    friend struct detail::KeyAccess;

public:
    SecretKey(const SecretKey &) = delete;

    auto operator=(const SecretKey &) -> SecretKey & = delete;

    SecretKey(SecretKey && other) noexcept;

    auto operator=(SecretKey && other) noexcept -> SecretKey &;

    ~SecretKey();

private:
    SecretKey() = default;

public:
    [[nodiscard]]
    static auto from_bytes(std::span<const std::byte> bytes) -> common::Result<SecretKey>;

    [[nodiscard]]
    auto bytes() const noexcept -> std::span<const std::byte>
    {
        return valid_ ? std::span<const std::byte>(bytes_) : std::span<const std::byte> {};
    }

private:
    std::array<std::byte, SIZE> bytes_ {};
    bool valid_ {true};
};

} // namespace evorlink::crypto
