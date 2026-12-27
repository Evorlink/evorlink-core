// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <expected>
#include <span>
#include <evorlink/crypto/crypto_error.hpp>
#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto::detail
{

struct KeyAccess
{
    static auto create() -> SecretKey { return SecretKey {}; }
    static auto writable(SecretKey & key) -> std::span<std::byte> { return key.bytes_; }
};

inline auto input(std::span<const std::byte> data) noexcept -> const unsigned char *
{
    static constexpr unsigned char empty {};
    return data.empty() ? &empty : reinterpret_cast<const unsigned char *>(data.data());
}

inline auto output(std::span<std::byte> data) noexcept -> unsigned char *
{
    return reinterpret_cast<unsigned char *>(data.data());
}

inline auto failure(CryptoErrorCode code, const char * message)
{
    return std::unexpected(common::Error {code, message});
}

} // namespace evorlink::crypto::detail
