// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::crypto
{

enum class CryptoErrorCode : std::uint8_t
{
    InitializationFailed = 1,
    InvalidLength,
    InvalidKey,
    AuthenticationFailed,
    InvalidState,
    OperationFailed,
};

} // namespace evorlink::crypto

namespace evorlink::common
{

template <>
struct ErrorTraits<crypto::CryptoErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Crypto;
};

} // namespace evorlink::common
