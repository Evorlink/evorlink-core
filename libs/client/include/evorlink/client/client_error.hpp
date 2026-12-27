// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::client
{

enum class ClientErrorCode : std::uint8_t
{
    InvalidStopToken = 1,
    InvalidRuntimeState,
    HandshakeRejected = 4,
};

} // namespace evorlink::client

namespace evorlink::common
{

template <>
struct ErrorTraits<client::ClientErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Client;
};

} // namespace evorlink::common
