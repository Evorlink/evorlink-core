// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::transport
{

enum class TransportErrorCode : std::uint8_t
{
    OpenFailed = 1,
    BindFailed = 2,
    SendFailed = 3,
    ReceiveFailed = 4,
    LocalEndpointFailed = 5,
};

} // namespace evorlink::transport

namespace evorlink::common
{

template <>
struct ErrorTraits<transport::TransportErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Transport;
};

} // namespace evorlink::common
