// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::server
{

enum class ServerErrorCode : std::uint8_t
{
    InvalidStopToken = 1,
    InvalidRuntimeState,
};

} // namespace evorlink::server

namespace evorlink::common
{

template <>
struct ErrorTraits<server::ServerErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Server;
};

} // namespace evorlink::common
