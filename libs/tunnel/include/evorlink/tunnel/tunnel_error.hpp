// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::tunnel
{

enum class TunnelErrorCode : std::uint8_t
{
    TruncatedIpHeader = 1,
    UnsupportedIpVersion,
    InvalidIpHeaderLength,
    InvalidIpTotalLength,
    InvalidIpPrefix,
    OverlappingPeerPrefixes,
    InvalidState,
    InvalidMtu,
    EndpointConflict,
    OperationsPending,
    RollbackFailed,
};

} // namespace evorlink::tunnel

namespace evorlink::common
{

template <>
struct ErrorTraits<tunnel::TunnelErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Tunnel;
};

} // namespace evorlink::common
