// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::platform
{

enum class PlatformErrorCode : std::uint8_t
{
    InvalidInterfaceName = 1,
    AlreadyOpen,
    NotOpen,
    OpenFailed,
    InvalidBuffer,
    PacketTooLarge,
    ReadFailed,
    WriteFailed,
    OperationCancelled,
    InvalidPrefixLength,
    InvalidAddress,
    InvalidMtu,
    InterfaceNotFound,
    InterfaceQueryFailed,
    AddAddressFailed,
    RemoveAddressFailed,
    SetMtuFailed,
    SetUpFailed,
    InvalidRoute,
    RouteNotFound,
    RouteAlreadyExists,
    RouteLookupFailed,
    AddRouteFailed,
    RemoveRouteFailed,
};

} // namespace evorlink::platform

namespace evorlink::common
{

template <>
struct ErrorTraits<platform::PlatformErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Platform;
};

} // namespace evorlink::common
