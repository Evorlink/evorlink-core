// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::protocol
{

enum class ProtocolErrorCode : std::uint8_t
{
    InvalidMagic = 1,
    UnsupportedVersion,
    InvalidPacketType,
    InvalidFlags,
    InvalidHeaderLength,
    InvalidPacketLength,
    InvalidPayloadLength,
    InvalidTrailerLength,
    InvalidExtension,
    UnsupportedExtension,
    InvalidSessionId,
    InvalidSequenceNumber,
    InvalidMessageType,
    BufferOverflow,
    InvalidChecksum,
    InvalidTranscript,
    InvalidCookie,
    InvalidEndpoint,
    InvalidState,
    InvalidFrameLimit,
    Expired,
    Replay,
    ResourceLimit,
};

} // namespace evorlink::protocol

namespace evorlink::common
{

template <>
struct ErrorTraits<protocol::ProtocolErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Protocol;
};

} // namespace evorlink::common
