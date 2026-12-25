// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::io
{

enum class IoErrorCode : std::uint8_t
{
    UnexpectedEof = 1,
    InvalidData,
    BufferOverflow,
    StringTooLong,
};

} // namespace evorlink::io

namespace evorlink::common
{

template <>
struct ErrorTraits<io::IoErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Io;
};

} // namespace evorlink::common
