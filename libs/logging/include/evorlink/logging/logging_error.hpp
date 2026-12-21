// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::logging
{

enum class LoggingErrorCode : std::uint8_t
{
    // Lifecycle
    AlreadyInitialized = 1,

    // Configuration
    EmptyName,
    NoSinkEnabled,
    EmptyFilePath,
    InvalidMaxFileSize,
    InvalidMaxFiles,
    InvalidPoolSize,
    InvalidThreadCount,

    // Backend
    BackendInitializationFailed,
};

} // namespace evorlink::logging

namespace evorlink::common
{

template <>
struct ErrorTraits<logging::LoggingErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Logging;
};

} // namespace evorlink::common
