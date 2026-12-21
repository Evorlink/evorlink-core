// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <evorlink/common/error.hpp>

namespace evorlink::config
{

enum class ConfigErrorCode : std::uint8_t
{
    // File access
    EmptyPath = 1,
    FileOperationFailed,

    // TOML syntax
    InvalidToml,

    // Field validation
    MissingField,
    InvalidFieldType,
    InvalidFieldValue,

    // Conflicting settings across fields
    InvalidConfig,
};

} // namespace evorlink::config

namespace evorlink::common
{

template <>
struct ErrorTraits<config::ConfigErrorCode>
{
    static constexpr ErrorCategory category = ErrorCategory::Config;
};

} // namespace evorlink::common
