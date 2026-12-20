// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <expected>

#include <evorlink/common/error.hpp>

namespace evorlink::common
{

template <typename T>
using Result = std::expected<T, Error>;

using Status = std::expected<void, Error>;

} // namespace evorlink::common
