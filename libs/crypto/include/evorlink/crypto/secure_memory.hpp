// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

namespace evorlink::crypto
{

auto secure_zero(std::span<std::byte> buffer) noexcept -> void;

// Lengths are public. Equal-length contents are compared in constant time.
[[nodiscard]]
auto constant_time_equal(std::span<const std::byte> a, std::span<const std::byte> b) noexcept -> bool;

} // namespace evorlink::crypto
