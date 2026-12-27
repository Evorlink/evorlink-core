// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace evorlink::protocol::checksum
{

[[nodiscard]]
auto crc32c(std::span<const std::byte> data) noexcept -> std::uint32_t;

} // namespace evorlink::protocol::checksum
