// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/checksum/crc32c.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

#include <crc32c/crc32c.h>

namespace evorlink::protocol::checksum
{

auto crc32c(std::span<const std::byte> data) noexcept -> std::uint32_t
{
    if (data.empty()) {
        return 0;
    }

    return ::crc32c::Crc32c(reinterpret_cast<const std::uint8_t *>(data.data()), data.size());
}

} // namespace evorlink::protocol::checksum
