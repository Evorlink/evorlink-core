// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/io/buffer_byte_writer.hpp>

#include <cstddef>
#include <utility>
#include <vector>

#include <evorlink/common/result.hpp>
#include <evorlink/io/io_error.hpp>

namespace evorlink::io
{

BufferByteWriter::BufferByteWriter(std::size_t max_bytes) noexcept
    : max_bytes_(max_bytes)
{}

auto BufferByteWriter::write_bytes(std::span<const std::byte> data) -> common::Status
{
    if (bytes_.size() > max_bytes_ || data.size() > max_bytes_ - bytes_.size()) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::BufferOverflow,
            "Buffer exceeds the configured size limit."
        });
    }
    bytes_.insert(bytes_.end(), data.begin(), data.end());

    return {};
}

auto BufferByteWriter::bytes() const noexcept -> const std::vector<std::byte> &
{
    return bytes_;
}

auto BufferByteWriter::take_bytes() noexcept -> std::vector<std::byte>
{
    return std::move(bytes_);
}

} // namespace evorlink::io
