// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/io/span_byte_writer.hpp>

#include <cstddef>
#include <cstring>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/io/io_error.hpp>

namespace evorlink::io
{

SpanByteWriter::SpanByteWriter(std::span<std::byte> buffer) noexcept
    : buffer_(buffer)
{}

auto SpanByteWriter::write_bytes(std::span<const std::byte> data) -> common::Status
{
    if (data.size() > remaining()) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::BufferOverflow,
            "Write exceeds the remaining buffer space."
        });
    }

    if (!data.empty()) {
        std::memmove(buffer_.data() + position_, data.data(), data.size());
    }
    position_ += data.size();

    return {};
}

auto SpanByteWriter::written() const noexcept -> std::span<const std::byte>
{
    return buffer_.first(size());
}

auto SpanByteWriter::remaining() const noexcept -> std::size_t
{
    return capacity() - size();
}

auto SpanByteWriter::size() const noexcept -> std::size_t
{
    return position_;
}

auto SpanByteWriter::capacity() const noexcept -> std::size_t
{
    return buffer_.size();
}

} // namespace evorlink::io
