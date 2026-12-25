// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/io/buffer_byte_reader.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <expected>
#include <span>
#include <utility>

#include <evorlink/common/result.hpp>
#include <evorlink/io/io_error.hpp>

namespace evorlink::io
{

BufferByteReader::BufferByteReader(std::span<const std::byte> data) noexcept
    : data_(data)
{}

auto BufferByteReader::read_some(std::span<std::byte> data) -> common::Result<std::size_t>
{
    const auto count = std::min(remaining(), data.size());
    if (count != 0) {
        std::memmove(data.data(), data_.data(), count);
    }

    data_ = data_.subspan(count);

    return count;
}

auto BufferByteReader::read_view(std::size_t size) -> common::Result<std::span<const std::byte>>
{
    if (size > remaining()) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::UnexpectedEof,
            "Unexpected end of data."
        });
    }

    const auto view = data_.first(size);
    data_ = data_.subspan(size);

    return view;
}

auto BufferByteReader::remaining() const noexcept -> std::size_t
{
    return data_.size();
}

auto BufferByteReader::skip(std::size_t size) -> common::Status
{
    auto view = read_view(size);
    if (!view) [[unlikely]] {
        return std::unexpected(std::move(view.error()));
    }

    return {};
}

auto BufferByteReader::empty() const noexcept -> bool
{
    return data_.empty();
}

} // namespace evorlink::io
