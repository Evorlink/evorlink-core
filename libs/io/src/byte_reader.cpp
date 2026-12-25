// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/io/byte_reader.hpp>

#include <expected>
#include <utility>

#include <evorlink/common/result.hpp>
#include <evorlink/io/io_error.hpp>

namespace evorlink::io
{

auto ByteReader::read_exact(std::span<std::byte> data) -> common::Status
{
    while (!data.empty()) {
        auto read_count = read_some(data);
        if (!read_count) [[unlikely]] {
            return std::unexpected(std::move(read_count.error()));
        }
        if (*read_count == 0) [[unlikely]] {
            return std::unexpected(common::Error {
                IoErrorCode::UnexpectedEof,
                "Unexpected end of data."
            });
        }
        if (*read_count > data.size()) [[unlikely]] {
            return std::unexpected(common::Error {
                IoErrorCode::InvalidData,
                "ByteReader returned more bytes than expected."
            });
        }
        data = data.subspan(*read_count);
    }

    return {};
}

} // namespace evorlink::io
