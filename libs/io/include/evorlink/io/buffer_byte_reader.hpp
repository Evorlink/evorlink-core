// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/io/byte_reader.hpp>

namespace evorlink::io
{

class BufferByteReader final : public ByteReader
{
public:
    explicit BufferByteReader(std::span<const std::byte> data) noexcept;

    BufferByteReader(const BufferByteReader &) = delete;

    auto operator=(const BufferByteReader &) -> BufferByteReader & = delete;

public:
    [[nodiscard]]
    auto read_some(std::span<std::byte> data) -> common::Result<std::size_t> override;

    [[nodiscard]]
    auto read_view(std::size_t size) -> common::Result<std::span<const std::byte>>;

    [[nodiscard]]
    auto remaining() const noexcept -> std::size_t;

    [[nodiscard]]
    auto skip(std::size_t size) -> common::Status;

    [[nodiscard]]
    auto empty() const noexcept -> bool;

private:
    std::span<const std::byte> data_;
};

} // namespace evorlink::io
