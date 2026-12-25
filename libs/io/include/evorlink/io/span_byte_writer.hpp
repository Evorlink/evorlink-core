// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/io/byte_writer.hpp>

namespace evorlink::io
{

class SpanByteWriter final : public ByteWriter
{
public:
    explicit SpanByteWriter(std::span<std::byte> buffer) noexcept;

public:
    [[nodiscard]]
    auto write_bytes(std::span<const std::byte> data) -> common::Status override;

    [[nodiscard]]
    auto written() const noexcept -> std::span<const std::byte>;

    [[nodiscard]]
    auto remaining() const noexcept -> std::size_t;

    [[nodiscard]]
    auto size() const noexcept -> std::size_t;

    [[nodiscard]]
    auto capacity() const noexcept -> std::size_t;

private:
    std::span<std::byte> buffer_;
    std::size_t position_ {};
};

} // namespace evorlink::io
