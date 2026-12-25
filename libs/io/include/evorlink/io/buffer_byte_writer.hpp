// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <vector>

#include <evorlink/common/result.hpp>
#include <evorlink/io/byte_writer.hpp>

namespace evorlink::io
{

class BufferByteWriter final : public ByteWriter
{
public:
    explicit BufferByteWriter(std::size_t max_bytes) noexcept;

public:
    [[nodiscard]]
    auto write_bytes(std::span<const std::byte> data) -> common::Status override;

    [[nodiscard]]
    auto bytes() const noexcept -> const std::vector<std::byte> &;

    [[nodiscard]]
    auto take_bytes() noexcept -> std::vector<std::byte>;    

private:
    std::vector<std::byte> bytes_;
    std::size_t max_bytes_;
};

} // namespace evorlink::io
