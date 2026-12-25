// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>

namespace evorlink::io
{

class ByteReader
{
public:
    virtual ~ByteReader() = default;

public:
    [[nodiscard]]
    virtual auto read_some(std::span<std::byte> data) -> common::Result<std::size_t> = 0;

    [[nodiscard]]
    auto read_exact(std::span<std::byte> data) -> common::Status;
};

} // namespace evorlink::io
