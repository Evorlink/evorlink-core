// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>

namespace evorlink::io
{

class ByteWriter
{
public:
    virtual ~ByteWriter() = default;

public:
    [[nodiscard]]
    virtual auto write_bytes(std::span<const std::byte> data) -> common::Status = 0;
};

} // namespace evorlink::io
