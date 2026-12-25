// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <evorlink/common/result.hpp>

namespace evorlink::io
{

class ByteReader;
class ByteWriter;

struct BinaryDecodeLimits
{
    std::uint64_t max_total_bytes {128 * 1024};
    std::uint32_t max_string_bytes {4 * 1024};
};

template <std::endian E>
class BasicBinaryReader final
{
public:
    explicit BasicBinaryReader(ByteReader & reader, BinaryDecodeLimits limits = {}) noexcept;

    BasicBinaryReader(const BasicBinaryReader &) = delete;

    auto operator=(const BasicBinaryReader &) -> BasicBinaryReader & = delete;

public:
    [[nodiscard]]
    auto read_i8() -> common::Result<std::int8_t>;

    [[nodiscard]]
    auto read_i16() -> common::Result<std::int16_t>;

    [[nodiscard]]
    auto read_i32() -> common::Result<std::int32_t>;

    [[nodiscard]]
    auto read_i64() -> common::Result<std::int64_t>;

    [[nodiscard]]
    auto read_u8() -> common::Result<std::uint8_t>;

    [[nodiscard]]
    auto read_u16() -> common::Result<std::uint16_t>;

    [[nodiscard]]
    auto read_u32() -> common::Result<std::uint32_t>;

    [[nodiscard]]
    auto read_u64() -> common::Result<std::uint64_t>;

    [[nodiscard]]
    auto read_f32() -> common::Result<float>;

    [[nodiscard]]
    auto read_f64() -> common::Result<double>;

    [[nodiscard]]
    auto read_string() -> common::Result<std::string>;

    [[nodiscard]]
    auto read_bytes(std::span<std::byte> data) -> common::Status;

private:
    ByteReader & reader_;
    BinaryDecodeLimits limits_;
    std::uint64_t remaining_bytes_;
};

template <std::endian E>
class BasicBinaryWriter final
{
public:
    explicit BasicBinaryWriter(ByteWriter & writer) noexcept;

public:
    [[nodiscard]]
    auto write_i8(std::int8_t value) -> common::Status;

    [[nodiscard]]
    auto write_i16(std::int16_t value) -> common::Status;

    [[nodiscard]]
    auto write_i32(std::int32_t value) -> common::Status;

    [[nodiscard]]
    auto write_i64(std::int64_t value) -> common::Status;

    [[nodiscard]]
    auto write_u8(std::uint8_t value) -> common::Status;

    [[nodiscard]]
    auto write_u16(std::uint16_t value) -> common::Status;

    [[nodiscard]]
    auto write_u32(std::uint32_t value) -> common::Status;

    [[nodiscard]]
    auto write_u64(std::uint64_t value) -> common::Status;

    [[nodiscard]]
    auto write_f32(float value) -> common::Status;

    [[nodiscard]]
    auto write_f64(double value) -> common::Status;

    [[nodiscard]]
    auto write_string(std::string_view value) -> common::Status;

    [[nodiscard]]
    auto write_bytes(std::span<const std::byte> data) -> common::Status;

private:
    ByteWriter & writer_;
};

extern template class BasicBinaryWriter<std::endian::little>;
extern template class BasicBinaryWriter<std::endian::big>;
extern template class BasicBinaryReader<std::endian::little>;
extern template class BasicBinaryReader<std::endian::big>;

using LittleEndianBinaryWriter = BasicBinaryWriter<std::endian::little>;
using LittleEndianBinaryReader = BasicBinaryReader<std::endian::little>;
using BigEndianBinaryWriter = BasicBinaryWriter<std::endian::big>;
using BigEndianBinaryReader = BasicBinaryReader<std::endian::big>;

} // namespace evorlink::io
