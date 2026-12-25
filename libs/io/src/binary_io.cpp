// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/io/binary_io.hpp>

#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <evorlink/common/result.hpp>
#include <evorlink/io/byte_reader.hpp>
#include <evorlink/io/byte_writer.hpp>
#include <evorlink/io/io_error.hpp>

namespace evorlink::io
{

namespace
{

template <std::integral T>
using uint_t = std::make_unsigned_t<T>;

template <
    std::endian E,
    std::integral T
> auto encode_integer(T value) noexcept -> std::array<std::byte, sizeof(T)>
{
    std::array<std::byte, sizeof(T)> bytes {};
    auto data = static_cast<uint_t<T>>(value);
    constexpr std::size_t last = sizeof(T) - 1;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        const std::size_t position = (E == std::endian::little) ? index : last - index;
        bytes[position] = static_cast<std::byte>((data >> (index * 8U)) & 0xffU);
    }
    return bytes;
}

template <
    std::endian E,
    std::integral T
> auto decode_integer(const std::array<std::byte, sizeof(T)> & bytes) noexcept -> T
{
    uint_t<T> value = 0;
    constexpr std::size_t last = sizeof(T) - 1;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        const std::size_t position = (E == std::endian::little) ? index : last - index;
        value |= static_cast<uint_t<T>>(
            static_cast<uint_t<T>>(std::to_integer<std::uint8_t>(bytes[position])) << (index * 8U)
        );
    }
    if constexpr (std::is_signed_v<T>) {
        return std::bit_cast<T>(value);
    }
    return value;
}

} // namespace

template <std::endian E>
BasicBinaryReader<E>::BasicBinaryReader(ByteReader & reader, BinaryDecodeLimits limits) noexcept
    : reader_(reader)
    , limits_(limits)
    , remaining_bytes_(limits_.max_total_bytes)
{}

template <std::endian E>
auto BasicBinaryReader<E>::read_i8() -> common::Result<std::int8_t>
{
    std::array<std::byte, sizeof(std::int8_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::int8_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_i16() -> common::Result<std::int16_t>
{
    std::array<std::byte, sizeof(std::int16_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::int16_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_i32() -> common::Result<std::int32_t>
{
    std::array<std::byte, sizeof(std::int32_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::int32_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_i64() -> common::Result<std::int64_t>
{
    std::array<std::byte, sizeof(std::int64_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::int64_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_u8() -> common::Result<std::uint8_t>
{
    std::array<std::byte, sizeof(std::uint8_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::uint8_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_u16() -> common::Result<std::uint16_t>
{
    std::array<std::byte, sizeof(std::uint16_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::uint16_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_u32() -> common::Result<std::uint32_t>
{
    std::array<std::byte, sizeof(std::uint32_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::uint32_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_u64() -> common::Result<std::uint64_t>
{
    std::array<std::byte, sizeof(std::uint64_t)> bytes;

    auto result = read_bytes(bytes);
    if (!result) [[unlikely]] {
        return std::unexpected(std::move(result.error()));
    }

    return decode_integer<E, std::uint64_t>(bytes);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_f32() -> common::Result<float>
{
    auto bits = read_u32();
    if (!bits) [[unlikely]] {
        return std::unexpected(std::move(bits.error()));
    }

    return std::bit_cast<float>(*bits);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_f64() -> common::Result<double>
{
    auto bits = read_u64();
    if (!bits) [[unlikely]] {
        return std::unexpected(std::move(bits.error()));
    }

    return std::bit_cast<double>(*bits);
}

template <std::endian E>
auto BasicBinaryReader<E>::read_string() -> common::Result<std::string>
{
    auto size = read_u32();
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }
    if (*size > limits_.max_string_bytes) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::StringTooLong,
            "String length exceeds the maximum supported length."
        });
    }
    // Check in advance to avoid constructing the entire string in case of buffer overflow.
    if (*size > remaining_bytes_) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::BufferOverflow,
            "Read operation exceeds the configured binary data budget."
        });
    }
    if (*size == 0) {
        return std::string();
    }
    
    std::string value(static_cast<std::size_t>(*size), '\0');
    auto read = read_bytes(std::as_writable_bytes(std::span(value)));
    if (!read) [[unlikely]] {
        return std::unexpected(std::move(read.error()));
    }

    return value;
}

template <std::endian E>
auto BasicBinaryReader<E>::read_bytes(std::span<std::byte> data) -> common::Status
{
    if (data.size() > remaining_bytes_) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::BufferOverflow,
            "Read operation exceeds the configured binary data budget."
        });
    }

    // Charge the entire request, even if the read fails.
    remaining_bytes_ -= data.size();

    auto result = reader_.read_exact(data);
    if (!result) [[unlikely]] {
        return result;
    }

    return {};
}

template <std::endian E>
BasicBinaryWriter<E>::BasicBinaryWriter(ByteWriter & writer) noexcept
    : writer_(writer)
{}

template <std::endian E>
auto BasicBinaryWriter<E>::write_i8(std::int8_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_i16(std::int16_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_i32(std::int32_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_i64(std::int64_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_u8(std::uint8_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_u16(std::uint16_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_u32(std::uint32_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_u64(std::uint64_t value) -> common::Status
{
    const auto bytes = encode_integer<E>(value);
    return write_bytes(bytes);
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_f32(float value) -> common::Status
{
    return write_u32(std::bit_cast<std::uint32_t>(value));
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_f64(double value) -> common::Status
{
    return write_u64(std::bit_cast<std::uint64_t>(value));
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_string(std::string_view value) -> common::Status
{
    if (value.size() > std::numeric_limits<std::uint32_t>::max()) [[unlikely]] {
        return std::unexpected(common::Error {
            IoErrorCode::StringTooLong,
            "String length exceeds the maximum supported length."
        });
    }

    auto result = write_u32(static_cast<std::uint32_t>(value.size()));
    if (!result) [[unlikely]] {
        return result;
    }

    if (value.empty()) {
        return {};
    }

    return write_bytes(std::as_bytes(std::span(value)));
}

template <std::endian E>
auto BasicBinaryWriter<E>::write_bytes(std::span<const std::byte> data) -> common::Status
{
    return writer_.write_bytes(data);
}

template class BasicBinaryWriter<std::endian::little>;
template class BasicBinaryWriter<std::endian::big>;
template class BasicBinaryReader<std::endian::little>;
template class BasicBinaryReader<std::endian::big>;

} // namespace evorlink::io
