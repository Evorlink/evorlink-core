// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#include <evorlink/protocol/handshake/cookie.hpp>

#include <limits>

#include <evorlink/crypto/hash.hpp>
#include <evorlink/crypto/secure_memory.hpp>
#include <evorlink/io/binary_io.hpp>
#include <evorlink/io/buffer_byte_reader.hpp>

#include "internal.hpp"

namespace evorlink::protocol::handshake
{

namespace
{

constexpr std::uint64_t COOKIE_LIFETIME = 60;

auto compute_cookie(
    const crypto::SecretKey & key,
    const CookieEndpoint & endpoint,
    const FrameView & initial,
    std::uint64_t expiry
) -> common::Result<Cookie>
{
    const auto * init = std::get_if<Init>(&initial.message);
    if (!init || init->cookie || !detail::valid_frame(initial)) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidTranscript, "Expected the original INIT without a cookie."
        });
    }
    if ((endpoint.address.size() != 4 && endpoint.address.size() != 16) || !endpoint.port) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidEndpoint, "Invalid cookie endpoint."
        });
    }

    auto digest = crypto::sha256(initial.without_checksum());
    if (!digest) [[unlikely]] {
        return std::unexpected(std::move(digest.error()));
    }

    const std::array family {endpoint.address.size() == 4 ? std::byte {4} : std::byte {6}};
    const auto timestamp = detail::big_endian(expiry);
    std::array<std::byte, 96> buffer;
    auto size = detail::concatenate(buffer, {
        detail::ascii("Evorlink-UDP/v1 cookie"), family, endpoint.address,
        detail::big_endian(endpoint.port), timestamp, *digest
    });
    if (!size) [[unlikely]] {
        return std::unexpected(std::move(size.error()));
    }

    auto mac = crypto::hmac_sha256(key, std::span(buffer).first(*size));
    if (!mac) [[unlikely]] {
        return std::unexpected(std::move(mac.error()));
    }

    Cookie cookie;
    auto result = std::ranges::copy(timestamp, cookie.begin());
    std::ranges::copy(*mac, result.out);

    return cookie;
}

} // namespace

auto generate_cookie(
    const crypto::SecretKey & key,
    const CookieEndpoint & endpoint,
    const FrameView & initial,
    std::uint64_t now
) -> common::Result<Cookie>
{
    if (now > std::numeric_limits<std::uint64_t>::max() - COOKIE_LIFETIME) [[unlikely]] {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidCookie, "Cookie expiry overflows."
        });
    }

    return compute_cookie(key, endpoint, initial, now + COOKIE_LIFETIME);
}

auto verify_cookie(
    const crypto::SecretKey & key,
    const CookieEndpoint & endpoint,
    const FrameView & initial,
    const Cookie & cookie,
    std::uint64_t now
) -> common::Status
{
    io::BufferByteReader buffer(cookie);
    io::BigEndianBinaryReader reader(buffer);
    auto expiry = reader.read_u64();
    if (!expiry || *expiry <= now || *expiry - now > COOKIE_LIFETIME) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidCookie, "Cookie expiry is outside the accepted interval."
        });
    }

    auto expected = compute_cookie(key, endpoint, initial, *expiry);
    if (!expected) [[unlikely]] {
        return std::unexpected(std::move(expected.error()));
    }
    if (!crypto::constant_time_equal(*expected, cookie)) {
        return std::unexpected(common::Error {
            ProtocolErrorCode::InvalidCookie, "Cookie authentication failed."
        });
    }

    return {};
}

} // namespace evorlink::protocol::handshake
