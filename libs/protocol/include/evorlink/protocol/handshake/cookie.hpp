// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/types.hpp>
#include <evorlink/protocol/handshake/frame.hpp>

namespace evorlink::protocol::handshake
{

struct CookieEndpoint
{
    std::span<const std::byte> address; // 4 bytes (IPv4) or 16 bytes (IPv6) in network order.
    std::uint16_t port;
};

// Both operations use the original, cookie-free INIT and Unix time in seconds.
[[nodiscard]]
auto generate_cookie(
    const crypto::SecretKey & key,
    const CookieEndpoint & endpoint,
    const FrameView & initial,
    std::uint64_t now
) -> common::Result<Cookie>;

[[nodiscard]]
auto verify_cookie(
    const crypto::SecretKey & key,
    const CookieEndpoint & endpoint,
    const FrameView & initial,
    const Cookie & cookie,
    std::uint64_t now
) -> common::Status;

} // namespace evorlink::protocol::handshake
