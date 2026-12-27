// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <system_error>
#include <type_traits>

#include <linux/rtnetlink.h>

namespace evorlink::platform
{

// A fresh socket is used for each request.
inline constexpr std::uint32_t RequestSequence = 1;

// Values use the byte order required by the individual attribute.
struct Attribute32
{
    Attribute32(std::uint16_t type, std::uint32_t data) noexcept
        : header {RTA_LENGTH(sizeof(data)), type}
        , value(data)
    {}

    rtattr header;
    std::uint32_t value;
};

static_assert(sizeof(Attribute32) == RTA_SPACE(sizeof(std::uint32_t)));

using Reply = std::expected<std::span<const std::byte>, std::error_code>;

[[nodiscard]]
auto send_request(
    std::span<const std::byte> request,
    std::uint16_t reply_type,
    std::span<std::byte> buffer
) -> Reply;

// Single-message transactions only. The returned payload refers to buffer.
template <typename Payload>
[[nodiscard]]
auto request(
    std::uint16_t type,
    const Payload & payload,
    std::uint16_t reply_type,
    std::span<std::byte> buffer,
    std::uint16_t flags = 0
) -> Reply
{
    struct Request
    {
        nlmsghdr header;
        Payload payload;
    };

    static_assert(std::is_trivially_copyable_v<Request>);
    static_assert(sizeof(Request) == NLMSG_LENGTH(sizeof(Payload)));

    flags |= NLM_F_REQUEST;
    const Request message {
        {sizeof(Request), type, flags, RequestSequence, 0},
        payload
    };

    return send_request(std::as_bytes(std::span(&message, 1)), reply_type, buffer);
}

template <typename Payload>
[[nodiscard]]
auto update(std::uint16_t type, const Payload & payload, std::uint16_t flags = 0) -> std::error_code
{
    // Error replies can include the original request payload.
    std::array<std::byte, NLMSG_SPACE(sizeof(nlmsgerr) + sizeof(Payload))> buffer;
    auto reply = request(type, payload, NLMSG_ERROR, buffer, flags | NLM_F_ACK);

    return reply ? std::error_code {} : reply.error();
}

} // namespace evorlink::platform
