// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/protocol/handshake/frame.hpp>
#include <evorlink/protocol/handshake/message.hpp>

namespace evorlink::protocol::handshake
{

[[nodiscard]]
auto encode_message(const Message & message, std::span<std::byte> data) -> common::Status;

[[nodiscard]]
auto decode_message(const std::span<const std::byte> data) -> common::Result<Message>;

[[nodiscard]]
auto encode_frame_header(
    const Message & message,
    std::uint64_t session_id,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Result<std::size_t>;

[[nodiscard]]
auto encode_frame(
    const Message & message,
    std::uint64_t session_id,
    std::span<const std::byte> extensions,
    std::span<std::byte> data
) -> common::Result<std::size_t>;

[[nodiscard]]
auto decode_frame(std::span<const std::byte> data) -> common::Result<FrameView>;

} // namespace evorlink::protocol::handshake
