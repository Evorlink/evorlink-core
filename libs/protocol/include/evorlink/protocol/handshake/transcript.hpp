// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <optional>

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/types.hpp>
#include <evorlink/protocol/handshake/frame.hpp>

namespace evorlink::protocol::handshake
{

// Views borrow complete, decoded frames. Both retry fields must be present or absent together.
struct RequestTranscript
{
    FrameView initial;
    std::optional<FrameView> retry {};
    std::optional<FrameView> retried_init {};
};

[[nodiscard]]
auto build_prologue(
    std::span<const std::byte> initial_header,
    const Random & random,
    std::span<std::byte> output
) -> common::Result<std::size_t>;

[[nodiscard]]
auto compute_binding(
    const RequestTranscript & request,
    std::span<const std::byte> response_header,
    const Random & random
) -> common::Result<crypto::Digest>;

[[nodiscard]]
auto compute_confirm_digest(std::span<const std::byte> confirm_header) -> common::Result<crypto::Digest>;

} // namespace evorlink::protocol::handshake
