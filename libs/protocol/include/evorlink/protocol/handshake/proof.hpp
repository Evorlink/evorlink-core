// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <evorlink/common/result.hpp>
#include <evorlink/crypto/types.hpp>
#include <evorlink/protocol/handshake/frame.hpp>

namespace evorlink::protocol::handshake
{

[[nodiscard]]
auto compute_ack_proof(
    const crypto::SecretKey & finish_key,
    std::span<const std::byte> header
) -> common::Result<Proof>;

[[nodiscard]]
auto compute_reject_proof(
    const crypto::SecretKey & finish_key,
    std::span<const std::byte> header,
    std::uint16_t reason_code
) -> common::Result<Proof>;

[[nodiscard]]
auto verify_proof(const crypto::SecretKey & finish_key, const FrameView & frame) -> common::Status;

} // namespace evorlink::protocol::handshake
