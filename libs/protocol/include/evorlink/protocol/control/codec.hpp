// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/common/result.hpp>
#include <evorlink/protocol/control/message.hpp>

namespace evorlink::protocol::control
{

[[nodiscard]]
auto encode_message(const Message & message, std::span<std::byte> data) -> common::Status;

[[nodiscard]]
auto decode_message(std::span<const std::byte> data) -> common::Result<Message>;

} // namespace evorlink::protocol::control
