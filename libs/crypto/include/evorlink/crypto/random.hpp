// SPDX-FileCopyrightText: 2026 Evorlink Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <span>

#include <evorlink/crypto/types.hpp>

namespace evorlink::crypto
{

// Optional startup check. Operations also initialize libsodium on first use.
[[nodiscard]]
auto initialize() -> common::Status;

[[nodiscard]]
auto random_bytes(std::span<std::byte> output) -> common::Status;

[[nodiscard]]
auto generate_key() -> common::Result<SecretKey>;

} // namespace evorlink::crypto
